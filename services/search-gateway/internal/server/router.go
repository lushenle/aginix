package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/common/expfmt"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/embedding"
	"aginix/search-gateway/internal/ingest"
	"aginix/search-gateway/internal/store"
	"aginix/search-gateway/internal/telemetry"
	"aginix/search-gateway/internal/tokenizer"
)

const (
	maxBatchDocuments       = 100
	maxPageSize             = 100
	maxListOffset           = 100000
	maxAuditBodyBytes       = int64(64 * 1024)
	maxAuditWindowDays      = 31
	defaultAuditWinDays     = 7
	maxUploadMultipartParts = 32
	maxUploadFieldBytes     = int64(64 * 1024)
	uploadMultipartOverhead = int64(256 * 1024)
	prometheusMIME          = "text/plain; version=0.0.4; charset=utf-8"
)

var (
	allowedAuditKinds = map[string]struct{}{
		"authorization": {},
		"denial":        {},
		"confirmation":  {},
		"mutation":      {},
		"release":       {},
	}
	allowedAuditOutcomes = map[string]struct{}{
		"allowed":   {},
		"denied":    {},
		"succeeded": {},
		"failed":    {},
	}
)

var allowedSensitivities = map[string]struct{}{
	"public":       {},
	"internal":     {},
	"confidential": {},
	"restricted":   {},
}

type connStartTimeKey struct{}

// WithConnStartTime attaches the connection accept timestamp to ctx for http.Server.ConnContext.
func WithConnStartTime(ctx context.Context, _ net.Conn) context.Context {
	return WithConnStartTimeAt(ctx, time.Now())
}

// WithConnStartTimeAt attaches an explicit connection start timestamp to ctx.
func WithConnStartTimeAt(ctx context.Context, started time.Time) context.Context {
	return context.WithValue(ctx, connStartTimeKey{}, started)
}

// ConnStartTime extracts the connection accept timestamp stored by WithConnStartTime.
func ConnStartTime(ctx context.Context) (time.Time, bool) {
	started, ok := ctx.Value(connStartTimeKey{}).(time.Time)
	return started, ok
}

// RouterController owns the Gin engine and runtime lifecycle controls such as readiness draining.
type RouterController struct {
	Engine  *gin.Engine
	handler *Handler
}

// SetDraining toggles the readiness drain flag so /readyz immediately reports 503 during shutdown.
func (rc *RouterController) SetDraining(draining bool) {
	if rc != nil && rc.handler != nil {
		rc.handler.draining.Store(draining)
	}
}

// IsDraining reports whether the router is currently in draining state.
func (rc *RouterController) IsDraining() bool {
	if rc == nil || rc.handler == nil {
		return false
	}
	return rc.handler.draining.Load()
}

// Close stops background workers owned by the router controller (such as embedding backfill jobs).
func (rc *RouterController) Close() {
	if rc != nil && rc.handler != nil {
		if rc.handler.embeddingJobs != nil {
			rc.handler.embeddingJobs.Close()
		}
		if rc.handler.telemetry != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = rc.handler.telemetry.Shutdown(ctx)
			cancel()
		}
	}
}

// SetTelemetry attaches an initialized OpenTelemetry runtime to the router.
func (rc *RouterController) SetTelemetry(rt *telemetry.Runtime) {
	if rc != nil && rc.handler != nil {
		rc.handler.telemetry = rt
	}
}

// Metrics returns the handler's Prometheus metrics collector for wiring telemetry observers.
func (rc *RouterController) Metrics() *Metrics {
	if rc != nil && rc.handler != nil {
		return rc.handler.metrics
	}
	return nil
}

// Handler bundles dependencies for the Gin router.
type Handler struct {
	cfg            config.Config
	store          store.Store
	spaceStore     store.KnowledgeSpaceStore
	cpStore        store.ControlPlaneStore
	evalStore      store.EvalStore
	traceStore     store.TraceStore
	usageStore     store.UsageStore
	auditStore     store.AuditStore
	embedder       embedding.Provider
	embeddingJobs  *embedding.JobManager
	logger         *slog.Logger
	metrics        *Metrics
	telemetry      *telemetry.Runtime
	semaphore      chan struct{}
	auditSemaphore chan struct{}
	ingestSem      chan struct{}
	draining       atomic.Bool
}

// NewRouter builds a hardened Gin engine with redacted access logs, bounded concurrency,
// constant-time Bearer auth, and bounded JSON request decoding.
func NewRouter(cfg config.Config, st store.Store, embedder embedding.Provider, logger *slog.Logger) *gin.Engine {
	return NewRouterController(cfg, st, nil, embedder, logger).Engine
}

// NewRouterController builds the hardened Gin engine plus lifecycle controls for draining,
// optional isolated audit ingestion, Prometheus metrics, and connection-age rotation.
func NewRouterController(
	cfg config.Config,
	st store.Store,
	auditStore store.AuditStore,
	embedder embedding.Provider,
	logger *slog.Logger,
) *RouterController {
	gin.SetMode(gin.ReleaseMode)
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	searchCap := cfg.MaxConcurrency
	if searchCap <= 0 {
		searchCap = 1
	}
	auditCap := cfg.Audit.MaxConcurrency
	if auditCap <= 0 {
		auditCap = 1
	}
	cfg.Ingest = cfg.Ingest.WithDefaults()
	ingestCap := cfg.Ingest.MaxConcurrency
	if ingestCap <= 0 {
		ingestCap = 1
	}

	cpStore, _ := st.(store.ControlPlaneStore)
	spaceStore, _ := st.(store.KnowledgeSpaceStore)
	evalStore, _ := st.(store.EvalStore)
	traceStore, _ := st.(store.TraceStore)
	usageStore, _ := st.(store.UsageStore)
	var embJobs *embedding.JobManager
	if cfg.ControlPlane.Enabled() && cpStore != nil {
		expectedDims := cfg.Vector.EmbeddingDims
		if expectedDims <= 0 {
			expectedDims = config.DefaultEmbeddingDims
		}
		embJobs = embedding.NewJobManagerWithOptions(cfg.Embedding, embedder, cpStore, logger, embedding.JobManagerOptions{
			ExpectedDims: expectedDims,
		})
	}
	h := &Handler{
		cfg:            cfg,
		store:          st,
		spaceStore:     spaceStore,
		cpStore:        cpStore,
		evalStore:      evalStore,
		traceStore:     traceStore,
		usageStore:     usageStore,
		auditStore:     auditStore,
		embedder:       embedder,
		embeddingJobs:  embJobs,
		logger:         logger,
		metrics:        NewMetrics(),
		semaphore:      make(chan struct{}, searchCap),
		auditSemaphore: make(chan struct{}, auditCap),
		ingestSem:      make(chan struct{}, ingestCap),
	}

	return &RouterController{
		Engine:  h.setupRouter(),
		handler: h,
	}
}

func (h *Handler) setupRouter() *gin.Engine {
	engine := gin.New()
	engine.Use(h.connectionAgeMiddleware())
	engine.Use(h.accessLogMiddleware())
	engine.Use(gin.CustomRecovery(func(c *gin.Context, _ any) {
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
	}))

	// Operational probes and metrics bypass /v1 and /internal/v1 auth & concurrency caps.
	engine.GET("/healthz", h.handleHealthz)
	engine.GET("/readyz", h.handleReadyz)
	engine.GET("/metrics", h.handleMetrics)

	h.registerSearchRoutes(engine)
	h.registerAuditRoutes(engine)
	h.registerControlPlaneRoutes(engine)
	h.registerEvalRoutes(engine)
	h.registerUsageRoutes(engine)
	h.registerTraceRoutes(engine)
	return engine
}

func (h *Handler) registerSearchRoutes(engine *gin.Engine) {
	api := engine.Group("/v1")
	api.Use(h.bearerAuthMiddleware(h.cfg.SearchAPIKey))
	api.Use(h.concurrencyLimitMiddleware())
	api.POST("/query", h.handleQuery)
	api.GET("/documents", h.handleListDocuments)
	api.GET("/documents/:id", h.handleGetDocument)
	api.GET("/documents/:id/chunks", h.handleListDocumentChunks)
	api.GET("/document-stats", h.handleDocumentStats)
	api.POST("/documents", h.handleUpsertDocuments)
	api.PATCH("/documents/:id/location", h.handleMoveDocumentLocation)
	api.DELETE("/documents/:id", h.handleDeleteDocument)

	api.GET("/spaces", h.handleListKnowledgeSpaces)
	api.POST("/spaces", h.handleCreateKnowledgeSpace)
	api.PATCH("/spaces/:space_id", h.handleUpdateKnowledgeSpace)
	api.DELETE("/spaces/:space_id", h.handleDeleteKnowledgeSpace)
	api.GET("/spaces/:space_id/folders", h.handleListKnowledgeFolders)
	api.POST("/spaces/:space_id/folders", h.handleCreateKnowledgeFolder)
	api.PATCH("/spaces/:space_id/folders/:folder_id", h.handleRenameKnowledgeFolder)
	api.DELETE("/spaces/:space_id/folders/:folder_id", h.handleDeleteKnowledgeFolder)
	api.POST("/spaces/:space_id/folders/ensure-path", h.handleEnsureKnowledgeFolderPath)

	// Dedicated authenticated ingest route group with independent ingestSem so heavy
	// file parsing never consumes searchSem slots needed by /v1/query.
	ingestAPI := engine.Group("/v1")
	ingestAPI.Use(h.bearerAuthMiddleware(h.cfg.SearchAPIKey))
	ingestAPI.Use(h.ingestConcurrencyMiddleware())
	ingestAPI.POST("/documents/upload", h.handleUploadDocument)
}

func (h *Handler) registerAuditRoutes(engine *gin.Engine) {
	if !h.cfg.Audit.Enabled() || h.auditStore == nil {
		return
	}
	internalAPI := engine.Group("/internal/v1")
	internalAPI.Use(h.bearerAuthMiddleware(h.cfg.Audit.APIKey))
	internalAPI.Use(h.auditConcurrencyLimitMiddleware())
	internalAPI.POST("/audit", h.handleInternalAudit)
	internalAPI.GET("/audit/events", h.handleListAuditEvents)
}

func (h *Handler) registerControlPlaneRoutes(engine *gin.Engine) {
	if !h.cfg.ControlPlane.Enabled() || h.cpStore == nil {
		return
	}
	cpAPI := engine.Group("/internal/v1/control-plane")
	cpAPI.Use(h.bearerAuthMiddleware(h.cfg.ControlPlane.APIKey))
	cpAPI.Use(h.concurrencyLimitMiddleware())
	cpAPI.GET("/snapshot", h.handleControlPlaneSnapshot)
	cpAPI.GET("/tenants", h.handleListTenants)
	cpAPI.POST("/tenants", h.handleUpsertTenant)
	cpAPI.PATCH("/tenants/:tenant_id", h.handleUpsertTenant)
	cpAPI.GET("/org-mappings", h.handleListOrgMappings)
	cpAPI.PUT("/org-mappings", h.handleReplaceOrgMappings)
	cpAPI.GET("/policies/:tenant_id", h.handleGetTenantPolicy)
	cpAPI.PUT("/policies/:tenant_id", h.handleUpsertTenantPolicy)
	cpAPI.GET("/prompt-profiles", h.handleListPromptProfiles)
	cpAPI.PUT("/prompt-profiles/:profile_id", h.handleUpsertPromptProfile)
	cpAPI.DELETE("/prompt-profiles/:profile_id", h.handleDeletePromptProfile)
	cpAPI.GET("/model-pricing", h.handleListModelPricing)
	cpAPI.PUT("/model-pricing", h.handleUpsertModelPricing)
	cpAPI.GET("/observability", h.handleGetObservabilitySettings)
	cpAPI.PUT("/observability", h.handleUpsertObservabilitySettings)
	cpAPI.GET("/model-providers", h.handleListDynamicModelProviders)
	cpAPI.PUT("/model-providers/:provider_id", h.handleUpsertDynamicModelProvider)
	cpAPI.DELETE("/model-providers/:provider_id", h.handleDeleteDynamicModelProvider)
	cpAPI.GET("/oidc-providers", h.handleListDynamicOidcProviders)
	cpAPI.PUT("/oidc-providers/:provider_id", h.handleUpsertDynamicOidcProvider)
	cpAPI.DELETE("/oidc-providers/:provider_id", h.handleDeleteDynamicOidcProvider)
	cpAPI.GET("/api-keys", h.handleListAPIKeys)
	cpAPI.POST("/api-keys", h.handleCreateAPIKey)
	cpAPI.POST("/api-keys/:key_id/rotate", h.handleRotateAPIKey)
	cpAPI.POST("/api-keys/:key_id/revoke", h.handleRevokeAPIKey)
	cpAPI.GET("/revisions", h.handleListRevisions)
	cpAPI.GET("/revisions/:revision", h.handleGetRevision)
	cpAPI.POST("/revisions/:revision/rollback", h.handleRollbackRevision)

	embAPI := engine.Group("/internal/v1/embedding")
	embAPI.Use(h.bearerAuthMiddleware(h.cfg.ControlPlane.APIKey))
	embAPI.Use(h.concurrencyLimitMiddleware())
	embAPI.GET("/status", h.handleEmbeddingStatus)
	embAPI.POST("/probe", h.handleEmbeddingProbe)
	embAPI.GET("/jobs", h.handleListEmbeddingJobs)
	embAPI.POST("/jobs", h.handleCreateEmbeddingJob)
	embAPI.POST("/jobs/:job_id/cancel", h.handleCancelEmbeddingJob)
}

func (h *Handler) registerEvalRoutes(engine *gin.Engine) {
	if !h.cfg.ControlPlane.Enabled() || h.evalStore == nil {
		return
	}
	evalAPI := engine.Group("/internal/v1/eval")
	evalAPI.Use(h.bearerAuthMiddleware(h.cfg.ControlPlane.APIKey))
	evalAPI.Use(h.concurrencyLimitMiddleware())
	evalAPI.GET("/datasets", h.handleListEvalDatasets)
	evalAPI.PUT("/datasets/:dataset_id", h.handleUpsertEvalDataset)
	evalAPI.DELETE("/datasets/:dataset_id", h.handleDeleteEvalDataset)
	evalAPI.GET("/runs", h.handleListEvalRuns)
	evalAPI.GET("/runs/:run_id", h.handleGetEvalRun)
	evalAPI.POST("/runs", h.handleCreateEvalRun)
	evalAPI.DELETE("/runs/:run_id", h.handleDeleteEvalRun)
}

func (h *Handler) registerUsageRoutes(engine *gin.Engine) {
	if !h.cfg.ControlPlane.Enabled() || h.usageStore == nil {
		return
	}
	usageAPI := engine.Group("/internal/v1/usage")
	usageAPI.Use(h.bearerAuthMiddleware(h.cfg.ControlPlane.APIKey))
	usageAPI.Use(h.concurrencyLimitMiddleware())
	usageAPI.POST("/batch", h.handleIngestUsageBatch)
	usageAPI.GET("/summary", h.handleGetUsageSummary)
}

func (h *Handler) registerTraceRoutes(engine *gin.Engine) {
	traceAPIKey := ""
	if h.cfg.ControlPlane.Enabled() {
		traceAPIKey = h.cfg.ControlPlane.APIKey
	} else if h.cfg.Audit.Enabled() {
		traceAPIKey = h.cfg.Audit.APIKey
	}
	if traceAPIKey == "" || h.traceStore == nil {
		return
	}
	traceAPI := engine.Group("/internal/v1/traces")
	traceAPI.Use(h.bearerAuthMiddleware(traceAPIKey))
	traceAPI.Use(h.concurrencyLimitMiddleware())
	traceAPI.POST("/batch", h.handleIngestTraceBatch)
	traceAPI.GET("", h.handleListTraces)
	traceAPI.GET("/:trace_id", h.handleGetTrace)
}

func (h *Handler) handleHealthz(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (h *Handler) handleReadyz(c *gin.Context) {
	if h.draining.Load() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "reason": "draining"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	if h.store == nil || h.store.HealthCheck(ctx) != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "database": "unavailable"})
		return
	}
	if h.auditStore != nil {
		if err := h.auditStore.HealthCheck(ctx); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "database": "unavailable"})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{"status": "ready", "database": "connected"})
}

func (h *Handler) handleMetrics(c *gin.Context) {
	var searchStats store.PoolStatSnapshot
	if h.store != nil {
		searchStats = h.store.PoolStats()
	}
	var auditStats *store.PoolStatSnapshot
	if h.auditStore != nil {
		snap := h.auditStore.PoolStats()
		auditStats = &snap
	}
	if strings.Contains(strings.ToLower(c.GetHeader("Accept")), "application/openmetrics-text") {
		format := expfmt.NegotiateIncludingOpenMetrics(c.Request.Header)
		payload, contentType := h.metrics.RenderWithFormat(searchStats, auditStats, format)
		c.Data(http.StatusOK, contentType, []byte(payload))
		return
	}
	payload := h.metrics.RenderPrometheus(searchStats, auditStats)
	c.Data(http.StatusOK, prometheusMIME, []byte(payload))
}

type queryRequest struct {
	Query            string   `json:"query"`
	TenantID         string   `json:"tenant_id"`
	DataScopes       []string `json:"data_scopes"`
	SpaceID          string   `json:"space_id"`
	FolderPathPrefix string   `json:"folder_path_prefix"`
	PolicyVersion    string   `json:"policy_version"`
	PageSize         *int     `json:"page_size"`
	PageToken        *string  `json:"page_token"`
}

func (h *Handler) handleQuery(c *gin.Context) {
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	var req queryRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}

	query := strings.TrimSpace(req.Query)
	tenantID := strings.TrimSpace(req.TenantID)
	scopes := cleanNonEmpty(req.DataScopes)
	pageSize := 10
	if req.PageSize != nil {
		pageSize = *req.PageSize
	}
	offset, ok := ParsePageOffset(req.PageToken)
	if query == "" || tenantID == "" || len(scopes) == 0 || pageSize <= 0 || pageSize > maxPageSize || !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_query_parameters"})
		return
	}

	reqLogger := telemetry.LoggerWithContext(c.Request.Context(), h.logger)
	traceID := telemetry.TraceIDFromContext(c.Request.Context())
	reqID := telemetry.RequestIDFromContext(c.Request.Context())

	var vectorLiteral string
	if h.embedder != nil && h.embedder.Enabled() {
		embedCtx := c.Request.Context()
		var embedSpan trace.Span
		if h.telemetry != nil {
			embedCtx, embedSpan = h.telemetry.Tracer().Start(
				embedCtx,
				"search-gateway.embed",
				trace.WithSpanKind(trace.SpanKindClient),
				trace.WithAttributes(
					attribute.String("aginix.request_id", reqID),
					attribute.String("aginix.embedding_model", h.cfg.Embedding.Model),
				),
			)
		}
		embedStart := time.Now()
		vec, err := h.embedder.Embed(embedCtx, query)
		h.metrics.ObserveQueryStage("embed", time.Since(embedStart), traceID)
		expectedDims := h.expectedEmbeddingDims()
		if err != nil {
			// Degrade gracefully to PostgreSQL full-text search on embedding outage.
			h.metrics.IncEmbeddingFallback()
			if embedSpan != nil {
				embedSpan.SetAttributes(attribute.Bool("aginix.embedding_fallback", true))
				embedSpan.SetStatus(codes.Error, "embedding_fallback")
			}
			reqLogger.Warn("embedding_fallback_to_fts", "error", err.Error())
		} else if dimErr := store.ValidateVectorDims(vec, expectedDims); dimErr != nil {
			// Degrade gracefully to FTS-only Top-K if upstream embedding dimension mismatches pgvector schema.
			h.metrics.IncEmbeddingFallback()
			if embedSpan != nil {
				embedSpan.SetAttributes(attribute.Bool("aginix.embedding_fallback", true))
				embedSpan.SetStatus(codes.Error, "embedding_dim_mismatch")
			}
			reqLogger.Warn("query_embedding_dim_mismatch", "expected_dims", expectedDims, "error", dimErr.Error())
		} else {
			vectorLiteral = vec
			if embedSpan != nil {
				embedSpan.SetAttributes(attribute.Bool("aginix.embedding_fallback", false))
			}
		}
		if embedSpan != nil {
			embedSpan.End()
		}
	}

	pgCtx := c.Request.Context()
	var pgSpan trace.Span
	if h.telemetry != nil {
		pgCtx, pgSpan = h.telemetry.Tracer().Start(
			pgCtx,
			"search-gateway.pg.query",
			trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(
				attribute.String("aginix.request_id", reqID),
				attribute.String("aginix.db_pool", "search"),
			),
		)
	}
	pgStart := time.Now()
	page, err := h.store.Query(pgCtx, store.QueryParams{
		Query:            query,
		TenantID:         tenantID,
		DataScopes:       scopes,
		SpaceID:          strings.TrimSpace(req.SpaceID),
		FolderPathPrefix: strings.TrimSpace(req.FolderPathPrefix),
		PageSize:         pageSize,
		Offset:           offset,
		VectorLiteral:    vectorLiteral,
	})
	pgElapsed := time.Since(pgStart)
	h.metrics.ObserveQueryStage("pg_query", pgElapsed, traceID)
	slowThreshold := time.Duration(h.cfg.Observability.SlowQueryMs) * time.Millisecond
	if slowThreshold <= 0 {
		slowThreshold = 200 * time.Millisecond
	}
	isSlow := pgElapsed >= slowThreshold
	if isSlow {
		h.metrics.IncSlowQuery("search")
		reqLogger.Warn("pg_slow_query", "pool", "search", "latency_ms", pgElapsed.Milliseconds(), "threshold_ms", slowThreshold.Milliseconds())
	}
	if pgSpan != nil {
		pgSpan.SetAttributes(
			attribute.Int("aginix.rows", len(page.Hits)),
			attribute.Bool("aginix.slow_query", isSlow),
		)
		if err != nil {
			pgSpan.SetStatus(codes.Error, "query_failed")
		}
		pgSpan.End()
	}
	if err != nil {
		if errors.Is(err, store.ErrInvalidControlPlaneInput) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_query_parameters"})
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"error": "query_timeout"})
			return
		}
		reqLogger.Error("query_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, page)
}

type documentInput struct {
	ID           string         `json:"id"`
	TenantID     string         `json:"tenant_id"`
	DataScope    string         `json:"data_scope"`
	SpaceID      string         `json:"space_id"`
	FolderID     *string        `json:"folder_id"`
	SourceID     *string        `json:"source_id"`
	ExternalID   *string        `json:"external_id"`
	SourceURL    *string        `json:"source_url"`
	Title        string         `json:"title"`
	Content      string         `json:"content"`
	Sensitivity  string         `json:"sensitivity"`
	Metadata     map[string]any `json:"metadata"`
	IndexVersion string         `json:"index_version"`
	Embedding    []float64      `json:"embedding"`
}

func (h *Handler) handleUpsertDocuments(c *gin.Context) {
	queryScopes, queryScopesOK := parseOptionalDataScopesQuery(c)
	if !queryScopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	raw, ok := h.readBoundedBody(c)
	if !ok {
		return
	}
	inputs, bodyScopes, err := parseDocumentBatch(raw)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	allowedScopes, scopesValid := intersectOptionalScopes(queryScopes, bodyScopes)
	if !scopesValid {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	if len(inputs) == 0 || len(inputs) > maxBatchDocuments {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("document batch must contain 1..=%d items", maxBatchDocuments),
		})
		return
	}

	docs := make([]store.UpsertDocument, 0, len(inputs))
	seenIDs := make(map[string]struct{}, len(inputs))
	needEmbedIdx := make([]int, 0, len(inputs))
	needEmbedTexts := make([]string, 0, len(inputs))
	for i, in := range inputs {
		doc, err := h.validateDocument(in)
		if err != nil {
			if errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
				c.JSON(http.StatusBadRequest, gin.H{"error": "embedding_dimension_mismatch"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if allowedScopes != nil && !containsScope(allowedScopes, doc.DataScope) {
			c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
			return
		}
		if doc.ID != "" {
			if _, dup := seenIDs[doc.ID]; dup {
				c.JSON(http.StatusBadRequest, gin.H{"error": "duplicate_document_id"})
				return
			}
			seenIDs[doc.ID] = struct{}{}
		}
		docs = append(docs, doc)
		if doc.VectorLiteral == nil && h.embedder != nil && h.embedder.Enabled() {
			needEmbedIdx = append(needEmbedIdx, i)
			needEmbedTexts = append(needEmbedTexts, doc.Title+"\n"+doc.Content)
		}
	}

	if len(needEmbedTexts) > 0 {
		if err := c.Request.Context().Err(); err != nil {
			c.JSON(http.StatusRequestTimeout, gin.H{"error": "request_cancelled"})
			return
		}
		vectors, err := h.embedder.EmbedBatch(c.Request.Context(), needEmbedTexts)
		if err != nil {
			h.metrics.IncEmbeddingFallback()
			h.logger.Warn("upsert_batch_embedding_skipped", "count", len(needEmbedTexts), "error", err.Error())
		} else if len(vectors) != len(needEmbedIdx) {
			h.metrics.IncEmbeddingFallback()
			h.logger.Warn("upsert_batch_embedding_count_mismatch", "expected", len(needEmbedIdx), "got", len(vectors))
		} else {
			expectedDims := h.expectedEmbeddingDims()
			for i, docIdx := range needEmbedIdx {
				if vectors[i] == "" {
					continue
				}
				if dimErr := store.ValidateVectorDims(vectors[i], expectedDims); dimErr != nil {
					h.metrics.IncEmbeddingFallback()
					h.logger.Warn("upsert_batch_embedding_dim_mismatch", "doc_id", docs[docIdx].ID, "error", dimErr.Error())
					continue
				}
				v := vectors[i]
				docs[docIdx].VectorLiteral = &v
			}
		}
	}

	ids, err := h.store.UpsertBatch(c.Request.Context(), docs, allowedScopes)
	if err != nil {
		if errors.Is(err, store.ErrSpaceNotFound) || errors.Is(err, store.ErrFolderNotFound) ||
			errors.Is(err, store.ErrSourceExternalIDConflict) || errors.Is(err, store.ErrInvalidControlPlaneInput) {
			writeKnowledgeSpaceError(c, err)
			return
		}
		if errors.Is(err, store.ErrDuplicateDocumentID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "duplicate_document_id"})
			return
		}
		if errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "embedding_dimension_mismatch"})
			return
		}
		if errors.Is(err, store.ErrTenantConflict) {
			c.JSON(http.StatusConflict, gin.H{"error": "document_id_conflict"})
			return
		}
		if errors.Is(err, ingest.ErrPayloadLimitExceeded) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "payload_too_large"})
			return
		}
		h.logger.Error("upsert_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "upserted", "count": len(ids), "ids": ids})
}

func (h *Handler) handleUploadDocument(c *gin.Context) {
	queryScopes, queryScopesOK := parseOptionalDataScopesQuery(c)
	if !queryScopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}

	ingestCfg := h.cfg.Ingest.WithDefaults()
	maxBody := ingestCfg.MaxFileBytes + uploadMultipartOverhead
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBody)

	mr, err := c.Request.MultipartReader()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
		return
	}

	var (
		filename        string
		fileBytes       []byte
		hasFile         bool
		docID           string
		tenantID        string
		dataScope       string
		spaceID         string
		folderID        string
		sourceID        string
		externalID      string
		sourceURL       string
		explicitTitle   string
		sensitivity     string
		metadataRaw     string
		indexVersion    string
		chunkMaxRaw     string
		chunkOverlapRaw string
		formScopesRaw   []string
		formScopesSeen  bool
		partsCount      int
	)

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
			return
		}
		partsCount++
		if partsCount > maxUploadMultipartParts {
			_ = part.Close()
			c.JSON(http.StatusBadRequest, gin.H{"error": "too_many_form_parts"})
			return
		}
		fieldName := part.FormName()
		if fieldName == "file" {
			if hasFile {
				_ = part.Close()
				c.JSON(http.StatusBadRequest, gin.H{"error": "multiple_files_not_supported"})
				return
			}
			filename = strings.TrimSpace(part.FileName())
			raw, readErr := io.ReadAll(io.LimitReader(part, ingestCfg.MaxFileBytes+1))
			_ = part.Close()
			if readErr != nil {
				var maxErr *http.MaxBytesError
				if errors.As(readErr, &maxErr) {
					c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
					return
				}
				c.JSON(http.StatusBadRequest, gin.H{"error": "file_read_failed"})
				return
			}
			if int64(len(raw)) > ingestCfg.MaxFileBytes {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
				return
			}
			fileBytes = raw
			hasFile = true
			continue
		}

		valBytes, readErr := io.ReadAll(io.LimitReader(part, maxUploadFieldBytes+1))
		_ = part.Close()
		if readErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(readErr, &maxErr) {
				c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
				return
			}
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_multipart"})
			return
		}
		if int64(len(valBytes)) > maxUploadFieldBytes {
			c.JSON(http.StatusBadRequest, gin.H{"error": "form_field_too_large"})
			return
		}
		val := strings.TrimSpace(string(valBytes))
		switch fieldName {
		case "id":
			docID = val
		case "tenant_id":
			tenantID = val
		case "data_scope":
			dataScope = val
		case "space_id":
			spaceID = val
		case "folder_id":
			folderID = val
		case "source_id":
			sourceID = val
		case "external_id":
			externalID = val
		case "source_url":
			sourceURL = val
		case "title":
			explicitTitle = val
		case "sensitivity":
			sensitivity = val
		case "metadata":
			metadataRaw = val
		case "index_version":
			indexVersion = val
		case "chunk_max_chars":
			chunkMaxRaw = val
		case "chunk_overlap_chars":
			chunkOverlapRaw = val
		case "allowed_data_scopes":
			formScopesSeen = true
			formScopesRaw = append(formScopesRaw, val)
		}
	}

	if !hasFile || filename == "" || len(fileBytes) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file_required"})
		return
	}
	if tenantID == "" || dataScope == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_and_data_scope_required"})
		return
	}

	var formScopes []string
	if formScopesSeen {
		parsedScopes, ok := parseFormAllowedScopes(formScopesRaw)
		if !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
			return
		}
		formScopes = parsedScopes
	}
	allowedScopes, scopesValid := intersectOptionalScopes(queryScopes, formScopes)
	if !scopesValid || (allowedScopes != nil && !containsScope(allowedScopes, dataScope)) {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}

	if sensitivity == "" {
		sensitivity = "internal"
	}
	if _, ok := allowedSensitivities[sensitivity]; !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_sensitivity"})
		return
	}
	if indexVersion == "" {
		indexVersion = h.cfg.IndexVersion
	}

	metaJSON := "{}"
	if metadataRaw != "" {
		var generic map[string]any
		if err := json.Unmarshal([]byte(metadataRaw), &generic); err != nil || generic == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_metadata"})
			return
		}
		metaStrings := make(map[string]string, len(generic))
		for k, v := range generic {
			if v == nil {
				continue
			}
			metaStrings[k] = fmt.Sprint(v)
		}
		encoded, err := json.Marshal(metaStrings)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_metadata"})
			return
		}
		metaJSON = string(encoded)
	}

	chunkMaxChars := ingestCfg.ChunkMaxChars
	chunkOverlapChars := ingestCfg.ChunkOverlapChars
	explicitOverlap := false
	if h.cpStore != nil {
		pol, polErr := h.cpStore.GetTenantPolicy(c.Request.Context(), tenantID)
		if polErr != nil {
			h.logger.Warn("upload_tenant_policy_lookup_failed", "tenant_id", tenantID, "error", polErr.Error())
		} else if pol != nil {
			if pol.ChunkMaxChars != nil {
				chunkMaxChars = *pol.ChunkMaxChars
			}
			if pol.ChunkOverlapChars != nil {
				chunkOverlapChars = *pol.ChunkOverlapChars
				explicitOverlap = true
			}
		}
	}
	if chunkMaxRaw != "" {
		parsedMax, err := strconv.Atoi(chunkMaxRaw)
		if err != nil || parsedMax < 100 || parsedMax > 4000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_chunk_max_chars"})
			return
		}
		chunkMaxChars = parsedMax
	}
	if chunkOverlapRaw != "" {
		parsedOverlap, err := strconv.Atoi(chunkOverlapRaw)
		if err != nil || parsedOverlap < 0 || parsedOverlap > 1000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_chunk_overlap_chars"})
			return
		}
		chunkOverlapChars = parsedOverlap
		explicitOverlap = true
	}
	if chunkOverlapChars >= chunkMaxChars {
		if explicitOverlap {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_chunk_overlap_chars"})
			return
		}
		chunkOverlapChars = chunkMaxChars - 1
	}

	limits := ingest.Limits{
		MaxFileBytes:            ingestCfg.MaxFileBytes,
		MaxZipExpandRatio:       ingestCfg.MaxZipExpandRatio,
		MaxZipUncompressedBytes: ingestCfg.MaxZipUncompressedBytes,
		MaxPages:                ingestCfg.MaxPages,
		MaxChunks:               ingestCfg.MaxChunks,
		ParseTimeout:            ingestCfg.ParseTimeout,
		ChunkMaxChars:           chunkMaxChars,
		ChunkOverlapChars:       chunkOverlapChars,
	}
	parser := ingest.NewParser(limits)
	parsed, err := parser.ParseContext(c.Request.Context(), filename, fileBytes)
	if err != nil {
		switch {
		case errors.Is(err, ingest.ErrOCRNotSupported):
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "ocr_not_supported"})
		case errors.Is(err, ingest.ErrPayloadLimitExceeded):
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
		case errors.Is(err, ingest.ErrParseTimeout) || errors.Is(err, context.DeadlineExceeded):
			c.JSON(http.StatusGatewayTimeout, gin.H{"error": "parse_timeout"})
		case errors.Is(err, ingest.ErrUnsupportedFormat):
			c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported_format"})
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "malformed_document"})
		}
		return
	}

	title := explicitTitle
	if title == "" {
		title = strings.TrimSpace(parsed.Title)
	}
	if title == "" {
		base := filepath.Base(filename)
		title = strings.TrimSpace(strings.TrimSuffix(base, filepath.Ext(base)))
	}
	if title == "" {
		title = "untitled"
	}

	contentHash := ingest.ComputeContentHash(title, parsed.RawContent)
	if docID == "" {
		sum := sha256.Sum256([]byte(tenantID + "\x00" + filepath.Base(filename) + "\x00" + contentHash))
		docID = "doc-" + hex.EncodeToString(sum[:12])
	}

	chunks, err := ingest.ChunkSections(parsed.Sections, limits.ChunkMaxChars, limits.ChunkOverlapChars, limits.MaxChunks)
	if err != nil {
		if errors.Is(err, ingest.ErrPayloadLimitExceeded) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file_too_large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "chunking_failed"})
		return
	}
	if len(chunks) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "malformed_document"})
		return
	}

	storeChunks := make([]store.UpsertChunk, 0, len(chunks))
	chunkTexts := make([]string, 0, len(chunks))
	for _, ch := range chunks {
		tokenized := tokenizer.TokenizeForIndex(title + " " + ch.HeadingPath + " " + ch.Content)
		storeChunks = append(storeChunks, store.UpsertChunk{
			ChunkIndex:    ch.ChunkIndex,
			HeadingPath:   ch.HeadingPath,
			Content:       ch.Content,
			TokenizedText: tokenized,
		})
		chunkTexts = append(chunkTexts, title+"\n"+ch.HeadingPath+"\n"+ch.Content)
	}

	shouldEmbed := h.embedder != nil && h.embedder.Enabled()
	if shouldEmbed {
		if checker, ok := h.store.(store.ContentHashChecker); ok {
			existingHash, existingStatus, found, checkErr := checker.GetDocumentContentHash(
				c.Request.Context(), docID, tenantID, dataScope, allowedScopes,
			)
			if checkErr == nil && found && existingHash == contentHash && existingStatus == "ready" {
				shouldEmbed = false
			}
		}
	}
	if shouldEmbed {
		if err := c.Request.Context().Err(); err != nil {
			c.JSON(http.StatusRequestTimeout, gin.H{"error": "request_cancelled"})
			return
		}
		expectedDims := h.expectedEmbeddingDims()
		const embedBatchSize = 64
		for start := 0; start < len(chunkTexts); start += embedBatchSize {
			if err := c.Request.Context().Err(); err != nil {
				c.JSON(http.StatusRequestTimeout, gin.H{"error": "request_cancelled"})
				return
			}
			end := min(start+embedBatchSize, len(chunkTexts))
			vectors, embedErr := h.embedder.EmbedBatch(c.Request.Context(), chunkTexts[start:end])
			if embedErr != nil {
				h.metrics.IncEmbeddingFallback()
				h.logger.Warn("upload_chunk_embedding_skipped", "count", end-start, "error", embedErr.Error())
				break
			}
			if len(vectors) != end-start {
				h.metrics.IncEmbeddingFallback()
				h.logger.Warn("upload_chunk_embedding_count_mismatch", "expected", end-start, "got", len(vectors))
				break
			}
			for i, vec := range vectors {
				if vec == "" {
					continue
				}
				if dimErr := store.ValidateVectorDims(vec, expectedDims); dimErr != nil {
					h.metrics.IncEmbeddingFallback()
					h.logger.Warn("upload_chunk_embedding_dim_mismatch", "error", dimErr.Error())
					continue
				}
				v := vec
				storeChunks[start+i].VectorLiteral = &v
			}
		}
	}

	var parentVector *string
	for i := range storeChunks {
		if storeChunks[i].VectorLiteral != nil {
			v := *storeChunks[i].VectorLiteral
			parentVector = &v
			break
		}
	}

	var folderIDPtr, sourceIDPtr, externalIDPtr, sourceURLPtr *string
	if folderID != "" {
		folderIDPtr = &folderID
	}
	if sourceID != "" {
		sourceIDPtr = &sourceID
	}
	if externalID != "" {
		externalIDPtr = &externalID
	}
	if sourceURL != "" {
		if _, err := store.ValidateSourceURL(&sourceURL); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_source_url"})
			return
		}
		sourceURLPtr = &sourceURL
	}
	res, err := h.store.UpsertDocumentWithChunks(
		c.Request.Context(),
		store.DocumentUploadInput{
			ID:            docID,
			TenantID:      tenantID,
			DataScope:     dataScope,
			SpaceID:       spaceID,
			FolderID:      folderIDPtr,
			SourceID:      sourceIDPtr,
			ExternalID:    externalIDPtr,
			SourceURL:     sourceURLPtr,
			Title:         title,
			Content:       parsed.RawContent,
			Sensitivity:   sensitivity,
			MetadataJSON:  metaJSON,
			IndexVersion:  indexVersion,
			ContentHash:   contentHash,
			SourceFormat:  parsed.SourceFormat,
			VectorLiteral: parentVector,
		},
		storeChunks,
		allowedScopes,
	)
	if err != nil {
		if errors.Is(err, store.ErrSpaceNotFound) || errors.Is(err, store.ErrFolderNotFound) ||
			errors.Is(err, store.ErrSourceExternalIDConflict) || errors.Is(err, store.ErrInvalidControlPlaneInput) {
			writeKnowledgeSpaceError(c, err)
			return
		}
		if errors.Is(err, store.ErrTenantConflict) {
			c.JSON(http.StatusConflict, gin.H{"error": "document_id_conflict"})
			return
		}
		if errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "embedding_dimension_mismatch"})
			return
		}
		h.logger.Error("upload_upsert_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, res)
}

func parseFormAllowedScopes(rawValues []string) ([]string, bool) {
	var parsed []string
	for _, raw := range rawValues {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			var arr []string
			if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
				return nil, false
			}
			parsed = append(parsed, cleanNonEmpty(arr)...)
			continue
		}
		for _, part := range strings.Split(trimmed, ",") {
			if s := strings.TrimSpace(part); s != "" {
				parsed = append(parsed, s)
			}
		}
	}
	cleaned := dedupeStrings(parsed)
	if len(cleaned) == 0 {
		return nil, false
	}
	return cleaned, true
}

func (h *Handler) handleDeleteDocument(c *gin.Context) {
	docID := strings.TrimSpace(c.Param("id"))
	if docID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_document_id"})
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	if err := h.store.Delete(c.Request.Context(), docID, tenantID, allowedScopes); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		h.logger.Error("delete_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deleted", "id": docID, "tenant_id": tenantID})
}

func (h *Handler) handleListDocuments(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	dataScope := strings.TrimSpace(c.Query("data_scope"))
	if dataScope != "" && allowedScopes != nil && !containsScope(allowedScopes, dataScope) {
		c.JSON(http.StatusForbidden, gin.H{"error": "data_scope_forbidden"})
		return
	}
	sensitivity := strings.TrimSpace(c.Query("sensitivity"))
	if sensitivity != "" {
		if _, ok := allowedSensitivities[sensitivity]; !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_sensitivity"})
			return
		}
	}
	keyword := strings.TrimSpace(c.Query("q"))
	if len(keyword) > 256 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "query_too_long"})
		return
	}
	limit := 20
	if rawLimit := strings.TrimSpace(c.Query("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 || parsed > maxPageSize {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_limit"})
			return
		}
		limit = parsed
	}
	var cursorTS *time.Time
	var cursorID string
	if rawCursor := strings.TrimSpace(c.Query("cursor")); rawCursor != "" {
		ts, id, err := store.DecodeTimeIDCursor(rawCursor)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_cursor"})
			return
		}
		cursorTS = &ts
		cursorID = id
	}
	var offsetPtr *int
	if rawOffset := strings.TrimSpace(c.Query("offset")); rawOffset != "" {
		if cursorTS != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cursor_and_offset_conflict"})
			return
		}
		parsed, err := strconv.Atoi(rawOffset)
		if err != nil || parsed < 0 || parsed > maxListOffset {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_offset"})
			return
		}
		offsetPtr = &parsed
	}

	spaceID := strings.TrimSpace(c.Query("space_id"))
	folderID := strings.TrimSpace(c.Query("folder_id"))
	includeSubfolders := strings.EqualFold(strings.TrimSpace(c.Query("include_subfolders")), "true")
	sourceID := strings.TrimSpace(c.Query("source_id"))
	page, err := h.store.ListDocuments(c.Request.Context(), store.DocumentListParams{
		TenantID:          tenantID,
		AllowedScopes:     allowedScopes,
		DataScope:         dataScope,
		SpaceID:           spaceID,
		FolderID:          folderID,
		IncludeSubfolders: includeSubfolders,
		SourceID:          sourceID,
		Sensitivity:       sensitivity,
		Keyword:           keyword,
		CursorUpdatedAt:   cursorTS,
		CursorID:          cursorID,
		Offset:            offsetPtr,
		Limit:             limit,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"error": "query_timeout"})
			return
		}
		h.logger.Error("list_documents_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, page)
}

func (h *Handler) handleGetDocument(c *gin.Context) {
	docID := strings.TrimSpace(c.Param("id"))
	if docID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_document_id"})
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	doc, err := h.store.GetDocument(c.Request.Context(), docID, tenantID, allowedScopes)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		h.logger.Error("get_document_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, doc)
}

func (h *Handler) handleListDocumentChunks(c *gin.Context) {
	docID := strings.TrimSpace(c.Param("id"))
	if docID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_document_id"})
		return
	}
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	limit := 20
	if rawLimit := strings.TrimSpace(c.Query("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 100 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_limit"})
			return
		}
		limit = parsed
	}
	offset := 0
	if rawOffset := strings.TrimSpace(c.Query("offset")); rawOffset != "" {
		parsed, err := strconv.Atoi(rawOffset)
		if err != nil || parsed < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_offset"})
			return
		}
		offset = parsed
	}
	page, err := h.store.ListDocumentChunks(c.Request.Context(), docID, tenantID, allowedScopes, limit, offset)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
			return
		}
		h.logger.Error("list_document_chunks_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, page)
}

func (h *Handler) handleDocumentStats(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Query("tenant_id"))
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	allowedScopes, scopesOK := parseOptionalDataScopesQuery(c)
	if !scopesOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_data_scopes"})
		return
	}
	stats, err := h.store.DocumentStats(c.Request.Context(), tenantID, allowedScopes)
	if err != nil {
		h.logger.Error("document_stats_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database_unavailable"})
		return
	}
	c.JSON(http.StatusOK, stats)
}

func (h *Handler) handleListAuditEvents(c *gin.Context) {
	now := time.Now().UTC()
	toTS := now
	if rawTo := strings.TrimSpace(c.Query("to")); rawTo != "" {
		parsed, err := time.Parse(time.RFC3339, rawTo)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_to_timestamp"})
			return
		}
		toTS = parsed.UTC()
	}
	fromTS := toTS.Add(-defaultAuditWinDays * 24 * time.Hour)
	if rawFrom := strings.TrimSpace(c.Query("from")); rawFrom != "" {
		parsed, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_from_timestamp"})
			return
		}
		fromTS = parsed.UTC()
	}
	if fromTS.After(toTS) || toTS.Sub(fromTS) > maxAuditWindowDays*24*time.Hour {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_time_window"})
		return
	}

	kind := strings.TrimSpace(c.Query("kind"))
	if kind != "" {
		if _, ok := allowedAuditKinds[kind]; !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_audit_kind"})
			return
		}
	}
	outcome := strings.TrimSpace(c.Query("outcome"))
	if outcome != "" {
		if _, ok := allowedAuditOutcomes[outcome]; !ok {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_audit_outcome"})
			return
		}
	}
	limit := 50
	if rawLimit := strings.TrimSpace(c.Query("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 || parsed > maxPageSize {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_limit"})
			return
		}
		limit = parsed
	}
	var cursorTS *time.Time
	var cursorEventID string
	if rawCursor := strings.TrimSpace(c.Query("cursor")); rawCursor != "" {
		ts, id, err := store.DecodeTimeIDCursor(rawCursor)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_cursor"})
			return
		}
		cursorTS = &ts
		cursorEventID = id
	}
	var offsetPtr *int
	if rawOffset := strings.TrimSpace(c.Query("offset")); rawOffset != "" {
		if cursorTS != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cursor_and_offset_conflict"})
			return
		}
		parsed, err := strconv.Atoi(rawOffset)
		if err != nil || parsed < 0 || parsed > maxListOffset {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_offset"})
			return
		}
		offsetPtr = &parsed
	}

	page, err := h.auditStore.ListAuditEvents(c.Request.Context(), store.AuditListParams{
		From:              fromTS,
		To:                toTS,
		TenantFingerprint: strings.TrimSpace(c.Query("tenant_fingerprint")),
		RequestID:         strings.TrimSpace(c.Query("request_id")),
		TraceID:           strings.TrimSpace(c.Query("trace_id")),
		Kind:              kind,
		Outcome:           outcome,
		CursorCreatedAt:   cursorTS,
		CursorEventID:     cursorEventID,
		Offset:            offsetPtr,
		Limit:             limit,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"error": "audit_query_timeout"})
			return
		}
		h.logger.Error("list_audit_events_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit_store_unavailable"})
		return
	}
	c.JSON(http.StatusOK, page)
}

func (h *Handler) handleInternalAudit(c *gin.Context) {
	limit := h.cfg.MaxBodyBytes
	if limit <= 0 || limit > maxAuditBodyBytes {
		limit = maxAuditBodyBytes
	}
	raw, ok := h.readBoundedBodyWithLimit(c, limit)
	if !ok {
		return
	}
	var rec store.AuditEventRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_audit_event"})
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_audit_event"})
		return
	}
	if err := store.ValidateAuditEventRecord(rec); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_audit_event"})
		return
	}
	if err := h.auditStore.InsertAuditEvent(c.Request.Context(), rec); err != nil {
		h.logger.Error("audit_insert_failed", "error", err.Error())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit_store_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "recorded", "event_id": rec.EventID})
}

func (h *Handler) readBoundedBody(c *gin.Context) ([]byte, bool) {
	return h.readBoundedBodyWithLimit(c, h.cfg.MaxBodyBytes)
}

func (h *Handler) readBoundedBodyWithLimit(c *gin.Context, maxBytes int64) ([]byte, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "payload_too_large"})
			return nil, false
		}
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			c.JSON(http.StatusRequestTimeout, gin.H{"error": "request_timeout"})
			return nil, false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "body_read_failed"})
		return nil, false
	}
	return raw, true
}

func (h *Handler) expectedEmbeddingDims() int {
	if h.cfg.Vector.EmbeddingDims > 0 {
		return h.cfg.Vector.EmbeddingDims
	}
	return config.DefaultEmbeddingDims
}

func (h *Handler) validateDocument(in documentInput) (store.UpsertDocument, error) {
	id := strings.TrimSpace(in.ID)
	tenantID := strings.TrimSpace(in.TenantID)
	dataScope := strings.TrimSpace(in.DataScope)
	spaceID := strings.TrimSpace(in.SpaceID)
	title := strings.TrimSpace(in.Title)
	content := strings.TrimSpace(in.Content)
	hasSourceExternal := in.SourceID != nil && in.ExternalID != nil &&
		strings.TrimSpace(*in.SourceID) != "" && strings.TrimSpace(*in.ExternalID) != ""
	if (id == "" && !hasSourceExternal) || tenantID == "" || dataScope == "" || title == "" || content == "" {
		return store.UpsertDocument{}, errors.New("id, tenant_id, data_scope, title, and content are required")
	}
	cleanSourceURL, err := store.ValidateSourceURL(in.SourceURL)
	if err != nil {
		return store.UpsertDocument{}, err
	}
	var cleanFolderID *string
	if in.FolderID != nil && strings.TrimSpace(*in.FolderID) != "" {
		v := strings.TrimSpace(*in.FolderID)
		cleanFolderID = &v
	}
	var cleanSourceID, cleanExternalID *string
	if in.SourceID != nil && strings.TrimSpace(*in.SourceID) != "" {
		v := strings.TrimSpace(*in.SourceID)
		cleanSourceID = &v
	}
	if in.ExternalID != nil && strings.TrimSpace(*in.ExternalID) != "" {
		v := strings.TrimSpace(*in.ExternalID)
		cleanExternalID = &v
	}
	sensitivity := strings.TrimSpace(in.Sensitivity)
	if sensitivity == "" {
		sensitivity = "internal"
	}
	if _, ok := allowedSensitivities[sensitivity]; !ok {
		return store.UpsertDocument{}, errors.New("sensitivity must be public, internal, confidential, or restricted")
	}
	indexVersion := strings.TrimSpace(in.IndexVersion)
	if indexVersion == "" {
		indexVersion = h.cfg.IndexVersion
	}

	metaStrings := make(map[string]string, len(in.Metadata))
	for k, v := range in.Metadata {
		if v == nil {
			continue
		}
		metaStrings[k] = fmt.Sprint(v)
	}
	metaJSON, err := json.Marshal(metaStrings)
	if err != nil {
		return store.UpsertDocument{}, errors.New("metadata encoding failed")
	}

	var vectorPtr *string
	if len(in.Embedding) > 0 {
		formatted, err := embedding.FormatVector(in.Embedding)
		if err != nil {
			return store.UpsertDocument{}, err
		}
		if err := store.ValidateVectorDims(formatted, h.expectedEmbeddingDims()); err != nil {
			return store.UpsertDocument{}, err
		}
		vectorPtr = &formatted
	}

	return store.UpsertDocument{
		ID:            id,
		TenantID:      tenantID,
		DataScope:     dataScope,
		SpaceID:       spaceID,
		FolderID:      cleanFolderID,
		SourceID:      cleanSourceID,
		ExternalID:    cleanExternalID,
		SourceURL:     cleanSourceURL,
		Title:         title,
		Content:       content,
		Sensitivity:   sensitivity,
		MetadataJSON:  string(metaJSON),
		IndexVersion:  indexVersion,
		VectorLiteral: vectorPtr,
	}, nil
}

func parseDocumentBatch(raw []byte) ([]documentInput, []string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("invalid_json")
	}
	if trimmed[0] == '[' {
		var list []documentInput
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, nil, errors.New("invalid_json")
		}
		return list, nil, nil
	}
	var envelope struct {
		Documents         json.RawMessage `json:"documents"`
		AllowedDataScopes json.RawMessage `json:"allowed_data_scopes"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, nil, errors.New("invalid_json")
	}
	var allowedScopes []string
	if len(envelope.AllowedDataScopes) > 0 {
		var parsed []string
		if err := json.Unmarshal(envelope.AllowedDataScopes, &parsed); err != nil {
			return nil, nil, errors.New("invalid_data_scopes")
		}
		cleaned := cleanNonEmpty(parsed)
		if len(cleaned) == 0 {
			return nil, nil, errors.New("invalid_data_scopes")
		}
		allowedScopes = dedupeStrings(cleaned)
	}
	if len(envelope.Documents) > 0 {
		var list []documentInput
		if err := json.Unmarshal(envelope.Documents, &list); err != nil {
			return nil, nil, errors.New("documents must be a JSON array")
		}
		return list, allowedScopes, nil
	}
	var single documentInput
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, nil, errors.New("invalid_json")
	}
	return []documentInput{single}, allowedScopes, nil
}

// ParsePageOffset parses a pagination token of the form `offset:<non-negative-int>`.
func ParsePageOffset(token *string) (int, bool) {
	if token == nil || *token == "" {
		return 0, true
	}
	raw, ok := strings.CutPrefix(*token, "offset:")
	if !ok || raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func cleanNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func dedupeStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func containsScope(scopes []string, target string) bool {
	for _, s := range scopes {
		if s == target {
			return true
		}
	}
	return false
}

// parseOptionalDataScopesQuery parses optional `?data_scopes=a,b` (or repeated `data_scopes`) params.
// Absence returns (nil, true) for backward-compatible direct admin callers; presence with empty values fails closed.
func parseOptionalDataScopesQuery(c *gin.Context) ([]string, bool) {
	values, present := c.Request.URL.Query()["data_scopes"]
	if !present {
		return nil, true
	}
	var parsed []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				parsed = append(parsed, trimmed)
			}
		}
	}
	cleaned := dedupeStrings(parsed)
	if len(cleaned) == 0 {
		return nil, false
	}
	return cleaned, true
}

func intersectOptionalScopes(a, b []string) ([]string, bool) {
	if a == nil {
		return b, true
	}
	if b == nil {
		return a, true
	}
	setB := make(map[string]struct{}, len(b))
	for _, s := range b {
		setB[s] = struct{}{}
	}
	out := make([]string, 0, len(a))
	for _, s := range a {
		if _, ok := setB[s]; ok {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}
