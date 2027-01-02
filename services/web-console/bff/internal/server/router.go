package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"aginix/web-console/internal/auth"
	"aginix/web-console/internal/config"
	"aginix/web-console/internal/metrics"
	"aginix/web-console/internal/proxy"
	"aginix/web-console/internal/telemetry"
)

const (
	oauthBindingCookieName  = "aginix_oauth_binding"
	oidcBindingCookieName   = "aginix_oidc_binding"
	nextRedirectCookieName  = "aginix_console_next"
	tenantSelectCookieName  = "aginix_console_tenant_select"
	csrfHeaderName          = "X-CSRF-Token"
	fallbackDevSessionTTL   = time.Hour
	maxDevSessionBodyBytes  = 32 * 1024
	nextCookieMaxAgeSeconds = 300
)

// RouterController owns the Gin engine and runtime draining toggle.
type RouterController struct {
	Engine  *gin.Engine
	handler *Handler
}

// SetDraining flips readiness to 503 during graceful shutdown pre-drain window.
func (rc *RouterController) SetDraining(draining bool) {
	if rc != nil && rc.handler != nil {
		rc.handler.draining.Store(draining)
	}
}

// SetTelemetry attaches an initialized OpenTelemetry runtime to the BFF router.
func (rc *RouterController) SetTelemetry(rt *telemetry.Runtime) {
	if rc != nil && rc.handler != nil {
		rc.handler.telemetry = rt
	}
}

// Metrics returns the BFF Prometheus metrics collector for wiring telemetry observers.
func (rc *RouterController) Metrics() *metrics.BFFMetrics {
	if rc != nil && rc.handler != nil {
		return rc.handler.bffMetrics
	}
	return nil
}

// Shutdown flushes pending telemetry spans cleanly.
func (rc *RouterController) Shutdown(ctx context.Context) error {
	if rc != nil && rc.handler != nil && rc.handler.telemetry != nil {
		return rc.handler.telemetry.Shutdown(ctx)
	}
	return nil
}

// Handler bundles BFF dependencies and bounded runtime state.
type Handler struct {
	cfg                config.Config
	aginix             proxy.AginixClient
	gateway            proxy.GatewayClient
	prometheus         metrics.PrometheusClient
	telemetry          *telemetry.Runtime
	protector          *auth.SessionCookieProtector
	selectionProtector *auth.SessionCookieProtector
	logger             *slog.Logger
	webFS              fs.FS
	semaphore          chan struct{}
	draining           atomic.Bool
	bffMetrics         *metrics.BFFMetrics
	nowFunc            func() time.Time
	originAllow        map[string]struct{}
}

// NewRouterController builds the hardened Web Console BFF Gin router.
func NewRouterController(
	cfg config.Config,
	aginix proxy.AginixClient,
	logger *slog.Logger,
	webFS fs.FS,
) (*RouterController, error) {
	return NewRouterControllerWithGateway(cfg, aginix, nil, logger, webFS)
}

// NewRouterControllerWithGateway builds the Web Console BFF router with an optional search-gateway client.
func NewRouterControllerWithGateway(
	cfg config.Config,
	aginix proxy.AginixClient,
	gateway proxy.GatewayClient,
	logger *slog.Logger,
	webFS fs.FS,
) (*RouterController, error) {
	return NewRouterControllerWithUpstreams(cfg, aginix, gateway, nil, logger, webFS)
}

// NewRouterControllerWithUpstreams builds the Web Console BFF router with optional gateway and Prometheus clients.
func NewRouterControllerWithUpstreams(
	cfg config.Config,
	aginix proxy.AginixClient,
	gateway proxy.GatewayClient,
	prometheus metrics.PrometheusClient,
	logger *slog.Logger,
	webFS fs.FS,
) (*RouterController, error) {
	gin.SetMode(gin.ReleaseMode)
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	protector, err := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		return nil, err
	}
	selectionProtector, err := auth.NewSessionCookieProtector(tenantSelectCookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		return nil, err
	}
	if webFS == nil {
		webFS = embeddedWebFS()
	}
	capLimit := cfg.Server.MaxConnections
	if capLimit <= 0 {
		capLimit = 1
	}
	originAllow := make(map[string]struct{}, len(cfg.Auth.AllowedOrigins))
	for _, origin := range cfg.Auth.AllowedOrigins {
		originAllow[origin] = struct{}{}
	}

	h := &Handler{
		cfg:                cfg,
		aginix:             aginix,
		gateway:            gateway,
		prometheus:         prometheus,
		protector:          protector,
		selectionProtector: selectionProtector,
		logger:             logger,
		webFS:              webFS,
		semaphore:          make(chan struct{}, capLimit),
		bffMetrics:         metrics.NewBFFMetrics(),
		nowFunc:            time.Now,
		originAllow:        originAllow,
	}

	engine := gin.New()
	engine.Use(h.securityHeadersMiddleware())
	engine.Use(h.accessLogMiddleware())
	engine.Use(gin.CustomRecovery(func(c *gin.Context, _ any) {
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
	}))

	// Operational probes and metrics bypass business concurrency and auth/CSRF.
	engine.GET("/healthz", h.handleHealthz)
	engine.GET("/readyz", h.handleReadyz)
	engine.GET("/metrics", h.handleMetrics)

	// Shared-domain OAuth routes (preserving aginix_oauth_binding Path=/auth/github/callback).
	oauthGroup := engine.Group("/auth/github")
	oauthGroup.Use(h.concurrencyMiddleware())
	oauthGroup.GET("/start", h.handleOAuthStart)
	oauthGroup.GET("/callback", h.handleOAuthCallback)

	// Shared-domain OIDC SSO routes (preserving aginix_oidc_binding Path=/auth/oidc/:provider/callback).
	oidcGroup := engine.Group("/auth/oidc")
	oidcGroup.Use(h.concurrencyMiddleware())
	oidcGroup.GET("/:provider/start", h.handleOidcStart)
	oidcGroup.GET("/:provider/callback", h.handleOidcCallback)

	// Console BFF API routes.
	apiGroup := engine.Group("/api")
	apiGroup.Use(h.concurrencyMiddleware())
	apiGroup.Use(h.csrfMiddleware())
	apiGroup.GET("/auth/config", h.handleAuthConfig)
	apiGroup.GET("/auth/me", h.handleAuthMe)
	apiGroup.GET("/auth/tenant-selection", h.handleGetTenantSelection)
	apiGroup.POST("/auth/select-tenant", h.handleSelectTenant)
	apiGroup.POST("/auth/switch-tenant", h.handleSwitchTenant)
	apiGroup.POST("/auth/dev-session", h.handleDevSessionLogin)
	apiGroup.POST("/auth/logout", h.handleLogout)
	apiGroup.POST("/search", h.handleSearch)
	apiGroup.POST("/search/stream", h.handleSearchStream)
	apiGroup.GET("/kb/documents", h.handleKBListDocuments)
	apiGroup.GET("/kb/documents/:id", h.handleKBGetDocument)
	apiGroup.GET("/kb/documents/:id/chunks", h.handleKBListDocumentChunks)
	apiGroup.POST("/kb/documents", h.handleKBUpsertDocuments)
	apiGroup.POST("/kb/upload", h.handleKBUploadDocument)
	apiGroup.DELETE("/kb/documents/:id", h.handleKBDeleteDocument)
	apiGroup.GET("/kb/stats", h.handleKBStats)
	apiGroup.GET("/audit/events", h.handleAuditEvents)
	apiGroup.GET("/quota/status", h.handleQuotaStatus)
	apiGroup.GET("/quota/usage", h.handleQuotaUsage)
	apiGroup.GET("/ops/overview", h.handleOpsOverview)
	apiGroup.GET("/ops/config", h.handleOpsConfig)
	apiGroup.GET("/ops/revoke-dead-letters", h.handleOpsListRevokeDeadLetters)
	apiGroup.POST("/ops/revoke-dead-letters/:record_id/replay", h.handleOpsReplayRevokeDeadLetter)
	apiGroup.DELETE("/ops/revoke-dead-letters/:record_id", h.handleOpsPurgeRevokeDeadLetter)
	apiGroup.POST("/eval/fingerprints", h.handleEvalFingerprints)
	apiGroup.POST("/eval/compare", h.handleEvalCompare)
	apiGroup.GET("/eval/datasets", h.handleListEvalDatasets)
	apiGroup.PUT("/eval/datasets/:dataset_id", h.handleUpsertEvalDataset)
	apiGroup.DELETE("/eval/datasets/:dataset_id", h.handleDeleteEvalDataset)
	apiGroup.GET("/eval/runs", h.handleListEvalRuns)
	apiGroup.GET("/eval/runs/:run_id", h.handleGetEvalRun)
	apiGroup.POST("/eval/runs", h.handleCreateEvalRun)
	apiGroup.DELETE("/eval/runs/:run_id", h.handleDeleteEvalRun)
	apiGroup.GET("/traces", h.handleListTraces)
	apiGroup.GET("/traces/:trace_id", h.handleGetTrace)

	// Control-plane tenant, policy, prompt-profile, model-probe, and embedding-job admin APIs.
	apiGroup.GET("/admin/tenants", h.handleAdminListTenants)
	apiGroup.POST("/admin/tenants", h.handleAdminUpsertTenant)
	apiGroup.PATCH("/admin/tenants/:tenant_id", h.handleAdminUpsertTenant)
	apiGroup.GET("/admin/org-mappings", h.handleAdminListOrgMappings)
	apiGroup.PUT("/admin/org-mappings", h.handleAdminReplaceOrgMappings)
	apiGroup.GET("/admin/policies/:tenant_id", h.handleAdminGetTenantPolicy)
	apiGroup.PUT("/admin/policies/:tenant_id", h.handleAdminUpsertTenantPolicy)
	apiGroup.GET("/admin/revisions", h.handleAdminListRevisions)
	apiGroup.GET("/admin/revisions/:revision", h.handleAdminGetRevision)
	apiGroup.POST("/admin/revisions/:revision/rollback", h.handleAdminRollbackRevision)
	apiGroup.POST("/admin/control-plane/sync", h.handleAdminControlPlaneSync)
	apiGroup.GET("/admin/models", h.handleAdminModels)
	apiGroup.GET("/admin/model-pricing", h.handleAdminListModelPricing)
	apiGroup.PUT("/admin/model-pricing", h.handleAdminUpsertModelPricing)
	apiGroup.GET("/admin/model-providers", h.handleAdminListDynamicModelProviders)
	apiGroup.PUT("/admin/model-providers/:provider_id", h.handleAdminUpsertDynamicModelProvider)
	apiGroup.DELETE("/admin/model-providers/:provider_id", h.handleAdminDeleteDynamicModelProvider)
	apiGroup.GET("/admin/oidc-providers", h.handleAdminListDynamicOidcProviders)
	apiGroup.PUT("/admin/oidc-providers/:provider_id", h.handleAdminUpsertDynamicOidcProvider)
	apiGroup.DELETE("/admin/oidc-providers/:provider_id", h.handleAdminDeleteDynamicOidcProvider)
	apiGroup.GET("/admin/observability", h.handleAdminGetObservability)
	apiGroup.PUT("/admin/observability", h.handleAdminUpsertObservability)
	apiGroup.POST("/admin/models/chat/:provider_id/probe", h.handleAdminChatModelProbe)
	apiGroup.POST("/admin/models/embedding/probe", h.handleAdminEmbeddingProbe)
	apiGroup.POST("/admin/reranker/probe", h.handleAdminRerankerProbe)
	apiGroup.GET("/admin/prompt-profiles", h.handleAdminListPromptProfiles)
	apiGroup.PUT("/admin/prompt-profiles/:profile_id", h.handleAdminUpsertPromptProfile)
	apiGroup.DELETE("/admin/prompt-profiles/:profile_id", h.handleAdminDeletePromptProfile)
	apiGroup.GET("/admin/embeddings/jobs", h.handleAdminListEmbeddingJobs)
	apiGroup.POST("/admin/embeddings/jobs", h.handleAdminCreateEmbeddingJob)
	apiGroup.POST("/admin/embeddings/jobs/:job_id/cancel", h.handleAdminCancelEmbeddingJob)
	apiGroup.GET("/admin/api-keys", h.handleAdminListAPIKeys)
	apiGroup.POST("/admin/api-keys", h.handleAdminCreateAPIKey)
	apiGroup.POST("/admin/api-keys/:key_id/rotate", h.handleAdminRotateAPIKey)
	apiGroup.POST("/admin/api-keys/:key_id/revoke", h.handleAdminRevokeAPIKey)

	// Versioned /api/v1 aliases for M1/M2/M3 contract compatibility.
	apiV1Group := engine.Group("/api/v1")
	apiV1Group.Use(h.concurrencyMiddleware())
	apiV1Group.Use(h.csrfMiddleware())
	apiV1Group.GET("/auth/config", h.handleAuthConfig)
	apiV1Group.POST("/search/stream", h.handleSearchStream)
	apiV1Group.POST("/kb/upload", h.handleKBUploadDocument)
	apiV1Group.GET("/quota/usage", h.handleQuotaUsage)
	apiV1Group.GET("/admin/model-pricing", h.handleAdminListModelPricing)
	apiV1Group.PUT("/admin/model-pricing", h.handleAdminUpsertModelPricing)
	apiV1Group.GET("/admin/api-keys", h.handleAdminListAPIKeys)
	apiV1Group.POST("/admin/api-keys", h.handleAdminCreateAPIKey)
	apiV1Group.POST("/admin/api-keys/:key_id/rotate", h.handleAdminRotateAPIKey)
	apiV1Group.POST("/admin/api-keys/:key_id/revoke", h.handleAdminRevokeAPIKey)

	// SPA static assets and client-side routing fallback.
	engine.NoRoute(h.handleSPA)

	return &RouterController{Engine: engine, handler: h}, nil
}

func (h *Handler) securityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header(
			"Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
		)
		c.Next()
	}
}

func (h *Handler) accessLogMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		reqID := resolveCorrelationID(c.GetHeader("X-Request-Id"), "req")
		ctx, invalidTP := telemetry.ExtractW3CContext(c.Request.Context(), c.Request.Header)
		routeGroup := classifySpanRoute(c.FullPath(), c.Request.URL.Path)
		var span trace.Span
		if h.telemetry != nil {
			ctx, span = h.telemetry.Tracer().Start(
				ctx,
				"web-console.http."+routeGroup,
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(
					attribute.String("http.method", c.Request.Method),
					attribute.String("http.route", routeGroup),
					attribute.String("aginix.request_id", reqID),
				),
			)
			if invalidTP {
				span.SetAttributes(attribute.Bool("aginix.invalid_traceparent", true))
			}
			defer func() {
				st := c.Writer.Status()
				span.SetAttributes(attribute.Int("http.status_code", st))
				if tfp, exists := c.Get("tenant_fp"); exists {
					if s, ok := tfp.(string); ok && s != "" {
						span.SetAttributes(attribute.String("aginix.tenant_fp", s))
					}
				}
				if st >= 400 {
					span.SetStatus(codes.Error, http.StatusText(st))
				}
				span.End()
			}()
		}
		c.Request = c.Request.WithContext(ctx)
		traceID := ""
		spanID := ""
		if sc := trace.SpanFromContext(ctx).SpanContext(); sc.IsValid() {
			traceID = sc.TraceID().String()
			spanID = sc.SpanID().String()
		}
		if traceID == "" {
			if rawTID := strings.ToLower(strings.TrimSpace(c.GetHeader("X-Trace-Id"))); telemetry.IsValidW3CHexID(rawTID, 32) {
				traceID = rawTID
			} else {
				traceID = telemetry.GenerateW3CTraceID()
			}
		}
		c.Set("request_id", reqID)
		c.Set("trace_id", traceID)
		c.Header("X-Request-Id", reqID)
		c.Header("X-Trace-Id", traceID)
		telemetry.InjectHeaders(ctx, c.Writer.Header())
		h.bffMetrics.IncRequest()

		c.Next()

		elapsed := time.Since(started)
		h.bffMetrics.ObserveHTTPRequestWithTrace(c.FullPath(), c.Request.URL.Path, c.Writer.Status(), elapsed, traceID)
		h.logger.Info(
			"http_request",
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"status", c.Writer.Status(),
			"latency_ms", elapsed.Milliseconds(),
			"request_id", reqID,
			"trace_id", traceID,
			"span_id", spanID,
		)
	}
}

func classifySpanRoute(fullPath, rawPath string) string {
	switch {
	case fullPath == "/healthz":
		return "healthz"
	case fullPath == "/readyz":
		return "readyz"
	case fullPath == "/metrics":
		return "metrics"
	case strings.HasPrefix(fullPath, "/api/auth/") || strings.HasPrefix(fullPath, "/api/v1/auth/") || strings.HasPrefix(fullPath, "/auth/"):
		return "auth"
	case strings.HasPrefix(fullPath, "/api/search") || strings.HasPrefix(fullPath, "/api/v1/search"):
		return "search"
	case strings.HasPrefix(fullPath, "/api/kb") || strings.HasPrefix(fullPath, "/api/v1/kb"):
		return "kb"
	case strings.HasPrefix(fullPath, "/api/audit"):
		return "audit"
	case strings.HasPrefix(fullPath, "/api/quota") || strings.HasPrefix(fullPath, "/api/v1/quota"):
		return "quota"
	case strings.HasPrefix(fullPath, "/api/ops"):
		return "ops"
	case strings.HasPrefix(fullPath, "/api/eval"):
		return "eval"
	case strings.HasPrefix(fullPath, "/api/admin") || strings.HasPrefix(fullPath, "/api/v1/admin"):
		return "admin"
	case strings.HasPrefix(fullPath, "/api/traces"):
		return "traces"
	case fullPath == "" && !strings.HasPrefix(rawPath, "/api/") && !strings.HasPrefix(rawPath, "/auth/"):
		return "spa"
	default:
		return "other"
	}
}

func (h *Handler) concurrencyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		select {
		case h.semaphore <- struct{}{}:
			h.bffMetrics.IncInFlight()
			defer func() {
				h.bffMetrics.DecInFlight()
				<-h.semaphore
			}()
			c.Next()
		default:
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service_busy"})
		}
	}
}

func (h *Handler) csrfMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}
		origin := strings.TrimSpace(c.GetHeader("Origin"))
		if origin == "" {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_origin_required"})
			return
		}
		if _, ok := h.originAllow[origin]; !ok {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_origin_forbidden"})
			return
		}
		if secFetch := strings.TrimSpace(c.GetHeader("Sec-Fetch-Site")); secFetch != "" &&
			secFetch != "same-origin" && secFetch != "none" {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_cross_site_forbidden"})
			return
		}
		cookieToken, err := c.Cookie(h.cfg.Auth.CSRFCookieName)
		headerToken := strings.TrimSpace(c.GetHeader(csrfHeaderName))
		if err != nil || cookieToken == "" || headerToken == "" ||
			subtle.ConstantTimeCompare([]byte(cookieToken), []byte(headerToken)) != 1 {
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "csrf_token_mismatch"})
			return
		}
		c.Next()
	}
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
	if h.aginix == nil || !h.aginix.Readyz(ctx) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "reason": "aginix_unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ready"})
}

func (h *Handler) handleMetrics(c *gin.Context) {
	h.bffMetrics.Handler().ServeHTTP(c.Writer, c.Request)
}

func (h *Handler) handleAuthConfig(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	h.ensureCSRFCookie(c)
	githubEnabled := true
	oidcProviders := []proxy.PublicOIDCProvider{}
	if h.aginix != nil {
		reqID, traceID := correlationIDs(c)
		ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
		defer cancel()
		if summary, status, err := h.aginix.AuthProviders(ctx, reqID, traceID); err == nil && status == http.StatusOK {
			githubEnabled = summary.GitHubEnabled
			if summary.OIDCProviders != nil {
				oidcProviders = summary.OIDCProviders
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"github_enabled":            githubEnabled,
		"github_oauth_enabled":      githubEnabled,
		"oidc_providers":            oidcProviders,
		"dev_session_login_enabled": h.cfg.Env == "local" && h.cfg.Auth.DevSessionLogin,
		"env":                       h.cfg.Env,
		"grafana_url":               h.cfg.Observability.GrafanaURL,
	})
}

func isValidOIDCProviderID(provider string) bool {
	if provider == "" || len(provider) > 64 || strings.EqualFold(provider, "github") {
		return false
	}
	for i := 0; i < len(provider); i++ {
		ch := provider[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func (h *Handler) handleOidcStart(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	provider := strings.TrimSpace(c.Param("provider"))
	if !isValidOIDCProviderID(provider) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_oidc_provider"})
		return
	}
	nextPath, ok := auth.ValidateNextPath(c.Query("next"))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_redirect_path"})
		return
	}
	reqID, traceID := correlationIDs(c)
	res, err := h.aginix.OidcStart(c.Request.Context(), provider, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "oidc_upstream_unavailable"})
		return
	}
	if res.Status == http.StatusNotFound {
		c.JSON(http.StatusNotFound, gin.H{"error": "oidc_provider_not_found"})
		return
	}
	if res.Status != http.StatusFound || res.Location == "" || res.BindingCookie == "" {
		c.JSON(http.StatusBadGateway, gin.H{"error": "oidc_start_failed"})
		return
	}

	callbackPath := "/auth/oidc/" + provider + "/callback"
	// Preserve aginix_oidc_binding with its original Path=/auth/oidc/:provider/callback.
	c.Writer.Header().Add("Set-Cookie", res.BindingCookie)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     nextRedirectCookieName,
		Value:    nextPath,
		Path:     callbackPath,
		MaxAge:   nextCookieMaxAgeSeconds,
		HttpOnly: true,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	c.Redirect(http.StatusFound, res.Location)
}

func (h *Handler) handleOidcCallback(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	provider := strings.TrimSpace(c.Param("provider"))
	if !isValidOIDCProviderID(provider) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_oidc_provider"})
		return
	}
	bindingCookie, err := c.Cookie(oidcBindingCookieName)
	if err != nil || strings.TrimSpace(bindingCookie) == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "oidc_binding_missing"})
		return
	}
	reqID, traceID := correlationIDs(c)
	res, err := h.aginix.OidcCallback(c.Request.Context(), provider, c.Request.URL.RawQuery, bindingCookie, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "oidc_upstream_unavailable"})
		return
	}
	callbackPath := "/auth/oidc/" + provider + "/callback"
	h.clearCookie(c, oidcBindingCookieName, callbackPath, true)
	rawNext, _ := c.Cookie(nextRedirectCookieName)
	h.clearCookie(c, nextRedirectCookieName, callbackPath, true)

	nextPath, ok := auth.ValidateNextPath(rawNext)
	if !ok {
		nextPath = "/search"
	}

	if res.Status == http.StatusOK &&
		res.StatusTag == "tenant_selection_required" &&
		res.SelectionToken != "" &&
		len(res.Tenants) >= 2 &&
		res.ExpiresInSecs > 0 {
		pending := sealedTenantSelectionPayload{
			SelectionToken: res.SelectionToken,
			Next:           nextPath,
			Protocol:       "oidc",
		}
		encoded, err := json.Marshal(pending)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "selection_seal_failed"})
			return
		}
		expiresAt := h.nowFunc().Add(time.Duration(res.ExpiresInSecs) * time.Second)
		sealed, err := h.selectionProtector.Seal(string(encoded), expiresAt)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "selection_seal_failed"})
			return
		}
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
		h.ensureCSRFCookie(c)
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     tenantSelectCookieName,
			Value:    sealed,
			Path:     "/api/auth",
			MaxAge:   int(res.ExpiresInSecs),
			HttpOnly: true,
			Secure:   h.cfg.Auth.CookieSecure,
			SameSite: http.SameSiteLaxMode,
		})
		c.Redirect(http.StatusFound, "/select-tenant")
		return
	}

	if res.Status != http.StatusOK || res.SessionToken == "" || res.ExpiresInSecs <= 0 {
		status := res.Status
		if status < 400 || status >= 600 {
			status = http.StatusUnauthorized
		}
		c.JSON(status, gin.H{"error": "oidc_callback_failed"})
		return
	}

	expiresAt := h.nowFunc().Add(time.Duration(res.ExpiresInSecs) * time.Second)
	if err := h.setSealedSessionAndCSRF(c, res.SessionToken, expiresAt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "session_seal_failed"})
		return
	}
	c.Redirect(http.StatusFound, nextPath)
}

func (h *Handler) handleOAuthStart(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	nextPath, ok := auth.ValidateNextPath(c.Query("next"))
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_redirect_path"})
		return
	}
	reqID, traceID := correlationIDs(c)
	res, err := h.aginix.OAuthStart(c.Request.Context(), reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "oauth_upstream_unavailable"})
		return
	}
	if res.Status != http.StatusFound || res.Location == "" || res.BindingCookie == "" {
		c.JSON(http.StatusBadGateway, gin.H{"error": "oauth_start_failed"})
		return
	}

	// Preserve aginix_oauth_binding with its original Path=/auth/github/callback.
	c.Writer.Header().Add("Set-Cookie", res.BindingCookie)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     nextRedirectCookieName,
		Value:    nextPath,
		Path:     "/auth/github/callback",
		MaxAge:   nextCookieMaxAgeSeconds,
		HttpOnly: true,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	c.Redirect(http.StatusFound, res.Location)
}

func (h *Handler) handleOAuthCallback(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	bindingCookie, err := c.Cookie(oauthBindingCookieName)
	if err != nil || strings.TrimSpace(bindingCookie) == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "oauth_binding_missing"})
		return
	}
	reqID, traceID := correlationIDs(c)
	res, err := h.aginix.OAuthCallback(c.Request.Context(), c.Request.URL.RawQuery, bindingCookie, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "oauth_upstream_unavailable"})
		return
	}
	h.clearCookie(c, oauthBindingCookieName, "/auth/github/callback", true)
	rawNext, _ := c.Cookie(nextRedirectCookieName)
	h.clearCookie(c, nextRedirectCookieName, "/auth/github/callback", true)

	nextPath, ok := auth.ValidateNextPath(rawNext)
	if !ok {
		nextPath = "/search"
	}

	// Cross-tenant case: seal only the compact O(1) one-time selection token and safe next path in
	// a dedicated HttpOnly cookie (distinct AAD domain) so large tenant lists never hit browser 4KB limits.
	if res.Status == http.StatusOK &&
		res.StatusTag == "tenant_selection_required" &&
		res.SelectionToken != "" &&
		len(res.Tenants) >= 2 &&
		res.ExpiresInSecs > 0 {
		pending := sealedTenantSelectionPayload{
			SelectionToken: res.SelectionToken,
			Next:           nextPath,
		}
		encoded, err := json.Marshal(pending)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "selection_seal_failed"})
			return
		}
		expiresAt := h.nowFunc().Add(time.Duration(res.ExpiresInSecs) * time.Second)
		sealed, err := h.selectionProtector.Seal(string(encoded), expiresAt)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "selection_seal_failed"})
			return
		}
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
		h.ensureCSRFCookie(c)
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     tenantSelectCookieName,
			Value:    sealed,
			Path:     "/api/auth",
			MaxAge:   int(res.ExpiresInSecs),
			HttpOnly: true,
			Secure:   h.cfg.Auth.CookieSecure,
			SameSite: http.SameSiteLaxMode,
		})
		c.Redirect(http.StatusFound, "/select-tenant")
		return
	}

	if res.Status != http.StatusOK || res.SessionToken == "" || res.ExpiresInSecs <= 0 {
		status := res.Status
		if status < 400 || status >= 600 {
			status = http.StatusUnauthorized
		}
		c.JSON(status, gin.H{"error": "oauth_callback_failed"})
		return
	}

	expiresAt := h.nowFunc().Add(time.Duration(res.ExpiresInSecs) * time.Second)
	if err := h.setSealedSessionAndCSRF(c, res.SessionToken, expiresAt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "session_seal_failed"})
		return
	}
	c.Redirect(http.StatusFound, nextPath)
}

type sealedTenantSelectionPayload struct {
	SelectionToken string `json:"selection_token"`
	Next           string `json:"next"`
	Protocol       string `json:"protocol,omitempty"`
}

type tenantSelectionRequest struct {
	TenantID string `json:"tenant_id"`
}

func decodeStrictTenantSelectionRequest(raw []byte) (string, bool) {
	var req tenantSelectionRequest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return "", false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", false
	}
	tenantID := strings.TrimSpace(req.TenantID)
	if tenantID == "" {
		return "", false
	}
	return tenantID, true
}

func (h *Handler) openTenantSelectionCookie(c *gin.Context) (sealedTenantSelectionPayload, bool) {
	rawCookie, err := c.Cookie(tenantSelectCookieName)
	if err != nil || strings.TrimSpace(rawCookie) == "" {
		return sealedTenantSelectionPayload{}, false
	}
	plain, _, err := h.selectionProtector.Open(rawCookie, h.nowFunc())
	if err != nil {
		return sealedTenantSelectionPayload{}, false
	}
	var payload sealedTenantSelectionPayload
	if err := json.Unmarshal([]byte(plain), &payload); err != nil ||
		strings.TrimSpace(payload.SelectionToken) == "" {
		return sealedTenantSelectionPayload{}, false
	}
	return payload, true
}

func (h *Handler) handleGetTenantSelection(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	h.ensureCSRFCookie(c)
	payload, ok := h.openTenantSelectionCookie(c)
	if !ok {
		h.clearCookie(c, tenantSelectCookieName, "/api/auth", true)
		c.JSON(http.StatusNotFound, gin.H{"error": "tenant_selection_not_found"})
		return
	}
	reqID, traceID := correlationIDs(c)
	var (
		tenants []proxy.TenantCandidate
		status  int
		err     error
	)
	if payload.Protocol == "oidc" {
		tenants, status, err = h.aginix.OidcPeekTenantSelection(c.Request.Context(), payload.SelectionToken, reqID, traceID)
	} else {
		tenants, status, err = h.aginix.PeekTenantSelection(c.Request.Context(), payload.SelectionToken, reqID, traceID)
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if status == http.StatusUnauthorized || len(tenants) < 2 {
		h.clearCookie(c, tenantSelectCookieName, "/api/auth", true)
		c.JSON(http.StatusNotFound, gin.H{"error": "tenant_selection_not_found"})
		return
	}
	if status != http.StatusOK {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	nextPath, valid := auth.ValidateNextPath(payload.Next)
	if !valid {
		nextPath = "/search"
	}
	// Never return selection_token to the browser; only non-secret tenant options and safe next path.
	c.JSON(http.StatusOK, gin.H{
		"tenants": tenants,
		"next":    nextPath,
	})
}

func (h *Handler) handleSelectTenant(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	payload, ok := h.openTenantSelectionCookie(c)
	if !ok {
		h.clearCookie(c, tenantSelectCookieName, "/api/auth", true)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "tenant_selection_expired"})
		return
	}
	raw, ok := h.readBoundedBody(c, maxDevSessionBodyBytes)
	if !ok {
		return
	}
	tenantID, validReq := decodeStrictTenantSelectionRequest(raw)
	if !validReq {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	reqID, traceID := correlationIDs(c)
	var (
		res proxy.OAuthCallbackResult
		err error
	)
	if payload.Protocol == "oidc" {
		res, err = h.aginix.OidcSelectTenant(
			c.Request.Context(),
			payload.SelectionToken,
			tenantID,
			reqID,
			traceID,
		)
	} else {
		res, err = h.aginix.SelectTenant(
			c.Request.Context(),
			payload.SelectionToken,
			tenantID,
			reqID,
			traceID,
		)
	}
	h.clearCookie(c, tenantSelectCookieName, "/api/auth", true)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if res.Status != http.StatusOK || res.SessionToken == "" || res.ExpiresInSecs <= 0 {
		status := res.Status
		if status < 400 || status >= 600 {
			status = http.StatusUnauthorized
		}
		c.JSON(status, gin.H{"error": "tenant_selection_failed"})
		return
	}
	expiresAt := h.nowFunc().Add(time.Duration(res.ExpiresInSecs) * time.Second)
	if err := h.setSealedSessionAndCSRF(c, res.SessionToken, expiresAt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "session_seal_failed"})
		return
	}
	nextPath, valid := auth.ValidateNextPath(payload.Next)
	if !valid {
		nextPath = "/search"
	}
	proj, meStatus, meErr := h.aginix.AuthMe(c.Request.Context(), res.SessionToken, reqID, traceID)
	if meErr == nil && meStatus == http.StatusOK {
		c.JSON(http.StatusOK, gin.H{
			"identity": proj,
			"next":     nextPath,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"tenant_id": res.TenantID,
		"next":      nextPath,
	})
}

func (h *Handler) handleSwitchTenant(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, _, ok := h.openSessionCookie(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	raw, ok := h.readBoundedBody(c, maxDevSessionBodyBytes)
	if !ok {
		return
	}
	tenantID, validReq := decodeStrictTenantSelectionRequest(raw)
	if !validReq {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id_required"})
		return
	}
	reqID, traceID := correlationIDs(c)
	curProj, curStatus, curErr := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID)
	if curErr != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if curStatus == http.StatusUnauthorized {
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	if curStatus != http.StatusOK {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	useOIDC := isOIDCAuthSource(curProj.AuthenticationSource)
	var (
		res proxy.OAuthCallbackResult
		err error
	)
	if useOIDC {
		res, err = h.aginix.OidcSwitchTenant(
			c.Request.Context(),
			token,
			tenantID,
			reqID,
			traceID,
		)
	} else {
		res, err = h.aginix.SwitchTenant(
			c.Request.Context(),
			token,
			tenantID,
			reqID,
			traceID,
		)
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if res.Status != http.StatusOK || res.SessionToken == "" || res.ExpiresInSecs <= 0 {
		if res.Status == http.StatusUnauthorized {
			// Distinguish expired current session (401 -> clear cookie) from unauthorized target tenant (403 -> keep session).
			_, meStatus, meErr := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID)
			if meErr != nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
				return
			}
			if meStatus == http.StatusOK {
				c.JSON(http.StatusForbidden, gin.H{"error": "tenant_switch_forbidden"})
				return
			}
			if meStatus == http.StatusUnauthorized {
				h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
				c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
				return
			}
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
			return
		}
		status := res.Status
		if status < 400 || status >= 600 {
			status = http.StatusBadGateway
		}
		c.JSON(status, gin.H{"error": "tenant_switch_failed"})
		return
	}
	expiresAt := h.nowFunc().Add(time.Duration(res.ExpiresInSecs) * time.Second)
	if err := h.setSealedSessionAndCSRF(c, res.SessionToken, expiresAt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "session_seal_failed"})
		return
	}
	proj, meStatus, meErr := h.aginix.AuthMe(c.Request.Context(), res.SessionToken, reqID, traceID)
	if meErr == nil && meStatus == http.StatusOK {
		c.JSON(http.StatusOK, gin.H{
			"identity":  proj,
			"tenant_id": proj.TenantID,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"tenant_id": res.TenantID})
}

func (h *Handler) handleAuthMe(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	h.ensureCSRFCookie(c)
	token, _, ok := h.openSessionCookie(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	reqID, traceID := correlationIDs(c)
	proj, status, err := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if status == http.StatusUnauthorized {
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	if status != http.StatusOK {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	c.JSON(http.StatusOK, proj)
}

type devSessionLoginRequest struct {
	SessionToken string `json:"session_token"`
}

func (h *Handler) handleDevSessionLogin(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if h.cfg.Env != "local" || !h.cfg.Auth.DevSessionLogin {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	raw, ok := h.readBoundedBody(c, maxDevSessionBodyBytes)
	if !ok {
		return
	}
	var req devSessionLoginRequest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	token := strings.TrimSpace(req.SessionToken)
	if token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_token_required"})
		return
	}
	reqID, traceID := correlationIDs(c)
	proj, status, err := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	if status != http.StatusOK {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	now := h.nowFunc()
	expiresAt := now.Add(fallbackDevSessionTTL)
	if proj.ExpiresAtUnixSecs != nil && *proj.ExpiresAtUnixSecs > now.Unix() {
		expiresAt = time.Unix(*proj.ExpiresAtUnixSecs, 0)
	}
	if err := h.setSealedSessionAndCSRF(c, token, expiresAt); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "session_seal_failed"})
		return
	}
	c.JSON(http.StatusOK, proj)
}

func (h *Handler) handleLogout(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, _, ok := h.openSessionCookie(c)
	if ok {
		reqID, traceID := correlationIDs(c)
		curProj, curStatus, curErr := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID)
		if curErr != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "logout_upstream_unavailable"})
			return
		}
		if curStatus == http.StatusUnauthorized {
			h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
			h.clearCookie(c, h.cfg.Auth.CSRFCookieName, "/", false)
			c.JSON(http.StatusOK, gin.H{"status": "logged_out"})
			return
		}
		if curStatus != http.StatusOK {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "logout_upstream_unavailable"})
			return
		}
		useOIDC := isOIDCAuthSource(curProj.AuthenticationSource)
		var (
			status int
			err    error
		)
		if useOIDC {
			status, err = h.aginix.OidcLogout(c.Request.Context(), token, reqID, traceID)
		} else {
			status, err = h.aginix.Logout(c.Request.Context(), token, reqID, traceID)
		}
		if err != nil || (status != http.StatusUnauthorized && (status < 200 || status >= 300)) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "logout_upstream_unavailable"})
			return
		}
	}
	h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
	h.clearCookie(c, h.cfg.Auth.CSRFCookieName, "/", false)
	c.JSON(http.StatusOK, gin.H{"status": "logged_out"})
}

func isOIDCAuthSource(source string) bool {
	return source == "oidc" || strings.HasPrefix(source, "oidc:")
}

func (h *Handler) handleSearch(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, _, ok := h.openSessionCookie(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	rawBody, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	searchStart := time.Now()
	upstreamResp, err := h.aginix.Search(c.Request.Context(), token, rawBody, reqID, traceID)
	if err != nil {
		h.bffMetrics.ObserveUpstream("aginix", http.StatusServiceUnavailable, time.Since(searchStart), traceID)
		if errors.Is(err, context.Canceled) {
			c.Status(499)
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			c.JSON(http.StatusGatewayTimeout, gin.H{"error": "search_timeout"})
			return
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	h.bffMetrics.ObserveUpstream("aginix", upstreamResp.Status, time.Since(searchStart), traceID)
	if upstreamResp.Status == http.StatusUnauthorized {
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
	} else if upstreamResp.Status == http.StatusForbidden {
		// DeliveryService maps expired/revoked bearer sessions to 403 PermissionDenied on /v1/search;
		// probe /v1/auth/me to distinguish expired sessions (401 -> clear cookie & redirect to /login)
		// from genuine authorization denials (403).
		if _, meStatus, meErr := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID); meErr == nil &&
			meStatus == http.StatusUnauthorized {
			h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
	}
	if upstreamResp.RequestID != "" {
		c.Header("X-Request-Id", upstreamResp.RequestID)
	}
	if upstreamResp.TraceID != "" {
		c.Header("X-Trace-Id", upstreamResp.TraceID)
	}
	contentType := upstreamResp.ContentType
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	c.Data(upstreamResp.Status, contentType, upstreamResp.Body)
}

func (h *Handler) handleSearchStream(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	token, _, ok := h.openSessionCookie(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	rawBody, ok := h.readBoundedBody(c, h.cfg.Server.MaxBodyBytes)
	if !ok {
		return
	}
	reqID, traceID := correlationIDs(c)
	searchStart := time.Now()
	upstreamResp, err := h.aginix.SearchStream(c.Request.Context(), token, rawBody, reqID, traceID)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			h.bffMetrics.ObserveUpstream("aginix", 499, time.Since(searchStart), traceID)
			c.Status(499)
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			h.bffMetrics.ObserveUpstream("aginix", http.StatusGatewayTimeout, time.Since(searchStart), traceID)
			c.JSON(http.StatusGatewayTimeout, gin.H{"error": "search_timeout"})
			return
		}
		h.bffMetrics.ObserveUpstream("aginix", http.StatusServiceUnavailable, time.Since(searchStart), traceID)
		h.logger.Warn(
			"aginix_search_stream_upstream_error",
			slog.String("request_id", reqID),
			slog.String("trace_id", traceID),
			slog.String("error", err.Error()),
		)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "upstream_unavailable"})
		return
	}
	defer upstreamResp.Body.Close()

	if upstreamResp.StatusCode == http.StatusUnauthorized {
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
	} else if upstreamResp.StatusCode == http.StatusForbidden {
		if _, meStatus, meErr := h.aginix.AuthMe(c.Request.Context(), token, reqID, traceID); meErr == nil &&
			meStatus == http.StatusUnauthorized {
			h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
			h.bffMetrics.ObserveUpstream("aginix", http.StatusUnauthorized, time.Since(searchStart), traceID)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
	}

	if upReqID := upstreamResp.Header.Get("X-Request-Id"); upReqID != "" {
		c.Header("X-Request-Id", upReqID)
	}
	if upTraceID := upstreamResp.Header.Get("X-Trace-Id"); upTraceID != "" {
		c.Header("X-Trace-Id", upTraceID)
	}

	upstreamCT := upstreamResp.Header.Get("Content-Type")
	isEventStream := upstreamResp.StatusCode == http.StatusOK &&
		strings.Contains(strings.ToLower(upstreamCT), "text/event-stream")
	if !isEventStream {
		h.bffMetrics.ObserveUpstream("aginix", upstreamResp.StatusCode, time.Since(searchStart), traceID)
		const maxErrorBytes = 2 * 1024 * 1024
		raw, readErr := io.ReadAll(io.LimitReader(upstreamResp.Body, maxErrorBytes+1))
		if readErr != nil || int64(len(raw)) > maxErrorBytes {
			c.JSON(http.StatusBadGateway, gin.H{"error": "invalid_upstream_response"})
			return
		}
		if upstreamCT == "" {
			upstreamCT = "application/json; charset=utf-8"
		}
		c.Data(upstreamResp.StatusCode, upstreamCT, raw)
		return
	}

	// Clear any per-connection http.Server WriteTimeout so long SSE streams are not truncated.
	rc := http.NewResponseController(c.Writer)
	_ = rc.SetWriteDeadline(time.Time{})

	c.Header("Content-Type", "text/event-stream; charset=utf-8")
	c.Header("Cache-Control", "no-cache, no-store")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	flusher, canFlush := c.Writer.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	buf := make([]byte, 4096)
	for {
		if c.Request.Context().Err() != nil {
			break
		}
		n, readErr := upstreamResp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := c.Writer.Write(buf[:n]); writeErr != nil {
				break
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) && c.Request.Context().Err() == nil {
				h.logger.Warn(
					"aginix_search_stream_read_error",
					slog.String("request_id", reqID),
					slog.String("trace_id", traceID),
					slog.String("error", readErr.Error()),
				)
			}
			break
		}
	}
	h.bffMetrics.ObserveUpstream("aginix", upstreamResp.StatusCode, time.Since(searchStart), traceID)
}

func (h *Handler) handleSPA(c *gin.Context) {
	if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	reqPath := c.Request.URL.Path
	if strings.HasPrefix(reqPath, "/api/") || strings.HasPrefix(reqPath, "/auth/") {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+reqPath), "/")
	if cleaned != "" && cleaned != "." {
		if data, err := fs.ReadFile(h.webFS, cleaned); err == nil {
			ct := mime.TypeByExtension(path.Ext(cleaned))
			if ct == "" {
				ct = http.DetectContentType(data)
			}
			if strings.HasPrefix(cleaned, "assets/") {
				c.Header("Cache-Control", "public, max-age=31536000, immutable")
			}
			c.Data(http.StatusOK, ct, data)
			return
		}
	}
	indexData, err := fs.ReadFile(h.webFS, "index.html")
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "console_assets_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	h.ensureCSRFCookie(c)
	c.Data(http.StatusOK, "text/html; charset=utf-8", indexData)
}

func (h *Handler) openSessionCookie(c *gin.Context) (string, time.Time, bool) {
	raw, err := c.Cookie(h.cfg.Auth.CookieName)
	if err != nil || raw == "" {
		return "", time.Time{}, false
	}
	token, exp, err := h.protector.Open(raw, h.nowFunc())
	if err != nil {
		h.clearCookie(c, h.cfg.Auth.CookieName, "/", true)
		return "", time.Time{}, false
	}
	return token, exp, true
}

func (h *Handler) setSealedSessionAndCSRF(c *gin.Context, sessionToken string, expiresAt time.Time) error {
	sealed, err := h.protector.Seal(sessionToken, expiresAt)
	if err != nil {
		return err
	}
	csrfToken, err := auth.GenerateCSRFToken()
	if err != nil {
		return err
	}
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge <= 0 {
		maxAge = int(expiresAt.Sub(h.nowFunc()).Seconds())
	}
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     h.cfg.Auth.CookieName,
		Value:    sealed,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     h.cfg.Auth.CSRFCookieName,
		Value:    csrfToken,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: false,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (h *Handler) ensureCSRFCookie(c *gin.Context) {
	if existing, err := c.Cookie(h.cfg.Auth.CSRFCookieName); err == nil && existing != "" {
		return
	}
	token, err := auth.GenerateCSRFToken()
	if err != nil {
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     h.cfg.Auth.CSRFCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: false,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) clearCookie(c *gin.Context, name, cookiePath string, httpOnly bool) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     cookiePath,
		MaxAge:   -1,
		HttpOnly: httpOnly,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) readBoundedBody(c *gin.Context, limit int64) ([]byte, bool) {
	data, err := io.ReadAll(io.LimitReader(c.Request.Body, limit+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request_body"})
		return nil, false
	}
	if int64(len(data)) > limit {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request_body_too_large"})
		return nil, false
	}
	return data, true
}

func correlationIDs(c *gin.Context) (string, string) {
	reqID, _ := c.Get("request_id")
	traceID, _ := c.Get("trace_id")
	r, _ := reqID.(string)
	t, _ := traceID.(string)
	return r, t
}

func resolveCorrelationID(headerVal, prefix string) string {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed != "" && len(trimmed) <= 128 && isPrintableToken(trimmed) {
		return trimmed
	}
	buf := make([]byte, 8)
	_, _ = io.ReadFull(rand.Reader, buf)
	return prefix + "-" + hex.EncodeToString(buf)
}

func isPrintableToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
