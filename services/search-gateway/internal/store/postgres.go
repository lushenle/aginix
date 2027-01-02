package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/ingest"
	"aginix/search-gateway/internal/store/db"
	"aginix/search-gateway/internal/tokenizer"
)

const maxAuditFieldBytes = 256

const (
	defaultRRFK = 60
	maxRRFTopK  = 200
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

// ErrNotFound is returned when deleting a document ID that does not exist.
var ErrNotFound = errors.New("document not found")

// ErrTenantConflict is returned when an upsert targets a document ID owned by another tenant.
var ErrTenantConflict = errors.New("document id belongs to another tenant")

// ErrDuplicateDocumentID is returned when a batch contains duplicate document IDs.
var ErrDuplicateDocumentID = errors.New("duplicate document id in batch")

// ErrEmbeddingDimensionMismatch is returned when an embedding vector dimension does not match the configured pgvector dimension.
var ErrEmbeddingDimensionMismatch = errors.New("embedding dimension mismatch")

// PoolStatSnapshot captures point-in-time pgxpool utilization metrics.
type PoolStatSnapshot struct {
	TotalConns        int32
	AcquiredConns     int32
	IdleConns         int32
	MaxConns          int32
	EmptyAcquireCount int64
}

func snapshotPoolStats(pool *pgxpool.Pool) PoolStatSnapshot {
	if pool == nil {
		return PoolStatSnapshot{}
	}
	st := pool.Stat()
	return PoolStatSnapshot{
		TotalConns:        st.TotalConns(),
		AcquiredConns:     st.AcquiredConns(),
		IdleConns:         st.IdleConns(),
		MaxConns:          st.MaxConns(),
		EmptyAcquireCount: st.EmptyAcquireCount(),
	}
}

// BuildPoolConfig constructs a bounded pgxpool.Config with optional PgBouncer transaction-pooling compatibility.
func BuildPoolConfig(
	databaseURL, password string,
	minConns, maxConns int32,
	connectTimeout time.Duration,
	stmtTimeoutMs int,
	pgBouncerCompat bool,
) (*pgxpool.Config, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("DATABASE_URL must not be empty")
	}
	if minConns <= 0 || maxConns < minConns {
		return nil, errors.New("pool bounds require 1 <= minConns <= maxConns")
	}
	if connectTimeout <= 0 || stmtTimeoutMs < 100 {
		return nil, errors.New("database timeouts must be positive (statement_timeout >= 100ms)")
	}
	poolCfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	if password != "" {
		// Setting password directly avoids URL-encoding issues with characters such as @, #, ?, or %.
		poolCfg.ConnConfig.Password = password
	}
	poolCfg.MinConns = minConns
	poolCfg.MaxConns = maxConns
	poolCfg.MaxConnLifetime = 30 * time.Minute
	poolCfg.MaxConnIdleTime = 5 * time.Minute
	poolCfg.HealthCheckPeriod = 30 * time.Second
	poolCfg.ConnConfig.ConnectTimeout = connectTimeout
	if poolCfg.ConnConfig.RuntimeParams == nil {
		poolCfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.Itoa(stmtTimeoutMs)
	if pgBouncerCompat {
		poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	}
	return poolCfg, nil
}

// QueryParams represents a validated, ACL-scoped search request.
type QueryParams struct {
	Query            string
	TenantID         string
	DataScopes       []string
	SpaceID          string
	FolderPathPrefix string
	PageSize         int
	Offset           int
	VectorLiteral    string
}

// DocumentRecord is one document returned inside a search hit.
type DocumentRecord struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Content     string            `json:"content"`
	Sensitivity string            `json:"sensitivity"`
	SpaceID     string            `json:"space_id,omitempty"`
	FolderID    *string           `json:"folder_id,omitempty"`
	SourceURL   *string           `json:"source_url,omitempty"`
	Metadata    map[string]string `json:"metadata"`
}

// HitProvenance records backend and index provenance for Aginix grounding.
type HitProvenance struct {
	Backend      string `json:"backend"`
	IndexVersion string `json:"index_version"`
}

// SearchHit matches Aginix's ReqwestSearchBackend JSON hit contract.
type SearchHit struct {
	Document     DocumentRecord `json:"document"`
	Score        float64        `json:"score"`
	MatchedQuery string         `json:"matched_query"`
	Provenance   HitProvenance  `json:"provenance"`
}

// RetrievalPage matches Aginix's ReqwestSearchBackend JSON page contract.
type RetrievalPage struct {
	Backend       string      `json:"backend"`
	IndexVersion  string      `json:"index_version"`
	NextPageToken *string     `json:"next_page_token"`
	Hits          []SearchHit `json:"hits"`
}

// RankedChunk is one chunk candidate returned by either the FTS or vector Top-K path.
type RankedChunk struct {
	ChunkID      string
	DocumentID   string
	ChunkIndex   int
	HeadingPath  string
	Title        string
	Content      string
	Sensitivity  string
	SpaceID      string
	FolderID     *string
	SourceURL    *string
	Metadata     map[string]string
	IndexVersion string
	Score        float64
}

// UpsertDocument is a validated document ready to persist in PostgreSQL.
type UpsertDocument struct {
	ID            string
	TenantID      string
	DataScope     string
	SpaceID       string
	FolderID      *string
	SourceID      *string
	ExternalID    *string
	SourceURL     *string
	Title         string
	Content       string
	Sensitivity   string
	MetadataJSON  string
	IndexVersion  string
	VectorLiteral *string
}

// UpsertChunk is one tokenized chunk belonging to a parent document.
type UpsertChunk struct {
	ChunkIndex    int
	HeadingPath   string
	Content       string
	TokenizedText string
	VectorLiteral *string
}

// DocumentUploadInput is a validated parent document ready for transactional parent-child upsert.
type DocumentUploadInput struct {
	ID            string
	TenantID      string
	DataScope     string
	SpaceID       string
	FolderID      *string
	SourceID      *string
	ExternalID    *string
	SourceURL     *string
	Title         string
	Content       string
	Sensitivity   string
	MetadataJSON  string
	IndexVersion  string
	ContentHash   string
	SourceFormat  string
	VectorLiteral *string
}

// UploadResult reports the outcome of a transactional document+chunks upsert.
type UploadResult struct {
	DocumentID  string `json:"document_id"`
	ChunkCount  int    `json:"chunk_count"`
	Skipped     bool   `json:"skipped"`
	ContentHash string `json:"content_hash"`
}

// DocumentSummary is a read-only document row returned by GET /v1/documents.
// Raw embedding float arrays are intentionally never returned.
type DocumentSummary struct {
	ID             string            `json:"id"`
	TenantID       string            `json:"tenant_id"`
	DataScope      string            `json:"data_scope"`
	SpaceID        string            `json:"space_id"`
	FolderID       *string           `json:"folder_id,omitempty"`
	SourceID       *string           `json:"source_id,omitempty"`
	ExternalID     *string           `json:"external_id,omitempty"`
	SourceURL      *string           `json:"source_url,omitempty"`
	Title          string            `json:"title"`
	ContentPreview string            `json:"content_preview"`
	Sensitivity    string            `json:"sensitivity"`
	Metadata       map[string]string `json:"metadata"`
	IndexVersion   string            `json:"index_version"`
	HasEmbedding   bool              `json:"has_embedding"`
	EmbeddingDims  int32             `json:"embedding_dims"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// DocumentDetail is a read-only full document returned by GET /v1/documents/:id.
// Raw embedding float arrays are intentionally never returned.
type DocumentDetail struct {
	ID            string            `json:"id"`
	TenantID      string            `json:"tenant_id"`
	DataScope     string            `json:"data_scope"`
	SpaceID       string            `json:"space_id"`
	FolderID      *string           `json:"folder_id,omitempty"`
	SourceID      *string           `json:"source_id,omitempty"`
	ExternalID    *string           `json:"external_id,omitempty"`
	SourceURL     *string           `json:"source_url,omitempty"`
	Title         string            `json:"title"`
	Content       string            `json:"content"`
	Sensitivity   string            `json:"sensitivity"`
	Metadata      map[string]string `json:"metadata"`
	IndexVersion  string            `json:"index_version"`
	HasEmbedding  bool              `json:"has_embedding"`
	EmbeddingDims int32             `json:"embedding_dims"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// DocumentChunkView is one paginated child chunk returned by GET /v1/documents/:id/chunks.
type DocumentChunkView struct {
	ID           string `json:"id"`
	ChunkIndex   int    `json:"chunk_index"`
	HeadingPath  string `json:"heading_path"`
	Content      string `json:"content"`
	CharCount    int    `json:"char_count"`
	HasEmbedding bool   `json:"has_embedding"`
}

// DocumentChunksPage is the paginated response returned by GET /v1/documents/:id/chunks.
type DocumentChunksPage struct {
	DocumentID    string              `json:"document_id"`
	Total         int                 `json:"total"`
	EmbeddedCount int                 `json:"embedded_count"`
	Limit         int                 `json:"limit"`
	Offset        int                 `json:"offset"`
	Chunks        []DocumentChunkView `json:"chunks"`
}

// DocumentListParams defines bounded, tenant-scoped document listing filters.
type DocumentListParams struct {
	TenantID          string
	AllowedScopes     []string
	DataScope         string
	SpaceID           string
	FolderID          string
	IncludeSubfolders bool
	SourceID          string
	Sensitivity       string
	Keyword           string
	CursorUpdatedAt   *time.Time
	CursorID          string
	Offset            *int
	Limit             int
}

// DocumentPage is one paginated response for GET /v1/documents.
// Total is populated for offset-paginated requests and omitted on keyset cursor scans.
type DocumentPage struct {
	Items      []DocumentSummary `json:"items"`
	Total      *int64            `json:"total,omitempty"`
	NextCursor *string           `json:"next_cursor,omitempty"`
}

// ScopeStat aggregates document counts for one data_scope.
type ScopeStat struct {
	DataScope         string `json:"data_scope"`
	TotalDocuments    int64  `json:"total_documents"`
	EmbeddedDocuments int64  `json:"embedded_documents"`
}

// DocumentStats aggregates document counts for one tenant.
type DocumentStats struct {
	TenantID          string           `json:"tenant_id"`
	TotalDocuments    int64            `json:"total_documents"`
	EmbeddedDocuments int64            `json:"embedded_documents"`
	ByDataScope       []ScopeStat      `json:"by_data_scope"`
	BySensitivity     map[string]int64 `json:"by_sensitivity"`
}

// AuditEventItem is one read-only persisted audit event returned by GET /internal/v1/audit/events.
type AuditEventItem struct {
	EventID            string    `json:"event_id"`
	Kind               string    `json:"kind"`
	Outcome            string    `json:"outcome"`
	RequestID          string    `json:"request_id"`
	TraceID            string    `json:"trace_id"`
	TenantFingerprint  *string   `json:"tenant_fingerprint,omitempty"`
	SubjectFingerprint *string   `json:"subject_fingerprint,omitempty"`
	PolicyVersion      *string   `json:"policy_version,omitempty"`
	Operation          string    `json:"operation"`
	Reason             string    `json:"reason"`
	RelatedEventID     *string   `json:"related_event_id,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
}

// AuditListParams defines bounded read-only audit query filters.
type AuditListParams struct {
	From              time.Time
	To                time.Time
	TenantFingerprint string
	RequestID         string
	TraceID           string
	Kind              string
	Outcome           string
	CursorCreatedAt   *time.Time
	CursorEventID     string
	Offset            *int
	Limit             int
}

// AuditEventPage is one paginated response for GET /internal/v1/audit/events.
// Total is populated for offset-paginated requests and omitted on keyset cursor scans.
type AuditEventPage struct {
	Items      []AuditEventItem `json:"items"`
	Total      *int64           `json:"total,omitempty"`
	NextCursor *string          `json:"next_cursor,omitempty"`
}

// EncodeTimeIDCursor encodes a keyset pagination cursor `(timestamp, id)` as URL-safe base64.
func EncodeTimeIDCursor(ts time.Time, id string) string {
	raw := ts.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeTimeIDCursor decodes a bounded keyset pagination cursor `(timestamp, id)`.
func DecodeTimeIDCursor(encoded string) (time.Time, string, error) {
	if len(encoded) == 0 || len(encoded) > 512 {
		return time.Time{}, "", errors.New("invalid cursor length")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor encoding")
	}
	tsStr, id, ok := strings.Cut(string(decoded), "|")
	if !ok || strings.TrimSpace(id) == "" {
		return time.Time{}, "", errors.New("invalid cursor payload")
	}
	ts, err := time.Parse(time.RFC3339Nano, tsStr)
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor timestamp")
	}
	return ts, id, nil
}

// Store abstracts database operations for handler unit testing.
type Store interface {
	HealthCheck(ctx context.Context) error
	Query(ctx context.Context, params QueryParams) (RetrievalPage, error)
	UpsertBatch(ctx context.Context, docs []UpsertDocument, allowedScopes []string) ([]string, error)
	UpsertDocumentWithChunks(ctx context.Context, doc DocumentUploadInput, chunks []UpsertChunk, allowedScopes []string) (UploadResult, error)
	Delete(ctx context.Context, docID, tenantID string, allowedScopes []string) error
	ListDocuments(ctx context.Context, params DocumentListParams) (DocumentPage, error)
	GetDocument(ctx context.Context, docID, tenantID string, allowedScopes []string) (DocumentDetail, error)
	ListDocumentChunks(ctx context.Context, docID, tenantID string, allowedScopes []string, limit, offset int) (DocumentChunksPage, error)
	DocumentStats(ctx context.Context, tenantID string, allowedScopes []string) (DocumentStats, error)
	PoolStats() PoolStatSnapshot
	Close()
}

// ContentHashChecker is an optional Store capability used to avoid redundant external
// embedding API calls when an uploaded document already matches content_hash + ready status.
type ContentHashChecker interface {
	GetDocumentContentHash(ctx context.Context, docID, tenantID, dataScope string, allowedScopes []string) (contentHash string, ingestStatus string, found bool, err error)
}

// AuditEventRecord is a validated, redacted audit event persisted into PostgreSQL.
type AuditEventRecord struct {
	EventID            string  `json:"event_id"`
	Kind               string  `json:"kind"`
	Outcome            string  `json:"outcome"`
	RequestID          string  `json:"request_id"`
	TraceID            string  `json:"trace_id"`
	TenantFingerprint  *string `json:"tenant_fingerprint,omitempty"`
	SubjectFingerprint *string `json:"subject_fingerprint,omitempty"`
	PolicyVersion      *string `json:"policy_version,omitempty"`
	Operation          string  `json:"operation"`
	Reason             string  `json:"reason"`
	RelatedEventID     *string `json:"related_event_id,omitempty"`
}

// ValidateAuditEventRecord enforces required fields, enum allowlists, bounded byte lengths, and control-char rejection.
func ValidateAuditEventRecord(rec AuditEventRecord) error {
	if err := validateAuditField("event_id", rec.EventID); err != nil {
		return err
	}
	if err := validateAuditField("kind", rec.Kind); err != nil {
		return err
	}
	if _, ok := allowedAuditKinds[rec.Kind]; !ok {
		return fmt.Errorf("invalid audit kind: %q", rec.Kind)
	}
	if err := validateAuditField("outcome", rec.Outcome); err != nil {
		return err
	}
	if _, ok := allowedAuditOutcomes[rec.Outcome]; !ok {
		return fmt.Errorf("invalid audit outcome: %q", rec.Outcome)
	}
	if err := validateAuditField("request_id", rec.RequestID); err != nil {
		return err
	}
	if err := validateAuditField("trace_id", rec.TraceID); err != nil {
		return err
	}
	if err := validateAuditField("operation", rec.Operation); err != nil {
		return err
	}
	if err := validateAuditField("reason", rec.Reason); err != nil {
		return err
	}
	if err := validateOptionalAuditField("tenant_fingerprint", rec.TenantFingerprint); err != nil {
		return err
	}
	if err := validateOptionalAuditField("subject_fingerprint", rec.SubjectFingerprint); err != nil {
		return err
	}
	if err := validateOptionalAuditField("policy_version", rec.PolicyVersion); err != nil {
		return err
	}
	if err := validateOptionalAuditField("related_event_id", rec.RelatedEventID); err != nil {
		return err
	}
	return nil
}

func validateAuditField(name, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("audit field %s must not be empty", name)
	}
	if len(val) > maxAuditFieldBytes {
		return fmt.Errorf("audit field %s exceeds %d bytes", name, maxAuditFieldBytes)
	}
	for i := 0; i < len(val); i++ {
		if val[i] < 0x20 || val[i] == 0x7f {
			return fmt.Errorf("audit field %s must not contain ASCII control characters", name)
		}
	}
	return nil
}

func validateOptionalAuditField(name string, ptr *string) error {
	if ptr == nil {
		return nil
	}
	return validateAuditField(name, *ptr)
}

// AuditStore abstracts isolated audit event persistence for handler unit testing.
type AuditStore interface {
	HealthCheck(ctx context.Context) error
	InsertAuditEvent(ctx context.Context, rec AuditEventRecord) error
	ListAuditEvents(ctx context.Context, params AuditListParams) (AuditEventPage, error)
	PoolStats() PoolStatSnapshot
	Close()
}

// PostgresStore executes pooled, parameterized SQL against PostgreSQL + pgvector.
type PostgresStore struct {
	pool          *pgxpool.Pool
	queries       *db.Queries
	backendName   string
	indexVersion  string
	embeddingDims int
	ingestLimits  config.IngestConfig
}

// NewPostgresStore creates and verifies a bounded pgxpool with server-side statement_timeout.
func NewPostgresStore(ctx context.Context, cfg config.Config) (*PostgresStore, error) {
	poolCfg, err := BuildPoolConfig(
		cfg.DatabaseURL,
		cfg.DatabasePassword,
		cfg.DBPoolMin,
		cfg.DBPoolMax,
		cfg.DBConnectTimeout,
		cfg.SQLStatementTimeoutMs,
		cfg.PgBouncerCompat,
	)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create pgxpool: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, cfg.DBConnectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	embDims := cfg.Vector.EmbeddingDims
	if embDims <= 0 {
		embDims = config.DefaultEmbeddingDims
	}
	return &PostgresStore{
		pool:          pool,
		queries:       db.New(pool),
		backendName:   cfg.BackendName,
		indexVersion:  cfg.IndexVersion,
		embeddingDims: embDims,
		ingestLimits:  cfg.Ingest.WithDefaults(),
	}, nil
}

// Close drains and closes the underlying connection pool.
func (s *PostgresStore) Close() {
	s.pool.Close()
}

// PoolStats returns point-in-time utilization metrics for the search connection pool.
func (s *PostgresStore) PoolStats() PoolStatSnapshot {
	return snapshotPoolStats(s.pool)
}

// HealthCheck verifies live PostgreSQL connectivity.
func (s *PostgresStore) HealthCheck(ctx context.Context) error {
	_, err := s.queries.HealthCheck(ctx)
	return err
}

// EscapeLike escapes `\`, `%`, and `_` so user queries match literally under `ILIKE ... ESCAPE '\'`.
func EscapeLike(raw string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(raw)
}

// FuseRRF merges FTS and vector chunk candidate lists with Reciprocal Rank Fusion
// (score = sum 1.0 / (k + rank_1based)), deduplicates by parent DocumentID keeping the
// highest-RRF-scored chunk (tie-breaking deterministically by DocumentID ASC, ChunkIndex ASC),
// injects chunk provenance metadata (parent_document_id, chunk_index, heading_path), and
// returns the sliced page [offset : offset+pageSize] plus whether more parent hits follow.
func FuseRRF(fts, vec []RankedChunk, k, offset, pageSize int) ([]SearchHit, bool) {
	if k <= 0 {
		k = defaultRRFK
	}
	if offset < 0 {
		offset = 0
	}
	if pageSize <= 0 {
		return []SearchHit{}, false
	}

	type fusedChunk struct {
		chunk RankedChunk
		score float64
	}
	byChunk := make(map[string]*fusedChunk, len(fts)+len(vec))
	addList := func(list []RankedChunk) {
		seenInList := make(map[string]struct{}, len(list))
		for i, c := range list {
			cid := c.ChunkID
			if cid == "" {
				cid = fmt.Sprintf("%s#%d", c.DocumentID, c.ChunkIndex)
				c.ChunkID = cid
			}
			if _, dup := seenInList[cid]; dup {
				continue
			}
			seenInList[cid] = struct{}{}
			contrib := 1.0 / (float64(k) + float64(i+1))
			if existing, ok := byChunk[cid]; ok {
				existing.score += contrib
			} else {
				cp := c
				byChunk[cid] = &fusedChunk{chunk: cp, score: contrib}
			}
		}
	}
	addList(fts)
	addList(vec)

	// Deduplicate by parent DocumentID, keeping the highest-RRF chunk per parent document.
	byParent := make(map[string]*fusedChunk, len(byChunk))
	for _, fc := range byChunk {
		docID := fc.chunk.DocumentID
		cur, exists := byParent[docID]
		if !exists ||
			fc.score > cur.score ||
			(fc.score == cur.score && (fc.chunk.ChunkIndex < cur.chunk.ChunkIndex ||
				(fc.chunk.ChunkIndex == cur.chunk.ChunkIndex && fc.chunk.ChunkID < cur.chunk.ChunkID))) {
			byParent[docID] = fc
		}
	}

	parents := make([]*fusedChunk, 0, len(byParent))
	for _, fc := range byParent {
		parents = append(parents, fc)
	}
	sort.Slice(parents, func(i, j int) bool {
		if parents[i].score != parents[j].score {
			return parents[i].score > parents[j].score
		}
		if parents[i].chunk.DocumentID != parents[j].chunk.DocumentID {
			return parents[i].chunk.DocumentID < parents[j].chunk.DocumentID
		}
		return parents[i].chunk.ChunkIndex < parents[j].chunk.ChunkIndex
	})

	if offset >= len(parents) {
		return []SearchHit{}, false
	}
	end := offset + pageSize
	hasMore := len(parents) > end
	if end > len(parents) {
		end = len(parents)
	}

	hits := make([]SearchHit, 0, end-offset)
	for _, fc := range parents[offset:end] {
		score := fc.score
		if math.IsNaN(score) || math.IsInf(score, 0) {
			score = 0.0
		}
		meta := make(map[string]string, len(fc.chunk.Metadata)+3)
		for mk, mv := range fc.chunk.Metadata {
			meta[mk] = mv
		}
		meta["parent_document_id"] = fc.chunk.DocumentID
		meta["chunk_index"] = strconv.Itoa(fc.chunk.ChunkIndex)
		meta["heading_path"] = fc.chunk.HeadingPath

		hits = append(hits, SearchHit{
			Document: DocumentRecord{
				ID:          fc.chunk.DocumentID,
				Title:       fc.chunk.Title,
				Content:     fc.chunk.Content,
				Sensitivity: fc.chunk.Sensitivity,
				SpaceID:     fc.chunk.SpaceID,
				FolderID:    fc.chunk.FolderID,
				SourceURL:   fc.chunk.SourceURL,
				Metadata:    meta,
			},
			Score: score,
			Provenance: HitProvenance{
				IndexVersion: fc.chunk.IndexVersion,
			},
		})
	}
	return hits, hasMore
}

// Query executes an ACL-scoped dual-path Top-K FTS (tsvector) + HNSW vector query fused with RRF.
func (s *PostgresStore) Query(ctx context.Context, params QueryParams) (RetrievalPage, error) {
	if params.PageSize < 0 || params.PageSize >= math.MaxInt32 || params.Offset < 0 || params.Offset > math.MaxInt32 {
		return RetrievalPage{}, errors.New("pagination bounds out of int32 range")
	}
	if params.VectorLiteral != "" {
		if err := ValidateVectorDims(params.VectorLiteral, s.expectedEmbeddingDims()); err != nil {
			return RetrievalPage{}, err
		}
	}

	// Use a fixed deterministic Top-K independent of offset/pageSize so RRF scores and
	// parent document ordering never drift across pages.
	const topK = int32(maxRRFTopK)
	var spaceParam, folderPrefixParam, folderLikeParam pgtype.Text
	if sid := strings.TrimSpace(params.SpaceID); sid != "" {
		spaceParam = pgtype.Text{String: sid, Valid: true}
	}
	if fp := strings.TrimSpace(params.FolderPathPrefix); fp != "" {
		_, norm, err := NormalizeFolderPath(fp)
		if err != nil {
			return RetrievalPage{}, err
		}
		folderPrefixParam = pgtype.Text{String: norm, Valid: true}
		folderLikeParam = pgtype.Text{String: EscapeLikePattern(norm), Valid: true}
	}

	var ftsCandidates []RankedChunk
	if tsQuery := tokenizer.BuildORSearchTSQuery(params.Query); tsQuery != "" {
		ftsRows, err := s.queries.SearchChunksFTS(ctx, db.SearchChunksFTSParams{
			TsQuery:          tsQuery,
			TenantID:         params.TenantID,
			DataScopes:       params.DataScopes,
			SpaceID:          spaceParam,
			FolderPathPrefix: folderPrefixParam,
			FolderPathLike:   folderLikeParam,
			TopK:             topK,
		})
		if err != nil {
			return RetrievalPage{}, err
		}
		ftsCandidates = make([]RankedChunk, 0, len(ftsRows))
		for _, row := range ftsRows {
			ftsCandidates = append(ftsCandidates, RankedChunk{
				ChunkID:      row.ChunkID,
				DocumentID:   row.DocumentID,
				ChunkIndex:   int(row.ChunkIndex),
				HeadingPath:  row.HeadingPath,
				Title:        row.Title,
				Content:      row.Content,
				Sensitivity:  row.Sensitivity,
				SpaceID:      row.SpaceID,
				FolderID:     strPtrFromPgText(row.FolderID),
				SourceURL:    strPtrFromPgText(row.SourceUrl),
				Metadata:     decodeStringMetadata(row.Metadata),
				IndexVersion: row.IndexVersion,
				Score:        row.Score,
			})
		}
	}

	var vecCandidates []RankedChunk
	if params.VectorLiteral != "" {
		vecRows, err := s.queries.SearchChunksVector(ctx, db.SearchChunksVectorParams{
			QueryVector:      params.VectorLiteral,
			TenantID:         params.TenantID,
			DataScopes:       params.DataScopes,
			SpaceID:          spaceParam,
			FolderPathPrefix: folderPrefixParam,
			FolderPathLike:   folderLikeParam,
			TopK:             topK,
		})
		if err != nil {
			return RetrievalPage{}, err
		}
		vecCandidates = make([]RankedChunk, 0, len(vecRows))
		for _, row := range vecRows {
			vecCandidates = append(vecCandidates, RankedChunk{
				ChunkID:      row.ChunkID,
				DocumentID:   row.DocumentID,
				ChunkIndex:   int(row.ChunkIndex),
				HeadingPath:  row.HeadingPath,
				Title:        row.Title,
				Content:      row.Content,
				Sensitivity:  row.Sensitivity,
				SpaceID:      row.SpaceID,
				FolderID:     strPtrFromPgText(row.FolderID),
				SourceURL:    strPtrFromPgText(row.SourceUrl),
				Metadata:     decodeStringMetadata(row.Metadata),
				IndexVersion: row.IndexVersion,
				Score:        1.0 - row.Distance,
			})
		}
	}

	hits, hasMore := FuseRRF(ftsCandidates, vecCandidates, defaultRRFK, params.Offset, params.PageSize)
	for i := range hits {
		hits[i].MatchedQuery = params.Query
		hits[i].Provenance.Backend = s.backendName
		if hits[i].Provenance.IndexVersion == "" {
			hits[i].Provenance.IndexVersion = s.indexVersion
		}
	}

	var nextToken *string
	if hasMore {
		tok := fmt.Sprintf("offset:%d", params.Offset+params.PageSize)
		nextToken = &tok
	}
	return RetrievalPage{
		Backend:       s.backendName,
		IndexVersion:  s.indexVersion,
		NextPageToken: nextToken,
		Hits:          hits,
	}, nil
}

// PrepareUpsertBatch validates that a batch has no duplicate document IDs and returns a copy
// sorted ascending by document ID so concurrent overlapping transactions lock rows in a
// deterministic order and avoid PostgreSQL deadlocks.
func PrepareUpsertBatch(docs []UpsertDocument) ([]UpsertDocument, error) {
	seen := make(map[string]struct{}, len(docs))
	ordered := make([]UpsertDocument, len(docs))
	for i, doc := range docs {
		if _, exists := seen[doc.ID]; exists {
			return nil, ErrDuplicateDocumentID
		}
		seen[doc.ID] = struct{}{}
		ordered[i] = doc
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].ID < ordered[j].ID
	})
	return ordered, nil
}

// ValidateVectorDims verifies that a pgvector literal `[v1,v2,...]` is well-formed and has
// exactly expectedDims finite elements (when expectedDims > 0).
func ValidateVectorDims(vectorLiteral string, expectedDims int) error {
	dims, err := VectorLiteralDims(vectorLiteral)
	if err != nil {
		return err
	}
	if expectedDims > 0 && dims != expectedDims {
		return fmt.Errorf("%w: got %d, expected %d", ErrEmbeddingDimensionMismatch, dims, expectedDims)
	}
	return nil
}

// VectorLiteralDims parses a pgvector literal `[v1,v2,...]` and returns its dimension count.
func VectorLiteralDims(vectorLiteral string) (int, error) {
	trimmed := strings.TrimSpace(vectorLiteral)
	if len(trimmed) < 3 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return 0, errors.New("malformed vector literal")
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	if inner == "" {
		return 0, errors.New("empty vector literal")
	}
	parts := strings.Split(inner, ",")
	for _, part := range parts {
		v, err := strconv.ParseFloat(strings.TrimSpace(part), 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, errors.New("invalid float in vector literal")
		}
	}
	return len(parts), nil
}

// BuildChunksForDocument chunks and tokenizes a plain JSON document into UpsertChunk records.
// When a document-level vector is provided, it must match expectedDims (when expectedDims > 0)
// or ErrEmbeddingDimensionMismatch is returned. When the document produces a single chunk, the
// validated document-level vector is attached to that chunk's embedding column.
func BuildChunksForDocument(title, content string, limits config.IngestConfig, docVector *string, expectedDims int) ([]UpsertChunk, error) {
	if docVector != nil {
		if err := ValidateVectorDims(*docVector, expectedDims); err != nil {
			return nil, err
		}
	}
	eff := limits.WithDefaults()
	rawChunks, err := ingest.ChunkSections(
		[]ingest.Section{{HeadingPath: "", Text: content}},
		eff.ChunkMaxChars,
		eff.ChunkOverlapChars,
		eff.MaxChunks,
	)
	if err != nil {
		return nil, err
	}
	if len(rawChunks) == 0 {
		rawChunks = []ingest.Chunk{{ChunkIndex: 0, HeadingPath: "", Content: strings.TrimSpace(content)}}
	}
	out := make([]UpsertChunk, 0, len(rawChunks))
	for _, ch := range rawChunks {
		var vec *string
		if len(rawChunks) == 1 && docVector != nil {
			v := *docVector
			vec = &v
		}
		out = append(out, UpsertChunk{
			ChunkIndex:    ch.ChunkIndex,
			HeadingPath:   ch.HeadingPath,
			Content:       ch.Content,
			TokenizedText: tokenizer.TokenizeForIndex(title + " " + ch.HeadingPath + " " + ch.Content),
			VectorLiteral: vec,
		})
	}
	return out, nil
}

// GetDocumentContentHash returns the stored content_hash and ingest_status for an existing
// tenant-owned document when visible under allowedScopes.
func (s *PostgresStore) GetDocumentContentHash(
	ctx context.Context,
	docID, tenantID, dataScope string,
	allowedScopes []string,
) (string, string, bool, error) {
	row, err := s.queries.SelectDocumentContentHash(ctx, db.SelectDocumentContentHashParams{
		ID:            docID,
		TenantID:      tenantID,
		DataScope:     dataScope,
		AllowedScopes: allowedScopes,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	return row.ContentHash, row.IngestStatus, true, nil
}

func (s *PostgresStore) expectedEmbeddingDims() int {
	if s.embeddingDims > 0 {
		return s.embeddingDims
	}
	return config.DefaultEmbeddingDims
}

// UpsertDocumentWithChunks atomically upserts a parent document and replaces its tokenized
func resolveSpaceAndFolderTx(
	ctx context.Context,
	qtx *db.Queries,
	tenantID, dataScope, spaceID string,
	folderID *string,
	allowedScopes []string,
) (resolvedSpaceID, resolvedScope string, folderParam pgtype.Text, err error) {
	spaceID = strings.TrimSpace(spaceID)
	if spaceID == "" {
		if allowedScopes != nil && !containsString(allowedScopes, dataScope) {
			return "", "", pgtype.Text{}, ErrTenantConflict
		}
		sp, err := ensureDefaultSpaceTx(ctx, qtx, tenantID, dataScope)
		if err != nil {
			return "", "", pgtype.Text{}, err
		}
		resolvedSpaceID = sp.SpaceID
		resolvedScope = sp.DataScope
	} else {
		sp, err := qtx.GetKnowledgeSpace(ctx, db.GetKnowledgeSpaceParams{
			SpaceID:       spaceID,
			TenantID:      tenantID,
			AllowedScopes: allowedScopes,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", pgtype.Text{}, ErrSpaceNotFound
		}
		if err != nil {
			return "", "", pgtype.Text{}, err
		}
		if dataScope != "" && dataScope != sp.DataScope {
			return "", "", pgtype.Text{}, fmt.Errorf("%w: data_scope does not match target space", ErrInvalidControlPlaneInput)
		}
		resolvedSpaceID = sp.SpaceID
		resolvedScope = sp.DataScope
	}
	if folderID != nil && strings.TrimSpace(*folderID) != "" {
		fid := strings.TrimSpace(*folderID)
		if _, err := qtx.GetKnowledgeFolder(ctx, db.GetKnowledgeFolderParams{
			FolderID: fid,
			TenantID: tenantID,
			SpaceID:  resolvedSpaceID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return "", "", pgtype.Text{}, ErrFolderNotFound
			}
			return "", "", pgtype.Text{}, err
		}
		folderParam = pgtype.Text{String: fid, Valid: true}
	}
	return resolvedSpaceID, resolvedScope, folderParam, nil
}

func resolveSourceExternalDocIDTx(
	ctx context.Context,
	qtx *db.Queries,
	tenantID, requestedID string,
	sourceID, externalID *string,
) (string, error) {
	requestedID = strings.TrimSpace(requestedID)
	if sourceID != nil && externalID != nil && strings.TrimSpace(*sourceID) != "" && strings.TrimSpace(*externalID) != "" {
		existingID, err := qtx.FindDocumentIDBySourceExternalID(ctx, db.FindDocumentIDBySourceExternalIDParams{
			TenantID:   tenantID,
			SourceID:   strings.TrimSpace(*sourceID),
			ExternalID: strings.TrimSpace(*externalID),
		})
		if err == nil {
			if requestedID != "" && requestedID != existingID {
				return "", ErrSourceExternalIDConflict
			}
			return existingID, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if requestedID == "" {
		return randomHexID("doc"), nil
	}
	return requestedID, nil
}

// document_chunks inside a single PostgreSQL transaction, skipping chunk rewrites when the
// existing row already has the same content_hash and ingest_status = 'ready'.
func (s *PostgresStore) UpsertDocumentWithChunks(
	ctx context.Context,
	doc DocumentUploadInput,
	chunks []UpsertChunk,
	allowedScopes []string,
) (UploadResult, error) {
	if strings.TrimSpace(doc.ID) == "" || strings.TrimSpace(doc.TenantID) == "" ||
		strings.TrimSpace(doc.DataScope) == "" || strings.TrimSpace(doc.Title) == "" ||
		strings.TrimSpace(doc.Content) == "" {
		return UploadResult{}, errors.New("id, tenant_id, data_scope, title, and content are required")
	}
	if len(chunks) == 0 {
		return UploadResult{}, errors.New("at least one chunk is required")
	}
	expectedDims := s.expectedEmbeddingDims()
	if doc.VectorLiteral != nil {
		if err := ValidateVectorDims(*doc.VectorLiteral, expectedDims); err != nil {
			return UploadResult{}, err
		}
	}
	for _, ch := range chunks {
		if ch.VectorLiteral != nil {
			if err := ValidateVectorDims(*ch.VectorLiteral, expectedDims); err != nil {
				return UploadResult{}, err
			}
		}
	}

	contentHash := strings.TrimSpace(doc.ContentHash)
	if contentHash == "" {
		contentHash = ingest.ComputeContentHash(doc.Title, doc.Content)
	}
	sourceFormat := strings.TrimSpace(doc.SourceFormat)
	if sourceFormat == "" {
		sourceFormat = "upload"
	}
	metadataJSON := strings.TrimSpace(doc.MetadataJSON)
	if metadataJSON == "" {
		metadataJSON = "{}"
	}
	sensitivity := strings.TrimSpace(doc.Sensitivity)
	if sensitivity == "" {
		sensitivity = "internal"
	}
	indexVersion := strings.TrimSpace(doc.IndexVersion)
	if indexVersion == "" {
		indexVersion = s.indexVersion
	}

	var result UploadResult
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		cleanSourceID, err := ValidateOptionalBoundedID("source_id", doc.SourceID, maxSourceIDBytes)
		if err != nil {
			return err
		}
		cleanExternalID, err := ValidateOptionalBoundedID("external_id", doc.ExternalID, maxExternalIDBytes)
		if err != nil {
			return err
		}
		cleanSourceURL, err := ValidateSourceURL(doc.SourceURL)
		if err != nil {
			return err
		}
		resolvedSpaceID, resolvedScope, folderParam, err := resolveSpaceAndFolderTx(
			ctx, qtx, doc.TenantID, doc.DataScope, doc.SpaceID, doc.FolderID, allowedScopes,
		)
		if err != nil {
			return err
		}
		doc.DataScope = resolvedScope
		resolvedDocID, err := resolveSourceExternalDocIDTx(ctx, qtx, doc.TenantID, doc.ID, cleanSourceID, cleanExternalID)
		if err != nil {
			return err
		}
		doc.ID = resolvedDocID

		existing, err := qtx.SelectDocumentForUpdate(ctx, doc.ID)
		if err == nil {
			if existing.TenantID != doc.TenantID {
				return ErrTenantConflict
			}
			if allowedScopes != nil && !containsString(allowedScopes, existing.DataScope) {
				return ErrTenantConflict
			}
			if existing.DataScope == doc.DataScope &&
				existing.SpaceID == resolvedSpaceID &&
				existing.FolderID == folderParam &&
				existing.ContentHash != "" &&
				existing.ContentHash == contentHash &&
				existing.IngestStatus == "ready" &&
				existing.ChunkCount > 0 {
				affected, err := qtx.UpdateDocumentMetadataOnHashHit(ctx, db.UpdateDocumentMetadataOnHashHitParams{
					ID:            doc.ID,
					TenantID:      doc.TenantID,
					DataScope:     doc.DataScope,
					Sensitivity:   sensitivity,
					Metadata:      metadataJSON,
					IndexVersion:  indexVersion,
					AllowedScopes: allowedScopes,
				})
				if err != nil {
					return err
				}
				if affected == 0 {
					return ErrTenantConflict
				}
				result = UploadResult{
					DocumentID:  doc.ID,
					ChunkCount:  int(existing.ChunkCount),
					Skipped:     true,
					ContentHash: contentHash,
				}
				return nil
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		var parentVec pgtype.Text
		if doc.VectorLiteral != nil {
			parentVec = pgtype.Text{String: *doc.VectorLiteral, Valid: true}
		}
		affected, err := qtx.UpsertParentDocument(ctx, db.UpsertParentDocumentParams{
			ID:            doc.ID,
			TenantID:      doc.TenantID,
			DataScope:     doc.DataScope,
			SpaceID:       resolvedSpaceID,
			FolderID:      folderParam,
			SourceID:      pgTextFromPtr(cleanSourceID),
			ExternalID:    pgTextFromPtr(cleanExternalID),
			SourceUrl:     pgTextFromPtr(cleanSourceURL),
			Title:         doc.Title,
			Content:       doc.Content,
			Sensitivity:   sensitivity,
			Metadata:      metadataJSON,
			IndexVersion:  indexVersion,
			ContentHash:   contentHash,
			SourceFormat:  sourceFormat,
			ChunkCount:    int32(len(chunks)),
			Embedding:     parentVec,
			AllowedScopes: allowedScopes,
		})
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrTenantConflict
		}
		if err := qtx.DeleteDocumentChunks(ctx, doc.ID); err != nil {
			return err
		}
		for _, ch := range chunks {
			tokenized := strings.TrimSpace(ch.TokenizedText)
			if tokenized == "" {
				tokenized = tokenizer.TokenizeForIndex(doc.Title + " " + ch.HeadingPath + " " + ch.Content)
			}
			var chunkVec pgtype.Text
			if ch.VectorLiteral != nil {
				chunkVec = pgtype.Text{String: *ch.VectorLiteral, Valid: true}
			}
			chunkID := fmt.Sprintf("%s#%d", doc.ID, ch.ChunkIndex)
			if err := qtx.InsertDocumentChunk(ctx, db.InsertDocumentChunkParams{
				ID:            chunkID,
				DocumentID:    doc.ID,
				TenantID:      doc.TenantID,
				DataScope:     doc.DataScope,
				ChunkIndex:    int32(ch.ChunkIndex),
				HeadingPath:   ch.HeadingPath,
				Content:       ch.Content,
				TokenizedText: tokenized,
				Embedding:     chunkVec,
			}); err != nil {
				return err
			}
		}
		result = UploadResult{
			DocumentID:  doc.ID,
			ChunkCount:  len(chunks),
			Skipped:     false,
			ContentHash: contentHash,
		}
		return nil
	}); err != nil {
		return UploadResult{}, err
	}
	return result, nil
}

// UpsertBatch atomically inserts or updates a batch of validated documents in one transaction.
func (s *PostgresStore) UpsertBatch(ctx context.Context, docs []UpsertDocument, allowedScopes []string) ([]string, error) {
	ordered, err := PrepareUpsertBatch(docs)
	if err != nil {
		return nil, err
	}
	expectedDims := s.expectedEmbeddingDims()
	for _, doc := range ordered {
		if doc.VectorLiteral != nil {
			if err := ValidateVectorDims(*doc.VectorLiteral, expectedDims); err != nil {
				return nil, err
			}
		}
	}

	ids := make([]string, 0, len(ordered))
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		for _, doc := range ordered {
			cleanSourceID, err := ValidateOptionalBoundedID("source_id", doc.SourceID, maxSourceIDBytes)
			if err != nil {
				return err
			}
			cleanExternalID, err := ValidateOptionalBoundedID("external_id", doc.ExternalID, maxExternalIDBytes)
			if err != nil {
				return err
			}
			cleanSourceURL, err := ValidateSourceURL(doc.SourceURL)
			if err != nil {
				return err
			}
			resolvedSpaceID, resolvedScope, folderParam, err := resolveSpaceAndFolderTx(
				ctx, qtx, doc.TenantID, doc.DataScope, doc.SpaceID, doc.FolderID, allowedScopes,
			)
			if err != nil {
				return err
			}
			doc.DataScope = resolvedScope
			resolvedDocID, err := resolveSourceExternalDocIDTx(ctx, qtx, doc.TenantID, doc.ID, cleanSourceID, cleanExternalID)
			if err != nil {
				return err
			}
			doc.ID = resolvedDocID

			chunks, err := BuildChunksForDocument(doc.Title, doc.Content, s.ingestLimits, doc.VectorLiteral, expectedDims)
			if err != nil {
				return err
			}
			contentHash := ingest.ComputeContentHash(doc.Title, doc.Content)
			var vec pgtype.Text
			if doc.VectorLiteral != nil {
				vec = pgtype.Text{String: *doc.VectorLiteral, Valid: true}
			}
			affected, err := qtx.UpsertParentDocument(ctx, db.UpsertParentDocumentParams{
				ID:            doc.ID,
				TenantID:      doc.TenantID,
				DataScope:     doc.DataScope,
				SpaceID:       resolvedSpaceID,
				FolderID:      folderParam,
				SourceID:      pgTextFromPtr(cleanSourceID),
				ExternalID:    pgTextFromPtr(cleanExternalID),
				SourceUrl:     pgTextFromPtr(cleanSourceURL),
				Title:         doc.Title,
				Content:       doc.Content,
				Sensitivity:   doc.Sensitivity,
				Metadata:      doc.MetadataJSON,
				IndexVersion:  doc.IndexVersion,
				ContentHash:   contentHash,
				SourceFormat:  "json",
				ChunkCount:    int32(len(chunks)),
				Embedding:     vec,
				AllowedScopes: allowedScopes,
			})
			if err != nil {
				return err
			}
			if affected == 0 {
				return ErrTenantConflict
			}
			if err := qtx.DeleteDocumentChunks(ctx, doc.ID); err != nil {
				return err
			}
			for _, ch := range chunks {
				var chunkVec pgtype.Text
				if ch.VectorLiteral != nil {
					chunkVec = pgtype.Text{String: *ch.VectorLiteral, Valid: true}
				}
				chunkID := fmt.Sprintf("%s#%d", doc.ID, ch.ChunkIndex)
				if err := qtx.InsertDocumentChunk(ctx, db.InsertDocumentChunkParams{
					ID:            chunkID,
					DocumentID:    doc.ID,
					TenantID:      doc.TenantID,
					DataScope:     doc.DataScope,
					ChunkIndex:    int32(ch.ChunkIndex),
					HeadingPath:   ch.HeadingPath,
					Content:       ch.Content,
					TokenizedText: ch.TokenizedText,
					Embedding:     chunkVec,
				}); err != nil {
					return err
				}
			}
			ids = append(ids, doc.ID)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return ids, nil
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

// Delete removes a document by ID and tenant ID or returns ErrNotFound.
func (s *PostgresStore) Delete(ctx context.Context, docID, tenantID string, allowedScopes []string) error {
	affected, err := s.queries.DeleteDocument(ctx, db.DeleteDocumentParams{
		ID:            docID,
		TenantID:      tenantID,
		AllowedScopes: allowedScopes,
	})
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// ListDocuments returns a bounded paginated slice of document summaries for one tenant.
func (s *PostgresStore) ListDocuments(ctx context.Context, params DocumentListParams) (DocumentPage, error) {
	limit := params.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	var scopeParam, sensParam, likeParam pgtype.Text
	if params.DataScope != "" {
		scopeParam = pgtype.Text{String: params.DataScope, Valid: true}
	}
	if params.Sensitivity != "" {
		sensParam = pgtype.Text{String: params.Sensitivity, Valid: true}
	}
	if params.Keyword != "" {
		likeParam = pgtype.Text{String: "%" + EscapeLike(params.Keyword) + "%", Valid: true}
	}
	var spaceParam, folderParam, folderPrefixParam, folderLikeParam, sourceParam pgtype.Text
	if sid := strings.TrimSpace(params.SpaceID); sid != "" {
		spaceParam = pgtype.Text{String: sid, Valid: true}
	}
	if srcID := strings.TrimSpace(params.SourceID); srcID != "" {
		sourceParam = pgtype.Text{String: srcID, Valid: true}
	}
	if fid := strings.TrimSpace(params.FolderID); fid != "" {
		if params.IncludeSubfolders && spaceParam.Valid {
			f, err := s.queries.GetKnowledgeFolder(ctx, db.GetKnowledgeFolderParams{
				FolderID: fid,
				TenantID: params.TenantID,
				SpaceID:  spaceParam.String,
			})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return DocumentPage{Items: []DocumentSummary{}}, nil
				}
				return DocumentPage{}, err
			}
			folderPrefixParam = pgtype.Text{String: f.Path, Valid: true}
			folderLikeParam = pgtype.Text{String: EscapeLikePattern(f.Path), Valid: true}
		} else {
			folderParam = pgtype.Text{String: fid, Valid: true}
		}
	}

	var totalPtr *int64
	var items []DocumentSummary
	var hasMore bool
	if params.Offset != nil {
		offset := *params.Offset
		if offset < 0 || offset > math.MaxInt32 {
			return DocumentPage{}, errors.New("offset out of range")
		}
		total, err := s.queries.CountDocumentsByTenant(ctx, db.CountDocumentsByTenantParams{
			TenantID:         params.TenantID,
			AllowedScopes:    params.AllowedScopes,
			DataScope:        scopeParam,
			SpaceID:          spaceParam,
			FolderID:         folderParam,
			FolderPathPrefix: folderPrefixParam,
			FolderPathLike:   folderLikeParam,
			SourceID:         sourceParam,
			Sensitivity:      sensParam,
			LikePattern:      likeParam,
		})
		if err != nil {
			return DocumentPage{}, err
		}
		totalPtr = &total
		rows, err := s.queries.ListDocumentsByTenantOffset(ctx, db.ListDocumentsByTenantOffsetParams{
			TenantID:         params.TenantID,
			AllowedScopes:    params.AllowedScopes,
			DataScope:        scopeParam,
			SpaceID:          spaceParam,
			FolderID:         folderParam,
			FolderPathPrefix: folderPrefixParam,
			FolderPathLike:   folderLikeParam,
			SourceID:         sourceParam,
			Sensitivity:      sensParam,
			LikePattern:      likeParam,
			PageLimit:        int32(limit + 1),
			PageOffset:       int32(offset),
		})
		if err != nil {
			return DocumentPage{}, err
		}
		hasMore = len(rows) > limit
		if hasMore {
			rows = rows[:limit]
		}
		items = make([]DocumentSummary, 0, len(rows))
		for _, row := range rows {
			items = append(items, DocumentSummary{
				ID:             row.ID,
				TenantID:       row.TenantID,
				DataScope:      row.DataScope,
				SpaceID:        row.SpaceID,
				FolderID:       strPtrFromPgText(row.FolderID),
				SourceID:       strPtrFromPgText(row.SourceID),
				ExternalID:     strPtrFromPgText(row.ExternalID),
				SourceURL:      strPtrFromPgText(row.SourceUrl),
				Title:          row.Title,
				ContentPreview: row.ContentPreview,
				Sensitivity:    row.Sensitivity,
				Metadata:       decodeStringMetadata(row.Metadata),
				IndexVersion:   row.IndexVersion,
				HasEmbedding:   row.HasEmbedding,
				EmbeddingDims:  row.EmbeddingDims,
				CreatedAt:      row.CreatedAt.UTC(),
				UpdatedAt:      row.UpdatedAt.UTC(),
			})
		}
	} else {
		var cursorTS *time.Time
		if params.CursorUpdatedAt != nil {
			t := params.CursorUpdatedAt.UTC()
			cursorTS = &t
		}
		rows, err := s.queries.ListDocumentsByTenant(ctx, db.ListDocumentsByTenantParams{
			TenantID:         params.TenantID,
			AllowedScopes:    params.AllowedScopes,
			DataScope:        scopeParam,
			SpaceID:          spaceParam,
			FolderID:         folderParam,
			FolderPathPrefix: folderPrefixParam,
			FolderPathLike:   folderLikeParam,
			SourceID:         sourceParam,
			Sensitivity:      sensParam,
			LikePattern:      likeParam,
			CursorUpdatedAt:  cursorTS,
			CursorID:         params.CursorID,
			PageLimit:        int32(limit + 1),
		})
		if err != nil {
			return DocumentPage{}, err
		}
		hasMore = len(rows) > limit
		if hasMore {
			rows = rows[:limit]
		}
		items = make([]DocumentSummary, 0, len(rows))
		for _, row := range rows {
			items = append(items, DocumentSummary{
				ID:             row.ID,
				TenantID:       row.TenantID,
				DataScope:      row.DataScope,
				SpaceID:        row.SpaceID,
				FolderID:       strPtrFromPgText(row.FolderID),
				SourceID:       strPtrFromPgText(row.SourceID),
				ExternalID:     strPtrFromPgText(row.ExternalID),
				SourceURL:      strPtrFromPgText(row.SourceUrl),
				Title:          row.Title,
				ContentPreview: row.ContentPreview,
				Sensitivity:    row.Sensitivity,
				Metadata:       decodeStringMetadata(row.Metadata),
				IndexVersion:   row.IndexVersion,
				HasEmbedding:   row.HasEmbedding,
				EmbeddingDims:  row.EmbeddingDims,
				CreatedAt:      row.CreatedAt.UTC(),
				UpdatedAt:      row.UpdatedAt.UTC(),
			})
		}
	}
	var nextCursor *string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		encoded := EncodeTimeIDCursor(last.UpdatedAt, last.ID)
		nextCursor = &encoded
	}
	return DocumentPage{Items: items, Total: totalPtr, NextCursor: nextCursor}, nil
}

// GetDocument fetches one tenant-owned document detail without exposing raw embedding vectors.
func (s *PostgresStore) GetDocument(ctx context.Context, docID, tenantID string, allowedScopes []string) (DocumentDetail, error) {
	row, err := s.queries.GetDocumentByTenant(ctx, db.GetDocumentByTenantParams{
		ID:            docID,
		TenantID:      tenantID,
		AllowedScopes: allowedScopes,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DocumentDetail{}, ErrNotFound
		}
		return DocumentDetail{}, err
	}
	return DocumentDetail{
		ID:            row.ID,
		TenantID:      row.TenantID,
		DataScope:     row.DataScope,
		SpaceID:       row.SpaceID,
		FolderID:      strPtrFromPgText(row.FolderID),
		SourceID:      strPtrFromPgText(row.SourceID),
		ExternalID:    strPtrFromPgText(row.ExternalID),
		SourceURL:     strPtrFromPgText(row.SourceUrl),
		Title:         row.Title,
		Content:       row.Content,
		Sensitivity:   row.Sensitivity,
		Metadata:      decodeStringMetadata(row.Metadata),
		IndexVersion:  row.IndexVersion,
		HasEmbedding:  row.HasEmbedding,
		EmbeddingDims: row.EmbeddingDims,
		CreatedAt:     row.CreatedAt.UTC(),
		UpdatedAt:     row.UpdatedAt.UTC(),
	}, nil
}

// ListDocumentChunks returns a paginated, tenant- and data_scope-authorized slice of child chunks.
func (s *PostgresStore) ListDocumentChunks(
	ctx context.Context,
	docID, tenantID string,
	allowedScopes []string,
	limit, offset int,
) (DocumentChunksPage, error) {
	if _, err := s.queries.GetDocumentByTenant(ctx, db.GetDocumentByTenantParams{
		ID:            docID,
		TenantID:      tenantID,
		AllowedScopes: allowedScopes,
	}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DocumentChunksPage{}, ErrNotFound
		}
		return DocumentChunksPage{}, err
	}

	counts, err := s.queries.CountDocumentChunksByDocument(ctx, db.CountDocumentChunksByDocumentParams{
		DocumentID: docID,
		TenantID:   tenantID,
	})
	if err != nil {
		return DocumentChunksPage{}, err
	}
	total := int(counts.TotalCount)
	embeddedCount := int(counts.EmbeddedCount)

	dbRows, err := s.queries.ListDocumentChunksByDocument(ctx, db.ListDocumentChunksByDocumentParams{
		DocumentID: docID,
		TenantID:   tenantID,
		PageLimit:  int32(limit),
		PageOffset: int32(offset),
	})
	if err != nil {
		return DocumentChunksPage{}, err
	}

	chunks := make([]DocumentChunkView, 0, len(dbRows))
	for _, row := range dbRows {
		chunks = append(chunks, DocumentChunkView{
			ID:           row.ID,
			ChunkIndex:   int(row.ChunkIndex),
			HeadingPath:  row.HeadingPath,
			Content:      row.Content,
			CharCount:    int(row.CharCount),
			HasEmbedding: row.HasEmbedding,
		})
	}

	return DocumentChunksPage{
		DocumentID:    docID,
		Total:         total,
		EmbeddedCount: embeddedCount,
		Limit:         limit,
		Offset:        offset,
		Chunks:        chunks,
	}, nil
}

// DocumentStats returns tenant-scoped document counts grouped by data_scope and sensitivity.
func (s *PostgresStore) DocumentStats(ctx context.Context, tenantID string, allowedScopes []string) (DocumentStats, error) {
	scopeRows, err := s.queries.CountDocumentsByScope(ctx, db.CountDocumentsByScopeParams{
		TenantID:      tenantID,
		AllowedScopes: allowedScopes,
	})
	if err != nil {
		return DocumentStats{}, err
	}
	sensRows, err := s.queries.CountDocumentsBySensitivity(ctx, db.CountDocumentsBySensitivityParams{
		TenantID:      tenantID,
		AllowedScopes: allowedScopes,
	})
	if err != nil {
		return DocumentStats{}, err
	}
	stats := DocumentStats{
		TenantID:      tenantID,
		ByDataScope:   make([]ScopeStat, 0, len(scopeRows)),
		BySensitivity: make(map[string]int64, len(sensRows)),
	}
	for _, r := range scopeRows {
		stats.TotalDocuments += r.TotalCount
		stats.EmbeddedDocuments += r.EmbeddedCount
		stats.ByDataScope = append(stats.ByDataScope, ScopeStat{
			DataScope:         r.DataScope,
			TotalDocuments:    r.TotalCount,
			EmbeddedDocuments: r.EmbeddedCount,
		})
	}
	for _, r := range sensRows {
		stats.BySensitivity[r.Sensitivity] = r.TotalCount
	}
	return stats, nil
}

// PostgresAuditStore persists audit events on a dedicated small pgxpool isolated from search traffic.
type PostgresAuditStore struct {
	pool    *pgxpool.Pool
	queries *db.Queries
}

// NewPostgresAuditStore creates and verifies an isolated pgxpool dedicated to audit_events writes.
func NewPostgresAuditStore(ctx context.Context, cfg config.Config) (*PostgresAuditStore, error) {
	if !cfg.Audit.Enabled() {
		return nil, errors.New("audit store requires [audit] configuration to be enabled")
	}
	poolCfg, err := BuildPoolConfig(
		cfg.DatabaseURL,
		cfg.DatabasePassword,
		cfg.Audit.DBPoolMin,
		cfg.Audit.DBPoolMax,
		cfg.DBConnectTimeout,
		cfg.Audit.SQLStatementTimeoutMs,
		cfg.PgBouncerCompat,
	)
	if err != nil {
		return nil, fmt.Errorf("build audit pool config: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create audit pgxpool: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, cfg.DBConnectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres audit pool: %w", err)
	}
	return &PostgresAuditStore{
		pool:    pool,
		queries: db.New(pool),
	}, nil
}

// Close drains and closes the isolated audit connection pool.
func (s *PostgresAuditStore) Close() {
	s.pool.Close()
}

// HealthCheck verifies live PostgreSQL connectivity on the isolated audit pool.
func (s *PostgresAuditStore) HealthCheck(ctx context.Context) error {
	_, err := s.queries.HealthCheck(ctx)
	return err
}

// PoolStats returns point-in-time utilization metrics for the isolated audit connection pool.
func (s *PostgresAuditStore) PoolStats() PoolStatSnapshot {
	return snapshotPoolStats(s.pool)
}

// InsertAuditEvent validates and idempotently persists a redacted audit event into PostgreSQL.
func (s *PostgresAuditStore) InsertAuditEvent(ctx context.Context, rec AuditEventRecord) error {
	if err := ValidateAuditEventRecord(rec); err != nil {
		return err
	}
	return s.queries.InsertAuditEvent(ctx, db.InsertAuditEventParams{
		EventID:            rec.EventID,
		Kind:               rec.Kind,
		Outcome:            rec.Outcome,
		RequestID:          rec.RequestID,
		TraceID:            rec.TraceID,
		TenantFingerprint:  nullableText(rec.TenantFingerprint),
		SubjectFingerprint: nullableText(rec.SubjectFingerprint),
		PolicyVersion:      nullableText(rec.PolicyVersion),
		Operation:          rec.Operation,
		Reason:             rec.Reason,
		RelatedEventID:     nullableText(rec.RelatedEventID),
	})
}

// ListAuditEvents queries audit_events on the isolated audit pool using bounded time-window pagination.
func (s *PostgresAuditStore) ListAuditEvents(ctx context.Context, params AuditListParams) (AuditEventPage, error) {
	limit := params.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var tenantFP, reqID, traceID, kind, outcome pgtype.Text
	if params.TenantFingerprint != "" {
		tenantFP = pgtype.Text{String: params.TenantFingerprint, Valid: true}
	}
	if params.RequestID != "" {
		reqID = pgtype.Text{String: params.RequestID, Valid: true}
	}
	if params.TraceID != "" {
		traceID = pgtype.Text{String: params.TraceID, Valid: true}
	}
	if params.Kind != "" {
		kind = pgtype.Text{String: params.Kind, Valid: true}
	}
	if params.Outcome != "" {
		outcome = pgtype.Text{String: params.Outcome, Valid: true}
	}
	fromTs := params.From.UTC()
	toTs := params.To.UTC()

	var totalPtr *int64
	var rows []db.AuditEvent
	var err error
	if params.Offset != nil {
		offset := *params.Offset
		if offset < 0 || offset > math.MaxInt32 {
			return AuditEventPage{}, errors.New("offset out of range")
		}
		total, countErr := s.queries.CountAuditEvents(ctx, db.CountAuditEventsParams{
			FromTs:            fromTs,
			ToTs:              toTs,
			TenantFingerprint: tenantFP,
			RequestID:         reqID,
			TraceID:           traceID,
			Kind:              kind,
			Outcome:           outcome,
		})
		if countErr != nil {
			return AuditEventPage{}, countErr
		}
		totalPtr = &total
		rows, err = s.queries.ListAuditEventsOffset(ctx, db.ListAuditEventsOffsetParams{
			FromTs:            fromTs,
			ToTs:              toTs,
			TenantFingerprint: tenantFP,
			RequestID:         reqID,
			TraceID:           traceID,
			Kind:              kind,
			Outcome:           outcome,
			PageLimit:         int32(limit + 1),
			PageOffset:        int32(offset),
		})
	} else {
		var cursorTS *time.Time
		if params.CursorCreatedAt != nil {
			t := params.CursorCreatedAt.UTC()
			cursorTS = &t
		}
		rows, err = s.queries.ListAuditEvents(ctx, db.ListAuditEventsParams{
			FromTs:            fromTs,
			ToTs:              toTs,
			TenantFingerprint: tenantFP,
			RequestID:         reqID,
			TraceID:           traceID,
			Kind:              kind,
			Outcome:           outcome,
			CursorCreatedAt:   cursorTS,
			CursorEventID:     params.CursorEventID,
			PageLimit:         int32(limit + 1),
		})
	}
	if err != nil {
		return AuditEventPage{}, err
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	items := make([]AuditEventItem, 0, len(rows))
	for _, row := range rows {
		items = append(items, AuditEventItem{
			EventID:            row.EventID,
			Kind:               row.Kind,
			Outcome:            row.Outcome,
			RequestID:          row.RequestID,
			TraceID:            row.TraceID,
			TenantFingerprint:  textPtr(row.TenantFingerprint),
			SubjectFingerprint: textPtr(row.SubjectFingerprint),
			PolicyVersion:      textPtr(row.PolicyVersion),
			Operation:          row.Operation,
			Reason:             row.Reason,
			RelatedEventID:     textPtr(row.RelatedEventID),
			CreatedAt:          row.CreatedAt.UTC(),
		})
	}
	var nextCursor *string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		encoded := EncodeTimeIDCursor(last.CreatedAt, last.EventID)
		nextCursor = &encoded
	}
	return AuditEventPage{Items: items, Total: totalPtr, NextCursor: nextCursor}, nil
}

func textPtr(v pgtype.Text) *string {
	if !v.Valid {
		return nil
	}
	s := v.String
	return &s
}

func nullableText(ptr *string) pgtype.Text {
	if ptr == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *ptr, Valid: true}
}

func decodeStringMetadata(raw []byte) map[string]string {
	out := make(map[string]string)
	if len(raw) == 0 {
		return out
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return out
	}
	for k, v := range generic {
		if v == nil {
			continue
		}
		out[k] = fmt.Sprint(v)
	}
	return out
}
