package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"aginix/search-gateway/internal/store/db"
)

var (
	// ErrRevisionConflict is returned when an optimistic CAS expected_revision does not match current state.
	ErrRevisionConflict = errors.New("revision conflict")
	// ErrControlPlaneNotFound is returned when a requested tenant, policy, profile, revision, or job does not exist.
	ErrControlPlaneNotFound = errors.New("control plane resource not found")
	// ErrInvalidControlPlaneInput is returned when a control plane payload violates validation bounds.
	ErrInvalidControlPlaneInput = errors.New("invalid control plane input")
	// ErrControlPlaneForbidden is returned when a control plane mutation attempts cross-tenant access.
	ErrControlPlaneForbidden = errors.New("control plane cross-tenant access forbidden")
	// ErrJobLeaseLost is returned when a worker attempts a lease-fenced embedding job mutation after losing ownership, expiry, or cancellation.
	ErrJobLeaseLost = errors.New("embedding job lease lost")
)

// ControlPlaneActor records redacted caller metadata for mandatory audit & revision tracking.
type ControlPlaneActor struct {
	RequestID      string
	TraceID        string
	SubjectFP      string
	TenantFP       string
	PolicyVersion  string
	ChangeSummary  string
	IdempotencyKey string
}

// TenantRecord represents one tenant in the dynamic tenant registry.
type TenantRecord struct {
	TenantID    string    `json:"tenant_id"`
	DisplayName string    `json:"display_name"`
	Status      string    `json:"status"`
	Revision    int64     `json:"revision"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// OrgTenantMapping binds an identity-provider organization or group to one tenant with permissions and data scopes.
type OrgTenantMapping struct {
	Provider     string    `json:"provider"`
	Organization string    `json:"organization"`
	TenantID     string    `json:"tenant_id"`
	Permissions  []string  `json:"permissions"`
	DataScopes   []string  `json:"data_scopes"`
	Enabled      bool      `json:"enabled"`
	Revision     int64     `json:"revision"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// PromptProfileRecord holds bounded Grounded synthesis prompt & tuning settings.
type PromptProfileRecord struct {
	ProfileID       string    `json:"profile_id"`
	Name            string    `json:"name"`
	SystemPrompt    string    `json:"system_prompt"`
	Temperature     float32   `json:"temperature"`
	MaxContextChars int       `json:"max_context_chars"`
	MinCitations    int       `json:"min_citations"`
	Revision        int64     `json:"revision"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// MaxChatFallbackModels bounds the ordered fallback chat model chain per tenant policy.
const MaxChatFallbackModels = 4

// ModelRouteTarget identifies one ordered fallback chat provider/model pair.
type ModelRouteTarget struct {
	ProviderID string `json:"provider_id"`
	Model      string `json:"model"`
}

// ModelPricingRecord stores per-model token unit prices (micro-USD per 1,000,000 tokens).
type ModelPricingRecord struct {
	ProviderID                 string    `json:"provider_id"`
	Model                      string    `json:"model"`
	InputCostPerMillionMicros  int64     `json:"input_cost_per_million_micros"`
	OutputCostPerMillionMicros int64     `json:"output_cost_per_million_micros"`
	UpdatedAt                  time.Time `json:"updated_at"`
}

// ValidateModelPricing trims and validates a model pricing entry.
func ValidateModelPricing(rec ModelPricingRecord) (ModelPricingRecord, error) {
	var err error
	if rec.ProviderID, err = ValidateBoundedUsageIdentifier("provider_id", rec.ProviderID); err != nil {
		return ModelPricingRecord{}, err
	}
	if rec.Model, err = ValidateBoundedUsageIdentifier("model", rec.Model); err != nil {
		return ModelPricingRecord{}, err
	}
	if rec.InputCostPerMillionMicros < 0 || rec.OutputCostPerMillionMicros < 0 {
		return ModelPricingRecord{}, fmt.Errorf("%w: model pricing costs must be >= 0", ErrInvalidControlPlaneInput)
	}
	return rec, nil
}

// TenantPolicyRecord holds dynamic per-tenant quota, budget, governance, and model routing overrides.
type TenantPolicyRecord struct {
	TenantID               string             `json:"tenant_id"`
	QuotaWindowSecs        *int               `json:"quota_window_secs,omitempty"`
	QuotaMaxRequests       *int               `json:"quota_max_requests,omitempty"`
	QuotaMaxActive         *int               `json:"quota_max_active,omitempty"`
	MaxIterations          *int               `json:"max_iterations,omitempty"`
	MaxTasks               *int               `json:"max_tasks,omitempty"`
	MaxCandidates          *int               `json:"max_candidates,omitempty"`
	MaxLimit               *int               `json:"max_limit,omitempty"`
	DefaultAnswerMode      bool               `json:"default_answer_mode"`
	RequireGrounding       bool               `json:"require_grounding"`
	MaxSensitivity         string             `json:"max_sensitivity"`
	AllowedMetadataFields  []string           `json:"allowed_metadata_fields"`
	ChatProviderID         *string            `json:"chat_provider_id,omitempty"`
	ChatModel              *string            `json:"chat_model,omitempty"`
	ChatFallbackModels     []ModelRouteTarget `json:"chat_fallback_models"`
	PromptProfileID        *string            `json:"prompt_profile_id,omitempty"`
	DailyTokenLimit        *int64             `json:"daily_token_limit,omitempty"`
	MonthlyTokenLimit      *int64             `json:"monthly_token_limit,omitempty"`
	DailyCostLimitMicros   *int64             `json:"daily_cost_limit_micros,omitempty"`
	MonthlyCostLimitMicros *int64             `json:"monthly_cost_limit_micros,omitempty"`
	BudgetWarnPercent      int                `json:"budget_warn_percent"`
	BudgetExceededAction   string             `json:"budget_exceeded_action"`
	RerankerEnabled        *bool              `json:"reranker_enabled,omitempty"`
	RerankerTopN           *int               `json:"reranker_top_n,omitempty"`
	ChunkMaxChars          *int               `json:"chunk_max_chars,omitempty"`
	ChunkOverlapChars      *int               `json:"chunk_overlap_chars,omitempty"`
	Revision               int64              `json:"revision"`
	UpdatedAt              time.Time          `json:"updated_at"`
}

// ControlPlaneRevision records one immutable snapshot entry for diff & rollback.
type ControlPlaneRevision struct {
	Revision       int64           `json:"revision"`
	Kind           string          `json:"kind"`
	TargetID       string          `json:"target_id"`
	PayloadJSON    json.RawMessage `json:"payload_json"`
	ChangeSummary  string          `json:"change_summary"`
	ActorSubjectFP string          `json:"actor_subject_fp"`
	AuditEventID   string          `json:"audit_event_id"`
	CreatedAt      time.Time       `json:"created_at"`
}

// ControlPlaneSnapshot is the complete versioned control-plane state consumed by aginix-server replicas.
// TenantAPIKeyRecord holds non-secret metadata and the keyed HMAC-SHA256 digest of a tenant API key.
// Plaintext keys are never persisted in PostgreSQL or included in list/snapshot responses.
type TenantAPIKeyRecord struct {
	KeyID       string     `json:"key_id"`
	TenantID    string     `json:"tenant_id"`
	Name        string     `json:"name"`
	KeyPrefix   string     `json:"key_prefix"`
	KeyHash     string     `json:"key_hash"`
	Permissions []string   `json:"permissions"`
	DataScopes  []string   `json:"data_scopes"`
	Status      string     `json:"status"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedByFP string     `json:"created_by_fp"`
	RevokedByFP *string    `json:"revoked_by_fp,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	Revision    int64      `json:"revision"`
	CreatedAt   time.Time  `json:"created_at"`
}

// ComputeAPIKeyHMAC computes the canonical lowercase hex HMAC-SHA256 digest of a plaintext API key
// using the shared 32-byte control-plane HMAC key. Matches Rust `compute_api_key_hmac_hex` byte-for-byte.
func ComputeAPIKeyHMAC(hmacKey []byte, plaintext string) (string, error) {
	if len(hmacKey) != 32 {
		return "", fmt.Errorf("%w: api_key_hmac_key must be 32 bytes", ErrInvalidControlPlaneInput)
	}
	if strings.TrimSpace(plaintext) == "" {
		return "", fmt.Errorf("%w: plaintext API key must not be empty", ErrInvalidControlPlaneInput)
	}
	mac := hmac.New(sha256.New, hmacKey)
	_, _ = mac.Write([]byte(plaintext))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// GenerateTenantAPIKey mints a new cryptographically random `agx_<8hex>_<32hex>` API key
// along with its non-secret prefix `agx_<8hex>` and keyed HMAC-SHA256 hex digest.
func GenerateTenantAPIKey(hmacKey []byte) (plaintext, prefix, keyHash string, err error) {
	if len(hmacKey) != 32 {
		return "", "", "", fmt.Errorf("%w: api_key_hmac_key must be 32 bytes", ErrInvalidControlPlaneInput)
	}
	var prefixBytes [4]byte
	var secretBytes [16]byte
	if _, err = rand.Read(prefixBytes[:]); err != nil {
		return "", "", "", fmt.Errorf("generate api key prefix entropy: %w", err)
	}
	if _, err = rand.Read(secretBytes[:]); err != nil {
		return "", "", "", fmt.Errorf("generate api key secret entropy: %w", err)
	}
	prefix = "agx_" + hex.EncodeToString(prefixBytes[:])
	plaintext = prefix + "_" + hex.EncodeToString(secretBytes[:])
	keyHash, err = ComputeAPIKeyHMAC(hmacKey, plaintext)
	if err != nil {
		return "", "", "", err
	}
	return plaintext, prefix, keyHash, nil
}

// ValidateTenantAPIKeyInput validates and normalizes tenant API key creation fields.
func ValidateTenantAPIKeyInput(
	tenantID, name string,
	permissions, dataScopes []string,
	expiresAt *time.Time,
) (string, string, []string, []string, error) {
	cleanTenant := strings.TrimSpace(tenantID)
	cleanName := strings.TrimSpace(name)
	if cleanTenant == "" || len(cleanTenant) > 128 {
		return "", "", nil, nil, fmt.Errorf("%w: tenant_id must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	if cleanName == "" || len(cleanName) > 128 {
		return "", "", nil, nil, fmt.Errorf("%w: name must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	cleanPerms := dedupTrimmed(permissions)
	if len(cleanPerms) == 0 || len(cleanPerms) > 32 {
		return "", "", nil, nil, fmt.Errorf("%w: permissions must contain 1..=32 entries", ErrInvalidControlPlaneInput)
	}
	for _, p := range cleanPerms {
		if len(p) > 64 {
			return "", "", nil, nil, fmt.Errorf("%w: permission %q exceeds 64 chars", ErrInvalidControlPlaneInput, p)
		}
		for i := 0; i < len(p); i++ {
			b := p[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == ':' || b == '-' || b == '_') {
				return "", "", nil, nil, fmt.Errorf("%w: invalid permission %q", ErrInvalidControlPlaneInput, p)
			}
		}
	}
	cleanScopes := dedupTrimmed(dataScopes)
	if len(cleanScopes) == 0 || len(cleanScopes) > 64 {
		return "", "", nil, nil, fmt.Errorf("%w: data_scopes must contain 1..=64 entries", ErrInvalidControlPlaneInput)
	}
	for _, sc := range cleanScopes {
		if len(sc) > 128 {
			return "", "", nil, nil, fmt.Errorf("%w: data_scope %q exceeds 128 chars", ErrInvalidControlPlaneInput, sc)
		}
	}
	if expiresAt != nil && !expiresAt.UTC().After(time.Now().UTC()) {
		return "", "", nil, nil, fmt.Errorf("%w: expires_at must be in the future", ErrInvalidControlPlaneInput)
	}
	return cleanTenant, cleanName, cleanPerms, cleanScopes, nil
}

// RuntimeObservabilitySettings stores singleton dynamic observability settings managed by the control plane.
type RuntimeObservabilitySettings struct {
	TraceSampleRatio     float64   `json:"trace_sample_ratio"`
	SlowQueryThresholdMs int       `json:"slow_query_threshold_ms"`
	Revision             int64     `json:"revision"`
	UpdatedAt            time.Time `json:"updated_at"`
}

type ControlPlaneSnapshot struct {
	Revision              int64                         `json:"revision"`
	Tenants               []TenantRecord                `json:"tenants"`
	OrgMappings           []OrgTenantMapping            `json:"org_mappings"`
	TenantPolicies        []TenantPolicyRecord          `json:"tenant_policies"`
	PromptProfiles        []PromptProfileRecord         `json:"prompt_profiles"`
	APIKeys               []TenantAPIKeyRecord          `json:"api_keys"`
	ModelPricing          []ModelPricingRecord          `json:"model_pricing"`
	Observability         *RuntimeObservabilitySettings `json:"observability,omitempty"`
	DynamicModelProviders []DynamicModelProviderRecord  `json:"dynamic_model_providers,omitempty"`
	DynamicOidcProviders  []DynamicOidcProviderRecord   `json:"dynamic_oidc_providers,omitempty"`
}

// EmbeddingJobRecord tracks an asynchronous background embedding backfill/re-index job.
type EmbeddingJobRecord struct {
	JobID          string     `json:"job_id"`
	TenantID       string     `json:"tenant_id"`
	DataScope      *string    `json:"data_scope,omitempty"`
	Mode           string     `json:"mode"`
	TargetModel    string     `json:"target_model"`
	Status         string     `json:"status"`
	TotalDocs      int        `json:"total_docs"`
	ProcessedDocs  int        `json:"processed_docs"`
	FailedDocs     int        `json:"failed_docs"`
	LastErrorCode  *string    `json:"last_error_code,omitempty"`
	LeaseOwner     *string    `json:"lease_owner,omitempty"`
	LeaseExpiresAt *time.Time `json:"lease_expires_at,omitempty"`
	Attempt        int        `json:"attempt"`
	MaxAttempts    int        `json:"max_attempts"`
	NextRunAt      time.Time  `json:"next_run_at"`
	CursorChunkID  string     `json:"cursor_chunk_id,omitempty"`
	CreatedByFP    string     `json:"created_by_fp"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// EmbeddingChunkItem holds the minimal chunk fields needed to compute a vector embedding.
type EmbeddingChunkItem struct {
	ChunkID     string
	DocumentID  string
	ChunkIndex  int
	HeadingPath string
	Title       string
	Content     string
}

// ChunkEmbeddingUpdate pairs one chunk with its newly computed pgvector literal.
type ChunkEmbeddingUpdate struct {
	TenantID      string
	ChunkID       string
	DocumentID    string
	ChunkIndex    int
	VectorLiteral string
}

// ControlPlaneStore abstracts dynamic tenant/policy/model/embedding-job persistence for testing.
type ControlPlaneStore interface {
	GetControlPlaneSnapshot(ctx context.Context, sinceRevision int64) (*ControlPlaneSnapshot, bool, error)
	ListTenants(ctx context.Context) ([]TenantRecord, error)
	UpsertTenant(ctx context.Context, rec TenantRecord, expectedRevision *int64, actor ControlPlaneActor) (TenantRecord, int64, error)
	ListOrgMappings(ctx context.Context) ([]OrgTenantMapping, int64, error)
	ReplaceOrgMappings(ctx context.Context, mappings []OrgTenantMapping, expectedRevision *int64, actor ControlPlaneActor) ([]OrgTenantMapping, int64, error)
	GetTenantPolicy(ctx context.Context, tenantID string) (*TenantPolicyRecord, error)
	UpsertTenantPolicy(ctx context.Context, rec TenantPolicyRecord, expectedRevision *int64, actor ControlPlaneActor) (TenantPolicyRecord, int64, error)
	ListPromptProfiles(ctx context.Context) ([]PromptProfileRecord, error)
	UpsertPromptProfile(ctx context.Context, rec PromptProfileRecord, expectedRevision *int64, actor ControlPlaneActor) (PromptProfileRecord, int64, error)
	DeletePromptProfile(ctx context.Context, profileID string, actor ControlPlaneActor) (int64, error)
	ListModelPricing(ctx context.Context) ([]ModelPricingRecord, error)
	UpsertModelPricing(ctx context.Context, rec ModelPricingRecord, actor ControlPlaneActor) (ModelPricingRecord, int64, error)
	GetObservabilitySettings(ctx context.Context) (RuntimeObservabilitySettings, error)
	UpsertObservabilitySettings(ctx context.Context, rec RuntimeObservabilitySettings, expectedRevision *int64, actor ControlPlaneActor) (RuntimeObservabilitySettings, int64, error)
	ListDynamicModelProviders(ctx context.Context, includeSecrets bool) ([]DynamicModelProviderRecord, error)
	UpsertDynamicModelProvider(ctx context.Context, rec DynamicModelProviderRecord, expectedRevision *int64, actor ControlPlaneActor) (DynamicModelProviderRecord, int64, error)
	DeleteDynamicModelProvider(ctx context.Context, providerID string, actor ControlPlaneActor) (int64, error)
	ListDynamicOidcProviders(ctx context.Context, includeSecrets bool) ([]DynamicOidcProviderRecord, error)
	UpsertDynamicOidcProvider(ctx context.Context, rec DynamicOidcProviderRecord, expectedRevision *int64, actor ControlPlaneActor) (DynamicOidcProviderRecord, int64, error)
	DeleteDynamicOidcProvider(ctx context.Context, providerID string, actor ControlPlaneActor) (int64, error)
	ListAPIKeys(ctx context.Context, tenantID string) ([]TenantAPIKeyRecord, error)
	GetAPIKey(ctx context.Context, keyID string) (*TenantAPIKeyRecord, error)
	CreateAPIKey(ctx context.Context, rec TenantAPIKeyRecord, actor ControlPlaneActor) (TenantAPIKeyRecord, int64, error)
	RotateAPIKey(ctx context.Context, keyID, requiredTenantID string, newKey TenantAPIKeyRecord, expectedRevision *int64, actor ControlPlaneActor) (TenantAPIKeyRecord, TenantAPIKeyRecord, int64, error)
	RevokeAPIKey(ctx context.Context, keyID, requiredTenantID string, expectedRevision *int64, actor ControlPlaneActor) (TenantAPIKeyRecord, int64, error)
	GetRevision(ctx context.Context, revision int64) (*ControlPlaneRevision, error)
	ListRevisions(ctx context.Context, kind, targetID string, limit int) ([]ControlPlaneRevision, error)
	RollbackRevision(ctx context.Context, revision int64, actor ControlPlaneActor) (ControlPlaneRevision, error)
	CreateEmbeddingJob(ctx context.Context, job EmbeddingJobRecord) (EmbeddingJobRecord, error)
	GetEmbeddingJob(ctx context.Context, jobID string) (*EmbeddingJobRecord, error)
	ListEmbeddingJobs(ctx context.Context, tenantID string, limit int) ([]EmbeddingJobRecord, error)
	CancelEmbeddingJob(ctx context.Context, jobID string) error
	RecoverInterruptedEmbeddingJobs(ctx context.Context) (int64, error)
	ClaimNextEmbeddingJob(ctx context.Context, workerID string, leaseTTL time.Duration) (*EmbeddingJobRecord, error)
	RenewEmbeddingJobLease(ctx context.Context, jobID, workerID string, attempt int, leaseTTL time.Duration) (bool, error)
	CountChunksForEmbedding(ctx context.Context, tenantID, dataScope, mode string) (int, error)
	ListChunksForEmbeddingBatch(ctx context.Context, tenantID, dataScope, mode, cursorChunkID string, batchSize int) ([]EmbeddingChunkItem, error)
	CommitEmbeddingBatchAndAdvance(ctx context.Context, jobID, workerID string, attempt int, updates []ChunkEmbeddingUpdate, processedDelta, failedDelta int, nextCursor string, lastErrCode *string) error
	CompleteEmbeddingJob(ctx context.Context, jobID, workerID string, attempt int) (bool, error)
	RescheduleOrFailEmbeddingJob(ctx context.Context, jobID, workerID string, attempt int, lastErrCode string, backoff time.Duration) (bool, error)
}

func randomHexID(prefix string) string {
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	return prefix + "-" + hex.EncodeToString(raw[:])
}

func clampText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func insertControlPlaneAuditAndRevision(
	ctx context.Context,
	tx pgx.Tx,
	kind, targetID, operation string,
	payload any,
	actor ControlPlaneActor,
) (int64, string, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return 0, "", fmt.Errorf("encode revision payload: %w", err)
	}
	auditID := randomHexID("audit")
	reqID := clampText(actor.RequestID, maxAuditFieldBytes)
	if reqID == "" {
		reqID = randomHexID("cp")
	}
	traceID := clampText(actor.TraceID, maxAuditFieldBytes)
	if traceID == "" {
		traceID = randomHexID("trace")
	}
	subFP := clampText(actor.SubjectFP, maxAuditFieldBytes)
	if subFP == "" {
		subFP = "unknown"
	}
	summary := clampText(actor.ChangeSummary, maxAuditFieldBytes)
	if summary == "" {
		summary = operation + ":" + targetID
	}
	var tenantFP any
	if strings.TrimSpace(actor.TenantFP) != "" {
		tenantFP = clampText(actor.TenantFP, maxAuditFieldBytes)
	}
	var policyVer any
	if strings.TrimSpace(actor.PolicyVersion) != "" {
		policyVer = clampText(actor.PolicyVersion, maxAuditFieldBytes)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (
			event_id, kind, outcome, request_id, trace_id,
			tenant_fingerprint, subject_fingerprint, policy_version,
			operation, reason
		) VALUES ($1, 'mutation', 'succeeded', $2, $3, $4, $5, $6, $7, $8)
	`, auditID, reqID, traceID, tenantFP, subFP, policyVer, clampText(operation, maxAuditFieldBytes), summary); err != nil {
		return 0, "", fmt.Errorf("insert control plane audit event: %w", err)
	}

	var rev int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO control_plane_revisions (
			kind, target_id, payload_json, change_summary, actor_subject_fp, audit_event_id
		) VALUES ($1, $2, $3::jsonb, $4, $5, $6)
		RETURNING revision
	`, kind, targetID, string(encoded), summary, subFP, auditID).Scan(&rev); err != nil {
		return 0, "", fmt.Errorf("insert control plane revision: %w", err)
	}
	return rev, auditID, nil
}

// GetControlPlaneSnapshot returns the full control-plane state if newer than sinceRevision.
func (s *PostgresStore) GetControlPlaneSnapshot(ctx context.Context, sinceRevision int64) (*ControlPlaneSnapshot, bool, error) {
	var latestRev int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(revision), 0) FROM control_plane_revisions`).Scan(&latestRev); err != nil {
		return nil, false, fmt.Errorf("query latest revision: %w", err)
	}
	if sinceRevision > 0 && latestRev == sinceRevision {
		return nil, false, nil
	}
	tenants, err := s.ListTenants(ctx)
	if err != nil {
		return nil, false, err
	}
	mappings, _, err := s.ListOrgMappings(ctx)
	if err != nil {
		return nil, false, err
	}
	profiles, err := s.ListPromptProfiles(ctx)
	if err != nil {
		return nil, false, err
	}
	policies, err := s.listAllTenantPolicies(ctx)
	if err != nil {
		return nil, false, err
	}
	apiKeys, err := s.ListAPIKeys(ctx, "")
	if err != nil {
		return nil, false, err
	}
	pricing, err := s.ListModelPricing(ctx)
	if err != nil {
		return nil, false, err
	}
	obs, err := s.GetObservabilitySettings(ctx)
	if err != nil {
		return nil, false, err
	}
	dynModels, err := s.ListDynamicModelProviders(ctx, true)
	if err != nil {
		return nil, false, err
	}
	enabledModels := make([]DynamicModelProviderRecord, 0, len(dynModels))
	for _, m := range dynModels {
		if m.Enabled {
			enabledModels = append(enabledModels, m)
		}
	}
	dynOidc, err := s.ListDynamicOidcProviders(ctx, true)
	if err != nil {
		return nil, false, err
	}
	enabledOidc := make([]DynamicOidcProviderRecord, 0, len(dynOidc))
	for _, o := range dynOidc {
		if o.Enabled {
			enabledOidc = append(enabledOidc, o)
		}
	}
	return &ControlPlaneSnapshot{
		Revision:              latestRev,
		Tenants:               tenants,
		OrgMappings:           mappings,
		TenantPolicies:        policies,
		PromptProfiles:        profiles,
		APIKeys:               apiKeys,
		ModelPricing:          pricing,
		Observability:         &obs,
		DynamicModelProviders: enabledModels,
		DynamicOidcProviders:  enabledOidc,
	}, true, nil
}

// ListTenants returns all registered tenants ordered by tenant_id.
func (s *PostgresStore) ListTenants(ctx context.Context) ([]TenantRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT tenant_id, display_name, status, revision, updated_at
		FROM tenants
		ORDER BY tenant_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	out := make([]TenantRecord, 0)
	for rows.Next() {
		var r TenantRecord
		if err := rows.Scan(&r.TenantID, &r.DisplayName, &r.Status, &r.Revision, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan tenant: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertTenant creates or updates a tenant record with optional optimistic CAS and mandatory audit.
func (s *PostgresStore) UpsertTenant(ctx context.Context, rec TenantRecord, expectedRevision *int64, actor ControlPlaneActor) (TenantRecord, int64, error) {
	rec.TenantID = strings.TrimSpace(rec.TenantID)
	rec.DisplayName = strings.TrimSpace(rec.DisplayName)
	if rec.TenantID == "" || len(rec.TenantID) > 128 || rec.DisplayName == "" || len(rec.DisplayName) > 128 {
		return TenantRecord{}, 0, fmt.Errorf("%w: tenant_id and display_name must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	if rec.Status == "" {
		rec.Status = "active"
	}
	if rec.Status != "active" && rec.Status != "suspended" {
		return TenantRecord{}, 0, fmt.Errorf("%w: status must be active or suspended", ErrInvalidControlPlaneInput)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TenantRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentRev int64
	err = tx.QueryRow(ctx, `SELECT revision FROM tenants WHERE tenant_id = $1 FOR UPDATE`, rec.TenantID).Scan(&currentRev)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return TenantRecord{}, 0, err
	}
	if expectedRevision != nil {
		if !exists && *expectedRevision != 0 {
			return TenantRecord{}, 0, ErrRevisionConflict
		}
		if exists && currentRev != *expectedRevision {
			return TenantRecord{}, 0, ErrRevisionConflict
		}
	}

	nextRev := int64(1)
	if exists {
		nextRev = currentRev + 1
	}
	var saved TenantRecord
	if err := tx.QueryRow(ctx, `
		INSERT INTO tenants (tenant_id, display_name, status, revision, updated_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (tenant_id) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			status = EXCLUDED.status,
			revision = EXCLUDED.revision,
			updated_at = NOW()
		RETURNING tenant_id, display_name, status, revision, updated_at
	`, rec.TenantID, rec.DisplayName, rec.Status, nextRev).Scan(
		&saved.TenantID, &saved.DisplayName, &saved.Status, &saved.Revision, &saved.UpdatedAt,
	); err != nil {
		return TenantRecord{}, 0, fmt.Errorf("upsert tenant: %w", err)
	}

	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "tenant", saved.TenantID, "control_plane.tenant.upsert", saved, actor)
	if err != nil {
		return TenantRecord{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TenantRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// ListOrgMappings returns all organization-to-tenant mappings and the latest mapping revision.
func (s *PostgresStore) ListOrgMappings(ctx context.Context) ([]OrgTenantMapping, int64, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT provider, organization, tenant_id, permissions, data_scopes, enabled, revision, updated_at
		FROM org_tenant_mappings
		ORDER BY provider ASC, organization ASC
	`)
	if err != nil {
		return nil, 0, fmt.Errorf("list org mappings: %w", err)
	}
	defer rows.Close()
	out := make([]OrgTenantMapping, 0)
	var maxRev int64
	for rows.Next() {
		var m OrgTenantMapping
		if err := rows.Scan(&m.Provider, &m.Organization, &m.TenantID, &m.Permissions, &m.DataScopes, &m.Enabled, &m.Revision, &m.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan org mapping: %w", err)
		}
		if strings.TrimSpace(m.Provider) == "" {
			m.Provider = "github"
		}
		if m.Revision > maxRev {
			maxRev = m.Revision
		}
		out = append(out, m)
	}
	return out, maxRev, rows.Err()
}

// ValidateAndCleanOrgMappings trims, deduplicates, and validates organization-to-tenant mappings.
func ValidateAndCleanOrgMappings(mappings []OrgTenantMapping) ([]OrgTenantMapping, error) {
	if len(mappings) > 256 {
		return nil, fmt.Errorf("%w: at most 256 org mappings permitted", ErrInvalidControlPlaneInput)
	}
	seenPairs := make(map[string]struct{}, len(mappings))
	cleaned := make([]OrgTenantMapping, 0, len(mappings))
	for _, m := range mappings {
		provider := strings.ToLower(strings.TrimSpace(m.Provider))
		if provider == "" {
			provider = "github"
		}
		if len(provider) > 64 {
			return nil, fmt.Errorf("%w: provider %q exceeds 64 bytes", ErrInvalidControlPlaneInput, provider)
		}
		for i := 0; i < len(provider); i++ {
			b := provider[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_') {
				return nil, fmt.Errorf("%w: invalid provider %q", ErrInvalidControlPlaneInput, provider)
			}
		}
		org := strings.TrimSpace(m.Organization)
		tid := strings.TrimSpace(m.TenantID)
		perms := dedupTrimmed(m.Permissions)
		scopes := dedupTrimmed(m.DataScopes)
		if org == "" || tid == "" || len(perms) == 0 || len(scopes) == 0 {
			return nil, fmt.Errorf("%w: organization, tenant_id, permissions, and data_scopes must be non-empty", ErrInvalidControlPlaneInput)
		}
		pairKey := provider + "\x00" + strings.ToLower(org)
		if _, dup := seenPairs[pairKey]; dup {
			return nil, fmt.Errorf("%w: duplicate organization %q for provider %q", ErrInvalidControlPlaneInput, org, provider)
		}
		seenPairs[pairKey] = struct{}{}
		cleaned = append(cleaned, OrgTenantMapping{
			Provider:     provider,
			Organization: org,
			TenantID:     tid,
			Permissions:  perms,
			DataScopes:   scopes,
			Enabled:      m.Enabled,
		})
	}
	return cleaned, nil
}

// ValidateAndNormalizeTenantPolicy validates optional integer bounds and normalizes defaults.
func ValidateAndNormalizeTenantPolicy(rec TenantPolicyRecord) (TenantPolicyRecord, error) {
	rec.TenantID = strings.TrimSpace(rec.TenantID)
	if rec.TenantID == "" {
		return TenantPolicyRecord{}, fmt.Errorf("%w: tenant_id required", ErrInvalidControlPlaneInput)
	}
	for _, opt := range []struct {
		name string
		val  *int
	}{
		{"quota_window_secs", rec.QuotaWindowSecs},
		{"quota_max_requests", rec.QuotaMaxRequests},
		{"quota_max_active", rec.QuotaMaxActive},
		{"max_iterations", rec.MaxIterations},
		{"max_tasks", rec.MaxTasks},
		{"max_candidates", rec.MaxCandidates},
		{"max_limit", rec.MaxLimit},
	} {
		if opt.val != nil && *opt.val < 1 {
			return TenantPolicyRecord{}, fmt.Errorf("%w: %s must be >= 1", ErrInvalidControlPlaneInput, opt.name)
		}
	}
	if rec.MaxSensitivity == "" {
		rec.MaxSensitivity = "internal"
	}
	if rec.MaxSensitivity != "public" && rec.MaxSensitivity != "internal" && rec.MaxSensitivity != "confidential" {
		return TenantPolicyRecord{}, fmt.Errorf("%w: max_sensitivity must be public, internal, or confidential", ErrInvalidControlPlaneInput)
	}
	rec.AllowedMetadataFields = dedupTrimmed(rec.AllowedMetadataFields)
	if len(rec.AllowedMetadataFields) == 0 {
		rec.AllowedMetadataFields = []string{"source", "topic"}
	}
	var err error
	if rec.ChatProviderID, err = validateOptionalModelIdentifier("chat_provider_id", rec.ChatProviderID); err != nil {
		return TenantPolicyRecord{}, err
	}
	if rec.ChatModel, err = validateOptionalModelIdentifier("chat_model", rec.ChatModel); err != nil {
		return TenantPolicyRecord{}, err
	}
	if len(rec.ChatFallbackModels) > MaxChatFallbackModels {
		return TenantPolicyRecord{}, fmt.Errorf("%w: chat_fallback_models supports at most %d items", ErrInvalidControlPlaneInput, MaxChatFallbackModels)
	}
	cleanedFallbacks := make([]ModelRouteTarget, 0, len(rec.ChatFallbackModels))
	seenFallbacks := make(map[string]struct{}, len(rec.ChatFallbackModels))
	for _, item := range rec.ChatFallbackModels {
		pid, err := ValidateBoundedUsageIdentifier("chat_fallback_models provider_id", item.ProviderID)
		if err != nil {
			return TenantPolicyRecord{}, err
		}
		model, err := ValidateBoundedUsageIdentifier("chat_fallback_models model", item.Model)
		if err != nil {
			return TenantPolicyRecord{}, err
		}
		pairKey := pid + "\x00" + model
		if _, dup := seenFallbacks[pairKey]; dup {
			return TenantPolicyRecord{}, fmt.Errorf("%w: duplicate chat_fallback_models target (%q, %q)", ErrInvalidControlPlaneInput, pid, model)
		}
		seenFallbacks[pairKey] = struct{}{}
		cleanedFallbacks = append(cleanedFallbacks, ModelRouteTarget{
			ProviderID: pid,
			Model:      model,
		})
	}
	rec.ChatFallbackModels = cleanedFallbacks
	for _, opt := range []struct {
		name string
		val  *int64
	}{
		{"daily_token_limit", rec.DailyTokenLimit},
		{"monthly_token_limit", rec.MonthlyTokenLimit},
		{"daily_cost_limit_micros", rec.DailyCostLimitMicros},
		{"monthly_cost_limit_micros", rec.MonthlyCostLimitMicros},
	} {
		if opt.val != nil && *opt.val < 1 {
			return TenantPolicyRecord{}, fmt.Errorf("%w: %s must be >= 1", ErrInvalidControlPlaneInput, opt.name)
		}
	}
	if rec.BudgetWarnPercent == 0 {
		rec.BudgetWarnPercent = 80
	}
	if rec.BudgetWarnPercent < 1 || rec.BudgetWarnPercent > 99 {
		return TenantPolicyRecord{}, fmt.Errorf("%w: budget_warn_percent must be in 1..=99", ErrInvalidControlPlaneInput)
	}
	rec.BudgetExceededAction = strings.TrimSpace(rec.BudgetExceededAction)
	if rec.BudgetExceededAction == "" {
		rec.BudgetExceededAction = "degrade_to_retrieval"
	}
	if rec.BudgetExceededAction != "degrade_to_retrieval" && rec.BudgetExceededAction != "reject_429" {
		return TenantPolicyRecord{}, fmt.Errorf("%w: budget_exceeded_action must be degrade_to_retrieval or reject_429", ErrInvalidControlPlaneInput)
	}
	if rec.RerankerTopN != nil && (*rec.RerankerTopN < 1 || *rec.RerankerTopN > 100) {
		return TenantPolicyRecord{}, fmt.Errorf("%w: reranker_top_n must be within 1..=100", ErrInvalidControlPlaneInput)
	}
	if rec.ChunkMaxChars != nil && (*rec.ChunkMaxChars < 100 || *rec.ChunkMaxChars > 4000) {
		return TenantPolicyRecord{}, fmt.Errorf("%w: chunk_max_chars must be within 100..=4000", ErrInvalidControlPlaneInput)
	}
	if rec.ChunkOverlapChars != nil && (*rec.ChunkOverlapChars < 0 || *rec.ChunkOverlapChars > 1000) {
		return TenantPolicyRecord{}, fmt.Errorf("%w: chunk_overlap_chars must be within 0..=1000", ErrInvalidControlPlaneInput)
	}
	if rec.ChunkMaxChars != nil && rec.ChunkOverlapChars != nil && *rec.ChunkOverlapChars >= *rec.ChunkMaxChars {
		return TenantPolicyRecord{}, fmt.Errorf("%w: chunk_overlap_chars must be less than chunk_max_chars", ErrInvalidControlPlaneInput)
	}
	return rec, nil
}

// ValidateObservabilitySettings checks strict bounds for dynamic trace sampling and slow-query threshold.
func ValidateObservabilitySettings(rec RuntimeObservabilitySettings) (RuntimeObservabilitySettings, error) {
	if rec.TraceSampleRatio < 0.0 || rec.TraceSampleRatio > 1.0 || rec.TraceSampleRatio != rec.TraceSampleRatio {
		return RuntimeObservabilitySettings{}, fmt.Errorf("%w: trace_sample_ratio must be within 0.0..=1.0", ErrInvalidControlPlaneInput)
	}
	if rec.SlowQueryThresholdMs < 50 || rec.SlowQueryThresholdMs > 60000 {
		return RuntimeObservabilitySettings{}, fmt.Errorf("%w: slow_query_threshold_ms must be within 50..=60000", ErrInvalidControlPlaneInput)
	}
	return rec, nil
}

func validateOptionalModelIdentifier(field string, raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	val := *raw
	for _, r := range val {
		if r <= 0x1f || r == 0x7f {
			return nil, fmt.Errorf("%w: %s contains control characters", ErrInvalidControlPlaneInput, field)
		}
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return nil, nil
	}
	if len(trimmed) > maxUsageIdentifierLen {
		return nil, fmt.Errorf("%w: %s must be 1..=%d chars", ErrInvalidControlPlaneInput, field, maxUsageIdentifierLen)
	}
	return &trimmed, nil
}

func decodeChatFallbackModels(raw []byte) ([]ModelRouteTarget, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return []ModelRouteTarget{}, nil
	}
	var out []ModelRouteTarget
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode chat_fallback_models: %w", err)
	}
	if out == nil {
		out = []ModelRouteTarget{}
	}
	return out, nil
}

// ReplaceOrgMappings atomically replaces the active GitHub organization-to-tenant mapping table.
func (s *PostgresStore) ReplaceOrgMappings(ctx context.Context, mappings []OrgTenantMapping, expectedRevision *int64, actor ControlPlaneActor) ([]OrgTenantMapping, int64, error) {
	cleaned, err := ValidateAndCleanOrgMappings(mappings)
	if err != nil {
		return nil, 0, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentMaxRev int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(revision), 0) FROM org_tenant_mappings`).Scan(&currentMaxRev); err != nil {
		return nil, 0, err
	}
	if expectedRevision != nil && currentMaxRev != *expectedRevision {
		return nil, 0, ErrRevisionConflict
	}
	nextRev := currentMaxRev + 1

	// Auto-ensure referenced tenants exist so saving mappings for a brand-new tenant cannot violate FK.
	for _, m := range cleaned {
		if _, err := tx.Exec(ctx, `
			INSERT INTO tenants (tenant_id, display_name, status, revision, updated_at)
			VALUES ($1, $1, 'active', 1, NOW())
			ON CONFLICT (tenant_id) DO NOTHING
		`, m.TenantID); err != nil {
			return nil, 0, fmt.Errorf("ensure tenant %s: %w", m.TenantID, err)
		}
	}

	if _, err := tx.Exec(ctx, `DELETE FROM org_tenant_mappings`); err != nil {
		return nil, 0, fmt.Errorf("clear org mappings: %w", err)
	}
	saved := make([]OrgTenantMapping, 0, len(cleaned))
	for _, m := range cleaned {
		var row OrgTenantMapping
		if err := tx.QueryRow(ctx, `
			INSERT INTO org_tenant_mappings (provider, organization, tenant_id, permissions, data_scopes, enabled, revision, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
			RETURNING provider, organization, tenant_id, permissions, data_scopes, enabled, revision, updated_at
		`, m.Provider, m.Organization, m.TenantID, m.Permissions, m.DataScopes, m.Enabled, nextRev).Scan(
			&row.Provider, &row.Organization, &row.TenantID, &row.Permissions, &row.DataScopes, &row.Enabled, &row.Revision, &row.UpdatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("insert org mapping %s: %w", m.Organization, err)
		}
		saved = append(saved, row)
	}

	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "org_mapping", "global", "control_plane.org_mappings.replace", saved, actor)
	if err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, 0, err
	}
	return saved, globalRev, nil
}

func dedupTrimmed(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func (s *PostgresStore) listAllTenantPolicies(ctx context.Context) ([]TenantPolicyRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT tenant_id, quota_window_secs, quota_max_requests, quota_max_active,
		       max_iterations, max_tasks, max_candidates, max_limit,
		       default_answer_mode, require_grounding, max_sensitivity,
		       allowed_metadata_fields, chat_provider_id, chat_model, chat_fallback_models, prompt_profile_id,
		       daily_token_limit, monthly_token_limit, daily_cost_limit_micros, monthly_cost_limit_micros,
		       budget_warn_percent, budget_exceeded_action,
		       reranker_enabled, reranker_top_n, chunk_max_chars, chunk_overlap_chars,
		       revision, updated_at
		FROM tenant_policies
		ORDER BY tenant_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list tenant policies: %w", err)
	}
	defer rows.Close()
	out := make([]TenantPolicyRecord, 0)
	for rows.Next() {
		var r TenantPolicyRecord
		var rawFallbacks []byte
		if err := rows.Scan(
			&r.TenantID, &r.QuotaWindowSecs, &r.QuotaMaxRequests, &r.QuotaMaxActive,
			&r.MaxIterations, &r.MaxTasks, &r.MaxCandidates, &r.MaxLimit,
			&r.DefaultAnswerMode, &r.RequireGrounding, &r.MaxSensitivity,
			&r.AllowedMetadataFields, &r.ChatProviderID, &r.ChatModel, &rawFallbacks, &r.PromptProfileID,
			&r.DailyTokenLimit, &r.MonthlyTokenLimit, &r.DailyCostLimitMicros, &r.MonthlyCostLimitMicros,
			&r.BudgetWarnPercent, &r.BudgetExceededAction,
			&r.RerankerEnabled, &r.RerankerTopN, &r.ChunkMaxChars, &r.ChunkOverlapChars,
			&r.Revision, &r.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan tenant policy: %w", err)
		}
		fallbacks, err := decodeChatFallbackModels(rawFallbacks)
		if err != nil {
			return nil, err
		}
		r.ChatFallbackModels = fallbacks
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetTenantPolicy returns one tenant's policy record, or nil when using global defaults.
func (s *PostgresStore) GetTenantPolicy(ctx context.Context, tenantID string) (*TenantPolicyRecord, error) {
	var r TenantPolicyRecord
	var rawFallbacks []byte
	err := s.pool.QueryRow(ctx, `
		SELECT tenant_id, quota_window_secs, quota_max_requests, quota_max_active,
		       max_iterations, max_tasks, max_candidates, max_limit,
		       default_answer_mode, require_grounding, max_sensitivity,
		       allowed_metadata_fields, chat_provider_id, chat_model, chat_fallback_models, prompt_profile_id,
		       daily_token_limit, monthly_token_limit, daily_cost_limit_micros, monthly_cost_limit_micros,
		       budget_warn_percent, budget_exceeded_action,
		       reranker_enabled, reranker_top_n, chunk_max_chars, chunk_overlap_chars,
		       revision, updated_at
		FROM tenant_policies
		WHERE tenant_id = $1
	`, strings.TrimSpace(tenantID)).Scan(
		&r.TenantID, &r.QuotaWindowSecs, &r.QuotaMaxRequests, &r.QuotaMaxActive,
		&r.MaxIterations, &r.MaxTasks, &r.MaxCandidates, &r.MaxLimit,
		&r.DefaultAnswerMode, &r.RequireGrounding, &r.MaxSensitivity,
		&r.AllowedMetadataFields, &r.ChatProviderID, &r.ChatModel, &rawFallbacks, &r.PromptProfileID,
		&r.DailyTokenLimit, &r.MonthlyTokenLimit, &r.DailyCostLimitMicros, &r.MonthlyCostLimitMicros,
		&r.BudgetWarnPercent, &r.BudgetExceededAction,
		&r.RerankerEnabled, &r.RerankerTopN, &r.ChunkMaxChars, &r.ChunkOverlapChars,
		&r.Revision, &r.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get tenant policy: %w", err)
	}
	fallbacks, err := decodeChatFallbackModels(rawFallbacks)
	if err != nil {
		return nil, err
	}
	r.ChatFallbackModels = fallbacks
	return &r, nil
}

// UpsertTenantPolicy saves a tenant's dynamic policy with CAS and mandatory audit.
func (s *PostgresStore) UpsertTenantPolicy(ctx context.Context, rec TenantPolicyRecord, expectedRevision *int64, actor ControlPlaneActor) (TenantPolicyRecord, int64, error) {
	rec, err := ValidateAndNormalizeTenantPolicy(rec)
	if err != nil {
		return TenantPolicyRecord{}, 0, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TenantPolicyRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Auto-ensure tenant exists in registry.
	if _, err := tx.Exec(ctx, `
		INSERT INTO tenants (tenant_id, display_name, status, revision, updated_at)
		VALUES ($1, $1, 'active', 1, NOW())
		ON CONFLICT (tenant_id) DO NOTHING
	`, rec.TenantID); err != nil {
		return TenantPolicyRecord{}, 0, err
	}

	var currentRev int64
	err = tx.QueryRow(ctx, `SELECT revision FROM tenant_policies WHERE tenant_id = $1 FOR UPDATE`, rec.TenantID).Scan(&currentRev)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return TenantPolicyRecord{}, 0, err
	}
	if expectedRevision != nil {
		if !exists && *expectedRevision != 0 {
			return TenantPolicyRecord{}, 0, ErrRevisionConflict
		}
		if exists && currentRev != *expectedRevision {
			return TenantPolicyRecord{}, 0, ErrRevisionConflict
		}
	}
	nextRev := int64(1)
	if exists {
		nextRev = currentRev + 1
	}

	var saved TenantPolicyRecord
	fallbackJSON, err := json.Marshal(rec.ChatFallbackModels)
	if err != nil {
		return TenantPolicyRecord{}, 0, fmt.Errorf("marshal chat_fallback_models: %w", err)
	}
	var savedRawFallbacks []byte
	if err := tx.QueryRow(ctx, `
		INSERT INTO tenant_policies (
			tenant_id, quota_window_secs, quota_max_requests, quota_max_active,
			max_iterations, max_tasks, max_candidates, max_limit,
			default_answer_mode, require_grounding, max_sensitivity,
			allowed_metadata_fields, chat_provider_id, chat_model, chat_fallback_models, prompt_profile_id,
			daily_token_limit, monthly_token_limit, daily_cost_limit_micros, monthly_cost_limit_micros,
			budget_warn_percent, budget_exceeded_action,
			reranker_enabled, reranker_top_n, chunk_max_chars, chunk_overlap_chars,
			revision, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8,
			$9, $10, $11, $12, $13, $14, $15::jsonb, $16,
			$17, $18, $19, $20, $21, $22,
			$23, $24, $25, $26,
			$27, NOW()
		)
		ON CONFLICT (tenant_id) DO UPDATE SET
			quota_window_secs = EXCLUDED.quota_window_secs,
			quota_max_requests = EXCLUDED.quota_max_requests,
			quota_max_active = EXCLUDED.quota_max_active,
			max_iterations = EXCLUDED.max_iterations,
			max_tasks = EXCLUDED.max_tasks,
			max_candidates = EXCLUDED.max_candidates,
			max_limit = EXCLUDED.max_limit,
			default_answer_mode = EXCLUDED.default_answer_mode,
			require_grounding = EXCLUDED.require_grounding,
			max_sensitivity = EXCLUDED.max_sensitivity,
			allowed_metadata_fields = EXCLUDED.allowed_metadata_fields,
			chat_provider_id = EXCLUDED.chat_provider_id,
			chat_model = EXCLUDED.chat_model,
			chat_fallback_models = EXCLUDED.chat_fallback_models,
			prompt_profile_id = EXCLUDED.prompt_profile_id,
			daily_token_limit = EXCLUDED.daily_token_limit,
			monthly_token_limit = EXCLUDED.monthly_token_limit,
			daily_cost_limit_micros = EXCLUDED.daily_cost_limit_micros,
			monthly_cost_limit_micros = EXCLUDED.monthly_cost_limit_micros,
			budget_warn_percent = EXCLUDED.budget_warn_percent,
			budget_exceeded_action = EXCLUDED.budget_exceeded_action,
			reranker_enabled = EXCLUDED.reranker_enabled,
			reranker_top_n = EXCLUDED.reranker_top_n,
			chunk_max_chars = EXCLUDED.chunk_max_chars,
			chunk_overlap_chars = EXCLUDED.chunk_overlap_chars,
			revision = EXCLUDED.revision,
			updated_at = NOW()
		RETURNING tenant_id, quota_window_secs, quota_max_requests, quota_max_active,
		          max_iterations, max_tasks, max_candidates, max_limit,
		          default_answer_mode, require_grounding, max_sensitivity,
		          allowed_metadata_fields, chat_provider_id, chat_model, chat_fallback_models, prompt_profile_id,
		          daily_token_limit, monthly_token_limit, daily_cost_limit_micros, monthly_cost_limit_micros,
		          budget_warn_percent, budget_exceeded_action,
		          reranker_enabled, reranker_top_n, chunk_max_chars, chunk_overlap_chars,
		          revision, updated_at
	`, rec.TenantID, rec.QuotaWindowSecs, rec.QuotaMaxRequests, rec.QuotaMaxActive,
		rec.MaxIterations, rec.MaxTasks, rec.MaxCandidates, rec.MaxLimit,
		rec.DefaultAnswerMode, rec.RequireGrounding, rec.MaxSensitivity,
		rec.AllowedMetadataFields, rec.ChatProviderID, rec.ChatModel, fallbackJSON, rec.PromptProfileID,
		rec.DailyTokenLimit, rec.MonthlyTokenLimit, rec.DailyCostLimitMicros, rec.MonthlyCostLimitMicros,
		rec.BudgetWarnPercent, rec.BudgetExceededAction,
		rec.RerankerEnabled, rec.RerankerTopN, rec.ChunkMaxChars, rec.ChunkOverlapChars,
		nextRev,
	).Scan(
		&saved.TenantID, &saved.QuotaWindowSecs, &saved.QuotaMaxRequests, &saved.QuotaMaxActive,
		&saved.MaxIterations, &saved.MaxTasks, &saved.MaxCandidates, &saved.MaxLimit,
		&saved.DefaultAnswerMode, &saved.RequireGrounding, &saved.MaxSensitivity,
		&saved.AllowedMetadataFields, &saved.ChatProviderID, &saved.ChatModel, &savedRawFallbacks, &saved.PromptProfileID,
		&saved.DailyTokenLimit, &saved.MonthlyTokenLimit, &saved.DailyCostLimitMicros, &saved.MonthlyCostLimitMicros,
		&saved.BudgetWarnPercent, &saved.BudgetExceededAction,
		&saved.RerankerEnabled, &saved.RerankerTopN, &saved.ChunkMaxChars, &saved.ChunkOverlapChars,
		&saved.Revision, &saved.UpdatedAt,
	); err != nil {
		return TenantPolicyRecord{}, 0, fmt.Errorf("upsert tenant policy: %w", err)
	}
	fallbacks, err := decodeChatFallbackModels(savedRawFallbacks)
	if err != nil {
		return TenantPolicyRecord{}, 0, err
	}
	saved.ChatFallbackModels = fallbacks

	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "tenant_policy", saved.TenantID, "control_plane.tenant_policy.upsert", saved, actor)
	if err != nil {
		return TenantPolicyRecord{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TenantPolicyRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// ListPromptProfiles lists all registered synthesis prompt profiles.
func (s *PostgresStore) ListPromptProfiles(ctx context.Context) ([]PromptProfileRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT profile_id, name, system_prompt, temperature, max_context_chars, min_citations, revision, updated_at
		FROM prompt_profiles
		ORDER BY profile_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list prompt profiles: %w", err)
	}
	defer rows.Close()
	out := make([]PromptProfileRecord, 0)
	for rows.Next() {
		var r PromptProfileRecord
		if err := rows.Scan(&r.ProfileID, &r.Name, &r.SystemPrompt, &r.Temperature, &r.MaxContextChars, &r.MinCitations, &r.Revision, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan prompt profile: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertPromptProfile creates or updates a prompt profile with bounds validation, CAS, and audit.
func (s *PostgresStore) UpsertPromptProfile(ctx context.Context, rec PromptProfileRecord, expectedRevision *int64, actor ControlPlaneActor) (PromptProfileRecord, int64, error) {
	rec.ProfileID = strings.TrimSpace(rec.ProfileID)
	rec.Name = strings.TrimSpace(rec.Name)
	rec.SystemPrompt = strings.TrimSpace(rec.SystemPrompt)
	if rec.ProfileID == "" || len(rec.ProfileID) > 64 || rec.Name == "" || len(rec.Name) > 128 {
		return PromptProfileRecord{}, 0, fmt.Errorf("%w: profile_id and name must be non-empty", ErrInvalidControlPlaneInput)
	}
	if rec.SystemPrompt == "" || len(rec.SystemPrompt) > 8192 {
		return PromptProfileRecord{}, 0, fmt.Errorf("%w: system_prompt must be 1..=8192 bytes", ErrInvalidControlPlaneInput)
	}
	if rec.Temperature < 0 || rec.Temperature > 1 {
		return PromptProfileRecord{}, 0, fmt.Errorf("%w: temperature must be in 0.0..=1.0", ErrInvalidControlPlaneInput)
	}
	if rec.MaxContextChars < 500 || rec.MaxContextChars > 200000 {
		return PromptProfileRecord{}, 0, fmt.Errorf("%w: max_context_chars must be in 500..=200000", ErrInvalidControlPlaneInput)
	}
	if rec.MinCitations < 1 || rec.MinCitations > 10 {
		return PromptProfileRecord{}, 0, fmt.Errorf("%w: min_citations must be in 1..=10", ErrInvalidControlPlaneInput)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PromptProfileRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentRev int64
	err = tx.QueryRow(ctx, `SELECT revision FROM prompt_profiles WHERE profile_id = $1 FOR UPDATE`, rec.ProfileID).Scan(&currentRev)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return PromptProfileRecord{}, 0, err
	}
	if expectedRevision != nil {
		if !exists && *expectedRevision != 0 {
			return PromptProfileRecord{}, 0, ErrRevisionConflict
		}
		if exists && currentRev != *expectedRevision {
			return PromptProfileRecord{}, 0, ErrRevisionConflict
		}
	}
	nextRev := int64(1)
	if exists {
		nextRev = currentRev + 1
	}

	var saved PromptProfileRecord
	if err := tx.QueryRow(ctx, `
		INSERT INTO prompt_profiles (profile_id, name, system_prompt, temperature, max_context_chars, min_citations, revision, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
		ON CONFLICT (profile_id) DO UPDATE SET
			name = EXCLUDED.name,
			system_prompt = EXCLUDED.system_prompt,
			temperature = EXCLUDED.temperature,
			max_context_chars = EXCLUDED.max_context_chars,
			min_citations = EXCLUDED.min_citations,
			revision = EXCLUDED.revision,
			updated_at = NOW()
		RETURNING profile_id, name, system_prompt, temperature, max_context_chars, min_citations, revision, updated_at
	`, rec.ProfileID, rec.Name, rec.SystemPrompt, rec.Temperature, rec.MaxContextChars, rec.MinCitations, nextRev).Scan(
		&saved.ProfileID, &saved.Name, &saved.SystemPrompt, &saved.Temperature, &saved.MaxContextChars, &saved.MinCitations, &saved.Revision, &saved.UpdatedAt,
	); err != nil {
		return PromptProfileRecord{}, 0, fmt.Errorf("upsert prompt profile: %w", err)
	}

	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "prompt_profile", saved.ProfileID, "control_plane.prompt_profile.upsert", saved, actor)
	if err != nil {
		return PromptProfileRecord{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PromptProfileRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// DeletePromptProfile deletes a non-default prompt profile with audit tracking.
func (s *PostgresStore) DeletePromptProfile(ctx context.Context, profileID string, actor ControlPlaneActor) (int64, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" || profileID == "default-grounded" {
		return 0, fmt.Errorf("%w: default-grounded profile cannot be deleted", ErrInvalidControlPlaneInput)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `DELETE FROM prompt_profiles WHERE profile_id = $1`, profileID)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, ErrControlPlaneNotFound
	}
	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "prompt_profile", profileID, "control_plane.prompt_profile.delete", map[string]any{"deleted": true, "profile_id": profileID}, actor)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return globalRev, nil
}

// ListModelPricing returns all configured per-model pricing rows ordered deterministically.
func (s *PostgresStore) ListModelPricing(ctx context.Context) ([]ModelPricingRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT provider_id, model, input_cost_per_million_micros, output_cost_per_million_micros, updated_at
		FROM model_pricing
		ORDER BY provider_id ASC, model ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list model pricing: %w", err)
	}
	defer rows.Close()
	out := make([]ModelPricingRecord, 0)
	for rows.Next() {
		var r ModelPricingRecord
		if err := rows.Scan(&r.ProviderID, &r.Model, &r.InputCostPerMillionMicros, &r.OutputCostPerMillionMicros, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan model pricing: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertModelPricing creates or updates one model's unit pricing with audit and revision tracking.
func (s *PostgresStore) UpsertModelPricing(ctx context.Context, rec ModelPricingRecord, actor ControlPlaneActor) (ModelPricingRecord, int64, error) {
	rec, err := ValidateModelPricing(rec)
	if err != nil {
		return ModelPricingRecord{}, 0, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ModelPricingRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var saved ModelPricingRecord
	if err := tx.QueryRow(ctx, `
		INSERT INTO model_pricing (provider_id, model, input_cost_per_million_micros, output_cost_per_million_micros, updated_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (provider_id, model) DO UPDATE SET
			input_cost_per_million_micros = EXCLUDED.input_cost_per_million_micros,
			output_cost_per_million_micros = EXCLUDED.output_cost_per_million_micros,
			updated_at = NOW()
		RETURNING provider_id, model, input_cost_per_million_micros, output_cost_per_million_micros, updated_at
	`, rec.ProviderID, rec.Model, rec.InputCostPerMillionMicros, rec.OutputCostPerMillionMicros).Scan(
		&saved.ProviderID, &saved.Model, &saved.InputCostPerMillionMicros, &saved.OutputCostPerMillionMicros, &saved.UpdatedAt,
	); err != nil {
		return ModelPricingRecord{}, 0, fmt.Errorf("upsert model pricing: %w", err)
	}

	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "model_pricing", saved.ProviderID+"/"+saved.Model, "control_plane.model_pricing.upsert", saved, actor)
	if err != nil {
		return ModelPricingRecord{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ModelPricingRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// GetObservabilitySettings returns the singleton dynamic observability settings.
func (s *PostgresStore) GetObservabilitySettings(ctx context.Context) (RuntimeObservabilitySettings, error) {
	row, err := s.queries.GetObservabilitySettings(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return RuntimeObservabilitySettings{
			TraceSampleRatio:     1.0,
			SlowQueryThresholdMs: 1000,
			Revision:             1,
		}, nil
	}
	if err != nil {
		return RuntimeObservabilitySettings{}, fmt.Errorf("get observability settings: %w", err)
	}
	return RuntimeObservabilitySettings{
		TraceSampleRatio:     row.TraceSampleRatio,
		SlowQueryThresholdMs: int(row.SlowQueryThresholdMs),
		Revision:             row.Revision,
		UpdatedAt:            row.UpdatedAt.Time,
	}, nil
}

// UpsertObservabilitySettings updates the singleton dynamic observability settings with CAS and audit.
func (s *PostgresStore) UpsertObservabilitySettings(
	ctx context.Context,
	rec RuntimeObservabilitySettings,
	expectedRevision *int64,
	actor ControlPlaneActor,
) (RuntimeObservabilitySettings, int64, error) {
	rec, err := ValidateObservabilitySettings(rec)
	if err != nil {
		return RuntimeObservabilitySettings{}, 0, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RuntimeObservabilitySettings{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	qtx := s.queries.WithTx(tx)
	currentRev, err := qtx.LockObservabilitySettingsRevision(ctx)
	exists := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return RuntimeObservabilitySettings{}, 0, err
	}
	if expectedRevision != nil {
		if !exists && *expectedRevision != 0 && *expectedRevision != 1 {
			return RuntimeObservabilitySettings{}, 0, ErrRevisionConflict
		}
		if exists && currentRev != *expectedRevision {
			return RuntimeObservabilitySettings{}, 0, ErrRevisionConflict
		}
	}
	nextRev := int64(1)
	if exists {
		nextRev = currentRev + 1
	}
	savedRow, err := qtx.UpsertObservabilitySettings(ctx, db.UpsertObservabilitySettingsParams{
		TraceSampleRatio:     rec.TraceSampleRatio,
		SlowQueryThresholdMs: int32(rec.SlowQueryThresholdMs),
		Revision:             nextRev,
	})
	if err != nil {
		return RuntimeObservabilitySettings{}, 0, fmt.Errorf("upsert observability settings: %w", err)
	}
	saved := RuntimeObservabilitySettings{
		TraceSampleRatio:     savedRow.TraceSampleRatio,
		SlowQueryThresholdMs: int(savedRow.SlowQueryThresholdMs),
		Revision:             savedRow.Revision,
		UpdatedAt:            savedRow.UpdatedAt.Time,
	}
	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "observability_settings", "global", "control_plane.observability.upsert", saved, actor)
	if err != nil {
		return RuntimeObservabilitySettings{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RuntimeObservabilitySettings{}, 0, err
	}
	return saved, globalRev, nil
}

// GetRevision returns a single immutable control-plane revision by number, or nil if not found.
func (s *PostgresStore) GetRevision(ctx context.Context, revision int64) (*ControlPlaneRevision, error) {
	var r ControlPlaneRevision
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT revision, kind, target_id, payload_json, change_summary, actor_subject_fp, audit_event_id, created_at
		FROM control_plane_revisions
		WHERE revision = $1
	`, revision).Scan(&r.Revision, &r.Kind, &r.TargetID, &raw, &r.ChangeSummary, &r.ActorSubjectFP, &r.AuditEventID, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get revision: %w", err)
	}
	r.PayloadJSON = json.RawMessage(raw)
	return &r, nil
}

// ListRevisions returns recent control-plane revisions for diff & rollback.
func (s *PostgresStore) ListRevisions(ctx context.Context, kind, targetID string, limit int) ([]ControlPlaneRevision, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.pool.Query(ctx, `
		SELECT revision, kind, target_id, payload_json, change_summary, actor_subject_fp, audit_event_id, created_at
		FROM control_plane_revisions
		WHERE ($1 = '' OR kind = $1)
		  AND ($2 = '' OR target_id = $2)
		ORDER BY revision DESC
		LIMIT $3
	`, strings.TrimSpace(kind), strings.TrimSpace(targetID), limit)
	if err != nil {
		return nil, fmt.Errorf("list revisions: %w", err)
	}
	defer rows.Close()
	out := make([]ControlPlaneRevision, 0)
	for rows.Next() {
		var r ControlPlaneRevision
		var raw []byte
		if err := rows.Scan(&r.Revision, &r.Kind, &r.TargetID, &raw, &r.ChangeSummary, &r.ActorSubjectFP, &r.AuditEventID, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan revision: %w", err)
		}
		r.PayloadJSON = json.RawMessage(raw)
		out = append(out, r)
	}
	return out, rows.Err()
}

// RollbackRevision restores the exact snapshot captured at `revision` as a new forward revision.
func (s *PostgresStore) RollbackRevision(ctx context.Context, revision int64, actor ControlPlaneActor) (ControlPlaneRevision, error) {
	var src ControlPlaneRevision
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT revision, kind, target_id, payload_json, change_summary, actor_subject_fp, audit_event_id, created_at
		FROM control_plane_revisions
		WHERE revision = $1
	`, revision).Scan(&src.Revision, &src.Kind, &src.TargetID, &raw, &src.ChangeSummary, &src.ActorSubjectFP, &src.AuditEventID, &src.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ControlPlaneRevision{}, ErrControlPlaneNotFound
	}
	if err != nil {
		return ControlPlaneRevision{}, err
	}
	actor.ChangeSummary = fmt.Sprintf("rollback to revision %d (%s:%s)", revision, src.Kind, src.TargetID)
	var newRev int64
	switch src.Kind {
	case "tenant":
		var rec TenantRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return ControlPlaneRevision{}, err
		}
		_, newRev, err = s.UpsertTenant(ctx, rec, nil, actor)
	case "org_mapping":
		var mappings []OrgTenantMapping
		if err := json.Unmarshal(raw, &mappings); err != nil {
			return ControlPlaneRevision{}, err
		}
		_, newRev, err = s.ReplaceOrgMappings(ctx, mappings, nil, actor)
	case "tenant_policy":
		var rec TenantPolicyRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return ControlPlaneRevision{}, err
		}
		_, newRev, err = s.UpsertTenantPolicy(ctx, rec, nil, actor)
	case "prompt_profile":
		var rec PromptProfileRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return ControlPlaneRevision{}, err
		}
		if rec.ProfileID == "" {
			return ControlPlaneRevision{}, fmt.Errorf("%w: cannot rollback tombstone deletion", ErrInvalidControlPlaneInput)
		}
		_, newRev, err = s.UpsertPromptProfile(ctx, rec, nil, actor)
	case "model_pricing":
		var rec ModelPricingRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return ControlPlaneRevision{}, err
		}
		_, newRev, err = s.UpsertModelPricing(ctx, rec, actor)
	case "observability_settings":
		var rec RuntimeObservabilitySettings
		if err := json.Unmarshal(raw, &rec); err != nil {
			return ControlPlaneRevision{}, err
		}
		_, newRev, err = s.UpsertObservabilitySettings(ctx, rec, nil, actor)
	case "api_key":
		return ControlPlaneRevision{}, fmt.Errorf("%w: api_key revisions cannot be rolled back", ErrInvalidControlPlaneInput)
	case "model_provider", "oidc_provider":
		return ControlPlaneRevision{}, fmt.Errorf("%w: %s revisions cannot be rolled back because secrets are redacted", ErrInvalidControlPlaneInput, src.Kind)
	default:
		return ControlPlaneRevision{}, fmt.Errorf("%w: unsupported revision kind %q", ErrInvalidControlPlaneInput, src.Kind)
	}
	if err != nil {
		return ControlPlaneRevision{}, err
	}
	created, err := s.GetRevision(ctx, newRev)
	if err != nil || created == nil {
		return ControlPlaneRevision{Revision: newRev, Kind: src.Kind, TargetID: src.TargetID}, nil
	}
	return *created, nil
}

// ListAPIKeys returns tenant API key metadata and HMAC hashes (never plaintext), optionally filtered by tenant_id.
func (s *PostgresStore) ListAPIKeys(ctx context.Context, tenantID string) ([]TenantAPIKeyRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT key_id, tenant_id, name, key_prefix, key_hash,
		       permissions, data_scopes, status, expires_at, last_used_at,
		       created_by_fp, revoked_by_fp, revoked_at, revision, created_at
		FROM tenant_api_keys
		WHERE ($1 = '' OR tenant_id = $1)
		ORDER BY created_at DESC, key_id ASC
	`, strings.TrimSpace(tenantID))
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()
	out := make([]TenantAPIKeyRecord, 0)
	for rows.Next() {
		var r TenantAPIKeyRecord
		if err := rows.Scan(
			&r.KeyID, &r.TenantID, &r.Name, &r.KeyPrefix, &r.KeyHash,
			&r.Permissions, &r.DataScopes, &r.Status, &r.ExpiresAt, &r.LastUsedAt,
			&r.CreatedByFP, &r.RevokedByFP, &r.RevokedAt, &r.Revision, &r.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan api key: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetAPIKey returns one tenant API key metadata record by key_id, or nil if not found.
func (s *PostgresStore) GetAPIKey(ctx context.Context, keyID string) (*TenantAPIKeyRecord, error) {
	var r TenantAPIKeyRecord
	err := s.pool.QueryRow(ctx, `
		SELECT key_id, tenant_id, name, key_prefix, key_hash,
		       permissions, data_scopes, status, expires_at, last_used_at,
		       created_by_fp, revoked_by_fp, revoked_at, revision, created_at
		FROM tenant_api_keys
		WHERE key_id = $1
	`, strings.TrimSpace(keyID)).Scan(
		&r.KeyID, &r.TenantID, &r.Name, &r.KeyPrefix, &r.KeyHash,
		&r.Permissions, &r.DataScopes, &r.Status, &r.ExpiresAt, &r.LastUsedAt,
		&r.CreatedByFP, &r.RevokedByFP, &r.RevokedAt, &r.Revision, &r.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get api key: %w", err)
	}
	return &r, nil
}

// CreateAPIKey atomically persists a new tenant API key (prefix + HMAC hash only) and records
// a mandatory audit event and control-plane revision in the same PostgreSQL transaction.
func (s *PostgresStore) CreateAPIKey(ctx context.Context, rec TenantAPIKeyRecord, actor ControlPlaneActor) (TenantAPIKeyRecord, int64, error) {
	tid, name, perms, scopes, err := ValidateTenantAPIKeyInput(rec.TenantID, rec.Name, rec.Permissions, rec.DataScopes, rec.ExpiresAt)
	if err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	if !strings.HasPrefix(rec.KeyPrefix, "agx_") || len(rec.KeyPrefix) != 12 || len(rec.KeyHash) != 64 {
		return TenantAPIKeyRecord{}, 0, fmt.Errorf("%w: invalid key_prefix or key_hash", ErrInvalidControlPlaneInput)
	}
	keyID := strings.TrimSpace(rec.KeyID)
	if keyID == "" {
		keyID = randomHexID("key")
	}
	createdBy := clampText(rec.CreatedByFP, maxAuditFieldBytes)
	if createdBy == "" {
		createdBy = clampText(actor.SubjectFP, maxAuditFieldBytes)
	}
	if createdBy == "" {
		createdBy = "unknown"
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var tenantStatus string
	err = tx.QueryRow(ctx, `SELECT status FROM tenants WHERE tenant_id = $1 FOR SHARE`, tid).Scan(&tenantStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantAPIKeyRecord{}, 0, ErrControlPlaneNotFound
	}
	if err != nil {
		return TenantAPIKeyRecord{}, 0, fmt.Errorf("check tenant for api key: %w", err)
	}
	if tenantStatus != "active" {
		return TenantAPIKeyRecord{}, 0, fmt.Errorf("%w: cannot create API key for suspended tenant", ErrInvalidControlPlaneInput)
	}

	var saved TenantAPIKeyRecord
	if err := tx.QueryRow(ctx, `
		INSERT INTO tenant_api_keys (
			key_id, tenant_id, name, key_prefix, key_hash,
			permissions, data_scopes, status, expires_at,
			created_by_fp, revision, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9, 1, NOW())
		RETURNING key_id, tenant_id, name, key_prefix, key_hash,
		          permissions, data_scopes, status, expires_at, last_used_at,
		          created_by_fp, revoked_by_fp, revoked_at, revision, created_at
	`, keyID, tid, name, rec.KeyPrefix, rec.KeyHash, perms, scopes, rec.ExpiresAt, createdBy).Scan(
		&saved.KeyID, &saved.TenantID, &saved.Name, &saved.KeyPrefix, &saved.KeyHash,
		&saved.Permissions, &saved.DataScopes, &saved.Status, &saved.ExpiresAt, &saved.LastUsedAt,
		&saved.CreatedByFP, &saved.RevokedByFP, &saved.RevokedAt, &saved.Revision, &saved.CreatedAt,
	); err != nil {
		return TenantAPIKeyRecord{}, 0, fmt.Errorf("insert tenant api key: %w", err)
	}

	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "api_key", saved.KeyID, "control_plane.api_key.create", saved, actor)
	if err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// RotateAPIKey atomically revokes an active key and inserts a replacement key with fresh prefix/hash,
// enforcing tenant ownership, optional optimistic CAS revision, and mandatory audit logging.
func (s *PostgresStore) RotateAPIKey(
	ctx context.Context,
	keyID, requiredTenantID string,
	newKey TenantAPIKeyRecord,
	expectedRevision *int64,
	actor ControlPlaneActor,
) (TenantAPIKeyRecord, TenantAPIKeyRecord, int64, error) {
	keyID = strings.TrimSpace(keyID)
	requiredTenantID = strings.TrimSpace(requiredTenantID)
	if keyID == "" {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, fmt.Errorf("%w: key_id is required", ErrInvalidControlPlaneInput)
	}
	if !strings.HasPrefix(newKey.KeyPrefix, "agx_") || len(newKey.KeyPrefix) != 12 || len(newKey.KeyHash) != 64 {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, fmt.Errorf("%w: invalid replacement key_prefix or key_hash", ErrInvalidControlPlaneInput)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existing TenantAPIKeyRecord
	err = tx.QueryRow(ctx, `
		SELECT key_id, tenant_id, name, key_prefix, key_hash,
		       permissions, data_scopes, status, expires_at, last_used_at,
		       created_by_fp, revoked_by_fp, revoked_at, revision, created_at
		FROM tenant_api_keys
		WHERE key_id = $1
		FOR UPDATE
	`, keyID).Scan(
		&existing.KeyID, &existing.TenantID, &existing.Name, &existing.KeyPrefix, &existing.KeyHash,
		&existing.Permissions, &existing.DataScopes, &existing.Status, &existing.ExpiresAt, &existing.LastUsedAt,
		&existing.CreatedByFP, &existing.RevokedByFP, &existing.RevokedAt, &existing.Revision, &existing.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, ErrControlPlaneNotFound
	}
	if err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, err
	}
	if requiredTenantID != "" && existing.TenantID != requiredTenantID {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, ErrControlPlaneForbidden
	}
	if expectedRevision != nil && existing.Revision != *expectedRevision {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, ErrRevisionConflict
	}
	if existing.Status != "active" {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, fmt.Errorf("%w: cannot rotate a revoked API key", ErrInvalidControlPlaneInput)
	}

	var tenantStatus string
	err = tx.QueryRow(ctx, `SELECT status FROM tenants WHERE tenant_id = $1 FOR SHARE`, existing.TenantID).Scan(&tenantStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, ErrControlPlaneNotFound
	}
	if err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, fmt.Errorf("check tenant for api key rotation: %w", err)
	}
	if tenantStatus != "active" {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, fmt.Errorf("%w: cannot rotate API key for suspended tenant", ErrInvalidControlPlaneInput)
	}

	actorFP := clampText(actor.SubjectFP, maxAuditFieldBytes)
	if actorFP == "" {
		actorFP = "unknown"
	}

	targetName := strings.TrimSpace(newKey.Name)
	if targetName == "" {
		targetName = existing.Name
	}
	targetPerms := newKey.Permissions
	if len(targetPerms) == 0 {
		targetPerms = existing.Permissions
	}
	targetScopes := newKey.DataScopes
	if len(targetScopes) == 0 {
		targetScopes = existing.DataScopes
	}
	targetExp := newKey.ExpiresAt
	if targetExp == nil {
		targetExp = existing.ExpiresAt
	}
	tid, cleanName, cleanPerms, cleanScopes, err := ValidateTenantAPIKeyInput(existing.TenantID, targetName, targetPerms, targetScopes, targetExp)
	if err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, err
	}

	var revokedOld TenantAPIKeyRecord
	if err := tx.QueryRow(ctx, `
		UPDATE tenant_api_keys
		SET status = 'revoked',
		    revoked_by_fp = $2,
		    revoked_at = NOW(),
		    revision = revision + 1
		WHERE key_id = $1
		RETURNING key_id, tenant_id, name, key_prefix, key_hash,
		          permissions, data_scopes, status, expires_at, last_used_at,
		          created_by_fp, revoked_by_fp, revoked_at, revision, created_at
	`, existing.KeyID, actorFP).Scan(
		&revokedOld.KeyID, &revokedOld.TenantID, &revokedOld.Name, &revokedOld.KeyPrefix, &revokedOld.KeyHash,
		&revokedOld.Permissions, &revokedOld.DataScopes, &revokedOld.Status, &revokedOld.ExpiresAt, &revokedOld.LastUsedAt,
		&revokedOld.CreatedByFP, &revokedOld.RevokedByFP, &revokedOld.RevokedAt, &revokedOld.Revision, &revokedOld.CreatedAt,
	); err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, fmt.Errorf("revoke old api key during rotation: %w", err)
	}

	newKeyID := strings.TrimSpace(newKey.KeyID)
	if newKeyID == "" {
		newKeyID = randomHexID("key")
	}
	var createdNew TenantAPIKeyRecord
	if err := tx.QueryRow(ctx, `
		INSERT INTO tenant_api_keys (
			key_id, tenant_id, name, key_prefix, key_hash,
			permissions, data_scopes, status, expires_at,
			created_by_fp, revision, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9, 1, NOW())
		RETURNING key_id, tenant_id, name, key_prefix, key_hash,
		          permissions, data_scopes, status, expires_at, last_used_at,
		          created_by_fp, revoked_by_fp, revoked_at, revision, created_at
	`, newKeyID, tid, cleanName, newKey.KeyPrefix, newKey.KeyHash, cleanPerms, cleanScopes, targetExp, actorFP).Scan(
		&createdNew.KeyID, &createdNew.TenantID, &createdNew.Name, &createdNew.KeyPrefix, &createdNew.KeyHash,
		&createdNew.Permissions, &createdNew.DataScopes, &createdNew.Status, &createdNew.ExpiresAt, &createdNew.LastUsedAt,
		&createdNew.CreatedByFP, &createdNew.RevokedByFP, &createdNew.RevokedAt, &createdNew.Revision, &createdNew.CreatedAt,
	); err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, fmt.Errorf("insert rotated api key: %w", err)
	}

	payload := map[string]any{
		"revoked_key_id": revokedOld.KeyID,
		"new_key":        createdNew,
	}
	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "api_key", createdNew.KeyID, "control_plane.api_key.rotate", payload, actor)
	if err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TenantAPIKeyRecord{}, TenantAPIKeyRecord{}, 0, err
	}
	return revokedOld, createdNew, globalRev, nil
}

// RevokeAPIKey atomically transitions a tenant API key to revoked and records an audit event and revision.
func (s *PostgresStore) RevokeAPIKey(
	ctx context.Context,
	keyID, requiredTenantID string,
	expectedRevision *int64,
	actor ControlPlaneActor,
) (TenantAPIKeyRecord, int64, error) {
	keyID = strings.TrimSpace(keyID)
	requiredTenantID = strings.TrimSpace(requiredTenantID)
	if keyID == "" {
		return TenantAPIKeyRecord{}, 0, fmt.Errorf("%w: key_id is required", ErrInvalidControlPlaneInput)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existingTenant string
	var existingRev int64
	err = tx.QueryRow(ctx, `
		SELECT tenant_id, revision
		FROM tenant_api_keys
		WHERE key_id = $1
		FOR UPDATE
	`, keyID).Scan(&existingTenant, &existingRev)
	if errors.Is(err, pgx.ErrNoRows) {
		return TenantAPIKeyRecord{}, 0, ErrControlPlaneNotFound
	}
	if err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	if requiredTenantID != "" && existingTenant != requiredTenantID {
		return TenantAPIKeyRecord{}, 0, ErrControlPlaneForbidden
	}
	if expectedRevision != nil && existingRev != *expectedRevision {
		return TenantAPIKeyRecord{}, 0, ErrRevisionConflict
	}

	actorFP := clampText(actor.SubjectFP, maxAuditFieldBytes)
	if actorFP == "" {
		actorFP = "unknown"
	}

	var saved TenantAPIKeyRecord
	if err := tx.QueryRow(ctx, `
		UPDATE tenant_api_keys
		SET status = 'revoked',
		    revoked_by_fp = $2,
		    revoked_at = COALESCE(revoked_at, NOW()),
		    revision = revision + 1
		WHERE key_id = $1
		RETURNING key_id, tenant_id, name, key_prefix, key_hash,
		          permissions, data_scopes, status, expires_at, last_used_at,
		          created_by_fp, revoked_by_fp, revoked_at, revision, created_at
	`, keyID, actorFP).Scan(
		&saved.KeyID, &saved.TenantID, &saved.Name, &saved.KeyPrefix, &saved.KeyHash,
		&saved.Permissions, &saved.DataScopes, &saved.Status, &saved.ExpiresAt, &saved.LastUsedAt,
		&saved.CreatedByFP, &saved.RevokedByFP, &saved.RevokedAt, &saved.Revision, &saved.CreatedAt,
	); err != nil {
		return TenantAPIKeyRecord{}, 0, fmt.Errorf("revoke tenant api key: %w", err)
	}

	globalRev, _, err := insertControlPlaneAuditAndRevision(ctx, tx, "api_key", saved.KeyID, "control_plane.api_key.revoke", saved, actor)
	if err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TenantAPIKeyRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// CreateEmbeddingJob inserts a queued embedding job record.
func (s *PostgresStore) CreateEmbeddingJob(ctx context.Context, job EmbeddingJobRecord) (EmbeddingJobRecord, error) {
	if strings.TrimSpace(job.JobID) == "" {
		job.JobID = randomHexID("emb")
	}
	if job.MaxAttempts <= 0 {
		job.MaxAttempts = 5
	}
	var saved EmbeddingJobRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO embedding_jobs (
			job_id, tenant_id, data_scope, mode, target_model, status,
			total_docs, processed_docs, failed_docs,
			attempt, max_attempts, next_run_at, cursor_chunk_id,
			created_by_fp, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, 0, 0, $8, NOW(), '', $9, NOW(), NOW())
		RETURNING job_id, tenant_id, data_scope, mode, target_model, status,
		          total_docs, processed_docs, failed_docs, last_error_code,
		          lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
		          created_by_fp, created_at, updated_at, finished_at
	`, job.JobID, job.TenantID, job.DataScope, job.Mode, job.TargetModel, job.Status, job.TotalDocs, job.MaxAttempts, job.CreatedByFP).Scan(
		&saved.JobID, &saved.TenantID, &saved.DataScope, &saved.Mode, &saved.TargetModel, &saved.Status,
		&saved.TotalDocs, &saved.ProcessedDocs, &saved.FailedDocs, &saved.LastErrorCode,
		&saved.LeaseOwner, &saved.LeaseExpiresAt, &saved.Attempt, &saved.MaxAttempts, &saved.NextRunAt, &saved.CursorChunkID,
		&saved.CreatedByFP, &saved.CreatedAt, &saved.UpdatedAt, &saved.FinishedAt,
	)
	if err != nil {
		return EmbeddingJobRecord{}, fmt.Errorf("create embedding job: %w", err)
	}
	return saved, nil
}

// GetEmbeddingJob fetches one embedding job by ID.
func (s *PostgresStore) GetEmbeddingJob(ctx context.Context, jobID string) (*EmbeddingJobRecord, error) {
	var r EmbeddingJobRecord
	err := s.pool.QueryRow(ctx, `
		SELECT job_id, tenant_id, data_scope, mode, target_model, status,
		       total_docs, processed_docs, failed_docs, last_error_code,
		       lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
		       created_by_fp, created_at, updated_at, finished_at
		FROM embedding_jobs
		WHERE job_id = $1
	`, strings.TrimSpace(jobID)).Scan(
		&r.JobID, &r.TenantID, &r.DataScope, &r.Mode, &r.TargetModel, &r.Status,
		&r.TotalDocs, &r.ProcessedDocs, &r.FailedDocs, &r.LastErrorCode,
		&r.LeaseOwner, &r.LeaseExpiresAt, &r.Attempt, &r.MaxAttempts, &r.NextRunAt, &r.CursorChunkID,
		&r.CreatedByFP, &r.CreatedAt, &r.UpdatedAt, &r.FinishedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListEmbeddingJobs lists recent embedding jobs, optionally filtered by tenant_id.
func (s *PostgresStore) ListEmbeddingJobs(ctx context.Context, tenantID string, limit int) ([]EmbeddingJobRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.pool.Query(ctx, `
		SELECT job_id, tenant_id, data_scope, mode, target_model, status,
		       total_docs, processed_docs, failed_docs, last_error_code,
		       lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
		       created_by_fp, created_at, updated_at, finished_at
		FROM embedding_jobs
		WHERE ($1 = '' OR tenant_id = $1)
		ORDER BY created_at DESC
		LIMIT $2
	`, strings.TrimSpace(tenantID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EmbeddingJobRecord, 0)
	for rows.Next() {
		var r EmbeddingJobRecord
		if err := rows.Scan(
			&r.JobID, &r.TenantID, &r.DataScope, &r.Mode, &r.TargetModel, &r.Status,
			&r.TotalDocs, &r.ProcessedDocs, &r.FailedDocs, &r.LastErrorCode,
			&r.LeaseOwner, &r.LeaseExpiresAt, &r.Attempt, &r.MaxAttempts, &r.NextRunAt, &r.CursorChunkID,
			&r.CreatedByFP, &r.CreatedAt, &r.UpdatedAt, &r.FinishedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CancelEmbeddingJob transitions a queued or running embedding job to cancelled while preserving progress counters.
func (s *PostgresStore) CancelEmbeddingJob(ctx context.Context, jobID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE embedding_jobs
		SET status = 'cancelled',
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    updated_at = NOW(),
		    finished_at = NOW()
		WHERE job_id = $1 AND status IN ('queued', 'running')
	`, jobID)
	return err
}

// RecoverInterruptedEmbeddingJobs safely re-queues legacy running rows that have no lease timestamp
// without disturbing queued jobs or active leased jobs owned by live replicas.
func (s *PostgresStore) RecoverInterruptedEmbeddingJobs(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE embedding_jobs
		SET status = 'queued',
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    next_run_at = NOW(),
		    updated_at = NOW()
		WHERE status = 'running' AND lease_expires_at IS NULL
	`)
	if err != nil {
		return 0, fmt.Errorf("recover interrupted embedding jobs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ClaimNextEmbeddingJob atomically claims one queued (due) or stale-leased running embedding job
// using PostgreSQL FOR UPDATE SKIP LOCKED so concurrent replicas never double-claim a job,
// and terminates expired running jobs that have exhausted max_attempts.
func (s *PostgresStore) ClaimNextEmbeddingJob(ctx context.Context, workerID string, leaseTTL time.Duration) (*EmbeddingJobRecord, error) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return nil, ErrInvalidControlPlaneInput
	}
	leaseMs := leaseTTL.Milliseconds()
	if leaseMs < 100 {
		leaseMs = 30000
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			rbCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = tx.Rollback(rbCtx)
		}
	}()

	if _, err := tx.Exec(ctx, `
		UPDATE embedding_jobs
		SET status = 'failed',
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    last_error_code = COALESCE(NULLIF(last_error_code, ''), 'lease_expired_max_attempts'),
		    finished_at = NOW(),
		    updated_at = NOW()
		WHERE job_id IN (
			SELECT job_id
			FROM embedding_jobs
			WHERE status = 'running'
			  AND (lease_expires_at IS NULL OR lease_expires_at < NOW())
			  AND attempt >= max_attempts
			FOR UPDATE SKIP LOCKED
		)
	`); err != nil {
		return nil, err
	}

	var jobID string
	err = tx.QueryRow(ctx, `
		SELECT job_id
		FROM embedding_jobs
		WHERE (
			(status = 'queued' AND next_run_at <= NOW())
			OR (status = 'running' AND (lease_expires_at IS NULL OR lease_expires_at < NOW()))
		)
		  AND attempt < max_attempts
		ORDER BY created_at ASC, job_id ASC
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	`).Scan(&jobID)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		committed = true
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var r EmbeddingJobRecord
	err = tx.QueryRow(ctx, `
		UPDATE embedding_jobs
		SET status = 'running',
		    lease_owner = $2,
		    lease_expires_at = NOW() + ($3::bigint * INTERVAL '1 millisecond'),
		    attempt = attempt + 1,
		    updated_at = NOW()
		WHERE job_id = $1
		RETURNING job_id, tenant_id, data_scope, mode, target_model, status,
		          total_docs, processed_docs, failed_docs, last_error_code,
		          lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
		          created_by_fp, created_at, updated_at, finished_at
	`, jobID, workerID, leaseMs).Scan(
		&r.JobID, &r.TenantID, &r.DataScope, &r.Mode, &r.TargetModel, &r.Status,
		&r.TotalDocs, &r.ProcessedDocs, &r.FailedDocs, &r.LastErrorCode,
		&r.LeaseOwner, &r.LeaseExpiresAt, &r.Attempt, &r.MaxAttempts, &r.NextRunAt, &r.CursorChunkID,
		&r.CreatedByFP, &r.CreatedAt, &r.UpdatedAt, &r.FinishedAt,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	committed = true
	return &r, nil
}

// RenewEmbeddingJobLease extends lease_expires_at if and only if (workerID, attempt) still owns an active lease.
func (s *PostgresStore) RenewEmbeddingJobLease(ctx context.Context, jobID, workerID string, attempt int, leaseTTL time.Duration) (bool, error) {
	leaseMs := leaseTTL.Milliseconds()
	if leaseMs < 100 {
		leaseMs = 30000
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE embedding_jobs
		SET lease_expires_at = NOW() + ($4::bigint * INTERVAL '1 millisecond'),
		    updated_at = NOW()
		WHERE job_id = $1
		  AND status = 'running'
		  AND lease_owner = $2
		  AND attempt = $3
		  AND lease_expires_at > NOW()
	`, jobID, workerID, attempt, leaseMs)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// CountChunksForEmbedding counts document_chunks targeted by a backfill/reindex job.
func (s *PostgresStore) CountChunksForEmbedding(ctx context.Context, tenantID, dataScope, mode string) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM document_chunks
		WHERE tenant_id = $1
		  AND ($2 = '' OR data_scope = $2)
		  AND ($3 = 'reindex_all' OR embedding IS NULL)
	`, strings.TrimSpace(tenantID), strings.TrimSpace(dataScope), mode).Scan(&count)
	return count, err
}

// ListChunksForEmbeddingBatch keyset-paginates document_chunks to embed after cursorChunkID.
func (s *PostgresStore) ListChunksForEmbeddingBatch(ctx context.Context, tenantID, dataScope, mode, cursorChunkID string, batchSize int) ([]EmbeddingChunkItem, error) {
	if batchSize <= 0 || batchSize > 64 {
		batchSize = 16
	}
	rows, err := s.pool.Query(ctx, `
		SELECT c.id, c.document_id, c.chunk_index, c.heading_path, d.title, c.content
		FROM document_chunks c
		JOIN documents d ON d.id = c.document_id AND d.tenant_id = c.tenant_id
		WHERE c.tenant_id = $1
		  AND ($2 = '' OR c.data_scope = $2)
		  AND ($3 = 'reindex_all' OR c.embedding IS NULL)
		  AND c.id > $4
		ORDER BY c.id ASC
		LIMIT $5
	`, strings.TrimSpace(tenantID), strings.TrimSpace(dataScope), mode, cursorChunkID, batchSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EmbeddingChunkItem, 0, batchSize)
	for rows.Next() {
		var item EmbeddingChunkItem
		if err := rows.Scan(&item.ChunkID, &item.DocumentID, &item.ChunkIndex, &item.HeadingPath, &item.Title, &item.Content); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CommitEmbeddingBatchAndAdvance atomically validates the worker's lease fence (status, owner, attempt, expiry),
// updates each document's parent row (when ChunkIndex == 0) immediately before its document_chunks rows in
// (DocumentID ASC, ChunkIndex ASC, ChunkID ASC) order to match UpsertDocumentWithChunks/UpsertBatch per-document
// lock ordering and prevent AB-BA deadlocks, and advances job progress.
func (s *PostgresStore) CommitEmbeddingBatchAndAdvance(
	ctx context.Context,
	jobID, workerID string,
	attempt int,
	updates []ChunkEmbeddingUpdate,
	processedDelta, failedDelta int,
	nextCursor string,
	lastErrCode *string,
) error {
	expectedDims := s.expectedEmbeddingDims()
	for _, u := range updates {
		if err := ValidateVectorDims(u.VectorLiteral, expectedDims); err != nil {
			return err
		}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			rbCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = tx.Rollback(rbCtx)
		}
	}()

	var lockedJobID string
	err = tx.QueryRow(ctx, `
		SELECT job_id
		FROM embedding_jobs
		WHERE job_id = $1
		  AND status = 'running'
		  AND lease_owner = $2
		  AND attempt = $3
		  AND lease_expires_at > NOW()
		FOR UPDATE
	`, jobID, workerID, attempt).Scan(&lockedJobID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrJobLeaseLost
	}
	if err != nil {
		return err
	}

	ordered := make([]ChunkEmbeddingUpdate, len(updates))
	copy(ordered, updates)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].DocumentID != ordered[j].DocumentID {
			return ordered[i].DocumentID < ordered[j].DocumentID
		}
		if ordered[i].ChunkIndex != ordered[j].ChunkIndex {
			return ordered[i].ChunkIndex < ordered[j].ChunkIndex
		}
		return ordered[i].ChunkID < ordered[j].ChunkID
	})
	syncedParents := make(map[string]struct{}, len(ordered))
	for _, u := range ordered {
		docID := strings.TrimSpace(u.DocumentID)
		if docID != "" {
			if _, alreadySynced := syncedParents[docID]; !alreadySynced {
				if u.ChunkIndex == 0 {
					if _, err := tx.Exec(ctx, `
						UPDATE documents
						SET embedding = $3::vector, updated_at = NOW()
						WHERE tenant_id = $1 AND id = $2
					`, u.TenantID, docID, u.VectorLiteral); err != nil {
						return err
					}
				} else {
					if _, err := tx.Exec(ctx, `
						UPDATE documents
						SET embedding = $3::vector, updated_at = NOW()
						WHERE tenant_id = $1 AND id = $2 AND embedding IS NULL
					`, u.TenantID, docID, u.VectorLiteral); err != nil {
						return err
					}
				}
				syncedParents[docID] = struct{}{}
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE document_chunks
			SET embedding = $3::vector, updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2
		`, u.TenantID, u.ChunkID, u.VectorLiteral); err != nil {
			return err
		}
	}

	tag, err := tx.Exec(ctx, `
		UPDATE embedding_jobs
		SET processed_docs = processed_docs + $4,
		    failed_docs = failed_docs + $5,
		    total_docs = GREATEST(total_docs, processed_docs + $4 + failed_docs + $5),
		    cursor_chunk_id = $6,
		    last_error_code = COALESCE($7, last_error_code),
		    updated_at = NOW()
		WHERE job_id = $1
		  AND status = 'running'
		  AND lease_owner = $2
		  AND attempt = $3
		  AND lease_expires_at > NOW()
	`, jobID, workerID, attempt, processedDelta, failedDelta, nextCursor, lastErrCode)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrJobLeaseLost
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

// CompleteEmbeddingJob marks a running job owned by (workerID, attempt) with an active lease as completed (or failed if all failed)
// and releases its lease.
func (s *PostgresStore) CompleteEmbeddingJob(ctx context.Context, jobID, workerID string, attempt int) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE embedding_jobs
		SET status = CASE WHEN failed_docs > 0 AND processed_docs = 0 THEN 'failed' ELSE 'completed' END,
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    updated_at = NOW(),
		    finished_at = NOW()
		WHERE job_id = $1
		  AND status = 'running'
		  AND lease_owner = $2
		  AND attempt = $3
		  AND lease_expires_at > NOW()
	`, jobID, workerID, attempt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RescheduleOrFailEmbeddingJob transitions a running job owned by (workerID, attempt) with an active lease either back to 'queued'
// with exponential backoff or to terminal 'failed' once attempt >= max_attempts.
func (s *PostgresStore) RescheduleOrFailEmbeddingJob(
	ctx context.Context,
	jobID, workerID string,
	attempt int,
	lastErrCode string,
	backoff time.Duration,
) (bool, error) {
	backoffMs := backoff.Milliseconds()
	if backoffMs < 0 {
		backoffMs = 0
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE embedding_jobs
		SET status = CASE WHEN attempt >= max_attempts THEN 'failed' ELSE 'queued' END,
		    last_error_code = $4,
		    lease_owner = NULL,
		    lease_expires_at = NULL,
		    next_run_at = CASE WHEN attempt >= max_attempts THEN next_run_at ELSE NOW() + ($5::bigint * INTERVAL '1 millisecond') END,
		    finished_at = CASE WHEN attempt >= max_attempts THEN NOW() ELSE NULL END,
		    updated_at = NOW()
		WHERE job_id = $1
		  AND status = 'running'
		  AND lease_owner = $2
		  AND attempt = $3
		  AND lease_expires_at > NOW()
	`, jobID, workerID, attempt, lastErrCode, backoffMs)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
