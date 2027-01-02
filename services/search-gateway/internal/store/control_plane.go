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
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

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
	qtx *db.Queries,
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
	var tenantFP pgtype.Text
	if strings.TrimSpace(actor.TenantFP) != "" {
		tenantFP = pgtype.Text{String: clampText(actor.TenantFP, maxAuditFieldBytes), Valid: true}
	}
	var policyVer pgtype.Text
	if strings.TrimSpace(actor.PolicyVersion) != "" {
		policyVer = pgtype.Text{String: clampText(actor.PolicyVersion, maxAuditFieldBytes), Valid: true}
	}

	if err := qtx.InsertControlPlaneAuditEvent(ctx, db.InsertControlPlaneAuditEventParams{
		EventID:            auditID,
		RequestID:          reqID,
		TraceID:            traceID,
		TenantFingerprint:  tenantFP,
		SubjectFingerprint: subFP,
		PolicyVersion:      policyVer,
		Operation:          clampText(operation, maxAuditFieldBytes),
		Reason:             summary,
	}); err != nil {
		return 0, "", fmt.Errorf("insert control plane audit event: %w", err)
	}

	rev, err := qtx.InsertControlPlaneRevision(ctx, db.InsertControlPlaneRevisionParams{
		Kind:           kind,
		TargetID:       targetID,
		PayloadJson:    encoded,
		ChangeSummary:  summary,
		ActorSubjectFp: subFP,
		AuditEventID:   auditID,
	})
	if err != nil {
		return 0, "", fmt.Errorf("insert control plane revision: %w", err)
	}
	return rev, auditID, nil
}

// GetControlPlaneSnapshot returns the full control-plane state if newer than sinceRevision.
func (s *PostgresStore) GetControlPlaneSnapshot(ctx context.Context, sinceRevision int64) (*ControlPlaneSnapshot, bool, error) {
	latestRev, err := s.queries.GetLatestControlPlaneRevision(ctx)
	if err != nil {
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
	rows, err := s.queries.ListTenants(ctx)
	if err != nil {
		return nil, fmt.Errorf("list tenants: %w", err)
	}
	out := make([]TenantRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, TenantRecord{
			TenantID:    r.TenantID,
			DisplayName: r.DisplayName,
			Status:      r.Status,
			Revision:    r.Revision,
			UpdatedAt:   r.UpdatedAt,
		})
	}
	return out, nil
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

	var (
		saved     TenantRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		currentRev, err := qtx.LockTenantRevision(ctx, rec.TenantID)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if expectedRevision != nil {
			if !exists && *expectedRevision != 0 {
				return ErrRevisionConflict
			}
			if exists && currentRev != *expectedRevision {
				return ErrRevisionConflict
			}
		}

		nextRev := int64(1)
		if exists {
			nextRev = currentRev + 1
		}
		row, err := qtx.UpsertTenant(ctx, db.UpsertTenantParams{
			TenantID:    rec.TenantID,
			DisplayName: rec.DisplayName,
			Status:      rec.Status,
			Revision:    nextRev,
		})
		if err != nil {
			return fmt.Errorf("upsert tenant: %w", err)
		}
		saved = TenantRecord{
			TenantID:    row.TenantID,
			DisplayName: row.DisplayName,
			Status:      row.Status,
			Revision:    row.Revision,
			UpdatedAt:   row.UpdatedAt,
		}

		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "tenant", saved.TenantID, "control_plane.tenant.upsert", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return TenantRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// ListOrgMappings returns all organization-to-tenant mappings and the latest mapping revision.
func (s *PostgresStore) ListOrgMappings(ctx context.Context) ([]OrgTenantMapping, int64, error) {
	rows, err := s.queries.ListOrgMappings(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("list org mappings: %w", err)
	}
	out := make([]OrgTenantMapping, 0, len(rows))
	var maxRev int64
	for _, r := range rows {
		m := OrgTenantMapping{
			Provider:     r.Provider,
			Organization: r.Organization,
			TenantID:     r.TenantID,
			Permissions:  r.Permissions,
			DataScopes:   r.DataScopes,
			Enabled:      r.Enabled,
			Revision:     r.Revision,
			UpdatedAt:    r.UpdatedAt,
		}
		if strings.TrimSpace(m.Provider) == "" {
			m.Provider = "github"
		}
		if m.Revision > maxRev {
			maxRev = m.Revision
		}
		out = append(out, m)
	}
	return out, maxRev, nil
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
		if opt.val != nil && (*opt.val < 1 || *opt.val > math.MaxInt32) {
			return TenantPolicyRecord{}, fmt.Errorf("%w: %s must be in 1..=%d", ErrInvalidControlPlaneInput, opt.name, math.MaxInt32)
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

	var (
		saved     []OrgTenantMapping
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		currentMaxRev, err := qtx.GetMaxOrgMappingRevision(ctx)
		if err != nil {
			return err
		}
		if expectedRevision != nil && currentMaxRev != *expectedRevision {
			return ErrRevisionConflict
		}
		nextRev := currentMaxRev + 1

		for _, m := range cleaned {
			if err := qtx.EnsureTenantExists(ctx, m.TenantID); err != nil {
				return fmt.Errorf("ensure tenant %s: %w", m.TenantID, err)
			}
		}

		if err := qtx.ClearOrgMappings(ctx); err != nil {
			return fmt.Errorf("clear org mappings: %w", err)
		}
		saved = make([]OrgTenantMapping, 0, len(cleaned))
		for _, m := range cleaned {
			row, err := qtx.InsertOrgMapping(ctx, db.InsertOrgMappingParams{
				Provider:     m.Provider,
				Organization: m.Organization,
				TenantID:     m.TenantID,
				Permissions:  m.Permissions,
				DataScopes:   m.DataScopes,
				Enabled:      m.Enabled,
				Revision:     nextRev,
			})
			if err != nil {
				return fmt.Errorf("insert org mapping %s: %w", m.Organization, err)
			}
			saved = append(saved, OrgTenantMapping{
				Provider:     row.Provider,
				Organization: row.Organization,
				TenantID:     row.TenantID,
				Permissions:  row.Permissions,
				DataScopes:   row.DataScopes,
				Enabled:      row.Enabled,
				Revision:     row.Revision,
				UpdatedAt:    row.UpdatedAt,
			})
		}

		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "org_mapping", "global", "control_plane.org_mappings.replace", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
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

func tenantPolicyFromDB(r db.TenantPolicy) (TenantPolicyRecord, error) {
	fallbacks, err := decodeChatFallbackModels(r.ChatFallbackModels)
	if err != nil {
		return TenantPolicyRecord{}, err
	}
	return TenantPolicyRecord{
		TenantID:               r.TenantID,
		QuotaWindowSecs:        intPtrFromPgInt4(r.QuotaWindowSecs),
		QuotaMaxRequests:       intPtrFromPgInt4(r.QuotaMaxRequests),
		QuotaMaxActive:         intPtrFromPgInt4(r.QuotaMaxActive),
		MaxIterations:          intPtrFromPgInt4(r.MaxIterations),
		MaxTasks:               intPtrFromPgInt4(r.MaxTasks),
		MaxCandidates:          intPtrFromPgInt4(r.MaxCandidates),
		MaxLimit:               intPtrFromPgInt4(r.MaxLimit),
		DefaultAnswerMode:      r.DefaultAnswerMode,
		RequireGrounding:       r.RequireGrounding,
		MaxSensitivity:         r.MaxSensitivity,
		AllowedMetadataFields:  r.AllowedMetadataFields,
		ChatProviderID:         strPtrFromPgText(r.ChatProviderID),
		ChatModel:              strPtrFromPgText(r.ChatModel),
		ChatFallbackModels:     fallbacks,
		PromptProfileID:        strPtrFromPgText(r.PromptProfileID),
		DailyTokenLimit:        int64PtrFromPgInt8(r.DailyTokenLimit),
		MonthlyTokenLimit:      int64PtrFromPgInt8(r.MonthlyTokenLimit),
		DailyCostLimitMicros:   int64PtrFromPgInt8(r.DailyCostLimitMicros),
		MonthlyCostLimitMicros: int64PtrFromPgInt8(r.MonthlyCostLimitMicros),
		BudgetWarnPercent:      int(r.BudgetWarnPercent),
		BudgetExceededAction:   r.BudgetExceededAction,
		RerankerEnabled:        boolPtrFromPgBool(r.RerankerEnabled),
		RerankerTopN:           intPtrFromPgInt4(r.RerankerTopN),
		ChunkMaxChars:          intPtrFromPgInt4(r.ChunkMaxChars),
		ChunkOverlapChars:      intPtrFromPgInt4(r.ChunkOverlapChars),
		Revision:               r.Revision,
		UpdatedAt:              r.UpdatedAt,
	}, nil
}

func (s *PostgresStore) listAllTenantPolicies(ctx context.Context) ([]TenantPolicyRecord, error) {
	rows, err := s.queries.ListTenantPolicies(ctx)
	if err != nil {
		return nil, fmt.Errorf("list tenant policies: %w", err)
	}
	out := make([]TenantPolicyRecord, 0, len(rows))
	for _, r := range rows {
		rec, err := tenantPolicyFromDB(r)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

// GetTenantPolicy returns one tenant's policy record, or nil when using global defaults.
func (s *PostgresStore) GetTenantPolicy(ctx context.Context, tenantID string) (*TenantPolicyRecord, error) {
	row, err := s.queries.GetTenantPolicy(ctx, strings.TrimSpace(tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get tenant policy: %w", err)
	}
	rec, err := tenantPolicyFromDB(row)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

// UpsertTenantPolicy saves a tenant's dynamic policy with CAS and mandatory audit.
func (s *PostgresStore) UpsertTenantPolicy(ctx context.Context, rec TenantPolicyRecord, expectedRevision *int64, actor ControlPlaneActor) (TenantPolicyRecord, int64, error) {
	rec, err := ValidateAndNormalizeTenantPolicy(rec)
	if err != nil {
		return TenantPolicyRecord{}, 0, err
	}

	fallbackJSON, err := json.Marshal(rec.ChatFallbackModels)
	if err != nil {
		return TenantPolicyRecord{}, 0, fmt.Errorf("marshal chat_fallback_models: %w", err)
	}

	var (
		saved     TenantPolicyRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		if err := qtx.EnsureTenantExists(ctx, rec.TenantID); err != nil {
			return err
		}
		currentRev, err := qtx.LockTenantPolicyRevision(ctx, rec.TenantID)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if expectedRevision != nil {
			if !exists && *expectedRevision != 0 {
				return ErrRevisionConflict
			}
			if exists && currentRev != *expectedRevision {
				return ErrRevisionConflict
			}
		}
		nextRev := int64(1)
		if exists {
			nextRev = currentRev + 1
		}

		row, err := qtx.UpsertTenantPolicy(ctx, db.UpsertTenantPolicyParams{
			TenantID:               rec.TenantID,
			QuotaWindowSecs:        pgInt4FromPtr(rec.QuotaWindowSecs),
			QuotaMaxRequests:       pgInt4FromPtr(rec.QuotaMaxRequests),
			QuotaMaxActive:         pgInt4FromPtr(rec.QuotaMaxActive),
			MaxIterations:          pgInt4FromPtr(rec.MaxIterations),
			MaxTasks:               pgInt4FromPtr(rec.MaxTasks),
			MaxCandidates:          pgInt4FromPtr(rec.MaxCandidates),
			MaxLimit:               pgInt4FromPtr(rec.MaxLimit),
			DefaultAnswerMode:      rec.DefaultAnswerMode,
			RequireGrounding:       rec.RequireGrounding,
			MaxSensitivity:         rec.MaxSensitivity,
			AllowedMetadataFields:  rec.AllowedMetadataFields,
			ChatProviderID:         pgTextFromPtr(rec.ChatProviderID),
			ChatModel:              pgTextFromPtr(rec.ChatModel),
			ChatFallbackModels:     fallbackJSON,
			PromptProfileID:        pgTextFromPtr(rec.PromptProfileID),
			DailyTokenLimit:        pgInt8FromPtr(rec.DailyTokenLimit),
			MonthlyTokenLimit:      pgInt8FromPtr(rec.MonthlyTokenLimit),
			DailyCostLimitMicros:   pgInt8FromPtr(rec.DailyCostLimitMicros),
			MonthlyCostLimitMicros: pgInt8FromPtr(rec.MonthlyCostLimitMicros),
			BudgetWarnPercent:      int32(rec.BudgetWarnPercent),
			BudgetExceededAction:   rec.BudgetExceededAction,
			RerankerEnabled:        pgBoolFromPtr(rec.RerankerEnabled),
			RerankerTopN:           pgInt4FromPtr(rec.RerankerTopN),
			ChunkMaxChars:          pgInt4FromPtr(rec.ChunkMaxChars),
			ChunkOverlapChars:      pgInt4FromPtr(rec.ChunkOverlapChars),
			Revision:               nextRev,
		})
		if err != nil {
			return fmt.Errorf("upsert tenant policy: %w", err)
		}
		saved, err = tenantPolicyFromDB(row)
		if err != nil {
			return err
		}

		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "tenant_policy", saved.TenantID, "control_plane.tenant_policy.upsert", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return TenantPolicyRecord{}, 0, err
	}
	return saved, globalRev, nil
}

// ListPromptProfiles lists all registered synthesis prompt profiles.
func (s *PostgresStore) ListPromptProfiles(ctx context.Context) ([]PromptProfileRecord, error) {
	rows, err := s.queries.ListPromptProfiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("list prompt profiles: %w", err)
	}
	out := make([]PromptProfileRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, PromptProfileRecord{
			ProfileID:       r.ProfileID,
			Name:            r.Name,
			SystemPrompt:    r.SystemPrompt,
			Temperature:     r.Temperature,
			MaxContextChars: int(r.MaxContextChars),
			MinCitations:    int(r.MinCitations),
			Revision:        r.Revision,
			UpdatedAt:       r.UpdatedAt,
		})
	}
	return out, nil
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

	var (
		saved     PromptProfileRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		currentRev, err := qtx.LockPromptProfileRevision(ctx, rec.ProfileID)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if expectedRevision != nil {
			if !exists && *expectedRevision != 0 {
				return ErrRevisionConflict
			}
			if exists && currentRev != *expectedRevision {
				return ErrRevisionConflict
			}
		}
		nextRev := int64(1)
		if exists {
			nextRev = currentRev + 1
		}

		row, err := qtx.UpsertPromptProfile(ctx, db.UpsertPromptProfileParams{
			ProfileID:       rec.ProfileID,
			Name:            rec.Name,
			SystemPrompt:    rec.SystemPrompt,
			Temperature:     rec.Temperature,
			MaxContextChars: int32(rec.MaxContextChars),
			MinCitations:    int32(rec.MinCitations),
			Revision:        nextRev,
		})
		if err != nil {
			return fmt.Errorf("upsert prompt profile: %w", err)
		}
		saved = PromptProfileRecord{
			ProfileID:       row.ProfileID,
			Name:            row.Name,
			SystemPrompt:    row.SystemPrompt,
			Temperature:     row.Temperature,
			MaxContextChars: int(row.MaxContextChars),
			MinCitations:    int(row.MinCitations),
			Revision:        row.Revision,
			UpdatedAt:       row.UpdatedAt,
		}

		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "prompt_profile", saved.ProfileID, "control_plane.prompt_profile.upsert", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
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
	var globalRev int64
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		affected, err := qtx.DeletePromptProfile(ctx, profileID)
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrControlPlaneNotFound
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "prompt_profile", profileID, "control_plane.prompt_profile.delete", map[string]any{"deleted": true, "profile_id": profileID}, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return 0, err
	}
	return globalRev, nil
}

// ListModelPricing returns all configured per-model pricing rows ordered deterministically.
func (s *PostgresStore) ListModelPricing(ctx context.Context) ([]ModelPricingRecord, error) {
	rows, err := s.queries.ListModelPricing(ctx)
	if err != nil {
		return nil, fmt.Errorf("list model pricing: %w", err)
	}
	out := make([]ModelPricingRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, ModelPricingRecord{
			ProviderID:                 r.ProviderID,
			Model:                      r.Model,
			InputCostPerMillionMicros:  r.InputCostPerMillionMicros,
			OutputCostPerMillionMicros: r.OutputCostPerMillionMicros,
			UpdatedAt:                  r.UpdatedAt,
		})
	}
	return out, nil
}

// UpsertModelPricing creates or updates one model's unit pricing with audit and revision tracking.
func (s *PostgresStore) UpsertModelPricing(ctx context.Context, rec ModelPricingRecord, actor ControlPlaneActor) (ModelPricingRecord, int64, error) {
	rec, err := ValidateModelPricing(rec)
	if err != nil {
		return ModelPricingRecord{}, 0, err
	}
	var (
		saved     ModelPricingRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		row, err := qtx.UpsertModelPricing(ctx, db.UpsertModelPricingParams{
			ProviderID:                 rec.ProviderID,
			Model:                      rec.Model,
			InputCostPerMillionMicros:  rec.InputCostPerMillionMicros,
			OutputCostPerMillionMicros: rec.OutputCostPerMillionMicros,
		})
		if err != nil {
			return fmt.Errorf("upsert model pricing: %w", err)
		}
		saved = ModelPricingRecord{
			ProviderID:                 row.ProviderID,
			Model:                      row.Model,
			InputCostPerMillionMicros:  row.InputCostPerMillionMicros,
			OutputCostPerMillionMicros: row.OutputCostPerMillionMicros,
			UpdatedAt:                  row.UpdatedAt,
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "model_pricing", saved.ProviderID+"/"+saved.Model, "control_plane.model_pricing.upsert", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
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
		UpdatedAt:            row.UpdatedAt,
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
	var (
		saved     RuntimeObservabilitySettings
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		currentRev, err := qtx.LockObservabilitySettingsRevision(ctx)
		exists := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if expectedRevision != nil {
			if !exists && *expectedRevision != 0 && *expectedRevision != 1 {
				return ErrRevisionConflict
			}
			if exists && currentRev != *expectedRevision {
				return ErrRevisionConflict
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
			return fmt.Errorf("upsert observability settings: %w", err)
		}
		saved = RuntimeObservabilitySettings{
			TraceSampleRatio:     savedRow.TraceSampleRatio,
			SlowQueryThresholdMs: int(savedRow.SlowQueryThresholdMs),
			Revision:             savedRow.Revision,
			UpdatedAt:            savedRow.UpdatedAt,
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "observability_settings", "global", "control_plane.observability.upsert", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
		return RuntimeObservabilitySettings{}, 0, err
	}
	return saved, globalRev, nil
}

// GetRevision returns a single immutable control-plane revision by number, or nil if not found.
func (s *PostgresStore) GetRevision(ctx context.Context, revision int64) (*ControlPlaneRevision, error) {
	row, err := s.queries.GetControlPlaneRevision(ctx, revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get revision: %w", err)
	}
	return &ControlPlaneRevision{
		Revision:       row.Revision,
		Kind:           row.Kind,
		TargetID:       row.TargetID,
		PayloadJSON:    json.RawMessage(row.PayloadJson),
		ChangeSummary:  row.ChangeSummary,
		ActorSubjectFP: row.ActorSubjectFp,
		AuditEventID:   row.AuditEventID,
		CreatedAt:      row.CreatedAt,
	}, nil
}

// ListRevisions returns recent control-plane revisions for diff & rollback.
func (s *PostgresStore) ListRevisions(ctx context.Context, kind, targetID string, limit int) ([]ControlPlaneRevision, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.queries.ListControlPlaneRevisions(ctx, db.ListControlPlaneRevisionsParams{
		Kind:      strings.TrimSpace(kind),
		TargetID:  strings.TrimSpace(targetID),
		PageLimit: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("list revisions: %w", err)
	}
	out := make([]ControlPlaneRevision, 0, len(rows))
	for _, row := range rows {
		out = append(out, ControlPlaneRevision{
			Revision:       row.Revision,
			Kind:           row.Kind,
			TargetID:       row.TargetID,
			PayloadJSON:    json.RawMessage(row.PayloadJson),
			ChangeSummary:  row.ChangeSummary,
			ActorSubjectFP: row.ActorSubjectFp,
			AuditEventID:   row.AuditEventID,
			CreatedAt:      row.CreatedAt,
		})
	}
	return out, nil
}

// RollbackRevision restores the exact snapshot captured at `revision` as a new forward revision.
func (s *PostgresStore) RollbackRevision(ctx context.Context, revision int64, actor ControlPlaneActor) (ControlPlaneRevision, error) {
	row, err := s.queries.GetControlPlaneRevision(ctx, revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return ControlPlaneRevision{}, ErrControlPlaneNotFound
	}
	if err != nil {
		return ControlPlaneRevision{}, err
	}
	src := ControlPlaneRevision{
		Revision:       row.Revision,
		Kind:           row.Kind,
		TargetID:       row.TargetID,
		PayloadJSON:    json.RawMessage(row.PayloadJson),
		ChangeSummary:  row.ChangeSummary,
		ActorSubjectFP: row.ActorSubjectFp,
		AuditEventID:   row.AuditEventID,
		CreatedAt:      row.CreatedAt,
	}
	raw := row.PayloadJson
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

func apiKeyFromDB(r db.TenantApiKey) TenantAPIKeyRecord {
	return TenantAPIKeyRecord{
		KeyID:       r.KeyID,
		TenantID:    r.TenantID,
		Name:        r.Name,
		KeyPrefix:   r.KeyPrefix,
		KeyHash:     r.KeyHash,
		Permissions: r.Permissions,
		DataScopes:  r.DataScopes,
		Status:      r.Status,
		ExpiresAt:   r.ExpiresAt,
		LastUsedAt:  r.LastUsedAt,
		CreatedByFP: r.CreatedByFp,
		RevokedByFP: strPtrFromPgText(r.RevokedByFp),
		RevokedAt:   r.RevokedAt,
		Revision:    r.Revision,
		CreatedAt:   r.CreatedAt,
	}
}

func embeddingJobFromDB(r db.EmbeddingJob) EmbeddingJobRecord {
	return EmbeddingJobRecord{
		JobID:          r.JobID,
		TenantID:       r.TenantID,
		DataScope:      strPtrFromPgText(r.DataScope),
		Mode:           r.Mode,
		TargetModel:    r.TargetModel,
		Status:         r.Status,
		TotalDocs:      int(r.TotalDocs),
		ProcessedDocs:  int(r.ProcessedDocs),
		FailedDocs:     int(r.FailedDocs),
		LastErrorCode:  strPtrFromPgText(r.LastErrorCode),
		LeaseOwner:     strPtrFromPgText(r.LeaseOwner),
		LeaseExpiresAt: r.LeaseExpiresAt,
		Attempt:        int(r.Attempt),
		MaxAttempts:    int(r.MaxAttempts),
		NextRunAt:      r.NextRunAt,
		CursorChunkID:  r.CursorChunkID,
		CreatedByFP:    r.CreatedByFp,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      r.UpdatedAt,
		FinishedAt:     r.FinishedAt,
	}
}

// ListAPIKeys returns tenant API key metadata and HMAC hashes (never plaintext), optionally filtered by tenant_id.
func (s *PostgresStore) ListAPIKeys(ctx context.Context, tenantID string) ([]TenantAPIKeyRecord, error) {
	rows, err := s.queries.ListAPIKeys(ctx, strings.TrimSpace(tenantID))
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	out := make([]TenantAPIKeyRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, apiKeyFromDB(r))
	}
	return out, nil
}

// GetAPIKey returns one tenant API key metadata record by key_id, or nil if not found.
func (s *PostgresStore) GetAPIKey(ctx context.Context, keyID string) (*TenantAPIKeyRecord, error) {
	row, err := s.queries.GetAPIKey(ctx, strings.TrimSpace(keyID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get api key: %w", err)
	}
	rec := apiKeyFromDB(row)
	return &rec, nil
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

	var (
		saved     TenantAPIKeyRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		tenantStatus, err := qtx.LockTenantStatusForShare(ctx, tid)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrControlPlaneNotFound
		}
		if err != nil {
			return fmt.Errorf("check tenant for api key: %w", err)
		}
		if tenantStatus != "active" {
			return fmt.Errorf("%w: cannot create API key for suspended tenant", ErrInvalidControlPlaneInput)
		}

		row, err := qtx.InsertAPIKey(ctx, db.InsertAPIKeyParams{
			KeyID:       keyID,
			TenantID:    tid,
			Name:        name,
			KeyPrefix:   rec.KeyPrefix,
			KeyHash:     rec.KeyHash,
			Permissions: perms,
			DataScopes:  scopes,
			ExpiresAt:   rec.ExpiresAt,
			CreatedByFp: createdBy,
		})
		if err != nil {
			return fmt.Errorf("insert tenant api key: %w", err)
		}
		saved = apiKeyFromDB(row)
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "api_key", saved.KeyID, "control_plane.api_key.create", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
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

	var (
		revokedOld TenantAPIKeyRecord
		createdNew TenantAPIKeyRecord
		globalRev  int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		existingRow, err := qtx.LockAPIKeyForUpdate(ctx, keyID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrControlPlaneNotFound
		}
		if err != nil {
			return err
		}
		existing := apiKeyFromDB(existingRow)
		if requiredTenantID != "" && existing.TenantID != requiredTenantID {
			return ErrControlPlaneForbidden
		}
		if expectedRevision != nil && existing.Revision != *expectedRevision {
			return ErrRevisionConflict
		}
		if existing.Status != "active" {
			return fmt.Errorf("%w: cannot rotate a revoked API key", ErrInvalidControlPlaneInput)
		}

		tenantStatus, err := qtx.LockTenantStatusForShare(ctx, existing.TenantID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrControlPlaneNotFound
		}
		if err != nil {
			return fmt.Errorf("check tenant for api key rotation: %w", err)
		}
		if tenantStatus != "active" {
			return fmt.Errorf("%w: cannot rotate API key for suspended tenant", ErrInvalidControlPlaneInput)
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
			return err
		}

		revokedRow, err := qtx.RevokeAPIKeyOnRotate(ctx, db.RevokeAPIKeyOnRotateParams{
			KeyID:       existing.KeyID,
			RevokedByFp: actorFP,
		})
		if err != nil {
			return fmt.Errorf("revoke old api key during rotation: %w", err)
		}
		revokedOld = apiKeyFromDB(revokedRow)

		newKeyID := strings.TrimSpace(newKey.KeyID)
		if newKeyID == "" {
			newKeyID = randomHexID("key")
		}
		createdRow, err := qtx.InsertAPIKey(ctx, db.InsertAPIKeyParams{
			KeyID:       newKeyID,
			TenantID:    tid,
			Name:        cleanName,
			KeyPrefix:   newKey.KeyPrefix,
			KeyHash:     newKey.KeyHash,
			Permissions: cleanPerms,
			DataScopes:  cleanScopes,
			ExpiresAt:   targetExp,
			CreatedByFp: actorFP,
		})
		if err != nil {
			return fmt.Errorf("insert rotated api key: %w", err)
		}
		createdNew = apiKeyFromDB(createdRow)

		payload := map[string]any{
			"revoked_key_id": revokedOld.KeyID,
			"new_key":        createdNew,
		}
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "api_key", createdNew.KeyID, "control_plane.api_key.rotate", payload, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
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

	var (
		saved     TenantAPIKeyRecord
		globalRev int64
	)
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		locked, err := qtx.LockAPIKeyTenantAndRevision(ctx, keyID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrControlPlaneNotFound
		}
		if err != nil {
			return err
		}
		if requiredTenantID != "" && locked.TenantID != requiredTenantID {
			return ErrControlPlaneForbidden
		}
		if expectedRevision != nil && locked.Revision != *expectedRevision {
			return ErrRevisionConflict
		}

		actorFP := clampText(actor.SubjectFP, maxAuditFieldBytes)
		if actorFP == "" {
			actorFP = "unknown"
		}
		row, err := qtx.RevokeAPIKey(ctx, db.RevokeAPIKeyParams{
			KeyID:       keyID,
			RevokedByFp: actorFP,
		})
		if err != nil {
			return fmt.Errorf("revoke tenant api key: %w", err)
		}
		saved = apiKeyFromDB(row)
		rev, _, err := insertControlPlaneAuditAndRevision(ctx, qtx, "api_key", saved.KeyID, "control_plane.api_key.revoke", saved, actor)
		if err != nil {
			return err
		}
		globalRev = rev
		return nil
	}); err != nil {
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
	row, err := s.queries.CreateEmbeddingJob(ctx, db.CreateEmbeddingJobParams{
		JobID:       job.JobID,
		TenantID:    job.TenantID,
		DataScope:   pgTextFromPtr(job.DataScope),
		Mode:        job.Mode,
		TargetModel: job.TargetModel,
		Status:      job.Status,
		TotalDocs:   int32(job.TotalDocs),
		MaxAttempts: int32(job.MaxAttempts),
		CreatedByFp: job.CreatedByFP,
	})
	if err != nil {
		return EmbeddingJobRecord{}, fmt.Errorf("create embedding job: %w", err)
	}
	return embeddingJobFromDB(row), nil
}

// GetEmbeddingJob fetches one embedding job by ID.
func (s *PostgresStore) GetEmbeddingJob(ctx context.Context, jobID string) (*EmbeddingJobRecord, error) {
	row, err := s.queries.GetEmbeddingJob(ctx, strings.TrimSpace(jobID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec := embeddingJobFromDB(row)
	return &rec, nil
}

// ListEmbeddingJobs lists recent embedding jobs, optionally filtered by tenant_id.
func (s *PostgresStore) ListEmbeddingJobs(ctx context.Context, tenantID string, limit int) ([]EmbeddingJobRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.queries.ListEmbeddingJobs(ctx, db.ListEmbeddingJobsParams{
		TenantID:  strings.TrimSpace(tenantID),
		PageLimit: int32(limit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]EmbeddingJobRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, embeddingJobFromDB(r))
	}
	return out, nil
}

// CancelEmbeddingJob transitions a queued or running embedding job to cancelled while preserving progress counters.
func (s *PostgresStore) CancelEmbeddingJob(ctx context.Context, jobID string) error {
	return s.queries.CancelEmbeddingJob(ctx, jobID)
}

// RecoverInterruptedEmbeddingJobs safely re-queues legacy running rows that have no lease timestamp
// without disturbing queued jobs or active leased jobs owned by live replicas.
func (s *PostgresStore) RecoverInterruptedEmbeddingJobs(ctx context.Context) (int64, error) {
	affected, err := s.queries.RecoverInterruptedEmbeddingJobs(ctx)
	if err != nil {
		return 0, fmt.Errorf("recover interrupted embedding jobs: %w", err)
	}
	return affected, nil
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

	var claimed *EmbeddingJobRecord
	if err := s.execTx(ctx, func(qtx *db.Queries) error {
		if err := qtx.FailExpiredMaxAttemptEmbeddingJobs(ctx); err != nil {
			return err
		}
		jobID, err := qtx.PickNextClaimableEmbeddingJob(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		row, err := qtx.ClaimEmbeddingJob(ctx, db.ClaimEmbeddingJobParams{
			JobID:    jobID,
			WorkerID: workerID,
			LeaseMs:  leaseMs,
		})
		if err != nil {
			return err
		}
		rec := embeddingJobFromDB(row)
		claimed = &rec
		return nil
	}); err != nil {
		return nil, err
	}
	return claimed, nil
}

// RenewEmbeddingJobLease extends lease_expires_at if and only if (workerID, attempt) still owns an active lease.
func (s *PostgresStore) RenewEmbeddingJobLease(ctx context.Context, jobID, workerID string, attempt int, leaseTTL time.Duration) (bool, error) {
	leaseMs := leaseTTL.Milliseconds()
	if leaseMs < 100 {
		leaseMs = 30000
	}
	affected, err := s.queries.RenewEmbeddingJobLease(ctx, db.RenewEmbeddingJobLeaseParams{
		JobID:    jobID,
		WorkerID: workerID,
		Attempt:  int32(attempt),
		LeaseMs:  leaseMs,
	})
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// CountChunksForEmbedding counts document_chunks targeted by a backfill/reindex job.
func (s *PostgresStore) CountChunksForEmbedding(ctx context.Context, tenantID, dataScope, mode string) (int, error) {
	count, err := s.queries.CountChunksForEmbedding(ctx, db.CountChunksForEmbeddingParams{
		TenantID:  strings.TrimSpace(tenantID),
		DataScope: strings.TrimSpace(dataScope),
		Mode:      mode,
	})
	return int(count), err
}

// ListChunksForEmbeddingBatch keyset-paginates document_chunks to embed after cursorChunkID.
func (s *PostgresStore) ListChunksForEmbeddingBatch(ctx context.Context, tenantID, dataScope, mode, cursorChunkID string, batchSize int) ([]EmbeddingChunkItem, error) {
	if batchSize <= 0 || batchSize > 64 {
		batchSize = 16
	}
	rows, err := s.queries.ListChunksForEmbeddingBatch(ctx, db.ListChunksForEmbeddingBatchParams{
		TenantID:      strings.TrimSpace(tenantID),
		DataScope:     strings.TrimSpace(dataScope),
		Mode:          mode,
		CursorChunkID: cursorChunkID,
		BatchSize:     int32(batchSize),
	})
	if err != nil {
		return nil, err
	}
	out := make([]EmbeddingChunkItem, 0, len(rows))
	for _, r := range rows {
		out = append(out, EmbeddingChunkItem{
			ChunkID:     r.ID,
			DocumentID:  r.DocumentID,
			ChunkIndex:  int(r.ChunkIndex),
			HeadingPath: r.HeadingPath,
			Title:       r.Title,
			Content:     r.Content,
		})
	}
	return out, nil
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

	return s.execTx(ctx, func(qtx *db.Queries) error {
		if _, err := qtx.LockActiveEmbeddingJobForUpdate(ctx, db.LockActiveEmbeddingJobForUpdateParams{
			JobID:    jobID,
			WorkerID: workerID,
			Attempt:  int32(attempt),
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrJobLeaseLost
			}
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
						if err := qtx.UpdateDocumentEmbedding(ctx, db.UpdateDocumentEmbeddingParams{
							TenantID:  u.TenantID,
							ID:        docID,
							Embedding: u.VectorLiteral,
						}); err != nil {
							return err
						}
					} else {
						if err := qtx.UpdateDocumentEmbeddingIfNull(ctx, db.UpdateDocumentEmbeddingIfNullParams{
							TenantID:  u.TenantID,
							ID:        docID,
							Embedding: u.VectorLiteral,
						}); err != nil {
							return err
						}
					}
					syncedParents[docID] = struct{}{}
				}
			}
			if err := qtx.UpdateChunkEmbedding(ctx, db.UpdateChunkEmbeddingParams{
				TenantID:  u.TenantID,
				ID:        u.ChunkID,
				Embedding: u.VectorLiteral,
			}); err != nil {
				return err
			}
		}

		affected, err := qtx.AdvanceEmbeddingJobProgress(ctx, db.AdvanceEmbeddingJobProgressParams{
			JobID:          jobID,
			WorkerID:       workerID,
			Attempt:        int32(attempt),
			ProcessedDelta: int32(processedDelta),
			FailedDelta:    int32(failedDelta),
			CursorChunkID:  nextCursor,
			LastErrorCode:  pgTextFromPtr(lastErrCode),
		})
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrJobLeaseLost
		}
		return nil
	})
}

// CompleteEmbeddingJob marks a running job owned by (workerID, attempt) with an active lease as completed (or failed if all failed)
// and releases its lease.
func (s *PostgresStore) CompleteEmbeddingJob(ctx context.Context, jobID, workerID string, attempt int) (bool, error) {
	affected, err := s.queries.CompleteEmbeddingJob(ctx, db.CompleteEmbeddingJobParams{
		JobID:    jobID,
		WorkerID: workerID,
		Attempt:  int32(attempt),
	})
	if err != nil {
		return false, err
	}
	return affected > 0, nil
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
	affected, err := s.queries.RescheduleOrFailEmbeddingJob(ctx, db.RescheduleOrFailEmbeddingJobParams{
		JobID:         jobID,
		WorkerID:      workerID,
		Attempt:       int32(attempt),
		LastErrorCode: lastErrCode,
		BackoffMs:     backoffMs,
	})
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}
