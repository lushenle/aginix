export interface IdentityProjection {
  subject_fingerprint: string;
  tenant_fingerprint: string;
  tenant_id: string;
  permissions: string[];
  data_scopes: string[];
  available_tenants?: string[];
  policy_version: string;
  authentication_source: string;
  expires_at_unix_secs: number | null;
}

export interface TenantCandidate {
  tenant_id: string;
  permissions: string[];
  data_scopes: string[];
}

export interface TenantSelectionResponse {
  tenants: TenantCandidate[];
  next: string;
}

export interface PublicOIDCProvider {
  provider_id: string;
  display_name: string;
}

export interface AuthConfig {
  github_enabled?: boolean;
  github_oauth_enabled?: boolean;
  oidc_providers?: PublicOIDCProvider[];
  dev_session_login_enabled: boolean;
  env: "local" | "production" | string;
  grafana_url?: string;
}

export interface SearchBudgetOverride {
  max_iterations?: number;
  max_tasks?: number;
  max_candidates?: number;
}

export interface SearchRequestPayload {
  query: string;
  limit?: number;
  answer_mode?: boolean;
  budget?: SearchBudgetOverride;
  data_scopes?: string[];
  space_id?: string;
  folder_path_prefix?: string;
}

export interface PublicSearchHit {
  id: string;
  title: string;
  content: string;
  space_id?: string;
  folder_id?: string;
  source_url?: string;
  metadata: Record<string, string>;
  score: number;
}

export interface PublicCitation {
  document_id: string;
  backend: string;
  index_version?: string | null;
}

export type GroundingStatus =
  | "not_requested"
  | "unverified"
  | "grounded"
  | "no_evidence"
  | "low_coverage";

export type SearchStatus = "completed" | "partial" | "cancelled" | "failed";

export type StopReason =
  | "budget_exhausted"
  | "cancelled"
  | "timeout"
  | "cleanup_pending"
  | "target_reached"
  | "plan_exhausted"
  | "failed";

export interface PublicError {
  code: string;
  retryable: boolean;
}

export interface ResourceUsageProjection {
  cost_units: number;
  input_tokens: number;
  output_tokens: number;
}

export interface PublicSearchResponse {
  request_id: string;
  trace_id: string;
  hits: PublicSearchHit[];
  answer: string | null;
  citations: PublicCitation[];
  grounding: GroundingStatus;
  status: SearchStatus;
  stop_reason: StopReason;
  error: PublicError | null;
  synthesis_model?: string | null;
  fallback_used?: boolean;
  resource_usage?: ResourceUsageProjection | null;
  budget_degraded?: boolean;
}

export interface SearchStreamMetaEvent {
  request_id: string;
  trace_id: string;
}

export interface SearchStreamHitsEvent {
  hits: PublicSearchHit[];
}

export interface SearchStreamDeltaEvent {
  text: string;
}

export interface SearchStreamDoneEvent {
  status: SearchStatus;
  stop_reason: StopReason;
  grounding: GroundingStatus;
  citations: PublicCitation[];
  synthesis_model?: string | null;
  fallback_used?: boolean;
  resource_usage?: ResourceUsageProjection | null;
  budget_degraded?: boolean;
}

export interface SearchStreamGroundingRejectedEvent {
  reason: string;
  status?: SearchStatus;
  stop_reason?: StopReason;
  grounding?: GroundingStatus;
  synthesis_model?: string | null;
  resource_usage?: ResourceUsageProjection | null;
}

export interface SearchStreamErrorEvent {
  code: string;
  retryable: boolean;
}

export interface SearchExecutionResult {
  httpStatus: number;
  latencyMs: number;
  data: PublicSearchResponse;
}

export type DataSensitivity = "public" | "internal" | "confidential" | "restricted";

export interface DocumentSummary {
  id: string;
  tenant_id: string;
  data_scope: string;
  space_id?: string;
  folder_id?: string | null;
  source_id?: string | null;
  external_id?: string | null;
  source_url?: string | null;
  title: string;
  content_preview: string;
  sensitivity: DataSensitivity;
  metadata: Record<string, string>;
  index_version: string;
  has_embedding: boolean;
  embedding_dims: number;
  created_at: string;
  updated_at: string;
}

export interface DocumentDetail {
  id: string;
  tenant_id: string;
  data_scope: string;
  space_id?: string;
  folder_id?: string | null;
  source_id?: string | null;
  external_id?: string | null;
  source_url?: string | null;
  title: string;
  content: string;
  sensitivity: DataSensitivity;
  metadata: Record<string, string>;
  index_version: string;
  has_embedding: boolean;
  embedding_dims: number;
  created_at: string;
  updated_at: string;
}

export interface DocumentPage {
  items: DocumentSummary[];
  total?: number;
  next_cursor?: string | null;
}

export interface ScopeStat {
  data_scope: string;
  total_documents: number;
  embedded_documents: number;
}

export interface DocumentStats {
  tenant_id: string;
  total_documents: number;
  embedded_documents: number;
  by_data_scope: ScopeStat[];
  by_sensitivity: Record<string, number>;
}

export interface DocumentUpsertInput {
  id: string;
  data_scope: string;
  space_id?: string;
  folder_id?: string | null;
  source_id?: string | null;
  external_id?: string | null;
  source_url?: string | null;
  title: string;
  content: string;
  sensitivity?: DataSensitivity;
  metadata?: Record<string, string>;
  index_version?: string;
}

export interface KnowledgeSpaceRecord {
  space_id: string;
  tenant_id: string;
  data_scope: string;
  name: string;
  description: string;
  is_default: boolean;
  default_sensitivity: DataSensitivity;
  default_chunk_max_chars?: number | null;
  default_chunk_overlap_chars?: number | null;
  revision: number;
  document_count: number;
  folder_count: number;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeFolderRecord {
  folder_id: string;
  tenant_id: string;
  space_id: string;
  parent_id?: string | null;
  name: string;
  path: string;
  depth: number;
  document_count: number;
  created_at: string;
  updated_at: string;
}

export interface UpsertBatchResult {
  status: string;
  count: number;
  ids: string[];
  audit_warning?: boolean;
}

export interface DocumentUploadResult {
  document_id: string;
  chunk_count: number;
  skipped: boolean;
  content_hash: string;
  audit_warning?: boolean;
}

export interface DeleteDocumentResult {
  status: string;
  id: string;
  tenant_id: string;
  audit_warning?: boolean;
}

export type AuditKind = "authorization" | "denial" | "confirmation" | "mutation" | "release";
export type AuditOutcome = "allowed" | "denied" | "succeeded" | "failed";

export interface AuditEventItem {
  event_id: string;
  kind: AuditKind;
  outcome: AuditOutcome;
  request_id: string;
  trace_id: string;
  tenant_fingerprint?: string | null;
  subject_fingerprint?: string | null;
  policy_version?: string | null;
  operation: string;
  reason: string;
  related_event_id?: string | null;
  created_at: string;
}

export interface AuditEventPage {
  items: AuditEventItem[];
  total?: number;
  next_cursor?: string | null;
}

export interface QuotaSnapshot {
  tenant_id: string;
  window_secs: number;
  window_remaining_secs: number;
  max_requests: number;
  current_requests: number;
  max_active: number;
  active_leases: number;
}

export interface TokenUsageDateBreakdown {
  date: string;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  cost_micros: number;
  request_count: number;
}

export interface TokenUsageModelBreakdown {
  provider_id: string;
  model: string;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  cost_micros: number;
  request_count: number;
}

export interface TokenUsageSummary {
  tenant_id?: string;
  from: string;
  to: string;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  cost_micros: number;
  request_count: number;
  by_date: TokenUsageDateBreakdown[];
  by_model: TokenUsageModelBreakdown[];
}

export interface ModelRouteTarget {
  provider_id: string;
  model: string;
}

export interface ModelPricingRecord {
  provider_id: string;
  model: string;
  input_cost_per_million_micros: number;
  output_cost_per_million_micros: number;
  updated_at?: string;
}

export type BudgetExceededAction = "degrade_to_retrieval" | "reject_429";

export interface AdminStatusDetails {
  ready: boolean;
  draining: boolean;
  failures: string[];
  checks: {
    lifecycle: boolean;
    identity: boolean;
    quota: boolean;
    runtime: boolean;
    oauth: boolean;
    audit: boolean;
  };
}

export interface OpsServiceHealth {
  configured: boolean;
  live: boolean;
  ready: boolean;
  details?: AdminStatusDetails;
}

export interface AginixMetricsSnapshot {
  requests_started: number;
  requests_admitted: number;
  requests_completed: number;
  active_requests: number;
  outcomes: Record<string, number>;
  dependency_outcomes: Record<string, number>;
  grounding_outcomes?: Record<string, number>;
  stop_reasons?: Record<string, number>;
  llm_tokens?: Record<string, number>;
  stage_p95_ms?: Record<string, number>;
  audit_failures: number;
  readiness_losses: number;
  telemetry_dropped: number;
  revoke_outbox_dead_letters: number;
  latency_p50_ms: number | null;
  latency_p95_ms: number | null;
  latency_p99_ms: number | null;
}

export interface PoolMetricsSnapshot {
  total_conns: number;
  acquired_conns: number;
  idle_conns: number;
  max_conns: number;
  empty_acquire_total: number;
}

export interface GatewayMetricsSnapshot {
  requests_by_status_class: Record<string, number>;
  in_flight_search: number;
  in_flight_audit: number;
  embedding_fallbacks: number;
  slow_queries?: number;
  stage_p95_ms?: Record<string, number>;
  search_pool: PoolMetricsSnapshot;
  audit_pool?: PoolMetricsSnapshot;
}

export interface TraceSpanRecord {
  trace_id: string;
  span_id: string;
  parent_span_id: string;
  request_id: string;
  service_name: string;
  operation_name: string;
  span_kind: string;
  tenant_fp: string;
  status_code: string;
  http_status?: number | null;
  start_time_us: number;
  duration_us: number;
  attributes: Record<string, unknown>;
}

export interface TraceSummary {
  trace_id: string;
  request_id: string;
  root_service: string;
  root_operation: string;
  tenant_fp: string;
  status_code: string;
  http_status?: number | null;
  start_time_us: number;
  duration_us: number;
  span_count: number;
  error_count: number;
  services: string[];
}

export interface TraceListPage {
  items: TraceSummary[];
  total?: number;
  next_offset?: number | null;
}

export interface TraceDetailResponse {
  summary: TraceSummary;
  spans: TraceSpanRecord[];
  audit_events?: AuditEventItem[];
  source?: string;
}

export interface OpsOverviewResponse {
  metrics_source: "prometheus" | "direct_single_replica" | string;
  collected_at: string;
  grafana_url?: string;
  aginix_health: OpsServiceHealth;
  gateway_health: OpsServiceHealth;
  aginix_metrics?: AginixMetricsSnapshot;
  gateway_metrics?: GatewayMetricsSnapshot;
  errors?: Record<string, string>;
}

export interface EffectiveModelProviderProjection {
  provider_id: string;
  display_name: string;
  default_model: string;
  allowed_models: string[];
  secret_source: string;
  timeout_secs: number;
}

export interface GlobalHardCeilingsProjection {
  max_iterations: number;
  max_tasks: number;
  max_candidates: number;
  max_limit: number;
  quota_window_secs: number;
  quota_max_requests: number;
  quota_max_active: number;
  require_grounding: boolean;
}

export interface EffectiveConfigProjection {
  required_permission: string;
  max_iterations: number;
  target_hits: number;
  max_tasks: number;
  max_candidates: number;
  max_query_bytes: number;
  max_limit: number;
  max_response_bytes: number;
  max_timeout_secs: number;
  require_grounding: boolean;
  trusted_proxy_enabled: boolean;
  allowed_authorities: string[];
  search_backend_name: string;
  search_secret_source: string;
  redis_topology: string;
  redis_tls: boolean;
  quota_window_secs: number;
  quota_max_requests: number;
  quota_max_active: number;
  synthesis_enabled: boolean;
  synthesis_model: string | null;
  synthesis_secret_source: string | null;
  synthesis_providers?: EffectiveModelProviderProjection[];
  control_plane_enabled?: boolean;
  control_plane_revision?: number;
  control_plane_sync_lag_secs?: number | null;
  global_hard_ceilings?: GlobalHardCeilingsProjection;
  audit_backend: string;
  audit_secret_source: string | null;
  revoke_outbox_backend: string;
  policy_version: string;
  organization_mappings: Array<{
    organization: string;
    tenant_id: string;
    permissions: string[];
    data_scopes: string[];
  }>;
}

export interface EvaluationCaseInput {
  query: string;
  expected_document_ids: string[];
  answer_mode?: boolean;
}

export interface TenantRecord {
  tenant_id: string;
  display_name: string;
  status: "active" | "suspended";
  revision: number;
  updated_at: string;
}

export interface OrgTenantMappingRecord {
  organization: string;
  tenant_id: string;
  permissions: string[];
  data_scopes: string[];
  enabled: boolean;
  revision?: number;
  updated_at?: string;
}

export interface PromptProfileRecord {
  profile_id: string;
  name: string;
  system_prompt: string;
  temperature: number;
  max_context_chars: number;
  min_citations: number;
  revision: number;
  updated_at?: string;
}

export interface TenantPolicyRecord {
  tenant_id: string;
  quota_window_secs?: number | null;
  quota_max_requests?: number | null;
  quota_max_active?: number | null;
  max_iterations?: number | null;
  max_tasks?: number | null;
  max_candidates?: number | null;
  max_limit?: number | null;
  default_answer_mode: boolean;
  require_grounding: boolean;
  max_sensitivity: "public" | "internal" | "confidential";
  allowed_metadata_fields: string[];
  chat_provider_id?: string | null;
  chat_model?: string | null;
  chat_fallback_models?: ModelRouteTarget[];
  prompt_profile_id?: string | null;
  daily_token_limit?: number | null;
  monthly_token_limit?: number | null;
  daily_cost_limit_micros?: number | null;
  monthly_cost_limit_micros?: number | null;
  budget_warn_percent?: number;
  budget_exceeded_action?: BudgetExceededAction;
  reranker_enabled?: boolean | null;
  reranker_top_n?: number | null;
  chunk_max_chars?: number | null;
  chunk_overlap_chars?: number | null;
  revision: number;
  updated_at?: string;
}

export interface ControlPlaneRevision {
  revision: number;
  kind: "tenant" | "org_mapping" | "tenant_policy" | "prompt_profile" | "model_pricing" | "api_key";
  target_id: string;
  payload_json: unknown;
  change_summary: string;
  actor_subject_fp: string;
  audit_event_id: string;
  created_at: string;
}

export interface EmbeddingStatusProjection {
  configured: boolean;
  enabled: boolean;
  model?: string;
  timeout_secs?: number;
  secret_source?: string;
}

export interface RerankerStatusProjection {
  enabled: boolean;
  model?: string | null;
  secret_source?: string | null;
}

export interface RerankerProbeResult {
  configured: boolean;
  reachable: boolean;
  model?: string | null;
  latency_ms: number;
  status_code?: string | null;
}

export interface ModelsOverviewResponse {
  chat_providers: EffectiveModelProviderProjection[];
  active_tenant_model: { provider_id: string; model: string } | null;
  synthesis_enabled?: boolean;
  embedding: EmbeddingStatusProjection;
  reranker?: RerankerStatusProjection | null;
  control_plane_enabled: boolean;
}

export interface ChatModelProbeResult {
  provider_id: string;
  model: string;
  ok: boolean;
  latency_ms: number;
  error_code: string | null;
}

export interface EmbeddingProbeResult {
  configured: boolean;
  enabled: boolean;
  model?: string;
  ok: boolean;
  dims?: number;
  latency_ms: number;
  error_code?: string;
}

export interface EmbeddingJobRecord {
  job_id: string;
  tenant_id: string;
  data_scope?: string | null;
  mode: "missing_only" | "reindex_all";
  target_model: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  total_docs: number;
  processed_docs: number;
  failed_docs: number;
  last_error_code?: string | null;
  created_by_fp: string;
  created_at: string;
  updated_at: string;
  finished_at?: string | null;
}

export interface TenantAPIKeyRecord {
  key_id: string;
  tenant_id: string;
  name: string;
  key_prefix: string;
  permissions: string[];
  data_scopes: string[];
  status: "active" | "revoked";
  expires_at?: string | null;
  last_used_at?: string | null;
  created_by_fp: string;
  revoked_by_fp?: string | null;
  revoked_at?: string | null;
  revision: number;
  created_at: string;
}

export interface APIKeySecretResponse {
  api_key: TenantAPIKeyRecord;
  plaintext_key: string;
  revoked_key?: TenantAPIKeyRecord;
  global_revision: number;
}
export interface DocumentChunkRecord {
  id: string;
  chunk_index: number;
  heading_path: string;
  content: string;
  char_count: number;
  has_embedding: boolean;
}

export interface DocumentChunksResponse {
  document_id: string;
  total: number;
  embedded_count: number;
  limit: number;
  offset: number;
  chunks: DocumentChunkRecord[];
}

export interface RevisionDetailRecord {
  revision: number;
  kind: string;
  target_id: string;
  payload_json: unknown;
  actor_subject_fp?: string;
  audit_event_id?: string;
  change_summary?: string;
  created_at?: string;
}

export interface ControlPlaneSyncResult {
  enabled?: boolean;
  synced?: boolean;
  changed?: boolean;
  revision?: number;
  global_revision?: number;
}

export interface RuntimeObservabilitySettings {
  trace_sample_ratio: number;
  slow_query_threshold_ms: number;
  revision: number;
  updated_at?: string;
}

export interface RevokeDeadLetterItem {
  record_id: string;
  attempt?: number | null;
  enqueued_at_unix_ms?: number | null;
  dead_lettered_at_unix_ms: number;
  replayable: boolean;
}

export interface RevokeDeadLettersResponse {
  configured: boolean;
  items: RevokeDeadLetterItem[];
}

export interface DynamicModelProviderRecord {
  provider_id: string;
  display_name: string;
  endpoint: string;
  allowed_hosts: string[];
  default_model: string;
  allowed_models: string[];
  timeout_secs: number;
  secret_configured: boolean;
  enabled: boolean;
  revision: number;
  updated_at?: string;
}

export interface DynamicModelProvidersResponse {
  encryption_configured: boolean;
  items: DynamicModelProviderRecord[];
}

export interface DynamicOidcProviderRecord {
  provider_id: string;
  display_name: string;
  issuer: string;
  client_id: string;
  secret_configured: boolean;
  redirect_uri: string;
  allowed_hosts: string[];
  scopes: string[];
  groups_claim: string;
  enabled: boolean;
  revision: number;
  updated_at?: string;
}

export interface DynamicOidcProvidersResponse {
  encryption_configured: boolean;
  items: DynamicOidcProviderRecord[];
}

export interface EvalCompareOverrides {
  chat_provider_id?: string;
  chat_model?: string;
  prompt_profile_id?: string;
  reranker_enabled?: boolean;
  reranker_top_n?: number;
}

export interface EvalDatasetRecord {
  dataset_id: string;
  tenant_id: string;
  name: string;
  description: string;
  cases: EvaluationCaseInput[];
  case_count: number;
  revision: number;
  created_by_fp?: string;
  created_at?: string;
  updated_at?: string;
}

export interface EvalRunSummary {
  total_cases: number;
  error_count: number;
  avg_recall: number;
  hit_rate: number;
  p50_ms: number;
  p95_ms: number;
  grounded_rate: number;
  total_tokens?: number;
  est_cost_micros?: number;
}

export interface EvalRunCaseOutcome {
  query_index: number;
  query: string;
  expected_count: number;
  matched_count: number;
  recall: number;
  hit: boolean;
  status: string;
  grounding: string;
  latency_ms: number;
  request_id?: string;
  trace_id?: string;
  error_code?: string;
  answer_excerpt?: string;
}

export interface EvalRunRecord {
  run_id: string;
  dataset_id?: string;
  tenant_id: string;
  label: string;
  experiment_config?: EvalCompareOverrides & { answer_mode?: boolean };
  summary: EvalRunSummary;
  case_outcomes?: EvalRunCaseOutcome[];
  status: "completed" | "partial" | "failed";
  created_by_fp?: string;
  created_at?: string;
}

export type IngestSourceKind = "web_url" | "github";
export type IngestExtractionMode = "deterministic" | "llm";
export type IngestDeletePolicy = "keep" | "delete";
export type IngestSyncStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial"
  | "failed"
  | "cancelled";

export interface IngestSourceRecord {
  source_id: string;
  tenant_id: string;
  space_id: string;
  data_scope: string;
  target_folder_id?: string | null;
  kind: IngestSourceKind;
  name: string;
  config: Record<string, unknown>;
  secret_configured: boolean;
  llm_secret_configured: boolean;
  extraction_mode: IngestExtractionMode;
  llm_endpoint?: string | null;
  llm_model?: string | null;
  sync_interval_secs: number;
  delete_policy: IngestDeletePolicy;
  enabled: boolean;
  next_sync_at?: string | null;
  last_synced_at?: string | null;
  last_sync_status?: string | null;
  last_sync_error?: string | null;
  revision: number;
  created_at: string;
  updated_at: string;
}

export interface IngestSourceCreateInput {
  space_id: string;
  data_scope: string;
  target_folder_id?: string | null;
  kind: IngestSourceKind;
  name: string;
  config: Record<string, unknown>;
  credentials?: string;
  extraction_mode: IngestExtractionMode;
  llm_endpoint?: string | null;
  llm_model?: string | null;
  llm_api_key?: string;
  sync_interval_secs: number;
  delete_policy: IngestDeletePolicy;
  enabled?: boolean;
}

export interface IngestSourceUpdateInput {
  space_id?: string;
  data_scope?: string;
  target_folder_id?: string | null;
  name?: string;
  config?: Record<string, unknown>;
  credentials?: string;
  extraction_mode?: IngestExtractionMode;
  llm_endpoint?: string | null;
  llm_model?: string | null;
  llm_api_key?: string;
  sync_interval_secs?: number;
  delete_policy?: IngestDeletePolicy;
  enabled?: boolean;
}

export interface IngestSyncJobRecord {
  job_id: string;
  source_id: string;
  tenant_id: string;
  trigger: "manual" | "scheduled";
  status: IngestSyncStatus;
  added_docs: number;
  updated_docs: number;
  skipped_docs: number;
  deleted_docs: number;
  failed_docs: number;
  llm_degraded_docs: number;
  last_error_code?: string | null;
  attempt: number;
  max_attempts: number;
  created_at?: string | null;
  updated_at?: string | null;
  finished_at?: string | null;
}

export interface IngestProbeResult {
  ok: boolean;
  message: string;
}

export interface BatchUploadItemResult {
  file: string;
  status: "uploaded" | "skipped" | "failed";
  document_id?: string;
  error?: string;
}

export interface BatchUploadResponse {
  results: BatchUploadItemResult[];
  total: number;
}
