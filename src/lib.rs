//! Aginix is a small, composable foundation for agentic search systems.
//!
//! The core keeps runtime semantics independent from providers. Optional edge adapters in this
//! crate provide reviewed HTTPS, Redis and cryptographic boundaries without selecting a deployment.

#![warn(missing_debug_implementations, rust_2018_idioms, unreachable_pub)]

mod adapter;
mod admission;
mod api_key_auth;
mod assembly;
mod async_ports;
mod async_runtime;
mod config;
mod control_plane;
mod delivery;
mod durable;
mod endpoint;
mod error;
mod evaluation;
mod github_auth;
mod governance;
mod http_clients;
mod http_server;
mod memory;
mod model;
mod oauth_http;
mod observability;
mod oidc_auth;
mod openai;
mod otel;
mod planner;
mod policy;
mod redis_auth;
mod redis_outbox;
mod redis_quota;
mod reranker;
mod resource;
mod retriever;
mod rpc;
mod runtime;
mod runtime_common;
mod secrets;
mod server_bootstrap;
mod server_config;
mod server_router;
mod shared_quota;
mod synthesis;
mod token_budget;
mod tools;
mod wire;

pub use adapter::{
    AdapterOutcome, AdapterPolicy, AdapterRequest, AdapterResponse, AdapterRunner, AdapterTransport,
};
pub use admission::AdmissionPolicy;
pub use api_key_auth::{
    compute_api_key_hmac_hex, is_api_key_credential, revocation_ttl_for_expiry,
    validate_api_key_format, ApiKeyRevocationStore, CompositeIdentityProvider,
    InMemoryApiKeyRevocationStore, RedisApiKeyRevocationStore, TenantApiKeyAuthenticator,
    API_KEY_BEARER_PREFIX, API_KEY_REVOCATION_TTL_GRACE_SECS, DEFAULT_API_KEY_REVOCATION_TTL_SECS,
};
pub use assembly::OperationalMetricsAssembly;
pub use async_ports::{
    AsyncAnswerSynthesizer, AsyncQueryPlanner, AsyncReranker, AsyncRetriever, BoxFuture,
};
pub use async_runtime::{
    AsyncAgentRuntime, AsyncBatchExecutor, AsyncExecutor, BatchOutcome, BatchStop,
    SearchStreamEvent, TokioAsyncExecutor,
};
pub use config::ServicePolicyConfig;
pub use control_plane::{
    current_eval_compare_overrides, open_provider_secret, with_eval_compare_overrides,
    ControlPlaneClient, ControlPlaneSyncHandle, ControlPlaneSyncTrigger, DynamicGitHubClaimMapper,
    DynamicModelPricing, DynamicModelProviderRecord, DynamicObservabilitySettings,
    DynamicOidcProviderRecord, DynamicOrgMapping, DynamicPolicySnapshot, DynamicPolicyStore,
    DynamicPromptProfile, DynamicTenant, DynamicTenantApiKey, DynamicTenantPolicy,
    EvalCompareOverrides, GlobalHardCeilings, ModelRouteTarget, PolicyAwareReranker,
    MAX_CHAT_FALLBACK_MODELS,
};
pub use delivery::{
    authenticate, public_error_message, validate_trace_context, AdminReadinessChecks,
    AdminStatusProjection, AuthenticatedIdentity, AuthenticationRequest, DeliveryAdmissionPolicy,
    DeliveryLifecycle, DeliveryRequestPolicy, DeliverySearchRequest, DeliveryService,
    DeliveryServicePolicy, DrainState, IdentityProvider, InFlightRequest, InMemoryQuota,
    LifecycleError, PublicIdentityProjection, PublicSearchResponse, PublicSearchStreamEvent,
    QuotaAcquisition, QuotaLease, QuotaLimiter, QuotaPolicy, QuotaRejection, QuotaRequest,
    QuotaSnapshot, Readiness, ReadinessFailure, ReadinessProbe,
};
pub use durable::{
    DurableTaskStore, FileTaskStore, IdempotencyDecision, InMemoryTaskStore, OutboxEventKind,
    OutboxLease, OutboxRecord, TaskCreateRequest, TaskLease, TaskSnapshot, TaskState,
    TaskStoreError, TaskTransition,
};
pub use endpoint::{
    DeliveryEndpoint, EndpointBody, EndpointMethod, EndpointRequest, EndpointResponse,
    EndpointResponseBody, MetricsAccessPolicy, TransportProtocol, TransportSecurityContext,
    TransportSecurityPolicy,
};
pub use error::{
    AdapterError, AdapterErrorKind, AginixError, PublicError, PublicErrorCode, Result,
};
pub use evaluation::{EvaluationCase, EvaluationReport, EvaluationResult, Evaluator};
pub use github_auth::{
    EncryptedSecretProtector, GitHubAccessToken, GitHubCallback, GitHubCallbackOutcome,
    GitHubClaimMapper, GitHubClaims, GitHubIdentityMapper, GitHubOAuthConfig, GitHubOAuthFlow,
    GitHubOAuthTransport, GitHubOrganizationMapping, GitHubRevokeDisposition, GitHubRevokeOutbox,
    GitHubSecretProvider, GitHubSessionCredential, GitHubSessionIdentityProvider,
    GitHubSessionStore, GitHubTokenRequest, HmacSessionTokenProtector, InMemoryGitHubSessionStore,
    InMemoryOAuthStateStore, OAuthStateProtector, OAuthStateRecord, OAuthStateStore,
    PendingTenantSelection, SessionTokenProtector, Sha256OAuthStateProtector,
};
pub use governance::{DataGovernancePolicy, DataSensitivity};
pub use http_clients::{
    DocumentProxyClient, DocumentProxyRequest, DocumentProxyResponse, HttpAuditPolicy,
    HttpPoolConfig, ReqwestDocumentProxyClient, ReqwestGitHubOAuthTransport, ReqwestHttpAuditSink,
    ReqwestOpenAiHttpSender, ReqwestRerankerClient, ReqwestSearchBackend, RerankerPolicy,
    SearchBackendPolicy, SearchCredentialProvider,
};
pub use http_server::{
    format_access_log, AccessLogEntry, AxumServer, AxumShutdownHandle, HttpRequest, HttpResponse,
    HttpServerConfig, TrustedProxyNetwork, TrustedProxyPolicy,
};
pub use memory::{MemoryRetriever, MemoryRetrieverBuilder};
pub use model::{
    Citation, Document, GroundingStatus, HitProvenance, SearchHit, SearchRequest, SearchResponse,
    SearchTrace, TraceEvent,
};
pub use model::{SearchStatus, StopReason};
pub use oauth_http::{
    EncryptedFileRevokeOutbox, GitHubOAuthHttpHandler, LayeredSecretProvider, OAuthRouteHandler,
    OidcHttpHandler, PendingRevokeRecord,
};
pub use observability::{
    configure_redaction_key, current_trace_context, derive_redaction_key, generate_w3c_span_id,
    generate_w3c_trace_id, is_valid_w3c_hex_id, now_unix_us, with_active_trace_context,
    ActiveRequestGuard, ActiveTraceContext, AlertKind, AlertPolicy, AlertSeverity, AlertSignal,
    AsyncAuditSink, AuditDurability, AuditError, AuditEvent, AuditEventKind, AuditFailurePolicy,
    AuditOutcome, AuditSink, BoundedTelemetryBuffer, BufferedAuditSink, DependencyOutcome,
    FileAuditSink, LatencySnapshot, NoopAuditSink, NoopTraceSink, OperationalMetricSnapshot,
    OperationalMetrics, RequestOutcome, SpanAttrValue, SpanSink, SyncAuditSinkAdapter,
    TelemetryDropPolicy, TelemetryRecord, TelemetrySink, ToolOutcome, TraceContext, TraceMetrics,
    TraceSink, TraceSpanRecord, W3cTraceParent,
};
pub use oidc_auth::{
    extract_groups_claim, verify_id_token, verify_id_token_with_skew, JwkKey, JwkPublicKeyMaterial,
    JwksCache, JwksDocument, OidcAuthFlow, OidcCallback, OidcCallbackOutcome,
    OidcDiscoveryDocument, OidcIdTokenClaims, OidcJwtAlgorithm, OidcProviderConfig,
    OidcStateRecord, OidcStateStore, OidcTokenRequest, OidcTokenResponse, OidcTransport,
    OidcVerifiedCallback, ReqwestOidcTransport,
};
pub use openai::{
    is_fallback_eligible, DynChatProvider, ModelEndpointPolicy, ModelProbeOutcome,
    ModelProviderCatalog, OpenAiChatRequest, OpenAiChatResponse, OpenAiChatSynthesizer,
    OpenAiChoice, OpenAiClient, OpenAiCompletion, OpenAiCredentialProvider, OpenAiHttpRequest,
    OpenAiHttpResponse, OpenAiHttpSender, OpenAiMessage, OpenAiSecretWireTransport,
    OpenAiTransport, OpenAiUsage, OpenAiWireTransport, RegisteredChatProvider,
    RoutingChatSynthesizer, SynthesisOverrides, MIN_FALLBACK_REMAINING_DEADLINE,
};
pub use otel::{
    init_server_tracing, ObservabilityExporter, ObservabilityExporterConfig, SwitchableSpanSink,
};
pub use planner::{DefaultQueryPlanner, QueryPlan, QueryPlanner};
pub use policy::{AccessScope, Budget, PolicyContext, VerifiedPolicyContext, VerifiedPrincipal};
pub use redis_auth::{
    InMemoryOidcStateStore, RedisGitHubSessionStore, RedisOAuthStateStore, RedisOidcStateStore,
};
pub use redis_outbox::{
    ClaimedRevokeRecord, DeadLetterReplayOutcome, GitHubRevokeWorker, GitHubRevokeWorkerHandle,
    GitHubTokenRevoker, RedisGitHubRevokeOutbox, RedisRevokeOutboxPolicy, RevokeDeadLetterSummary,
    RevokeRetryOutcome,
};
pub use redis_quota::{
    RedisCommandClient, RedisCommandClientAdapter, RedisCommandRequest, RedisConnectionConfig,
    RedisQuotaBackend, RedisQuotaPolicy, RedisSecretProvider, RedisTopology, RedisValue,
};
pub use reranker::{DefaultReranker, FallbackReranker, Reranker};
pub use resource::{ResourceBudget, ResourceCharge, ResourceLedger, ResourceUsage};
pub use retriever::{
    ProductionRetriever, RetrievalBackend, RetrievalBackendRequest, RetrievalCapabilities,
    RetrievalPage, Retriever,
};
pub use rpc::{JsonRpcDeliveryHandler, SEARCH_METHOD};
pub use runtime::{AgentRuntime, AgentRuntimeBuilder};
pub use runtime_common::{CancellationToken, ExecutionContext, RuntimeConfig};
pub use secrets::{EnvFileSecretProvider, SecretRef};
pub use server_bootstrap::{
    parse_cli_args, BuiltServer, CliOptions, ServerCheckReport, ServerRuntimeAssembly,
};
pub use server_config::{
    AuditSectionConfig, ControlPlaneSectionConfig, EffectiveConfigProjection,
    EffectiveModelProviderProjection, EffectiveOidcProviderProjection,
    EffectiveOrgMappingProjection, FileAuditConfig, GitHubOAuthSectionConfig,
    GlobalHardCeilingsProjection, HttpAuditConfig, MetricsConfig, OidcProviderSectionConfig,
    OidcSectionConfig, OpenAiSectionConfig, OrgMappingConfig, PolicySectionConfig,
    PublicAuthProviders, PublicOidcProviderInfo, RedisQuotaConfig, RedisSectionConfig,
    RedisTopologyKind, RerankerSectionConfig, RevokeOutboxSectionConfig, SearchBackendConfig,
    ServerConfig, ServerListenerConfig, SynthesisSectionConfig, TrustedProxyConfig,
};
pub use server_router::{
    AccessLogSink, CompositeServerRouter, RerankerProbe, RerankerProbeOutcome, RevokeOutboxAdmin,
};
pub use shared_quota::{
    DistributedQuota, DistributedQuotaBackend, DistributedQuotaReservation, QuotaBackendError,
};
pub use synthesis::{
    escape_untrusted_xml_tags, AnswerSynthesizer, InlineCitationGuard, StreamGroundingDecision,
    StreamSynthesisChunk, SynthesisConfig, SynthesisContext, SynthesisOutput,
};
pub use token_budget::{
    compute_cost_micros, compute_warn_threshold, estimate_stream_output_tokens,
    split_provider_and_model, tenant_budget_period_keys, BudgetDecision, BudgetExceededAction,
    BudgetRecordOutcome, RecordTokenUsage, ReqwestUsageBatchTransport, TenantTokenBudget,
    TokenBudgetEnforcer, TokenUsageFlusher, TokenUsageFlusherConfig, TokenUsageRecord,
    UsageBatchTransport, DAY_COUNTER_TTL_SECS, MAX_LUA_SAFE_INT, MONTH_COUNTER_TTL_SECS,
    USAGE_FLUSH_BATCH_SIZE, USAGE_FLUSH_INTERVAL, USAGE_FLUSH_QUEUE_CAPACITY,
    USAGE_FLUSH_SHUTDOWN_BUDGET,
};
pub use tools::{
    AuthorizedToolCall, ToolArgumentPolicy, ToolAuditEvent, ToolCall, ToolConfirmation,
    ToolConfirmationVerifier, ToolDescriptor, ToolExecutor, ToolRegistry, ToolResult, ToolRisk,
};
