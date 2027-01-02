//! TOML server configuration schema and cross-module validation for `aginix-server`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::File,
    io::Read as _,
    net::SocketAddr,
    path::Path,
    time::Duration,
};

use serde::Deserialize;

use crate::{
    oidc_auth::OidcProviderConfig, AdmissionPolicy, AginixError, Budget, DataGovernancePolicy,
    DeliveryAdmissionPolicy, DeliveryRequestPolicy, DeliveryServicePolicy, DynamicOrgMapping,
    GitHubClaimMapper, GitHubOAuthConfig, GitHubOrganizationMapping, HttpAuditPolicy,
    HttpPoolConfig, HttpServerConfig, MetricsAccessPolicy, ModelEndpointPolicy,
    RedisConnectionConfig, RedisQuotaPolicy, RedisRevokeOutboxPolicy, RedisTopology,
    RerankerPolicy, ResourceBudget, Result, RuntimeConfig, SearchBackendPolicy, SecretRef,
    ServicePolicyConfig, SynthesisConfig, TransportSecurityPolicy, TrustedProxyNetwork,
    TrustedProxyPolicy,
};

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_CONFIG_FILE_BYTES: u64 = MAX_CONFIG_BYTES as u64;
const MAX_REDIS_PREFIX_BYTES: usize = 128;
const MAX_FILE_PATH_BYTES: usize = 4096;
const MAX_HEADER_BYTES_LIMIT: usize = 1024 * 1024;
const MAX_BODY_BYTES_LIMIT: usize = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES_LIMIT: usize = 64 * 1024 * 1024;
const MAX_QUERY_BYTES_LIMIT: usize = 1024 * 1024;
const MAX_TIMEOUT_SECS: u64 = 86_400;
const MAX_OIDC_STATE_TTL_SECS: u64 = 3_600;
const MAX_PRE_DRAIN_DELAY_SECS: u64 = 300;
const MAX_SESSION_TTL_SECS: u64 = 30 * 86_400;
const MAX_QUOTA_WINDOW_SECS: u64 = 7 * 86_400;
const MAX_CONNECTIONS_LIMIT: usize = 65_536;

/// Redacted organization-to-tenant mapping shown in `GET /v1/admin/config`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EffectiveOrgMappingProjection {
    /// Identity provider identifier (`"github"` or OIDC `provider_id`).
    pub provider: String,
    /// Organization or group claim value.
    pub organization: String,
    /// Target tenant identifier.
    pub tenant_id: String,
    /// Granted permissions.
    pub permissions: Vec<String>,
    /// Granted retrieval data scopes.
    pub data_scopes: Vec<String>,
}

/// Redacted OIDC identity provider summary shown in `GET /v1/admin/config`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EffectiveOidcProviderProjection {
    /// Unique provider identifier.
    pub provider_id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Expected HTTPS issuer URL.
    pub issuer: String,
    /// Dot-separated group/role claim path.
    pub groups_claim: String,
    /// Redacted credential source (`env:<redacted>` / `file:<redacted>`).
    pub secret_source: String,
}

/// Public non-secret OIDC provider descriptor returned by `GET /v1/auth/providers`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PublicOidcProviderInfo {
    /// Unique provider identifier used in `/auth/oidc/:provider/{start,callback}`.
    pub provider_id: String,
    /// Human-readable display name shown on the login UI.
    pub display_name: String,
}

/// Public non-secret authentication provider summary returned by `GET /v1/auth/providers`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PublicAuthProviders {
    /// Whether GitHub OAuth (`/auth/github/*`) is enabled.
    pub github_enabled: bool,
    /// Configured OIDC SSO providers.
    pub oidc_providers: Vec<PublicOidcProviderInfo>,
}

impl Default for PublicAuthProviders {
    fn default() -> Self {
        Self {
            github_enabled: true,
            oidc_providers: Vec::new(),
        }
    }
}

/// Redacted chat synthesis provider summary shown in `GET /v1/admin/config` and `GET /v1/admin/models`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EffectiveModelProviderProjection {
    /// Registered provider identifier (for example `"default"` or `"deepseek"`).
    pub provider_id: String,
    /// Human-friendly display name.
    pub display_name: String,
    /// Default model identifier configured for this provider.
    pub default_model: String,
    /// Explicitly allowed model identifiers selectable via Web Console routing.
    pub allowed_models: Vec<String>,
    /// Redacted credential source (`env:<redacted>` / `file:<redacted>`).
    pub secret_source: String,
    /// Per-request provider timeout in seconds.
    pub timeout_secs: u64,
}

/// Immutable global safety ceilings enforced on all dynamic per-tenant policies.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct GlobalHardCeilingsProjection {
    /// Maximum planner iterations per search request.
    pub max_iterations: usize,
    /// Maximum retrieval tasks per search request.
    pub max_tasks: usize,
    /// Maximum retained candidates per search request.
    pub max_candidates: usize,
    /// Maximum result limit per search request.
    pub max_limit: usize,
    /// Maximum quota window in seconds.
    pub quota_window_secs: u64,
    /// Maximum requests per window per tenant.
    pub quota_max_requests: usize,
    /// Maximum concurrent active requests per tenant.
    pub quota_max_active: usize,
    /// Whether grounded citations are globally mandatory.
    pub require_grounding: bool,
}

/// Strictly read-only, secret-redacted effective configuration summary returned by `GET /v1/admin/config`.
///
/// Every secret reference is masked to `"env:<redacted>"` or `"file:<redacted>"` so neither
/// resolved credentials nor secret paths/variable names are ever exposed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EffectiveConfigProjection {
    /// Required permission for `/v1/search`.
    pub required_permission: String,
    /// Maximum planner iterations per search request.
    pub max_iterations: usize,
    /// Target hits for convergence.
    pub target_hits: usize,
    /// Maximum retrieval tasks per request.
    pub max_tasks: usize,
    /// Maximum retained candidates per request.
    pub max_candidates: usize,
    /// Maximum query bytes accepted.
    pub max_query_bytes: usize,
    /// Maximum result limit accepted.
    pub max_limit: usize,
    /// Maximum response bytes returned.
    pub max_response_bytes: usize,
    /// Maximum request timeout in seconds.
    pub max_timeout_secs: u64,
    /// Whether grounded citations are required for synthesis answers.
    pub require_grounding: bool,
    /// Whether `[trusted_proxy]` is enabled.
    pub trusted_proxy_enabled: bool,
    /// Allowed proxy authorities when `[trusted_proxy]` is configured.
    pub allowed_authorities: Vec<String>,
    /// Search backend logical name.
    pub search_backend_name: String,
    /// Redacted search credential source (`env:<redacted>` / `file:<redacted>`).
    pub search_secret_source: String,
    /// Whether an external HTTPS reranker (`[reranker]`) is configured.
    pub reranker_enabled: bool,
    /// Configured reranker model name when enabled.
    pub reranker_model: Option<String>,
    /// Redacted reranker credential source when enabled.
    pub reranker_secret_source: Option<String>,
    /// Redis topology name (`standalone`, `sentinel`, or `cluster`).
    pub redis_topology: String,
    /// Whether Redis TLS is enabled.
    pub redis_tls: bool,
    /// Redis fixed quota window in seconds.
    pub quota_window_secs: u64,
    /// Redis fixed quota max requests per window.
    pub quota_max_requests: usize,
    /// Redis quota max active concurrent leases per tenant.
    pub quota_max_active: usize,
    /// Whether OpenAI-compatible answer synthesis is enabled.
    pub synthesis_enabled: bool,
    /// Configured synthesis model name when enabled.
    pub synthesis_model: Option<String>,
    /// Redacted synthesis credential source when enabled.
    pub synthesis_secret_source: Option<String>,
    /// Pre-registered chat synthesis provider catalog (secret-redacted).
    pub synthesis_providers: Vec<EffectiveModelProviderProjection>,
    /// Whether dynamic control-plane sync (`[control_plane]`) is configured.
    pub control_plane_enabled: bool,
    /// Active synced control-plane revision (`0` when static seed config is active).
    pub control_plane_revision: u64,
    /// Seconds elapsed since last successful control-plane sync, if any.
    pub control_plane_sync_lag_secs: Option<u64>,
    /// Immutable global ceilings that dynamic policies cannot exceed.
    pub global_hard_ceilings: GlobalHardCeilingsProjection,
    /// Active audit backend mode (`"http"`, `"file"`, or `"none"`).
    pub audit_backend: String,
    /// Redacted audit credential source when HTTP audit is enabled.
    pub audit_secret_source: Option<String>,
    /// Active GitHub revoke outbox backend (`"redis"` or `"file"`).
    pub revoke_outbox_backend: String,
    /// Configured GitHub OAuth policy version.
    pub policy_version: String,
    /// Organization-to-tenant authorization mappings.
    pub organization_mappings: Vec<EffectiveOrgMappingProjection>,
    /// Configured OIDC identity providers (secret-redacted).
    pub oidc_providers: Vec<EffectiveOidcProviderProjection>,
}

fn mask_secret_ref(raw: &str) -> String {
    if raw.trim().starts_with("env:") {
        "env:<redacted>".to_owned()
    } else if raw.trim().starts_with("file:") {
        "file:<redacted>".to_owned()
    } else {
        "<redacted>".to_owned()
    }
}

impl ServerConfig {
    /// Builds a read-only, secret-redacted configuration projection safe for `GET /v1/admin/config`.
    pub fn effective_projection(&self) -> EffectiveConfigProjection {
        let redis_topology = match self.redis.topology {
            RedisTopologyKind::Standalone => "standalone",
            RedisTopologyKind::Sentinel => "sentinel",
            RedisTopologyKind::Cluster => "cluster",
        }
        .to_owned();
        let synthesis_providers: Vec<EffectiveModelProviderProjection> = self
            .synthesis
            .as_ref()
            .map(|section| {
                section
                    .effective_providers()
                    .into_iter()
                    .map(|(provider_id, cfg)| {
                        let mut allowed = cfg.allowed_models.clone();
                        if allowed.is_empty() {
                            allowed.push(cfg.model.clone());
                        } else if !allowed.contains(&cfg.model) {
                            allowed.insert(0, cfg.model.clone());
                        }
                        EffectiveModelProviderProjection {
                            display_name: cfg
                                .display_name
                                .clone()
                                .unwrap_or_else(|| provider_id.clone()),
                            provider_id,
                            default_model: cfg.model.clone(),
                            allowed_models: allowed,
                            secret_source: mask_secret_ref(&cfg.api_key_ref),
                            timeout_secs: cfg.timeout_secs,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let primary_provider = synthesis_providers
            .iter()
            .find(|p| p.provider_id == "default")
            .or_else(|| synthesis_providers.first());
        let (synthesis_enabled, synthesis_model, synthesis_secret_source) = match primary_provider {
            Some(p) => (
                true,
                Some(p.default_model.clone()),
                Some(p.secret_source.clone()),
            ),
            None => (false, None, None),
        };
        let (reranker_enabled, reranker_model, reranker_secret_source) =
            match self.reranker.as_ref() {
                Some(reranker) => (
                    true,
                    Some(reranker.model.clone()),
                    Some(mask_secret_ref(&reranker.api_key_ref)),
                ),
                None => (false, None, None),
            };
        let (audit_backend, audit_secret_source) = match self.audit.as_ref() {
            Some(audit) if audit.http.is_some() => (
                "http".to_owned(),
                audit
                    .http
                    .as_ref()
                    .map(|http| mask_secret_ref(&http.api_key_ref)),
            ),
            Some(audit) if audit.file.is_some() => ("file".to_owned(), None),
            _ => ("none".to_owned(), None),
        };
        let revoke_outbox_backend = match self.github_oauth.revoke_outbox.as_ref() {
            Some(RevokeOutboxSectionConfig::Redis { .. }) => "redis".to_owned(),
            _ => "file".to_owned(),
        };
        let (trusted_proxy_enabled, allowed_authorities) = match self.trusted_proxy.as_ref() {
            Some(proxy) => (true, proxy.allowed_authorities.clone()),
            None => (false, Vec::new()),
        };
        let organization_mappings = self
            .github_oauth
            .organization_mappings
            .iter()
            .map(|mapping| EffectiveOrgMappingProjection {
                provider: mapping.provider.clone(),
                organization: mapping.organization.clone(),
                tenant_id: mapping.tenant_id.clone(),
                permissions: mapping.permissions.clone(),
                data_scopes: mapping.data_scopes.clone(),
            })
            .collect();
        let oidc_providers = self
            .oidc
            .as_ref()
            .map(|section| {
                section
                    .providers
                    .iter()
                    .map(|p| EffectiveOidcProviderProjection {
                        provider_id: p.provider_id.clone(),
                        display_name: p.display_name.clone(),
                        issuer: p.issuer.clone(),
                        groups_claim: p.groups_claim.clone(),
                        secret_source: mask_secret_ref(&p.client_secret_ref),
                    })
                    .collect()
            })
            .unwrap_or_default();

        EffectiveConfigProjection {
            required_permission: self.policy.required_permission.clone(),
            max_iterations: self.policy.max_iterations,
            target_hits: self.policy.target_hits,
            max_tasks: self.policy.max_tasks,
            max_candidates: self.policy.max_candidates,
            max_query_bytes: self.policy.max_query_bytes,
            max_limit: self.policy.max_limit,
            max_response_bytes: self.policy.max_response_bytes,
            max_timeout_secs: self.policy.max_timeout_secs,
            require_grounding: self.policy.require_grounding,
            trusted_proxy_enabled,
            allowed_authorities,
            search_backend_name: self.search.backend_name.clone(),
            search_secret_source: mask_secret_ref(&self.search.secret_ref),
            reranker_enabled,
            reranker_model,
            reranker_secret_source,
            redis_topology,
            redis_tls: self.redis.tls,
            quota_window_secs: self.redis.quota.window_secs,
            quota_max_requests: self.redis.quota.max_requests,
            quota_max_active: self.redis.quota.max_active,
            synthesis_enabled,
            synthesis_model,
            synthesis_secret_source,
            synthesis_providers,
            control_plane_enabled: self.control_plane.is_some(),
            control_plane_revision: 0,
            control_plane_sync_lag_secs: None,
            global_hard_ceilings: GlobalHardCeilingsProjection {
                max_iterations: self.policy.max_iterations,
                max_tasks: self.policy.max_tasks,
                max_candidates: self.policy.max_candidates,
                max_limit: self.policy.max_limit,
                quota_window_secs: self.redis.quota.window_secs,
                quota_max_requests: self.redis.quota.max_requests,
                quota_max_active: self.redis.quota.max_active,
                require_grounding: self.policy.require_grounding,
            },
            audit_backend,
            audit_secret_source,
            revoke_outbox_backend,
            policy_version: self.github_oauth.policy_version.clone(),
            organization_mappings,
            oidc_providers,
        }
    }

    /// Builds the public non-secret authentication provider summary served by `GET /v1/auth/providers`.
    pub fn public_auth_providers(&self) -> PublicAuthProviders {
        let oidc_providers = self
            .oidc
            .as_ref()
            .map(|section| {
                section
                    .providers
                    .iter()
                    .map(|p| PublicOidcProviderInfo {
                        provider_id: p.provider_id.clone(),
                        display_name: p.display_name.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        PublicAuthProviders {
            github_enabled: true,
            oidc_providers,
        }
    }
}

/// Complete validated TOML configuration for the `aginix-server` production binary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Local HTTP listener address, framing bounds, and graceful shutdown deadlines.
    pub server: ServerListenerConfig,
    /// Optional reverse proxy CIDR allowlist and exact authority allowlist.
    /// When omitted, business and OAuth routes accept direct HTTP requests.
    pub trusted_proxy: Option<TrustedProxyConfig>,
    /// Optional Prometheus metrics endpoint policy (defaults to enabled on the primary port).
    pub metrics: Option<MetricsConfig>,
    /// Runtime, resource, admission, synthesis, and delivery policy limits.
    pub policy: PolicySectionConfig,
    /// Standard HTTPS search backend endpoint, host allowlist, and credential reference.
    pub search: SearchBackendConfig,
    /// Optional HTTPS reranker service configuration (`[reranker]`).
    #[serde(default)]
    pub reranker: Option<RerankerSectionConfig>,
    /// Standard Redis connection topology and distributed quota policy.
    pub redis: RedisSectionConfig,
    /// GitHub OAuth endpoints, Redis state/session settings, key references, and org mappings.
    pub github_oauth: GitHubOAuthSectionConfig,
    /// Optional standard OIDC SSO provider configuration (`[oidc]`).
    #[serde(default)]
    pub oidc: Option<OidcSectionConfig>,
    /// Optional OpenAI-compatible answer synthesis provider configuration.
    pub synthesis: Option<SynthesisSectionConfig>,
    /// Optional durable audit sink configuration (`[audit.file]` or `[audit.http]`).
    pub audit: Option<AuditSectionConfig>,
    /// Optional dynamic tenant/policy control-plane syncer configuration (`[control_plane]`).
    #[serde(default)]
    pub control_plane: Option<ControlPlaneSectionConfig>,
    /// Optional OpenTelemetry & built-in trace span exporter configuration (`[observability]`).
    #[serde(default)]
    pub observability: Option<ObservabilitySectionConfig>,
}

/// Local HTTP listener configuration (`[server]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerListenerConfig {
    /// Socket address to bind, such as `127.0.0.1:8080`.
    pub bind_addr: String,
    /// Maximum accepted HTTP request header section size in bytes.
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    /// Maximum accepted HTTP request body size in bytes.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Per-connection socket read timeout in seconds.
    #[serde(default = "default_read_timeout_secs")]
    pub read_timeout_secs: u64,
    /// Per-connection socket write timeout in seconds.
    #[serde(default = "default_write_timeout_secs")]
    pub write_timeout_secs: u64,
    /// Pre-drain delay in seconds after entering draining state before stopping HTTP accept (`0..=300`).
    #[serde(default)]
    pub pre_drain_delay_secs: u64,
    /// Maximum time in seconds to drain accepted connections during graceful shutdown.
    #[serde(default = "default_drain_timeout_secs")]
    pub drain_timeout_secs: u64,
    /// Maximum time in seconds to wait after forced cancellation during shutdown.
    #[serde(default = "default_force_stop_timeout_secs")]
    pub force_stop_timeout_secs: u64,
    /// Maximum number of concurrently handled TCP connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

/// Trusted reverse proxy and transport security configuration (`[trusted_proxy]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedProxyConfig {
    /// Canonical IPv4/IPv6 CIDR networks permitted to send forwarded requests.
    pub allowed_networks: Vec<String>,
    /// Retained for compatibility; standalone deployments keep this `false`.
    #[serde(default)]
    pub require_mtls: bool,
    /// Exact external `Host` / authority values accepted by the endpoint (no `*` wildcards).
    pub allowed_authorities: Vec<String>,
}

/// Optional Prometheus metrics access configuration (`[metrics]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Whether `GET /metrics` is exposed on the primary port (no mTLS or authentication).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Cross-module runtime, budget, resource, admission, and delivery policy (`[policy]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySectionConfig {
    /// Permission string required for callers to invoke search.
    #[serde(default = "default_required_permission")]
    pub required_permission: String,
    /// Maximum planner/retriever iterations per search request.
    #[serde(default = "default_max_iterations")]
    pub max_iterations: usize,
    /// Minimum candidate hits required before convergence is accepted.
    #[serde(default = "default_target_hits")]
    pub target_hits: usize,
    /// Maximum retrieval tasks started per search request.
    #[serde(default = "default_max_tasks")]
    pub max_tasks: usize,
    /// Maximum candidate hits retained per search request.
    #[serde(default = "default_max_candidates")]
    pub max_candidates: usize,
    /// Maximum cumulative cost units per search request.
    #[serde(default = "default_max_cost_units")]
    pub max_cost_units: u64,
    /// Maximum cumulative input tokens per search request.
    #[serde(default = "default_max_input_tokens")]
    pub max_input_tokens: usize,
    /// Maximum cumulative output tokens per search request.
    #[serde(default = "default_max_output_tokens")]
    pub max_output_tokens: usize,
    /// Maximum active provider operations per search request.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// Maximum UTF-8 byte length of a query accepted at admission and delivery.
    #[serde(default = "default_max_query_bytes")]
    pub max_query_bytes: usize,
    /// Maximum requested hit count (`limit`) accepted by delivery.
    #[serde(default = "default_max_limit")]
    pub max_limit: usize,
    /// Maximum conservative response size in bytes enforced at runtime and delivery.
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    /// Maximum per-request timeout accepted by delivery in seconds.
    #[serde(default = "default_max_timeout_secs")]
    pub max_timeout_secs: u64,
    /// Whether synthesized answers without sufficient source citations must be rejected.
    #[serde(default = "default_true")]
    pub require_grounding: bool,
}

/// Standard HTTPS search backend configuration (`[search]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchBackendConfig {
    /// HTTPS search backend endpoint URL.
    pub endpoint: String,
    /// Stable logical name recorded in hit provenance.
    pub backend_name: String,
    /// Exact lowercase DNS hosts or IP literals permitted for egress.
    pub allowed_hosts: Vec<String>,
    /// Secret reference (`env:` or `file:`) for backend authentication credentials.
    pub secret_ref: String,
    /// Maximum number of candidates returned in one backend page.
    #[serde(default = "default_search_max_page_items")]
    pub max_page_items: usize,
    /// Maximum backend HTTP response body size in bytes.
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    /// Per-request backend timeout in seconds.
    #[serde(default = "default_search_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum transport attempts, including the initial request.
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    /// Optional PEM CA certificate file trusted for internal/private HTTPS search endpoints.
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    /// Force HTTP/1.1 connections to the search backend (recommended behind L4 ClusterIP services).
    #[serde(default)]
    pub http1_only: bool,
    /// Optional idle timeout in seconds before pooled keep-alive search connections are closed.
    #[serde(default)]
    pub pool_idle_timeout_secs: Option<u64>,
}

impl fmt::Debug for SearchBackendConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SearchBackendConfig")
            .field("endpoint", &self.endpoint)
            .field("backend_name", &self.backend_name)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("secret_ref", &"<redacted>")
            .field("max_page_items", &self.max_page_items)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_attempts", &self.max_attempts)
            .field("ca_cert_path", &self.ca_cert_path)
            .field("http1_only", &self.http1_only)
            .field("pool_idle_timeout_secs", &self.pool_idle_timeout_secs)
            .finish()
    }
}

/// Optional HTTPS reranker service configuration (`[reranker]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RerankerSectionConfig {
    /// HTTPS rerank endpoint URL (for example `https://rerank.example.internal/v1/rerank`).
    pub endpoint: String,
    /// Exact lowercase DNS hosts or IP literals permitted for rerank egress.
    pub allowed_hosts: Vec<String>,
    /// Secret reference (`env:` or `file:`) for rerank API authentication credentials.
    pub api_key_ref: String,
    /// Model identifier sent in rerank requests.
    pub model: String,
    /// Per-request rerank timeout in seconds.
    #[serde(default = "default_reranker_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum transport attempts, including the initial request.
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    /// Maximum rerank HTTP response body size in bytes.
    #[serde(default = "default_reranker_max_response_bytes")]
    pub max_response_bytes: usize,
    /// Optional upper bound on `top_n` candidates returned by the reranker.
    #[serde(default)]
    pub top_n: Option<usize>,
    /// Optional PEM CA certificate file trusted for internal/private HTTPS rerank endpoints.
    #[serde(default)]
    pub ca_cert_path: Option<String>,
}

impl fmt::Debug for RerankerSectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RerankerSectionConfig")
            .field("endpoint", &self.endpoint)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("api_key_ref", &"<redacted>")
            .field("model", &self.model)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_attempts", &self.max_attempts)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("top_n", &self.top_n)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

/// Supported Redis deployment topology modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RedisTopologyKind {
    /// Single standalone Redis endpoint.
    Standalone,
    /// Redis Sentinel service discovery topology.
    Sentinel,
    /// Redis Cluster startup endpoints topology.
    Cluster,
}

/// Standard Redis connection and distributed quota configuration (`[redis]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisSectionConfig {
    /// Redis topology selector (`standalone`, `sentinel`, or `cluster`).
    pub topology: RedisTopologyKind,
    /// Standard `rediss://host:port` or `redis://host:port` endpoints without embedded credentials.
    pub endpoints: Vec<String>,
    /// Sentinel monitored master service name (required only for `sentinel`).
    pub sentinel_service_name: Option<String>,
    /// Require TLS (`rediss://`) for Redis transport connections.
    #[serde(default = "default_true")]
    pub tls: bool,
    /// Optional Redis database index `0..=15` (forbidden for `cluster`).
    pub database: Option<u32>,
    /// Optional Redis ACL username.
    pub username: Option<String>,
    /// Optional secret reference (`env:` or `file:`) for the Redis ACL password.
    pub password_secret_ref: Option<String>,
    /// Connection and command timeout in seconds.
    #[serde(default = "default_redis_timeout_secs")]
    pub timeout_secs: u64,
    /// Distributed per-tenant quota policy enforced in Redis.
    pub quota: RedisQuotaConfig,
}

impl fmt::Debug for RedisSectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisSectionConfig")
            .field("topology", &self.topology)
            .field("endpoints", &self.endpoints)
            .field("sentinel_service_name", &self.sentinel_service_name)
            .field("tls", &self.tls)
            .field("database", &self.database)
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field(
                "password_secret_ref",
                &self.password_secret_ref.as_ref().map(|_| "<redacted>"),
            )
            .field("timeout_secs", &self.timeout_secs)
            .field("quota", &self.quota)
            .finish()
    }
}

/// Distributed Redis quota limits (`[redis.quota]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisQuotaConfig {
    /// Fixed rate-limit window duration in seconds.
    #[serde(default = "default_quota_window_secs")]
    pub window_secs: u64,
    /// Maximum accumulated request cost per tenant in one window.
    #[serde(default = "default_quota_max_requests")]
    pub max_requests: usize,
    /// Maximum active concurrent reservations per tenant.
    #[serde(default = "default_quota_max_active")]
    pub max_active: usize,
    /// Active reservation TTL in seconds for crash recovery.
    #[serde(default = "default_quota_reservation_ttl_secs")]
    pub reservation_ttl_secs: u64,
    /// Key prefix for Redis quota entries (ASCII alphanumeric plus `:`, `_`, `-`, max 128 bytes).
    #[serde(default = "default_quota_key_prefix")]
    pub key_prefix: String,
}

/// GitHub OAuth authentication, session store, and organization mapping configuration (`[github_oauth]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubOAuthSectionConfig {
    /// GitHub OAuth application client identifier.
    pub client_id: String,
    /// Secret reference (`env:` or `file:`) for the GitHub OAuth client secret.
    pub client_secret_ref: String,
    /// Exact registered HTTPS callback URI.
    pub redirect_uri: String,
    /// Requested GitHub OAuth scopes.
    #[serde(default = "default_github_scopes")]
    pub scopes: Vec<String>,
    /// Short-lived OAuth state record TTL in seconds.
    #[serde(default = "default_state_ttl_secs")]
    pub state_ttl_secs: u64,
    /// Issued session TTL in seconds.
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: u64,
    /// Timeout in seconds for GitHub OAuth HTTP calls and Redis state/session operations.
    #[serde(default = "default_github_timeout_secs")]
    pub timeout_secs: u64,
    /// Redis key prefix for OAuth state records.
    #[serde(default = "default_state_prefix")]
    pub state_prefix: String,
    /// Redis key prefix for GitHub session records.
    #[serde(default = "default_session_prefix")]
    pub session_prefix: String,
    /// Secret reference (`env:` or `file:`) for the 32-byte OAuth state HMAC key.
    pub state_hmac_key_ref: String,
    /// Secret reference (`env:` or `file:`) for the 32-byte OAuth state AES-256-GCM key.
    pub state_aes_key_ref: String,
    /// Secret reference (`env:` or `file:`) for the 32-byte session HMAC key.
    pub session_hmac_key_ref: String,
    /// Secret reference (`env:` or `file:`) for the 32-byte session AES-256-GCM key.
    pub session_aes_key_ref: String,
    /// Legacy durable local file path for pending GitHub session revocation outbox records.
    ///
    /// Mutually exclusive with `[github_oauth.revoke_outbox]`.
    #[serde(default)]
    pub revoke_outbox_path: Option<String>,
    /// Structured GitHub session revocation outbox backend (`redis` or `file`).
    ///
    /// Mutually exclusive with `github_oauth.revoke_outbox_path`.
    #[serde(default)]
    pub revoke_outbox: Option<RevokeOutboxSectionConfig>,
    /// Authorization policy version recorded on issued identities.
    pub policy_version: String,
    /// Explicit GitHub organization-to-tenant authorization mappings.
    pub organization_mappings: Vec<OrgMappingConfig>,
}

impl fmt::Debug for GitHubOAuthSectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitHubOAuthSectionConfig")
            .field("client_id", &self.client_id)
            .field("client_secret_ref", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("state_ttl_secs", &self.state_ttl_secs)
            .field("session_ttl_secs", &self.session_ttl_secs)
            .field("timeout_secs", &self.timeout_secs)
            .field("state_prefix", &self.state_prefix)
            .field("session_prefix", &self.session_prefix)
            .field("state_hmac_key_ref", &"<redacted>")
            .field("state_aes_key_ref", &"<redacted>")
            .field("session_hmac_key_ref", &"<redacted>")
            .field("session_aes_key_ref", &"<redacted>")
            .field("revoke_outbox_path", &self.revoke_outbox_path)
            .field("revoke_outbox", &self.revoke_outbox)
            .field("policy_version", &self.policy_version)
            .field("organization_mappings", &self.organization_mappings)
            .finish()
    }
}

/// Structured GitHub session revocation outbox backend (`[github_oauth.revoke_outbox]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum RevokeOutboxSectionConfig {
    /// Durable local append-only encrypted file outbox (single-instance deployments).
    File {
        /// Filesystem path to the encrypted revoke outbox journal.
        path: String,
    },
    /// Distributed Redis-backed encrypted revoke outbox (stateless multi-replica deployments).
    Redis {
        /// Redis key prefix embedded in the Cluster hash tag `{<key_prefix>:revoke}`.
        #[serde(default = "default_revoke_outbox_prefix")]
        key_prefix: String,
        /// Maximum pending records allowed before `enqueue` fails closed.
        #[serde(default = "default_revoke_max_pending")]
        max_pending: usize,
        /// Initial grace delay in milliseconds before background workers may claim a newly
        /// enqueued record (`0..=300_000`, default `5000`).
        #[serde(default = "default_revoke_initial_grace_ms")]
        initial_grace_ms: u64,
        /// Worker claim lease TTL in seconds.
        #[serde(default = "default_revoke_lease_ttl_secs")]
        lease_ttl_secs: u64,
        /// Maximum failed attempts before moving a record to the dead-letter set.
        #[serde(default = "default_revoke_retry_max_attempts")]
        retry_max_attempts: u32,
        /// Base exponential retry backoff in milliseconds.
        #[serde(default = "default_revoke_base_backoff_ms")]
        base_backoff_ms: u64,
        /// Maximum exponential retry backoff in seconds.
        #[serde(default = "default_revoke_max_backoff_secs")]
        max_backoff_secs: u64,
        /// Retention TTL in seconds for the dead-letter sorted set.
        #[serde(default = "default_revoke_dead_letter_ttl_secs")]
        dead_letter_ttl_secs: u64,
        /// Maximum dead-letter record IDs retained in Redis.
        #[serde(default = "default_revoke_dead_letter_max_items")]
        dead_letter_max_items: usize,
        /// Background worker polling interval in milliseconds.
        #[serde(default = "default_revoke_poll_interval_ms")]
        poll_interval_ms: u64,
        /// Maximum records claimed per atomic Lua poll cycle.
        #[serde(default = "default_revoke_batch_size")]
        batch_size: usize,
    },
}

/// One explicit GitHub organization-to-tenant mapping (`[[github_oauth.organization_mappings]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgMappingConfig {
    /// Identity provider identifier (defaults to `"github"` when omitted).
    #[serde(default = "default_github_provider")]
    pub provider: String,
    /// Exact GitHub organization login or OIDC group claim value.
    pub organization: String,
    /// Tenant identifier issued to members of this organization.
    pub tenant_id: String,
    /// Permissions granted to members of this organization.
    pub permissions: Vec<String>,
    /// Approved data scopes granted to members of this organization.
    pub data_scopes: Vec<String>,
}

/// Optional OIDC SSO configuration section (`[oidc]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSectionConfig {
    /// Configured OIDC identity providers (`[[oidc.providers]]`).
    #[serde(default)]
    pub providers: Vec<OidcProviderSectionConfig>,
    /// Optional Redis key prefix for isolated OIDC state records (`{<prefix>:oidc_state}:<hash>`).
    /// Defaults to `[github_oauth].state_prefix` when omitted.
    #[serde(default)]
    pub state_prefix: Option<String>,
    /// Optional OIDC state TTL in seconds (defaults to `[github_oauth].state_ttl_secs`).
    #[serde(default)]
    pub state_ttl_secs: Option<u64>,
    /// Timeout in seconds for OIDC discovery, JWKS, and token HTTP calls.
    #[serde(default = "default_oidc_timeout_secs")]
    pub timeout_secs: u64,
    /// Cache TTL in seconds for discovery and JWKS documents.
    #[serde(default = "default_oidc_jwks_cache_ttl_secs")]
    pub jwks_cache_ttl_secs: u64,
}

/// One OIDC identity provider configuration (`[[oidc.providers]]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderSectionConfig {
    /// Unique URL-safe provider identifier (e.g. `"okta"`, `"keycloak"`, `"entra"`).
    pub provider_id: String,
    /// Human-readable display name shown on the login UI.
    pub display_name: String,
    /// Exact expected `iss` claim and HTTPS issuer URL.
    pub issuer: String,
    /// Exact HTTPS OIDC discovery endpoint (`/.well-known/openid-configuration`).
    pub discovery_url: String,
    /// Exact lowercase DNS hosts or IP literals permitted for discovery, JWKS, and token egress.
    pub allowed_hosts: Vec<String>,
    /// Registered OIDC application client identifier.
    pub client_id: String,
    /// Secret reference (`env:` or `file:`) for the OIDC client secret.
    pub client_secret_ref: String,
    /// Exact registered HTTPS callback URI (`https://<authority>/auth/oidc/<provider_id>/callback`).
    pub redirect_uri: String,
    /// Requested OIDC scopes (must include `"openid"`).
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// Dot-separated claim path containing group/role memberships (default `"groups"`).
    #[serde(default = "default_oidc_groups_claim")]
    pub groups_claim: String,
    /// Optional PEM CA certificate file trusted for internal/private OIDC IdPs.
    #[serde(default)]
    pub ca_cert_path: Option<String>,
}

impl fmt::Debug for OidcProviderSectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcProviderSectionConfig")
            .field("provider_id", &self.provider_id)
            .field("display_name", &self.display_name)
            .field("issuer", &self.issuer)
            .field("discovery_url", &self.discovery_url)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("client_id", &self.client_id)
            .field("client_secret_ref", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("groups_claim", &self.groups_claim)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

/// Optional answer synthesis provider section (`[synthesis]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynthesisSectionConfig {
    /// Primary OpenAI-compatible HTTPS chat completions provider (`[synthesis.openai]`, registered as `"default"`).
    #[serde(default)]
    pub openai: Option<OpenAiSectionConfig>,
    /// Optional named multi-provider registry (`[synthesis.providers.<id>]`).
    #[serde(default)]
    pub providers: BTreeMap<String, OpenAiSectionConfig>,
}

impl SynthesisSectionConfig {
    /// Returns all configured providers keyed by provider ID (`"default"` for `[synthesis.openai]`).
    pub fn effective_providers(&self) -> BTreeMap<String, &OpenAiSectionConfig> {
        let mut out = BTreeMap::new();
        if let Some(openai) = &self.openai {
            out.insert("default".to_owned(), openai);
        }
        for (id, cfg) in &self.providers {
            out.insert(id.clone(), cfg);
        }
        out
    }
}

/// OpenAI-compatible HTTPS synthesis provider configuration (`[synthesis.openai]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenAiSectionConfig {
    /// Exact HTTPS chat completions endpoint URL.
    pub endpoint: String,
    /// Exact lowercase DNS hosts or IP literals permitted for egress.
    pub allowed_hosts: Vec<String>,
    /// Model identifier sent to the OpenAI-compatible provider.
    pub model: String,
    /// Optional allowlist of additional model IDs selectable for this provider in Web Console.
    #[serde(default)]
    pub allowed_models: Vec<String>,
    /// Optional display name shown in the Web Console model catalog.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Secret reference (`env:` or `file:`) for the API bearer credential.
    pub api_key_ref: String,
    /// Per-request provider timeout in seconds.
    #[serde(default = "default_openai_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum transport attempts, including the initial request.
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    /// Maximum provider HTTP response body size in bytes.
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    /// Optional PEM CA certificate file trusted for internal/private HTTPS model endpoints.
    #[serde(default)]
    pub ca_cert_path: Option<String>,
}

impl fmt::Debug for OpenAiSectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenAiSectionConfig")
            .field("endpoint", &self.endpoint)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("model", &self.model)
            .field("allowed_models", &self.allowed_models)
            .field("display_name", &self.display_name)
            .field("api_key_ref", &"<redacted>")
            .field("timeout_secs", &self.timeout_secs)
            .field("max_attempts", &self.max_attempts)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

/// Optional dynamic control-plane syncer configuration (`[control_plane]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlaneSectionConfig {
    /// Exact HTTPS snapshot endpoint URL on `search-gateway` (e.g. `https://search-gateway:8443/internal/v1/control-plane/snapshot`).
    pub endpoint: String,
    /// Exact lowercase DNS hosts or IP literals permitted for egress.
    pub allowed_hosts: Vec<String>,
    /// Secret reference (`env:` or `file:`) for the dedicated control-plane bearer token.
    pub api_key_ref: String,
    /// Optional secret reference (`env:` or `file:`) for the shared 32-byte HMAC-SHA256 key
    /// used to verify tenant API keys (`agx_...`) consistently with `search-gateway`.
    #[serde(default)]
    pub api_key_hmac_key_ref: Option<String>,
    /// Optional secret reference (`env:` or `file:`) for the shared 32-byte AES-256-GCM key
    /// used to decrypt dynamic Model/OIDC provider secrets synced from `search-gateway`.
    #[serde(default)]
    pub provider_secrets_aes_key_ref: Option<String>,
    /// Background snapshot polling interval in seconds (default `5`).
    #[serde(default = "default_control_plane_sync_interval_secs")]
    pub sync_interval_secs: u64,
    /// Per-poll request timeout in seconds (default `5`).
    #[serde(default = "default_control_plane_timeout_secs")]
    pub timeout_secs: u64,
    /// Optional PEM CA certificate file trusted for internal/private HTTPS control-plane endpoints.
    #[serde(default)]
    pub ca_cert_path: Option<String>,
}

impl fmt::Debug for ControlPlaneSectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlPlaneSectionConfig")
            .field("endpoint", &self.endpoint)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("api_key_ref", &"<redacted>")
            .field(
                "api_key_hmac_key_ref",
                &self.api_key_hmac_key_ref.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "provider_secrets_aes_key_ref",
                &self
                    .provider_secrets_aes_key_ref
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field("sync_interval_secs", &self.sync_interval_secs)
            .field("timeout_secs", &self.timeout_secs)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

fn default_control_plane_sync_interval_secs() -> u64 {
    5
}

fn default_control_plane_timeout_secs() -> u64 {
    5
}

/// Optional distributed tracing & observability configuration (`[observability]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilitySectionConfig {
    /// Optional OTLP/HTTP JSON trace endpoint (e.g. `http://otel-collector:4318/v1/traces`).
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// Sampling percentage in `0..=100` for normal non-error fast spans (default `100`).
    #[serde(default = "default_observability_sample_percent")]
    pub sample_percent: u8,
    /// Whether to export redacted spans to `search-gateway` `/internal/v1/traces/batch` (default `true` when gateway control-plane/audit is configured).
    #[serde(default = "default_true")]
    pub internal_trace_enabled: bool,
    /// Threshold in milliseconds above which spans are always retained regardless of `sample_ratio` (default `1000`).
    #[serde(default = "default_observability_slow_request_ms")]
    pub slow_request_ms: u64,
}

fn default_observability_sample_percent() -> u8 {
    100
}

fn default_observability_slow_request_ms() -> u64 {
    1000
}

/// Optional durable audit configuration (`[audit]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSectionConfig {
    /// Local durable append-only file audit journal configuration.
    ///
    /// Mutually exclusive with `[audit.http]`.
    #[serde(default)]
    pub file: Option<FileAuditConfig>,
    /// Remote HTTPS durable audit sink configuration.
    ///
    /// Mutually exclusive with `[audit.file]`.
    #[serde(default)]
    pub http: Option<HttpAuditConfig>,
    /// Optional secret reference (`env:` or `file:`) for a shared 32-byte HMAC-SHA256
    /// identifier redaction key across cluster replicas.
    #[serde(default)]
    pub redaction_hmac_key_ref: Option<String>,
}

impl fmt::Debug for AuditSectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuditSectionConfig")
            .field("file", &self.file)
            .field("http", &self.http)
            .field(
                "redaction_hmac_key_ref",
                &self.redaction_hmac_key_ref.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Durable file audit journal configuration (`[audit.file]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileAuditConfig {
    /// Filesystem path to the append-only audit journal.
    pub path: String,
}

/// Remote HTTPS durable audit sink configuration (`[audit.http]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpAuditConfig {
    /// Exact HTTPS audit ingestion endpoint URL.
    pub endpoint: String,
    /// Exact lowercase DNS hosts or IP literals permitted for audit egress.
    pub allowed_hosts: Vec<String>,
    /// Secret reference (`env:` or `file:`) for the audit endpoint bearer API key.
    pub api_key_ref: String,
    /// Optional PEM CA certificate file trusted for internal/private HTTPS audit endpoints.
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    /// Per-request audit HTTP timeout in seconds.
    #[serde(default = "default_audit_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum audit HTTP response body size in bytes.
    #[serde(default = "default_audit_max_response_bytes")]
    pub max_response_bytes: usize,
    /// Force HTTP/1.1 connections to the audit endpoint (recommended behind L4 ClusterIP services).
    #[serde(default)]
    pub http1_only: bool,
    /// Optional idle timeout in seconds before pooled keep-alive audit connections are closed.
    #[serde(default)]
    pub pool_idle_timeout_secs: Option<u64>,
}

impl fmt::Debug for HttpAuditConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpAuditConfig")
            .field("endpoint", &self.endpoint)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("api_key_ref", &"<redacted>")
            .field("ca_cert_path", &self.ca_cert_path)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("http1_only", &self.http1_only)
            .field("pool_idle_timeout_secs", &self.pool_idle_timeout_secs)
            .finish()
    }
}
impl ServerConfig {
    /// Parses and validates a [`ServerConfig`] from a bounded TOML string (at most 1 MiB).
    pub fn from_toml_str(input: &str) -> Result<Self> {
        if input.len() > MAX_CONFIG_BYTES {
            return Err(AginixError::InvalidRequest(
                "server configuration exceeds 1 MiB size limit".into(),
            ));
        }
        let config: Self = toml::from_str(input)
            .map_err(|_| AginixError::InvalidRequest("invalid server TOML configuration".into()))?;
        config.validate()?;
        Ok(config)
    }

    /// Reads, bounds-checks (regular file, at most 1 MiB), parses, and validates a TOML file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(|_| {
            AginixError::InvalidRequest("failed to open server configuration file".into())
        })?;
        let metadata = file.metadata().map_err(|_| {
            AginixError::InvalidRequest("failed to inspect server configuration file".into())
        })?;
        if !metadata.is_file() {
            return Err(AginixError::InvalidRequest(
                "server configuration path must be a regular file".into(),
            ));
        }
        if metadata.len() > MAX_CONFIG_FILE_BYTES {
            return Err(AginixError::InvalidRequest(
                "server configuration file exceeds 1 MiB size limit".into(),
            ));
        }

        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_CONFIG_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| {
                AginixError::InvalidRequest("failed to read server configuration file".into())
            })?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(AginixError::InvalidRequest(
                "server configuration file exceeds 1 MiB size limit".into(),
            ));
        }
        let content = String::from_utf8(bytes).map_err(|_| {
            AginixError::InvalidRequest("server configuration file is not valid UTF-8".into())
        })?;
        Self::from_toml_str(&content)
    }

    /// Validates all local and cross-module invariants across every configuration section.
    pub fn validate(&self) -> Result<()> {
        let _ = self.http_server_config()?;
        let _ = self.trusted_proxy_policy()?;
        let _ = self.transport_security_policy()?;
        let _ = self.metrics_access_policy()?;
        let _ = self.service_policy_config()?;

        // Search backend validation
        let _ = self.search_backend_policy()?;
        let _ = self.search_http_pool_config()?;
        if self.search.backend_name.trim().is_empty()
            || self
                .search
                .backend_name
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err(AginixError::InvalidRequest(
                "search backend_name must be non-empty without control characters".into(),
            ));
        }
        validate_allowed_hosts(&self.search.allowed_hosts, "search")?;
        ModelEndpointPolicy::production(self.search.allowed_hosts.clone())
            .validate_endpoint(&self.search.endpoint)?;
        let _ = SecretRef::parse(&self.search.secret_ref)?;
        if let Some(ca_cert_path) = &self.search.ca_cert_path {
            validate_file_path(ca_cert_path, "search CA certificate path")?;
        }

        // Optional HTTPS reranker validation
        if let Some(reranker) = &self.reranker {
            let _ = SecretRef::parse(&reranker.api_key_ref)?;
            validate_allowed_hosts(&reranker.allowed_hosts, "reranker")?;
            ModelEndpointPolicy::production(reranker.allowed_hosts.clone())
                .validate_endpoint(&reranker.endpoint)?;
            if let Some(ca_cert_path) = &reranker.ca_cert_path {
                validate_file_path(ca_cert_path, "reranker CA certificate path")?;
            }
            if reranker.model.trim().is_empty()
                || reranker.model.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(AginixError::InvalidRequest(
                    "reranker model must be non-empty without control characters".into(),
                ));
            }
            let _ = self.reranker_policy()?;
        }

        // Redis connection and quota validation
        let _ = self.redis_connection_config()?;
        let _ = self.redis_quota_policy()?;
        validate_redis_quota_key_prefix(&self.redis.quota.key_prefix)?;

        // GitHub OAuth validation
        let _ = self.github_oauth_config()?;
        if let Some(proxy) = &self.trusted_proxy {
            validate_oauth_redirect_matches_proxy(
                &self.github_oauth.redirect_uri,
                &proxy.allowed_authorities,
            )?;
        }
        let _ = self.github_claim_mapper()?;
        let _ = self.symmetric_key_refs()?;
        if self.github_oauth.state_ttl_secs == 0
            || self.github_oauth.state_ttl_secs > MAX_TIMEOUT_SECS
            || self.github_oauth.session_ttl_secs == 0
            || self.github_oauth.session_ttl_secs > MAX_SESSION_TTL_SECS
            || self.github_oauth.timeout_secs == 0
            || self.github_oauth.timeout_secs > MAX_TIMEOUT_SECS
        {
            return Err(AginixError::InvalidRequest(
                "GitHub OAuth TTLs and timeout are out of bounds".into(),
            ));
        }
        validate_redis_auth_prefix(&self.github_oauth.state_prefix, "OAuth state")?;
        validate_redis_auth_prefix(&self.github_oauth.session_prefix, "OAuth session")?;
        if let Some(path) = self.effective_file_revoke_outbox_path()? {
            validate_file_path(path, "GitHub revoke outbox path")?;
        }
        let _ = self.redis_revoke_outbox_policy()?;

        // Optional OIDC SSO validation
        if let Some(oidc) = &self.oidc {
            if oidc.timeout_secs == 0
                || oidc.timeout_secs > MAX_TIMEOUT_SECS
                || oidc.jwks_cache_ttl_secs == 0
                || oidc.jwks_cache_ttl_secs > MAX_TIMEOUT_SECS
            {
                return Err(AginixError::InvalidRequest(
                    "OIDC timeout_secs and jwks_cache_ttl_secs are out of bounds".into(),
                ));
            }
            if let Some(prefix) = &oidc.state_prefix {
                validate_redis_auth_prefix(prefix, "OIDC state")?;
            }
            if let Some(ttl) = oidc.state_ttl_secs {
                if ttl == 0 || ttl > MAX_OIDC_STATE_TTL_SECS {
                    return Err(AginixError::InvalidRequest(
                        "OIDC state_ttl_secs must be between 1 and 3600".into(),
                    ));
                }
            } else if !oidc.providers.is_empty()
                && self.github_oauth.state_ttl_secs > MAX_OIDC_STATE_TTL_SECS
            {
                return Err(AginixError::InvalidRequest(
                    "effective OIDC state_ttl_secs must be between 1 and 3600".into(),
                ));
            }
            let _ = self.oidc_provider_configs()?;
            if let Some(proxy) = &self.trusted_proxy {
                for provider in &oidc.providers {
                    validate_oidc_redirect_matches_proxy(
                        &provider.redirect_uri,
                        &provider.provider_id,
                        &proxy.allowed_authorities,
                    )?;
                }
            }
        }

        // Optional OpenAI synthesis validation
        if let Some(synthesis) = &self.synthesis {
            if synthesis.openai.is_some() && synthesis.providers.contains_key("default") {
                return Err(AginixError::InvalidRequest(
                    "cannot define both [synthesis.openai] and [synthesis.providers.default]"
                        .into(),
                ));
            }
            let providers = synthesis.effective_providers();
            if providers.is_empty() {
                return Err(AginixError::InvalidRequest(
                    "[synthesis] must define [synthesis.openai] or at least one [synthesis.providers.<id>]"
                        .into(),
                ));
            }
            for (provider_id, openai) in providers {
                if provider_id.trim().is_empty()
                    || provider_id.len() > 64
                    || provider_id
                        .bytes()
                        .any(|b| b.is_ascii_control() || b == b'/')
                {
                    return Err(AginixError::InvalidRequest(
                        "synthesis provider id is invalid".into(),
                    ));
                }
                let _ = SecretRef::parse(&openai.api_key_ref)?;
                validate_allowed_hosts(&openai.allowed_hosts, "OpenAI synthesis")?;
                ModelEndpointPolicy::production(openai.allowed_hosts.clone())
                    .validate_endpoint(&openai.endpoint)?;
                if let Some(ca_cert_path) = &openai.ca_cert_path {
                    validate_file_path(ca_cert_path, "OpenAI CA certificate path")?;
                }
                if openai.model.trim().is_empty()
                    || openai.model.bytes().any(|byte| byte.is_ascii_control())
                {
                    return Err(AginixError::InvalidRequest(
                        "OpenAI synthesis model must be non-empty without control characters"
                            .into(),
                    ));
                }
                for allowed in &openai.allowed_models {
                    if allowed.trim().is_empty()
                        || allowed.bytes().any(|byte| byte.is_ascii_control())
                    {
                        return Err(AginixError::InvalidRequest(
                            "OpenAI synthesis allowed_models entries must be non-empty without control characters"
                                .into(),
                        ));
                    }
                }
                if openai.timeout_secs == 0
                    || openai.timeout_secs > MAX_TIMEOUT_SECS
                    || openai.max_attempts == 0
                    || openai.max_response_bytes == 0
                    || openai.max_response_bytes > MAX_RESPONSE_BYTES_LIMIT
                {
                    return Err(AginixError::InvalidRequest(
                        "OpenAI synthesis limits are out of bounds".into(),
                    ));
                }
            }
        }

        // Optional dynamic control-plane syncer validation
        if let Some(cp) = &self.control_plane {
            let _ = SecretRef::parse(&cp.api_key_ref)?;
            if let Some(hmac_ref) = &cp.api_key_hmac_key_ref {
                let _ = SecretRef::parse(hmac_ref)?;
            }
            if let Some(aes_ref) = &cp.provider_secrets_aes_key_ref {
                let _ = SecretRef::parse(aes_ref)?;
            }
            validate_allowed_hosts(&cp.allowed_hosts, "control_plane")?;
            ModelEndpointPolicy::production(cp.allowed_hosts.clone())
                .validate_endpoint(&cp.endpoint)?;
            if let Some(ca_cert_path) = &cp.ca_cert_path {
                validate_file_path(ca_cert_path, "control_plane CA certificate path")?;
            }
            if cp.sync_interval_secs == 0
                || cp.sync_interval_secs > MAX_TIMEOUT_SECS
                || cp.timeout_secs == 0
                || cp.timeout_secs > MAX_TIMEOUT_SECS
            {
                return Err(AginixError::InvalidRequest(
                    "control_plane sync_interval_secs and timeout_secs are out of bounds".into(),
                ));
            }
        }

        // Optional observability configuration validation
        if let Some(obs) = &self.observability {
            if obs.sample_percent > 100 {
                return Err(AginixError::InvalidRequest(
                    "observability.sample_percent must be in 0..=100".into(),
                ));
            }
            if let Some(raw_ep) = &obs.otlp_endpoint {
                let ep = raw_ep.trim();
                if !ep.is_empty() {
                    if ep.bytes().any(|b| b <= 0x1f || b == 0x7f) {
                        return Err(AginixError::InvalidRequest(
                            "observability.otlp_endpoint must not contain control characters"
                                .into(),
                        ));
                    }
                    let parsed = reqwest::Url::parse(ep).map_err(|_| {
                        AginixError::InvalidRequest(
                            "observability.otlp_endpoint must be a valid URL".into(),
                        )
                    })?;
                    if !matches!(parsed.scheme(), "http" | "https")
                        || parsed.host_str().is_none()
                        || parsed.fragment().is_some()
                    {
                        return Err(AginixError::InvalidRequest(
                            "observability.otlp_endpoint must be an http:// or https:// URL without fragments".into(),
                        ));
                    }
                }
            }
        }

        // Optional durable audit journal validation
        if let Some(audit) = &self.audit {
            match (&audit.file, &audit.http) {
                (Some(file), None) => {
                    validate_file_path(&file.path, "audit file path")?;
                }
                (None, Some(http)) => {
                    let _ = SecretRef::parse(&http.api_key_ref)?;
                    validate_allowed_hosts(&http.allowed_hosts, "HTTP audit")?;
                    ModelEndpointPolicy::production(http.allowed_hosts.clone())
                        .validate_endpoint(&http.endpoint)?;
                    if let Some(ca_cert_path) = &http.ca_cert_path {
                        validate_file_path(ca_cert_path, "HTTP audit CA certificate path")?;
                    }
                    let _ = self.http_audit_policy()?;
                }
                (Some(_), Some(_)) => {
                    return Err(AginixError::InvalidRequest(
                        "cannot configure both audit.file and audit.http".into(),
                    ));
                }
                (None, None) => {
                    return Err(AginixError::InvalidRequest(
                        "audit section must configure either audit.file or audit.http".into(),
                    ));
                }
            }
            if let Some(key_ref) = &audit.redaction_hmac_key_ref {
                let _ = SecretRef::parse(key_ref)?;
            }
        }

        if let Some(api_key_hmac_ref) = self.api_key_hmac_key_ref()? {
            let oauth_refs = self.symmetric_key_refs()?;
            if oauth_refs.contains(&api_key_hmac_ref) {
                return Err(AginixError::InvalidRequest(
                    "control_plane.api_key_hmac_key_ref must be distinct from OAuth symmetric key references"
                        .into(),
                ));
            }
            if self.redaction_hmac_key_ref()?.as_ref() == Some(&api_key_hmac_ref) {
                return Err(AginixError::InvalidRequest(
                    "control_plane.api_key_hmac_key_ref must be distinct from audit.redaction_hmac_key_ref"
                        .into(),
                ));
            }
        }

        let _ = self.all_secret_refs()?;
        Ok(())
    }

    /// Builds and validates the [`HttpServerConfig`] for the local listener.
    pub fn http_server_config(&self) -> Result<HttpServerConfig> {
        let bind_addr = self.server.bind_addr.parse::<SocketAddr>().map_err(|_| {
            AginixError::InvalidRequest("server.bind_addr must be a valid socket address".into())
        })?;
        if self.server.max_header_bytes == 0
            || self.server.max_header_bytes > MAX_HEADER_BYTES_LIMIT
            || self.server.max_body_bytes == 0
            || self.server.max_body_bytes > MAX_BODY_BYTES_LIMIT
            || self
                .server
                .max_header_bytes
                .checked_add(self.server.max_body_bytes)
                .and_then(|total| total.checked_add(4))
                .is_none()
            || self.server.read_timeout_secs == 0
            || self.server.read_timeout_secs > MAX_TIMEOUT_SECS
            || self.server.write_timeout_secs == 0
            || self.server.write_timeout_secs > MAX_TIMEOUT_SECS
            || self.server.pre_drain_delay_secs > MAX_PRE_DRAIN_DELAY_SECS
            || self.server.drain_timeout_secs == 0
            || self.server.drain_timeout_secs > MAX_TIMEOUT_SECS
            || self.server.force_stop_timeout_secs == 0
            || self.server.force_stop_timeout_secs > MAX_TIMEOUT_SECS
            || self.server.max_connections == 0
            || self.server.max_connections > MAX_CONNECTIONS_LIMIT
        {
            return Err(AginixError::InvalidRequest(
                "HTTP server limits and timeouts are out of bounds".into(),
            ));
        }
        Ok(HttpServerConfig::new(bind_addr)
            .with_limits(self.server.max_header_bytes, self.server.max_body_bytes)
            .with_timeouts(
                Duration::from_secs(self.server.read_timeout_secs),
                Duration::from_secs(self.server.write_timeout_secs),
                Duration::from_secs(self.server.drain_timeout_secs),
            )
            .with_pre_drain_delay(Duration::from_secs(self.server.pre_drain_delay_secs))
            .with_force_stop_timeout(Duration::from_secs(self.server.force_stop_timeout_secs))
            .with_max_connections(self.server.max_connections))
    }

    /// Builds and validates the optional [`TrustedProxyPolicy`] from `[trusted_proxy]`.
    pub fn trusted_proxy_policy(&self) -> Result<Option<TrustedProxyPolicy>> {
        let Some(proxy) = &self.trusted_proxy else {
            return Ok(None);
        };
        if proxy.require_mtls {
            return Err(AginixError::InvalidRequest(
                "trusted_proxy.require_mtls is not supported by AxumServer; terminate mTLS at the reverse proxy and set require_mtls = false".into(),
            ));
        }
        validate_authorities(&proxy.allowed_authorities)?;
        let networks = proxy
            .allowed_networks
            .iter()
            .map(|cidr| {
                TrustedProxyNetwork::parse(cidr).map_err(|error| {
                    AginixError::InvalidRequest(format!(
                        "invalid trusted proxy CIDR network: {error}"
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let policy = TrustedProxyPolicy::https(networks, proxy.allowed_authorities.clone());
        policy.validate().map_err(|error| {
            AginixError::InvalidRequest(format!("invalid trusted proxy policy: {error}"))
        })?;
        Ok(Some(policy))
    }

    /// Builds and validates the optional [`TransportSecurityPolicy`] from `[trusted_proxy]`.
    pub fn transport_security_policy(&self) -> Result<Option<TransportSecurityPolicy>> {
        let Some(proxy) = &self.trusted_proxy else {
            return Ok(None);
        };
        if proxy.require_mtls {
            return Err(AginixError::InvalidRequest(
                "trusted_proxy.require_mtls is not supported by AxumServer; terminate mTLS at the reverse proxy and set require_mtls = false".into(),
            ));
        }
        validate_authorities(&proxy.allowed_authorities)?;
        let policy = TransportSecurityPolicy {
            require_tls: true,
            require_mtls: false,
            allowed_authorities: proxy.allowed_authorities.clone(),
        };
        policy.validate()?;
        Ok(Some(policy))
    }

    /// Builds and validates the [`MetricsAccessPolicy`] from optional `[metrics]`.
    pub fn metrics_access_policy(&self) -> Result<MetricsAccessPolicy> {
        let policy = match &self.metrics {
            Some(metrics) => MetricsAccessPolicy {
                enabled: metrics.enabled,
            },
            None => MetricsAccessPolicy { enabled: true },
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Builds and validates the cross-module [`ServicePolicyConfig`] using strict production
    /// data governance for both runtime and delivery.
    pub fn service_policy_config(&self) -> Result<ServicePolicyConfig> {
        let max_cost_units = usize::try_from(self.policy.max_cost_units).map_err(|_| {
            AginixError::InvalidRequest("policy.max_cost_units exceeds platform usize limit".into())
        })?;
        if self.policy.max_query_bytes > MAX_QUERY_BYTES_LIMIT
            || self.policy.max_response_bytes > MAX_RESPONSE_BYTES_LIMIT
            || self.policy.max_timeout_secs > MAX_TIMEOUT_SECS
            || self.server.max_body_bytes > MAX_BODY_BYTES_LIMIT
        {
            return Err(AginixError::InvalidRequest(
                "service policy byte limits or timeout exceed configured upper bounds".into(),
            ));
        }
        let governance = DataGovernancePolicy::production_strict();
        let runtime = RuntimeConfig {
            max_iterations: self.policy.max_iterations,
            target_hits: self.policy.target_hits,
        };
        let budget = Budget {
            max_iterations: self.policy.max_iterations,
            max_tasks: self.policy.max_tasks,
            max_candidates: self.policy.max_candidates,
        };
        let resources = ResourceBudget::new(
            max_cost_units,
            self.policy.max_input_tokens,
            self.policy.max_output_tokens,
            self.policy.max_concurrency,
        );
        let admission = AdmissionPolicy {
            max_query_bytes: self.policy.max_query_bytes,
            max_candidate_items: self.policy.max_candidates,
            max_response_bytes: self.policy.max_response_bytes,
            ..AdmissionPolicy::default()
        };
        let synthesis = SynthesisConfig {
            enabled: self.synthesis.is_some()
                || self
                    .control_plane
                    .as_ref()
                    .and_then(|cp| cp.provider_secrets_aes_key_ref.as_ref())
                    .is_some(),
            require_grounding: self.policy.require_grounding,
            ..SynthesisConfig::default()
        };
        let delivery = DeliveryServicePolicy {
            admission: DeliveryAdmissionPolicy {
                request: DeliveryRequestPolicy {
                    max_query_bytes: self.policy.max_query_bytes,
                    max_limit: self.policy.max_limit,
                    max_timeout: Duration::from_secs(self.policy.max_timeout_secs),
                },
                max_body_bytes: self.server.max_body_bytes,
                max_quota_cost: DeliveryAdmissionPolicy::default().max_quota_cost,
            },
            required_permission: self.policy.required_permission.clone(),
            data_governance: governance.clone(),
            max_response_bytes: self.policy.max_response_bytes,
        };
        ServicePolicyConfig::new(
            runtime, budget, resources, admission, governance, synthesis, delivery,
        )
    }

    /// Builds and validates the [`SearchBackendPolicy`] from `[search]`.
    pub fn search_backend_policy(&self) -> Result<SearchBackendPolicy> {
        if self.search.max_response_bytes > MAX_RESPONSE_BYTES_LIMIT
            || self.search.timeout_secs > MAX_TIMEOUT_SECS
        {
            return Err(AginixError::InvalidRequest(
                "search backend limits exceed configured upper bounds".into(),
            ));
        }
        SearchBackendPolicy::new(
            self.search.max_page_items,
            self.search.max_response_bytes,
            Duration::from_secs(self.search.timeout_secs),
            self.search.max_attempts,
        )
    }

    /// Builds and validates the optional [`RerankerPolicy`] from `[reranker]`.
    pub fn reranker_policy(&self) -> Result<Option<RerankerPolicy>> {
        let Some(reranker) = &self.reranker else {
            return Ok(None);
        };
        if reranker.timeout_secs == 0
            || reranker.timeout_secs > MAX_TIMEOUT_SECS
            || reranker.max_attempts == 0
            || reranker.max_response_bytes == 0
            || reranker.max_response_bytes > MAX_RESPONSE_BYTES_LIMIT
            || reranker.top_n == Some(0)
        {
            return Err(AginixError::InvalidRequest(
                "reranker limits are out of bounds".into(),
            ));
        }
        RerankerPolicy::new(
            Duration::from_secs(reranker.timeout_secs),
            reranker.max_attempts,
            reranker.max_response_bytes,
            reranker.top_n,
        )
        .map(Some)
    }

    /// Builds and validates the outbound [`HttpPoolConfig`] from `[search]`.
    pub fn search_http_pool_config(&self) -> Result<HttpPoolConfig> {
        build_http_pool_config(
            self.search.http1_only,
            self.search.pool_idle_timeout_secs,
            "search",
        )
    }

    /// Builds and validates the optional [`HttpAuditPolicy`] from `[audit.http]`.
    pub fn http_audit_policy(&self) -> Result<Option<HttpAuditPolicy>> {
        let Some(http) = self.audit.as_ref().and_then(|audit| audit.http.as_ref()) else {
            return Ok(None);
        };
        if http.timeout_secs == 0
            || http.timeout_secs > MAX_TIMEOUT_SECS
            || http.max_response_bytes == 0
            || http.max_response_bytes > MAX_RESPONSE_BYTES_LIMIT
        {
            return Err(AginixError::InvalidRequest(
                "HTTP audit limits are out of bounds".into(),
            ));
        }
        let pool =
            build_http_pool_config(http.http1_only, http.pool_idle_timeout_secs, "HTTP audit")?;
        let policy = HttpAuditPolicy::new(
            Duration::from_secs(http.timeout_secs),
            http.max_response_bytes,
        )?
        .with_pool(pool)?;
        Ok(Some(policy))
    }

    /// Returns the effective file path when a local file revoke outbox is configured, or `None`
    /// when Redis revoke outbox mode is selected.
    ///
    /// Fails closed when both or neither of `revoke_outbox_path` and `[github_oauth.revoke_outbox]`
    /// are configured.
    pub fn effective_file_revoke_outbox_path(&self) -> Result<Option<&str>> {
        match (
            &self.github_oauth.revoke_outbox_path,
            &self.github_oauth.revoke_outbox,
        ) {
            (Some(path), None) => Ok(Some(path.as_str())),
            (None, Some(RevokeOutboxSectionConfig::File { path })) => Ok(Some(path.as_str())),
            (None, Some(RevokeOutboxSectionConfig::Redis { .. })) => Ok(None),
            (Some(_), Some(_)) => Err(AginixError::InvalidRequest(
                "cannot configure both github_oauth.revoke_outbox_path and github_oauth.revoke_outbox"
                    .into(),
            )),
            (None, None) => Err(AginixError::InvalidRequest(
                "either github_oauth.revoke_outbox_path or github_oauth.revoke_outbox must be configured"
                    .into(),
            )),
        }
    }

    /// Builds and validates the [`RedisRevokeOutboxPolicy`] when `[github_oauth.revoke_outbox]`
    /// selects `backend = "redis"`.
    pub fn redis_revoke_outbox_policy(&self) -> Result<Option<RedisRevokeOutboxPolicy>> {
        // Enforce mutual exclusion between legacy path and structured section first.
        let _ = self.effective_file_revoke_outbox_path()?;
        let Some(RevokeOutboxSectionConfig::Redis {
            key_prefix,
            max_pending,
            initial_grace_ms,
            lease_ttl_secs,
            retry_max_attempts,
            base_backoff_ms,
            max_backoff_secs,
            dead_letter_ttl_secs,
            dead_letter_max_items,
            poll_interval_ms,
            batch_size,
        }) = &self.github_oauth.revoke_outbox
        else {
            return Ok(None);
        };
        let policy = RedisRevokeOutboxPolicy::new(key_prefix.clone())
            .with_max_pending(*max_pending)
            .with_initial_grace(Duration::from_millis(*initial_grace_ms))
            .with_lease_ttl(Duration::from_secs(*lease_ttl_secs))
            .with_retry_max_attempts(*retry_max_attempts)
            .with_backoff(
                Duration::from_millis(*base_backoff_ms),
                Duration::from_secs(*max_backoff_secs),
            )
            .with_dead_letter_ttl(Duration::from_secs(*dead_letter_ttl_secs))
            .with_dead_letter_max_items(*dead_letter_max_items)
            .with_poll_interval(Duration::from_millis(*poll_interval_ms))
            .with_batch_size(*batch_size);
        policy.validate()?;
        Ok(Some(policy))
    }

    /// Parses and returns the optional shared 32-byte identifier redaction HMAC key reference from
    /// `[audit].redaction_hmac_key_ref`.
    pub fn redaction_hmac_key_ref(&self) -> Result<Option<SecretRef>> {
        match self
            .audit
            .as_ref()
            .and_then(|audit| audit.redaction_hmac_key_ref.as_deref())
        {
            Some(raw) => Ok(Some(SecretRef::parse(raw)?)),
            None => Ok(None),
        }
    }

    /// Parses and returns the optional shared 32-byte tenant API key HMAC key reference from
    /// `[control_plane].api_key_hmac_key_ref`.
    pub fn api_key_hmac_key_ref(&self) -> Result<Option<SecretRef>> {
        match self
            .control_plane
            .as_ref()
            .and_then(|cp| cp.api_key_hmac_key_ref.as_deref())
        {
            Some(raw) => Ok(Some(SecretRef::parse(raw)?)),
            None => Ok(None),
        }
    }

    /// Parses and returns the optional shared 32-byte dynamic provider secrets AES-256-GCM key
    /// reference from `[control_plane].provider_secrets_aes_key_ref`.
    pub fn provider_secrets_aes_key_ref(&self) -> Result<Option<SecretRef>> {
        match self
            .control_plane
            .as_ref()
            .and_then(|cp| cp.provider_secrets_aes_key_ref.as_deref())
        {
            Some(raw) => Ok(Some(SecretRef::parse(raw)?)),
            None => Ok(None),
        }
    }
    /// Builds and validates the [`RedisConnectionConfig`] from `[redis]`.
    pub fn redis_connection_config(&self) -> Result<RedisConnectionConfig> {
        if self.redis.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(AginixError::InvalidRequest(
                "Redis timeout exceeds configured upper bound".into(),
            ));
        }
        if let Some(username) = &self.redis.username {
            if has_ascii_control(username) {
                return Err(AginixError::InvalidRequest(
                    "Redis username must not contain control characters".into(),
                ));
            }
        }
        if let Some(service_name) = &self.redis.sentinel_service_name {
            if has_ascii_control(service_name) {
                return Err(AginixError::InvalidRequest(
                    "Redis sentinel_service_name must not contain control characters".into(),
                ));
            }
        }
        if let Some(password_ref) = &self.redis.password_secret_ref {
            let _ = SecretRef::parse(password_ref)?;
        }
        for endpoint in &self.redis.endpoints {
            if endpoint.contains('#') || has_ascii_control(endpoint) {
                return Err(AginixError::InvalidRequest(
                    "Redis endpoint must not contain fragments or control characters".into(),
                ));
            }
        }
        let topology = match self.redis.topology {
            RedisTopologyKind::Standalone => {
                if self.redis.sentinel_service_name.is_some() {
                    return Err(AginixError::InvalidRequest(
                        "redis.sentinel_service_name is only valid for sentinel topology".into(),
                    ));
                }
                let [endpoint] = self.redis.endpoints.as_slice() else {
                    return Err(AginixError::InvalidRequest(
                        "Redis standalone topology requires exactly one endpoint".into(),
                    ));
                };
                RedisTopology::Standalone {
                    endpoint: endpoint.clone(),
                }
            }
            RedisTopologyKind::Sentinel => {
                let Some(service_name) = self.redis.sentinel_service_name.clone() else {
                    return Err(AginixError::InvalidRequest(
                        "Redis sentinel topology requires sentinel_service_name".into(),
                    ));
                };
                if self.redis.endpoints.is_empty() {
                    return Err(AginixError::InvalidRequest(
                        "Redis sentinel topology requires at least one endpoint".into(),
                    ));
                }
                RedisTopology::Sentinel {
                    service_name,
                    endpoints: self.redis.endpoints.clone(),
                }
            }
            RedisTopologyKind::Cluster => {
                if self.redis.sentinel_service_name.is_some() {
                    return Err(AginixError::InvalidRequest(
                        "redis.sentinel_service_name is only valid for sentinel topology".into(),
                    ));
                }
                if self.redis.database.is_some() {
                    return Err(AginixError::InvalidRequest(
                        "Redis cluster topology does not support database selection".into(),
                    ));
                }
                if self.redis.endpoints.is_empty() {
                    return Err(AginixError::InvalidRequest(
                        "Redis cluster topology requires at least one endpoint".into(),
                    ));
                }
                RedisTopology::Cluster {
                    endpoints: self.redis.endpoints.clone(),
                }
            }
        };
        let config = RedisConnectionConfig {
            topology,
            tls: self.redis.tls,
            username: self.redis.username.clone(),
            password_ref: self.redis.password_secret_ref.clone(),
            database: self.redis.database,
            timeout: Duration::from_secs(self.redis.timeout_secs),
        };
        config.validate()?;
        Ok(config)
    }

    /// Builds and validates the [`RedisQuotaPolicy`] from `[redis.quota]`.
    pub fn redis_quota_policy(&self) -> Result<RedisQuotaPolicy> {
        if self.redis.quota.window_secs > MAX_QUOTA_WINDOW_SECS
            || self.redis.quota.reservation_ttl_secs > MAX_TIMEOUT_SECS
        {
            return Err(AginixError::InvalidRequest(
                "Redis quota durations exceed configured upper bounds".into(),
            ));
        }
        let policy = RedisQuotaPolicy {
            window: Duration::from_secs(self.redis.quota.window_secs),
            max_requests: self.redis.quota.max_requests,
            max_active: self.redis.quota.max_active,
            reservation_ttl: Duration::from_secs(self.redis.quota.reservation_ttl_secs),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Builds and validates the [`GitHubOAuthConfig`] from `[github_oauth]`.
    pub fn github_oauth_config(&self) -> Result<GitHubOAuthConfig> {
        let _ = SecretRef::parse(&self.github_oauth.client_secret_ref)?;
        let mut config = GitHubOAuthConfig::github(
            self.github_oauth.client_id.clone(),
            self.github_oauth.client_secret_ref.clone(),
            self.github_oauth.redirect_uri.clone(),
        );
        config.scopes = self.github_oauth.scopes.clone();
        config.validate()?;
        Ok(config)
    }

    /// Builds and validates the [`GitHubClaimMapper`] from `[github_oauth]`.
    pub fn github_claim_mapper(&self) -> Result<GitHubClaimMapper> {
        let mut seen_pairs = BTreeSet::new();
        let mut mappings = Vec::with_capacity(self.github_oauth.organization_mappings.len());
        for mapping in &self.github_oauth.organization_mappings {
            let provider = if mapping.provider.trim().is_empty() {
                "github".to_owned()
            } else {
                mapping.provider.trim().to_ascii_lowercase()
            };
            if provider != "github" {
                crate::oidc_auth::validate_oidc_provider_id(&provider)?;
            }
            if mapping.organization.trim().is_empty()
                || mapping.tenant_id.trim().is_empty()
                || mapping.permissions.is_empty()
                || mapping.permissions.iter().any(|p| p.trim().is_empty())
                || mapping.data_scopes.is_empty()
                || mapping.data_scopes.iter().any(|s| s.trim().is_empty())
            {
                return Err(AginixError::InvalidRequest(
                    "organization mapping must specify non-empty organization, tenant_id, permissions, and data_scopes"
                        .into(),
                ));
            }
            if !seen_pairs.insert((provider.clone(), mapping.organization.to_ascii_lowercase())) {
                return Err(AginixError::InvalidRequest(
                    "duplicate organization mapping for the same provider is not allowed".into(),
                ));
            }
            if provider == "github" {
                mappings.push(GitHubOrganizationMapping {
                    organization: mapping.organization.clone(),
                    tenant_id: mapping.tenant_id.clone(),
                    permissions: mapping.permissions.clone(),
                    data_scopes: mapping.data_scopes.clone(),
                });
            }
        }
        GitHubClaimMapper::new(mappings, self.github_oauth.policy_version.clone())
    }

    /// Returns static fallback provider mappings (including optional OIDC seed mappings) from config.
    pub fn seed_provider_mappings(&self) -> Vec<DynamicOrgMapping> {
        self.github_oauth
            .organization_mappings
            .iter()
            .map(|mapping| DynamicOrgMapping {
                provider: if mapping.provider.trim().is_empty() {
                    "github".to_owned()
                } else {
                    mapping.provider.trim().to_ascii_lowercase()
                },
                organization: mapping.organization.clone(),
                tenant_id: mapping.tenant_id.clone(),
                permissions: mapping.permissions.clone(),
                data_scopes: mapping.data_scopes.clone(),
                enabled: true,
            })
            .collect()
    }

    /// Builds and validates all configured [`OidcProviderConfig`] entries from `[oidc]`.
    pub fn oidc_provider_configs(&self) -> Result<Vec<OidcProviderConfig>> {
        let Some(oidc) = &self.oidc else {
            return Ok(Vec::new());
        };
        let mut seen_ids = BTreeSet::new();
        let mut out = Vec::with_capacity(oidc.providers.len());
        for entry in &oidc.providers {
            let lowered = entry.provider_id.to_ascii_lowercase();
            if !seen_ids.insert(lowered) {
                return Err(AginixError::InvalidRequest(
                    "duplicate OIDC provider_id is not allowed".into(),
                ));
            }
            if let Some(ca_path) = &entry.ca_cert_path {
                validate_file_path(ca_path, "OIDC CA certificate path")?;
            }
            let mut cfg = OidcProviderConfig::new(
                entry.provider_id.clone(),
                entry.display_name.clone(),
                entry.issuer.clone(),
                entry.discovery_url.clone(),
                entry.allowed_hosts.clone(),
                entry.client_id.clone(),
                entry.client_secret_ref.clone(),
                entry.redirect_uri.clone(),
            );
            cfg.scopes = entry.scopes.clone();
            cfg.groups_claim = entry.groups_claim.clone();
            cfg.ca_cert_path = entry.ca_cert_path.clone();
            cfg.jwks_cache_ttl = Duration::from_secs(oidc.jwks_cache_ttl_secs);
            cfg.validate()?;
            out.push(cfg);
        }
        Ok(out)
    }

    /// Parses and returns all configured [`SecretRef`] values in deterministic order.
    pub fn all_secret_refs(&self) -> Result<Vec<SecretRef>> {
        let mut refs = Vec::with_capacity(10);
        refs.push(SecretRef::parse(&self.search.secret_ref)?);
        if let Some(reranker) = &self.reranker {
            refs.push(SecretRef::parse(&reranker.api_key_ref)?);
        }
        if let Some(password_ref) = &self.redis.password_secret_ref {
            refs.push(SecretRef::parse(password_ref)?);
        }
        refs.push(SecretRef::parse(&self.github_oauth.client_secret_ref)?);
        refs.extend(self.symmetric_key_refs()?);
        if let Some(oidc) = &self.oidc {
            for provider in &oidc.providers {
                refs.push(SecretRef::parse(&provider.client_secret_ref)?);
            }
        }
        if let Some(synthesis) = &self.synthesis {
            for (_, openai) in synthesis.effective_providers() {
                refs.push(SecretRef::parse(&openai.api_key_ref)?);
            }
        }
        if let Some(cp) = &self.control_plane {
            refs.push(SecretRef::parse(&cp.api_key_ref)?);
            if let Some(hmac_ref) = &cp.api_key_hmac_key_ref {
                refs.push(SecretRef::parse(hmac_ref)?);
            }
            if let Some(aes_ref) = &cp.provider_secrets_aes_key_ref {
                refs.push(SecretRef::parse(aes_ref)?);
            }
        }
        if let Some(audit) = &self.audit {
            if let Some(http) = &audit.http {
                refs.push(SecretRef::parse(&http.api_key_ref)?);
            }
            if let Some(redaction_ref) = &audit.redaction_hmac_key_ref {
                refs.push(SecretRef::parse(redaction_ref)?);
            }
        }
        Ok(refs)
    }

    /// Parses and returns the four 32-byte symmetric key references in order:
    /// `[state_hmac_key_ref, state_aes_key_ref, session_hmac_key_ref, session_aes_key_ref]`.
    pub fn symmetric_key_refs(&self) -> Result<[SecretRef; 4]> {
        Ok([
            SecretRef::parse(&self.github_oauth.state_hmac_key_ref)?,
            SecretRef::parse(&self.github_oauth.state_aes_key_ref)?,
            SecretRef::parse(&self.github_oauth.session_hmac_key_ref)?,
            SecretRef::parse(&self.github_oauth.session_aes_key_ref)?,
        ])
    }
}

fn validate_authorities(authorities: &[String]) -> Result<()> {
    if authorities.is_empty()
        || authorities.iter().any(|authority| {
            authority.trim().is_empty()
                || authority.contains('*')
                || authority
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        })
    {
        return Err(AginixError::InvalidRequest(
            "trusted proxy allowed_authorities must contain exact non-empty values without wildcards"
                .into(),
        ));
    }
    Ok(())
}

fn validate_oauth_redirect_matches_proxy(
    redirect_uri: &str,
    allowed_authorities: &[String],
) -> Result<()> {
    let rest = redirect_uri.strip_prefix("https://").ok_or_else(|| {
        AginixError::InvalidRequest("github_oauth.redirect_uri must use https://".into())
    })?;
    let (authority, path) = rest.split_once('/').ok_or_else(|| {
        AginixError::InvalidRequest(
            "github_oauth.redirect_uri must include the /auth/github/callback path".into(),
        )
    })?;
    if path != "auth/github/callback" {
        return Err(AginixError::InvalidRequest(
            "github_oauth.redirect_uri path must be /auth/github/callback".into(),
        ));
    }
    if !allowed_authorities
        .iter()
        .any(|allowed| allowed == authority)
    {
        return Err(AginixError::InvalidRequest(
            "github_oauth.redirect_uri authority must be included in trusted_proxy.allowed_authorities"
                .into(),
        ));
    }
    Ok(())
}

fn validate_oidc_redirect_matches_proxy(
    redirect_uri: &str,
    provider_id: &str,
    allowed_authorities: &[String],
) -> Result<()> {
    let rest = redirect_uri.strip_prefix("https://").ok_or_else(|| {
        AginixError::InvalidRequest("oidc.providers[].redirect_uri must use https://".into())
    })?;
    let (authority, path) = rest.split_once('/').ok_or_else(|| {
        AginixError::InvalidRequest(
            "oidc.providers[].redirect_uri must include /auth/oidc/<provider_id>/callback".into(),
        )
    })?;
    let expected_path = format!("auth/oidc/{provider_id}/callback");
    if path != expected_path {
        return Err(AginixError::InvalidRequest(format!(
            "oidc.providers[].redirect_uri path must be /{expected_path}"
        )));
    }
    if !allowed_authorities
        .iter()
        .any(|allowed| allowed == authority)
    {
        return Err(AginixError::InvalidRequest(
            "oidc.providers[].redirect_uri authority must be included in trusted_proxy.allowed_authorities"
                .into(),
        ));
    }
    Ok(())
}

fn validate_allowed_hosts(hosts: &[String], label: &str) -> Result<()> {
    if hosts.is_empty()
        || hosts.iter().any(|host| {
            host.trim().is_empty()
                || host.contains('*')
                || host.bytes().any(|byte| {
                    byte.is_ascii_whitespace()
                        || byte.is_ascii_control()
                        || matches!(byte, b'/' | b'?' | b'#' | b'@')
                })
        })
    {
        return Err(AginixError::InvalidRequest(format!(
            "{label} allowed_hosts must contain exact non-empty hosts without wildcards"
        )));
    }
    Ok(())
}

fn validate_redis_quota_key_prefix(prefix: &str) -> Result<()> {
    if prefix.trim().is_empty()
        || prefix.len() > MAX_REDIS_PREFIX_BYTES
        || !prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'))
    {
        return Err(AginixError::InvalidRequest(
            "Redis quota key_prefix is invalid".into(),
        ));
    }
    Ok(())
}

fn validate_redis_auth_prefix(prefix: &str, label: &str) -> Result<()> {
    if prefix.trim().is_empty()
        || prefix.len() > MAX_REDIS_PREFIX_BYTES
        || prefix.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'|' | b'{' | b'}')
        })
    {
        return Err(AginixError::InvalidRequest(format!(
            "{label} Redis key prefix is invalid"
        )));
    }
    Ok(())
}

fn has_ascii_control(value: &str) -> bool {
    value.bytes().any(|byte| byte <= 0x1f || byte == 0x7f)
}

fn validate_file_path(path: &str, label: &str) -> Result<()> {
    if path.trim().is_empty() || path.len() > MAX_FILE_PATH_BYTES || has_ascii_control(path) {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must be non-empty without control characters"
        )));
    }
    Ok(())
}

fn build_http_pool_config(
    http1_only: bool,
    pool_idle_timeout_secs: Option<u64>,
    label: &str,
) -> Result<HttpPoolConfig> {
    let pool_idle_timeout = match pool_idle_timeout_secs {
        Some(0) => {
            return Err(AginixError::InvalidRequest(format!(
                "{label} pool_idle_timeout_secs must be positive"
            )));
        }
        Some(secs) if secs > MAX_TIMEOUT_SECS => {
            return Err(AginixError::InvalidRequest(format!(
                "{label} pool_idle_timeout_secs exceeds configured upper bound"
            )));
        }
        Some(secs) => Some(Duration::from_secs(secs)),
        None => None,
    };
    let pool = HttpPoolConfig {
        http1_only,
        pool_idle_timeout,
    };
    pool.validate()?;
    Ok(pool)
}

fn default_true() -> bool {
    true
}

fn default_github_provider() -> String {
    "github".to_owned()
}

fn default_oidc_timeout_secs() -> u64 {
    10
}

fn default_oidc_jwks_cache_ttl_secs() -> u64 {
    300
}

fn default_oidc_scopes() -> Vec<String> {
    vec![
        "openid".to_owned(),
        "profile".to_owned(),
        "email".to_owned(),
    ]
}

fn default_oidc_groups_claim() -> String {
    "groups".to_owned()
}

fn default_max_header_bytes() -> usize {
    16 * 1024
}

fn default_max_body_bytes() -> usize {
    256 * 1024
}

fn default_read_timeout_secs() -> u64 {
    10
}

fn default_write_timeout_secs() -> u64 {
    10
}

fn default_drain_timeout_secs() -> u64 {
    30
}

fn default_force_stop_timeout_secs() -> u64 {
    1
}

fn default_max_connections() -> usize {
    1024
}

fn default_required_permission() -> String {
    "search:read".into()
}

fn default_max_iterations() -> usize {
    3
}

fn default_target_hits() -> usize {
    10
}

fn default_max_tasks() -> usize {
    16
}

fn default_max_candidates() -> usize {
    100
}

fn default_max_cost_units() -> u64 {
    10_000
}

fn default_max_input_tokens() -> usize {
    32_768
}

fn default_max_output_tokens() -> usize {
    8_192
}

fn default_max_concurrency() -> usize {
    4
}

fn default_max_query_bytes() -> usize {
    16 * 1024
}

fn default_max_limit() -> usize {
    100
}

fn default_max_response_bytes() -> usize {
    1024 * 1024
}

fn default_max_timeout_secs() -> u64 {
    30
}

fn default_search_max_page_items() -> usize {
    50
}

fn default_search_timeout_secs() -> u64 {
    10
}

fn default_max_attempts() -> usize {
    3
}

fn default_redis_timeout_secs() -> u64 {
    2
}

fn default_quota_window_secs() -> u64 {
    60
}

fn default_quota_max_requests() -> usize {
    600
}

fn default_quota_max_active() -> usize {
    32
}

fn default_quota_reservation_ttl_secs() -> u64 {
    120
}

fn default_quota_key_prefix() -> String {
    "aginix:quota".into()
}

fn default_github_scopes() -> Vec<String> {
    vec!["read:user".into(), "read:org".into()]
}

fn default_state_ttl_secs() -> u64 {
    300
}

fn default_session_ttl_secs() -> u64 {
    3600
}

fn default_github_timeout_secs() -> u64 {
    5
}

fn default_state_prefix() -> String {
    "aginix:oauth:state".into()
}

fn default_session_prefix() -> String {
    "aginix:oauth:session".into()
}

fn default_openai_timeout_secs() -> u64 {
    15
}

fn default_audit_timeout_secs() -> u64 {
    5
}

fn default_audit_max_response_bytes() -> usize {
    64 * 1024
}

fn default_reranker_timeout_secs() -> u64 {
    3
}

fn default_reranker_max_response_bytes() -> usize {
    512 * 1024
}

fn default_revoke_outbox_prefix() -> String {
    "aginix:oauth".into()
}

fn default_revoke_max_pending() -> usize {
    10_000
}

fn default_revoke_initial_grace_ms() -> u64 {
    5_000
}

fn default_revoke_lease_ttl_secs() -> u64 {
    30
}

fn default_revoke_retry_max_attempts() -> u32 {
    10
}

fn default_revoke_base_backoff_ms() -> u64 {
    2_000
}

fn default_revoke_max_backoff_secs() -> u64 {
    300
}

fn default_revoke_dead_letter_ttl_secs() -> u64 {
    7 * 86_400
}

fn default_revoke_dead_letter_max_items() -> usize {
    10_000
}

fn default_revoke_poll_interval_ms() -> u64 {
    2_000
}

fn default_revoke_batch_size() -> usize {
    16
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn minimal_valid_toml() -> &'static str {
        r#"
[server]
bind_addr = "127.0.0.1:8080"

[trusted_proxy]
allowed_networks = ["10.0.0.0/8", "127.0.0.1/32"]
require_mtls = false
allowed_authorities = ["search.example.com"]

[policy]
required_permission = "search:read"
max_iterations = 3
target_hits = 10
max_tasks = 16
max_candidates = 100
max_cost_units = 5000
max_input_tokens = 16384
max_output_tokens = 4096
max_concurrency = 4
max_query_bytes = 8192
max_limit = 50
max_response_bytes = 524288
max_timeout_secs = 20
require_grounding = true

[search]
endpoint = "https://search-backend.example.com/v1/query"
backend_name = "primary-search"
allowed_hosts = ["search-backend.example.com"]
secret_ref = "env:AGINIX_SEARCH_API_KEY"
max_page_items = 25
max_response_bytes = 524288
timeout_secs = 5
max_attempts = 3

[redis]
topology = "standalone"
endpoints = ["rediss://redis.example.com:6379"]
tls = true
database = 0
username = "aginix"
password_secret_ref = "env:AGINIX_REDIS_PASSWORD"
timeout_secs = 2

[redis.quota]
window_secs = 60
max_requests = 600
max_active = 32
reservation_ttl_secs = 120
key_prefix = "aginix:prod:quota"

[github_oauth]
client_id = "Iv1.abcdef123456"
client_secret_ref = "env:AGINIX_GITHUB_CLIENT_SECRET"
redirect_uri = "https://search.example.com/auth/github/callback"
scopes = ["read:user", "read:org"]
state_ttl_secs = 300
session_ttl_secs = 3600
timeout_secs = 5
state_prefix = "aginix:oauth:state"
session_prefix = "aginix:oauth:session"
state_hmac_key_ref = "file:/run/secrets/state_hmac.key"
state_aes_key_ref = "file:/run/secrets/state_aes.key"
session_hmac_key_ref = "file:/run/secrets/session_hmac.key"
session_aes_key_ref = "file:/run/secrets/session_aes.key"
revoke_outbox_path = "/var/lib/aginix/github-revoke-outbox.log"
policy_version = "policy-v1"

[[github_oauth.organization_mappings]]
organization = "acme-eng"
tenant_id = "tenant-acme"
permissions = ["search:read"]
data_scopes = ["docs", "wiki"]
"#
    }

    fn temp_file_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aginix-server-config-{label}-{}-{nanos}.toml",
            std::process::id()
        ))
    }

    #[test]
    fn parses_minimal_valid_toml_and_builds_all_policies() {
        let config = ServerConfig::from_toml_str(minimal_valid_toml()).unwrap();

        let http = config.http_server_config().unwrap();
        assert_eq!(http.bind_addr, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(http.max_header_bytes, 16 * 1024);
        assert_eq!(http.max_body_bytes, 256 * 1024);

        let proxy = config
            .trusted_proxy_policy()
            .unwrap()
            .expect("proxy present");
        assert_eq!(proxy.allowed_networks.len(), 2);
        assert!(!proxy.require_mtls);
        assert_eq!(proxy.allowed_authorities, vec!["search.example.com"]);

        let transport = config
            .transport_security_policy()
            .unwrap()
            .expect("transport present");
        assert!(transport.require_tls);
        assert!(!transport.require_mtls);

        let metrics = config.metrics_access_policy().unwrap();
        assert!(metrics.enabled);

        let service_policy = config.service_policy_config().unwrap();
        assert_eq!(service_policy.delivery().required_permission, "search:read");
        assert_eq!(
            service_policy.delivery().data_governance,
            DataGovernancePolicy::production_strict()
        );
        assert_eq!(service_policy.delivery().max_response_bytes, 524_288);

        let search_policy = config.search_backend_policy().unwrap();
        assert_eq!(search_policy.max_page_items, 25);
        assert_eq!(search_policy.timeout, Duration::from_secs(5));

        let redis_conn = config.redis_connection_config().unwrap();
        assert_eq!(
            redis_conn.topology,
            RedisTopology::Standalone {
                endpoint: "rediss://redis.example.com:6379".into()
            }
        );
        assert!(redis_conn.tls);
        assert_eq!(redis_conn.database, Some(0));

        let quota = config.redis_quota_policy().unwrap();
        assert_eq!(quota.window, Duration::from_secs(60));
        assert_eq!(quota.max_requests, 600);

        let oauth = config.github_oauth_config().unwrap();
        assert_eq!(oauth.client_id, "Iv1.abcdef123456");
        assert_eq!(
            oauth.redirect_uri,
            "https://search.example.com/auth/github/callback"
        );

        let mapper = config.github_claim_mapper().unwrap();
        assert!(mapper.readiness());

        let sym_refs = config.symmetric_key_refs().unwrap();
        assert_eq!(
            sym_refs[0],
            SecretRef::File(PathBuf::from("/run/secrets/state_hmac.key"))
        );
        assert_eq!(
            sym_refs[3],
            SecretRef::File(PathBuf::from("/run/secrets/session_aes.key"))
        );

        let all_refs = config.all_secret_refs().unwrap();
        assert_eq!(all_refs.len(), 7);
    }

    #[test]
    fn rejects_unknown_fields_in_top_level_and_nested_sections() {
        let top_level = format!("{}\nextra_top_field = true\n", minimal_valid_toml());
        assert!(ServerConfig::from_toml_str(&top_level).is_err());

        let nested_server = minimal_valid_toml().replace(
            "bind_addr = \"127.0.0.1:8080\"",
            "bind_addr = \"127.0.0.1:8080\"\nunknown_flag = 1",
        );
        assert!(ServerConfig::from_toml_str(&nested_server).is_err());

        let nested_quota = minimal_valid_toml().replace(
            "key_prefix = \"aginix:prod:quota\"",
            "key_prefix = \"aginix:prod:quota\"\nunsupported_quota_opt = 99",
        );
        assert!(ServerConfig::from_toml_str(&nested_quota).is_err());

        let nested_mapping = minimal_valid_toml().replace(
            "data_scopes = [\"docs\", \"wiki\"]",
            "data_scopes = [\"docs\", \"wiki\"]\nextra_claim = \"nope\"",
        );
        assert!(ServerConfig::from_toml_str(&nested_mapping).is_err());
    }

    #[test]
    fn rejects_wildcard_authority_and_empty_cidr_networks() {
        let wildcard = minimal_valid_toml().replace(
            "allowed_authorities = [\"search.example.com\"]",
            "allowed_authorities = [\"*.example.com\"]",
        );
        assert!(ServerConfig::from_toml_str(&wildcard).is_err());

        let empty_cidrs = minimal_valid_toml().replace(
            "allowed_networks = [\"10.0.0.0/8\", \"127.0.0.1/32\"]",
            "allowed_networks = []",
        );
        assert!(ServerConfig::from_toml_str(&empty_cidrs).is_err());

        let non_canonical_cidr = minimal_valid_toml().replace(
            "allowed_networks = [\"10.0.0.0/8\", \"127.0.0.1/32\"]",
            "allowed_networks = [\"10.0.0.1/8\"]",
        );
        assert!(ServerConfig::from_toml_str(&non_canonical_cidr).is_err());
    }

    #[test]
    fn rejects_plaintext_secrets_in_every_secret_ref_field() {
        let search_plain = minimal_valid_toml().replace(
            "secret_ref = \"env:AGINIX_SEARCH_API_KEY\"",
            "secret_ref = \"sk-plaintext-search-secret\"",
        );
        assert!(ServerConfig::from_toml_str(&search_plain).is_err());

        let redis_plain = minimal_valid_toml().replace(
            "password_secret_ref = \"env:AGINIX_REDIS_PASSWORD\"",
            "password_secret_ref = \"s3cr3t-password\"",
        );
        assert!(ServerConfig::from_toml_str(&redis_plain).is_err());

        for field in [
            (
                "client_secret_ref = \"env:AGINIX_GITHUB_CLIENT_SECRET\"",
                "client_secret_ref = \"raw-client-secret\"",
            ),
            (
                "state_hmac_key_ref = \"file:/run/secrets/state_hmac.key\"",
                "state_hmac_key_ref = \"raw-hex-key\"",
            ),
            (
                "state_aes_key_ref = \"file:/run/secrets/state_aes.key\"",
                "state_aes_key_ref = \"raw-hex-key\"",
            ),
            (
                "session_hmac_key_ref = \"file:/run/secrets/session_hmac.key\"",
                "session_hmac_key_ref = \"raw-hex-key\"",
            ),
            (
                "session_aes_key_ref = \"file:/run/secrets/session_aes.key\"",
                "session_aes_key_ref = \"raw-hex-key\"",
            ),
        ] {
            let mutated = minimal_valid_toml().replace(field.0, field.1);
            assert!(
                ServerConfig::from_toml_str(&mutated).is_err(),
                "expected plaintext rejection for {}",
                field.1
            );
        }

        let openai_plain = format!(
            "{}\n[synthesis.openai]\nendpoint = \"https://api.openai.com/v1/chat/completions\"\nallowed_hosts = [\"api.openai.com\"]\nmodel = \"gpt-4o-mini\"\napi_key_ref = \"sk-raw-openai-key\"\n",
            minimal_valid_toml()
        );
        assert!(ServerConfig::from_toml_str(&openai_plain).is_err());
    }

    #[test]
    fn validates_open_metrics_and_optional_trusted_proxy() {
        let disabled_metrics = format!("{}\n[metrics]\nenabled = false\n", minimal_valid_toml());
        let disabled = ServerConfig::from_toml_str(&disabled_metrics).unwrap();
        assert!(!disabled.metrics_access_policy().unwrap().enabled);

        let enabled_metrics = format!("{}\n[metrics]\nenabled = true\n", minimal_valid_toml());
        let enabled = ServerConfig::from_toml_str(&enabled_metrics).unwrap();
        assert!(enabled.metrics_access_policy().unwrap().enabled);

        let without_proxy = minimal_valid_toml().replace(
            "[trusted_proxy]\nallowed_networks = [\"10.0.0.0/8\", \"127.0.0.1/32\"]\nrequire_mtls = false\nallowed_authorities = [\"search.example.com\"]\n",
            "",
        );
        let direct = ServerConfig::from_toml_str(&without_proxy).expect("omitted trusted_proxy ok");
        assert!(direct.trusted_proxy_policy().unwrap().is_none());
        assert!(direct.transport_security_policy().unwrap().is_none());

        let mtls_proxy =
            minimal_valid_toml().replace("require_mtls = false", "require_mtls = true");
        assert!(
            ServerConfig::from_toml_str(&mtls_proxy).is_err(),
            "require_mtls = true must fail fast during config validation"
        );
    }

    #[test]
    fn validates_redis_sentinel_and_cluster_topologies() {
        let sentinel = minimal_valid_toml().replace(
            "topology = \"standalone\"\nendpoints = [\"rediss://redis.example.com:6379\"]",
            "topology = \"sentinel\"\nsentinel_service_name = \"mymaster\"\nendpoints = [\"rediss://sentinel-1.example.com:26379\", \"rediss://sentinel-2.example.com:26379\"]",
        );
        let sentinel_cfg = ServerConfig::from_toml_str(&sentinel).unwrap();
        assert!(matches!(
            sentinel_cfg.redis_connection_config().unwrap().topology,
            RedisTopology::Sentinel { .. }
        ));

        let sentinel_missing_name = minimal_valid_toml().replace(
            "topology = \"standalone\"\nendpoints = [\"rediss://redis.example.com:6379\"]",
            "topology = \"sentinel\"\nendpoints = [\"rediss://sentinel-1.example.com:26379\"]",
        );
        assert!(ServerConfig::from_toml_str(&sentinel_missing_name).is_err());

        let cluster_valid = minimal_valid_toml()
            .replace(
                "topology = \"standalone\"\nendpoints = [\"rediss://redis.example.com:6379\"]",
                "topology = \"cluster\"\nendpoints = [\"rediss://cluster-1.example.com:6379\", \"rediss://cluster-2.example.com:6379\"]",
            )
            .replace("database = 0\n", "");
        let cluster_cfg = ServerConfig::from_toml_str(&cluster_valid).unwrap();
        assert!(matches!(
            cluster_cfg.redis_connection_config().unwrap().topology,
            RedisTopology::Cluster { .. }
        ));

        let cluster_with_db = minimal_valid_toml().replace(
            "topology = \"standalone\"\nendpoints = [\"rediss://redis.example.com:6379\"]",
            "topology = \"cluster\"\nendpoints = [\"rediss://cluster-1.example.com:6379\"]",
        );
        assert!(ServerConfig::from_toml_str(&cluster_with_db).is_err());

        let standalone_two_endpoints = minimal_valid_toml().replace(
            "endpoints = [\"rediss://redis.example.com:6379\"]",
            "endpoints = [\"rediss://redis-1.example.com:6379\", \"rediss://redis-2.example.com:6379\"]",
        );
        assert!(ServerConfig::from_toml_str(&standalone_two_endpoints).is_err());
    }

    #[test]
    fn validates_optional_synthesis_openai_and_audit_file_sections() {
        let valid_full = format!(
            "{}\n[synthesis.openai]\nendpoint = \"https://api.openai.com/v1/chat/completions\"\nallowed_hosts = [\"api.openai.com\"]\nmodel = \"gpt-4o-mini\"\napi_key_ref = \"env:OPENAI_API_KEY\"\ntimeout_secs = 15\nmax_attempts = 2\nmax_response_bytes = 262144\n\n[audit.file]\npath = \"/var/log/aginix/audit.jsonl\"\n",
            minimal_valid_toml()
        );
        let config = ServerConfig::from_toml_str(&valid_full).unwrap();
        assert_eq!(config.all_secret_refs().unwrap().len(), 8);
        assert!(config.synthesis.is_some());
        assert!(config.audit.is_some());

        let bad_scheme = valid_full.replace(
            "endpoint = \"https://api.openai.com/v1/chat/completions\"",
            "endpoint = \"http://api.openai.com/v1/chat/completions\"",
        );
        assert!(ServerConfig::from_toml_str(&bad_scheme).is_err());

        let unallowlisted_host = valid_full.replace(
            "allowed_hosts = [\"api.openai.com\"]",
            "allowed_hosts = [\"other.example.com\"]",
        );
        assert!(ServerConfig::from_toml_str(&unallowlisted_host).is_err());

        let empty_model = valid_full.replace("model = \"gpt-4o-mini\"", "model = \"   \"");
        assert!(ServerConfig::from_toml_str(&empty_model).is_err());

        let bad_audit_path = valid_full.replace(
            "path = \"/var/log/aginix/audit.jsonl\"",
            "path = \"/var/log/aginix/bad\\u0000audit.jsonl\"",
        );
        assert!(ServerConfig::from_toml_str(&bad_audit_path).is_err());
    }

    #[test]
    fn from_file_parses_valid_file_and_rejects_oversized_file() {
        let valid_path = temp_file_path("valid");
        fs::write(&valid_path, minimal_valid_toml()).unwrap();
        let parsed = ServerConfig::from_file(&valid_path).unwrap();
        assert_eq!(parsed.server.bind_addr, "127.0.0.1:8080");
        let _ = fs::remove_file(&valid_path);

        let oversized_path = temp_file_path("oversized");
        let mut oversized = String::from(minimal_valid_toml());
        oversized.push_str("\n# ");
        oversized.push_str(&"a".repeat(MAX_CONFIG_BYTES + 128));
        fs::write(&oversized_path, oversized).unwrap();
        assert!(ServerConfig::from_file(&oversized_path).is_err());
        let _ = fs::remove_file(&oversized_path);
    }

    #[test]
    fn rejects_invalid_redis_key_prefix_and_duplicate_org_mappings() {
        let bad_prefix = minimal_valid_toml().replace(
            "key_prefix = \"aginix:prod:quota\"",
            "key_prefix = \"aginix prod|bad\"",
        );
        assert!(ServerConfig::from_toml_str(&bad_prefix).is_err());

        for brace_prefix in ["aginix:{tag}:oauth", "aginix:tag}:oauth"] {
            let bad_state_prefix = format!(
                "{}\nstate_prefix = \"{brace_prefix}\"\n",
                minimal_valid_toml()
            );
            assert!(
                ServerConfig::from_toml_str(&bad_state_prefix).is_err(),
                "OAuth state_prefix '{brace_prefix}' must be rejected"
            );
            assert!(
                validate_redis_auth_prefix(brace_prefix, "OAuth session").is_err(),
                "validate_redis_auth_prefix must reject '{brace_prefix}'"
            );
        }

        let dup_org = format!(
            "{}\n[[github_oauth.organization_mappings]]\norganization = \"acme-eng\"\ntenant_id = \"tenant-other\"\npermissions = [\"search:read\"]\ndata_scopes = [\"docs\"]\n",
            minimal_valid_toml()
        );
        assert!(ServerConfig::from_toml_str(&dup_org).is_err());

        let redis_fragment = minimal_valid_toml().replace(
            "endpoints = [\"rediss://redis.example.com:6379\"]",
            "endpoints = [\"rediss://redis.example.com:6379#insecure\"]",
        );
        assert!(ServerConfig::from_toml_str(&redis_fragment).is_err());

        let search_http = minimal_valid_toml().replace(
            "endpoint = \"https://search-backend.example.com/v1/query\"",
            "endpoint = \"http://search-backend.example.com/v1/query\"",
        );
        assert!(ServerConfig::from_toml_str(&search_http).is_err());

        let search_wildcard_host = minimal_valid_toml().replace(
            "allowed_hosts = [\"search-backend.example.com\"]",
            "allowed_hosts = [\"search-backend.example.com\", \"*.example.com\"]",
        );
        assert!(ServerConfig::from_toml_str(&search_wildcard_host).is_err());

        let zero_timeout =
            minimal_valid_toml().replace("max_timeout_secs = 20", "max_timeout_secs = 0");
        assert!(ServerConfig::from_toml_str(&zero_timeout).is_err());

        let invalid_bind = minimal_valid_toml().replace(
            "bind_addr = \"127.0.0.1:8080\"",
            "bind_addr = \"not-a-socket-addr\"",
        );
        assert!(ServerConfig::from_toml_str(&invalid_bind).is_err());

        assert!(ServerConfig::from_file(&std::env::temp_dir()).is_err());
    }

    #[test]
    fn debug_output_redacts_all_secret_references_and_redis_username() {
        let valid_full = format!(
            "{}\n[synthesis.openai]\nendpoint = \"https://api.openai.com/v1/chat/completions\"\nallowed_hosts = [\"api.openai.com\"]\nmodel = \"gpt-4o-mini\"\napi_key_ref = \"env:OPENAI_API_KEY\"\n",
            minimal_valid_toml()
        );
        let config = ServerConfig::from_toml_str(&valid_full).unwrap();
        let debug = format!("{config:?}");

        assert!(debug.contains("<redacted>"));
        for sensitive in [
            "AGINIX_SEARCH_API_KEY",
            "AGINIX_REDIS_PASSWORD",
            "AGINIX_GITHUB_CLIENT_SECRET",
            "state_hmac.key",
            "state_aes.key",
            "session_hmac.key",
            "session_aes.key",
            "OPENAI_API_KEY",
            "username: Some(\"aginix\")",
        ] {
            assert!(
                !debug.contains(sensitive),
                "Debug output leaked sensitive field: {sensitive}"
            );
        }
    }

    #[test]
    fn rejects_oversized_byte_limits_connections_and_timeouts() {
        let huge_header = minimal_valid_toml().replace(
            "bind_addr = \"127.0.0.1:8080\"",
            "bind_addr = \"127.0.0.1:8080\"\nmax_header_bytes = 2097152",
        );
        assert!(ServerConfig::from_toml_str(&huge_header).is_err());

        let huge_body = minimal_valid_toml().replace(
            "bind_addr = \"127.0.0.1:8080\"",
            "bind_addr = \"127.0.0.1:8080\"\nmax_body_bytes = 134217728",
        );
        assert!(ServerConfig::from_toml_str(&huge_body).is_err());

        let huge_connections = minimal_valid_toml().replace(
            "bind_addr = \"127.0.0.1:8080\"",
            "bind_addr = \"127.0.0.1:8080\"\nmax_connections = 100000",
        );
        assert!(ServerConfig::from_toml_str(&huge_connections).is_err());

        let huge_read_timeout = minimal_valid_toml().replace(
            "bind_addr = \"127.0.0.1:8080\"",
            "bind_addr = \"127.0.0.1:8080\"\nread_timeout_secs = 9223372036854775807",
        );
        assert!(ServerConfig::from_toml_str(&huge_read_timeout).is_err());

        let huge_policy_response = minimal_valid_toml().replace(
            "max_response_bytes = 524288\nmax_timeout_secs = 20",
            "max_response_bytes = 134217728\nmax_timeout_secs = 20",
        );
        assert!(ServerConfig::from_toml_str(&huge_policy_response).is_err());

        let huge_policy_timeout =
            minimal_valid_toml().replace("max_timeout_secs = 20", "max_timeout_secs = 90000");
        assert!(ServerConfig::from_toml_str(&huge_policy_timeout).is_err());

        let huge_search_timeout = minimal_valid_toml().replace(
            "timeout_secs = 5\nmax_attempts = 3",
            "timeout_secs = 90000\nmax_attempts = 3",
        );
        assert!(ServerConfig::from_toml_str(&huge_search_timeout).is_err());

        let huge_redis_timeout = minimal_valid_toml().replace(
            "password_secret_ref = \"env:AGINIX_REDIS_PASSWORD\"\ntimeout_secs = 2",
            "password_secret_ref = \"env:AGINIX_REDIS_PASSWORD\"\ntimeout_secs = 90000",
        );
        assert!(ServerConfig::from_toml_str(&huge_redis_timeout).is_err());

        let huge_quota_window =
            minimal_valid_toml().replace("window_secs = 60", "window_secs = 1000000");
        assert!(ServerConfig::from_toml_str(&huge_quota_window).is_err());

        let huge_session_ttl =
            minimal_valid_toml().replace("session_ttl_secs = 3600", "session_ttl_secs = 9000000");
        assert!(ServerConfig::from_toml_str(&huge_session_ttl).is_err());

        let huge_openai_timeout = format!(
            "{}\n[synthesis.openai]\nendpoint = \"https://api.openai.com/v1/chat/completions\"\nallowed_hosts = [\"api.openai.com\"]\nmodel = \"gpt-4o-mini\"\napi_key_ref = \"env:OPENAI_API_KEY\"\ntimeout_secs = 90000\n",
            minimal_valid_toml()
        );
        assert!(ServerConfig::from_toml_str(&huge_openai_timeout).is_err());
    }

    #[test]
    fn rejects_control_chars_in_redis_username_and_sentinel_name_and_hides_parse_values() {
        let bad_username =
            minimal_valid_toml().replace("username = \"aginix\"", "username = \"aginix\\u0007\"");
        assert!(ServerConfig::from_toml_str(&bad_username).is_err());

        let bad_sentinel = minimal_valid_toml().replace(
            "topology = \"standalone\"\nendpoints = [\"rediss://redis.example.com:6379\"]",
            "topology = \"sentinel\"\nsentinel_service_name = \"master\\nfake\"\nendpoints = [\"rediss://sentinel.example.com:26379\"]",
        );
        assert!(ServerConfig::from_toml_str(&bad_sentinel).is_err());

        let bad_toml = "secret_like_token = [1, 2,";
        let err = ServerConfig::from_toml_str(bad_toml).unwrap_err();
        let err_text = format!("{err}");
        assert!(err_text.contains("invalid server TOML configuration"));
        assert!(!err_text.contains("secret_like_token"));
    }

    #[test]
    fn rejects_oauth_redirect_uri_mismatched_with_trusted_proxy_or_callback_path() {
        let wrong_host = minimal_valid_toml().replace(
            "redirect_uri = \"https://search.example.com/auth/github/callback\"",
            "redirect_uri = \"https://other.example.com/auth/github/callback\"",
        );
        assert!(ServerConfig::from_toml_str(&wrong_host).is_err());

        let wrong_path = minimal_valid_toml().replace(
            "redirect_uri = \"https://search.example.com/auth/github/callback\"",
            "redirect_uri = \"https://search.example.com/callback\"",
        );
        assert!(ServerConfig::from_toml_str(&wrong_path).is_err());
    }

    fn stateless_k8s_toml() -> String {
        let base = minimal_valid_toml()
            .replace(
                "bind_addr = \"127.0.0.1:8080\"",
                "bind_addr = \"0.0.0.0:8080\"\npre_drain_delay_secs = 5",
            )
            .replace(
                "max_attempts = 3",
                "max_attempts = 3\nhttp1_only = true\npool_idle_timeout_secs = 30",
            )
            .replace(
                "revoke_outbox_path = \"/var/lib/aginix/github-revoke-outbox.log\"\n",
                "",
            );
        format!(
            r#"{base}
[github_oauth.revoke_outbox]
backend = "redis"
key_prefix = "aginix:k8s:oauth"
max_pending = 5000
lease_ttl_secs = 45
retry_max_attempts = 8
base_backoff_ms = 1000
max_backoff_secs = 120
dead_letter_ttl_secs = 86400
dead_letter_max_items = 2000
poll_interval_ms = 1500
batch_size = 8

[audit]
redaction_hmac_key_ref = "file:/run/secrets/redaction_hmac.key"

[audit.http]
endpoint = "https://search-gateway.default.svc:8443/internal/v1/audit"
allowed_hosts = ["search-gateway.default.svc"]
api_key_ref = "file:/run/secrets/audit_api_key"
ca_cert_path = "/etc/aginix/certs/ca.pem"
timeout_secs = 4
max_response_bytes = 32768
http1_only = true
pool_idle_timeout_secs = 45
"#
        )
    }

    #[test]
    fn parses_stateless_k8s_config_with_redis_outbox_http_audit_pool_and_pre_drain() {
        let config = ServerConfig::from_toml_str(&stateless_k8s_toml())
            .expect("stateless K8s config parses cleanly");

        let http = config.http_server_config().unwrap();
        assert_eq!(http.pre_drain_delay, Duration::from_secs(5));

        let search_pool = config.search_http_pool_config().unwrap();
        assert!(search_pool.http1_only);
        assert_eq!(search_pool.pool_idle_timeout, Some(Duration::from_secs(30)));

        assert_eq!(config.effective_file_revoke_outbox_path().unwrap(), None);
        let outbox_policy = config
            .redis_revoke_outbox_policy()
            .unwrap()
            .expect("redis outbox policy");
        assert_eq!(outbox_policy.key_prefix, "aginix:k8s:oauth");
        assert_eq!(outbox_policy.max_pending, 5000);
        assert_eq!(outbox_policy.initial_grace, Duration::from_secs(5));
        assert_eq!(outbox_policy.lease_ttl, Duration::from_secs(45));
        assert_eq!(outbox_policy.retry_max_attempts, 8);
        assert_eq!(outbox_policy.base_backoff, Duration::from_millis(1000));
        assert_eq!(outbox_policy.max_backoff, Duration::from_secs(120));
        assert_eq!(outbox_policy.dead_letter_ttl, Duration::from_secs(86_400));
        assert_eq!(outbox_policy.dead_letter_max_items, 2000);
        assert_eq!(outbox_policy.poll_interval, Duration::from_millis(1500));
        assert_eq!(outbox_policy.batch_size, 8);

        let audit_policy = config
            .http_audit_policy()
            .unwrap()
            .expect("http audit policy");
        assert_eq!(audit_policy.timeout, Duration::from_secs(4));
        assert_eq!(audit_policy.max_response_bytes, 32_768);
        assert!(audit_policy.pool.http1_only);
        assert_eq!(
            audit_policy.pool.pool_idle_timeout,
            Some(Duration::from_secs(45))
        );

        assert_eq!(
            config.redaction_hmac_key_ref().unwrap(),
            Some(SecretRef::File(PathBuf::from(
                "/run/secrets/redaction_hmac.key"
            )))
        );
        assert_eq!(config.all_secret_refs().unwrap().len(), 9);

        let debug = format!("{config:?}");
        assert!(!debug.contains("audit_api_key"));
        assert!(!debug.contains("redaction_hmac.key"));

        // Structured file backend in [github_oauth.revoke_outbox] also works.
        let file_outbox_toml = format!(
            "{}\n[github_oauth.revoke_outbox]\nbackend = \"file\"\npath = \"/var/lib/aginix/outbox.log\"\n",
            minimal_valid_toml().replace(
                "revoke_outbox_path = \"/var/lib/aginix/github-revoke-outbox.log\"\n",
                "",
            )
        );
        let file_cfg = ServerConfig::from_toml_str(&file_outbox_toml).unwrap();
        assert_eq!(
            file_cfg.effective_file_revoke_outbox_path().unwrap(),
            Some("/var/lib/aginix/outbox.log")
        );
        assert!(file_cfg.redis_revoke_outbox_policy().unwrap().is_none());
    }

    #[test]
    fn enforces_mutual_exclusion_and_bounds_for_outbox_audit_pool_and_pre_drain() {
        // 1. Both legacy revoke_outbox_path and structured [github_oauth.revoke_outbox] rejected.
        let both_outboxes = format!(
            "{}\n[github_oauth.revoke_outbox]\nbackend = \"redis\"\n",
            minimal_valid_toml()
        );
        assert!(ServerConfig::from_toml_str(&both_outboxes).is_err());

        let both_file_outboxes = format!(
            "{}\n[github_oauth.revoke_outbox]\nbackend = \"file\"\npath = \"/tmp/other.log\"\n",
            minimal_valid_toml()
        );
        assert!(ServerConfig::from_toml_str(&both_file_outboxes).is_err());

        // 2. Neither revoke_outbox_path nor [github_oauth.revoke_outbox] rejected.
        let no_outbox = minimal_valid_toml().replace(
            "revoke_outbox_path = \"/var/lib/aginix/github-revoke-outbox.log\"\n",
            "",
        );
        assert!(ServerConfig::from_toml_str(&no_outbox).is_err());

        // 3. Both [audit.file] and [audit.http] rejected.
        let both_audits = format!(
            "{}\n[audit.file]\npath = \"/var/log/aginix/audit.log\"\n",
            stateless_k8s_toml()
        );
        assert!(ServerConfig::from_toml_str(&both_audits).is_err());

        // 4. Empty [audit] section (with or without redaction_hmac_key_ref) rejected.
        let empty_audit = format!("{}\n[audit]\n", minimal_valid_toml());
        assert!(ServerConfig::from_toml_str(&empty_audit).is_err());

        let redaction_only_audit = format!(
            "{}\n[audit]\nredaction_hmac_key_ref = \"env:AGINIX_REDACTION_KEY\"\n",
            minimal_valid_toml()
        );
        assert!(ServerConfig::from_toml_str(&redaction_only_audit).is_err());

        // 5. Plaintext secrets in audit.http.api_key_ref and audit.redaction_hmac_key_ref rejected.
        let plain_audit_key = stateless_k8s_toml().replace(
            "api_key_ref = \"file:/run/secrets/audit_api_key\"",
            "api_key_ref = \"raw-plaintext-audit-key\"",
        );
        assert!(ServerConfig::from_toml_str(&plain_audit_key).is_err());

        let plain_redaction_key = stateless_k8s_toml().replace(
            "redaction_hmac_key_ref = \"file:/run/secrets/redaction_hmac.key\"",
            "redaction_hmac_key_ref = \"00112233445566778899aabbccddeeff\"",
        );
        assert!(ServerConfig::from_toml_str(&plain_redaction_key).is_err());

        // 6. Non-HTTPS or wildcard-host [audit.http] rejected.
        let http_audit_plaintext_scheme = stateless_k8s_toml().replace(
            "endpoint = \"https://search-gateway.default.svc:8443/internal/v1/audit\"",
            "endpoint = \"http://search-gateway.default.svc:8443/internal/v1/audit\"",
        );
        assert!(ServerConfig::from_toml_str(&http_audit_plaintext_scheme).is_err());

        let http_audit_wildcard_host = stateless_k8s_toml().replace(
            "allowed_hosts = [\"search-gateway.default.svc\"]",
            "allowed_hosts = [\"*.default.svc\"]",
        );
        assert!(ServerConfig::from_toml_str(&http_audit_wildcard_host).is_err());

        // 7. pre_drain_delay_secs > 300 rejected; 300 accepted.
        let too_large_pre_drain =
            stateless_k8s_toml().replace("pre_drain_delay_secs = 5", "pre_drain_delay_secs = 301");
        assert!(ServerConfig::from_toml_str(&too_large_pre_drain).is_err());

        let max_pre_drain =
            stateless_k8s_toml().replace("pre_drain_delay_secs = 5", "pre_drain_delay_secs = 300");
        assert_eq!(
            ServerConfig::from_toml_str(&max_pre_drain)
                .unwrap()
                .http_server_config()
                .unwrap()
                .pre_drain_delay,
            Duration::from_secs(300)
        );

        // 8. Invalid pool_idle_timeout_secs and invalid Redis outbox policy rejected.
        let zero_search_idle = stateless_k8s_toml()
            .replace("pool_idle_timeout_secs = 30", "pool_idle_timeout_secs = 0");
        assert!(ServerConfig::from_toml_str(&zero_search_idle).is_err());

        let huge_audit_idle = stateless_k8s_toml().replace(
            "pool_idle_timeout_secs = 45",
            "pool_idle_timeout_secs = 90000",
        );
        assert!(ServerConfig::from_toml_str(&huge_audit_idle).is_err());

        let bad_redis_outbox_prefix = stateless_k8s_toml().replace(
            "key_prefix = \"aginix:k8s:oauth\"",
            "key_prefix = \"aginix:{bad}\"",
        );
        assert!(ServerConfig::from_toml_str(&bad_redis_outbox_prefix).is_err());

        let zero_redis_outbox_pending =
            stateless_k8s_toml().replace("max_pending = 5000", "max_pending = 0");
        assert!(ServerConfig::from_toml_str(&zero_redis_outbox_pending).is_err());

        let zero_initial_grace = stateless_k8s_toml().replace(
            "max_pending = 5000",
            "max_pending = 5000\ninitial_grace_ms = 0",
        );
        assert_eq!(
            ServerConfig::from_toml_str(&zero_initial_grace)
                .unwrap()
                .redis_revoke_outbox_policy()
                .unwrap()
                .unwrap()
                .initial_grace,
            Duration::ZERO
        );

        let max_initial_grace = stateless_k8s_toml().replace(
            "max_pending = 5000",
            "max_pending = 5000\ninitial_grace_ms = 300000",
        );
        assert_eq!(
            ServerConfig::from_toml_str(&max_initial_grace)
                .unwrap()
                .redis_revoke_outbox_policy()
                .unwrap()
                .unwrap()
                .initial_grace,
            Duration::from_secs(300)
        );

        let too_large_initial_grace = stateless_k8s_toml().replace(
            "max_pending = 5000",
            "max_pending = 5000\ninitial_grace_ms = 300001",
        );
        assert!(ServerConfig::from_toml_str(&too_large_initial_grace).is_err());
    }

    #[test]
    fn observability_config_validation_rejects_out_of_range_sample_and_invalid_otlp_url() {
        let bad_sample = format!(
            "{}\n[observability]\nsample_percent = 101\n",
            stateless_k8s_toml()
        );
        assert!(ServerConfig::from_toml_str(&bad_sample).is_err());

        let bad_scheme = format!(
            "{}\n[observability]\notlp_endpoint = \"ftp://collector:4318/v1/traces\"\n",
            stateless_k8s_toml()
        );
        assert!(ServerConfig::from_toml_str(&bad_scheme).is_err());

        let bad_frag = format!(
            "{}\n[observability]\notlp_endpoint = \"http://collector:4318/v1/traces#frag\"\n",
            stateless_k8s_toml()
        );
        assert!(ServerConfig::from_toml_str(&bad_frag).is_err());

        let valid = format!(
            "{}\n[observability]\notlp_endpoint = \"http://otel-collector:4318/v1/traces\"\nsample_percent = 25\n",
            stateless_k8s_toml()
        );
        assert!(ServerConfig::from_toml_str(&valid).is_ok());
    }

    #[test]
    fn reranker_config_validates_https_allowlist_secrets_bounds_and_redacts_debug() {
        let valid = format!(
            "{}\n[reranker]\nendpoint = \"https://rerank.example.internal/v1/rerank\"\nallowed_hosts = [\"rerank.example.internal\"]\napi_key_ref = \"env:AGINIX_RERANK_API_KEY\"\nmodel = \"bge-reranker-v2-m3\"\ntimeout_secs = 4\nmax_attempts = 2\nmax_response_bytes = 262144\ntop_n = 10\nca_cert_path = \"/etc/aginix/certs/ca.pem\"\n",
            stateless_k8s_toml()
        );
        let parsed = ServerConfig::from_toml_str(&valid).expect("valid reranker config");
        let reranker = parsed.reranker.as_ref().expect("reranker section");
        assert_eq!(reranker.model, "bge-reranker-v2-m3");
        assert_eq!(reranker.top_n, Some(10));

        let policy = parsed
            .reranker_policy()
            .expect("policy")
            .expect("reranker policy present");
        assert_eq!(policy.timeout, Duration::from_secs(4));
        assert_eq!(policy.max_attempts, 2);
        assert_eq!(policy.max_response_bytes, 262_144);
        assert_eq!(policy.top_n, Some(10));

        let refs = parsed.all_secret_refs().expect("secret refs");
        assert!(refs.contains(&SecretRef::Env("AGINIX_RERANK_API_KEY".into())));

        let proj = parsed.effective_projection();
        assert!(proj.reranker_enabled);
        assert_eq!(proj.reranker_model.as_deref(), Some("bge-reranker-v2-m3"));
        assert_eq!(
            proj.reranker_secret_source.as_deref(),
            Some("env:<redacted>")
        );

        let debug = format!("{parsed:?}");
        assert!(!debug.contains("AGINIX_RERANK_API_KEY"));

        // Non-HTTPS rejected
        let bad_http = valid.replace(
            "https://rerank.example.internal",
            "http://rerank.example.internal",
        );
        assert!(ServerConfig::from_toml_str(&bad_http).is_err());

        // Non-allowlisted host rejected
        let bad_host = valid.replace(
            "allowed_hosts = [\"rerank.example.internal\"]",
            "allowed_hosts = [\"other.example.internal\"]",
        );
        assert!(ServerConfig::from_toml_str(&bad_host).is_err());

        // Wildcard host rejected
        let bad_wildcard = valid.replace(
            "allowed_hosts = [\"rerank.example.internal\"]",
            "allowed_hosts = [\"*.example.internal\"]",
        );
        assert!(ServerConfig::from_toml_str(&bad_wildcard).is_err());

        // Plaintext secret rejected
        let bad_secret = valid.replace("env:AGINIX_RERANK_API_KEY", "sk-plaintext-rerank");
        assert!(ServerConfig::from_toml_str(&bad_secret).is_err());

        // Zero top_n rejected
        let bad_top_n = valid.replace("top_n = 10", "top_n = 0");
        assert!(ServerConfig::from_toml_str(&bad_top_n).is_err());

        // Zero timeout rejected
        let bad_timeout = valid.replace("timeout_secs = 4", "timeout_secs = 0");
        assert!(ServerConfig::from_toml_str(&bad_timeout).is_err());

        // Empty model rejected
        let bad_model = valid.replace("model = \"bge-reranker-v2-m3\"", "model = \"   \"");
        assert!(ServerConfig::from_toml_str(&bad_model).is_err());
    }

    #[test]
    fn validates_optional_oidc_section_and_redacts_secret_refs() {
        let valid = format!(
            "{}\n\n[oidc]\ntimeout_secs = 8\njwks_cache_ttl_secs = 300\n\n[[oidc.providers]]\nprovider_id = \"okta\"\ndisplay_name = \"Okta SSO\"\nissuer = \"https://idp.example.internal\"\ndiscovery_url = \"https://idp.example.internal/.well-known/openid-configuration\"\nallowed_hosts = [\"idp.example.internal\"]\nclient_id = \"oidc-client-1\"\nclient_secret_ref = \"env:AGINIX_OIDC_OKTA_SECRET\"\nredirect_uri = \"https://search.example.com/auth/oidc/okta/callback\"\nscopes = [\"openid\", \"profile\", \"email\"]\ngroups_claim = \"org.teams\"\n",
            minimal_valid_toml()
        );
        let parsed = ServerConfig::from_toml_str(&valid).expect("valid OIDC config");
        let providers = parsed.oidc_provider_configs().expect("provider configs");
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].provider_id, "okta");
        assert_eq!(providers[0].groups_claim, "org.teams");

        let refs = parsed.all_secret_refs().expect("secret refs");
        assert!(refs.contains(&SecretRef::Env("AGINIX_OIDC_OKTA_SECRET".into())));

        let proj = parsed.effective_projection();
        assert_eq!(proj.oidc_providers.len(), 1);
        assert_eq!(proj.oidc_providers[0].provider_id, "okta");
        assert_eq!(proj.oidc_providers[0].secret_source, "env:<redacted>");
        assert!(!format!("{parsed:?}").contains("AGINIX_OIDC_OKTA_SECRET"));

        let public = parsed.public_auth_providers();
        assert!(public.github_enabled);
        assert_eq!(public.oidc_providers.len(), 1);
        assert_eq!(public.oidc_providers[0].display_name, "Okta SSO");

        // Non-HTTPS issuer rejected
        let bad_http = valid.replace(
            "issuer = \"https://idp.example.internal\"",
            "issuer = \"http://idp.example.internal\"",
        );
        assert!(ServerConfig::from_toml_str(&bad_http).is_err());

        // Wildcard allowed_hosts rejected
        let bad_wildcard = valid.replace(
            "allowed_hosts = [\"idp.example.internal\"]",
            "allowed_hosts = [\"*.example.internal\"]",
        );
        assert!(ServerConfig::from_toml_str(&bad_wildcard).is_err());

        // Reserved provider_id "github" rejected
        let bad_reserved = valid
            .replace("provider_id = \"okta\"", "provider_id = \"github\"")
            .replace("/auth/oidc/okta/callback", "/auth/oidc/github/callback");
        assert!(ServerConfig::from_toml_str(&bad_reserved).is_err());

        // Duplicate provider_id rejected
        let dup = format!(
            "{valid}\n[[oidc.providers]]\nprovider_id = \"okta\"\ndisplay_name = \"Dup\"\nissuer = \"https://idp.example.internal\"\ndiscovery_url = \"https://idp.example.internal/.well-known/openid-configuration\"\nallowed_hosts = [\"idp.example.internal\"]\nclient_id = \"c2\"\nclient_secret_ref = \"env:AGINIX_OIDC_OKTA_SECRET_2\"\nredirect_uri = \"https://search.example.com/auth/oidc/okta/callback\"\n"
        );
        assert!(ServerConfig::from_toml_str(&dup).is_err());

        // oidc.state_ttl_secs > 3600 or == 0 rejected; 3600 accepted
        let ttl_too_high = valid.replace(
            "jwks_cache_ttl_secs = 300",
            "jwks_cache_ttl_secs = 300\nstate_ttl_secs = 3601",
        );
        assert!(ServerConfig::from_toml_str(&ttl_too_high).is_err());
        let ttl_zero = valid.replace(
            "jwks_cache_ttl_secs = 300",
            "jwks_cache_ttl_secs = 300\nstate_ttl_secs = 0",
        );
        assert!(ServerConfig::from_toml_str(&ttl_zero).is_err());
        let ttl_max_ok = valid.replace(
            "jwks_cache_ttl_secs = 300",
            "jwks_cache_ttl_secs = 300\nstate_ttl_secs = 3600",
        );
        assert!(ServerConfig::from_toml_str(&ttl_max_ok).is_ok());

        // Valid OIDC seed mapping accepted; invalid OIDC seed mappings rejected at startup
        let valid_oidc_mapping = format!(
            "{valid}\n[[github_oauth.organization_mappings]]\nprovider = \"okta\"\norganization = \"eng\"\ntenant_id = \"tenant-oidc\"\npermissions = [\"search:read\"]\ndata_scopes = [\"docs\"]\n"
        );
        assert!(ServerConfig::from_toml_str(&valid_oidc_mapping).is_ok());

        for bad_mapping in [
            // Empty organization
            "\n[[github_oauth.organization_mappings]]\nprovider = \"okta\"\norganization = \"  \"\ntenant_id = \"tenant-oidc\"\npermissions = [\"search:read\"]\ndata_scopes = [\"docs\"]\n",
            // Empty tenant_id
            "\n[[github_oauth.organization_mappings]]\nprovider = \"okta\"\norganization = \"eng\"\ntenant_id = \"\"\npermissions = [\"search:read\"]\ndata_scopes = [\"docs\"]\n",
            // Empty permissions list
            "\n[[github_oauth.organization_mappings]]\nprovider = \"okta\"\norganization = \"eng\"\ntenant_id = \"tenant-oidc\"\npermissions = []\ndata_scopes = [\"docs\"]\n",
            // Empty data_scopes list
            "\n[[github_oauth.organization_mappings]]\nprovider = \"okta\"\norganization = \"eng\"\ntenant_id = \"tenant-oidc\"\npermissions = [\"search:read\"]\ndata_scopes = []\n",
            // Blank permission entry
            "\n[[github_oauth.organization_mappings]]\nprovider = \"okta\"\norganization = \"eng\"\ntenant_id = \"tenant-oidc\"\npermissions = [\"  \"]\ndata_scopes = [\"docs\"]\n",
            // Invalid provider identifier
            "\n[[github_oauth.organization_mappings]]\nprovider = \"bad/provider\"\norganization = \"eng\"\ntenant_id = \"tenant-oidc\"\npermissions = [\"search:read\"]\ndata_scopes = [\"docs\"]\n",
        ] {
            let cfg_toml = format!("{valid}{bad_mapping}");
            assert!(
                ServerConfig::from_toml_str(&cfg_toml).is_err(),
                "invalid OIDC seed mapping must fail startup validation: {bad_mapping}"
            );
        }
    }

    #[test]
    fn validates_optional_control_plane_api_key_hmac_key_ref_and_redacts_debug() {
        let valid = format!(
            "{}\n\n[control_plane]\nendpoint = \"https://search-gateway.default.svc:8443/internal/v1/control-plane/snapshot\"\nallowed_hosts = [\"search-gateway.default.svc\"]\napi_key_ref = \"env:AGINIX_CP_API_KEY\"\napi_key_hmac_key_ref = \"env:AGINIX_API_KEY_HMAC_KEY\"\n",
            minimal_valid_toml()
        );
        let parsed = ServerConfig::from_toml_str(&valid).expect("valid control_plane hmac config");
        assert_eq!(
            parsed.api_key_hmac_key_ref().unwrap(),
            Some(SecretRef::Env("AGINIX_API_KEY_HMAC_KEY".into()))
        );
        let refs = parsed.all_secret_refs().unwrap();
        assert!(refs.contains(&SecretRef::Env("AGINIX_API_KEY_HMAC_KEY".into())));
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("AGINIX_API_KEY_HMAC_KEY"));
        assert!(!debug.contains("AGINIX_CP_API_KEY"));

        // Plaintext secret ref must be rejected.
        let plaintext = valid.replace(
            "env:AGINIX_API_KEY_HMAC_KEY",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        );
        assert!(ServerConfig::from_toml_str(&plaintext).is_err());

        // Reusing any OAuth symmetric key ref must be rejected statically.
        for oauth_ref in [
            "file:/run/secrets/state_hmac.key",
            "file:/run/secrets/state_aes.key",
            "file:/run/secrets/session_hmac.key",
            "file:/run/secrets/session_aes.key",
        ] {
            let reused_oauth = valid.replace(
                "api_key_hmac_key_ref = \"env:AGINIX_API_KEY_HMAC_KEY\"",
                &format!("api_key_hmac_key_ref = \"{oauth_ref}\""),
            );
            assert!(
                ServerConfig::from_toml_str(&reused_oauth).is_err(),
                "reusing OAuth ref {oauth_ref} must fail validation"
            );
        }

        // Reusing audit.redaction_hmac_key_ref must be rejected statically.
        let with_dup_redaction = format!(
            "{valid}\n\n[audit]\nredaction_hmac_key_ref = \"env:AGINIX_API_KEY_HMAC_KEY\"\n\n[audit.file]\npath = \"/tmp/aginix-audit.log\"\n"
        );
        assert!(ServerConfig::from_toml_str(&with_dup_redaction).is_err());
    }
}
