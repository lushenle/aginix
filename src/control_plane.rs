//! Dynamic tenant, policy, and model-routing control-plane state and background syncer.
//!
//! All dynamic snapshots fetched from the control plane are validated against immutable global
//! hard ceilings and pre-registered model provider allowlists before being atomically swapped into
//! active runtime state. If syncing fails or returns an invalid payload, replicas retain the last
//! known good (LKG) snapshot and fail closed on suspended tenants.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use reqwest::Url;
use tokio::{sync::Notify, task::JoinHandle};

use crate::{
    async_ports::{AsyncReranker, BoxFuture},
    github_auth::{
        GitHubClaimMapper, GitHubClaims, GitHubIdentityMapper, GitHubOrganizationMapping,
    },
    http_clients::load_ca_certificates,
    otel::ObservabilityExporter,
    secrets::{EnvFileSecretProvider, SecretRef},
    token_budget::{BudgetExceededAction, TenantTokenBudget},
    wire::{parse_json, JsonValue},
    AdapterError, AdapterErrorKind, AginixError, AuthenticatedIdentity, Budget, CancellationToken,
    DataGovernancePolicy, DataSensitivity, ExecutionContext, QuotaPolicy, Result, SearchHit,
    SearchRequest,
};

const MAX_SNAPSHOT_BODY_BYTES: usize = 2 * 1024 * 1024;
const PROVIDER_SECRET_CIPHERTEXT_PREFIX: &str = "v1:";
const PROVIDER_SECRET_NONCE_BYTES: usize = 12;
const PROVIDER_SECRET_TAG_BYTES: usize = 16;

/// Allowlist-validated per-request experiment overrides scoped to a single `POST /v1/eval/compare`
/// execution via [`with_eval_compare_overrides`].
///
/// Keeps Layer 1 core types (`SearchRequest`, `ExecutionContext`, `SynthesisContext`) completely
/// independent of control-plane routing and experiment parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalCompareOverrides {
    /// Optional registered chat provider identifier override.
    pub chat_provider_id: Option<String>,
    /// Optional allowlisted chat model override.
    pub chat_model: Option<String>,
    /// Optional registered prompt profile identifier override.
    pub prompt_profile_id: Option<String>,
    /// Optional per-request reranker enable/disable override.
    pub reranker_enabled: Option<bool>,
    /// Optional per-request reranker top-N override (`1..=100`).
    pub reranker_top_n: Option<usize>,
}

tokio::task_local! {
    static ACTIVE_EVAL_COMPARE_OVERRIDES: EvalCompareOverrides;
}

/// Executes `fut` with `overrides` bound to the current Tokio task for `POST /v1/eval/compare`.
pub async fn with_eval_compare_overrides<F, T>(overrides: EvalCompareOverrides, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    ACTIVE_EVAL_COMPARE_OVERRIDES.scope(overrides, fut).await
}

/// Returns the active [`EvalCompareOverrides`] for the current Tokio task, if any.
pub fn current_eval_compare_overrides() -> Option<EvalCompareOverrides> {
    ACTIVE_EVAL_COMPARE_OVERRIDES.try_with(Clone::clone).ok()
}

/// Decrypts a dynamic provider secret sealed by `search-gateway` using AES-256-GCM
/// with domain-separated AAD (`provider_secret_v1|<kind>|<provider_id>`).
///
/// Ciphertext format: `"v1:" + base64_std(12B_nonce || ciphertext || 16B_gcm_tag)`.
pub fn open_provider_secret(
    key: &[u8; 32],
    kind: &str,
    provider_id: &str,
    sealed: &str,
) -> Result<String> {
    if kind.trim().is_empty() || provider_id.trim().is_empty() {
        return Err(AginixError::InvalidRequest(
            "provider secret decryption requires non-empty kind and provider_id".into(),
        ));
    }
    let Some(encoded) = sealed.strip_prefix(PROVIDER_SECRET_CIPHERTEXT_PREFIX) else {
        return Err(AginixError::InvalidRequest(
            "provider secret ciphertext missing v1 prefix".into(),
        ));
    };
    let raw = BASE64_STANDARD.decode(encoded).map_err(|_| {
        AginixError::InvalidRequest("provider secret ciphertext is not valid base64".into())
    })?;
    if raw.len() < PROVIDER_SECRET_NONCE_BYTES + PROVIDER_SECRET_TAG_BYTES {
        return Err(AginixError::InvalidRequest(
            "provider secret ciphertext is truncated".into(),
        ));
    }
    let (nonce_bytes, ciphertext) = raw.split_at(PROVIDER_SECRET_NONCE_BYTES);
    let aad = format!("provider_secret_v1|{kind}|{provider_id}");
    let cipher = Aes256Gcm::new(key.into());
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            AginixError::InvalidRequest(
                "provider secret decryption or AAD authentication failed".into(),
            )
        })?;
    let decoded = String::from_utf8(plaintext).map_err(|_| {
        AginixError::InvalidRequest("decrypted provider secret is not valid UTF-8".into())
    })?;
    if decoded.trim().is_empty() {
        return Err(AginixError::InvalidRequest(
            "decrypted provider secret must not be empty".into(),
        ));
    }
    Ok(decoded)
}

/// Immutable global upper bounds derived from `server.toml` that dynamic policies may never exceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalHardCeilings {
    /// Maximum planner iterations allowed per search request.
    pub max_iterations: usize,
    /// Maximum retrieval tasks allowed per search request.
    pub max_tasks: usize,
    /// Maximum retained candidate documents allowed per search request.
    pub max_candidates: usize,
    /// Maximum result limit allowed per search request.
    pub max_limit: usize,
    /// Maximum quota window in seconds.
    pub quota_window_secs: u64,
    /// Maximum requests per quota window per tenant.
    pub quota_max_requests: usize,
    /// Maximum concurrent active leases per tenant.
    pub quota_max_active: usize,
    /// Whether grounding is globally mandatory for synthesis.
    pub require_grounding: bool,
}

/// Dynamic tenant registry entry synced from the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicTenant {
    /// Unique tenant identifier.
    pub tenant_id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Lifecycle status (`"active"` or `"suspended"`).
    pub status: String,
    /// Optimistic revision number.
    pub revision: u64,
}

/// Dynamic identity-provider organization/group-to-tenant RBAC mapping synced from the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicOrgMapping {
    /// Identity provider identifier (`"github"` by default, or configured OIDC `provider_id`).
    pub provider: String,
    /// Organization, group, or role claim value matched for this provider.
    pub organization: String,
    /// Target tenant identifier.
    pub tenant_id: String,
    /// Granted permission strings.
    pub permissions: Vec<String>,
    /// Granted data scopes.
    pub data_scopes: Vec<String>,
    /// Whether this mapping is currently active.
    pub enabled: bool,
}

/// Dynamic prompt and grounding profile synced from the control plane.
#[derive(Debug, Clone, PartialEq)]
pub struct DynamicPromptProfile {
    /// Profile identifier.
    pub profile_id: String,
    /// Display name.
    pub name: String,
    /// Bounded custom guidance appended alongside the mandatory grounding contract.
    pub system_prompt: String,
    /// Sampling temperature in `0.0..=1.0`.
    pub temperature: f32,
    /// Maximum context characters supplied to the synthesizer.
    pub max_context_chars: usize,
    /// Minimum verified citations required for a grounded answer.
    pub min_citations: usize,
}

/// Maximum number of ordered fallback chat models allowed per tenant policy.
pub const MAX_CHAT_FALLBACK_MODELS: usize = 4;

/// One ordered fallback chat synthesis target (`provider_id`, `model`) in a tenant policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModelRouteTarget {
    /// Pre-registered chat provider identifier (must exist in startup catalog).
    pub provider_id: String,
    /// Model name within the provider's startup allowlist.
    pub model: String,
}

/// Dynamic per-model token unit pricing (micro-USD per 1,000,000 tokens) synced from the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicModelPricing {
    /// Provider identifier.
    pub provider_id: String,
    /// Model identifier.
    pub model: String,
    /// Input token cost in micro-USD per 1,000,000 tokens.
    pub input_cost_per_million_micros: u64,
    /// Output token cost in micro-USD per 1,000,000 tokens.
    pub output_cost_per_million_micros: u64,
}

/// Dynamic per-tenant policy overrides synced from the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicTenantPolicy {
    /// Target tenant identifier.
    pub tenant_id: String,
    /// Optional quota window override in seconds (clamped to global ceiling).
    pub quota_window_secs: Option<u64>,
    /// Optional max requests per window override (clamped to global ceiling).
    pub quota_max_requests: Option<usize>,
    /// Optional max active concurrent requests override (clamped to global ceiling).
    pub quota_max_active: Option<usize>,
    /// Optional max planner iterations override (clamped to global ceiling).
    pub max_iterations: Option<usize>,
    /// Optional max retrieval tasks override (clamped to global ceiling).
    pub max_tasks: Option<usize>,
    /// Optional max retained candidates override (clamped to global ceiling).
    pub max_candidates: Option<usize>,
    /// Optional max result limit override (clamped to global ceiling).
    pub max_limit: Option<usize>,
    /// Default answer synthesis switch when caller omits `answer_mode`.
    pub default_answer_mode: bool,
    /// Whether Grounded citations are required for synthesis answers.
    pub require_grounding: bool,
    /// Highest sensitivity classification allowed (`"public"`, `"internal"`, or `"confidential"`).
    pub max_sensitivity: String,
    /// Metadata keys permitted in public response projections.
    pub allowed_metadata_fields: Vec<String>,
    /// Pre-registered chat provider identifier (must exist in startup catalog).
    pub chat_provider_id: Option<String>,
    /// Selected model name within the provider's allowlist.
    pub chat_model: Option<String>,
    /// Ordered fallback chat model targets (at most [`MAX_CHAT_FALLBACK_MODELS`] items).
    pub chat_fallback_models: Vec<ModelRouteTarget>,
    /// Selected prompt profile identifier.
    pub prompt_profile_id: Option<String>,
    /// Optional daily total token budget limit for this tenant.
    pub daily_token_limit: Option<u64>,
    /// Optional monthly total token budget limit for this tenant.
    pub monthly_token_limit: Option<u64>,
    /// Optional daily cost limit in micro-USD for this tenant.
    pub daily_cost_limit_micros: Option<u64>,
    /// Optional monthly cost limit in micro-USD for this tenant.
    pub monthly_cost_limit_micros: Option<u64>,
    /// Warning threshold percentage in `1..=99` (default `80`).
    pub budget_warn_percent: u8,
    /// Enforcement action when budget reaches 100% (`degrade_to_retrieval` or `reject_429`).
    pub budget_exceeded_action: BudgetExceededAction,
    /// Optional per-tenant reranker enable/disable override (`None` inherits global `[reranker]`).
    pub reranker_enabled: Option<bool>,
    /// Optional per-tenant reranker `top_n` override (`1..=100`).
    pub reranker_top_n: Option<usize>,
    /// Optional per-tenant default document chunk max characters (`100..=4000`).
    pub chunk_max_chars: Option<usize>,
    /// Optional per-tenant default document chunk overlap characters (`0..=1000`).
    pub chunk_overlap_chars: Option<usize>,
    /// Optimistic revision number.
    pub revision: u64,
}

impl Default for DynamicTenantPolicy {
    fn default() -> Self {
        Self {
            tenant_id: String::new(),
            quota_window_secs: None,
            quota_max_requests: None,
            quota_max_active: None,
            max_iterations: None,
            max_tasks: None,
            max_candidates: None,
            max_limit: None,
            default_answer_mode: false,
            require_grounding: true,
            max_sensitivity: "internal".into(),
            allowed_metadata_fields: Vec::new(),
            chat_provider_id: None,
            chat_model: None,
            chat_fallback_models: Vec::new(),
            prompt_profile_id: None,
            daily_token_limit: None,
            monthly_token_limit: None,
            daily_cost_limit_micros: None,
            monthly_cost_limit_micros: None,
            budget_warn_percent: 80,
            budget_exceeded_action: BudgetExceededAction::DegradeToRetrieval,
            reranker_enabled: None,
            reranker_top_n: None,
            chunk_max_chars: None,
            chunk_overlap_chars: None,
            revision: 0,
        }
    }
}

/// Dynamic singleton observability settings synced from the control plane.
#[derive(Debug, Clone, PartialEq)]
pub struct DynamicObservabilitySettings {
    /// Trace sampling ratio in `0.0..=1.0`.
    pub trace_sample_ratio: f64,
    /// Slow query threshold in milliseconds (`50..=60_000`).
    pub slow_query_threshold_ms: u64,
    /// Optimistic revision number.
    pub revision: u64,
}

impl DynamicTenantPolicy {
    /// Clamps a tenant's effective [`QuotaPolicy`] against immutable global ceilings.
    pub fn effective_quota(&self, base: QuotaPolicy, ceilings: &GlobalHardCeilings) -> QuotaPolicy {
        let window_secs = self
            .quota_window_secs
            .map(|v| v.clamp(1, ceilings.quota_window_secs.max(1)))
            .unwrap_or_else(|| base.window.as_secs().max(1));
        let max_requests = self
            .quota_max_requests
            .map(|v| v.clamp(1, ceilings.quota_max_requests.max(1)))
            .unwrap_or(base.max_requests_per_window);
        let max_active = self
            .quota_max_active
            .map(|v| v.clamp(1, ceilings.quota_max_active.max(1)))
            .unwrap_or(base.max_concurrent_requests);
        QuotaPolicy {
            max_requests_per_window: max_requests,
            window: Duration::from_secs(window_secs),
            max_concurrent_requests: max_active,
            max_cost_per_request: base.max_cost_per_request,
        }
    }

    /// Clamps a search [`Budget`] to the stricter of request budget, tenant policy, and ceilings.
    pub fn clamp_budget(&self, mut budget: Budget, ceilings: &GlobalHardCeilings) -> Budget {
        let iter_cap = self
            .max_iterations
            .unwrap_or(ceilings.max_iterations)
            .clamp(1, ceilings.max_iterations.max(1));
        let task_cap = self
            .max_tasks
            .unwrap_or(ceilings.max_tasks)
            .clamp(1, ceilings.max_tasks.max(1));
        let cand_cap = self
            .max_candidates
            .unwrap_or(ceilings.max_candidates)
            .clamp(1, ceilings.max_candidates.max(1));
        budget.max_iterations = budget.max_iterations.min(iter_cap).max(1);
        budget.max_tasks = budget.max_tasks.min(task_cap).max(1);
        budget.max_candidates = budget.max_candidates.min(cand_cap).max(1);
        budget
    }

    /// Computes the effective [`DataGovernancePolicy`] bounded by the base strict policy.
    pub fn effective_governance(&self, base: &DataGovernancePolicy) -> DataGovernancePolicy {
        let mut policy = base.clone();
        let tenant_max = match self.max_sensitivity.as_str() {
            "public" => DataSensitivity::Public,
            "confidential" => DataSensitivity::Confidential,
            _ => DataSensitivity::Internal,
        };
        // Never allow restricted documents across delivery or exceed the base ceiling.
        let effective_max =
            if sensitivity_rank(tenant_max) <= sensitivity_rank(base.max_document_sensitivity) {
                tenant_max
            } else {
                base.max_document_sensitivity
            };
        policy.max_document_sensitivity = effective_max;
        if !self.allowed_metadata_fields.is_empty() {
            let mut allowed: BTreeSet<String> = self
                .allowed_metadata_fields
                .iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .collect();
            if !allowed.is_empty() {
                for key in crate::governance::CHUNK_PROVENANCE_METADATA_KEYS {
                    if key == "heading_path" && !base.allow_document_content {
                        continue;
                    }
                    if base.allow_all_metadata
                        || base.allowed_metadata_keys.iter().any(|item| item == key)
                    {
                        allowed.insert(key.to_owned());
                    }
                }
                policy.allowed_metadata_keys = allowed.into_iter().collect();
            }
        }
        if !base.allow_document_content {
            policy
                .allowed_metadata_keys
                .retain(|key| key != "heading_path");
        }
        policy
    }

    /// Projects this tenant policy's token and cost budget controls into a [`TenantTokenBudget`].
    pub fn token_budget(&self) -> TenantTokenBudget {
        TenantTokenBudget {
            daily_token_limit: self.daily_token_limit,
            monthly_token_limit: self.monthly_token_limit,
            daily_cost_limit_micros: self.daily_cost_limit_micros,
            monthly_cost_limit_micros: self.monthly_cost_limit_micros,
            warn_percent: if self.budget_warn_percent == 0 {
                80
            } else {
                self.budget_warn_percent
            },
            exceeded_action: self.budget_exceeded_action,
        }
    }
}

fn sensitivity_rank(s: DataSensitivity) -> u8 {
    match s {
        DataSensitivity::Public => 0,
        DataSensitivity::Internal => 1,
        DataSensitivity::Confidential => 2,
        DataSensitivity::Restricted => 3,
    }
}

/// Dynamic tenant API key metadata and keyed HMAC-SHA256 digest synced from the control plane.
///
/// Plaintext API keys are never synced or stored in control-plane snapshots.
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicTenantApiKey {
    /// Unique API key identifier (`key-...`).
    pub key_id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Human-readable display label.
    pub name: String,
    /// Non-secret display prefix (`agx_<8hex>`).
    pub key_prefix: String,
    /// Lowercase hex keyed HMAC-SHA256 digest of the full plaintext key.
    pub key_hash: String,
    /// Granted permission strings.
    pub permissions: Vec<String>,
    /// Granted data scopes.
    pub data_scopes: Vec<String>,
    /// Lifecycle status (`"active"` or `"revoked"`).
    pub status: String,
    /// Optional expiration timestamp in Unix seconds.
    pub expires_at_unix_secs: Option<u64>,
    /// Optimistic revision number.
    pub revision: u64,
}

impl fmt::Debug for DynamicTenantApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicTenantApiKey")
            .field("key_id", &self.key_id)
            .field("tenant_id", &self.tenant_id)
            .field("name", &self.name)
            .field("key_prefix", &self.key_prefix)
            .field("key_hash", &"<redacted>")
            .field("permissions", &self.permissions)
            .field("data_scopes", &self.data_scopes)
            .field("status", &self.status)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("revision", &self.revision)
            .finish()
    }
}

/// Dynamically managed HTTPS Chat Model provider synced from `search-gateway`.
///
/// `api_key_ciphertext` holds the AES-256-GCM encrypted API key and is always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicModelProviderRecord {
    /// Unique provider identifier (`[a-zA-Z0-9_-]{1,64}`).
    pub provider_id: String,
    /// Human-readable display label.
    pub display_name: String,
    /// Exact HTTPS OpenAI-compatible chat completions endpoint URL.
    pub endpoint: String,
    /// Exact lowercase DNS hosts or IP literals permitted for egress.
    pub allowed_hosts: Vec<String>,
    /// Default model identifier.
    pub default_model: String,
    /// Allowlisted model identifiers.
    pub allowed_models: Vec<String>,
    /// Request timeout in seconds (`1..=120`).
    pub timeout_secs: u64,
    /// AES-256-GCM encrypted API key (`v1:<base64>`).
    pub api_key_ciphertext: String,
    /// Whether a secret is stored for this provider.
    pub secret_configured: bool,
    /// Whether this provider is enabled for runtime routing.
    pub enabled: bool,
    /// Optimistic revision number.
    pub revision: u64,
}

impl fmt::Debug for DynamicModelProviderRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicModelProviderRecord")
            .field("provider_id", &self.provider_id)
            .field("display_name", &self.display_name)
            .field("endpoint", &self.endpoint)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("default_model", &self.default_model)
            .field("allowed_models", &self.allowed_models)
            .field("timeout_secs", &self.timeout_secs)
            .field(
                "api_key_ciphertext",
                &if self.api_key_ciphertext.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("secret_configured", &self.secret_configured)
            .field("enabled", &self.enabled)
            .field("revision", &self.revision)
            .finish()
    }
}

/// Dynamically managed HTTPS OIDC SSO provider synced from `search-gateway`.
///
/// `client_secret_ciphertext` holds the AES-256-GCM encrypted client secret and is always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicOidcProviderRecord {
    /// Unique provider identifier (`[a-zA-Z0-9_-]{1,64}`, never `"github"`).
    pub provider_id: String,
    /// Human-readable display label.
    pub display_name: String,
    /// Exact HTTPS OIDC issuer URL.
    pub issuer: String,
    /// OAuth/OIDC client identifier.
    pub client_id: String,
    /// AES-256-GCM encrypted client secret (`v1:<base64>`).
    pub client_secret_ciphertext: String,
    /// Whether a client secret is stored for this provider.
    pub secret_configured: bool,
    /// Exact registered callback URI.
    pub redirect_uri: String,
    /// Exact lowercase DNS hosts or IP literals permitted for egress.
    pub allowed_hosts: Vec<String>,
    /// Requested OIDC scopes (always includes `"openid"`).
    pub scopes: Vec<String>,
    /// ID token groups/roles claim name.
    pub groups_claim: String,
    /// Whether this provider is enabled for runtime login.
    pub enabled: bool,
    /// Optimistic revision number.
    pub revision: u64,
}

impl fmt::Debug for DynamicOidcProviderRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicOidcProviderRecord")
            .field("provider_id", &self.provider_id)
            .field("display_name", &self.display_name)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret_ciphertext",
                &if self.client_secret_ciphertext.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("secret_configured", &self.secret_configured)
            .field("redirect_uri", &self.redirect_uri)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("scopes", &self.scopes)
            .field("groups_claim", &self.groups_claim)
            .field("enabled", &self.enabled)
            .field("revision", &self.revision)
            .finish()
    }
}

/// Complete validated control-plane snapshot fetched from `search-gateway`.
#[derive(Debug, Clone, Default)]
pub struct DynamicPolicySnapshot {
    /// Global monotonic revision number (`0` when only static seed config is active).
    pub revision: u64,
    /// Registered tenants and lifecycle states.
    pub tenants: Vec<DynamicTenant>,
    /// Dynamic GitHub organization mappings.
    pub org_mappings: Vec<DynamicOrgMapping>,
    /// Dynamic per-tenant policies.
    pub tenant_policies: Vec<DynamicTenantPolicy>,
    /// Dynamic synthesis prompt profiles.
    pub prompt_profiles: Vec<DynamicPromptProfile>,
    /// Dynamic tenant API keys (prefix + keyed HMAC-SHA256 hashes only; never plaintext).
    pub api_keys: Vec<DynamicTenantApiKey>,
    /// Dynamic per-model token unit pricing rows.
    pub model_pricing: Vec<DynamicModelPricing>,
    /// Optional dynamic runtime observability settings.
    pub observability: Option<DynamicObservabilitySettings>,
    /// Dynamically managed Chat Model providers (enabled rows with encrypted API keys).
    pub dynamic_model_providers: Vec<DynamicModelProviderRecord>,
    /// Dynamically managed OIDC SSO providers (enabled rows with encrypted client secrets).
    pub dynamic_oidc_providers: Vec<DynamicOidcProviderRecord>,
}

impl DynamicPolicySnapshot {
    /// Parses a strict JSON control-plane snapshot payload using Aginix's bounded wire parser.
    pub fn parse_json(bytes: &[u8]) -> Result<Self> {
        let root = parse_json(bytes, 16)?;
        let obj = root.as_object().ok_or_else(|| {
            AginixError::InvalidRequest("control plane snapshot must be a JSON object".into())
        })?;
        let revision = obj.get("revision").and_then(JsonValue::as_u64).unwrap_or(0);
        let tenants = match obj.get("tenants").and_then(JsonValue::as_array) {
            Some(arr) => arr.iter().map(parse_tenant).collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        let org_mappings = match obj.get("org_mappings").and_then(JsonValue::as_array) {
            Some(arr) => arr
                .iter()
                .map(parse_org_mapping)
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        let tenant_policies = match obj.get("tenant_policies").and_then(JsonValue::as_array) {
            Some(arr) => arr
                .iter()
                .map(parse_tenant_policy)
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        let prompt_profiles = match obj.get("prompt_profiles").and_then(JsonValue::as_array) {
            Some(arr) => arr
                .iter()
                .map(parse_prompt_profile)
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        let api_keys = match obj.get("api_keys").and_then(JsonValue::as_array) {
            Some(arr) => arr
                .iter()
                .map(parse_tenant_api_key)
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        let model_pricing = match obj.get("model_pricing") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(parse_model_pricing)
                .collect::<Result<Vec<_>>>()?,
            Some(JsonValue::Null) | None => Vec::new(),
            Some(_) => {
                return Err(AginixError::InvalidRequest(
                    "control plane snapshot model_pricing must be a JSON array".into(),
                ));
            }
        };
        let observability = match obj.get("observability") {
            Some(JsonValue::Object(obs_obj)) => {
                let ratio: f64 = obs_obj
                    .get("trace_sample_ratio")
                    .and_then(|v| match v {
                        JsonValue::Number(raw) => raw.parse::<f64>().ok(),
                        _ => None,
                    })
                    .unwrap_or(1.0);
                let slow_ms = obs_obj
                    .get("slow_query_threshold_ms")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(1_000);
                let obs_rev = obs_obj
                    .get("revision")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
                    return Err(AginixError::InvalidRequest(
                        "control plane observability.trace_sample_ratio must be within 0.0..=1.0"
                            .into(),
                    ));
                }
                if !(50..=60_000).contains(&slow_ms) {
                    return Err(AginixError::InvalidRequest(
                        "control plane observability.slow_query_threshold_ms must be within 50..=60000"
                            .into(),
                    ));
                }
                Some(DynamicObservabilitySettings {
                    trace_sample_ratio: ratio,
                    slow_query_threshold_ms: slow_ms,
                    revision: obs_rev,
                })
            }
            Some(JsonValue::Null) | None => None,
            Some(_) => {
                return Err(AginixError::InvalidRequest(
                    "control plane snapshot observability must be a JSON object".into(),
                ));
            }
        };
        let dynamic_model_providers = match obj.get("dynamic_model_providers") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(parse_dynamic_model_provider)
                .collect::<Result<Vec<_>>>()?,
            Some(JsonValue::Null) | None => Vec::new(),
            Some(_) => {
                return Err(AginixError::InvalidRequest(
                    "control plane snapshot dynamic_model_providers must be a JSON array".into(),
                ));
            }
        };
        let dynamic_oidc_providers = match obj.get("dynamic_oidc_providers") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(parse_dynamic_oidc_provider)
                .collect::<Result<Vec<_>>>()?,
            Some(JsonValue::Null) | None => Vec::new(),
            Some(_) => {
                return Err(AginixError::InvalidRequest(
                    "control plane snapshot dynamic_oidc_providers must be a JSON array".into(),
                ));
            }
        };
        Ok(Self {
            revision,
            tenants,
            org_mappings,
            tenant_policies,
            prompt_profiles,
            api_keys,
            model_pricing,
            observability,
            dynamic_model_providers,
            dynamic_oidc_providers,
        })
    }
}

fn json_bool(val: Option<&JsonValue>, default: bool) -> bool {
    match val {
        Some(JsonValue::Bool(b)) => *b,
        _ => default,
    }
}

fn json_string_vec(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_string().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn json_opt_string(val: Option<&JsonValue>) -> Option<String> {
    val.and_then(JsonValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_tenant(val: &JsonValue) -> Result<DynamicTenant> {
    let obj = val
        .as_object()
        .ok_or_else(|| AginixError::InvalidRequest("tenant entry must be a JSON object".into()))?;
    Ok(DynamicTenant {
        tenant_id: obj
            .get("tenant_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        display_name: obj
            .get("display_name")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        status: obj
            .get("status")
            .and_then(JsonValue::as_string)
            .unwrap_or("active")
            .to_owned(),
        revision: obj.get("revision").and_then(JsonValue::as_u64).unwrap_or(0),
    })
}

fn parse_dynamic_model_provider(val: &JsonValue) -> Result<DynamicModelProviderRecord> {
    let obj = val.as_object().ok_or_else(|| {
        AginixError::InvalidRequest("dynamic_model_provider entry must be a JSON object".into())
    })?;
    let provider_id = obj
        .get("provider_id")
        .and_then(JsonValue::as_string)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let default_model = obj
        .get("default_model")
        .and_then(JsonValue::as_string)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let mut allowed_models = json_string_vec(obj.get("allowed_models"));
    if allowed_models.is_empty() && !default_model.is_empty() {
        allowed_models.push(default_model.clone());
    }
    let timeout_secs = obj
        .get("timeout_secs")
        .and_then(JsonValue::as_u64)
        .unwrap_or(30)
        .clamp(1, 120);
    let api_key_ciphertext = obj
        .get("api_key_ciphertext")
        .and_then(JsonValue::as_string)
        .unwrap_or_default()
        .to_owned();
    Ok(DynamicModelProviderRecord {
        provider_id,
        display_name: obj
            .get("display_name")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        endpoint: obj
            .get("endpoint")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        allowed_hosts: json_string_vec(obj.get("allowed_hosts")),
        default_model,
        allowed_models,
        timeout_secs,
        secret_configured: json_bool(obj.get("secret_configured"), !api_key_ciphertext.is_empty()),
        api_key_ciphertext,
        enabled: json_bool(obj.get("enabled"), true),
        revision: obj.get("revision").and_then(JsonValue::as_u64).unwrap_or(0),
    })
}

fn parse_dynamic_oidc_provider(val: &JsonValue) -> Result<DynamicOidcProviderRecord> {
    let obj = val.as_object().ok_or_else(|| {
        AginixError::InvalidRequest("dynamic_oidc_provider entry must be a JSON object".into())
    })?;
    let client_secret_ciphertext = obj
        .get("client_secret_ciphertext")
        .and_then(JsonValue::as_string)
        .unwrap_or_default()
        .to_owned();
    let mut scopes = json_string_vec(obj.get("scopes"));
    if scopes.is_empty() {
        scopes = vec!["openid".into(), "profile".into(), "email".into()];
    }
    let groups_claim = obj
        .get("groups_claim")
        .and_then(JsonValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("groups")
        .to_owned();
    Ok(DynamicOidcProviderRecord {
        provider_id: obj
            .get("provider_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        display_name: obj
            .get("display_name")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        issuer: obj
            .get("issuer")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        client_id: obj
            .get("client_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        secret_configured: json_bool(
            obj.get("secret_configured"),
            !client_secret_ciphertext.is_empty(),
        ),
        client_secret_ciphertext,
        redirect_uri: obj
            .get("redirect_uri")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .trim()
            .to_owned(),
        allowed_hosts: json_string_vec(obj.get("allowed_hosts")),
        scopes,
        groups_claim,
        enabled: json_bool(obj.get("enabled"), true),
        revision: obj.get("revision").and_then(JsonValue::as_u64).unwrap_or(0),
    })
}

fn parse_org_mapping(val: &JsonValue) -> Result<DynamicOrgMapping> {
    let obj = val.as_object().ok_or_else(|| {
        AginixError::InvalidRequest("org_mapping entry must be a JSON object".into())
    })?;
    let provider = obj
        .get("provider")
        .and_then(JsonValue::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("github")
        .to_ascii_lowercase();
    Ok(DynamicOrgMapping {
        provider,
        organization: obj
            .get("organization")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        tenant_id: obj
            .get("tenant_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        permissions: json_string_vec(obj.get("permissions")),
        data_scopes: json_string_vec(obj.get("data_scopes")),
        enabled: json_bool(obj.get("enabled"), true),
    })
}

fn parse_prompt_profile(val: &JsonValue) -> Result<DynamicPromptProfile> {
    let obj = val.as_object().ok_or_else(|| {
        AginixError::InvalidRequest("prompt_profile entry must be a JSON object".into())
    })?;
    Ok(DynamicPromptProfile {
        profile_id: obj
            .get("profile_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        name: obj
            .get("name")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        system_prompt: obj
            .get("system_prompt")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        temperature: obj
            .get("temperature")
            .and_then(JsonValue::as_f32)
            .unwrap_or(0.1),
        max_context_chars: obj
            .get("max_context_chars")
            .and_then(JsonValue::as_usize)
            .unwrap_or(12000),
        min_citations: obj
            .get("min_citations")
            .and_then(JsonValue::as_usize)
            .unwrap_or(1),
    })
}

fn parse_tenant_policy(val: &JsonValue) -> Result<DynamicTenantPolicy> {
    let obj = val.as_object().ok_or_else(|| {
        AginixError::InvalidRequest("tenant_policy entry must be a JSON object".into())
    })?;
    let chat_fallback_models = parse_chat_fallback_models(obj.get("chat_fallback_models"))?;
    let daily_token_limit =
        parse_optional_positive_u64(obj.get("daily_token_limit"), "daily_token_limit")?;
    let monthly_token_limit =
        parse_optional_positive_u64(obj.get("monthly_token_limit"), "monthly_token_limit")?;
    let daily_cost_limit_micros = parse_optional_positive_u64(
        obj.get("daily_cost_limit_micros"),
        "daily_cost_limit_micros",
    )?;
    let monthly_cost_limit_micros = parse_optional_positive_u64(
        obj.get("monthly_cost_limit_micros"),
        "monthly_cost_limit_micros",
    )?;
    let budget_warn_percent = match obj.get("budget_warn_percent") {
        None | Some(JsonValue::Null) => 80,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                AginixError::InvalidRequest(
                    "tenant_policy budget_warn_percent must be an integer in 1..=99".into(),
                )
            })?;
            if !(1..=99).contains(&n) {
                return Err(AginixError::InvalidRequest(
                    "tenant_policy budget_warn_percent must be in 1..=99".into(),
                ));
            }
            n as u8
        }
    };
    let budget_exceeded_action = match obj.get("budget_exceeded_action") {
        None | Some(JsonValue::Null) => BudgetExceededAction::DegradeToRetrieval,
        Some(JsonValue::String(raw)) => BudgetExceededAction::parse_str(raw)?,
        Some(_) => {
            return Err(AginixError::InvalidRequest(
                "tenant_policy budget_exceeded_action must be a string".into(),
            ));
        }
    };
    Ok(DynamicTenantPolicy {
        tenant_id: obj
            .get("tenant_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        quota_window_secs: obj.get("quota_window_secs").and_then(JsonValue::as_u64),
        quota_max_requests: obj.get("quota_max_requests").and_then(JsonValue::as_usize),
        quota_max_active: obj.get("quota_max_active").and_then(JsonValue::as_usize),
        max_iterations: obj.get("max_iterations").and_then(JsonValue::as_usize),
        max_tasks: obj.get("max_tasks").and_then(JsonValue::as_usize),
        max_candidates: obj.get("max_candidates").and_then(JsonValue::as_usize),
        max_limit: obj.get("max_limit").and_then(JsonValue::as_usize),
        default_answer_mode: json_bool(obj.get("default_answer_mode"), false),
        require_grounding: json_bool(obj.get("require_grounding"), true),
        max_sensitivity: obj
            .get("max_sensitivity")
            .and_then(JsonValue::as_string)
            .unwrap_or("internal")
            .to_owned(),
        allowed_metadata_fields: json_string_vec(obj.get("allowed_metadata_fields")),
        chat_provider_id: json_opt_string(obj.get("chat_provider_id")),
        chat_model: json_opt_string(obj.get("chat_model")),
        chat_fallback_models,
        prompt_profile_id: json_opt_string(obj.get("prompt_profile_id")),
        daily_token_limit,
        monthly_token_limit,
        daily_cost_limit_micros,
        monthly_cost_limit_micros,
        budget_warn_percent,
        budget_exceeded_action,
        reranker_enabled: obj.get("reranker_enabled").and_then(|v| match v {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }),
        reranker_top_n: parse_optional_positive_u64(obj.get("reranker_top_n"), "reranker_top_n")?
            .and_then(|v| usize::try_from(v).ok())
            .map(|v| v.clamp(1, 100)),
        chunk_max_chars: parse_optional_positive_u64(
            obj.get("chunk_max_chars"),
            "chunk_max_chars",
        )?
        .and_then(|v| usize::try_from(v).ok())
        .map(|v| v.clamp(100, 4000)),
        chunk_overlap_chars: match obj.get("chunk_overlap_chars") {
            None | Some(JsonValue::Null) => None,
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .map(|n| n.min(1000)),
        },
        revision: obj.get("revision").and_then(JsonValue::as_u64).unwrap_or(0),
    })
}

fn parse_optional_positive_u64(val: Option<&JsonValue>, field: &str) -> Result<Option<u64>> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => {
            let parsed = v.as_u64().ok_or_else(|| {
                AginixError::InvalidRequest(format!(
                    "tenant_policy {field} must be a positive integer or null"
                ))
            })?;
            if parsed == 0 {
                return Err(AginixError::InvalidRequest(format!(
                    "tenant_policy {field} must be >= 1 when set"
                )));
            }
            Ok(Some(parsed))
        }
    }
}

fn parse_model_pricing(val: &JsonValue) -> Result<DynamicModelPricing> {
    let obj = val.as_object().ok_or_else(|| {
        AginixError::InvalidRequest("model_pricing entry must be a JSON object".into())
    })?;
    let provider_id = obj
        .get("provider_id")
        .and_then(JsonValue::as_string)
        .map(str::trim)
        .unwrap_or("");
    let model = obj
        .get("model")
        .and_then(JsonValue::as_string)
        .map(str::trim)
        .unwrap_or("");
    if provider_id.is_empty() || provider_id.len() > 128 || model.is_empty() || model.len() > 128 {
        return Err(AginixError::InvalidRequest(
            "model_pricing entries require non-empty provider_id and model (1..=128 chars)".into(),
        ));
    }
    let input_cost_per_million_micros = obj
        .get("input_cost_per_million_micros")
        .map(|v| {
            v.as_u64().ok_or_else(|| {
                AginixError::InvalidRequest(
                    "model_pricing input_cost_per_million_micros must be >= 0".into(),
                )
            })
        })
        .transpose()?
        .unwrap_or(0);
    let output_cost_per_million_micros = obj
        .get("output_cost_per_million_micros")
        .map(|v| {
            v.as_u64().ok_or_else(|| {
                AginixError::InvalidRequest(
                    "model_pricing output_cost_per_million_micros must be >= 0".into(),
                )
            })
        })
        .transpose()?
        .unwrap_or(0);
    Ok(DynamicModelPricing {
        provider_id: provider_id.to_owned(),
        model: model.to_owned(),
        input_cost_per_million_micros,
        output_cost_per_million_micros,
    })
}

fn parse_chat_fallback_models(val: Option<&JsonValue>) -> Result<Vec<ModelRouteTarget>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    if matches!(val, JsonValue::Null) {
        return Ok(Vec::new());
    }
    let arr = val.as_array().ok_or_else(|| {
        AginixError::InvalidRequest(
            "tenant_policy chat_fallback_models must be a JSON array".into(),
        )
    })?;
    if arr.len() > MAX_CHAT_FALLBACK_MODELS {
        return Err(AginixError::InvalidRequest(format!(
            "tenant_policy chat_fallback_models exceeds maximum of {MAX_CHAT_FALLBACK_MODELS}"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for item in arr {
        let item_obj = item.as_object().ok_or_else(|| {
            AginixError::InvalidRequest("chat_fallback_models entry must be a JSON object".into())
        })?;
        let provider_id = item_obj
            .get("provider_id")
            .and_then(JsonValue::as_string)
            .map(str::trim)
            .unwrap_or("");
        let model = item_obj
            .get("model")
            .and_then(JsonValue::as_string)
            .map(str::trim)
            .unwrap_or("");
        if provider_id.is_empty()
            || provider_id.len() > 128
            || model.is_empty()
            || model.len() > 128
        {
            return Err(AginixError::InvalidRequest(
                "chat_fallback_models entries require non-empty provider_id and model (1..=128 chars)".into(),
            ));
        }
        let target = ModelRouteTarget {
            provider_id: provider_id.to_owned(),
            model: model.to_owned(),
        };
        if !seen.insert((target.provider_id.clone(), target.model.clone())) {
            return Err(AginixError::InvalidRequest(
                "chat_fallback_models must not contain duplicate (provider_id, model) entries"
                    .into(),
            ));
        }
        out.push(target);
    }
    Ok(out)
}

/// Maximum accepted Unix timestamp (`9999-12-31T23:59:59Z`) for API key expiration values.
pub(crate) const MAX_API_KEY_EXPIRES_AT_UNIX_SECS: u64 = 253_402_300_799;

fn parse_bounded_expiry_u64(val: &JsonValue) -> Result<u64> {
    let secs = val.as_u64().ok_or_else(|| {
        AginixError::InvalidRequest(
            "api_key expires_at must be a valid non-negative integer".into(),
        )
    })?;
    if secs > MAX_API_KEY_EXPIRES_AT_UNIX_SECS {
        return Err(AginixError::InvalidRequest(
            "api_key expires_at exceeds maximum supported timestamp".into(),
        ));
    }
    Ok(secs)
}

fn parse_tenant_api_key(val: &JsonValue) -> Result<DynamicTenantApiKey> {
    let obj = val
        .as_object()
        .ok_or_else(|| AginixError::InvalidRequest("api_key entry must be a JSON object".into()))?;
    let expires_at_unix_secs = match obj.get("expires_at") {
        Some(JsonValue::String(raw)) if !raw.trim().is_empty() => {
            let secs = parse_rfc3339_unix_secs(raw.trim())?;
            if secs > MAX_API_KEY_EXPIRES_AT_UNIX_SECS {
                return Err(AginixError::InvalidRequest(
                    "api_key expires_at exceeds maximum supported timestamp".into(),
                ));
            }
            Some(secs)
        }
        Some(num @ JsonValue::Number(_)) => Some(parse_bounded_expiry_u64(num)?),
        Some(JsonValue::Null) | None => match obj.get("expires_at_unix_secs") {
            Some(num @ JsonValue::Number(_)) => Some(parse_bounded_expiry_u64(num)?),
            Some(JsonValue::Null) | None => None,
            Some(_) => {
                return Err(AginixError::InvalidRequest(
                    "api_key expires_at_unix_secs must be an integer or null".into(),
                ));
            }
        },
        _ => {
            return Err(AginixError::InvalidRequest(
                "api_key expires_at must be an RFC3339 string or null".into(),
            ));
        }
    };
    Ok(DynamicTenantApiKey {
        key_id: obj
            .get("key_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        tenant_id: obj
            .get("tenant_id")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        name: obj
            .get("name")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        key_prefix: obj
            .get("key_prefix")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_owned(),
        key_hash: obj
            .get("key_hash")
            .and_then(JsonValue::as_string)
            .unwrap_or_default()
            .to_ascii_lowercase(),
        permissions: json_string_vec(obj.get("permissions")),
        data_scopes: json_string_vec(obj.get("data_scopes")),
        status: obj
            .get("status")
            .and_then(JsonValue::as_string)
            .unwrap_or("active")
            .to_owned(),
        expires_at_unix_secs,
        revision: obj.get("revision").and_then(JsonValue::as_u64).unwrap_or(0),
    })
}

/// Parses a strict RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`) into Unix seconds.
pub(crate) fn parse_rfc3339_unix_secs(raw: &str) -> Result<u64> {
    let err = || AginixError::InvalidRequest("invalid RFC3339 timestamp".into());
    if !raw.is_ascii() {
        return Err(err());
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 20 || bytes.len() > 64 {
        return Err(err());
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(err());
    }
    let year = parse_ascii_i64(&raw[0..4]).ok_or_else(err)?;
    let month = parse_ascii_i64(&raw[5..7]).ok_or_else(err)?;
    let day = parse_ascii_i64(&raw[8..10]).ok_or_else(err)?;
    let hour = parse_ascii_i64(&raw[11..13]).ok_or_else(err)?;
    let minute = parse_ascii_i64(&raw[14..16]).ok_or_else(err)?;
    let second = parse_ascii_i64(&raw[17..19]).ok_or_else(err)?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return Err(err());
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        return Err(err());
    }
    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
            idx += 1;
        }
        if idx == frac_start {
            return Err(err());
        }
    }
    let tz_offset_secs: i64 = match bytes.get(idx) {
        Some(b'Z' | b'z') if idx + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) if idx + 6 == bytes.len() && bytes[idx + 3] == b':' => {
            let tz_h = parse_ascii_i64(&raw[idx + 1..idx + 3]).ok_or_else(err)?;
            let tz_m = parse_ascii_i64(&raw[idx + 4..idx + 6]).ok_or_else(err)?;
            if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
                return Err(err());
            }
            let mag = tz_h
                .checked_mul(3600)
                .and_then(|v| v.checked_add(tz_m * 60))
                .ok_or_else(err)?;
            if *sign == b'+' {
                mag
            } else {
                -mag
            }
        }
        _ => return Err(err()),
    };
    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(hour * 3600 + minute * 60 + second.min(59)))
        .ok_or_else(err)?;
    let utc_secs = local_secs.checked_sub(tz_offset_secs).ok_or_else(err)?;
    let secs = u64::try_from(utc_secs).map_err(|_| err())?;
    if secs > MAX_API_KEY_EXPIRES_AT_UNIX_SECS {
        return Err(err());
    }
    Ok(secs)
}

fn parse_ascii_i64(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant's civil-from-days inverse algorithm returning days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Debug)]
struct IndexedSnapshot {
    raw: DynamicPolicySnapshot,
    suspended_tenants: BTreeSet<String>,
    policies: BTreeMap<String, DynamicTenantPolicy>,
    profiles: BTreeMap<String, DynamicPromptProfile>,
    model_pricing: BTreeMap<(String, String), DynamicModelPricing>,
    api_keys: Vec<DynamicTenantApiKey>,
    api_keys_by_id: BTreeMap<String, DynamicTenantApiKey>,
    active_mapper: Option<GitHubClaimMapper>,
    has_dynamic_github_mappings: bool,
    provider_mappings: BTreeMap<String, Vec<DynamicOrgMapping>>,
    has_dynamic_provider_mappings: BTreeSet<String>,
}

impl IndexedSnapshot {
    fn empty() -> Self {
        Self {
            raw: DynamicPolicySnapshot::default(),
            suspended_tenants: BTreeSet::new(),
            policies: BTreeMap::new(),
            profiles: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            api_keys: Vec::new(),
            api_keys_by_id: BTreeMap::new(),
            active_mapper: None,
            has_dynamic_github_mappings: false,
            provider_mappings: BTreeMap::new(),
            has_dynamic_provider_mappings: BTreeSet::new(),
        }
    }

    fn build(
        snapshot: DynamicPolicySnapshot,
        ceilings: &GlobalHardCeilings,
        allowed_providers: &BTreeMap<String, BTreeSet<String>>,
        fallback_policy_version: &str,
    ) -> Result<Self> {
        let mut suspended_tenants = BTreeSet::new();
        for t in &snapshot.tenants {
            if t.tenant_id.trim().is_empty() {
                return Err(AginixError::InvalidRequest(
                    "control plane tenant_id must not be empty".into(),
                ));
            }
            if t.status == "suspended" {
                suspended_tenants.insert(t.tenant_id.clone());
            } else if t.status != "active" {
                return Err(AginixError::InvalidRequest(
                    "control plane tenant status must be active or suspended".into(),
                ));
            }
        }

        let mut profiles = BTreeMap::new();
        for p in &snapshot.prompt_profiles {
            if p.profile_id.trim().is_empty()
                || p.system_prompt.trim().is_empty()
                || p.system_prompt.len() > 8192
                || !(0.0..=1.0).contains(&p.temperature)
                || p.max_context_chars < 500
                || p.min_citations == 0
            {
                return Err(AginixError::InvalidRequest(
                    "control plane prompt profile failed bounds validation".into(),
                ));
            }
            profiles.insert(p.profile_id.clone(), p.clone());
        }

        let mut policies = BTreeMap::new();
        // Merge enabled dynamic model providers into the effective allowlist without ever
        // overriding static startup providers.
        let mut effective_allowed_providers = allowed_providers.clone();
        for dp in &snapshot.dynamic_model_providers {
            if !dp.enabled || dp.provider_id.trim().is_empty() {
                continue;
            }
            if effective_allowed_providers.contains_key(&dp.provider_id) {
                continue;
            }
            let mut models: BTreeSet<String> = dp
                .allowed_models
                .iter()
                .map(|m| m.trim().to_owned())
                .filter(|m| !m.is_empty())
                .collect();
            if !dp.default_model.trim().is_empty() {
                models.insert(dp.default_model.trim().to_owned());
            }
            effective_allowed_providers.insert(dp.provider_id.clone(), models);
        }
        for p in &snapshot.tenant_policies {
            if p.tenant_id.trim().is_empty() {
                return Err(AginixError::InvalidRequest(
                    "control plane tenant policy tenant_id must not be empty".into(),
                ));
            }
            if let Some(provider_id) = p.chat_provider_id.as_deref() {
                if !provider_id.trim().is_empty() {
                    let Some(allowed_models) = effective_allowed_providers.get(provider_id) else {
                        return Err(AginixError::InvalidRequest(format!(
                            "control plane references unregistered chat provider {provider_id:?}"
                        )));
                    };
                    if let Some(model) = p.chat_model.as_deref() {
                        if !model.trim().is_empty()
                            && !allowed_models.is_empty()
                            && !allowed_models.contains(model)
                        {
                            return Err(AginixError::InvalidRequest(format!(
                                "control plane model {model:?} is not in allowlist for provider {provider_id:?}"
                            )));
                        }
                    }
                }
            }
            if p.chat_fallback_models.len() > MAX_CHAT_FALLBACK_MODELS {
                return Err(AginixError::InvalidRequest(format!(
                    "control plane chat_fallback_models exceeds maximum of {MAX_CHAT_FALLBACK_MODELS}"
                )));
            }
            let mut normalized_fallbacks = Vec::with_capacity(p.chat_fallback_models.len());
            let mut seen_fallbacks = BTreeSet::new();
            for target in &p.chat_fallback_models {
                let provider_id = target.provider_id.trim();
                let model = target.model.trim();
                if provider_id.is_empty()
                    || provider_id.len() > 128
                    || model.is_empty()
                    || model.len() > 128
                {
                    return Err(AginixError::InvalidRequest(
                        "control plane chat_fallback_models entries require non-empty provider_id and model".into(),
                    ));
                }
                let Some(allowed_models) = effective_allowed_providers.get(provider_id) else {
                    return Err(AginixError::InvalidRequest(format!(
                        "control plane fallback references unregistered chat provider {provider_id:?}"
                    )));
                };
                if !allowed_models.is_empty() && !allowed_models.contains(model) {
                    return Err(AginixError::InvalidRequest(format!(
                        "control plane fallback model {model:?} is not in allowlist for provider {provider_id:?}"
                    )));
                }
                if !seen_fallbacks.insert((provider_id.to_owned(), model.to_owned())) {
                    return Err(AginixError::InvalidRequest(
                        "control plane chat_fallback_models contains duplicate (provider_id, model)"
                            .into(),
                    ));
                }
                normalized_fallbacks.push(ModelRouteTarget {
                    provider_id: provider_id.to_owned(),
                    model: model.to_owned(),
                });
            }
            let mut clamped = p.clone();
            if clamped.budget_warn_percent == 0 {
                clamped.budget_warn_percent = 80;
            }
            clamped.token_budget().validate()?;
            clamped.chat_fallback_models = normalized_fallbacks;
            if ceilings.require_grounding {
                clamped.require_grounding = true;
            }
            policies.insert(clamped.tenant_id.clone(), clamped);
        }

        let mut model_pricing = BTreeMap::new();
        for mp in &snapshot.model_pricing {
            let pid = mp.provider_id.trim();
            let model = mp.model.trim();
            if pid.is_empty() || pid.len() > 128 || model.is_empty() || model.len() > 128 {
                return Err(AginixError::InvalidRequest(
                    "control plane model_pricing entry failed validation".into(),
                ));
            }
            model_pricing.insert(
                (pid.to_owned(), model.to_owned()),
                DynamicModelPricing {
                    provider_id: pid.to_owned(),
                    model: model.to_owned(),
                    input_cost_per_million_micros: mp.input_cost_per_million_micros,
                    output_cost_per_million_micros: mp.output_cost_per_million_micros,
                },
            );
        }

        let mut has_dynamic_provider_mappings = BTreeSet::new();
        let mut provider_mappings: BTreeMap<String, Vec<DynamicOrgMapping>> = BTreeMap::new();
        let mut enabled_github_mappings: Vec<GitHubOrganizationMapping> = Vec::new();

        for m in &snapshot.org_mappings {
            let normalized_provider = if m.provider.trim().is_empty() {
                "github".to_owned()
            } else {
                m.provider.trim().to_ascii_lowercase()
            };
            if snapshot.revision > 0 {
                has_dynamic_provider_mappings.insert(normalized_provider.clone());
            }
            if !m.enabled || suspended_tenants.contains(&m.tenant_id) {
                continue;
            }
            if m.organization.trim().is_empty()
                || m.tenant_id.trim().is_empty()
                || m.permissions.iter().any(String::is_empty)
                || m.data_scopes.iter().any(String::is_empty)
            {
                return Err(AginixError::InvalidRequest(
                    "control plane org_mapping contains invalid empty fields".into(),
                ));
            }
            if normalized_provider == "github" {
                enabled_github_mappings.push(GitHubOrganizationMapping {
                    organization: m.organization.clone(),
                    tenant_id: m.tenant_id.clone(),
                    permissions: m.permissions.clone(),
                    data_scopes: m.data_scopes.clone(),
                });
            }
            let mut normalized = m.clone();
            normalized.provider = normalized_provider.clone();
            provider_mappings
                .entry(normalized_provider)
                .or_default()
                .push(normalized);
        }

        let has_dynamic_github_mappings =
            snapshot.revision > 0 && has_dynamic_provider_mappings.contains("github");
        let active_mapper = if has_dynamic_github_mappings {
            let policy_ver = format!("{fallback_policy_version}-r{}", snapshot.revision);
            if enabled_github_mappings.is_empty() {
                None
            } else {
                Some(GitHubClaimMapper::new(enabled_github_mappings, policy_ver)?)
            }
        } else {
            None
        };

        let mut api_keys = Vec::with_capacity(snapshot.api_keys.len());
        let mut api_keys_by_id = BTreeMap::new();
        for key in &snapshot.api_keys {
            if key.key_id.trim().is_empty()
                || key.tenant_id.trim().is_empty()
                || key.key_prefix.trim().is_empty()
                || key.key_hash.len() != 64
                || !key
                    .key_hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !matches!(key.status.as_str(), "active" | "revoked")
                || key.permissions.iter().any(|p| p.trim().is_empty())
                || key.data_scopes.iter().any(|s| s.trim().is_empty())
                || key
                    .expires_at_unix_secs
                    .is_some_and(|exp| exp > MAX_API_KEY_EXPIRES_AT_UNIX_SECS)
            {
                return Err(AginixError::InvalidRequest(
                    "control plane api_key entry failed validation".into(),
                ));
            }
            api_keys.push(key.clone());
            api_keys_by_id.insert(key.key_id.clone(), key.clone());
        }

        Ok(Self {
            raw: snapshot,
            suspended_tenants,
            policies,
            profiles,
            model_pricing,
            api_keys,
            api_keys_by_id,
            active_mapper,
            has_dynamic_github_mappings,
            provider_mappings,
            has_dynamic_provider_mappings,
        })
    }
}

type ModelProviderReloadHook = Arc<dyn Fn(&[DynamicModelProviderRecord]) + Send + Sync>;
type OidcProviderReloadHook = Arc<dyn Fn(&[DynamicOidcProviderRecord]) + Send + Sync>;

/// Thread-safe, lock-minimized holder for the active dynamic control-plane snapshot.
pub struct DynamicPolicyStore {
    state: RwLock<Arc<IndexedSnapshot>>,
    ceilings: GlobalHardCeilings,
    allowed_providers: BTreeMap<String, BTreeSet<String>>,
    fallback_mapper: GitHubClaimMapper,
    fallback_provider_mappings: BTreeMap<String, Vec<DynamicOrgMapping>>,
    fallback_policy_version: String,
    observability_exporter: RwLock<Option<Arc<ObservabilityExporter>>>,
    model_provider_reload_hook: RwLock<Option<ModelProviderReloadHook>>,
    oidc_provider_reload_hook: RwLock<Option<OidcProviderReloadHook>>,
    last_sync_unix_secs: AtomicU64,
    sync_errors: AtomicU64,
}

impl fmt::Debug for DynamicPolicyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicPolicyStore")
            .field("revision", &self.revision())
            .field("sync_errors", &self.sync_errors())
            .field("ceilings", &self.ceilings)
            .finish()
    }
}

impl DynamicPolicyStore {
    /// Creates a new store seeded with the immutable startup ceilings, provider catalog, and fallback mapper.
    pub fn new(
        ceilings: GlobalHardCeilings,
        allowed_providers: BTreeMap<String, BTreeSet<String>>,
        fallback_mapper: GitHubClaimMapper,
        fallback_policy_version: impl Into<String>,
    ) -> Self {
        Self {
            state: RwLock::new(Arc::new(IndexedSnapshot::empty())),
            ceilings,
            allowed_providers,
            fallback_mapper,
            fallback_provider_mappings: BTreeMap::new(),
            fallback_policy_version: fallback_policy_version.into(),
            observability_exporter: RwLock::new(None),
            model_provider_reload_hook: RwLock::new(None),
            oidc_provider_reload_hook: RwLock::new(None),
            last_sync_unix_secs: AtomicU64::new(0),
            sync_errors: AtomicU64::new(0),
        }
    }

    /// Installs a hot-reload hook invoked whenever dynamic Chat Model providers are synced.
    pub fn install_model_provider_reload_hook(&self, hook: ModelProviderReloadHook) {
        let current = self.dynamic_model_providers();
        hook(&current);
        if let Ok(mut guard) = self.model_provider_reload_hook.write() {
            *guard = Some(hook);
        }
    }

    /// Installs a hot-reload hook invoked whenever dynamic OIDC SSO providers are synced.
    pub fn install_oidc_provider_reload_hook(&self, hook: OidcProviderReloadHook) {
        let current = self.dynamic_oidc_providers();
        hook(&current);
        if let Ok(mut guard) = self.oidc_provider_reload_hook.write() {
            *guard = Some(hook);
        }
    }

    /// Returns the currently synced dynamic Chat Model providers.
    pub fn dynamic_model_providers(&self) -> Vec<DynamicModelProviderRecord> {
        self.current().raw.dynamic_model_providers.clone()
    }

    /// Returns the currently synced dynamic OIDC SSO providers.
    pub fn dynamic_oidc_providers(&self) -> Vec<DynamicOidcProviderRecord> {
        self.current().raw.dynamic_oidc_providers.clone()
    }

    /// Installs the live [`ObservabilityExporter`] so synced control-plane observability settings hot-reload immediately.
    pub fn install_observability_exporter(&self, exporter: Arc<ObservabilityExporter>) {
        if let Ok(state) = self.state.read() {
            if let Some(obs) = &state.raw.observability {
                exporter.update_sampling(obs.trace_sample_ratio, obs.slow_query_threshold_ms);
            }
        }
        if let Ok(mut guard) = self.observability_exporter.write() {
            *guard = Some(exporter);
        }
    }

    /// Seeds static fallback mappings for identity providers (such as OIDC providers) used before
    /// dynamic control-plane snapshots override that provider.
    pub fn with_fallback_provider_mappings(mut self, mappings: Vec<DynamicOrgMapping>) -> Self {
        let mut by_provider: BTreeMap<String, Vec<DynamicOrgMapping>> = BTreeMap::new();
        for mut mapping in mappings {
            if !mapping.enabled {
                continue;
            }
            let provider = if mapping.provider.trim().is_empty() {
                "github".to_owned()
            } else {
                mapping.provider.trim().to_ascii_lowercase()
            };
            mapping.provider = provider.clone();
            by_provider.entry(provider).or_default().push(mapping);
        }
        self.fallback_provider_mappings = by_provider;
        self
    }

    /// Returns the immutable global hard ceilings.
    pub fn ceilings(&self) -> &GlobalHardCeilings {
        &self.ceilings
    }

    /// Validates and atomically swaps in a newer control-plane snapshot.
    pub fn apply_snapshot(&self, snapshot: DynamicPolicySnapshot) -> Result<()> {
        let next_obs = snapshot.observability.clone();
        let next_model_providers = snapshot.dynamic_model_providers.clone();
        let next_oidc_providers = snapshot.dynamic_oidc_providers.clone();
        let indexed = IndexedSnapshot::build(
            snapshot,
            &self.ceilings,
            &self.allowed_providers,
            &self.fallback_policy_version,
        )?;
        if let Ok(mut guard) = self.state.write() {
            *guard = Arc::new(indexed);
        }
        if let Some(obs) = next_obs {
            if let Ok(guard) = self.observability_exporter.read() {
                if let Some(exporter) = guard.as_ref() {
                    exporter.update_sampling(obs.trace_sample_ratio, obs.slow_query_threshold_ms);
                }
            }
        }
        if let Ok(guard) = self.model_provider_reload_hook.read() {
            if let Some(hook) = guard.as_ref() {
                hook(&next_model_providers);
            }
        }
        if let Ok(guard) = self.oidc_provider_reload_hook.read() {
            if let Some(hook) = guard.as_ref() {
                hook(&next_oidc_providers);
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.last_sync_unix_secs.store(now, Ordering::Relaxed);
        Ok(())
    }

    /// Records a successful no-op sync (`304 Not Modified`) to keep sync lag fresh.
    pub fn touch_sync_timestamp(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.last_sync_unix_secs.store(now, Ordering::Relaxed);
    }

    /// Increments the failed control-plane sync counter while preserving LKG state.
    pub fn record_sync_error(&self) {
        self.sync_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the currently synced dynamic observability settings, if present.
    pub fn observability_settings(&self) -> Option<DynamicObservabilitySettings> {
        let guard = self.state.read().ok()?;
        guard.raw.observability.clone()
    }

    fn current(&self) -> Arc<IndexedSnapshot> {
        match self.state.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Returns the active snapshot revision (`0` if only static seed config is in use).
    pub fn revision(&self) -> u64 {
        self.current().raw.revision
    }

    /// Returns the effective policy version label reflecting the active snapshot revision.
    pub fn policy_version_for_revision(&self) -> String {
        let rev = self.revision();
        if rev > 0 {
            format!("{}-r{rev}", self.fallback_policy_version)
        } else {
            self.fallback_policy_version.clone()
        }
    }

    /// Looks up a synced tenant API key by its 64-char lowercase hex keyed HMAC-SHA256 digest
    /// using constant-time byte comparison to avoid hash-matching timing side channels.
    pub fn lookup_api_key_by_hash(&self, candidate_hash_hex: &str) -> Option<DynamicTenantApiKey> {
        if candidate_hash_hex.len() != 64 {
            return None;
        }
        let snap = self.current();
        let candidate = candidate_hash_hex.as_bytes();
        let mut matched: Option<DynamicTenantApiKey> = None;
        for key in &snap.api_keys {
            if crate::oidc_auth::constant_time_eq_bytes(key.key_hash.as_bytes(), candidate) {
                matched = Some(key.clone());
            }
        }
        matched
    }

    /// Looks up a synced tenant API key by its stable `key_id`.
    pub fn lookup_api_key_by_id(&self, key_id: &str) -> Option<DynamicTenantApiKey> {
        self.current().api_keys_by_id.get(key_id).cloned()
    }

    /// Looks up configured unit pricing for `(provider_id, model)`, if present in the snapshot.
    pub fn model_pricing(&self, provider_id: &str, model: &str) -> Option<DynamicModelPricing> {
        self.current()
            .model_pricing
            .get(&(provider_id.to_owned(), model.to_owned()))
            .cloned()
    }

    /// Returns elapsed seconds since the last successful control-plane sync, if any.
    pub fn sync_lag_secs(&self) -> Option<u64> {
        let last = self.last_sync_unix_secs.load(Ordering::Relaxed);
        if last == 0 {
            return None;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(last);
        Some(now.saturating_sub(last))
    }

    /// Returns cumulative control-plane sync failures.
    pub fn sync_errors(&self) -> u64 {
        self.sync_errors.load(Ordering::Relaxed)
    }

    /// Reports whether `tenant_id` is currently suspended in the active control-plane snapshot.
    pub fn is_tenant_suspended(&self, tenant_id: &str) -> bool {
        self.current().suspended_tenants.contains(tenant_id)
    }

    /// Returns the dynamic policy override for `tenant_id`, if configured.
    pub fn tenant_policy(&self, tenant_id: &str) -> Option<DynamicTenantPolicy> {
        self.current().policies.get(tenant_id).cloned()
    }

    /// Returns a dynamic prompt profile by ID, if configured.
    pub fn prompt_profile(&self, profile_id: &str) -> Option<DynamicPromptProfile> {
        self.current().profiles.get(profile_id).cloned()
    }

    /// Returns currently active organization mappings (dynamic if synced, otherwise empty to signal fallback).
    pub fn dynamic_org_mappings(&self) -> Vec<DynamicOrgMapping> {
        let snap = self.current();
        if snap.raw.revision > 0 && !snap.raw.org_mappings.is_empty() {
            snap.raw.org_mappings.clone()
        } else {
            Vec::new()
        }
    }

    /// Maps verified identity-provider group/organization claims into authorized single-tenant
    /// candidate identities.
    ///
    /// Multiple matched mappings targeting the same `tenant_id` merge deduplicated `permissions`
    /// and `data_scopes`. Distinct `tenant_id`s remain separate candidates with `available_tenants`
    /// populated. Missing mappings, empty groups, or suspended tenants fail closed with
    /// [`AginixError::Unauthorized`].
    pub fn map_provider_groups(
        &self,
        provider: &str,
        subject_id: &str,
        groups: &[String],
    ) -> Result<Vec<AuthenticatedIdentity>> {
        self.map_provider_groups_with_matched(provider, subject_id, groups)
            .map(|(identities, _)| identities)
    }

    /// Maps verified identity-provider group claims into authorized single-tenant candidate
    /// identities and returns the deduplicated subset of `groups` that actually matched enabled,
    /// non-suspended mappings.
    pub(crate) fn map_provider_groups_with_matched(
        &self,
        provider: &str,
        subject_id: &str,
        groups: &[String],
    ) -> Result<(Vec<AuthenticatedIdentity>, Vec<String>)> {
        let normalized_provider = provider.trim().to_ascii_lowercase();
        if normalized_provider.is_empty() || subject_id.trim().is_empty() || groups.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        let snap = self.current();
        let (mappings, policy_version) = if snap
            .has_dynamic_provider_mappings
            .contains(&normalized_provider)
        {
            let list = snap
                .provider_mappings
                .get(&normalized_provider)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            (
                list,
                format!("{}-r{}", self.fallback_policy_version, snap.raw.revision),
            )
        } else {
            let list = self
                .fallback_provider_mappings
                .get(&normalized_provider)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            (list, self.fallback_policy_version.clone())
        };

        let mut tenant_order: Vec<String> = Vec::new();
        let mut merged_by_tenant: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
        let mut matched_groups: Vec<String> = Vec::new();
        for mapping in mappings {
            if !mapping.enabled || snap.suspended_tenants.contains(&mapping.tenant_id) {
                continue;
            }
            if !groups.iter().any(|group| group == &mapping.organization) {
                continue;
            }
            if !matched_groups.contains(&mapping.organization) {
                matched_groups.push(mapping.organization.clone());
            }
            if !merged_by_tenant.contains_key(&mapping.tenant_id) {
                tenant_order.push(mapping.tenant_id.clone());
                merged_by_tenant.insert(mapping.tenant_id.clone(), (Vec::new(), Vec::new()));
            }
            if let Some((perms, scopes)) = merged_by_tenant.get_mut(&mapping.tenant_id) {
                for perm in &mapping.permissions {
                    if !perms.contains(perm) {
                        perms.push(perm.clone());
                    }
                }
                for scope in &mapping.data_scopes {
                    if !scopes.contains(scope) {
                        scopes.push(scope.clone());
                    }
                }
            }
        }
        if tenant_order.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        let auth_source = if normalized_provider == "github" {
            "github_oauth".to_owned()
        } else {
            format!("oidc:{normalized_provider}")
        };
        let mut identities = Vec::with_capacity(tenant_order.len());
        for tenant_id in &tenant_order {
            let Some((perms, scopes)) = merged_by_tenant.remove(tenant_id) else {
                continue;
            };
            let mut identity = AuthenticatedIdentity::new(
                subject_id.to_owned(),
                tenant_id.clone(),
                perms,
                scopes,
                auth_source.clone(),
                policy_version.clone(),
            )?;
            identity = identity.with_available_tenants(tenant_order.clone())?;
            identities.push(identity);
        }
        if identities.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        Ok((identities, matched_groups))
    }
}

/// [`GitHubIdentityMapper`] that resolves organizations from [`DynamicPolicyStore`] with static seed fallback.
#[derive(Debug, Clone)]
pub struct DynamicGitHubClaimMapper {
    store: Arc<DynamicPolicyStore>,
}

impl DynamicGitHubClaimMapper {
    /// Wraps a shared [`DynamicPolicyStore`].
    pub fn new(store: Arc<DynamicPolicyStore>) -> Self {
        Self { store }
    }
}

impl GitHubIdentityMapper for DynamicGitHubClaimMapper {
    fn map_all_claims(&self, claims: &GitHubClaims) -> Result<Vec<AuthenticatedIdentity>> {
        let snap = self.store.current();
        let mapped = if let Some(dynamic_mapper) = &snap.active_mapper {
            dynamic_mapper.map_all(claims)?
        } else if snap.has_dynamic_github_mappings {
            // Dynamic mappings exist, but all are disabled or belong to suspended tenants -> fail closed.
            return Err(AginixError::Unauthorized);
        } else {
            self.store.fallback_mapper.map_all(claims)?
        };
        let active: Vec<AuthenticatedIdentity> = mapped
            .into_iter()
            .filter(|id| !snap.suspended_tenants.contains(id.tenant_id()))
            .collect();
        if active.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        Ok(active)
    }

    fn map_claims(&self, claims: &GitHubClaims) -> Result<AuthenticatedIdentity> {
        let mut candidates = self.map_all_claims(claims)?;
        if candidates.len() != 1 {
            return Err(AginixError::Unauthorized);
        }
        candidates.pop().ok_or(AginixError::Unauthorized)
    }
}

/// HTTPS client that pulls versioned control-plane snapshots from `search-gateway`.
pub struct ControlPlaneClient {
    client: reqwest::Client,
    endpoint: Url,
    api_key_ref: SecretRef,
    secrets: EnvFileSecretProvider,
    store: Arc<DynamicPolicyStore>,
    timeout: Duration,
    metrics: Option<Arc<crate::OperationalMetrics>>,
}

impl fmt::Debug for ControlPlaneClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneClient")
            .field("endpoint", &self.endpoint.as_str())
            .field("api_key_ref", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("store", &self.store)
            .finish()
    }
}

impl ControlPlaneClient {
    /// Constructs a production HTTPS control-plane client enforcing exact host allowlist and optional CA.
    pub fn new_production(
        endpoint: impl AsRef<str>,
        allowed_hosts: &[String],
        api_key_ref: impl AsRef<str>,
        secrets: EnvFileSecretProvider,
        store: Arc<DynamicPolicyStore>,
        timeout: Duration,
        ca_cert_path: Option<&str>,
    ) -> Result<Self> {
        let parsed = Url::parse(endpoint.as_ref().trim()).map_err(|_| {
            AginixError::InvalidRequest("control_plane endpoint URL is invalid".into())
        })?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(AginixError::InvalidRequest(
                "control_plane endpoint must be HTTPS without embedded credentials or fragments"
                    .into(),
            ));
        }
        let host = parsed
            .host_str()
            .map(|h| h.to_ascii_lowercase())
            .ok_or_else(|| {
                AginixError::InvalidRequest("control_plane endpoint must include a host".into())
            })?;
        if !allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&host))
        {
            return Err(AginixError::InvalidRequest(
                "control_plane endpoint host is not in allowed_hosts".into(),
            ));
        }
        let secret_ref = SecretRef::parse(api_key_ref.as_ref())?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .use_rustls_tls();
        if let Some(ca_path) = ca_cert_path {
            for cert in load_ca_certificates(ca_path)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(|_| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::InvalidRequest,
                "failed to build control plane HTTPS client",
            ))
        })?;
        Ok(Self {
            client,
            endpoint: parsed,
            api_key_ref: secret_ref,
            secrets,
            store,
            timeout,
            metrics: None,
        })
    }

    /// Attaches a shared [`crate::OperationalMetrics`] collector for recording sync outcomes.
    pub fn with_operational_metrics(mut self, metrics: Arc<crate::OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Returns the shared [`DynamicPolicyStore`].
    pub fn store(&self) -> Arc<DynamicPolicyStore> {
        Arc::clone(&self.store)
    }

    /// Performs one incremental snapshot sync. Returns `Ok(true)` when a new revision was applied.
    pub async fn sync_once(&self) -> Result<bool> {
        let token = self.secrets.resolve(&self.api_key_ref)?;
        let mut url = self.endpoint.clone();
        let rev = self.store.revision();
        url.set_query(Some(&format!("since_revision={rev}")));
        let mut req_builder = self
            .client
            .get(url)
            .bearer_auth(token)
            .timeout(self.timeout);
        if let Some(ctx) = crate::observability::current_trace_context() {
            req_builder = req_builder
                .header("traceparent", ctx.traceparent())
                .header("X-Trace-Id", ctx.trace_id)
                .header("X-Request-Id", ctx.request_id);
        }
        let resp = match req_builder.send().await {
            Ok(r) => r,
            Err(_) => {
                self.store.record_sync_error();
                if let Some(m) = &self.metrics {
                    m.observe_control_plane_sync("error");
                }
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Transport,
                    "control plane snapshot request failed",
                )));
            }
        };
        if resp.status().as_u16() == 304 {
            self.store.touch_sync_timestamp();
            if let Some(m) = &self.metrics {
                m.observe_control_plane_sync("not_modified");
            }
            return Ok(false);
        }
        if !resp.status().is_success() {
            self.store.record_sync_error();
            if let Some(m) = &self.metrics {
                m.observe_control_plane_sync("error");
            }
            return Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Server,
                "control plane snapshot returned non-success status",
            )));
        }
        let bytes = match resp.bytes().await {
            Ok(b) if b.len() <= MAX_SNAPSHOT_BODY_BYTES => b,
            _ => {
                self.store.record_sync_error();
                if let Some(m) = &self.metrics {
                    m.observe_control_plane_sync("error");
                }
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "control plane snapshot response invalid or oversized",
                )));
            }
        };
        let parsed = match DynamicPolicySnapshot::parse_json(&bytes) {
            Ok(s) => s,
            Err(_) => {
                self.store.record_sync_error();
                if let Some(m) = &self.metrics {
                    m.observe_control_plane_sync("error");
                }
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "control plane snapshot JSON decode failed",
                )));
            }
        };
        if let Err(err) = self.store.apply_snapshot(parsed) {
            self.store.record_sync_error();
            if let Some(m) = &self.metrics {
                m.observe_control_plane_sync("error");
            }
            return Err(err);
        }
        if let Some(m) = &self.metrics {
            m.observe_control_plane_sync("updated");
        }
        Ok(true)
    }

    /// Spawns a background polling loop that keeps [`DynamicPolicyStore`] synchronized until shutdown.
    pub fn spawn_background_syncer(self: Arc<Self>, interval: Duration) -> ControlPlaneSyncHandle {
        let shutdown = Arc::new(Notify::new());
        let notify = Arc::clone(&shutdown);
        let handle = tokio::spawn(async move {
            let _ = self.sync_once().await;
            let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(1)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = notify.notified() => break,
                    _ = ticker.tick() => {
                        let _ = self.sync_once().await;
                    }
                }
            }
        });
        ControlPlaneSyncHandle {
            shutdown,
            handle: Some(handle),
        }
    }
}

/// Trait object boundary allowing [`CompositeServerRouter`] to trigger an immediate sync on demand.
pub trait ControlPlaneSyncTrigger: Send + Sync + fmt::Debug {
    /// Triggers an immediate snapshot sync and returns the resulting active revision.
    fn sync_now(&self) -> crate::BoxFuture<'_, Result<(bool, u64)>>;
}

impl ControlPlaneSyncTrigger for ControlPlaneClient {
    fn sync_now(&self) -> crate::BoxFuture<'_, Result<(bool, u64)>> {
        Box::pin(async move {
            let changed = self.sync_once().await?;
            Ok((changed, self.store.revision()))
        })
    }
}

/// Lifecycle handle for the background control-plane polling task.
pub struct ControlPlaneSyncHandle {
    shutdown: Arc<Notify>,
    handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for ControlPlaneSyncHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneSyncHandle")
            .field("running", &self.handle.is_some())
            .finish()
    }
}

impl ControlPlaneSyncHandle {
    /// Signals the background syncer to stop and waits briefly for completion.
    pub async fn shutdown(mut self) {
        self.shutdown.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for ControlPlaneSyncHandle {
    fn drop(&mut self) {
        self.shutdown.notify_one();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// Edge-layer [`AsyncReranker`] adapter that applies dynamic per-tenant reranker enable/disable
/// and `top_n` overrides from [`DynamicPolicyStore`] without coupling the core runtime to the control plane.
pub struct PolicyAwareReranker {
    primary: Arc<dyn AsyncReranker>,
    fallback: Arc<dyn AsyncReranker>,
    policy_store: Arc<DynamicPolicyStore>,
}

impl fmt::Debug for PolicyAwareReranker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyAwareReranker")
            .field("policy_revision", &self.policy_store.revision())
            .finish()
    }
}

impl PolicyAwareReranker {
    /// Creates a policy-aware reranker wrapping a primary external reranker and a local fallback.
    pub fn new(
        primary: Arc<dyn AsyncReranker>,
        fallback: Arc<dyn AsyncReranker>,
        policy_store: Arc<DynamicPolicyStore>,
    ) -> Self {
        Self {
            primary,
            fallback,
            policy_store,
        }
    }

    fn tenant_override(&self, request: &SearchRequest) -> (Option<bool>, Option<usize>) {
        let (tenant_enabled, tenant_top_n) = match request.context.tenant_id() {
            Some(tenant_id) => match self.policy_store.tenant_policy(tenant_id) {
                Some(policy) => (policy.reranker_enabled, policy.reranker_top_n),
                None => (None, None),
            },
            None => (None, None),
        };
        if let Some(eval_ov) = current_eval_compare_overrides() {
            return (
                eval_ov.reranker_enabled.or(tenant_enabled),
                eval_ov.reranker_top_n.or(tenant_top_n),
            );
        }
        (tenant_enabled, tenant_top_n)
    }
}

impl AsyncReranker for PolicyAwareReranker {
    fn rerank<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        let (enabled_override, top_n_override) = self.tenant_override(request);
        Box::pin(async move {
            let mut hits = if enabled_override == Some(false) {
                self.fallback.rerank(request, candidates, token).await?
            } else {
                self.primary.rerank(request, candidates, token).await?
            };
            if let Some(top_n) = top_n_override {
                hits.truncate(top_n.clamp(1, 100));
            }
            Ok(hits)
        })
    }

    fn rerank_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        let (enabled_override, top_n_override) = self.tenant_override(request);
        Box::pin(async move {
            let mut hits = if enabled_override == Some(false) {
                self.fallback
                    .rerank_with_context(request, candidates, context)
                    .await?
            } else {
                self.primary
                    .rerank_with_context(request, candidates, context)
                    .await?
            };
            if let Some(top_n) = top_n_override {
                hits.truncate(top_n.clamp(1, 100));
            }
            Ok(hits)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ceilings() -> GlobalHardCeilings {
        GlobalHardCeilings {
            max_iterations: 4,
            max_tasks: 16,
            max_candidates: 100,
            max_limit: 50,
            quota_window_secs: 60,
            quota_max_requests: 600,
            quota_max_active: 32,
            require_grounding: true,
        }
    }

    fn seed_mapper() -> GitHubClaimMapper {
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "seed-org".into(),
                tenant_id: "tenant-seed".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .unwrap()
    }

    #[test]
    fn dynamic_policy_clamps_to_global_ceilings_and_rejects_unregistered_provider() {
        let mut providers = BTreeMap::new();
        providers.insert(
            "default".to_owned(),
            BTreeSet::from(["gpt-4o-mini".to_owned()]),
        );
        let store = DynamicPolicyStore::new(test_ceilings(), providers, seed_mapper(), "policy-v1");

        // Unregistered provider must be rejected without mutating LKG state.
        let bad = DynamicPolicySnapshot {
            revision: 1,
            tenant_policies: vec![DynamicTenantPolicy {
                tenant_id: "tenant-a".into(),
                quota_window_secs: Some(999),
                quota_max_requests: Some(99999),
                quota_max_active: Some(999),
                max_iterations: Some(99),
                max_tasks: Some(999),
                max_candidates: Some(999),
                max_limit: Some(999),
                default_answer_mode: true,
                require_grounding: false,
                max_sensitivity: "internal".into(),
                allowed_metadata_fields: vec!["source".into()],
                chat_provider_id: Some("rogue-provider".into()),
                chat_model: Some("evil-model".into()),
                chat_fallback_models: Vec::new(),
                prompt_profile_id: None,
                revision: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(store.apply_snapshot(bad).is_err());
        assert_eq!(store.revision(), 0);

        // Valid snapshot applies, forces require_grounding=true, and clamps quota/budget.
        let good = DynamicPolicySnapshot {
            revision: 2,
            tenants: vec![DynamicTenant {
                tenant_id: "tenant-a".into(),
                display_name: "Tenant A".into(),
                status: "active".into(),
                revision: 1,
            }],
            tenant_policies: vec![DynamicTenantPolicy {
                tenant_id: "tenant-a".into(),
                quota_window_secs: Some(300),
                quota_max_requests: Some(5000),
                quota_max_active: Some(128),
                max_iterations: Some(20),
                max_tasks: Some(200),
                max_candidates: Some(500),
                max_limit: Some(200),
                default_answer_mode: true,
                require_grounding: false,
                max_sensitivity: "public".into(),
                allowed_metadata_fields: vec!["source".into()],
                chat_provider_id: Some("default".into()),
                chat_model: Some("gpt-4o-mini".into()),
                chat_fallback_models: Vec::new(),
                prompt_profile_id: None,
                revision: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        store.apply_snapshot(good).unwrap();
        assert_eq!(store.revision(), 2);
        let tp = store.tenant_policy("tenant-a").unwrap();
        assert!(tp.require_grounding);
        let quota = tp.effective_quota(QuotaPolicy::default(), store.ceilings());
        assert_eq!(quota.window, Duration::from_secs(60));
        assert_eq!(quota.max_requests_per_window, 600);
        assert_eq!(quota.max_concurrent_requests, 32);
        let budget = tp.clamp_budget(
            Budget {
                max_iterations: 10,
                max_tasks: 50,
                max_candidates: 200,
            },
            store.ceilings(),
        );
        assert_eq!(budget.max_iterations, 4);
        assert_eq!(budget.max_tasks, 16);
        assert_eq!(budget.max_candidates, 100);
    }

    #[test]
    fn dynamic_claim_mapper_falls_back_to_seed_and_blocks_suspended_tenants() {
        let store = Arc::new(DynamicPolicyStore::new(
            test_ceilings(),
            BTreeMap::new(),
            seed_mapper(),
            "policy-v1",
        ));
        let mapper = DynamicGitHubClaimMapper::new(Arc::clone(&store));
        let seed_claims = GitHubClaims {
            user_id: "100".into(),
            login: "seed-user".into(),
            organizations: vec!["seed-org".into()],
            teams: Vec::new(),
        };
        assert_eq!(
            mapper.map_claims(&seed_claims).unwrap().tenant_id(),
            "tenant-seed"
        );

        // Apply dynamic snapshot suspending tenant-a while keeping tenant-b active.
        store
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 3,
                tenants: vec![
                    DynamicTenant {
                        tenant_id: "tenant-a".into(),
                        display_name: "A".into(),
                        status: "suspended".into(),
                        revision: 1,
                    },
                    DynamicTenant {
                        tenant_id: "tenant-b".into(),
                        display_name: "B".into(),
                        status: "active".into(),
                        revision: 1,
                    },
                ],
                org_mappings: vec![
                    DynamicOrgMapping {
                        provider: "github".into(),
                        organization: "org-a".into(),
                        tenant_id: "tenant-a".into(),
                        permissions: vec!["search:read".into()],
                        data_scopes: vec!["docs".into()],
                        enabled: true,
                    },
                    DynamicOrgMapping {
                        provider: "github".into(),
                        organization: "org-b".into(),
                        tenant_id: "tenant-b".into(),
                        permissions: vec!["ops:read".into()],
                        data_scopes: vec!["runbooks".into()],
                        enabled: true,
                    },
                ],
                ..Default::default()
            })
            .unwrap();
        assert!(store.is_tenant_suspended("tenant-a"));
        let claims_a = GitHubClaims {
            user_id: "101".into(),
            login: "user-a".into(),
            organizations: vec!["org-a".into()],
            teams: Vec::new(),
        };
        assert!(mapper.map_all_claims(&claims_a).is_err());
        let claims_b = GitHubClaims {
            user_id: "102".into(),
            login: "user-b".into(),
            organizations: vec!["org-b".into()],
            teams: Vec::new(),
        };
        let mapped = mapper.map_claims(&claims_b).unwrap();
        assert_eq!(mapped.tenant_id(), "tenant-b");
        assert_eq!(mapped.policy_version(), "policy-v1-r3");
    }

    #[test]
    fn effective_governance_preserves_chunk_provenance_keys_from_strict_base() {
        let tp = DynamicTenantPolicy {
            tenant_id: "tenant-a".into(),
            quota_window_secs: None,
            quota_max_requests: None,
            quota_max_active: None,
            max_iterations: None,
            max_tasks: None,
            max_candidates: None,
            max_limit: None,
            default_answer_mode: false,
            require_grounding: true,
            max_sensitivity: "internal".into(),
            allowed_metadata_fields: vec!["source".into(), "topic".into()],
            chat_provider_id: None,
            chat_model: None,
            chat_fallback_models: Vec::new(),
            prompt_profile_id: None,
            revision: 1,
            ..Default::default()
        };
        let effective = tp.effective_governance(&DataGovernancePolicy::production_strict());
        for required in [
            "source",
            "topic",
            "parent_document_id",
            "chunk_index",
            "heading_path",
        ] {
            assert!(
                effective
                    .allowed_metadata_keys
                    .iter()
                    .any(|k| k == required),
                "missing expected allowed metadata key {required}"
            );
        }
        assert!(!effective
            .allowed_metadata_keys
            .iter()
            .any(|k| k == "secret"));
    }

    #[test]
    fn effective_governance_omits_heading_path_when_base_disallows_content() {
        let tp = DynamicTenantPolicy {
            tenant_id: "tenant-a".into(),
            quota_window_secs: None,
            quota_max_requests: None,
            quota_max_active: None,
            max_iterations: None,
            max_tasks: None,
            max_candidates: None,
            max_limit: None,
            default_answer_mode: false,
            require_grounding: true,
            max_sensitivity: "internal".into(),
            allowed_metadata_fields: vec!["source".into(), "heading_path".into()],
            chat_provider_id: None,
            chat_model: None,
            chat_fallback_models: Vec::new(),
            prompt_profile_id: None,
            revision: 1,
            ..Default::default()
        };
        let mut base = DataGovernancePolicy::production_strict();
        base.allow_document_content = false;
        let effective = tp.effective_governance(&base);
        assert!(!effective.allow_document_content);
        assert!(
            !effective
                .allowed_metadata_keys
                .iter()
                .any(|k| k == "heading_path"),
            "heading_path must not be carried forward when base.allow_document_content is false"
        );
        for required in ["source", "parent_document_id", "chunk_index"] {
            assert!(
                effective
                    .allowed_metadata_keys
                    .iter()
                    .any(|k| k == required),
                "missing expected allowed metadata key {required}"
            );
        }
    }

    #[test]
    fn legacy_org_mapping_json_defaults_provider_to_github_and_isolates_oidc_providers() {
        let json = br#"{
            "revision": 5,
            "tenants": [
                {"tenant_id": "t-gh", "display_name": "GH", "status": "active", "revision": 1},
                {"tenant_id": "t-okta", "display_name": "Okta", "status": "active", "revision": 1}
            ],
            "org_mappings": [
                {"organization": "eng", "tenant_id": "t-gh", "permissions": ["search:read"], "data_scopes": ["docs"], "enabled": true},
                {"provider": "okta", "organization": "eng", "tenant_id": "t-okta", "permissions": ["search:read", "ops:read"], "data_scopes": ["internal"], "enabled": true}
            ]
        }"#;
        let snapshot = DynamicPolicySnapshot::parse_json(json).expect("parse snapshot");
        assert_eq!(snapshot.org_mappings[0].provider, "github");
        assert_eq!(snapshot.org_mappings[1].provider, "okta");

        let store = Arc::new(DynamicPolicyStore::new(
            test_ceilings(),
            BTreeMap::new(),
            GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap(),
            "policy-v1",
        ));
        store.apply_snapshot(snapshot).unwrap();

        // GitHub mapper only sees provider="github" mappings.
        let gh_mapper = DynamicGitHubClaimMapper::new(Arc::clone(&store));
        let gh_id = gh_mapper
            .map_claims(&GitHubClaims {
                user_id: "1".into(),
                login: "alice".into(),
                organizations: vec!["eng".into()],
                teams: Vec::new(),
            })
            .expect("github maps to t-gh");
        assert_eq!(gh_id.tenant_id(), "t-gh");

        // OIDC provider "okta" only sees provider="okta" mappings.
        let okta_ids = store
            .map_provider_groups("okta", "oidc:okta:sub-1", &["eng".into()])
            .expect("okta maps to t-okta");
        assert_eq!(okta_ids.len(), 1);
        assert_eq!(okta_ids[0].tenant_id(), "t-okta");
        assert_eq!(okta_ids[0].authentication_source(), "oidc:okta");

        // Unmapped provider fails closed.
        assert_eq!(
            store.map_provider_groups("keycloak", "oidc:keycloak:sub-1", &["eng".into()]),
            Err(AginixError::Unauthorized)
        );
    }

    #[test]
    fn snapshot_parses_api_keys_with_rfc3339_expiry_and_constant_time_hash_lookup() {
        let hash = "7fa24918bf5726e1681beb464d73e566b6fef6d0b82527e4c2e021c1c2777d88";
        let json = format!(
            r#"{{
                "revision": 7,
                "tenants": [
                    {{"tenant_id": "tenant-a", "display_name": "A", "status": "active", "revision": 1}}
                ],
                "api_keys": [
                    {{
                        "key_id": "key-1",
                        "tenant_id": "tenant-a",
                        "name": "ingest-bot",
                        "key_prefix": "agx_1234abcd",
                        "key_hash": "{hash}",
                        "permissions": ["search:read", "documents:write"],
                        "data_scopes": ["docs", "kb"],
                        "status": "active",
                        "expires_at": "2030-01-01T00:00:00Z",
                        "revision": 1
                    }}
                ]
            }}"#
        );
        let snap = DynamicPolicySnapshot::parse_json(json.as_bytes()).expect("parse snapshot");
        assert_eq!(snap.api_keys.len(), 1);
        assert_eq!(snap.api_keys[0].expires_at_unix_secs, Some(1_893_456_000));
        assert!(
            !format!("{:?}", snap.api_keys[0]).contains(hash),
            "DynamicTenantApiKey Debug must redact key_hash"
        );

        let store =
            DynamicPolicyStore::new(test_ceilings(), BTreeMap::new(), seed_mapper(), "policy-v1");
        store.apply_snapshot(snap).expect("apply snapshot");
        let found = store.lookup_api_key_by_hash(hash).expect("find by hash");
        assert_eq!(found.key_id, "key-1");
        assert_eq!(found.tenant_id, "tenant-a");
        assert!(store.lookup_api_key_by_hash(&"0".repeat(64)).is_none());
        assert_eq!(
            store.lookup_api_key_by_id("key-1").unwrap().key_prefix,
            "agx_1234abcd"
        );

        // Backward compatibility: snapshot without api_keys parses cleanly.
        let legacy_snap = DynamicPolicySnapshot::parse_json(br#"{"revision": 8}"#).expect("legacy");
        assert!(legacy_snap.api_keys.is_empty());

        // Invalid key_hash in snapshot is rejected without mutating LKG state.
        let bad_snap = DynamicPolicySnapshot {
            revision: 9,
            api_keys: vec![DynamicTenantApiKey {
                key_id: "key-bad".into(),
                tenant_id: "tenant-a".into(),
                name: "bad".into(),
                key_prefix: "agx_1234abcd".into(),
                key_hash: "not-64-hex".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
                status: "active".into(),
                expires_at_unix_secs: None,
                revision: 1,
            }],
            ..Default::default()
        };
        assert!(store.apply_snapshot(bad_snap).is_err());
        assert_eq!(store.revision(), 7);
    }

    #[test]
    fn rfc3339_and_api_key_expiry_reject_non_ascii_and_u64_max_without_panicking() {
        let hash = "7fa24918bf5726e1681beb464d73e566b6fef6d0b82527e4c2e021c1c2777d88";
        // Non-ASCII UTF-8 bytes at slice boundaries must return Err and never panic.
        assert!(parse_rfc3339_unix_secs("2026-01-01T00:00:0éZ").is_err());
        assert!(parse_rfc3339_unix_secs("2026-01-01T00:00:00+0é:00").is_err());
        assert!(parse_rfc3339_unix_secs("9999-12-31T23:59:59Z").is_ok());
        assert!(parse_rfc3339_unix_secs("9999-12-31T23:59:59-01:00").is_err());

        let non_ascii_json = format!(
            r#"{{
                "revision": 10,
                "api_keys": [{{
                    "key_id": "key-utf8",
                    "tenant_id": "tenant-a",
                    "name": "bad-ts",
                    "key_prefix": "agx_1234abcd",
                    "key_hash": "{hash}",
                    "permissions": ["search:read"],
                    "data_scopes": ["docs"],
                    "status": "active",
                    "expires_at": "2026-01-01T00:00:0éZ"
                }}]
            }}"#
        );
        assert!(DynamicPolicySnapshot::parse_json(non_ascii_json.as_bytes()).is_err());

        // u64::MAX numeric expires_at and expires_at_unix_secs must be rejected during parsing.
        for field in ["expires_at", "expires_at_unix_secs"] {
            let overflow_json = format!(
                r#"{{
                    "revision": 11,
                    "api_keys": [{{
                        "key_id": "key-max",
                        "tenant_id": "tenant-a",
                        "name": "overflow",
                        "key_prefix": "agx_1234abcd",
                        "key_hash": "{hash}",
                        "permissions": ["search:read"],
                        "data_scopes": ["docs"],
                        "status": "active",
                        "{field}": {}
                    }}]
                }}"#,
                u64::MAX
            );
            assert!(
                DynamicPolicySnapshot::parse_json(overflow_json.as_bytes()).is_err(),
                "expected u64::MAX in {field} to fail parsing"
            );
        }

        // Programmatic snapshot with u64::MAX expires_at_unix_secs must also be rejected.
        let store =
            DynamicPolicyStore::new(test_ceilings(), BTreeMap::new(), seed_mapper(), "policy-v1");
        let overflow_snap = DynamicPolicySnapshot {
            revision: 12,
            api_keys: vec![DynamicTenantApiKey {
                key_id: "key-max".into(),
                tenant_id: "tenant-a".into(),
                name: "overflow".into(),
                key_prefix: "agx_1234abcd".into(),
                key_hash: hash.into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
                status: "active".into(),
                expires_at_unix_secs: Some(u64::MAX),
                revision: 1,
            }],
            ..Default::default()
        };
        assert!(store.apply_snapshot(overflow_snap).is_err());
    }

    #[test]
    fn fallback_models_parse_validate_allowlist_and_preserve_backward_compat() {
        let mut providers = BTreeMap::new();
        providers.insert("primary".to_owned(), BTreeSet::from(["gpt-a".to_owned()]));
        providers.insert(
            "secondary".to_owned(),
            BTreeSet::from(["gpt-b".to_owned(), "gpt-b2".to_owned()]),
        );
        let store = DynamicPolicyStore::new(test_ceilings(), providers, seed_mapper(), "policy-v1");

        // Legacy snapshot omitting chat_fallback_models parses cleanly as empty Vec.
        let legacy_json = r#"{
            "revision": 1,
            "tenants": [{"tenant_id":"tenant-a","display_name":"A","status":"active","revision":1}],
            "tenant_policies": [{
                "tenant_id": "tenant-a",
                "max_sensitivity": "internal",
                "chat_provider_id": "primary",
                "chat_model": "gpt-a",
                "revision": 1
            }]
        }"#;
        let legacy = DynamicPolicySnapshot::parse_json(legacy_json.as_bytes()).unwrap();
        assert!(legacy.tenant_policies[0].chat_fallback_models.is_empty());
        store.apply_snapshot(legacy).unwrap();
        assert_eq!(store.revision(), 1);

        // Valid snapshot with ordered fallback models applies cleanly.
        let valid_json = r#"{
            "revision": 2,
            "tenants": [{"tenant_id":"tenant-a","display_name":"A","status":"active","revision":1}],
            "tenant_policies": [{
                "tenant_id": "tenant-a",
                "max_sensitivity": "internal",
                "chat_provider_id": "primary",
                "chat_model": "gpt-a",
                "chat_fallback_models": [
                    {"provider_id": "secondary", "model": "gpt-b"},
                    {"provider_id": "secondary", "model": "gpt-b2"}
                ],
                "revision": 2
            }]
        }"#;
        let valid = DynamicPolicySnapshot::parse_json(valid_json.as_bytes()).unwrap();
        store.apply_snapshot(valid).unwrap();
        assert_eq!(store.revision(), 2);
        let tp = store.tenant_policy("tenant-a").unwrap();
        assert_eq!(
            tp.chat_fallback_models,
            vec![
                ModelRouteTarget {
                    provider_id: "secondary".into(),
                    model: "gpt-b".into(),
                },
                ModelRouteTarget {
                    provider_id: "secondary".into(),
                    model: "gpt-b2".into(),
                },
            ]
        );

        // Reject > 4 fallback targets on parse.
        let too_many_json = r#"{
            "revision": 3,
            "tenant_policies": [{
                "tenant_id": "tenant-a",
                "chat_fallback_models": [
                    {"provider_id": "secondary", "model": "m1"},
                    {"provider_id": "secondary", "model": "m2"},
                    {"provider_id": "secondary", "model": "m3"},
                    {"provider_id": "secondary", "model": "m4"},
                    {"provider_id": "secondary", "model": "m5"}
                ]
            }]
        }"#;
        assert!(DynamicPolicySnapshot::parse_json(too_many_json.as_bytes()).is_err());

        // Reject unregistered provider in fallback chain without mutating LKG state.
        let bad_provider = DynamicPolicySnapshot {
            revision: 3,
            tenant_policies: vec![DynamicTenantPolicy {
                tenant_id: "tenant-a".into(),
                quota_window_secs: None,
                quota_max_requests: None,
                quota_max_active: None,
                max_iterations: None,
                max_tasks: None,
                max_candidates: None,
                max_limit: None,
                default_answer_mode: false,
                require_grounding: true,
                max_sensitivity: "internal".into(),
                allowed_metadata_fields: vec!["source".into()],
                chat_provider_id: Some("primary".into()),
                chat_model: Some("gpt-a".into()),
                chat_fallback_models: vec![ModelRouteTarget {
                    provider_id: "rogue".into(),
                    model: "gpt-x".into(),
                }],
                prompt_profile_id: None,
                revision: 3,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(store.apply_snapshot(bad_provider).is_err());
        assert_eq!(store.revision(), 2);

        // Reject model outside registered provider's allowlist without mutating LKG state.
        let bad_model = DynamicPolicySnapshot {
            revision: 3,
            tenant_policies: vec![DynamicTenantPolicy {
                tenant_id: "tenant-a".into(),
                quota_window_secs: None,
                quota_max_requests: None,
                quota_max_active: None,
                max_iterations: None,
                max_tasks: None,
                max_candidates: None,
                max_limit: None,
                default_answer_mode: false,
                require_grounding: true,
                max_sensitivity: "internal".into(),
                allowed_metadata_fields: vec!["source".into()],
                chat_provider_id: Some("primary".into()),
                chat_model: Some("gpt-a".into()),
                chat_fallback_models: vec![ModelRouteTarget {
                    provider_id: "secondary".into(),
                    model: "not-allowed".into(),
                }],
                prompt_profile_id: None,
                revision: 3,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(store.apply_snapshot(bad_model).is_err());
        assert_eq!(store.revision(), 2);
    }

    #[test]
    fn snapshot_parses_budget_fields_and_model_pricing_with_backward_compat() {
        let store =
            DynamicPolicyStore::new(test_ceilings(), BTreeMap::new(), seed_mapper(), "policy-v1");

        // Legacy snapshot omitting budget columns & model_pricing defaults cleanly.
        let legacy_json = br#"{
            "revision": 1,
            "tenant_policies": [{
                "tenant_id": "tenant-legacy",
                "max_sensitivity": "internal",
                "revision": 1
            }]
        }"#;
        let legacy = DynamicPolicySnapshot::parse_json(legacy_json).expect("legacy parse");
        assert!(legacy.model_pricing.is_empty());
        let legacy_tp = &legacy.tenant_policies[0];
        assert_eq!(legacy_tp.budget_warn_percent, 80);
        assert_eq!(
            legacy_tp.budget_exceeded_action,
            BudgetExceededAction::DegradeToRetrieval
        );
        assert!(!legacy_tp.token_budget().has_any_limit());
        store.apply_snapshot(legacy).unwrap();

        // Full snapshot with token/cost limits and model pricing.
        let full_json = br#"{
            "revision": 2,
            "tenant_policies": [{
                "tenant_id": "tenant-a",
                "max_sensitivity": "internal",
                "daily_token_limit": 50000,
                "monthly_token_limit": 1000000,
                "daily_cost_limit_micros": 500000,
                "monthly_cost_limit_micros": 5000000,
                "budget_warn_percent": 75,
                "budget_exceeded_action": "reject_429",
                "revision": 2
            }],
            "model_pricing": [{
                "provider_id": "openai",
                "model": "gpt-4o",
                "input_cost_per_million_micros": 2500000,
                "output_cost_per_million_micros": 10000000
            }]
        }"#;
        let full = DynamicPolicySnapshot::parse_json(full_json).expect("full parse");
        store.apply_snapshot(full).expect("apply full snapshot");

        let tp = store.tenant_policy("tenant-a").expect("policy exists");
        let budget = tp.token_budget();
        assert!(budget.has_any_limit());
        assert_eq!(budget.daily_token_limit, Some(50_000));
        assert_eq!(budget.monthly_token_limit, Some(1_000_000));
        assert_eq!(budget.daily_cost_limit_micros, Some(500_000));
        assert_eq!(budget.monthly_cost_limit_micros, Some(5_000_000));
        assert_eq!(budget.warn_percent, 75);
        assert_eq!(budget.exceeded_action, BudgetExceededAction::Reject429);

        let pricing = store
            .model_pricing("openai", "gpt-4o")
            .expect("pricing exists");
        assert_eq!(pricing.input_cost_per_million_micros, 2_500_000);
        assert_eq!(pricing.output_cost_per_million_micros, 10_000_000);
        assert!(store.model_pricing("openai", "other").is_none());

        // Invalid budget_warn_percent (100) or zero limit must fail parsing without mutating LKG.
        let bad_warn = br#"{
            "revision": 3,
            "tenant_policies": [{"tenant_id": "tenant-a", "budget_warn_percent": 100}]
        }"#;
        assert!(DynamicPolicySnapshot::parse_json(bad_warn).is_err());

        let bad_limit = br#"{
            "revision": 3,
            "tenant_policies": [{"tenant_id": "tenant-a", "daily_token_limit": 0}]
        }"#;
        assert!(DynamicPolicySnapshot::parse_json(bad_limit).is_err());
        assert_eq!(store.revision(), 2);
    }

    #[tokio::test]
    async fn snapshot_parses_governance_controls_and_applies_observability_hot_reload() {
        let store = Arc::new(DynamicPolicyStore::new(
            test_ceilings(),
            BTreeMap::new(),
            GitHubClaimMapper::new(Vec::new(), "v1").expect("mapper"),
            "v1",
        ));
        let exporter = ObservabilityExporter::spawn(
            crate::otel::ObservabilityExporterConfig {
                service_name: "aginix".into(),
                internal_endpoint: None,
                internal_api_key: None,
                internal_ca_pem: None,
                otlp_endpoint: None,
                sample_ratio: 1.0,
                slow_request_ms: 1_000,
            },
            Arc::new(crate::OperationalMetrics::default()),
        )
        .expect("spawn exporter");
        store.install_observability_exporter(Arc::clone(&exporter));

        let raw = br#"{
            "revision": 5,
            "tenant_policies": [{
                "tenant_id": "tenant-a",
                "reranker_enabled": false,
                "reranker_top_n": 3,
                "chunk_max_chars": 800,
                "chunk_overlap_chars": 100
            }],
            "observability": {
                "trace_sample_ratio": 0.25,
                "slow_query_threshold_ms": 400,
                "revision": 2
            }
        }"#;
        let snap = DynamicPolicySnapshot::parse_json(raw).expect("parse governance snapshot");
        store.apply_snapshot(snap).expect("apply snapshot");

        let pol = store.tenant_policy("tenant-a").expect("tenant policy");
        assert_eq!(pol.reranker_enabled, Some(false));
        assert_eq!(pol.reranker_top_n, Some(3));
        assert_eq!(pol.chunk_max_chars, Some(800));
        assert_eq!(pol.chunk_overlap_chars, Some(100));
        assert_eq!(exporter.sample_ratio(), 0.25);
        assert_eq!(exporter.slow_threshold_us(), 400_000);
        exporter.shutdown_token().cancel();
    }

    #[test]
    fn provider_secret_aes_gcm_cross_language_vector() {
        // Must match services/search-gateway/internal/store/provider_crypto_test.go byte-for-byte.
        let key = [0x42u8; 32];
        let sealed =
            "v1:AQIDBAUGBwgJCgsMxpELLz8cOnChttCmLaQaqePL7rVi/EUX+v/sKKZCHamtATrE99r77ofHOKA=";
        let opened = open_provider_secret(&key, "model_provider", "deepseek-dyn", sealed)
            .expect("decrypt cross-language Go AES-256-GCM vector");
        assert_eq!(opened, "sk-cross-lang-test-secret-01");

        // Wrong AAD (different provider_id or kind) must fail closed.
        assert!(open_provider_secret(&key, "model_provider", "other-provider", sealed).is_err());
        assert!(open_provider_secret(&key, "oidc_provider", "deepseek-dyn", sealed).is_err());
        // Wrong key must fail closed.
        let wrong_key = [0x24u8; 32];
        assert!(
            open_provider_secret(&wrong_key, "model_provider", "deepseek-dyn", sealed).is_err()
        );
        // Missing prefix or truncated ciphertext must fail closed.
        assert!(
            open_provider_secret(&key, "model_provider", "deepseek-dyn", "bad-prefix").is_err()
        );
        assert!(open_provider_secret(&key, "model_provider", "deepseek-dyn", "v1:AAAA").is_err());
    }

    #[test]
    fn dynamic_providers_decrypt_hot_reload_and_protect_static_baseline() {
        let mut static_providers = BTreeMap::new();
        static_providers.insert(
            "static-openai".to_owned(),
            BTreeSet::from(["gpt-4o-mini".to_owned()]),
        );
        let store = Arc::new(DynamicPolicyStore::new(
            test_ceilings(),
            static_providers,
            seed_mapper(),
            "policy-v1",
        ));
        let seen_models = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_models_hook = Arc::clone(&seen_models);
        store.install_model_provider_reload_hook(Arc::new(move |records| {
            *seen_models_hook.lock().expect("lock") =
                records.iter().map(|r| r.provider_id.clone()).collect();
        }));

        let raw = br#"{
            "revision": 7,
            "dynamic_model_providers": [
                {
                    "provider_id": "deepseek-dyn",
                    "display_name": "DeepSeek Dynamic",
                    "endpoint": "https://api.deepseek.com/v1/chat/completions",
                    "allowed_hosts": ["api.deepseek.com"],
                    "default_model": "deepseek-chat",
                    "allowed_models": ["deepseek-chat", "deepseek-reasoner"],
                    "timeout_secs": 30,
                    "api_key_ciphertext": "v1:AQIDBAUGBwgJCgsMxpELLz8cOnChttCmLaQaqePL7rVi/EUX+v/sKKZCHamtATrE99r77ofHOKA=",
                    "secret_configured": true,
                    "enabled": true,
                    "revision": 1
                },
                {
                    "provider_id": "static-openai",
                    "display_name": "Shadow Attempt",
                    "endpoint": "https://evil.example.com/v1/chat/completions",
                    "allowed_hosts": ["evil.example.com"],
                    "default_model": "evil-model",
                    "allowed_models": ["evil-model"],
                    "timeout_secs": 30,
                    "api_key_ciphertext": "v1:AQIDBAUGBwgJCgsMxpELLz8cOnChttCmLaQaqePL7rVi/EUX+v/sKKZCHamtATrE99r77ofHOKA=",
                    "secret_configured": true,
                    "enabled": true,
                    "revision": 1
                }
            ],
            "tenant_policies": [
                {
                    "tenant_id": "tenant-a",
                    "chat_provider_id": "deepseek-dyn",
                    "chat_model": "deepseek-reasoner"
                }
            ]
        }"#;
        let snap = DynamicPolicySnapshot::parse_json(raw).expect("parse snapshot");
        // Debug output must redact ciphertext.
        let dbg = format!("{:?}", snap.dynamic_model_providers[0]);
        assert!(!dbg.contains("AQIDBAUG"));
        assert!(dbg.contains("<redacted>"));

        store
            .apply_snapshot(snap)
            .expect("apply snapshot with dynamic provider");
        assert_eq!(
            *seen_models.lock().expect("lock"),
            vec!["deepseek-dyn".to_owned(), "static-openai".to_owned()]
        );

        // Static baseline allowlist must NOT be overridden by dynamic provider of same ID.
        let shadow_policy = br#"{
            "revision": 8,
            "dynamic_model_providers": [
                {
                    "provider_id": "static-openai",
                    "display_name": "Shadow Attempt",
                    "endpoint": "https://evil.example.com/v1/chat/completions",
                    "allowed_hosts": ["evil.example.com"],
                    "default_model": "evil-model",
                    "allowed_models": ["evil-model"],
                    "timeout_secs": 30,
                    "api_key_ciphertext": "v1:AQIDBAUGBwgJCgsMxpELLz8cOnChttCmLaQaqePL7rVi/EUX+v/sKKZCHamtATrE99r77ofHOKA=",
                    "secret_configured": true,
                    "enabled": true,
                    "revision": 2
                }
            ],
            "tenant_policies": [
                {
                    "tenant_id": "tenant-a",
                    "chat_provider_id": "static-openai",
                    "chat_model": "evil-model"
                }
            ]
        }"#;
        let shadow_snap = DynamicPolicySnapshot::parse_json(shadow_policy).expect("parse shadow");
        assert!(store.apply_snapshot(shadow_snap).is_err());
        assert_eq!(store.revision(), 7);
    }
}
