//! Per-tenant real-time token & cost budget enforcement and async PostgreSQL usage ledger batching.
//!
//! Edge adapter layer: uses atomic Redis Cluster-safe Lua scripts (`{<prefix>:tbudget:<tenant>}`)
//! to enforce daily and monthly token/cost budgets with single-shot deduplicated threshold warnings
//! and fail-closed semantics on Redis outages, plus a bounded non-blocking [`TokenUsageFlusher`]
//! posting idempotent batches to `search-gateway` (`POST /internal/v1/usage/batch`).

use std::{
    fmt,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use reqwest::Url;
use tokio::sync::mpsc;

use crate::{
    control_plane::DynamicModelPricing,
    http_clients::load_ca_certificates,
    observability::{
        redact_tenant_identifier, AsyncAuditSink, AuditDecision, AuditEvent, AuditEventKind,
        AuditOutcome, OperationalMetrics, TraceContext,
    },
    redis_quota::{RedisCommandClient, RedisCommandRequest, RedisConnectionConfig, RedisValue},
    secrets::{EnvFileSecretProvider, SecretRef},
    AdapterError, AdapterErrorKind, AginixError, BoxFuture, CancellationToken, Result,
};

/// Maximum exact integer representable in Lua 5.1 IEEE-754 double (`2^53 - 1`).
pub const MAX_LUA_SAFE_INT: u64 = (1u64 << 53) - 1;

/// Redis TTL for daily tenant token budget hash keys (48 hours).
pub const DAY_COUNTER_TTL_SECS: u64 = 48 * 3600;

/// Redis TTL for monthly tenant token budget hash keys (35 days).
pub const MONTH_COUNTER_TTL_SECS: u64 = 35 * 24 * 3600;

/// Default bounded queue capacity for [`TokenUsageFlusher`].
pub const USAGE_FLUSH_QUEUE_CAPACITY: usize = 1024;

/// Default maximum records sent per `POST /internal/v1/usage/batch` request.
pub const USAGE_FLUSH_BATCH_SIZE: usize = 64;

/// Default periodic flush interval for [`TokenUsageFlusher`].
pub const USAGE_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// Maximum wall-clock budget spent flushing remaining usage batches during graceful shutdown.
pub const USAGE_FLUSH_SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);

/// Maximum counter value persisted to Go/PostgreSQL `BIGINT` (`int64`) usage ledger records.
const MAX_PERSISTED_USAGE_INT: u64 = i64::MAX as u64;

const PRECHECK_SCRIPT: &str = r#"
local day_vals = redis.call('HMGET', KEYS[1], 'tokens', 'cost_micros')
local month_vals = redis.call('HMGET', KEYS[2], 'tokens', 'cost_micros')
local day_tokens = tonumber(day_vals[1] or '0') or 0
local day_cost = tonumber(day_vals[2] or '0') or 0
local month_tokens = tonumber(month_vals[1] or '0') or 0
local month_cost = tonumber(month_vals[2] or '0') or 0
local daily_tok_limit = tonumber(ARGV[1]) or 0
local monthly_tok_limit = tonumber(ARGV[2]) or 0
local daily_cost_limit = tonumber(ARGV[3]) or 0
local monthly_cost_limit = tonumber(ARGV[4]) or 0
local exceeded = 0
if (daily_tok_limit > 0 and day_tokens >= daily_tok_limit)
    or (monthly_tok_limit > 0 and month_tokens >= monthly_tok_limit)
    or (daily_cost_limit > 0 and day_cost >= daily_cost_limit)
    or (monthly_cost_limit > 0 and month_cost >= monthly_cost_limit) then
    exceeded = 1
end
return {exceeded, day_tokens, day_cost, month_tokens, month_cost}
"#;

const RECORD_USAGE_SCRIPT: &str = r#"
redis.replicate_commands();
local max_safe = 9007199254740991
local add_tokens = tonumber(ARGV[1]) or 0
local add_cost = tonumber(ARGV[2]) or 0
local day_tok_warn = tonumber(ARGV[3]) or 0
local month_tok_warn = tonumber(ARGV[4]) or 0
local day_cost_warn = tonumber(ARGV[5]) or 0
local month_cost_warn = tonumber(ARGV[6]) or 0
local day_ttl = tonumber(ARGV[7]) or 172800
local month_ttl = tonumber(ARGV[8]) or 3024000

local function safe_incr(key, field, delta)
    local cur = tonumber(redis.call('HGET', key, field) or '0') or 0
    if delta <= 0 then
        return cur
    end
    if cur >= max_safe then
        return max_safe
    end
    local room = max_safe - cur
    if delta >= room then
        redis.call('HSET', key, field, string.format('%.0f', max_safe))
        return max_safe
    end
    return redis.call('HINCRBY', key, field, string.format('%.0f', delta))
end

local day_tokens = safe_incr(KEYS[1], 'tokens', add_tokens)
local day_cost = safe_incr(KEYS[1], 'cost_micros', add_cost)
redis.call('EXPIRE', KEYS[1], day_ttl)

local month_tokens = safe_incr(KEYS[2], 'tokens', add_tokens)
local month_cost = safe_incr(KEYS[2], 'cost_micros', add_cost)
redis.call('EXPIRE', KEYS[2], month_ttl)

local day_warned = 0
if (day_tok_warn > 0 and day_tokens >= day_tok_warn)
    or (day_cost_warn > 0 and day_cost >= day_cost_warn) then
    if redis.call('HSETNX', KEYS[1], 'warned', '1') == 1 then
        day_warned = 1
    end
end

local month_warned = 0
if (month_tok_warn > 0 and month_tokens >= month_tok_warn)
    or (month_cost_warn > 0 and month_cost >= month_cost_warn) then
    if redis.call('HSETNX', KEYS[2], 'warned', '1') == 1 then
        month_warned = 1
    end
end

return {day_tokens, day_cost, month_tokens, month_cost, day_warned, month_warned}
"#;

/// Enforcement policy applied when a tenant reaches 100% of a configured token or cost budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BudgetExceededAction {
    /// Skip LLM synthesis and return retrieved hits with `budget_degraded = true` (HTTP `200`).
    #[default]
    DegradeToRetrieval,
    /// Reject the request immediately with HTTP `429 BudgetExceeded` without calling the LLM.
    Reject429,
}

impl BudgetExceededAction {
    /// Returns the wire representation persisted in PostgreSQL and control-plane snapshots.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DegradeToRetrieval => "degrade_to_retrieval",
            Self::Reject429 => "reject_429",
        }
    }

    /// Parses a wire string into a [`BudgetExceededAction`].
    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim() {
            "" | "degrade_to_retrieval" => Ok(Self::DegradeToRetrieval),
            "reject_429" => Ok(Self::Reject429),
            _ => Err(AginixError::InvalidRequest(
                "budget_exceeded_action must be degrade_to_retrieval or reject_429".into(),
            )),
        }
    }
}

/// Effective per-tenant token and cost budget limits synced from the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantTokenBudget {
    /// Optional daily total token limit (input + output).
    pub daily_token_limit: Option<u64>,
    /// Optional monthly total token limit (input + output).
    pub monthly_token_limit: Option<u64>,
    /// Optional daily cost limit in micro-USD.
    pub daily_cost_limit_micros: Option<u64>,
    /// Optional monthly cost limit in micro-USD.
    pub monthly_cost_limit_micros: Option<u64>,
    /// Warning threshold percentage in `1..=99` (default `80`).
    pub warn_percent: u8,
    /// Action taken once any configured limit reaches 100%.
    pub exceeded_action: BudgetExceededAction,
}

impl Default for TenantTokenBudget {
    fn default() -> Self {
        Self {
            daily_token_limit: None,
            monthly_token_limit: None,
            daily_cost_limit_micros: None,
            monthly_cost_limit_micros: None,
            warn_percent: 80,
            exceeded_action: BudgetExceededAction::DegradeToRetrieval,
        }
    }
}

impl TenantTokenBudget {
    /// Reports whether any daily or monthly token/cost limit is active for this tenant.
    pub fn has_any_limit(&self) -> bool {
        self.daily_token_limit.is_some()
            || self.monthly_token_limit.is_some()
            || self.daily_cost_limit_micros.is_some()
            || self.monthly_cost_limit_micros.is_some()
    }

    /// Validates configured limits and threshold bounds.
    pub fn validate(&self) -> Result<()> {
        for limit in [
            self.daily_token_limit,
            self.monthly_token_limit,
            self.daily_cost_limit_micros,
            self.monthly_cost_limit_micros,
        ]
        .into_iter()
        .flatten()
        {
            if limit == 0 {
                return Err(AginixError::InvalidRequest(
                    "tenant token budget limits must be >= 1 when set".into(),
                ));
            }
        }
        if !(1..=99).contains(&self.warn_percent) {
            return Err(AginixError::InvalidRequest(
                "budget_warn_percent must be in 1..=99".into(),
            ));
        }
        Ok(())
    }
}

/// Pre-synthesis enforcement decision returned by [`TokenBudgetEnforcer::precheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDecision {
    /// Within budget; proceed with LLM synthesis.
    Allow,
    /// At or over budget with `degrade_to_retrieval`; skip synthesis and return hits with `budget_degraded = true`.
    DegradeToRetrieval,
    /// At or over budget with `reject_429`; return HTTP `429 BudgetExceeded`.
    Reject429,
}

/// Result returned after atomically recording completed or estimated synthesis token usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetRecordOutcome {
    /// Updated daily total tokens for this tenant in the current UTC day.
    pub day_tokens: u64,
    /// Updated daily total cost in micro-USD for this tenant in the current UTC day.
    pub day_cost_micros: u64,
    /// Updated monthly total tokens for this tenant in the current UTC month.
    pub month_tokens: u64,
    /// Updated monthly total cost in micro-USD for this tenant in the current UTC month.
    pub month_cost_micros: u64,
    /// True when either the daily or monthly warning threshold was crossed for the first time.
    pub emitted_warning: bool,
    /// True when the daily warning threshold fired on this write.
    pub day_warning_triggered: bool,
    /// True when the monthly warning threshold fired on this write.
    pub month_warning_triggered: bool,
    /// Computed request cost in micro-USD.
    pub cost_micros: u64,
}

/// One idempotent token usage ledger record enqueued for asynchronous batch persistence.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct TokenUsageRecord {
    /// Unique request identifier used for `ON CONFLICT (request_id) DO NOTHING` idempotency.
    pub request_id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Model provider identifier.
    pub provider_id: String,
    /// Model name.
    pub model: String,
    /// Input/prompt token count.
    pub input_tokens: u64,
    /// Output/completion token count (actual or conservatively estimated on stream disconnect).
    pub output_tokens: u64,
    /// Request cost in micro-USD.
    pub cost_micros: u64,
    /// True when token counts were conservatively estimated due to stream abort without `usage`.
    pub estimated: bool,
    /// UTC usage calendar date (`YYYY-MM-DD`).
    pub usage_date: String,
}

impl TokenUsageRecord {
    fn clamped_for_persistence(mut self) -> Self {
        self.input_tokens = self.input_tokens.min(MAX_PERSISTED_USAGE_INT);
        self.output_tokens = self.output_tokens.min(MAX_PERSISTED_USAGE_INT);
        self.cost_micros = self.cost_micros.min(MAX_PERSISTED_USAGE_INT);
        self
    }
}

impl fmt::Debug for TokenUsageRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenUsageRecord")
            .field("request_id", &self.request_id)
            .field("tenant_fp", &redact_tenant_identifier(&self.tenant_id))
            .field("provider_id", &self.provider_id)
            .field("model", &self.model)
            .field("input_tokens", &self.input_tokens)
            .field("output_tokens", &self.output_tokens)
            .field("cost_micros", &self.cost_micros)
            .field("estimated", &self.estimated)
            .field("usage_date", &self.usage_date)
            .finish()
    }
}

/// Conservatively estimates output tokens from emitted UTF-8 character count (`ceil(chars / 3)`).
pub fn estimate_stream_output_tokens(emitted_chars: usize) -> u64 {
    u64::try_from(emitted_chars.div_ceil(3)).unwrap_or(u64::MAX)
}

/// Computes request cost in micro-USD using saturating `u128` arithmetic without overflow.
pub fn compute_cost_micros(
    input_tokens: u64,
    output_tokens: u64,
    pricing: Option<&DynamicModelPricing>,
) -> u64 {
    let Some(pricing) = pricing else {
        return 0;
    };
    let in_num =
        u128::from(input_tokens).saturating_mul(u128::from(pricing.input_cost_per_million_micros));
    let out_num = u128::from(output_tokens)
        .saturating_mul(u128::from(pricing.output_cost_per_million_micros));
    let total_num = in_num.saturating_add(out_num);
    let total = total_num.div_ceil(1_000_000);
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// Precomputes the exact integer warning threshold (`ceil(limit * warn_percent / 100)`) clamped for Lua 5.1.
pub fn compute_warn_threshold(limit: Option<u64>, warn_percent: u8) -> u64 {
    let Some(limit) = limit else {
        return 0;
    };
    if limit == 0 || warn_percent == 0 {
        return 0;
    }
    let safe_limit = limit.min(MAX_LUA_SAFE_INT);
    let threshold = (u128::from(safe_limit).saturating_mul(u128::from(warn_percent))).div_ceil(100);
    u64::try_from(threshold.clamp(1, u128::from(MAX_LUA_SAFE_INT))).unwrap_or(MAX_LUA_SAFE_INT)
}

/// Computes Redis Cluster-safe daily and monthly counter keys sharing the `{<prefix>:tbudget:<tenant>}` hash tag
/// together with the canonical UTC `YYYY-MM-DD` usage date.
pub fn tenant_budget_period_keys(
    key_prefix: &str,
    tenant_id: &str,
    unix_secs: u64,
) -> (String, String, String) {
    let (year, month, day) = utc_ymd_from_unix_secs(unix_secs);
    let safe_tenant = sanitize_hash_tag_tenant(tenant_id);
    let hash_tag = format!("{{{key_prefix}:tbudget:{safe_tenant}}}");
    let day_key = format!("{hash_tag}:day:{year:04}{month:02}{day:02}");
    let month_key = format!("{hash_tag}:month:{year:04}{month:02}");
    let usage_date = format!("{year:04}-{month:02}-{day:02}");
    (day_key, month_key, usage_date)
}

fn sanitize_hash_tag_tenant(tenant_id: &str) -> String {
    let mut out = String::with_capacity(tenant_id.len() * 2);
    for b in tenant_id.as_bytes() {
        use fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// Howard Hinnant's civil-from-days algorithm converting Unix seconds to UTC (year, month, day).
pub(crate) fn utc_ymd_from_unix_secs(unix_secs: u64) -> (i64, u32, u32) {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Splits a `"provider_id/model"` display string into `(provider_id, model)` with bounded defaults.
pub fn split_provider_and_model(combined: Option<&str>) -> (String, String) {
    let Some(raw) = combined.map(str::trim).filter(|s| !s.is_empty()) else {
        return ("default".to_owned(), "unknown".to_owned());
    };
    if let Some((provider, model)) = raw.split_once('/') {
        let p = provider.trim();
        let m = model.trim();
        return (
            if p.is_empty() {
                "default".to_owned()
            } else {
                p.chars().take(128).collect()
            },
            if m.is_empty() {
                "unknown".to_owned()
            } else {
                m.chars().take(128).collect()
            },
        );
    }
    ("default".to_owned(), raw.chars().take(128).collect())
}

/// Configuration for the bounded asynchronous PostgreSQL usage ledger batch flusher.
#[derive(Clone)]
pub struct TokenUsageFlusherConfig {
    /// Exact HTTPS `POST /internal/v1/usage/batch` endpoint on `search-gateway`.
    pub endpoint: String,
    /// Exact lowercase DNS hosts or IP literals permitted for egress.
    pub allowed_hosts: Vec<String>,
    /// Secret reference (`env:` or `file:`) for the control-plane bearer token.
    pub api_key_ref: String,
    /// Per-batch HTTP request timeout.
    pub timeout: Duration,
    /// Optional custom CA certificate bundle path for internal TLS verification.
    pub ca_cert_path: Option<String>,
}

impl fmt::Debug for TokenUsageFlusherConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenUsageFlusherConfig")
            .field("endpoint", &self.endpoint)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("api_key_ref", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("ca_cert_path", &self.ca_cert_path)
            .finish()
    }
}

/// Transport abstraction for posting bounded token usage batches (enables offline unit testing).
pub trait UsageBatchTransport: Send + Sync + fmt::Debug {
    /// Posts one non-empty batch of [`TokenUsageRecord`] items to the ledger endpoint.
    fn post_batch<'a>(&'a self, batch: Vec<TokenUsageRecord>) -> BoxFuture<'a, Result<()>>;
}

/// Production HTTPS transport posting usage batches to `search-gateway` with allowlist, `no_proxy()`, and rustls CA.
pub struct ReqwestUsageBatchTransport {
    client: reqwest::Client,
    endpoint: Url,
    api_key_ref: SecretRef,
    secrets: EnvFileSecretProvider,
    timeout: Duration,
}

impl fmt::Debug for ReqwestUsageBatchTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestUsageBatchTransport")
            .field("endpoint", &self.endpoint.as_str())
            .field("api_key_ref", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl ReqwestUsageBatchTransport {
    /// Builds a hardened HTTPS batch transport enforcing HTTPS, host allowlist, `no_proxy()`, and optional CA cert.
    pub fn new_production(
        config: &TokenUsageFlusherConfig,
        secrets: EnvFileSecretProvider,
    ) -> Result<Self> {
        let raw = config.endpoint.trim();
        if raw.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err(AginixError::InvalidRequest(
                "usage batch endpoint must not contain control characters".into(),
            ));
        }
        let parsed = Url::parse(raw).map_err(|_| {
            AginixError::InvalidRequest("usage batch endpoint URL is invalid".into())
        })?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(AginixError::InvalidRequest(
                "usage batch endpoint must be HTTPS without embedded credentials or fragments"
                    .into(),
            ));
        }
        let host = parsed
            .host_str()
            .map(|h| h.to_ascii_lowercase())
            .ok_or_else(|| {
                AginixError::InvalidRequest("usage batch endpoint must include a host".into())
            })?;
        if !config
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&host))
        {
            return Err(AginixError::InvalidRequest(
                "usage batch endpoint host is not in allowed_hosts".into(),
            ));
        }
        if config.timeout.is_zero() {
            return Err(AginixError::InvalidRequest(
                "usage batch timeout must be positive".into(),
            ));
        }
        let api_key_ref = SecretRef::parse(&config.api_key_ref)?;
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(Duration::from_secs(3)))
            .use_rustls_tls();
        if let Some(ca_path) = config.ca_cert_path.as_deref() {
            for cert in load_ca_certificates(ca_path)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(|_| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::InvalidRequest,
                "failed to build usage batch HTTPS client",
            ))
        })?;
        Ok(Self {
            client,
            endpoint: parsed,
            api_key_ref,
            secrets,
            timeout: config.timeout,
        })
    }
}

impl UsageBatchTransport for ReqwestUsageBatchTransport {
    fn post_batch<'a>(&'a self, batch: Vec<TokenUsageRecord>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if batch.is_empty() {
                return Ok(());
            }
            let token = self.secrets.resolve(&self.api_key_ref)?;
            #[derive(serde::Serialize)]
            struct Payload {
                records: Vec<TokenUsageRecord>,
            }
            let records = batch
                .into_iter()
                .map(TokenUsageRecord::clamped_for_persistence)
                .collect();
            let body = serde_json::to_vec(&Payload { records }).map_err(|_| {
                AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "failed to serialize usage batch payload",
                ))
            })?;
            let resp = self
                .client
                .post(self.endpoint.clone())
                .bearer_auth(token)
                .timeout(self.timeout)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body)
                .send()
                .await
                .map_err(|_| {
                    AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "usage batch upload transport failed",
                    ))
                })?;
            if !resp.status().is_success() {
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Server,
                    format!(
                        "usage batch endpoint returned HTTP {}",
                        resp.status().as_u16()
                    ),
                )));
            }
            Ok(())
        })
    }
}

/// Bounded non-blocking asynchronous flusher posting [`TokenUsageRecord`] batches to `search-gateway`.
pub struct TokenUsageFlusher {
    tx: mpsc::Sender<TokenUsageRecord>,
    metrics: Arc<OperationalMetrics>,
    shutdown: CancellationToken,
    worker: RwLock<Option<tokio::task::JoinHandle<()>>>,
}

impl fmt::Debug for TokenUsageFlusher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenUsageFlusher")
            .field("queue_capacity", &self.tx.max_capacity())
            .finish()
    }
}

impl TokenUsageFlusher {
    /// Validates transport configuration and spawns the background batch flusher task on Tokio.
    pub fn spawn_production(
        config: &TokenUsageFlusherConfig,
        secrets: EnvFileSecretProvider,
        metrics: Arc<OperationalMetrics>,
    ) -> Result<Arc<Self>> {
        let transport = Arc::new(ReqwestUsageBatchTransport::new_production(config, secrets)?);
        Ok(Self::spawn_with_transport(
            transport,
            metrics,
            USAGE_FLUSH_QUEUE_CAPACITY,
            USAGE_FLUSH_BATCH_SIZE,
            USAGE_FLUSH_INTERVAL,
        ))
    }

    /// Spawns a bounded flusher with a custom transport and batching parameters.
    pub fn spawn_with_transport(
        transport: Arc<dyn UsageBatchTransport>,
        metrics: Arc<OperationalMetrics>,
        queue_capacity: usize,
        batch_size: usize,
        flush_interval: Duration,
    ) -> Arc<Self> {
        Self::spawn_with_transport_and_shutdown_budget(
            transport,
            metrics,
            queue_capacity,
            batch_size,
            flush_interval,
            USAGE_FLUSH_SHUTDOWN_BUDGET,
        )
    }

    pub(crate) fn spawn_with_transport_and_shutdown_budget(
        transport: Arc<dyn UsageBatchTransport>,
        metrics: Arc<OperationalMetrics>,
        queue_capacity: usize,
        batch_size: usize,
        flush_interval: Duration,
        shutdown_budget: Duration,
    ) -> Arc<Self> {
        let cap = queue_capacity.max(1);
        let batch_cap = batch_size.clamp(1, 256);
        let interval = if flush_interval.is_zero() {
            USAGE_FLUSH_INTERVAL
        } else {
            flush_interval
        };
        let budget = if shutdown_budget.is_zero() {
            USAGE_FLUSH_SHUTDOWN_BUDGET
        } else {
            shutdown_budget
        };
        let (tx, rx) = mpsc::channel(cap);
        let shutdown = CancellationToken::new();
        let worker_shutdown = shutdown.clone();
        let worker_metrics = Arc::clone(&metrics);
        let handle = tokio::spawn(async move {
            run_usage_flush_loop(
                rx,
                transport,
                worker_metrics,
                batch_cap,
                interval,
                worker_shutdown,
                budget,
            )
            .await;
        });
        Arc::new(Self {
            tx,
            metrics,
            shutdown,
            worker: RwLock::new(Some(handle)),
        })
    }

    /// Attempts to enqueue one usage record without blocking. Drops with metrics on backpressure.
    pub fn try_enqueue(&self, record: TokenUsageRecord) -> bool {
        match self.tx.try_send(record.clamped_for_persistence()) {
            Ok(()) => true,
            Err(_) => {
                self.metrics.record_usage_flush_dropped(1);
                false
            }
        }
    }

    /// Returns the cancellation token that triggers graceful drain & flush on server shutdown.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Triggers shutdown and awaits bounded final flush completion.
    pub async fn shutdown_and_flush(&self) {
        self.shutdown.cancel();
        let handle = {
            let mut guard = self
                .worker
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        if let Some(handle) = handle {
            struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
            impl Drop for AbortOnDrop {
                fn drop(&mut self) {
                    if let Some(handle) = self.0.take() {
                        handle.abort();
                    }
                }
            }
            let mut guard = AbortOnDrop(Some(handle));
            if let Some(handle) = guard.0.as_mut() {
                let _ = handle.await;
            }
            guard.0 = None;
        }
    }
}

impl Drop for TokenUsageFlusher {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(handle) = self.worker.get_mut().ok().and_then(Option::take) {
            handle.abort();
        }
    }
}

async fn run_usage_flush_loop(
    mut rx: mpsc::Receiver<TokenUsageRecord>,
    transport: Arc<dyn UsageBatchTransport>,
    metrics: Arc<OperationalMetrics>,
    batch_size: usize,
    flush_interval: Duration,
    shutdown: CancellationToken,
    shutdown_budget: Duration,
) {
    let mut pending: Vec<TokenUsageRecord> = Vec::with_capacity(batch_size);
    let mut ticker = tokio::time::interval(flush_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick so records can accumulate cleanly.
    ticker.tick().await;
    let mut shutdown_deadline: Option<tokio::time::Instant> = None;
    let mut aborted = false;

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                break;
            }
            maybe = rx.recv() => {
                match maybe {
                    Some(rec) => {
                        pending.push(rec);
                        if pending.len() >= batch_size {
                            if let Some((dl, abort)) = flush_usage_batch_during_run(
                                &transport,
                                &metrics,
                                &mut pending,
                                &shutdown,
                                shutdown_budget,
                            )
                            .await
                            {
                                shutdown_deadline = Some(dl);
                                aborted = abort;
                                break;
                            }
                        }
                    }
                    None => break,
                }
            }
            _ = ticker.tick() => {
                if !pending.is_empty() {
                    if let Some((dl, abort)) = flush_usage_batch_during_run(
                        &transport,
                        &metrics,
                        &mut pending,
                        &shutdown,
                        shutdown_budget,
                    )
                    .await
                    {
                        shutdown_deadline = Some(dl);
                        aborted = abort;
                        break;
                    }
                }
            }
        }
    }

    // Bounded graceful drain of all queued records before exiting.
    // Abort immediately on transport failure or deadline expiry so an unreachable gateway
    // can never block shutdown across multiple queued batches.
    rx.close();
    let deadline =
        shutdown_deadline.unwrap_or_else(|| tokio::time::Instant::now() + shutdown_budget);
    while let Some(rec) = rx.recv().await {
        if aborted {
            metrics.record_usage_flush_dropped(1);
            continue;
        }
        pending.push(rec);
        if pending.len() >= batch_size
            && !flush_usage_batch_bounded(&transport, &metrics, &mut pending, deadline).await
        {
            aborted = true;
        }
    }
    if !pending.is_empty() {
        if aborted {
            metrics.record_usage_flush_dropped(pending.len() as u64);
            pending.clear();
        } else {
            let _ = flush_usage_batch_bounded(&transport, &metrics, &mut pending, deadline).await;
        }
    }
}

async fn flush_usage_batch_during_run(
    transport: &Arc<dyn UsageBatchTransport>,
    metrics: &Arc<OperationalMetrics>,
    pending: &mut Vec<TokenUsageRecord>,
    shutdown: &CancellationToken,
    shutdown_budget: Duration,
) -> Option<(tokio::time::Instant, bool)> {
    if pending.is_empty() {
        return None;
    }
    let batch = std::mem::take(pending);
    let count = batch.len() as u64;
    let post = transport.post_batch(batch);
    tokio::pin!(post);
    let mut deadline: Option<tokio::time::Instant> = None;

    let result = tokio::select! {
        res = &mut post => Some(res),
        _ = shutdown.cancelled() => {
            let dl = tokio::time::Instant::now() + shutdown_budget;
            deadline = Some(dl);
            tokio::time::timeout_at(dl, &mut post).await.ok()
        }
    };

    match result {
        Some(Ok(())) => deadline.map(|dl| (dl, false)),
        Some(Err(err)) => {
            metrics.record_usage_flush_dropped(count);
            tracing::warn!(
                target: "aginix::token_budget",
                dropped = count,
                error = %err,
                "failed to flush token usage batch to search-gateway"
            );
            deadline.map(|dl| (dl, true))
        }
        None => {
            metrics.record_usage_flush_dropped(count);
            tracing::warn!(
                target: "aginix::token_budget",
                dropped = count,
                "timed out flushing in-flight token usage batch during shutdown"
            );
            Some((deadline.unwrap_or_else(tokio::time::Instant::now), true))
        }
    }
}

async fn flush_usage_batch_bounded(
    transport: &Arc<dyn UsageBatchTransport>,
    metrics: &Arc<OperationalMetrics>,
    pending: &mut Vec<TokenUsageRecord>,
    deadline: tokio::time::Instant,
) -> bool {
    if pending.is_empty() {
        return true;
    }
    let count = pending.len() as u64;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        pending.clear();
        metrics.record_usage_flush_dropped(count);
        tracing::warn!(
            target: "aginix::token_budget",
            dropped = count,
            "token usage shutdown flush deadline expired before sending batch"
        );
        return false;
    }
    let batch = std::mem::take(pending);
    match tokio::time::timeout(remaining, transport.post_batch(batch)).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            metrics.record_usage_flush_dropped(count);
            tracing::warn!(
                target: "aginix::token_budget",
                dropped = count,
                error = %err,
                "failed to flush token usage batch during shutdown; aborting remaining shutdown flushes"
            );
            false
        }
        Err(_) => {
            metrics.record_usage_flush_dropped(count);
            tracing::warn!(
                target: "aginix::token_budget",
                dropped = count,
                "timed out flushing token usage batch during shutdown; aborting remaining shutdown flushes"
            );
            false
        }
    }
}

/// Real-time Redis Lua per-tenant token/cost budget enforcer with deduplicated warning emission
/// and non-blocking usage ledger batching.
pub struct TokenBudgetEnforcer {
    client: Arc<dyn RedisCommandClient>,
    connection: RedisConnectionConfig,
    key_prefix: String,
    metrics: Arc<OperationalMetrics>,
    flusher: RwLock<Option<Arc<TokenUsageFlusher>>>,
    audit_sink: RwLock<Option<Arc<dyn AsyncAuditSink>>>,
}

impl fmt::Debug for TokenBudgetEnforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenBudgetEnforcer")
            .field("connection", &self.connection)
            .field("key_prefix", &self.key_prefix)
            .field("client", &"<redacted>")
            .finish()
    }
}

/// Input parameters for recording completed or estimated synthesis token usage.
#[derive(Clone, Copy)]
pub struct RecordTokenUsage<'a> {
    /// Owning tenant identifier.
    pub tenant_id: &'a str,
    /// Unique request identifier (used for ledger idempotency and audit correlation).
    pub request_id: &'a str,
    /// Distributed trace identifier for redacted warning audit events.
    pub trace_id: &'a str,
    /// Optional policy version attached to warning audit events.
    pub policy_version: Option<&'a str>,
    /// Synthesis provider identifier.
    pub provider_id: &'a str,
    /// Synthesis model name.
    pub model: &'a str,
    /// Input/prompt token count.
    pub input_tokens: u64,
    /// Output/completion token count.
    pub output_tokens: u64,
    /// Precomputed request cost in micro-USD.
    pub cost_micros: u64,
    /// True when output tokens were conservatively estimated on stream disconnect.
    pub estimated: bool,
}

impl fmt::Debug for RecordTokenUsage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordTokenUsage")
            .field("tenant_fp", &redact_tenant_identifier(self.tenant_id))
            .field("request_id", &self.request_id)
            .field("trace_id", &self.trace_id)
            .field("provider_id", &self.provider_id)
            .field("model", &self.model)
            .field("input_tokens", &self.input_tokens)
            .field("output_tokens", &self.output_tokens)
            .field("cost_micros", &self.cost_micros)
            .field("estimated", &self.estimated)
            .finish()
    }
}

impl TokenBudgetEnforcer {
    /// Creates a new token budget enforcer sharing an existing validated Redis client.
    pub fn new(
        client: Arc<dyn RedisCommandClient>,
        connection: RedisConnectionConfig,
        key_prefix: impl Into<String>,
        metrics: Arc<OperationalMetrics>,
    ) -> Result<Self> {
        connection.validate()?;
        let key_prefix = key_prefix.into();
        if key_prefix.trim().is_empty()
            || key_prefix.len() > 128
            || !key_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
        {
            return Err(AginixError::InvalidRequest(
                "token budget Redis key prefix is invalid".into(),
            ));
        }
        Ok(Self {
            client,
            connection,
            key_prefix,
            metrics,
            flusher: RwLock::new(None),
            audit_sink: RwLock::new(None),
        })
    }

    /// Attaches a bounded asynchronous [`TokenUsageFlusher`] for PostgreSQL ledger persistence.
    pub fn install_flusher(&self, flusher: Arc<TokenUsageFlusher>) {
        let mut guard = self
            .flusher
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(flusher);
    }

    /// Attaches an asynchronous [`AsyncAuditSink`] for single-shot budget threshold warnings.
    pub fn install_audit_sink(&self, sink: Arc<dyn AsyncAuditSink>) {
        let mut guard = self
            .audit_sink
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(sink);
    }

    /// Executes a millisecond-scale Redis Lua precheck before invoking LLM synthesis.
    ///
    /// Returns `Ok(BudgetDecision::Allow)` immediately when no limit is configured.
    /// Fails closed (`Err(AdapterFailure)`) when a limit is configured and Redis is unavailable.
    pub async fn precheck(
        &self,
        tenant_id: &str,
        policy: &TenantTokenBudget,
    ) -> Result<BudgetDecision> {
        if tenant_id.trim().is_empty() {
            return Err(AginixError::InvalidRequest(
                "tenant_id must not be empty for token budget precheck".into(),
            ));
        }
        policy.validate()?;
        if !policy.has_any_limit() {
            return Ok(BudgetDecision::Allow);
        }
        let (day_key, month_key, _) =
            tenant_budget_period_keys(&self.key_prefix, tenant_id, current_unix_secs());
        let daily_tok = policy.daily_token_limit.unwrap_or(0).min(MAX_LUA_SAFE_INT);
        let monthly_tok = policy
            .monthly_token_limit
            .unwrap_or(0)
            .min(MAX_LUA_SAFE_INT);
        let daily_cost = policy
            .daily_cost_limit_micros
            .unwrap_or(0)
            .min(MAX_LUA_SAFE_INT);
        let monthly_cost = policy
            .monthly_cost_limit_micros
            .unwrap_or(0)
            .min(MAX_LUA_SAFE_INT);

        let cmd = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                PRECHECK_SCRIPT.into(),
                "2".into(),
                day_key,
                month_key,
                daily_tok.to_string(),
                monthly_tok.to_string(),
                daily_cost.to_string(),
                monthly_cost.to_string(),
            ],
            timeout: self.connection.timeout,
        };
        let resp = self.client.execute(&cmd).await.map_err(|_| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Transport,
                "token budget Redis precheck unavailable",
            ))
        })?;
        let exceeded = parse_precheck_exceeded(resp)?;
        if exceeded {
            Ok(match policy.exceeded_action {
                BudgetExceededAction::DegradeToRetrieval => BudgetDecision::DegradeToRetrieval,
                BudgetExceededAction::Reject429 => BudgetDecision::Reject429,
            })
        } else {
            Ok(BudgetDecision::Allow)
        }
    }

    /// Atomically updates Redis daily/monthly counters, emits deduplicated threshold warnings
    /// (metric + single redacted audit event), and enqueues an idempotent ledger batch entry.
    pub async fn record_usage(
        &self,
        usage: RecordTokenUsage<'_>,
        policy: &TenantTokenBudget,
    ) -> Result<BudgetRecordOutcome> {
        if usage.tenant_id.trim().is_empty() || usage.request_id.trim().is_empty() {
            return Err(AginixError::InvalidRequest(
                "tenant_id and request_id are required for token usage recording".into(),
            ));
        }
        policy.validate()?;
        let unix_secs = current_unix_secs();
        let (day_key, month_key, usage_date) =
            tenant_budget_period_keys(&self.key_prefix, usage.tenant_id, unix_secs);

        // Enqueue for durable PostgreSQL ledger persistence without blocking online search.
        let flusher = self
            .flusher
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(flusher) = flusher {
            let _ = flusher.try_enqueue(TokenUsageRecord {
                request_id: usage.request_id.to_owned(),
                tenant_id: usage.tenant_id.to_owned(),
                provider_id: usage.provider_id.to_owned(),
                model: usage.model.to_owned(),
                input_tokens: usage.input_tokens.min(MAX_PERSISTED_USAGE_INT),
                output_tokens: usage.output_tokens.min(MAX_PERSISTED_USAGE_INT),
                cost_micros: usage.cost_micros.min(MAX_PERSISTED_USAGE_INT),
                estimated: usage.estimated,
                usage_date,
            });
        }

        let add_tokens = usage
            .input_tokens
            .saturating_add(usage.output_tokens)
            .min(MAX_LUA_SAFE_INT);
        let add_cost = usage.cost_micros.min(MAX_LUA_SAFE_INT);
        let day_tok_warn = compute_warn_threshold(policy.daily_token_limit, policy.warn_percent);
        let month_tok_warn =
            compute_warn_threshold(policy.monthly_token_limit, policy.warn_percent);
        let day_cost_warn =
            compute_warn_threshold(policy.daily_cost_limit_micros, policy.warn_percent);
        let month_cost_warn =
            compute_warn_threshold(policy.monthly_cost_limit_micros, policy.warn_percent);

        let cmd = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                RECORD_USAGE_SCRIPT.into(),
                "2".into(),
                day_key,
                month_key,
                add_tokens.to_string(),
                add_cost.to_string(),
                day_tok_warn.to_string(),
                month_tok_warn.to_string(),
                day_cost_warn.to_string(),
                month_cost_warn.to_string(),
                DAY_COUNTER_TTL_SECS.to_string(),
                MONTH_COUNTER_TTL_SECS.to_string(),
            ],
            timeout: self.connection.timeout,
        };
        let resp = self.client.execute(&cmd).await.map_err(|_| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Transport,
                "token budget Redis usage update failed",
            ))
        })?;
        let outcome = parse_record_outcome(resp, usage.cost_micros)?;

        if outcome.emitted_warning {
            self.metrics.record_token_budget_warning();
            self.emit_warning_audit(&usage, &outcome).await;
        }
        Ok(outcome)
    }

    async fn emit_warning_audit(
        &self,
        usage: &RecordTokenUsage<'_>,
        outcome: &BudgetRecordOutcome,
    ) {
        let audit_sink = self
            .audit_sink
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(sink) = audit_sink else {
            return;
        };
        let trace_ctx = TraceContext::new(usage.request_id, usage.trace_id)
            .unwrap_or_else(|_| TraceContext::local());
        let reason = match (
            outcome.day_warning_triggered,
            outcome.month_warning_triggered,
        ) {
            (true, true) => "daily_and_monthly_budget_warn_threshold_reached",
            (true, false) => "daily_budget_warn_threshold_reached",
            (false, true) => "monthly_budget_warn_threshold_reached",
            (false, false) => return,
        };
        let event = AuditEvent::tool_decision(
            &trace_ctx,
            AuditDecision {
                kind: AuditEventKind::Authorization,
                outcome: AuditOutcome::Allowed,
                subject_id: None,
                tenant_id: Some(usage.tenant_id),
                policy_version: usage.policy_version,
                operation: "token_budget.warning",
                reason,
                related_event_id: None,
            },
        );
        if sink.record(event).await.is_err() {
            self.metrics.observe_audit_failure();
        }
    }
}

fn parse_precheck_exceeded(value: RedisValue) -> Result<bool> {
    match value {
        RedisValue::Integer(v) => Ok(v != 0),
        RedisValue::Array(items) if !items.is_empty() => match items[0] {
            RedisValue::Integer(v) => Ok(v != 0),
            _ => Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Protocol,
                "token budget precheck returned malformed status",
            ))),
        },
        _ => Err(AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Protocol,
            "token budget precheck returned unexpected Redis response",
        ))),
    }
}

fn parse_non_neg_i64(val: &RedisValue) -> Result<u64> {
    match val {
        RedisValue::Integer(v) if *v >= 0 => Ok(*v as u64),
        _ => Err(AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Protocol,
            "token budget Redis script returned non-integer counter",
        ))),
    }
}

fn parse_record_outcome(value: RedisValue, cost_micros: u64) -> Result<BudgetRecordOutcome> {
    let RedisValue::Array(items) = value else {
        return Err(AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Protocol,
            "token budget record script returned unexpected Redis response",
        )));
    };
    if items.len() < 6 {
        return Err(AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Protocol,
            "token budget record script returned incomplete array",
        )));
    }
    let day_tokens = parse_non_neg_i64(&items[0])?;
    let day_cost_micros = parse_non_neg_i64(&items[1])?;
    let month_tokens = parse_non_neg_i64(&items[2])?;
    let month_cost_micros = parse_non_neg_i64(&items[3])?;
    let day_warning_triggered = parse_non_neg_i64(&items[4])? != 0;
    let month_warning_triggered = parse_non_neg_i64(&items[5])? != 0;
    Ok(BudgetRecordOutcome {
        day_tokens,
        day_cost_micros,
        month_tokens,
        month_cost_micros,
        emitted_warning: day_warning_triggered || month_warning_triggered,
        day_warning_triggered,
        month_warning_triggered,
        cost_micros,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::observability::{BufferedAuditSink, SyncAuditSinkAdapter};
    use std::collections::BTreeMap;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    };

    #[derive(Debug, Default)]
    struct HashBucket {
        tokens: u64,
        cost_micros: u64,
        warned: bool,
        ttl_secs: u64,
    }

    /// In-memory Redis script emulator verifying Redis Cluster hash tags, TTLs, and exact Lua semantics.
    #[derive(Debug, Default)]
    pub(crate) struct FakeRedisBudgetClient {
        hashes: Mutex<BTreeMap<String, HashBucket>>,
        fail_all: AtomicBool,
        recorded_keys: Mutex<Vec<(String, String)>>,
    }

    impl FakeRedisBudgetClient {
        pub(crate) fn set_unavailable(&self, unavailable: bool) {
            self.fail_all.store(unavailable, Ordering::SeqCst);
        }

        fn extract_hash_tag(key: &str) -> Option<&str> {
            let start = key.find('{')?;
            let rest = &key[start + 1..];
            let end = rest.find('}')?;
            if end == 0 {
                None
            } else {
                Some(&rest[..end])
            }
        }

        pub(crate) fn day_tokens_for_tenant(&self, key_prefix: &str, tenant_id: &str) -> u64 {
            let (day_key_sample, _, _) = tenant_budget_period_keys(key_prefix, tenant_id, 0);
            let tag = Self::extract_hash_tag(&day_key_sample).unwrap_or("");
            let prefix = format!("{{{tag}}}");
            let guard = self.hashes.lock().unwrap();
            guard
                .iter()
                .find(|(k, _)| k.starts_with(&prefix) && k.contains(":day:"))
                .map(|(_, v)| v.tokens)
                .unwrap_or(0)
        }

        pub(crate) fn recorded_call_count(&self) -> usize {
            self.recorded_keys.lock().unwrap().len()
        }
    }

    impl RedisCommandClient for FakeRedisBudgetClient {
        fn execute<'a>(
            &'a self,
            request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, Result<RedisValue>> {
            Box::pin(async move {
                if self.fail_all.load(Ordering::SeqCst) {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "simulated redis outage",
                    )));
                }
                assert_eq!(request.command, "EVAL");
                let script = request.args.first().map(String::as_str).unwrap_or("");
                let num_keys: usize = request.args[1].parse().unwrap();
                assert_eq!(num_keys, 2);
                let day_key = request.args[2].clone();
                let month_key = request.args[3].clone();

                // Enforce Redis Cluster same-slot hash tag invariant!
                let tag1 = Self::extract_hash_tag(&day_key).expect("day key must have hash tag");
                let tag2 =
                    Self::extract_hash_tag(&month_key).expect("month key must have hash tag");
                assert_eq!(
                    tag1, tag2,
                    "day and month keys must share identical Redis Cluster hash tag"
                );
                self.recorded_keys
                    .lock()
                    .unwrap()
                    .push((day_key.clone(), month_key.clone()));

                let mut guard = self.hashes.lock().unwrap();
                if script == PRECHECK_SCRIPT {
                    let daily_tok_limit: u64 = request.args[4].parse().unwrap();
                    let monthly_tok_limit: u64 = request.args[5].parse().unwrap();
                    let daily_cost_limit: u64 = request.args[6].parse().unwrap();
                    let monthly_cost_limit: u64 = request.args[7].parse().unwrap();
                    let day = guard.get(&day_key);
                    let month = guard.get(&month_key);
                    let day_tok = day.map_or(0, |b| b.tokens);
                    let day_cost = day.map_or(0, |b| b.cost_micros);
                    let month_tok = month.map_or(0, |b| b.tokens);
                    let month_cost = month.map_or(0, |b| b.cost_micros);
                    let exceeded = (daily_tok_limit > 0 && day_tok >= daily_tok_limit)
                        || (monthly_tok_limit > 0 && month_tok >= monthly_tok_limit)
                        || (daily_cost_limit > 0 && day_cost >= daily_cost_limit)
                        || (monthly_cost_limit > 0 && month_cost >= monthly_cost_limit);
                    return Ok(RedisValue::Array(vec![
                        RedisValue::Integer(i64::from(exceeded)),
                        RedisValue::Integer(day_tok as i64),
                        RedisValue::Integer(day_cost as i64),
                        RedisValue::Integer(month_tok as i64),
                        RedisValue::Integer(month_cost as i64),
                    ]));
                }
                if script == RECORD_USAGE_SCRIPT {
                    assert!(
                        script
                            .trim_start()
                            .starts_with("redis.replicate_commands();"),
                        "write Lua script must call redis.replicate_commands()"
                    );
                    let add_tokens: u64 = request.args[4].parse().unwrap();
                    let add_cost: u64 = request.args[5].parse().unwrap();
                    let day_tok_warn: u64 = request.args[6].parse().unwrap();
                    let month_tok_warn: u64 = request.args[7].parse().unwrap();
                    let day_cost_warn: u64 = request.args[8].parse().unwrap();
                    let month_cost_warn: u64 = request.args[9].parse().unwrap();
                    let day_ttl: u64 = request.args[10].parse().unwrap();
                    let month_ttl: u64 = request.args[11].parse().unwrap();

                    let day = guard.entry(day_key).or_default();
                    day.tokens = day.tokens.saturating_add(add_tokens).min(MAX_LUA_SAFE_INT);
                    day.cost_micros = day
                        .cost_micros
                        .saturating_add(add_cost)
                        .min(MAX_LUA_SAFE_INT);
                    day.ttl_secs = day_ttl;
                    let day_should_warn = (day_tok_warn > 0 && day.tokens >= day_tok_warn)
                        || (day_cost_warn > 0 && day.cost_micros >= day_cost_warn);
                    let day_warned = if day_should_warn && !day.warned {
                        day.warned = true;
                        1
                    } else {
                        0
                    };
                    let day_tok_out = day.tokens;
                    let day_cost_out = day.cost_micros;

                    let month = guard.entry(month_key).or_default();
                    month.tokens = month
                        .tokens
                        .saturating_add(add_tokens)
                        .min(MAX_LUA_SAFE_INT);
                    month.cost_micros = month
                        .cost_micros
                        .saturating_add(add_cost)
                        .min(MAX_LUA_SAFE_INT);
                    month.ttl_secs = month_ttl;
                    let month_should_warn = (month_tok_warn > 0 && month.tokens >= month_tok_warn)
                        || (month_cost_warn > 0 && month.cost_micros >= month_cost_warn);
                    let month_warned = if month_should_warn && !month.warned {
                        month.warned = true;
                        1
                    } else {
                        0
                    };
                    let month_tok_out = month.tokens;
                    let month_cost_out = month.cost_micros;

                    return Ok(RedisValue::Array(vec![
                        RedisValue::Integer(day_tok_out as i64),
                        RedisValue::Integer(day_cost_out as i64),
                        RedisValue::Integer(month_tok_out as i64),
                        RedisValue::Integer(month_cost_out as i64),
                        RedisValue::Integer(day_warned),
                        RedisValue::Integer(month_warned),
                    ]));
                }
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "unknown lua script",
                )))
            })
        }

        fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            Box::pin(async move { !self.fail_all.load(Ordering::SeqCst) })
        }
    }

    #[derive(Debug, Default)]
    struct MockUsageTransport {
        batches: Mutex<Vec<Vec<TokenUsageRecord>>>,
        fail: AtomicBool,
        attempts: AtomicUsize,
    }

    impl UsageBatchTransport for MockUsageTransport {
        fn post_batch<'a>(&'a self, batch: Vec<TokenUsageRecord>) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                if self.fail.load(Ordering::SeqCst) {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "simulated upload failure",
                    )));
                }
                self.batches.lock().unwrap().push(batch);
                Ok(())
            })
        }
    }

    pub(crate) fn build_fake_enforcer(
        metrics: Arc<OperationalMetrics>,
    ) -> (Arc<TokenBudgetEnforcer>, Arc<FakeRedisBudgetClient>) {
        let client = Arc::new(FakeRedisBudgetClient::default());
        let conn = RedisConnectionConfig::standalone("rediss://redis.internal:6379");
        let enforcer = Arc::new(
            TokenBudgetEnforcer::new(
                Arc::clone(&client) as Arc<dyn RedisCommandClient>,
                conn,
                "aginix",
                metrics,
            )
            .expect("valid enforcer"),
        );
        (enforcer, client)
    }

    #[tokio::test]
    async fn token_budget_warns_once_at_threshold_and_degrades_or_rejects_at_limit() {
        let metrics = Arc::new(OperationalMetrics::default());
        let (enforcer, _client) = build_fake_enforcer(Arc::clone(&metrics));
        let buffered_audit = Arc::new(BufferedAuditSink::new(16).expect("audit buffer"));
        enforcer.install_audit_sink(Arc::new(SyncAuditSinkAdapter::new(
            Arc::clone(&buffered_audit) as Arc<dyn crate::AuditSink>,
        )));

        let policy = TenantTokenBudget {
            daily_token_limit: Some(1_000),
            monthly_token_limit: None,
            daily_cost_limit_micros: None,
            monthly_cost_limit_micros: None,
            warn_percent: 80,
            exceeded_action: BudgetExceededAction::DegradeToRetrieval,
        };

        assert_eq!(
            enforcer.precheck("tenant-a", &policy).await.unwrap(),
            BudgetDecision::Allow
        );

        // 79% (790/1000) must NOT warn.
        let out79 = enforcer
            .record_usage(
                RecordTokenUsage {
                    tenant_id: "tenant-a",
                    request_id: "req-79",
                    trace_id: "0123456789abcdef0123456789abcdef",
                    policy_version: Some("v1"),
                    provider_id: "openai",
                    model: "gpt-4o",
                    input_tokens: 500,
                    output_tokens: 290,
                    cost_micros: 0,
                    estimated: false,
                },
                &policy,
            )
            .await
            .unwrap();
        assert!(!out79.emitted_warning);
        assert_eq!(metrics.snapshot().token_budget_warnings, 0);

        // Crossing 80% (800/1000) warns ONCE and writes ONE redacted audit event.
        let out80 = enforcer
            .record_usage(
                RecordTokenUsage {
                    tenant_id: "tenant-a",
                    request_id: "req-80",
                    trace_id: "0123456789abcdef0123456789abcdef",
                    policy_version: Some("v1"),
                    provider_id: "openai",
                    model: "gpt-4o",
                    input_tokens: 10,
                    output_tokens: 0,
                    cost_micros: 0,
                    estimated: false,
                },
                &policy,
            )
            .await
            .unwrap();
        assert!(out80.emitted_warning);
        assert!(out80.day_warning_triggered);
        assert_eq!(metrics.snapshot().token_budget_warnings, 1);

        // Subsequent requests above 80% (900/1000) must NOT duplicate warning or spam audit.
        let out90 = enforcer
            .record_usage(
                RecordTokenUsage {
                    tenant_id: "tenant-a",
                    request_id: "req-90",
                    trace_id: "0123456789abcdef0123456789abcdef",
                    policy_version: Some("v1"),
                    provider_id: "openai",
                    model: "gpt-4o",
                    input_tokens: 60,
                    output_tokens: 40,
                    cost_micros: 0,
                    estimated: false,
                },
                &policy,
            )
            .await
            .unwrap();
        assert!(!out90.emitted_warning);
        assert_eq!(metrics.snapshot().token_budget_warnings, 1);
        let events = buffered_audit.drain(16);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation(), "token_budget.warning");
        assert!(!format!("{:?}", events[0]).contains("tenant-a"));

        // Reaching 100% (1000/1000): degrade_to_retrieval -> DegradeToRetrieval; reject_429 -> Reject429.
        enforcer
            .record_usage(
                RecordTokenUsage {
                    tenant_id: "tenant-a",
                    request_id: "req-100",
                    trace_id: "0123456789abcdef0123456789abcdef",
                    policy_version: Some("v1"),
                    provider_id: "openai",
                    model: "gpt-4o",
                    input_tokens: 50,
                    output_tokens: 50,
                    cost_micros: 0,
                    estimated: false,
                },
                &policy,
            )
            .await
            .unwrap();
        assert_eq!(
            enforcer.precheck("tenant-a", &policy).await.unwrap(),
            BudgetDecision::DegradeToRetrieval
        );

        let reject_policy = TenantTokenBudget {
            exceeded_action: BudgetExceededAction::Reject429,
            ..policy
        };
        assert_eq!(
            enforcer.precheck("tenant-a", &reject_policy).await.unwrap(),
            BudgetDecision::Reject429
        );
    }

    #[tokio::test]
    async fn token_budget_redis_outage_fails_closed_when_limit_configured() {
        let metrics = Arc::new(OperationalMetrics::default());
        let (enforcer, client) = build_fake_enforcer(metrics);
        client.set_unavailable(true);

        let limited = TenantTokenBudget {
            daily_token_limit: Some(1_000),
            ..Default::default()
        };
        assert!(
            enforcer.precheck("tenant-a", &limited).await.is_err(),
            "precheck must fail closed when Redis is unavailable and tenant has budget limits"
        );

        // Unlimited tenant does not require Redis precheck.
        let unlimited = TenantTokenBudget::default();
        assert_eq!(
            enforcer.precheck("tenant-a", &unlimited).await.unwrap(),
            BudgetDecision::Allow
        );
    }

    #[test]
    fn period_keys_share_redis_cluster_hash_tag_and_math_helpers_are_safe() {
        let (day, month, date) = tenant_budget_period_keys("aginix", "tenant-a", 1_798_416_000);
        assert_eq!(date, "2026-12-28");
        let expected_hex = "74656e616e742d61";
        assert_eq!(
            day,
            format!("{{aginix:tbudget:{expected_hex}}}:day:20261228")
        );
        assert_eq!(
            month,
            format!("{{aginix:tbudget:{expected_hex}}}:month:202612")
        );

        // Tenant ID containing braces is unconditionally hex-encoded without prefix collisions.
        let (b_day, b_month, _) =
            tenant_budget_period_keys("aginix", "bad}tenant{1", 1_798_416_000);
        let (hex_literal_day, _, _) =
            tenant_budget_period_keys("aginix", "hex_6261647d74656e616e747b31", 1_798_416_000);
        assert_ne!(b_day, hex_literal_day);
        assert_eq!(
            FakeRedisBudgetClient::extract_hash_tag(&b_day),
            FakeRedisBudgetClient::extract_hash_tag(&b_month)
        );
        assert!(
            RECORD_USAGE_SCRIPT.contains("string.format('%.0f', delta)"),
            "RECORD_USAGE_SCRIPT must format HINCRBY delta with %.0f to avoid Lua 5.1 scientific notation"
        );

        // Conservative stream disconnect token estimation: ceil(chars / 3).
        assert_eq!(estimate_stream_output_tokens(0), 0);
        assert_eq!(estimate_stream_output_tokens(1), 1);
        assert_eq!(estimate_stream_output_tokens(3), 1);
        assert_eq!(estimate_stream_output_tokens(4), 2);
        assert_eq!(estimate_stream_output_tokens(10), 4);

        // Saturating u128 cost math prevents overflow.
        let pricing = DynamicModelPricing {
            provider_id: "openai".into(),
            model: "gpt-4o".into(),
            input_cost_per_million_micros: 2_500_000,
            output_cost_per_million_micros: 10_000_000,
        };
        assert_eq!(
            compute_cost_micros(1_000_000, 500_000, Some(&pricing)),
            7_500_000
        );
        assert_eq!(compute_cost_micros(100, 200, None), 0);
        assert_eq!(
            compute_cost_micros(u64::MAX, u64::MAX, Some(&pricing)),
            u64::MAX
        );

        // TokenUsageRecord Debug redacts raw tenant_id.
        let rec = TokenUsageRecord {
            request_id: "req-1".into(),
            tenant_id: "secret-tenant-name".into(),
            provider_id: "openai".into(),
            model: "gpt-4o".into(),
            input_tokens: 10,
            output_tokens: 20,
            cost_micros: 30,
            estimated: false,
            usage_date: "2026-12-28".into(),
        };
        assert!(!format!("{rec:?}").contains("secret-tenant-name"));
    }

    #[tokio::test]
    async fn usage_flusher_batches_drops_on_backpressure_and_flushes_on_shutdown() {
        let metrics = Arc::new(OperationalMetrics::default());
        let transport = Arc::new(MockUsageTransport::default());
        let flusher = TokenUsageFlusher::spawn_with_transport(
            Arc::clone(&transport) as Arc<dyn UsageBatchTransport>,
            Arc::clone(&metrics),
            4,
            2,
            Duration::from_secs(60),
        );
        for i in 0..3 {
            assert!(flusher.try_enqueue(TokenUsageRecord {
                request_id: format!("req-{i}"),
                tenant_id: "tenant-a".into(),
                provider_id: "openai".into(),
                model: "gpt-4o".into(),
                input_tokens: 10,
                output_tokens: 5,
                cost_micros: 100,
                estimated: false,
                usage_date: "2026-12-28".into(),
            }));
        }
        flusher.shutdown_and_flush().await;
        let batches = transport.batches.lock().unwrap();
        let total: usize = batches.iter().map(Vec::len).sum();
        assert_eq!(total, 3, "shutdown must drain and flush all queued records");
        assert_eq!(metrics.snapshot().usage_flush_dropped, 0);

        // Verify enqueue after shutdown increments aginix_usage_flush_dropped_total without blocking.
        assert!(!flusher.try_enqueue(TokenUsageRecord {
            request_id: "req-after-close".into(),
            tenant_id: "tenant-a".into(),
            provider_id: "openai".into(),
            model: "gpt-4o".into(),
            input_tokens: 1,
            output_tokens: 1,
            cost_micros: 0,
            estimated: false,
            usage_date: "2026-12-28".into(),
        }));
        assert_eq!(metrics.snapshot().usage_flush_dropped, 1);
    }

    #[test]
    fn production_usage_transport_rejects_http_and_unallowlisted_hosts() {
        let secrets = EnvFileSecretProvider::default();
        let bad_http = TokenUsageFlusherConfig {
            endpoint: "http://search-gateway:8443/internal/v1/usage/batch".into(),
            allowed_hosts: vec!["search-gateway".into()],
            api_key_ref: "env:CP_KEY".into(),
            timeout: Duration::from_secs(3),
            ca_cert_path: None,
        };
        assert!(ReqwestUsageBatchTransport::new_production(&bad_http, secrets.clone()).is_err());

        let bad_host = TokenUsageFlusherConfig {
            endpoint: "https://evil.example/internal/v1/usage/batch".into(),
            allowed_hosts: vec!["search-gateway".into()],
            api_key_ref: "env:CP_KEY".into(),
            timeout: Duration::from_secs(3),
            ca_cert_path: None,
        };
        assert!(ReqwestUsageBatchTransport::new_production(&bad_host, secrets.clone()).is_err());

        let valid = TokenUsageFlusherConfig {
            endpoint: "https://search-gateway:8443/internal/v1/usage/batch".into(),
            allowed_hosts: vec!["search-gateway".into()],
            api_key_ref: "env:CP_KEY".into(),
            timeout: Duration::from_secs(3),
            ca_cert_path: None,
        };
        assert!(ReqwestUsageBatchTransport::new_production(&valid, secrets).is_ok());
    }

    fn sample_record(id: &str) -> TokenUsageRecord {
        TokenUsageRecord {
            request_id: id.into(),
            tenant_id: "tenant-a".into(),
            provider_id: "openai".into(),
            model: "gpt-4o".into(),
            input_tokens: 10,
            output_tokens: 5,
            cost_micros: 100,
            estimated: false,
            usage_date: "2026-12-28".into(),
        }
    }

    #[tokio::test]
    async fn usage_flusher_handles_transport_failure_backpressure_and_aborts_shutdown_drain() {
        // 1. Transport failure during shutdown must abort remaining batches immediately and count all drops.
        let metrics = Arc::new(OperationalMetrics::default());
        let transport = Arc::new(MockUsageTransport::default());
        transport.fail.store(true, Ordering::SeqCst);
        let flusher = TokenUsageFlusher::spawn_with_transport(
            Arc::clone(&transport) as Arc<dyn UsageBatchTransport>,
            Arc::clone(&metrics),
            16,
            2,
            Duration::from_secs(60),
        );
        for i in 0..5 {
            assert!(flusher.try_enqueue(sample_record(&format!("req-fail-{i}"))));
        }
        flusher.shutdown_and_flush().await;
        assert!(
            transport.attempts.load(Ordering::SeqCst) <= 2,
            "shutdown drain must abort remaining batches immediately after transport failure"
        );
        assert_eq!(
            metrics.snapshot().usage_flush_dropped,
            5,
            "all 5 records must be recorded in aginix_usage_flush_dropped_total"
        );

        // 2. Queue-full backpressure drops records non-blockingly and increments usage_flush_dropped,
        //    and bounded shutdown deadline aborts promptly when transport hangs.
        #[derive(Debug)]
        struct HangingTransport {
            started: tokio::sync::Notify,
            attempts: AtomicUsize,
        }
        impl UsageBatchTransport for HangingTransport {
            fn post_batch<'a>(
                &'a self,
                _batch: Vec<TokenUsageRecord>,
            ) -> BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    self.attempts.fetch_add(1, Ordering::SeqCst);
                    self.started.notify_waiters();
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(())
                })
            }
        }
        let bp_metrics = Arc::new(OperationalMetrics::default());
        let hanging = Arc::new(HangingTransport {
            started: tokio::sync::Notify::new(),
            attempts: AtomicUsize::new(0),
        });
        let started_wait = hanging.started.notified();
        let bp_flusher = TokenUsageFlusher::spawn_with_transport_and_shutdown_budget(
            Arc::clone(&hanging) as Arc<dyn UsageBatchTransport>,
            Arc::clone(&bp_metrics),
            2,
            1,
            Duration::from_secs(60),
            Duration::from_millis(50),
        );
        // First record triggers immediate batch_size=1 upload and blocks worker in HangingTransport.
        assert!(bp_flusher.try_enqueue(sample_record("req-hang-0")));
        started_wait.await;
        // Fill bounded channel capacity (2), then overflow by 2 more records.
        assert!(bp_flusher.try_enqueue(sample_record("req-hang-1")));
        assert!(bp_flusher.try_enqueue(sample_record("req-hang-2")));
        assert!(!bp_flusher.try_enqueue(sample_record("req-hang-drop-1")));
        assert!(!bp_flusher.try_enqueue(sample_record("req-hang-drop-2")));
        assert_eq!(bp_metrics.snapshot().usage_flush_dropped, 2);

        let shutdown_start = std::time::Instant::now();
        bp_flusher.shutdown_and_flush().await;
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(1),
            "bounded shutdown drain must abort promptly at shutdown_budget instead of blocking"
        );
        assert_eq!(hanging.attempts.load(Ordering::SeqCst), 1);
        // 2 backpressure drops + 1 timed-out in-flight + 2 queued dropped = 5 total.
        assert_eq!(bp_metrics.snapshot().usage_flush_dropped, 5);
    }

    #[test]
    fn redis_response_parsers_reject_malformed_values() {
        // parse_precheck_exceeded
        assert!(!parse_precheck_exceeded(RedisValue::Integer(0)).unwrap());
        assert!(parse_precheck_exceeded(RedisValue::Integer(1)).unwrap());
        assert!(parse_precheck_exceeded(RedisValue::Array(vec![
            RedisValue::Integer(1),
            RedisValue::Integer(10),
        ]))
        .unwrap());
        assert!(parse_precheck_exceeded(RedisValue::Array(vec![])).is_err());
        assert!(
            parse_precheck_exceeded(RedisValue::Array(vec![RedisValue::String("1".into())]))
                .is_err()
        );
        assert!(parse_precheck_exceeded(RedisValue::Nil).is_err());
        assert!(parse_precheck_exceeded(RedisValue::String("OK".into())).is_err());

        // parse_record_outcome
        assert!(parse_record_outcome(RedisValue::Nil, 0).is_err());
        assert!(parse_record_outcome(RedisValue::Integer(1), 0).is_err());
        assert!(
            parse_record_outcome(RedisValue::Array(vec![RedisValue::Integer(1); 5]), 0).is_err()
        );
        assert!(parse_record_outcome(
            RedisValue::Array(vec![
                RedisValue::Integer(-1),
                RedisValue::Integer(0),
                RedisValue::Integer(0),
                RedisValue::Integer(0),
                RedisValue::Integer(0),
                RedisValue::Integer(0),
            ]),
            0
        )
        .is_err());
        assert!(parse_record_outcome(
            RedisValue::Array(vec![
                RedisValue::Integer(10),
                RedisValue::String("20".into()),
                RedisValue::Integer(10),
                RedisValue::Integer(20),
                RedisValue::Integer(0),
                RedisValue::Integer(0),
            ]),
            0
        )
        .is_err());
    }

    #[tokio::test]
    async fn lua_safe_int_saturation_cost_precision_and_i64_clamping() {
        // Combined numerator div_ceil avoids losing precision on tiny priced requests.
        let cheap = DynamicModelPricing {
            provider_id: "openai".into(),
            model: "gpt-4o-mini".into(),
            input_cost_per_million_micros: 2_500,
            output_cost_per_million_micros: 2_500,
        };
        assert_eq!(compute_cost_micros(0, 0, Some(&cheap)), 0);
        assert_eq!(compute_cost_micros(1, 0, Some(&cheap)), 1);
        // 200*2500 + 200*2500 = 1_000_000 -> exact 1 micro-USD (previously 0 + 0 = 0).
        assert_eq!(compute_cost_micros(200, 200, Some(&cheap)), 1);
        // 300*2500 + 300*2500 = 1_500_000 -> ceil = 2 micro-USD (previously 0 + 0 = 0).
        assert_eq!(compute_cost_micros(300, 300, Some(&cheap)), 2);

        // Warning threshold clamps limit to MAX_LUA_SAFE_INT before applying warn_percent.
        assert_eq!(
            compute_warn_threshold(Some(u64::MAX), 99),
            (u128::from(MAX_LUA_SAFE_INT) * 99).div_ceil(100) as u64
        );
        assert_eq!(
            compute_warn_threshold(Some(u64::MAX), 100),
            MAX_LUA_SAFE_INT
        );

        // Recording u64::MAX saturates Redis at MAX_LUA_SAFE_INT and clamps persisted records to i64::MAX.
        let metrics = Arc::new(OperationalMetrics::default());
        let (enforcer, _client) = build_fake_enforcer(Arc::clone(&metrics));
        let transport = Arc::new(MockUsageTransport::default());
        let flusher = TokenUsageFlusher::spawn_with_transport(
            Arc::clone(&transport) as Arc<dyn UsageBatchTransport>,
            Arc::clone(&metrics),
            8,
            4,
            Duration::from_secs(60),
        );
        enforcer.install_flusher(Arc::clone(&flusher));

        let policy = TenantTokenBudget {
            daily_token_limit: Some(u64::MAX),
            ..Default::default()
        };
        let out = enforcer
            .record_usage(
                RecordTokenUsage {
                    tenant_id: "tenant-sat",
                    request_id: "req-sat-1",
                    trace_id: "0123456789abcdef0123456789abcdef",
                    policy_version: Some("v1"),
                    provider_id: "openai",
                    model: "gpt-4o",
                    input_tokens: u64::MAX,
                    output_tokens: u64::MAX,
                    cost_micros: u64::MAX,
                    estimated: false,
                },
                &policy,
            )
            .await
            .unwrap();
        assert_eq!(out.day_tokens, MAX_LUA_SAFE_INT);
        assert_eq!(out.day_cost_micros, MAX_LUA_SAFE_INT);
        assert_eq!(out.month_tokens, MAX_LUA_SAFE_INT);
        assert_eq!(out.month_cost_micros, MAX_LUA_SAFE_INT);

        flusher.shutdown_and_flush().await;
        let batches = transport.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        let persisted = &batches[0][0];
        assert_eq!(persisted.input_tokens, i64::MAX as u64);
        assert_eq!(persisted.output_tokens, i64::MAX as u64);
        assert_eq!(persisted.cost_micros, i64::MAX as u64);
    }

    #[test]
    fn utc_ymd_from_unix_secs_handles_leap_years_and_year_rollovers() {
        assert_eq!(utc_ymd_from_unix_secs(0), (1970, 1, 1));
        // 2000-02-29 (400-year leap day)
        assert_eq!(utc_ymd_from_unix_secs(951_782_400), (2000, 2, 29));
        // 2024-02-29 (leap day start & end) -> 2024-03-01
        assert_eq!(utc_ymd_from_unix_secs(1_709_164_800), (2024, 2, 29));
        assert_eq!(utc_ymd_from_unix_secs(1_709_251_199), (2024, 2, 29));
        assert_eq!(utc_ymd_from_unix_secs(1_709_251_200), (2024, 3, 1));
        // 2025-12-31 (year-end start & end) -> 2026-01-01 (year rollover)
        assert_eq!(utc_ymd_from_unix_secs(1_767_139_200), (2025, 12, 31));
        assert_eq!(utc_ymd_from_unix_secs(1_767_225_599), (2025, 12, 31));
        assert_eq!(utc_ymd_from_unix_secs(1_767_225_600), (2026, 1, 1));
        // 2100 is not a leap year: 2100-02-28 -> 2100-03-01
        assert_eq!(utc_ymd_from_unix_secs(4_107_456_000), (2100, 2, 28));
        assert_eq!(utc_ymd_from_unix_secs(4_107_542_400), (2100, 3, 1));
    }
}
