use crate::{AginixError, BoxFuture, TraceEvent};
use hmac::{Hmac, Mac};
use prometheus_client::encoding::{prometheus_text, text as openmetrics_text, EncodeLabelSet};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;
use rand::RngCore;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, TryLockError};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CORRELATION_ID_BYTES: usize = 256;
const REDACTION_KEY_DERIVATION_DOMAIN: &[u8] = b"aginix-identifier-redaction-v1";
const DEFAULT_LOCAL_REDACTION_KEY: [u8; 32] = *b"aginix-local-redaction-key-v1!!!";
static LOCAL_ID: AtomicU64 = AtomicU64::new(1);
static REDACTION_KEY: RwLock<[u8; 32]> = RwLock::new(DEFAULT_LOCAL_REDACTION_KEY);

#[cfg(test)]
pub(crate) fn test_redaction_key_lock() -> &'static tokio::sync::RwLock<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::RwLock<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::RwLock::new(()))
}

#[cfg(test)]
pub(crate) struct RedactionKeyTestGuard {
    _guard: tokio::sync::RwLockWriteGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for RedactionKeyTestGuard {
    fn drop(&mut self) {
        configure_redaction_key(DEFAULT_LOCAL_REDACTION_KEY);
    }
}

#[cfg(test)]
pub(crate) async fn lock_redaction_key_write() -> RedactionKeyTestGuard {
    let guard = test_redaction_key_lock().write().await;
    RedactionKeyTestGuard { _guard: guard }
}

#[cfg(test)]
pub(crate) fn lock_redaction_key_write_blocking() -> RedactionKeyTestGuard {
    let guard = test_redaction_key_lock().blocking_write();
    RedactionKeyTestGuard { _guard: guard }
}

tokio::task_local! {
    static ACTIVE_TRACE_CONTEXT: ActiveTraceContext;
}

/// Validated W3C Trace Context header (`traceparent: 00-<32hex>-<16hex>-<2hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct W3cTraceParent {
    /// 32 lowercase hexadecimal characters representing a non-zero 128-bit W3C trace ID.
    pub trace_id: String,
    /// 16 lowercase hexadecimal characters representing a non-zero 64-bit W3C span ID.
    pub span_id: String,
    /// W3C trace flags byte (`0x01` = sampled).
    pub trace_flags: u8,
}

impl W3cTraceParent {
    /// Strictly parses a W3C `traceparent` header value, rejecting malformed or all-zero IDs.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let mut parts = trimmed.split('-');
        let version = parts.next()?;
        let trace_id = parts.next()?;
        let span_id = parts.next()?;
        let flags = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if version != "00" || flags.len() != 2 {
            return None;
        }
        if !is_valid_w3c_hex_id(trace_id, 32) || !is_valid_w3c_hex_id(span_id, 16) {
            return None;
        }
        if !flags
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let trace_flags = u8::from_str_radix(flags, 16).ok()?;
        Some(Self {
            trace_id: trace_id.to_owned(),
            span_id: span_id.to_owned(),
            trace_flags,
        })
    }

    /// Formats this context as a canonical W3C `traceparent` header value.
    pub fn format_header(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, self.span_id, self.trace_flags
        )
    }
}

/// Checks whether `value` is a non-zero lowercase hexadecimal string of exact length `expected_len`.
pub fn is_valid_w3c_hex_id(value: &str, expected_len: usize) -> bool {
    if value.len() != expected_len {
        return false;
    }
    let mut non_zero = false;
    for byte in value.bytes() {
        if !(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
            return false;
        }
        if byte != b'0' {
            non_zero = true;
        }
    }
    non_zero
}

/// Generates a cryptographically random, non-zero 32-hex W3C trace identifier.
pub fn generate_w3c_trace_id() -> String {
    let mut bytes = [0u8; 16];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        if bytes.iter().any(|&b| b != 0) {
            return audit_hex_encode(&bytes);
        }
    }
}

/// Generates a cryptographically random, non-zero 16-hex W3C span identifier.
pub fn generate_w3c_span_id() -> String {
    let mut bytes = [0u8; 8];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        if bytes.iter().any(|&b| b != 0) {
            return audit_hex_encode(&bytes);
        }
    }
}

/// Active task-local W3C trace context propagated automatically across async boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTraceContext {
    /// Request correlation ID (`req-<16hex>`).
    pub request_id: String,
    /// 32-hex W3C trace ID.
    pub trace_id: String,
    /// 16-hex active span ID for the current operation.
    pub span_id: String,
    /// Optional parent span ID.
    pub parent_span_id: Option<String>,
    /// W3C trace flags (`0x01` = sampled).
    pub trace_flags: u8,
    /// Optional redacted tenant fingerprint (`h:<32hex>`).
    pub tenant_fp: Option<String>,
}

impl ActiveTraceContext {
    /// Returns the canonical W3C `traceparent` header for outbound HTTP calls from this span.
    pub fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, self.span_id, self.trace_flags
        )
    }

    /// Derives a child span context with a newly generated 16-hex span ID.
    pub fn child(&self) -> Self {
        Self {
            request_id: self.request_id.clone(),
            trace_id: self.trace_id.clone(),
            span_id: generate_w3c_span_id(),
            parent_span_id: Some(self.span_id.clone()),
            trace_flags: self.trace_flags,
            tenant_fp: self.tenant_fp.clone(),
        }
    }
}

/// Runs an async future with `ctx` installed as the task-local active W3C trace context.
pub async fn with_active_trace_context<F, T>(ctx: ActiveTraceContext, future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    ACTIVE_TRACE_CONTEXT.scope(ctx, future).await
}

/// Returns the currently active task-local W3C trace context, if any.
pub fn current_trace_context() -> Option<ActiveTraceContext> {
    ACTIVE_TRACE_CONTEXT.try_with(Clone::clone).ok()
}

/// Returns the current Unix timestamp in microseconds.
pub fn now_unix_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Typed redacted attribute value stored on a [`TraceSpanRecord`].
#[derive(Debug, Clone, PartialEq)]
pub enum SpanAttrValue {
    /// Bounded string attribute (must never contain raw queries, documents, or secrets).
    String(String),
    /// Signed integer metric/count attribute.
    Int(i64),
    /// Boolean indicator attribute.
    Bool(bool),
}

const ALLOWED_SPAN_ATTRIBUTES: [&str; 24] = [
    "http.method",
    "http.route",
    "http.status_code",
    "aginix.request_id",
    "aginix.tenant_fp",
    "aginix.subject_fp",
    "aginix.policy_version",
    "aginix.query_fp",
    "aginix.iteration",
    "aginix.hit_count",
    "aginix.stop_reason",
    "aginix.grounding",
    "aginix.synthesis_model",
    "aginix.model.fallback_used",
    "aginix.prompt_tokens",
    "aginix.completion_tokens",
    "aginix.embedding_fallback",
    "aginix.embedding_model",
    "aginix.error_code",
    "aginix.retry_count",
    "aginix.backend",
    "aginix.response_bytes",
    "aginix.invalid_traceparent",
    "aginix.rerank.degraded",
];

/// Redacted distributed span record exported asynchronously by edge adapters.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceSpanRecord {
    /// 32-hex W3C trace ID.
    pub trace_id: String,
    /// 16-hex W3C span ID.
    pub span_id: String,
    /// Optional 16-hex parent span ID (empty for root spans).
    pub parent_span_id: String,
    /// Request correlation ID.
    pub request_id: String,
    /// Logical service name (e.g. `"aginix"`).
    pub service_name: String,
    /// Operation name (e.g. `"aginix.retriever.query"`).
    pub operation_name: String,
    /// Span kind (`"server"`, `"client"`, `"internal"`).
    pub span_kind: String,
    /// Redacted tenant fingerprint (`h:<32hex>`), if known.
    pub tenant_fp: String,
    /// Terminal status (`"ok"`, `"error"`, `"timeout"`, `"cancelled"`).
    pub status_code: String,
    /// Optional HTTP status code.
    pub http_status: Option<u16>,
    /// Start timestamp in Unix microseconds.
    pub start_time_us: i64,
    /// Duration in microseconds.
    pub duration_us: i64,
    /// Strict allowlisted, redacted attributes.
    pub attributes: BTreeMap<String, SpanAttrValue>,
}

impl TraceSpanRecord {
    /// Inserts an attribute only when its key is on the strict redaction allowlist.
    pub fn set_attr(&mut self, key: &str, value: SpanAttrValue) {
        if ALLOWED_SPAN_ATTRIBUTES.contains(&key) {
            let bounded = match value {
                SpanAttrValue::String(s) => SpanAttrValue::String(s.chars().take(128).collect()),
                other => other,
            };
            self.attributes.insert(key.to_owned(), bounded);
        }
    }
}

/// Non-blocking destination for redacted distributed trace spans.
pub trait SpanSink: Send + Sync + std::fmt::Debug {
    /// Attempts to enqueue one redacted span without blocking the caller.
    /// Returns `false` if dropped due to backpressure or sampling.
    fn try_record(&self, span: TraceSpanRecord) -> bool;
}

/// Request and trace correlation metadata safe to pass to observability backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    request_id: String,
    trace_id: String,
    tenant_fingerprint: Option<String>,
    policy_version: Option<String>,
}

impl TraceContext {
    /// Creates a context from delivery-issued request and trace identifiers.
    pub fn new(request_id: impl Into<String>, trace_id: impl Into<String>) -> crate::Result<Self> {
        let request_id = request_id.into();
        let trace_id = trace_id.into();
        validate_correlation_id(&request_id)?;
        validate_correlation_id(&trace_id)?;
        Ok(Self {
            request_id,
            trace_id,
            tenant_fingerprint: None,
            policy_version: None,
        })
    }

    /// Creates process-local identifiers for embedded and test callers.
    pub fn local() -> Self {
        let id = LOCAL_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            request_id: format!("local-request-{id}"),
            trace_id: format!("{id:032x}"),
            tenant_fingerprint: None,
            policy_version: None,
        }
    }

    /// Adds a one-way tenant fingerprint without retaining the raw tenant identifier.
    pub(crate) fn with_tenant_id(mut self, tenant_id: &str) -> Self {
        self.tenant_fingerprint = Some(redact_tenant_identifier(tenant_id));
        self
    }

    /// Adds a validated policy version to the context.
    pub(crate) fn with_policy_version(mut self, policy_version: &str) -> crate::Result<Self> {
        validate_correlation_id(policy_version)?;
        self.policy_version = Some(policy_version.to_owned());
        Ok(self)
    }

    /// Returns the delivery-issued request identifier.
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Returns the delivery-issued trace identifier.
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    /// Returns the one-way tenant identifier used for correlation.
    pub fn tenant_fingerprint(&self) -> Option<&str> {
        self.tenant_fingerprint.as_deref()
    }

    /// Returns the policy version associated with the request.
    pub fn policy_version(&self) -> Option<&str> {
        self.policy_version.as_deref()
    }

    /// Returns whether the context was generated by the embedded/local fallback.
    pub fn is_process_local(&self) -> bool {
        self.request_id.starts_with("local-request-")
    }
}

impl Default for TraceContext {
    fn default() -> Self {
        Self::local()
    }
}

fn validate_correlation_id(value: &str) -> crate::Result<()> {
    if value.is_empty()
        || value.len() > MAX_CORRELATION_ID_BYTES
        || value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
    {
        return Err(AginixError::InvalidRequest(
            "correlation identifiers must be printable and bounded".into(),
        ));
    }
    Ok(())
}

/// Derives a domain-separated 32-byte identifier redaction key from a shared cluster secret.
pub fn derive_redaction_key(session_hmac_key: &[u8; 32]) -> [u8; 32] {
    hmac_sha256_key32(session_hmac_key, REDACTION_KEY_DERIVATION_DOMAIN)
}

/// Installs the process-wide shared key used for keyed `HMAC-SHA256` identifier redaction.
pub fn configure_redaction_key(key: [u8; 32]) {
    let mut guard = REDACTION_KEY
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = key;
}

fn hmac_sha256_key32(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    // RFC 2104 pads keys shorter than the 64-byte SHA-256 block size with trailing zeroes.
    // Passing the 64-byte padded block to `Mac::new` is infallible and produces the exact
    // same digest as `Mac::new_from_slice(key)`.
    let mut block_key = [0u8; 64];
    block_key[..32].copy_from_slice(key);
    let mut mac = <Hmac<Sha256> as Mac>::new(&block_key.into());
    mac.update(message);
    let bytes = mac.finalize().into_bytes();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&bytes);
    digest
}

/// Produces a deterministic keyed `HMAC-SHA256` trace fingerprint (`h:<32-hex>`) using `key`.
#[cfg(test)]
pub(crate) fn redact_identifier_with_key(value: &str, key: &[u8; 32]) -> String {
    let digest = hmac_sha256_key32(key, value.as_bytes());
    format!("h:{}", audit_hex_encode(&digest[..16]))
}

/// Produces a domain-separated keyed `HMAC-SHA256` fingerprint (`h:<32-hex>`).
///
/// Domain separation ensures an oracle for one identifier class (such as `/v1/admin/fingerprint-ids`
/// for document IDs) cannot be used to de-anonymize audit subjects, tenants, or search queries.
pub(crate) fn redact_identifier_in_domain_with_key(
    domain: &str,
    value: &str,
    key: &[u8; 32],
) -> String {
    let mut input = Vec::with_capacity(domain.len() + 1 + value.len());
    input.extend_from_slice(domain.as_bytes());
    input.push(0x00);
    input.extend_from_slice(value.as_bytes());
    let digest = hmac_sha256_key32(key, &input);
    format!("h:{}", audit_hex_encode(&digest[..16]))
}

pub(crate) fn redact_identifier_in_domain(domain: &str, value: &str) -> String {
    let key = *REDACTION_KEY
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    redact_identifier_in_domain_with_key(domain, value, &key)
}

pub(crate) fn redact_doc_identifier(value: &str) -> String {
    redact_identifier_in_domain("doc", value)
}

pub(crate) fn redact_subject_identifier(value: &str) -> String {
    redact_identifier_in_domain("subject", value)
}

pub(crate) fn redact_tenant_identifier(value: &str) -> String {
    redact_identifier_in_domain("tenant", value)
}

pub(crate) fn redact_query_identifier(value: &str) -> String {
    redact_identifier_in_domain("query", value)
}

pub(crate) fn redact_tool_identifier(value: &str) -> String {
    redact_identifier_in_domain("tool", value)
}

/// Produces a cluster-consistent, non-content trace identifier for sensitive strings.
///
/// This is for correlation and redaction, not authentication or authorization. The original
/// value must never be emitted alongside the identifier.
#[cfg(test)]
pub(crate) fn redact_identifier(value: &str) -> String {
    let key = *REDACTION_KEY
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    redact_identifier_with_key(value, &key)
}

/// Consumer-owned destination for structured runtime events.
pub trait TraceSink: Send + Sync + std::fmt::Debug {
    /// Records one event without receiving document content or credentials.
    fn record(&self, event: TraceEvent);

    /// Records an event with request correlation metadata.
    ///
    /// The default keeps existing sinks source-compatible. Production sinks should override this
    /// method so concurrent requests cannot be correlated by relying on event ordering.
    fn record_with_context(&self, context: &TraceContext, event: TraceEvent) {
        let _ = context;
        self.record(event);
    }
}

/// Trace sink that intentionally discards events.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTraceSink;

impl TraceSink for NoopTraceSink {
    fn record(&self, _event: TraceEvent) {}
}

/// Classification of events that must be retained separately from sampled telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEventKind {
    /// A policy authorization decision.
    Authorization,
    /// A policy denial decision.
    Denial,
    /// A confirmation was issued or consumed.
    Confirmation,
    /// A side effect was requested or completed.
    Mutation,
    /// A reservation or task was released.
    Release,
}

/// Outcome recorded for an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The operation was allowed.
    Allowed,
    /// The operation was denied.
    Denied,
}

/// Policy applied when a required audit write fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFailurePolicy {
    /// Reject the protected operation if its audit record cannot be accepted.
    FailClosed,
    /// Continue the operation while the caller accepts that this audit record was not retained.
    FailOpen,
}

/// Durability guarantee declared by an audit sink implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditDurability {
    /// The sink is an in-process or best-effort buffer and may lose records.
    BestEffort,
    /// The sink acknowledges only after the event is accepted by durable storage.
    Durable,
}

/// Non-sensitive error returned by an audit sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// The sink could not durably accept the event.
    Unavailable,
    /// The sink rejected the event as invalid or over its bounds.
    Rejected,
}

/// Bounded audit record for a policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    event_id: String,
    kind: AuditEventKind,
    outcome: AuditOutcome,
    request_id: String,
    trace_id: String,
    tenant_fingerprint: Option<String>,
    subject_fingerprint: Option<String>,
    policy_version: Option<String>,
    operation: String,
    reason: String,
    related_event_id: Option<String>,
}

pub(crate) struct AuditDecision<'a> {
    pub(crate) kind: AuditEventKind,
    pub(crate) outcome: AuditOutcome,
    pub(crate) subject_id: Option<&'a str>,
    pub(crate) tenant_id: Option<&'a str>,
    pub(crate) policy_version: Option<&'a str>,
    pub(crate) operation: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) related_event_id: Option<&'a str>,
}

impl AuditEvent {
    pub(crate) fn tool_decision(context: &TraceContext, decision: AuditDecision<'_>) -> Self {
        Self {
            event_id: new_audit_id(),
            kind: decision.kind,
            outcome: decision.outcome,
            request_id: context.request_id().to_owned(),
            trace_id: context.trace_id().to_owned(),
            tenant_fingerprint: decision
                .tenant_id
                .map(redact_tenant_identifier)
                .or_else(|| context.tenant_fingerprint().map(str::to_owned)),
            subject_fingerprint: decision.subject_id.map(redact_subject_identifier),
            policy_version: decision
                .policy_version
                .map(str::to_owned)
                .or_else(|| context.policy_version().map(str::to_owned)),
            operation: decision.operation.to_owned(),
            reason: decision.reason.to_owned(),
            related_event_id: decision.related_event_id.map(str::to_owned),
        }
    }

    /// Returns the local or delivery-correlated audit event identifier.
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// Returns the audit event classification.
    pub fn kind(&self) -> AuditEventKind {
        self.kind
    }

    /// Returns the decision outcome.
    pub fn outcome(&self) -> AuditOutcome {
        self.outcome
    }

    /// Returns the request identifier.
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Returns the trace identifier.
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    /// Returns the one-way tenant identifier.
    pub fn tenant_fingerprint(&self) -> Option<&str> {
        self.tenant_fingerprint.as_deref()
    }

    /// Returns the one-way subject identifier.
    pub fn subject_fingerprint(&self) -> Option<&str> {
        self.subject_fingerprint.as_deref()
    }

    /// Returns the policy version.
    pub fn policy_version(&self) -> Option<&str> {
        self.policy_version.as_deref()
    }

    /// Returns the fixed operation category.
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns the fixed, redacted reason category.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the confirmation or related audit identifier, if any.
    pub fn related_event_id(&self) -> Option<&str> {
        self.related_event_id.as_deref()
    }
}

/// Consumer-owned destination for durable authorization and denial records.
pub trait AuditSink: Send + Sync + std::fmt::Debug {
    /// Accepts one bounded audit event.
    fn record(&self, event: AuditEvent) -> std::result::Result<(), AuditError>;

    /// Reports whether successful writes survive process failure according to the adapter contract.
    fn durability(&self) -> AuditDurability {
        AuditDurability::BestEffort
    }

    /// Reports whether the sink can currently accept required audit records.
    fn readiness(&self) -> bool {
        true
    }
}

/// Asynchronous destination for durable authorization and security audit records.
pub trait AsyncAuditSink: Send + Sync + std::fmt::Debug {
    /// Asynchronously persists one bounded audit event.
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, std::result::Result<(), AuditError>>;

    /// Reports whether successful writes survive process failure.
    fn durability(&self) -> AuditDurability {
        AuditDurability::BestEffort
    }

    /// Asynchronously reports whether the sink can accept required audit records.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

/// Adapts a synchronous [`AuditSink`] to [`AsyncAuditSink`] by offloading writes and readiness
/// checks onto blocking worker threads.
#[derive(Debug, Clone)]
pub struct SyncAuditSinkAdapter {
    sink: Arc<dyn AuditSink>,
}

impl SyncAuditSinkAdapter {
    /// Wraps a synchronous [`AuditSink`] for asynchronous callers.
    pub fn new(sink: Arc<dyn AuditSink>) -> Self {
        Self { sink }
    }
}

impl AsyncAuditSink for SyncAuditSinkAdapter {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, std::result::Result<(), AuditError>> {
        let sink = Arc::clone(&self.sink);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sink.record(event))
                .await
                .map_err(|_| AuditError::Unavailable)?
        })
    }

    fn durability(&self) -> AuditDurability {
        self.sink.durability()
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        let sink = Arc::clone(&self.sink);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sink.readiness())
                .await
                .unwrap_or(false)
        })
    }
}

/// Local audit sink for embedded compatibility and tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn record(&self, _event: AuditEvent) -> std::result::Result<(), AuditError> {
        Ok(())
    }

    fn readiness(&self) -> bool {
        false
    }
}

/// Bounded non-durable audit buffer for local contract tests and staging adapters.
#[derive(Debug)]
pub struct BufferedAuditSink {
    capacity: usize,
    events: Mutex<VecDeque<AuditEvent>>,
    rejected: AtomicU64,
}

impl BufferedAuditSink {
    /// Creates a bounded buffer. A zero capacity is rejected so readiness cannot be ambiguous.
    pub fn new(capacity: usize) -> std::result::Result<Self, AuditError> {
        if capacity == 0 {
            return Err(AuditError::Rejected);
        }
        Ok(Self {
            capacity,
            events: Mutex::new(VecDeque::with_capacity(capacity)),
            rejected: AtomicU64::new(0),
        })
    }

    /// Removes at most `limit` events for a reviewed downstream drain operation.
    pub fn drain(&self, limit: usize) -> Vec<AuditEvent> {
        let Ok(mut events) = self.events.lock() else {
            return Vec::new();
        };
        let count = limit.min(events.len());
        events.drain(..count).collect()
    }

    /// Returns the number of records rejected because the buffer was full or unavailable.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
}

impl AuditSink for BufferedAuditSink {
    fn record(&self, event: AuditEvent) -> std::result::Result<(), AuditError> {
        let Ok(mut events) = self.events.try_lock() else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Unavailable);
        };
        if events.len() >= self.capacity {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Unavailable);
        }
        events.push_back(event);
        Ok(())
    }

    fn readiness(&self) -> bool {
        match self.events.try_lock() {
            Ok(events) => events.len() < self.capacity,
            Err(TryLockError::Poisoned(_)) | Err(TryLockError::WouldBlock) => false,
        }
    }
}

/// Restart-durable append-only audit sink for a single process owner.
///
/// Each accepted event is synchronously flushed before `record` returns and event IDs are
/// deduplicated across reopen. A sidecar lock prevents concurrent writers. This backend is a
/// durable local journal, not a replicated audit platform; retention, encryption, archival and
/// cross-host availability still belong to the approved audit infrastructure.
pub struct FileAuditSink {
    file: Mutex<File>,
    seen: Mutex<BTreeSet<String>>,
    healthy: AtomicBool,
    _lock: File,
    path: PathBuf,
    lock_path: PathBuf,
}

impl std::fmt::Debug for FileAuditSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileAuditSink")
            .field("path", &self.path)
            .field("lock_path", &self.lock_path)
            .field("event_count", &self.persisted_event_count())
            .finish()
    }
}

impl FileAuditSink {
    /// Opens or creates a durable audit journal and replays its event-id index.
    pub fn open(path: impl AsRef<Path>) -> std::result::Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let mut lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|_| AuditError::Unavailable)?;
        if lock
            .write_all(b"aginix-audit-sink-lock-v1\n")
            .and_then(|_| lock.sync_data())
            .is_err()
        {
            let _ = fs::remove_file(&lock_path);
            return Err(AuditError::Unavailable);
        }

        let result = Self::open_locked(path, lock_path.clone(), lock);
        if result.is_err() {
            let _ = fs::remove_file(lock_path);
        }
        result
    }

    /// Recovers a journal after an operator has confirmed that its previous owner is stopped.
    ///
    /// Automatic lock reclamation is intentionally avoided because it could create two writers
    /// for one audit file on platforms without a standard-library advisory lock API.
    pub fn recover_after_owner_stop(
        path: impl AsRef<Path>,
    ) -> std::result::Result<Self, AuditError> {
        let lock_path = PathBuf::from(format!("{}.lock", path.as_ref().display()));
        if let Err(error) = fs::remove_file(&lock_path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(AuditError::Unavailable);
            }
        }
        Self::open(path)
    }

    fn open_locked(
        path: PathBuf,
        lock_path: PathBuf,
        lock: File,
    ) -> std::result::Result<Self, AuditError> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|_| AuditError::Unavailable)?;
        let mut seen = BTreeSet::new();
        if file.metadata().map_err(|_| AuditError::Unavailable)?.len() == 0 {
            file.write_all(b"aginix-audit-sink-v1\n")
                .and_then(|_| file.sync_data())
                .map_err(|_| AuditError::Unavailable)?;
        } else {
            let reader = BufReader::new(file.try_clone().map_err(|_| AuditError::Unavailable)?);
            let mut lines = reader.lines();
            if lines
                .next()
                .transpose()
                .map_err(|_| AuditError::Unavailable)?
                != Some("aginix-audit-sink-v1".into())
            {
                return Err(AuditError::Unavailable);
            }
            for line in lines {
                let line = line.map_err(|_| AuditError::Unavailable)?;
                if line.trim().is_empty() {
                    continue;
                }
                let fields = line.split('|').collect::<Vec<_>>();
                if fields.len() != 12 || fields[0] != "R" {
                    return Err(AuditError::Unavailable);
                }
                let decoded = fields[1..]
                    .iter()
                    .map(|field| audit_hex_decode(field).ok_or(AuditError::Unavailable))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let kind =
                    String::from_utf8(decoded[1].clone()).map_err(|_| AuditError::Unavailable)?;
                let outcome =
                    String::from_utf8(decoded[2].clone()).map_err(|_| AuditError::Unavailable)?;
                if !matches!(
                    kind.as_str(),
                    "authorization" | "denial" | "confirmation" | "mutation" | "release"
                ) || !matches!(outcome.as_str(), "allowed" | "denied")
                {
                    return Err(AuditError::Unavailable);
                }
                let event_id = audit_hex_decode(fields[1]).ok_or(AuditError::Unavailable)?;
                let event_id = String::from_utf8(event_id).map_err(|_| AuditError::Unavailable)?;
                if event_id.is_empty() || event_id.len() > MAX_CORRELATION_ID_BYTES {
                    return Err(AuditError::Unavailable);
                }
                seen.insert(event_id);
            }
        }
        Ok(Self {
            file: Mutex::new(file),
            seen: Mutex::new(seen),
            healthy: AtomicBool::new(true),
            _lock: lock,
            path,
            lock_path,
        })
    }

    /// Returns the number of unique event IDs accepted by this journal.
    pub fn persisted_event_count(&self) -> usize {
        self.seen.lock().map(|events| events.len()).unwrap_or(0)
    }

    fn validate_event(event: &AuditEvent) -> bool {
        [
            event.event_id.as_str(),
            event.request_id.as_str(),
            event.trace_id.as_str(),
            event.operation.as_str(),
            event.reason.as_str(),
        ]
        .into_iter()
        .chain(event.tenant_fingerprint.iter().map(String::as_str))
        .chain(event.subject_fingerprint.iter().map(String::as_str))
        .chain(event.policy_version.iter().map(String::as_str))
        .chain(event.related_event_id.iter().map(String::as_str))
        .all(|value| {
            !value.is_empty()
                && value.len() <= MAX_CORRELATION_ID_BYTES
                && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        })
    }
}

impl Drop for FileAuditSink {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, event: AuditEvent) -> std::result::Result<(), AuditError> {
        if !Self::validate_event(&event) {
            return Err(AuditError::Rejected);
        }
        let mut seen = self.seen.lock().map_err(|_| AuditError::Unavailable)?;
        if seen.contains(event.event_id()) {
            return Ok(());
        }
        let fields = [
            "R".to_owned(),
            audit_hex_encode(event.event_id().as_bytes()),
            audit_hex_encode(event_kind_code(event.kind()).as_bytes()),
            audit_hex_encode(audit_outcome_code(event.outcome()).as_bytes()),
            audit_hex_encode(event.request_id().as_bytes()),
            audit_hex_encode(event.trace_id().as_bytes()),
            audit_hex_encode(event.tenant_fingerprint().unwrap_or("").as_bytes()),
            audit_hex_encode(event.subject_fingerprint().unwrap_or("").as_bytes()),
            audit_hex_encode(event.policy_version().unwrap_or("").as_bytes()),
            audit_hex_encode(event.operation().as_bytes()),
            audit_hex_encode(event.reason().as_bytes()),
            audit_hex_encode(event.related_event_id().unwrap_or("").as_bytes()),
        ];
        let line = fields.join("|");
        let mut file = self.file.lock().map_err(|_| AuditError::Unavailable)?;
        if file
            .write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_data())
            .is_err()
        {
            self.healthy.store(false, Ordering::Release);
            return Err(AuditError::Unavailable);
        }
        seen.insert(event.event_id().to_owned());
        Ok(())
    }

    fn durability(&self) -> AuditDurability {
        AuditDurability::Durable
    }

    fn readiness(&self) -> bool {
        if !self.healthy.load(Ordering::Acquire) {
            return false;
        }
        self.file.try_lock().is_ok() && self.seen.try_lock().is_ok()
    }
}

pub(crate) fn event_kind_code(kind: AuditEventKind) -> &'static str {
    match kind {
        AuditEventKind::Authorization => "authorization",
        AuditEventKind::Denial => "denial",
        AuditEventKind::Confirmation => "confirmation",
        AuditEventKind::Mutation => "mutation",
        AuditEventKind::Release => "release",
    }
}

pub(crate) fn audit_outcome_code(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Allowed => "allowed",
        AuditOutcome::Denied => "denied",
    }
}

fn audit_hex_encode(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn audit_hex_decode(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)? as u8;
            let low = (pair[1] as char).to_digit(16)? as u8;
            Some((high << 4) | low)
        })
        .collect()
}

fn new_audit_id() -> String {
    let mut id = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id);
    format!("audit-{}", audit_hex_encode(&id))
}

/// In-process counters derived from structured events.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TraceMetrics {
    /// Number of planned query events.
    pub planned: usize,
    /// Number of retrieval events.
    pub retrieved: usize,
    /// Number of ranking events.
    pub ranked: usize,
    /// Number of authorized tool events.
    pub tools_authorized: usize,
    /// Number of rejected tool events.
    pub tools_rejected: usize,
    /// Number of failed events.
    pub failed: usize,
}

impl TraceMetrics {
    /// Updates counters from one event.
    pub fn observe(&mut self, event: &TraceEvent) {
        match event {
            TraceEvent::Planned { .. } => self.planned += 1,
            TraceEvent::Retrieved { .. } => self.retrieved += 1,
            TraceEvent::Ranked { .. } => self.ranked += 1,
            TraceEvent::ToolAuthorized { .. } => self.tools_authorized += 1,
            TraceEvent::ToolRejected { .. } => self.tools_rejected += 1,
            TraceEvent::Failed { .. } => self.failed += 1,
            _ => {}
        }
    }
}

/// Fixed request outcome categories used for low-cardinality operational metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    /// The request completed successfully.
    Completed,
    /// The request returned bounded partial results.
    Partial,
    /// The caller or lifecycle cancelled the request.
    Cancelled,
    /// The request exceeded its deadline.
    Timeout,
    /// The request exceeded a configured resource or quota limit.
    BudgetExceeded,
    /// A required dependency failed.
    DependencyFailure,
    /// An internal request failure occurred.
    Failed,
}

/// Fixed dependency outcome categories used for operational metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DependencyOutcome {
    /// The dependency call completed successfully.
    Success,
    /// The dependency returned a non-timeout failure.
    Failure,
    /// The dependency exceeded its deadline.
    Timeout,
    /// The dependency rate-limited the request.
    RateLimited,
    /// The dependency circuit was open.
    CircuitOpen,
}

/// Fixed tool outcome categories used for operational metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolOutcome {
    /// Tool authorization and execution were accepted by the core boundary.
    Allowed,
    /// Tool authorization or validation was rejected.
    Denied,
}

const LATENCY_BUCKET_UPPER_BOUNDS_MS: [u64; 10] =
    [10, 25, 50, 100, 250, 500, 1_000, 2_000, 5_000, u64::MAX];
const LATENCY_HISTOGRAM_BUCKETS_SECS: [f64; 9] = [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0];

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct OutcomeLabel {
    outcome: &'static str,
}

impl OutcomeLabel {
    const fn new(outcome: &'static str) -> Self {
        Self { outcome }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct StageLabel {
    stage: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct StatusLabel {
    status: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ReasonLabel {
    reason: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct LlmTokenLabel {
    direction: &'static str,
    model: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TraceExportLabel {
    sink: &'static str,
    outcome: &'static str,
}

const STAGE_LABELS: [&str; 7] = [
    "auth",
    "quota",
    "plan",
    "retrieve",
    "rerank",
    "synthesize",
    "delivery",
];
const GROUNDING_LABELS: [&str; 3] = ["grounded", "no_evidence", "not_requested"];
const STOP_REASON_LABELS: [&str; 6] = [
    "target_reached",
    "converged",
    "budget_exceeded",
    "timeout",
    "cancelled",
    "error",
];
const HITS_RETURNED_BUCKETS: [f64; 8] = [0.0, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0];

const REQUEST_OUTCOME_LABELS: [&str; 7] = [
    "completed",
    "partial",
    "cancelled",
    "timeout",
    "budget_exceeded",
    "dependency_failure",
    "failed",
];

const DEPENDENCY_OUTCOME_LABELS: [&str; 5] = [
    "success",
    "failure",
    "timeout",
    "rate_limited",
    "circuit_open",
];

const TOOL_OUTCOME_LABELS: [&str; 2] = ["allowed", "denied"];

/// Snapshot of a bounded request latency histogram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencySnapshot {
    /// Number of recorded observations.
    pub count: u64,
    /// Sum of observed milliseconds, saturating at the integer limit.
    pub total_millis: u64,
    /// Maximum observed latency in milliseconds.
    pub max_millis: u64,
    /// Counts for the fixed latency buckets.
    pub buckets: [u64; 10],
}

impl LatencySnapshot {
    /// Estimates a percentile from the fixed histogram buckets.
    pub fn quantile_millis(&self, percentile: u8) -> Option<u64> {
        if self.count == 0 || percentile > 100 {
            return None;
        }
        let rank = self
            .count
            .saturating_mul(u64::from(percentile))
            .saturating_add(99)
            / 100;
        let rank = rank.max(1);
        let mut cumulative = 0u64;
        for (index, count) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(*count);
            if cumulative >= rank {
                return Some(LATENCY_BUCKET_UPPER_BOUNDS_MS[index]);
            }
        }
        Some(self.max_millis)
    }
}

#[derive(Debug)]
struct LatencyHistogram {
    buckets: [AtomicU64; 10],
    count: AtomicU64,
    total_millis: AtomicU64,
    max_millis: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            count: AtomicU64::new(0),
            total_millis: AtomicU64::new(0),
            max_millis: AtomicU64::new(0),
        }
    }
}

impl LatencyHistogram {
    fn observe(&self, latency: std::time::Duration) {
        let micros = latency.as_micros();
        let bucket = LATENCY_BUCKET_UPPER_BOUNDS_MS
            .iter()
            .position(|bound| {
                *bound == u64::MAX || micros <= u128::from(*bound).saturating_mul(1_000)
            })
            .unwrap_or(LATENCY_BUCKET_UPPER_BOUNDS_MS.len() - 1);
        let millis = latency.as_millis().min(u128::from(u64::MAX)) as u64;
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.total_millis.fetch_add(millis, Ordering::Relaxed);
        let mut current = self.max_millis.load(Ordering::Relaxed);
        while current < millis {
            match self.max_millis.compare_exchange_weak(
                current,
                millis,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(updated) => current = updated,
            }
        }
    }

    fn snapshot(&self) -> LatencySnapshot {
        LatencySnapshot {
            count: self.count.load(Ordering::Relaxed),
            total_millis: self.total_millis.load(Ordering::Relaxed),
            max_millis: self.max_millis.load(Ordering::Relaxed),
            buckets: std::array::from_fn(|index| self.buckets[index].load(Ordering::Relaxed)),
        }
    }
}

/// Point-in-process operational counters with fixed-cardinality dimensions.
#[derive(Debug)]
pub struct OperationalMetrics {
    registry: Registry,
    requests_started: Counter,
    requests_admitted: Counter,
    requests_completed: Counter,
    active_requests: Gauge,
    request_outcomes: Family<OutcomeLabel, Counter>,
    dependency_outcomes: Family<OutcomeLabel, Counter>,
    tool_outcomes: Family<OutcomeLabel, Counter>,
    audit_failures: Counter,
    readiness_losses: Counter,
    telemetry_dropped: Counter,
    revoke_dead_letters: Counter,
    rerank_degraded: Counter,
    model_fallback: Counter,
    token_budget_warnings: Counter,
    token_budget_degraded: Counter,
    token_budget_rejected: Counter,
    usage_flush_dropped: Counter,
    request_duration_seconds: Histogram,
    stage_duration_seconds: Family<StageLabel, Histogram>,
    grounding_outcomes: Family<StatusLabel, Counter>,
    stop_reasons: Family<ReasonLabel, Counter>,
    llm_tokens: Family<LlmTokenLabel, Counter>,
    search_hits_returned: Histogram,
    control_plane_sync: Family<OutcomeLabel, Counter>,
    trace_spans_exported: Family<TraceExportLabel, Counter>,
    process_resident_memory_bytes: Gauge,
    process_virtual_memory_bytes: Gauge,
    process_open_fds: Gauge,
    process_threads: Gauge,
    process_cpu_seconds_total: Gauge<f64, AtomicU64>,
    process_uptime_seconds: Gauge,
    started_at: std::time::Instant,
    request_latency: LatencyHistogram,
}

impl Default for OperationalMetrics {
    fn default() -> Self {
        let mut registry = Registry::default();
        let requests_started = Counter::default();
        let requests_admitted = Counter::default();
        let requests_completed = Counter::default();
        let active_requests = Gauge::default();
        let request_outcomes = Family::<OutcomeLabel, Counter>::default();
        let dependency_outcomes = Family::<OutcomeLabel, Counter>::default();
        let tool_outcomes = Family::<OutcomeLabel, Counter>::default();
        let audit_failures = Counter::default();
        let readiness_losses = Counter::default();
        let telemetry_dropped = Counter::default();
        let revoke_dead_letters = Counter::default();
        let rerank_degraded = Counter::default();
        let model_fallback = Counter::default();
        let token_budget_warnings = Counter::default();
        let token_budget_degraded = Counter::default();
        let token_budget_rejected = Counter::default();
        let usage_flush_dropped = Counter::default();
        let request_duration_seconds = Histogram::new(LATENCY_HISTOGRAM_BUCKETS_SECS);
        let stage_duration_seconds = Family::<StageLabel, Histogram>::new_with_constructor(|| {
            Histogram::new(LATENCY_HISTOGRAM_BUCKETS_SECS)
        });
        let grounding_outcomes = Family::<StatusLabel, Counter>::default();
        let stop_reasons = Family::<ReasonLabel, Counter>::default();
        let llm_tokens = Family::<LlmTokenLabel, Counter>::default();
        let search_hits_returned = Histogram::new(HITS_RETURNED_BUCKETS);
        let control_plane_sync = Family::<OutcomeLabel, Counter>::default();
        let trace_spans_exported = Family::<TraceExportLabel, Counter>::default();
        let process_resident_memory_bytes = Gauge::default();
        let process_virtual_memory_bytes = Gauge::default();
        let process_open_fds = Gauge::default();
        let process_threads = Gauge::default();
        let process_cpu_seconds_total: Gauge<f64, AtomicU64> = Gauge::default();
        let process_uptime_seconds = Gauge::default();

        for label in REQUEST_OUTCOME_LABELS {
            let _ = request_outcomes.get_or_create(&OutcomeLabel::new(label));
        }
        for label in DEPENDENCY_OUTCOME_LABELS {
            let _ = dependency_outcomes.get_or_create(&OutcomeLabel::new(label));
        }
        for label in TOOL_OUTCOME_LABELS {
            let _ = tool_outcomes.get_or_create(&OutcomeLabel::new(label));
        }
        for stage in STAGE_LABELS {
            let _ = stage_duration_seconds.get_or_create(&StageLabel { stage });
        }
        for status in GROUNDING_LABELS {
            let _ = grounding_outcomes.get_or_create(&StatusLabel { status });
        }
        for reason in STOP_REASON_LABELS {
            let _ = stop_reasons.get_or_create(&ReasonLabel { reason });
        }
        for outcome in ["updated", "not_modified", "error"] {
            let _ = control_plane_sync.get_or_create(&OutcomeLabel::new(outcome));
        }
        for sink in ["internal", "otlp"] {
            for outcome in ["ok", "dropped", "error"] {
                let _ = trace_spans_exported.get_or_create(&TraceExportLabel { sink, outcome });
            }
        }

        registry.register(
            "aginix_requests_started",
            "Requests received for processing",
            requests_started.clone(),
        );
        registry.register(
            "aginix_requests_admitted",
            "Requests admitted after authentication and quota checks",
            requests_admitted.clone(),
        );
        registry.register(
            "aginix_requests_completed",
            "Requests with a terminal result",
            requests_completed.clone(),
        );
        registry.register(
            "aginix_active_requests",
            "Requests currently being processed",
            active_requests.clone(),
        );
        registry.register(
            "aginix_request_outcomes",
            "Terminal request outcomes",
            request_outcomes.clone(),
        );
        registry.register(
            "aginix_dependency_outcomes",
            "Dependency call outcomes",
            dependency_outcomes.clone(),
        );
        registry.register(
            "aginix_tool_outcomes",
            "Tool authorization outcomes",
            tool_outcomes.clone(),
        );
        registry.register(
            "aginix_audit_failures",
            "Failed required audit writes",
            audit_failures.clone(),
        );
        registry.register(
            "aginix_readiness_losses",
            "Readiness loss observations",
            readiness_losses.clone(),
        );
        registry.register(
            "aginix_telemetry_dropped",
            "Dropped non-audit telemetry records",
            telemetry_dropped.clone(),
        );
        registry.register(
            "aginix_revoke_outbox_dead_letters",
            "GitHub token revocation records moved to the dead-letter queue",
            revoke_dead_letters.clone(),
        );
        registry.register(
            "aginix_rerank_degraded",
            "Reranker calls degraded to fallback RRF ordering",
            rerank_degraded.clone(),
        );
        registry.register(
            "aginix_model_fallback",
            "Synthesis requests handled by a fallback model provider",
            model_fallback.clone(),
        );
        registry.register(
            "aginix_token_budget_warnings",
            "Deduplicated token budget warning threshold alerts",
            token_budget_warnings.clone(),
        );
        registry.register(
            "aginix_token_budget_degraded",
            "Synthesis requests degraded to retrieval-only due to token budget",
            token_budget_degraded.clone(),
        );
        registry.register(
            "aginix_token_budget_rejected",
            "Requests rejected with HTTP 429 due to token budget",
            token_budget_rejected.clone(),
        );
        registry.register(
            "aginix_usage_flush_dropped",
            "Token usage ledger records dropped due to async flusher backpressure",
            usage_flush_dropped.clone(),
        );
        registry.register(
            "aginix_request_duration_seconds",
            "Request duration in seconds",
            request_duration_seconds.clone(),
        );
        registry.register(
            "aginix_stage_duration_seconds",
            "Per-stage search execution duration in seconds",
            stage_duration_seconds.clone(),
        );
        registry.register(
            "aginix_grounding_outcomes",
            "Answer grounding verification outcomes",
            grounding_outcomes.clone(),
        );
        registry.register(
            "aginix_stop_reasons",
            "Search runtime terminal stop reasons",
            stop_reasons.clone(),
        );
        registry.register(
            "aginix_llm_tokens",
            "LLM synthesis token consumption by direction and model",
            llm_tokens.clone(),
        );
        registry.register(
            "aginix_search_hits_returned",
            "Distribution of hits returned per search request",
            search_hits_returned.clone(),
        );
        registry.register(
            "aginix_control_plane_sync",
            "Control plane incremental snapshot sync outcomes",
            control_plane_sync.clone(),
        );
        registry.register(
            "aginix_trace_spans_exported",
            "Non-blocking trace span export outcomes by sink",
            trace_spans_exported.clone(),
        );
        registry.register(
            "process_resident_memory_bytes",
            "Resident memory size in bytes",
            process_resident_memory_bytes.clone(),
        );
        registry.register(
            "process_virtual_memory_bytes",
            "Virtual memory size in bytes",
            process_virtual_memory_bytes.clone(),
        );
        registry.register(
            "process_open_fds",
            "Number of open file descriptors",
            process_open_fds.clone(),
        );
        registry.register(
            "process_threads",
            "Number of OS threads in this process",
            process_threads.clone(),
        );
        registry.register(
            "process_cpu_seconds_total",
            "Total user and system CPU time spent in seconds",
            process_cpu_seconds_total.clone(),
        );
        registry.register(
            "process_uptime_seconds",
            "Process uptime in seconds",
            process_uptime_seconds.clone(),
        );

        Self {
            registry,
            requests_started,
            requests_admitted,
            requests_completed,
            active_requests,
            request_outcomes,
            dependency_outcomes,
            tool_outcomes,
            audit_failures,
            readiness_losses,
            telemetry_dropped,
            revoke_dead_letters,
            rerank_degraded,
            model_fallback,
            token_budget_warnings,
            token_budget_degraded,
            token_budget_rejected,
            usage_flush_dropped,
            request_duration_seconds,
            stage_duration_seconds,
            grounding_outcomes,
            stop_reasons,
            llm_tokens,
            search_hits_returned,
            control_plane_sync,
            trace_spans_exported,
            process_resident_memory_bytes,
            process_virtual_memory_bytes,
            process_open_fds,
            process_threads,
            process_cpu_seconds_total,
            process_uptime_seconds,
            started_at: std::time::Instant::now(),
            request_latency: LatencyHistogram::default(),
        }
    }
}

impl OperationalMetrics {
    /// Begins an in-flight request and returns a release guard for the active counter.
    pub fn start_request(&self) -> ActiveRequestGuard<'_> {
        self.requests_started.inc();
        self.active_requests.inc();
        ActiveRequestGuard {
            metrics: self,
            released: false,
        }
    }

    /// Records that a request started and returns an owned RAII guard for spawned streaming tasks.
    pub(crate) fn start_request_owned(self: &Arc<Self>) -> OwnedActiveRequestGuard {
        self.requests_started.inc();
        self.active_requests.inc();
        OwnedActiveRequestGuard {
            metrics: Arc::clone(self),
            released: false,
        }
    }

    /// Records that request authentication, admission, lifecycle and quota checks succeeded.
    pub fn admit_request(&self) {
        self.requests_admitted.inc();
    }

    /// Records one terminal request outcome and latency.
    pub fn record_request(&self, outcome: RequestOutcome, latency: std::time::Duration) {
        self.requests_completed.inc();
        self.request_duration_seconds.observe(latency.as_secs_f64());
        self.request_latency.observe(latency);
        let label = match outcome {
            RequestOutcome::Completed => "completed",
            RequestOutcome::Partial => "partial",
            RequestOutcome::Cancelled => "cancelled",
            RequestOutcome::Timeout => "timeout",
            RequestOutcome::BudgetExceeded => "budget_exceeded",
            RequestOutcome::DependencyFailure => "dependency_failure",
            RequestOutcome::Failed => "failed",
        };
        self.request_outcomes
            .get_or_create(&OutcomeLabel::new(label))
            .inc();
    }

    /// Records one dependency call without retaining provider names or request content.
    pub fn observe_dependency(&self, outcome: DependencyOutcome) {
        let label = match outcome {
            DependencyOutcome::Success => "success",
            DependencyOutcome::Failure => "failure",
            DependencyOutcome::Timeout => "timeout",
            DependencyOutcome::RateLimited => "rate_limited",
            DependencyOutcome::CircuitOpen => "circuit_open",
        };
        self.dependency_outcomes
            .get_or_create(&OutcomeLabel::new(label))
            .inc();
    }

    /// Records one tool authorization outcome.
    pub fn observe_tool(&self, outcome: ToolOutcome) {
        let label = match outcome {
            ToolOutcome::Allowed => "allowed",
            ToolOutcome::Denied => "denied",
        };
        self.tool_outcomes
            .get_or_create(&OutcomeLabel::new(label))
            .inc();
    }

    /// Records a failed required audit write.
    pub fn observe_audit_failure(&self) {
        self.audit_failures.inc();
    }

    /// Records a readiness loss.
    pub fn observe_readiness_loss(&self) {
        self.readiness_losses.inc();
    }

    /// Records a dropped non-audit telemetry event.
    pub fn observe_telemetry_drop(&self) {
        self.telemetry_dropped.inc();
    }

    /// Records a GitHub token revocation record moved to the dead-letter queue.
    pub fn observe_revoke_dead_letter(&self) {
        self.revoke_dead_letters.inc();
    }

    /// Records that a reranker call failed over to fallback RRF ordering.
    pub fn record_rerank_degraded(&self) {
        self.rerank_degraded.inc();
    }

    /// Records that answer synthesis switched to a fallback model target.
    pub fn record_model_fallback(&self) {
        self.model_fallback.inc();
    }

    /// Records one deduplicated tenant token budget warning threshold event.
    pub fn record_token_budget_warning(&self) {
        self.token_budget_warnings.inc();
    }

    /// Records one search request whose synthesis degraded to retrieval-only due to token budget.
    pub fn record_token_budget_degraded(&self) {
        self.token_budget_degraded.inc();
    }

    /// Records one search request rejected with `429 BudgetExceeded` due to token budget.
    pub fn record_token_budget_rejected(&self) {
        self.token_budget_rejected.inc();
    }

    /// Records token usage records dropped by bounded async usage flusher backpressure.
    pub fn record_usage_flush_dropped(&self, count: u64) {
        if count > 0 {
            self.usage_flush_dropped.inc_by(count);
        }
    }

    /// Records the duration of one execution stage (`auth`, `quota`, `plan`, `retrieve`, `rerank`, `synthesize`, `delivery`).
    pub fn observe_stage(&self, stage: &'static str, duration: std::time::Duration) {
        let canonical = if STAGE_LABELS.contains(&stage) {
            stage
        } else {
            "delivery"
        };
        self.stage_duration_seconds
            .get_or_create(&StageLabel { stage: canonical })
            .observe(duration.as_secs_f64());
    }

    /// Records an answer grounding outcome (`grounded`, `no_evidence`, `not_requested`).
    pub fn observe_grounding(&self, status: &'static str) {
        let canonical = if GROUNDING_LABELS.contains(&status) {
            status
        } else {
            "not_requested"
        };
        self.grounding_outcomes
            .get_or_create(&StatusLabel { status: canonical })
            .inc();
    }

    /// Records a search stop reason (`target_reached`, `converged`, `budget_exceeded`, `timeout`, `cancelled`, `error`).
    pub fn observe_stop_reason(&self, reason: &'static str) {
        let canonical = if STOP_REASON_LABELS.contains(&reason) {
            reason
        } else {
            "error"
        };
        self.stop_reasons
            .get_or_create(&ReasonLabel { reason: canonical })
            .inc();
    }

    /// Records prompt and completion LLM token consumption for a bounded model name.
    pub fn observe_llm_tokens(&self, model: &str, prompt_tokens: u64, completion_tokens: u64) {
        let bounded_model: String = model
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':'))
            .take(64)
            .collect();
        let label_model = if bounded_model.is_empty() {
            "unknown".to_owned()
        } else {
            bounded_model
        };
        if prompt_tokens > 0 {
            self.llm_tokens
                .get_or_create(&LlmTokenLabel {
                    direction: "prompt",
                    model: label_model.clone(),
                })
                .inc_by(prompt_tokens);
        }
        if completion_tokens > 0 {
            self.llm_tokens
                .get_or_create(&LlmTokenLabel {
                    direction: "completion",
                    model: label_model,
                })
                .inc_by(completion_tokens);
        }
    }

    /// Records the number of hits returned by one search request.
    pub fn observe_hits_returned(&self, count: usize) {
        self.search_hits_returned.observe(count as f64);
    }

    /// Records a control-plane snapshot sync outcome (`updated`, `not_modified`, `error`).
    pub fn observe_control_plane_sync(&self, outcome: &'static str) {
        let canonical = match outcome {
            "updated" | "not_modified" => outcome,
            _ => "error",
        };
        self.control_plane_sync
            .get_or_create(&OutcomeLabel::new(canonical))
            .inc();
    }

    /// Records a trace span batch export outcome (`sink`: `"internal"`/`"otlp"`, `outcome`: `"ok"`/`"dropped"`/`"error"`).
    pub fn observe_trace_span_export(&self, sink: &'static str, outcome: &'static str) {
        let s = if sink == "otlp" { "otlp" } else { "internal" };
        let o = match outcome {
            "ok" | "dropped" => outcome,
            _ => "error",
        };
        self.trace_spans_exported
            .get_or_create(&TraceExportLabel {
                sink: s,
                outcome: o,
            })
            .inc();
    }

    fn refresh_process_metrics(&self) {
        let uptime = i64::try_from(self.started_at.elapsed().as_secs()).unwrap_or(i64::MAX);
        self.process_uptime_seconds.set(uptime);
        let stats = read_linux_proc_self_stats();
        self.process_resident_memory_bytes.set(stats.rss_bytes);
        self.process_virtual_memory_bytes.set(stats.vsize_bytes);
        self.process_open_fds.set(stats.open_fds);
        self.process_threads.set(stats.threads);
        self.process_cpu_seconds_total.set(stats.cpu_seconds);
    }

    /// Renders all metrics in OpenMetrics 1.0 text exposition format.
    pub fn render_openmetrics(&self) -> String {
        self.refresh_process_metrics();
        let mut out = String::new();
        let _ = openmetrics_text::encode(&mut out, &self.registry);
        out
    }

    /// Returns a point-in-time metrics snapshot suitable for a fixed reporting window.
    pub fn snapshot(&self) -> OperationalMetricSnapshot {
        let req_count = |label| {
            self.request_outcomes
                .get_or_create(&OutcomeLabel::new(label))
                .get()
        };
        let dep_count = |label| {
            self.dependency_outcomes
                .get_or_create(&OutcomeLabel::new(label))
                .get()
        };
        let tool_count = |label| {
            self.tool_outcomes
                .get_or_create(&OutcomeLabel::new(label))
                .get()
        };
        OperationalMetricSnapshot {
            requests_started: self.requests_started.get(),
            requests_admitted: self.requests_admitted.get(),
            requests_completed: self.requests_completed.get(),
            active_requests: usize::try_from(self.active_requests.get()).unwrap_or(0),
            completed: req_count("completed"),
            partial: req_count("partial"),
            cancelled: req_count("cancelled"),
            timeouts: req_count("timeout"),
            budget_exceeded: req_count("budget_exceeded"),
            dependency_failures: req_count("dependency_failure"),
            dependency_call_failures: dep_count("failure"),
            failed: req_count("failed"),
            dependency_success: dep_count("success"),
            dependency_timeouts: dep_count("timeout"),
            dependency_rate_limited: dep_count("rate_limited"),
            dependency_circuit_open: dep_count("circuit_open"),
            tools_allowed: tool_count("allowed"),
            tools_denied: tool_count("denied"),
            audit_failures: self.audit_failures.get(),
            readiness_losses: self.readiness_losses.get(),
            telemetry_dropped: self.telemetry_dropped.get(),
            revoke_dead_letters: self.revoke_dead_letters.get(),
            rerank_degraded: self.rerank_degraded.get(),
            model_fallback: self.model_fallback.get(),
            token_budget_warnings: self.token_budget_warnings.get(),
            token_budget_degraded: self.token_budget_degraded.get(),
            token_budget_rejected: self.token_budget_rejected.get(),
            usage_flush_dropped: self.usage_flush_dropped.get(),
            request_latency: self.request_latency.snapshot(),
        }
    }

    /// Renders this process snapshot in the Prometheus text exposition format 0.0.4.
    ///
    /// Metric labels are deliberately fixed. Request, tenant, user, document, provider and error
    /// values must never be added here because they can expose protected data or create unbounded
    /// series cardinality.
    pub fn prometheus_text(&self) -> String {
        self.refresh_process_metrics();
        let mut output = String::new();
        let _ = prometheus_text::encode(&mut output, &self.registry);
        output
    }

    fn release_request(&self) {
        self.active_requests.dec();
    }
}

struct ProcSelfStats {
    rss_bytes: i64,
    vsize_bytes: i64,
    open_fds: i64,
    threads: i64,
    cpu_seconds: f64,
}

fn read_linux_proc_self_stats() -> ProcSelfStats {
    let mut stats = ProcSelfStats {
        rss_bytes: 0,
        vsize_bytes: 0,
        open_fds: 0,
        threads: 0,
        cpu_seconds: 0.0,
    };
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    stats.rss_bytes = kb.saturating_mul(1024);
                }
            } else if let Some(rest) = line.strip_prefix("VmSize:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    stats.vsize_bytes = kb.saturating_mul(1024);
                }
            } else if let Some(rest) = line.strip_prefix("Threads:") {
                if let Some(t) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    stats.threads = t;
                }
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        stats.open_fds = i64::try_from(entries.count()).unwrap_or(i64::MAX);
    }
    if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
        // Skip comm field wrapped in parentheses (which may contain spaces).
        if let Some(after_comm) = stat.rfind(')').and_then(|idx| stat.get(idx + 2..)) {
            let fields: Vec<&str> = after_comm.split_whitespace().collect();
            // utime is field 14 overall (index 11 after state at index 0), stime is index 12.
            if let (Some(utime), Some(stime)) = (
                fields.get(11).and_then(|s| s.parse::<u64>().ok()),
                fields.get(12).and_then(|s| s.parse::<u64>().ok()),
            ) {
                // Standard Linux USER_HZ is 100 ticks/sec.
                stats.cpu_seconds = (utime.saturating_add(stime) as f64) / 100.0;
            }
        }
    }
    stats
}

/// RAII guard that releases the active request metric on every completion path.
#[derive(Debug)]
pub struct ActiveRequestGuard<'a> {
    metrics: &'a OperationalMetrics,
    released: bool,
}

impl ActiveRequestGuard<'_> {
    /// Releases the active request counter before the guard is dropped.
    pub fn release(mut self) {
        self.release_once();
    }

    fn release_once(&mut self) {
        if !self.released {
            self.metrics.release_request();
            self.released = true;
        }
    }
}

impl Drop for ActiveRequestGuard<'_> {
    fn drop(&mut self) {
        self.release_once();
    }
}

/// Owned RAII guard that releases an active-request counter when a spawned streaming task ends.
#[derive(Debug)]
pub(crate) struct OwnedActiveRequestGuard {
    metrics: Arc<OperationalMetrics>,
    released: bool,
}

impl OwnedActiveRequestGuard {
    fn release_once(&mut self) {
        if !self.released {
            self.metrics.release_request();
            self.released = true;
        }
    }
}

impl Drop for OwnedActiveRequestGuard {
    fn drop(&mut self) {
        self.release_once();
    }
}

/// Point-in-time operational metric values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationalMetricSnapshot {
    /// Requests received by the Delivery service, including rejected attempts.
    pub requests_started: u64,
    /// Requests admitted after identity, lifecycle and quota checks.
    pub requests_admitted: u64,
    /// Requests with a terminal response.
    pub requests_completed: u64,
    /// Requests currently in flight.
    pub active_requests: usize,
    /// Successful complete responses.
    pub completed: u64,
    /// Partial responses.
    pub partial: u64,
    /// Cancelled responses.
    pub cancelled: u64,
    /// Timeout responses.
    pub timeouts: u64,
    /// Budget or quota rejections.
    pub budget_exceeded: u64,
    /// Requests that terminated because of a dependency failure.
    pub dependency_failures: u64,
    /// Individual dependency calls that failed.
    pub dependency_call_failures: u64,
    /// Internal failures.
    pub failed: u64,
    /// Successful dependency calls.
    pub dependency_success: u64,
    /// Dependency timeouts.
    pub dependency_timeouts: u64,
    /// Dependency rate limits.
    pub dependency_rate_limited: u64,
    /// Dependency circuit-open rejections.
    pub dependency_circuit_open: u64,
    /// Allowed tool calls.
    pub tools_allowed: u64,
    /// Denied tool calls.
    pub tools_denied: u64,
    /// Required audit writes that failed.
    pub audit_failures: u64,
    /// Readiness loss observations.
    pub readiness_losses: u64,
    /// Non-audit telemetry events dropped by backpressure.
    pub telemetry_dropped: u64,
    /// GitHub token revocation records moved to the dead-letter queue.
    pub revoke_dead_letters: u64,
    /// Reranker calls that degraded to fallback RRF ordering.
    pub rerank_degraded: u64,
    /// Synthesis requests handled by a fallback model target.
    pub model_fallback: u64,
    /// Deduplicated tenant token budget warning threshold alerts.
    pub token_budget_warnings: u64,
    /// Synthesis requests degraded to retrieval-only due to tenant token budget.
    pub token_budget_degraded: u64,
    /// Requests rejected with HTTP 429 due to tenant token budget.
    pub token_budget_rejected: u64,
    /// Token usage ledger records dropped due to async flusher backpressure.
    pub usage_flush_dropped: u64,
    /// Request latency histogram.
    pub request_latency: LatencySnapshot,
}

/// Fixed alert categories evaluated from one reporting-window snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    /// Request failures exceeded the configured threshold.
    RequestFailures,
    /// Request timeouts exceeded the configured threshold.
    Timeouts,
    /// Required audit writes failed.
    AuditSinkFailure,
    /// Readiness loss observations exceeded the configured threshold.
    ReadinessLoss,
    /// Telemetry backpressure dropped too many events.
    TelemetryDropped,
    /// Active requests exceeded the configured limit.
    ActiveRequests,
}

/// Severity associated with an operational alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertSeverity {
    /// Requires investigation but may not page immediately.
    Warning,
    /// Indicates a production safety or availability risk.
    Critical,
}

/// One alert produced from a bounded metrics snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertSignal {
    /// Fixed alert category.
    pub kind: AlertKind,
    /// Alert severity.
    pub severity: AlertSeverity,
    /// Observed value in the reporting window.
    pub observed: u64,
    /// Configured trigger threshold.
    pub threshold: u64,
}

/// Thresholds for deterministic local alert evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertPolicy {
    /// Maximum combined request failure count before alerting.
    pub max_request_failures: u64,
    /// Maximum timeout count before alerting.
    pub max_timeouts: u64,
    /// Maximum required audit failures before alerting.
    pub max_audit_failures: u64,
    /// Maximum readiness loss observations before alerting.
    pub max_readiness_losses: u64,
    /// Maximum telemetry drops before alerting.
    pub max_telemetry_dropped: u64,
    /// Maximum active requests before alerting.
    pub max_active_requests: usize,
}

impl Default for AlertPolicy {
    fn default() -> Self {
        Self {
            max_request_failures: 1,
            max_timeouts: 1,
            max_audit_failures: 1,
            max_readiness_losses: 1,
            max_telemetry_dropped: 1,
            max_active_requests: 1_000,
        }
    }
}

impl AlertPolicy {
    /// Rejects unusable thresholds before service startup.
    pub fn validate(&self) -> crate::Result<()> {
        if self.max_request_failures == 0
            || self.max_timeouts == 0
            || self.max_audit_failures == 0
            || self.max_readiness_losses == 0
            || self.max_telemetry_dropped == 0
            || self.max_active_requests == 0
        {
            return Err(AginixError::InvalidRequest(
                "alert thresholds must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Evaluates fixed thresholds without dynamic labels or unbounded alert payloads.
    pub fn evaluate(&self, snapshot: &OperationalMetricSnapshot) -> Vec<AlertSignal> {
        let mut signals = Vec::new();
        let request_failures = snapshot
            .failed
            .saturating_add(snapshot.dependency_failures)
            .saturating_add(snapshot.budget_exceeded);
        push_alert(
            &mut signals,
            AlertKind::RequestFailures,
            AlertSeverity::Warning,
            request_failures,
            self.max_request_failures,
        );
        push_alert(
            &mut signals,
            AlertKind::Timeouts,
            AlertSeverity::Warning,
            snapshot.timeouts,
            self.max_timeouts,
        );
        push_alert(
            &mut signals,
            AlertKind::AuditSinkFailure,
            AlertSeverity::Critical,
            snapshot.audit_failures,
            self.max_audit_failures,
        );
        push_alert(
            &mut signals,
            AlertKind::ReadinessLoss,
            AlertSeverity::Critical,
            snapshot.readiness_losses,
            self.max_readiness_losses,
        );
        push_alert(
            &mut signals,
            AlertKind::TelemetryDropped,
            AlertSeverity::Warning,
            snapshot.telemetry_dropped,
            self.max_telemetry_dropped,
        );
        if snapshot.active_requests > self.max_active_requests {
            signals.push(AlertSignal {
                kind: AlertKind::ActiveRequests,
                severity: AlertSeverity::Warning,
                observed: snapshot.active_requests as u64,
                threshold: self.max_active_requests as u64,
            });
        }
        signals
    }
}

fn push_alert(
    signals: &mut Vec<AlertSignal>,
    kind: AlertKind,
    severity: AlertSeverity,
    observed: u64,
    threshold: u64,
) {
    if observed >= threshold {
        signals.push(AlertSignal {
            kind,
            severity,
            observed,
            threshold,
        });
    }
}

/// A trace event with its bounded correlation context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryRecord {
    /// Request and trace identifiers.
    pub context: TraceContext,
    /// Redacted structured event.
    pub event: TraceEvent,
}

/// Policy applied when a telemetry buffer reaches capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryDropPolicy {
    /// Keep existing records and drop the newest event.
    DropNewest,
    /// Drop the oldest record to preserve the newest event.
    DropOldest,
}

/// Contract for non-audit telemetry that must not block request execution.
pub trait TelemetrySink: Send + Sync + std::fmt::Debug {
    /// Attempts to enqueue one event without waiting for a slow backend.
    fn try_record(&self, record: TelemetryRecord) -> bool;
}

/// Bounded, non-blocking telemetry buffer for local adapters and contract tests.
#[derive(Debug)]
pub struct BoundedTelemetryBuffer {
    capacity: usize,
    policy: TelemetryDropPolicy,
    records: Mutex<VecDeque<TelemetryRecord>>,
    dropped: AtomicU64,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl BoundedTelemetryBuffer {
    /// Creates a bounded telemetry buffer.
    pub fn new(capacity: usize, policy: TelemetryDropPolicy) -> crate::Result<Self> {
        if capacity == 0 {
            return Err(AginixError::InvalidRequest(
                "telemetry capacity must be greater than zero".into(),
            ));
        }
        Ok(Self {
            capacity,
            policy,
            records: Mutex::new(VecDeque::with_capacity(capacity)),
            dropped: AtomicU64::new(0),
            metrics: None,
        })
    }

    /// Sets the shared process metrics collector used for drop accounting.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Drains at most `limit` records for an adapter-owned exporter.
    pub fn drain(&self, limit: usize) -> Vec<TelemetryRecord> {
        let Ok(mut records) = self.records.lock() else {
            return Vec::new();
        };
        let count = limit.min(records.len());
        records.drain(..count).collect()
    }

    /// Returns the number of events dropped by capacity or lock contention.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        if let Some(metrics) = &self.metrics {
            metrics.observe_telemetry_drop();
        }
    }
}

impl TelemetrySink for BoundedTelemetryBuffer {
    fn try_record(&self, record: TelemetryRecord) -> bool {
        let Ok(mut records) = self.records.try_lock() else {
            self.record_drop();
            return false;
        };
        if records.len() >= self.capacity {
            match self.policy {
                TelemetryDropPolicy::DropNewest => {
                    self.record_drop();
                    return false;
                }
                TelemetryDropPolicy::DropOldest => {
                    records.pop_front();
                    self.record_drop();
                }
            }
        }
        records.push_back(record);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{atomic::Ordering, Arc, Mutex};

    use crate::observability::{
        configure_redaction_key, derive_redaction_key, redact_identifier,
        redact_identifier_with_key, AsyncAuditSink, AuditDecision, AuditEvent, AuditEventKind,
        AuditOutcome, FileAuditSink, SyncAuditSinkAdapter, LOCAL_ID,
    };
    use crate::{
        AuditDurability, AuditSink, BoundedTelemetryBuffer, BufferedAuditSink, DependencyOutcome,
        OperationalMetrics, RequestOutcome, TelemetryDropPolicy, TelemetryRecord, TelemetrySink,
        TraceContext, TraceEvent, TraceMetrics, TraceSink,
    };

    #[derive(Debug, Default)]
    struct VecSink(Mutex<Vec<TraceEvent>>);

    impl TraceSink for VecSink {
        fn record(&self, event: TraceEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn sink_records_structured_events_and_metrics_count_them() {
        let sink = VecSink::default();
        sink.record(TraceEvent::Planned {
            query: "query-id:1".into(),
        });
        sink.record(TraceEvent::Retrieved {
            query: "query-id:1".into(),
            hit_count: 2,
        });
        sink.record(TraceEvent::Failed {
            component: "retriever".into(),
            reason: "transport".into(),
        });
        let events = sink.0.lock().unwrap();
        let mut metrics = TraceMetrics::default();
        for event in events.iter() {
            metrics.observe(event);
        }
        assert_eq!(metrics.planned, 1);
        assert_eq!(metrics.retrieved, 1);
        assert_eq!(metrics.failed, 1);
    }

    #[test]
    fn trace_event_debug_output_contains_no_document_body_or_credential() {
        let event = TraceEvent::Retrieved {
            query: "query-id:secret-body-token-redacted".into(),
            hit_count: 1,
        };
        let output = format!("{event:?}");
        assert!(!output.contains("document body"));
        assert!(!output.contains("Bearer "));
    }

    #[test]
    fn redacted_identifier_does_not_contain_sensitive_value() {
        let _key_guard = super::test_redaction_key_lock().blocking_read();
        let value = "customer-secret-query@example.com";
        let redacted = redact_identifier(value);
        assert_ne!(redacted, value);
        assert!(!redacted.contains(value));
        assert_eq!(redacted, redact_identifier(value));
    }

    #[test]
    fn domain_separated_redaction_isolates_doc_subject_tenant_and_query_domains() {
        let _key_guard = super::test_redaction_key_lock().blocking_read();
        let plain = "alice@example.com";
        let doc_fp = super::redact_doc_identifier(plain);
        let subj_fp = super::redact_subject_identifier(plain);
        let tenant_fp = super::redact_tenant_identifier(plain);
        let query_fp = super::redact_query_identifier(plain);
        let tool_fp = super::redact_tool_identifier(plain);
        assert_ne!(doc_fp, subj_fp);
        assert_ne!(doc_fp, tenant_fp);
        assert_ne!(doc_fp, query_fp);
        assert_ne!(doc_fp, tool_fp);
        assert_ne!(subj_fp, tenant_fp);
        assert_ne!(subj_fp, query_fp);
        assert_ne!(subj_fp, tool_fp);
        assert_ne!(tenant_fp, query_fp);
        assert_ne!(tenant_fp, tool_fp);
        assert_ne!(query_fp, tool_fp);
    }

    #[test]
    fn keyed_hmac_redaction_is_deterministic_across_calls_and_varies_with_key() {
        let k1 = derive_redaction_key(&[0x11; 32]);
        let k2 = derive_redaction_key(&[0x22; 32]);
        assert_ne!(k1, [0x11; 32]);
        assert_ne!(k1, k2);

        let fp1a = redact_identifier_with_key("tenant-acme", &k1);
        let fp1b = redact_identifier_with_key("tenant-acme", &k1);
        let fp2 = redact_identifier_with_key("tenant-acme", &k2);
        assert_eq!(fp1a, fp1b);
        assert_ne!(fp1a, fp2);
        assert!(fp1a.starts_with("h:"));
        assert_eq!(fp1a.len(), 2 + 32);
        assert!(fp1a[2..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(!fp1a.contains("tenant-acme"));

        // Verify infallible padded-key HMAC matches standard hmac::Mac::new_from_slice byte-for-byte.
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&k1).unwrap();
        mac.update(b"tenant-acme");
        let expected_bytes = mac.finalize().into_bytes();
        let expected = format!("h:{}", super::audit_hex_encode(&expected_bytes[..16]));
        assert_eq!(fp1a, expected);
    }

    #[test]
    fn configure_redaction_key_updates_process_redaction_deterministically() {
        let _key_guard = super::lock_redaction_key_write_blocking();
        // Keep the installed key equal to the default baseline so parallel tests calling
        // `redact_identifier` never race against a different global key.
        configure_redaction_key(super::DEFAULT_LOCAL_REDACTION_KEY);
        let expected =
            redact_identifier_with_key("subject-canary-99", &super::DEFAULT_LOCAL_REDACTION_KEY);
        let actual = redact_identifier("subject-canary-99");
        assert_eq!(actual, expected);
        assert!(!actual.contains("subject-canary-99"));
    }

    #[tokio::test]
    async fn sync_audit_sink_adapter_offloads_record_and_readiness_and_propagates_failure() {
        let buffered = Arc::new(BufferedAuditSink::new(1).expect("audit buffer"));
        let adapter = SyncAuditSinkAdapter::new(Arc::clone(&buffered) as Arc<dyn AuditSink>);
        assert_eq!(adapter.durability(), AuditDurability::BestEffort);
        assert!(adapter.readiness().await);

        let context = TraceContext::new("req-sync-adapter", "trace-sync-adapter").unwrap();
        let event = AuditEvent::tool_decision(
            &context,
            AuditDecision {
                kind: AuditEventKind::Authorization,
                outcome: AuditOutcome::Allowed,
                subject_id: Some("canary-subject"),
                tenant_id: Some("canary-tenant"),
                policy_version: Some("v1"),
                operation: "oauth.github.callback",
                reason: "session_issued",
                related_event_id: None,
            },
        );
        adapter
            .record(event.clone())
            .await
            .expect("first record fits in capacity 1");
        assert!(
            !adapter.readiness().await,
            "full underlying sink must report not ready asynchronously"
        );
        assert_eq!(
            adapter.record(event).await,
            Err(crate::AuditError::Unavailable),
            "full underlying sink must fail closed"
        );
        let drained = buffered.drain(4);
        assert_eq!(drained.len(), 1);
        assert!(
            !format!("{:?}", drained[0]).contains("canary-subject")
                && !format!("{:?}", drained[0]).contains("canary-tenant")
        );
        assert!(adapter.readiness().await);
    }

    #[test]
    fn operational_metrics_release_active_requests_and_evaluate_alerts() {
        let metrics = OperationalMetrics::default();
        let guard = metrics.start_request();
        metrics.record_request(
            RequestOutcome::Timeout,
            std::time::Duration::from_millis(20),
        );
        metrics.observe_dependency(DependencyOutcome::Failure);
        metrics.observe_audit_failure();
        metrics.observe_readiness_loss();
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.requests_started, 1);
        assert_eq!(snapshot.requests_admitted, 0);
        assert_eq!(snapshot.active_requests, 1);
        assert_eq!(snapshot.timeouts, 1);
        assert_eq!(snapshot.dependency_failures, 0);
        assert_eq!(snapshot.dependency_call_failures, 1);
        assert_eq!(snapshot.request_latency.quantile_millis(95), Some(25));
        assert_eq!(snapshot.request_latency.quantile_millis(101), None);
        let alerts = crate::AlertPolicy::default().evaluate(&snapshot);
        assert!(alerts.iter().any(|alert| {
            alert.kind == crate::AlertKind::AuditSinkFailure
                && alert.severity == crate::AlertSeverity::Critical
        }));
        drop(guard);
        assert_eq!(metrics.snapshot().active_requests, 0);
    }

    #[test]
    fn prometheus_export_uses_fixed_labels_and_cumulative_histogram_buckets() {
        let metrics = OperationalMetrics::default();
        let guard = metrics.start_request();
        metrics.record_request(
            RequestOutcome::Completed,
            std::time::Duration::from_millis(12),
        );
        metrics.record_request(
            RequestOutcome::Timeout,
            std::time::Duration::from_millis(80),
        );
        metrics.observe_tool(crate::ToolOutcome::Denied);
        metrics.observe_dependency(DependencyOutcome::Failure);
        drop(guard);

        let text = metrics.prometheus_text();
        assert!(text.contains("# TYPE aginix_request_outcomes_total counter"));
        assert!(text.contains("aginix_request_outcomes_total{outcome=\"completed\"} 1"));
        assert!(text.contains("aginix_request_duration_seconds_bucket{le=\"0.01\"} 0"));
        assert!(text.contains("aginix_request_duration_seconds_bucket{le=\"0.025\"} 1"));
        assert!(text.contains("aginix_request_duration_seconds_bucket{le=\"0.1\"} 2"));
        assert!(text.contains("aginix_request_duration_seconds_bucket{le=\"+Inf\"} 2"));
        assert!(text.contains("aginix_dependency_outcomes_total{outcome=\"failure\"} 1"));
        assert!(text.contains("aginix_request_outcomes_total{outcome=\"dependency_failure\"} 0"));
        assert!(!text.contains("tenant"));
        assert!(!text.contains("query"));

        // Sub-millisecond duration (10.5ms) must fall into the 25ms (0.025s) bucket in both snapshot and Prometheus text.
        let sub_ms = OperationalMetrics::default();
        sub_ms.record_request(
            RequestOutcome::Completed,
            std::time::Duration::from_micros(10_500),
        );
        let sub_snap = sub_ms.snapshot();
        assert_eq!(sub_snap.request_latency.buckets[0], 0);
        assert_eq!(sub_snap.request_latency.buckets[1], 1);
        let sub_text = sub_ms.prometheus_text();
        assert!(sub_text.contains("aginix_request_duration_seconds_bucket{le=\"0.01\"} 0"));
        assert!(sub_text.contains("aginix_request_duration_seconds_bucket{le=\"0.025\"} 1"));
    }

    #[test]
    fn telemetry_buffer_drops_without_blocking_and_preserves_configured_policy() {
        let metrics = Arc::new(OperationalMetrics::default());
        let buffer = BoundedTelemetryBuffer::new(1, TelemetryDropPolicy::DropNewest)
            .expect("valid telemetry capacity")
            .with_operational_metrics(Arc::clone(&metrics));
        let context = TraceContext::new("request-1", "trace-1").expect("valid context");
        let first = TelemetryRecord {
            context: context.clone(),
            event: TraceEvent::Planned {
                query: "h:first".into(),
            },
        };
        let second = TelemetryRecord {
            context,
            event: TraceEvent::Failed {
                component: "retriever".into(),
                reason: "dependency".into(),
            },
        };
        assert!(buffer.try_record(first));
        assert!(!buffer.try_record(second));
        assert_eq!(buffer.dropped(), 1);
        assert_eq!(metrics.snapshot().telemetry_dropped, 1);
        assert_eq!(buffer.drain(10).len(), 1);
    }

    #[test]
    fn buffered_audit_sink_is_explicitly_non_durable_and_fails_when_full() {
        let sink = BufferedAuditSink::new(1).expect("valid audit capacity");
        let context = TraceContext::new("request-1", "trace-1").expect("valid context");
        let event = crate::observability::AuditEvent::tool_decision(
            &context,
            crate::observability::AuditDecision {
                kind: crate::AuditEventKind::Denial,
                outcome: crate::AuditOutcome::Denied,
                subject_id: Some("subject-1"),
                tenant_id: Some("tenant-a"),
                policy_version: Some("policy-v1"),
                operation: "search",
                reason: "unauthorized",
                related_event_id: None,
            },
        );
        assert_eq!(sink.durability(), AuditDurability::BestEffort);
        assert!(sink.record(event.clone()).is_ok());
        assert_eq!(sink.record(event), Err(crate::AuditError::Unavailable));
        assert!(!sink.readiness());
        assert_eq!(sink.drain(1).len(), 1);
        assert!(sink.readiness());
    }

    #[test]
    fn file_audit_sink_flushes_and_deduplicates_across_reopen() {
        let path = std::env::temp_dir().join(format!(
            "aginix-audit-{}-{}.journal",
            std::process::id(),
            LOCAL_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let context = TraceContext::new("request-file", "trace-file").expect("valid context");
        let event = AuditEvent::tool_decision(
            &context,
            AuditDecision {
                kind: AuditEventKind::Authorization,
                outcome: AuditOutcome::Allowed,
                subject_id: Some("subject-1"),
                tenant_id: Some("tenant-a"),
                policy_version: Some("policy-v1"),
                operation: "search",
                reason: "permission-granted",
                related_event_id: None,
            },
        );
        {
            let sink = FileAuditSink::open(&path).expect("audit journal opens");
            assert_eq!(sink.durability(), AuditDurability::Durable);
            sink.record(event.clone()).expect("audit is flushed");
            sink.record(event.clone()).expect("duplicate is idempotent");
            assert_eq!(sink.persisted_event_count(), 1);
        }
        {
            let sink = FileAuditSink::open(&path).expect("audit journal reopens");
            assert_eq!(sink.persisted_event_count(), 1);
            sink.record(event)
                .expect("replayed duplicate is idempotent");
            assert!(sink.readiness());
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn audit_event_ids_are_random_shaped_and_distinct() {
        let context = TraceContext::new("request-audit", "trace-audit").unwrap();
        let mut ids = BTreeSet::new();
        for _ in 0..64 {
            let event = AuditEvent::tool_decision(
                &context,
                AuditDecision {
                    kind: AuditEventKind::Authorization,
                    outcome: AuditOutcome::Allowed,
                    subject_id: None,
                    tenant_id: None,
                    policy_version: None,
                    operation: "read",
                    reason: "allowed",
                    related_event_id: None,
                },
            );
            let suffix = event.event_id().strip_prefix("audit-").unwrap();
            assert_eq!(suffix.len(), 32);
            assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert!(ids.insert(event.event_id().to_owned()));
        }
    }

    #[test]
    fn new_audit_ids_remain_distinct_from_legacy_ids_after_reopen() {
        let path = std::env::temp_dir().join(format!(
            "aginix-audit-legacy-{}-{}.journal",
            std::process::id(),
            LOCAL_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let context = TraceContext::new("request-legacy", "trace-legacy").unwrap();
        let mut legacy = AuditEvent::tool_decision(
            &context,
            AuditDecision {
                kind: AuditEventKind::Authorization,
                outcome: AuditOutcome::Allowed,
                subject_id: None,
                tenant_id: None,
                policy_version: None,
                operation: "read",
                reason: "allowed",
                related_event_id: None,
            },
        );
        legacy.event_id = "audit-1".into();
        {
            let sink = FileAuditSink::open(&path).unwrap();
            sink.record(legacy).unwrap();
        }
        let new_event = AuditEvent::tool_decision(
            &context,
            AuditDecision {
                kind: AuditEventKind::Denial,
                outcome: AuditOutcome::Denied,
                subject_id: None,
                tenant_id: None,
                policy_version: None,
                operation: "read",
                reason: "denied",
                related_event_id: None,
            },
        );
        assert_eq!(new_event.event_id().len(), "audit-".len() + 32);
        let sink = FileAuditSink::open(&path).unwrap();
        sink.record(new_event).unwrap();
        assert_eq!(sink.persisted_event_count(), 2);
        drop(sink);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn explicit_audit_recovery_reclaims_an_orphaned_lock() {
        let path = std::env::temp_dir().join(format!(
            "aginix-audit-recovery-{}-{}.journal",
            std::process::id(),
            LOCAL_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let lock_path = format!("{}.lock", path.display());
        std::fs::write(&lock_path, b"orphaned owner").expect("orphan lock is created");
        let sink = FileAuditSink::recover_after_owner_stop(&path).expect("lock is reclaimed");
        assert_eq!(sink.persisted_event_count(), 0);
        drop(sink);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(lock_path);
    }

    #[test]
    fn operational_metrics_records_and_exports_revoke_dead_letters() {
        let metrics = OperationalMetrics::default();
        assert_eq!(metrics.snapshot().revoke_dead_letters, 0);

        metrics.observe_revoke_dead_letter();
        metrics.observe_revoke_dead_letter();
        assert_eq!(metrics.snapshot().revoke_dead_letters, 2);

        let text = metrics.prometheus_text();
        assert!(text.contains("# TYPE aginix_revoke_outbox_dead_letters_total counter\n"));
        assert!(text.contains("aginix_revoke_outbox_dead_letters_total 2\n"));
    }

    #[test]
    fn operational_metrics_exports_rerank_degraded_and_span_allowlist_retains_flag() {
        use super::{BTreeMap, SpanAttrValue, TraceSpanRecord};

        let metrics = OperationalMetrics::default();
        assert_eq!(metrics.snapshot().rerank_degraded, 0);

        metrics.record_rerank_degraded();
        metrics.record_rerank_degraded();
        assert_eq!(metrics.snapshot().rerank_degraded, 2);

        let prom = metrics.prometheus_text();
        assert!(prom.contains("# TYPE aginix_rerank_degraded_total counter\n"));
        assert!(prom.contains("aginix_rerank_degraded_total 2\n"));

        let om = metrics.render_openmetrics();
        assert!(om.contains("# TYPE aginix_rerank_degraded counter\n"));
        assert!(om.contains("aginix_rerank_degraded_total 2\n"));

        let mut span = TraceSpanRecord {
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "0123456789abcdef".into(),
            parent_span_id: String::new(),
            request_id: "req-0123456789abcdef".into(),
            service_name: "aginix".into(),
            operation_name: "aginix.reranker.rerank".into(),
            span_kind: "internal".into(),
            tenant_fp: String::new(),
            status_code: "ok".into(),
            http_status: None,
            start_time_us: 0,
            duration_us: 10,
            attributes: BTreeMap::new(),
        };
        span.set_attr("aginix.rerank.degraded", SpanAttrValue::Bool(true));
        assert_eq!(
            span.attributes.get("aginix.rerank.degraded"),
            Some(&SpanAttrValue::Bool(true))
        );
    }

    #[test]
    fn operational_metrics_exports_model_fallback_and_span_allowlist_retains_flag() {
        use super::{BTreeMap, SpanAttrValue, TraceSpanRecord};

        let metrics = OperationalMetrics::default();
        assert_eq!(metrics.snapshot().model_fallback, 0);

        metrics.record_model_fallback();
        metrics.record_model_fallback();
        assert_eq!(metrics.snapshot().model_fallback, 2);

        let prom = metrics.prometheus_text();
        assert!(prom.contains("# TYPE aginix_model_fallback_total counter\n"));
        assert!(prom.contains("aginix_model_fallback_total 2\n"));

        let om = metrics.render_openmetrics();
        assert!(om.contains("# TYPE aginix_model_fallback counter\n"));
        assert!(om.contains("aginix_model_fallback_total 2\n"));

        let mut span = TraceSpanRecord {
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "0123456789abcdef".into(),
            parent_span_id: String::new(),
            request_id: "req-0123456789abcdef".into(),
            service_name: "aginix".into(),
            operation_name: "aginix.synthesis.generate".into(),
            span_kind: "client".into(),
            tenant_fp: String::new(),
            status_code: "ok".into(),
            http_status: None,
            start_time_us: 0,
            duration_us: 10,
            attributes: BTreeMap::new(),
        };
        span.set_attr("aginix.model.fallback_used", SpanAttrValue::Bool(true));
        assert_eq!(
            span.attributes.get("aginix.model.fallback_used"),
            Some(&SpanAttrValue::Bool(true))
        );
    }

    #[test]
    fn operational_metrics_exports_token_budget_and_usage_flush_counters() {
        let metrics = OperationalMetrics::default();
        metrics.record_token_budget_warning();
        metrics.record_token_budget_degraded();
        metrics.record_token_budget_degraded();
        metrics.record_token_budget_rejected();
        metrics.record_usage_flush_dropped(3);

        let snap = metrics.snapshot();
        assert_eq!(snap.token_budget_warnings, 1);
        assert_eq!(snap.token_budget_degraded, 2);
        assert_eq!(snap.token_budget_rejected, 1);
        assert_eq!(snap.usage_flush_dropped, 3);

        let prom = metrics.prometheus_text();
        assert!(prom.contains("aginix_token_budget_warnings_total 1\n"));
        assert!(prom.contains("aginix_token_budget_degraded_total 2\n"));
        assert!(prom.contains("aginix_token_budget_rejected_total 1\n"));
        assert!(prom.contains("aginix_usage_flush_dropped_total 3\n"));
    }
}
