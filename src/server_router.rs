//! Composite Axum router unifying REST delivery, JSON-RPC 2.0, GitHub OAuth, open probes/metrics,
//! and redacted structured access logging.

use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime},
};
use tracing::Instrument as _;

use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State},
    http::{header::HeaderName, HeaderMap, HeaderValue, Method, Uri},
    middleware::{self, Next},
    response::Response,
    routing::{any, get, post},
    Router,
};
use rand::RngCore as _;
use tokio::sync::Semaphore;

use crate::{
    api_key_auth::{
        revocation_ttl_for_expiry, ApiKeyRevocationStore, API_KEY_REVOCATION_TTL_GRACE_SECS,
        DEFAULT_API_KEY_REVOCATION_TTL_SECS,
    },
    async_ports::BoxFuture,
    control_plane::MAX_API_KEY_EXPIRES_AT_UNIX_SECS,
    endpoint::{EndpointBody, EndpointMethod, EndpointRequest},
    http_clients::{DocumentProxyClient, DocumentProxyRequest},
    http_server::{
        build_security_context, endpoint_error, endpoint_request_for_search, endpoint_response,
        extract_bearer_credential, headers_to_map, now_unix_ms, parse_eval_compare_request,
        parse_fingerprint_ids_request, parse_search_request, public_error_json, read_bounded_body,
        resolve_correlation_id, resolve_w3c_trace_context, search_stream_event_sse_frame,
        serialize_admin_status, serialize_effective_config, serialize_fingerprints,
        serialize_identity_projection, serialize_quota_snapshot, AccessLogEntry, BodyReadError,
        HttpRequest, HttpResponse, TrustedProxyPolicy,
    },
    observability::{
        generate_w3c_span_id, now_unix_us, with_active_trace_context, ActiveTraceContext,
        AuditDecision, SpanAttrValue, SpanSink, TraceSpanRecord,
    },
    redis_outbox::{DeadLetterReplayOutcome, RedisGitHubRevokeOutbox, RevokeDeadLetterSummary},
    redis_quota::RedisCommandClient,
    wire::{parse_json, JsonValue},
    AdminReadinessChecks, AdminStatusProjection, AginixError, AsyncAuditSink, AuditEvent,
    AuditEventKind, AuditOutcome, AuditSink, AuthenticatedIdentity, CancellationToken,
    DeliveryEndpoint, EffectiveConfigProjection, IdentityProvider, JsonRpcDeliveryHandler,
    OAuthRouteHandler, PublicAuthProviders, PublicError, PublicErrorCode, QuotaLease, QuotaLimiter,
    ReadinessFailure, SyncAuditSinkAdapter, TraceContext, TransportProtocol,
    TransportSecurityContext,
};

const DEFAULT_MAX_UPLOAD_BYTES: usize = 12 * 1024 * 1024;
const MAX_UPLOAD_MULTIPART_PARTS: usize = 32;
const MAX_UPLOAD_FIELD_BYTES: usize = 64 * 1024;

/// Redacted health probe outcome for the configured external HTTPS reranker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RerankerProbeOutcome {
    /// Configured reranker model name.
    pub model: String,
    /// Whether the reranker endpoint responded successfully.
    pub reachable: bool,
    /// Observed probe round-trip latency in milliseconds.
    pub latency_ms: u64,
    /// Optional redacted status or error code.
    pub status_code: Option<String>,
}

/// Object-safe reranker probe adapter mounted on `POST /v1/admin/reranker/probe`.
pub trait RerankerProbe: Send + Sync {
    /// Executes a bounded connectivity probe against the configured reranker.
    fn probe(&self) -> BoxFuture<'_, RerankerProbeOutcome>;
}

/// Object-safe OAuth revoke dead-letter management adapter mounted on `/v1/admin/revoke-outbox/dead-letters*`.
pub trait RevokeOutboxAdmin: Send + Sync {
    /// Lists up to `limit` redacted dead-letter records (never returns token material).
    fn list_dead_letters(
        &self,
        limit: usize,
    ) -> BoxFuture<'_, crate::Result<Vec<RevokeDeadLetterSummary>>>;
    /// Atomically replays one dead-letter record back to the due queue.
    fn replay_dead_letter(
        &self,
        record_id: &str,
        now_ms: u64,
    ) -> BoxFuture<'_, crate::Result<DeadLetterReplayOutcome>>;
    /// Atomically purges one dead-letter record.
    fn purge_dead_letter(&self, record_id: &str) -> BoxFuture<'_, crate::Result<bool>>;
}

impl<C> RevokeOutboxAdmin for RedisGitHubRevokeOutbox<C>
where
    C: RedisCommandClient + 'static,
{
    fn list_dead_letters(
        &self,
        limit: usize,
    ) -> BoxFuture<'_, crate::Result<Vec<RevokeDeadLetterSummary>>> {
        Box::pin(async move { RedisGitHubRevokeOutbox::list_dead_letters(self, limit).await })
    }

    fn replay_dead_letter(
        &self,
        record_id: &str,
        now_ms: u64,
    ) -> BoxFuture<'_, crate::Result<DeadLetterReplayOutcome>> {
        let id = record_id.to_owned();
        Box::pin(
            async move { RedisGitHubRevokeOutbox::replay_dead_letter(self, &id, now_ms).await },
        )
    }

    fn purge_dead_letter(&self, record_id: &str) -> BoxFuture<'_, crate::Result<bool>> {
        let id = record_id.to_owned();
        Box::pin(async move { RedisGitHubRevokeOutbox::purge_dead_letter(self, &id).await })
    }
}
const MAX_DOCUMENT_BATCH_SIZE: usize = 100;
const MAX_DOCUMENT_ID_BYTES: usize = 256;
const MAX_API_KEY_ID_BYTES: usize = 128;
const MAX_REVOKE_BODY_BYTES: usize = 4096;
const SSE_IDLE_KEEPALIVE_INTERVAL: Duration = Duration::from_millis(500);

/// Callback receiving one redacted [`AccessLogEntry`] per completed HTTP request.
pub type AccessLogSink = Arc<dyn Fn(AccessLogEntry) + Send + Sync>;

/// Cancels the request's [`CancellationToken`] automatically when an in-flight Axum handler future
/// is dropped early (for example when a client disconnects mid-request).
struct DisconnectCancelGuard {
    token: CancellationToken,
    completed: bool,
}

impl DisconnectCancelGuard {
    fn new() -> (Self, CancellationToken) {
        let token = CancellationToken::new();
        (
            Self {
                token: token.clone(),
                completed: false,
            },
            token,
        )
    }

    fn mark_completed(mut self) {
        self.completed = true;
    }
}

impl Drop for DisconnectCancelGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.token.cancel();
        }
    }
}

/// Composite Axum server router sharing one [`DeliveryEndpoint`], one [`JsonRpcDeliveryHandler`],
/// one [`OAuthRouteHandler`], optional [`TrustedProxyPolicy`], and optional [`AsyncAuditSink`].
pub struct CompositeServerRouter<I, Q, OA> {
    endpoint: Arc<DeliveryEndpoint<I, Q>>,
    rpc: Arc<JsonRpcDeliveryHandler<I, Q>>,
    oauth: Arc<OA>,
    oidc: Option<Arc<dyn OAuthRouteHandler>>,
    auth_providers: PublicAuthProviders,
    trusted_proxy: Option<TrustedProxyPolicy>,
    max_body_bytes: usize,
    max_upload_bytes: usize,
    read_timeout: Duration,
    max_connections: Option<usize>,
    business_semaphore: Option<Arc<Semaphore>>,
    audit_sink: Option<Arc<dyn AsyncAuditSink>>,
    effective_config: Option<EffectiveConfigProjection>,
    dynamic_policy: Option<Arc<crate::DynamicPolicyStore>>,
    model_catalog: Option<Arc<crate::ModelProviderCatalog>>,
    reranker_probe: Option<Arc<dyn RerankerProbe>>,
    control_plane_sync: Option<Arc<dyn crate::ControlPlaneSyncTrigger>>,
    revoke_outbox_admin: Option<Arc<dyn RevokeOutboxAdmin>>,
    api_key_revocations: Option<Arc<dyn ApiKeyRevocationStore>>,
    document_proxy: Option<Arc<dyn DocumentProxyClient>>,
    span_sink: Option<Arc<dyn SpanSink>>,
    access_log_sink: AccessLogSink,
    unready: Arc<AtomicBool>,
}

impl<I, Q, OA> Clone for CompositeServerRouter<I, Q, OA> {
    fn clone(&self) -> Self {
        Self {
            endpoint: Arc::clone(&self.endpoint),
            rpc: Arc::clone(&self.rpc),
            oauth: Arc::clone(&self.oauth),
            oidc: self.oidc.clone(),
            auth_providers: self.auth_providers.clone(),
            trusted_proxy: self.trusted_proxy.clone(),
            max_body_bytes: self.max_body_bytes,
            max_upload_bytes: self.max_upload_bytes,
            read_timeout: self.read_timeout,
            max_connections: self.max_connections,
            business_semaphore: self.business_semaphore.clone(),
            audit_sink: self.audit_sink.clone(),
            effective_config: self.effective_config.clone(),
            dynamic_policy: self.dynamic_policy.clone(),
            model_catalog: self.model_catalog.clone(),
            reranker_probe: self.reranker_probe.clone(),
            control_plane_sync: self.control_plane_sync.clone(),
            revoke_outbox_admin: self.revoke_outbox_admin.clone(),
            api_key_revocations: self.api_key_revocations.clone(),
            document_proxy: self.document_proxy.clone(),
            span_sink: self.span_sink.clone(),
            access_log_sink: Arc::clone(&self.access_log_sink),
            unready: Arc::clone(&self.unready),
        }
    }
}

impl<I, Q, OA> fmt::Debug for CompositeServerRouter<I, Q, OA> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompositeServerRouter")
            .field("endpoint", &"<redacted>")
            .field("oauth", &"<redacted>")
            .field("oidc_enabled", &self.oidc.is_some())
            .field("auth_providers", &self.auth_providers)
            .field("trusted_proxy", &self.trusted_proxy)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_upload_bytes", &self.max_upload_bytes)
            .field("read_timeout", &self.read_timeout)
            .field("max_connections", &self.max_connections)
            .field("audit_enabled", &self.audit_sink.is_some())
            .field(
                "api_key_revocations_enabled",
                &self.api_key_revocations.is_some(),
            )
            .field("document_proxy_enabled", &self.document_proxy.is_some())
            .field("unready", &self.unready.load(Ordering::Acquire))
            .finish()
    }
}

impl<I, Q, OA> CompositeServerRouter<I, Q, OA>
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    /// Builds a validated composite router over a shared [`DeliveryEndpoint`] and OAuth handler.
    pub fn new(
        endpoint: Arc<DeliveryEndpoint<I, Q>>,
        oauth: OA,
        max_body_bytes: usize,
        trusted_proxy: Option<TrustedProxyPolicy>,
    ) -> crate::Result<Self> {
        if max_body_bytes == 0 {
            return Err(AginixError::InvalidRequest(
                "HTTP body limit must be positive".into(),
            ));
        }
        if let Some(policy) = &trusted_proxy {
            policy
                .validate()
                .map_err(|error| AginixError::InvalidRequest(error.to_string()))?;
        }
        let mut rpc = JsonRpcDeliveryHandler::from_shared(Arc::clone(&endpoint), max_body_bytes)?;
        if let Some(policy) = &trusted_proxy {
            rpc = rpc.with_trusted_proxy(policy.clone())?;
        }
        let default_log: AccessLogSink = Arc::new(|entry| {
            tracing::info!(
                target: "aginix::access",
                ts_unix_ms = u64::try_from(entry.ts_unix_ms).unwrap_or(u64::MAX),
                method = %entry.method,
                path = %entry.path,
                status = entry.status,
                latency_ms = u64::try_from(entry.latency_ms).unwrap_or(u64::MAX),
                request_id = %entry.request_id,
                trace_id = %entry.trace_id,
                span_id = %entry.span_id,
                "http_request"
            );
        });
        Ok(Self {
            endpoint,
            rpc: Arc::new(rpc),
            oauth: Arc::new(oauth),
            oidc: None,
            auth_providers: PublicAuthProviders::default(),
            trusted_proxy,
            max_body_bytes,
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES.max(max_body_bytes),
            read_timeout: Duration::from_secs(10),
            max_connections: None,
            business_semaphore: None,
            audit_sink: None,
            effective_config: None,
            dynamic_policy: None,
            model_catalog: None,
            reranker_probe: None,
            control_plane_sync: None,
            revoke_outbox_admin: None,
            api_key_revocations: None,
            document_proxy: None,
            span_sink: None,
            access_log_sink: default_log,
            unready: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Attaches a non-blocking [`SpanSink`] for emitting redacted HTTP server spans.
    pub fn with_span_sink(mut self, sink: Arc<dyn SpanSink>) -> Self {
        self.span_sink = Some(sink);
        self
    }

    /// Sets the maximum time permitted to ingest a request body before returning `408`.
    pub fn with_read_timeout(mut self, read_timeout: Duration) -> crate::Result<Self> {
        if read_timeout.is_zero() {
            return Err(AginixError::InvalidRequest(
                "HTTP read timeout must be positive".into(),
            ));
        }
        self.read_timeout = read_timeout;
        Ok(self)
    }

    /// Sets the maximum concurrently active business and OAuth requests (`/v1/search`, `/rpc`,
    /// `/auth/github/*`). Operational routes (`/healthz`, `/readyz`, `/metrics`) always bypass
    /// this concurrency limit.
    pub fn with_max_connections(mut self, max_connections: usize) -> crate::Result<Self> {
        if max_connections == 0 {
            return Err(AginixError::InvalidRequest(
                "HTTP max_connections must be positive".into(),
            ));
        }
        self.max_connections = Some(max_connections);
        Ok(self)
    }

    pub(crate) fn set_max_connections(&mut self, max_connections: usize) {
        if max_connections > 0 {
            self.max_connections = Some(max_connections);
        }
    }

    /// Attaches an optional durable [`AuditSink`] whose readiness is aggregated into `/readyz`.
    pub fn with_audit_sink(mut self, audit_sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(Arc::new(SyncAuditSinkAdapter::new(audit_sink)));
        self
    }

    /// Attaches an optional asynchronous [`AsyncAuditSink`] whose readiness is aggregated into `/readyz`.
    pub fn with_async_audit_sink(mut self, audit_sink: Arc<dyn AsyncAuditSink>) -> Self {
        self.audit_sink = Some(audit_sink);
        self
    }

    /// Attaches a read-only, secret-redacted configuration summary served on `GET /v1/admin/config`.
    pub fn with_effective_config(mut self, config: EffectiveConfigProjection) -> Self {
        self.effective_config = Some(config);
        self
    }

    /// Attaches a dynamic control-plane store so `/v1/admin/config` reflects live synced state.
    pub fn with_dynamic_policy(mut self, store: Arc<crate::DynamicPolicyStore>) -> Self {
        self.dynamic_policy = Some(store);
        self
    }

    /// Attaches a pre-registered [`crate::ModelProviderCatalog`] serving `/v1/admin/models` and live probes.
    pub fn with_model_catalog(mut self, catalog: Arc<crate::ModelProviderCatalog>) -> Self {
        self.model_catalog = Some(catalog);
        self
    }

    /// Attaches an on-demand sync trigger invoked by `POST /v1/admin/control-plane/sync`.
    pub fn with_control_plane_sync(
        mut self,
        trigger: Arc<dyn crate::ControlPlaneSyncTrigger>,
    ) -> Self {
        self.control_plane_sync = Some(trigger);
        self
    }

    /// Attaches an optional HTTPS reranker probe invoked by `POST /v1/admin/reranker/probe`.
    pub fn with_reranker_probe(mut self, probe: Arc<dyn RerankerProbe>) -> Self {
        self.reranker_probe = Some(probe);
        self
    }

    /// Attaches an optional Redis OAuth revoke dead-letter admin handle.
    pub fn with_revoke_outbox_admin(mut self, admin: Arc<dyn RevokeOutboxAdmin>) -> Self {
        self.revoke_outbox_admin = Some(admin);
        self
    }

    /// Attaches a cluster-wide instant API key revocation store served by
    /// `POST /v1/admin/api-keys/:key_id/revoke`.
    pub fn with_api_key_revocation_store(mut self, store: Arc<dyn ApiKeyRevocationStore>) -> Self {
        self.api_key_revocations = Some(store);
        self
    }

    /// Attaches an outbound tenant document proxy forwarding `/v1/documents*` to `search-gateway`.
    pub fn with_document_proxy(mut self, client: Arc<dyn DocumentProxyClient>) -> Self {
        self.document_proxy = Some(client);
        self
    }

    /// Sets the maximum multipart upload payload size accepted by `POST /v1/documents/upload`.
    pub fn with_max_upload_bytes(mut self, max_upload_bytes: usize) -> crate::Result<Self> {
        if max_upload_bytes == 0 {
            return Err(AginixError::InvalidRequest(
                "HTTP max_upload_bytes must be positive".into(),
            ));
        }
        self.max_upload_bytes = max_upload_bytes;
        Ok(self)
    }

    /// Attaches an optional OIDC SSO route handler serving `/auth/oidc/*`.
    pub fn with_oidc_handler<H>(mut self, handler: H) -> Self
    where
        H: OAuthRouteHandler + 'static,
    {
        self.oidc = Some(Arc::new(handler));
        self
    }

    /// Configures the public non-secret authentication provider summary served on
    /// `GET /v1/auth/providers`.
    pub fn with_auth_providers(mut self, providers: PublicAuthProviders) -> Self {
        self.auth_providers = providers;
        self
    }

    /// Overrides the access log sink (defaults to printing single-line JSON to stdout).
    pub fn with_access_log_sink(mut self, sink: AccessLogSink) -> Self {
        self.access_log_sink = sink;
        self
    }

    /// Returns the shared [`DeliveryEndpoint`] for lifecycle and metrics inspection.
    pub fn endpoint(&self) -> &DeliveryEndpoint<I, Q> {
        &self.endpoint
    }

    /// Marks `/readyz` as unready (`503`) immediately without flipping the delivery service into
    /// draining mode, allowing residual requests arriving during the pre-drain window to be served
    /// while orchestration removes this replica from endpoints.
    pub fn mark_unready(&self) {
        self.unready.store(true, Ordering::Release);
    }

    /// Starts draining new requests on the shared delivery lifecycle.
    pub fn begin_draining(&self) {
        self.endpoint.service().begin_draining();
    }

    /// Converts this composite router into a runnable Axum [`Router`].
    pub fn into_axum_router(mut self) -> Router {
        let business_semaphore = self
            .max_connections
            .map(|limit| Arc::new(Semaphore::new(limit)));
        self.business_semaphore = business_semaphore.clone();
        let state = Arc::new(self);
        let log_sink = Arc::clone(&state.access_log_sink);
        let span_sink = state.span_sink.clone();

        let operational_router = Router::new()
            .route("/healthz", get(handle_healthz::<I, Q, OA>))
            .route("/readyz", get(handle_readyz::<I, Q, OA>))
            .route("/metrics", get(handle_metrics::<I, Q, OA>));

        let mut business_router = Router::new()
            .route("/v1/search", post(handle_search::<I, Q, OA>))
            .route("/v1/eval/compare", post(handle_eval_compare::<I, Q, OA>))
            .route("/v1/auth/me", get(handle_auth_me::<I, Q, OA>))
            .route("/v1/auth/providers", get(handle_auth_providers::<I, Q, OA>))
            .route("/v1/admin/quota", get(handle_admin_quota::<I, Q, OA>))
            .route("/v1/admin/status", get(handle_admin_status::<I, Q, OA>))
            .route("/v1/admin/config", get(handle_admin_config::<I, Q, OA>))
            .route("/v1/admin/models", get(handle_admin_models::<I, Q, OA>))
            .route(
                "/v1/admin/models/:provider_id/probe",
                post(handle_admin_model_probe::<I, Q, OA>),
            )
            .route(
                "/v1/admin/reranker/probe",
                post(handle_admin_reranker_probe::<I, Q, OA>),
            )
            .route(
                "/v1/admin/control-plane/sync",
                post(handle_admin_control_plane_sync::<I, Q, OA>),
            )
            .route(
                "/v1/admin/revoke-outbox/dead-letters",
                get(handle_admin_list_revoke_dlq::<I, Q, OA>),
            )
            .route(
                "/v1/admin/revoke-outbox/dead-letters/:record_id/replay",
                post(handle_admin_replay_revoke_dlq::<I, Q, OA>),
            )
            .route(
                "/v1/admin/revoke-outbox/dead-letters/:record_id",
                axum::routing::delete(handle_admin_purge_revoke_dlq::<I, Q, OA>),
            )
            .route(
                "/v1/admin/api-keys/:key_id/revoke",
                post(handle_admin_revoke_api_key::<I, Q, OA>),
            )
            .route(
                "/v1/admin/fingerprint-ids",
                post(handle_admin_fingerprint_ids::<I, Q, OA>),
            )
            .route(
                "/v1/documents",
                get(handle_documents_list::<I, Q, OA>).post(handle_documents_upsert::<I, Q, OA>),
            )
            .route(
                "/v1/documents/upload",
                post(handle_documents_upload::<I, Q, OA>),
            )
            .route(
                "/v1/documents/:id",
                get(handle_documents_get::<I, Q, OA>).delete(handle_documents_delete::<I, Q, OA>),
            )
            .route("/rpc", post(handle_rpc::<I, Q, OA>))
            .route("/auth/github/*tail", any(handle_oauth::<I, Q, OA>))
            .route("/auth/oidc/*tail", any(handle_oidc::<I, Q, OA>))
            .layer(DefaultBodyLimit::max(
                state.max_body_bytes.max(state.max_upload_bytes),
            ));

        let stream_router = Router::new()
            .route("/v1/search/stream", post(handle_search_stream::<I, Q, OA>))
            .layer(DefaultBodyLimit::max(
                state.max_body_bytes.max(state.max_upload_bytes),
            ));

        if let Some(semaphore) = business_semaphore {
            business_router =
                business_router.layer(middleware::from_fn(move |req: Request, next: Next| {
                    let semaphore = Arc::clone(&semaphore);
                    async move {
                        let Ok(_permit) = semaphore.try_acquire_owned() else {
                            return HttpResponse::json(
                                503,
                                public_error_json(PublicError {
                                    code: PublicErrorCode::DependencyFailure,
                                    retryable: true,
                                }),
                            )
                            .into_axum_response();
                        };
                        next.run(req).await
                    }
                }));
        }

        operational_router
            .merge(business_router)
            .merge(stream_router)
            .layer(middleware::from_fn(move |req: Request, next: Next| {
                let log_sink = Arc::clone(&log_sink);
                let span_sink = span_sink.clone();
                access_log_middleware(req, next, log_sink, span_sink)
            }))
            .with_state(state)
    }
}

async fn access_log_middleware(
    mut request: Request,
    next: Next,
    log_sink: AccessLogSink,
    span_sink: Option<Arc<dyn SpanSink>>,
) -> Response {
    let started = Instant::now();
    let start_us = now_unix_us();
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let request_id = resolve_correlation_id(request.headers(), "x-request-id", "req")
        .unwrap_or_else(|_| crate::http_server::generate_correlation_id("req"));
    let (trace_id, parent_span_id, trace_flags, invalid_tp) =
        resolve_w3c_trace_context(request.headers());
    let span_id = generate_w3c_span_id();
    let active_ctx = ActiveTraceContext {
        request_id: request_id.clone(),
        trace_id: trace_id.clone(),
        span_id: span_id.clone(),
        parent_span_id: parent_span_id.clone(),
        trace_flags,
        tenant_fp: None,
    };
    let traceparent_val = active_ctx.traceparent();
    if !request.headers().contains_key("x-request-id") {
        if let Ok(value) = HeaderValue::from_str(&request_id) {
            request
                .headers_mut()
                .insert(HeaderName::from_static("x-request-id"), value);
        }
    }
    if let Ok(value) = HeaderValue::from_str(&trace_id) {
        request
            .headers_mut()
            .insert(HeaderName::from_static("x-trace-id"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&traceparent_val) {
        request
            .headers_mut()
            .insert(HeaderName::from_static("traceparent"), value);
    }

    let route_name = classify_aginix_route(&path);
    let span = tracing::info_span!(
        "aginix.http",
        request_id = %request_id,
        trace_id = %trace_id,
        span_id = %span_id,
        method = %method,
        route = %route_name,
    );
    let mut response = with_active_trace_context(active_ctx, next.run(request))
        .instrument(span)
        .await;
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&trace_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-trace-id"), value);
    }
    if let Ok(value) = HeaderValue::from_str(&traceparent_val) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("traceparent"), value);
    }

    let elapsed = started.elapsed();
    let status = response.status().as_u16();
    if let Some(sink) = &span_sink {
        if !matches!(route_name, "healthz" | "readyz" | "metrics") {
            let mut rec = TraceSpanRecord {
                trace_id: trace_id.clone(),
                span_id: span_id.clone(),
                parent_span_id: parent_span_id.unwrap_or_default(),
                request_id: request_id.clone(),
                service_name: "aginix".into(),
                operation_name: format!("aginix.http.{route_name}"),
                span_kind: "server".into(),
                tenant_fp: String::new(),
                status_code: if status >= 400 {
                    "error".into()
                } else {
                    "ok".into()
                },
                http_status: Some(status),
                start_time_us: start_us,
                duration_us: elapsed.as_micros().min(i64::MAX as u128) as i64,
                attributes: BTreeMap::new(),
            };
            rec.set_attr("http.method", SpanAttrValue::String(method.clone()));
            rec.set_attr("http.route", SpanAttrValue::String(route_name.into()));
            rec.set_attr("http.status_code", SpanAttrValue::Int(i64::from(status)));
            if invalid_tp {
                rec.set_attr("aginix.invalid_traceparent", SpanAttrValue::Bool(true));
            }
            let _ = sink.try_record(rec);
        }
    }
    let entry = AccessLogEntry {
        ts_unix_ms: now_unix_ms(),
        method,
        path,
        status,
        latency_ms: elapsed.as_millis(),
        request_id,
        trace_id,
        span_id,
    };
    (log_sink)(entry);
    response
}

fn classify_aginix_route(path: &str) -> &'static str {
    match path {
        "/healthz" => "healthz",
        "/readyz" => "readyz",
        "/metrics" => "metrics",
        "/v1/search" => "search",
        "/v1/search/stream" => "search_stream",
        "/rpc" => "rpc",
        "/v1/auth/me" => "auth_me",
        "/v1/auth/providers" => "auth_providers",
        "/v1/admin/quota" => "admin_quota",
        "/v1/admin/status" => "admin_status",
        "/v1/admin/config" => "admin_config",
        "/v1/admin/models" => "admin_models",
        "/v1/admin/control-plane/sync" => "admin_cp_sync",
        "/v1/admin/reranker/probe" => "admin_reranker_probe",
        "/v1/admin/revoke-outbox/dead-letters" => "admin_revoke_dlq",
        "/v1/admin/fingerprint-ids" => "admin_fingerprints",
        "/v1/documents" => "documents",
        "/v1/documents/upload" => "documents_upload",
        p if p.starts_with("/v1/documents/") => "documents_item",
        p if p.starts_with("/v1/admin/api-keys/") => "admin_api_key_revoke",
        p if p.starts_with("/v1/admin/revoke-outbox/dead-letters/") => "admin_revoke_dlq",
        p if p.starts_with("/auth/github/") => "oauth",
        p if p.starts_with("/auth/oidc/") => "oidc",
        p if p.starts_with("/v1/admin/models/") => "admin_model_probe",
        _ => "other",
    }
}

async fn handle_healthz<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let resp = state
        .endpoint
        .handle(EndpointRequest {
            protocol: TransportProtocol::Http,
            method: EndpointMethod::Get,
            path: "/healthz".into(),
            security: direct_probe_context(),
            body: EndpointBody::Empty,
        })
        .await;
    endpoint_response(resp).into_axum_response()
}

async fn handle_readyz<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if state.unready.load(Ordering::Acquire) {
        return HttpResponse::json(503, "{\"status\":\"not_ready\"}".into()).into_axum_response();
    }
    let resp = state
        .endpoint
        .handle(EndpointRequest {
            protocol: TransportProtocol::Http,
            method: EndpointMethod::Get,
            path: "/readyz".into(),
            security: direct_probe_context(),
            body: EndpointBody::Empty,
        })
        .await;
    if resp.status != 200 {
        return endpoint_response(resp).into_axum_response();
    }
    let oauth_ready = state.oauth.readiness().await;
    let oidc_ready = match &state.oidc {
        Some(handler) => handler.readiness().await,
        None => true,
    };
    let audit_ready = match &state.audit_sink {
        Some(sink) => sink.readiness().await,
        None => true,
    };
    let revocations_ready = match &state.api_key_revocations {
        Some(store) => store.readiness().await,
        None => true,
    };
    if !oauth_ready || !oidc_ready || !audit_ready || !revocations_ready {
        return HttpResponse::json(503, "{\"status\":\"not_ready\"}".into()).into_axum_response();
    }
    endpoint_response(resp).into_axum_response()
}

async fn handle_metrics<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let wants_openmetrics = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| {
            accept
                .to_ascii_lowercase()
                .contains("application/openmetrics-text")
        });
    let resp = state
        .endpoint
        .handle(EndpointRequest {
            protocol: TransportProtocol::Http,
            method: EndpointMethod::Get,
            path: "/metrics".into(),
            security: direct_probe_context(),
            body: EndpointBody::Empty,
        })
        .await;
    if wants_openmetrics && resp.status == 200 {
        let mut om = HttpResponse::openmetrics(
            200,
            state
                .endpoint
                .service()
                .operational_metrics()
                .render_openmetrics(),
        );
        om.headers.push(("cache-control".into(), "no-store".into()));
        return om.into_axum_response();
    }
    endpoint_response(resp).into_axum_response()
}

async fn handle_search<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(error) => {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    };
    if let Err(error) = state.endpoint.check_transport_security(&security) {
        guard.mark_completed();
        return endpoint_response(endpoint_error(error)).into_axum_response();
    }
    let body = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
        Ok(body) => body,
        Err(error) => {
            guard.mark_completed();
            return body_read_error_response(error).into_axum_response();
        }
    };
    let service = state.endpoint.service();
    let search = match parse_search_request(
        &headers,
        &body,
        service.max_timeout(),
        service.max_limit(),
        cancellation,
    ) {
        Ok(search) => search,
        Err(error) => {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    };
    let resp = state
        .endpoint
        .handle(endpoint_request_for_search(security, search))
        .await;
    guard.mark_completed();
    endpoint_response(resp).into_axum_response()
}

async fn handle_eval_compare<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let identity = match authorize_any_admin_permission(&state, peer, &headers, &["eval:run"]).await
    {
        Ok(id) => id,
        Err(response) => {
            guard.mark_completed();
            return response;
        }
    };
    if !identity.permissions().iter().any(|p| p == "search:read") {
        guard.mark_completed();
        return redacted_oauth_error(
            403,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(error) => {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    };
    let body = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
        Ok(body) => body,
        Err(error) => {
            guard.mark_completed();
            return body_read_error_response(error).into_axum_response();
        }
    };
    let service = state.endpoint.service();
    let (search, overrides) = match parse_eval_compare_request(
        &headers,
        &body,
        service.max_timeout(),
        service.max_limit(),
        cancellation,
    ) {
        Ok(pair) => pair,
        Err(error) => {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    };
    if overrides.chat_provider_id.is_some() || overrides.chat_model.is_some() {
        let Some(catalog) = state.model_catalog.as_ref() else {
            guard.mark_completed();
            return endpoint_response(endpoint_error(AginixError::InvalidRequest(
                "no synthesis provider catalog configured".into(),
            )))
            .into_axum_response();
        };
        if let Err(error) = catalog.validate_eval_model_override(
            identity.tenant_id(),
            overrides.chat_provider_id.as_deref(),
            overrides.chat_model.as_deref(),
        ) {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    }
    if let Some(profile_id) = overrides.prompt_profile_id.as_deref() {
        let exists = state
            .dynamic_policy
            .as_ref()
            .and_then(|store| store.prompt_profile(profile_id))
            .is_some();
        if !exists {
            guard.mark_completed();
            return endpoint_response(endpoint_error(AginixError::InvalidRequest(
                "unknown prompt_profile_id in eval compare overrides".into(),
            )))
            .into_axum_response();
        }
    }
    let resp = crate::with_eval_compare_overrides(
        overrides,
        state
            .endpoint
            .handle(endpoint_request_for_search(security, search)),
    )
    .await;
    guard.mark_completed();
    let mut http_resp = endpoint_response(resp);
    http_resp
        .headers
        .push(("cache-control".into(), "no-store".into()));
    http_resp.into_axum_response()
}

struct SseEventStream {
    rx: tokio::sync::mpsc::Receiver<crate::PublicSearchStreamEvent>,
    cancel_guard: Option<DisconnectCancelGuard>,
    connection_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    keepalive: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl tokio_stream::Stream for SseEventStream {
    type Item = std::result::Result<axum::body::Bytes, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::future::Future as _;
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(event)) => {
                self.keepalive
                    .as_mut()
                    .reset(tokio::time::Instant::now() + SSE_IDLE_KEEPALIVE_INTERVAL);
                let is_terminal = matches!(
                    event,
                    crate::PublicSearchStreamEvent::Done { .. }
                        | crate::PublicSearchStreamEvent::GroundingRejected { .. }
                        | crate::PublicSearchStreamEvent::Error { .. }
                );
                let frame = search_stream_event_sse_frame(&event);
                if is_terminal {
                    if let Some(guard) = self.cancel_guard.take() {
                        guard.mark_completed();
                    }
                    self.connection_permit.take();
                }
                std::task::Poll::Ready(Some(Ok(axum::body::Bytes::from(frame))))
            }
            std::task::Poll::Ready(None) => {
                if let Some(guard) = self.cancel_guard.take() {
                    guard.mark_completed();
                }
                self.connection_permit.take();
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Pending => match self.keepalive.as_mut().poll(cx) {
                std::task::Poll::Ready(()) => {
                    self.keepalive
                        .as_mut()
                        .reset(tokio::time::Instant::now() + SSE_IDLE_KEEPALIVE_INTERVAL);
                    std::task::Poll::Ready(Some(Ok(axum::body::Bytes::from_static(
                        b": keepalive\n\n",
                    ))))
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            },
        }
    }
}

async fn handle_search_stream<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let connection_permit = match &state.business_semaphore {
        Some(semaphore) => match Arc::clone(semaphore).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                return HttpResponse::json(
                    503,
                    public_error_json(PublicError {
                        code: PublicErrorCode::DependencyFailure,
                        retryable: true,
                    }),
                )
                .into_axum_response();
            }
        },
        None => None,
    };
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(error) => {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    };
    if let Err(error) = state.endpoint.check_transport_security(&security) {
        guard.mark_completed();
        return endpoint_response(endpoint_error(error)).into_axum_response();
    }
    // Apply `read_timeout` strictly to request body ingestion, never to SSE response streaming.
    let body = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
        Ok(body) => body,
        Err(error) => {
            guard.mark_completed();
            return body_read_error_response(error).into_axum_response();
        }
    };
    let service = state.endpoint.service();
    let search = match parse_search_request(
        &headers,
        &body,
        service.max_timeout(),
        service.max_limit(),
        cancellation,
    ) {
        Ok(search) => search,
        Err(error) => {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    };
    let rx = match service.search_stream(search).await {
        Ok(rx) => rx,
        Err(error) => {
            guard.mark_completed();
            return endpoint_response(endpoint_error(error)).into_axum_response();
        }
    };
    let stream = SseEventStream {
        rx,
        cancel_guard: Some(guard),
        connection_permit,
        keepalive: Box::pin(tokio::time::sleep(SSE_IDLE_KEEPALIVE_INTERVAL)),
    };
    let mut builder = axum::http::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache, no-store")
        .header("x-accel-buffering", "no");
    if let Some(headers_mut) = builder.headers_mut() {
        headers_mut.insert(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        );
    }
    builder.body(Body::from_stream(stream)).unwrap_or_else(|_| {
        HttpResponse::json(
            500,
            public_error_json(PublicError {
                code: PublicErrorCode::InternalFailure,
                retryable: false,
            }),
        )
        .into_axum_response()
    })
}

async fn handle_auth_me<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(_) => {
            return redacted_oauth_error(
                401,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    };
    if state.endpoint.check_transport_security(&security).is_err() {
        return redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    let service = state.endpoint.service();
    if service.is_draining() {
        return redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response();
    }
    let credential = match extract_bearer_credential(&headers) {
        Ok(credential) => credential,
        Err(_) => {
            return redacted_oauth_error(
                401,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    };
    let request_id = match resolve_correlation_id(&headers, "x-request-id", "req") {
        Ok(id) => id,
        Err(_) => {
            return redacted_oauth_error(
                400,
                PublicError {
                    code: PublicErrorCode::InvalidRequest,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    };
    let (trace_id, _, _, _) = resolve_w3c_trace_context(&headers);
    match service
        .introspect_identity(&credential, &request_id, &trace_id)
        .await
    {
        Ok(projection) => {
            let mut response = HttpResponse::json(200, serialize_identity_projection(&projection));
            response
                .headers
                .push(("cache-control".into(), "no-store".into()));
            response.into_axum_response()
        }
        Err(AginixError::Unauthorized) => redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response(),
        Err(_) => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    }
}

async fn authenticate_admin_request<I, Q, OA>(
    state: &CompositeServerRouter<I, Q, OA>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    allow_draining: bool,
) -> std::result::Result<AuthenticatedIdentity, Response>
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = build_security_context(headers, peer_addr, state.trusted_proxy.as_ref())
        .map_err(|_| {
            redacted_oauth_error(
                401,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response()
        })?;
    if state.endpoint.check_transport_security(&security).is_err() {
        return Err(redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response());
    }
    let service = state.endpoint.service();
    if !allow_draining && service.is_draining() {
        return Err(redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response());
    }
    let credential = extract_bearer_credential(headers).map_err(|_| {
        redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response()
    })?;
    let request_id = resolve_correlation_id(headers, "x-request-id", "req").map_err(|_| {
        redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response()
    })?;
    let (trace_id, _, _, _) = resolve_w3c_trace_context(headers);
    let auth_result = if allow_draining {
        service
            .authenticate_admin_allow_draining(&credential, &request_id, &trace_id)
            .await
    } else {
        service
            .authenticate_admin(&credential, &request_id, &trace_id)
            .await
    };
    auth_result.map_err(|err| match err {
        AginixError::Unauthorized => redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response(),
        _ => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    })
}

async fn authorize_admin_request<I, Q, OA>(
    state: &CompositeServerRouter<I, Q, OA>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    required_permission: &str,
    allow_draining: bool,
) -> std::result::Result<AuthenticatedIdentity, Response>
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity = authenticate_admin_request(state, peer, headers, allow_draining).await?;
    if !identity
        .permissions()
        .iter()
        .any(|perm| perm == required_permission)
    {
        return Err(redacted_oauth_error(
            403,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response());
    }
    Ok(identity)
}

async fn handle_admin_quota<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity = match authorize_admin_request(&state, peer, &headers, "quota:read", false).await
    {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    match state
        .endpoint
        .service()
        .quota_snapshot(identity.tenant_id())
        .await
    {
        Ok(Some(snapshot)) => {
            let mut resp = HttpResponse::json(200, serialize_quota_snapshot(&snapshot));
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            resp.into_axum_response()
        }
        Ok(None) => redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response(),
        Err(_) => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    }
}

async fn handle_admin_status<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if let Err(response) = authorize_admin_request(&state, peer, &headers, "ops:read", true).await {
        return response;
    }
    let service = state.endpoint.service();
    let (lifecycle_ok, identity_ok, quota_ok, runtime_ok) = service.readiness_checks().await;
    let revocations_ok = match &state.api_key_revocations {
        Some(store) => store.readiness().await,
        None => true,
    };
    let identity_ok = identity_ok && revocations_ok;
    let oidc_ok = match &state.oidc {
        Some(handler) => handler.readiness().await,
        None => true,
    };
    let oauth_ok = state.oauth.readiness().await && oidc_ok;
    let audit_ok = match &state.audit_sink {
        Some(sink) => sink.readiness().await,
        None => true,
    };
    let draining = service.is_draining() || state.unready.load(Ordering::Acquire);
    let mut failures = Vec::new();
    if draining || !lifecycle_ok {
        failures.push(ReadinessFailure::Draining);
    }
    if !identity_ok || !oauth_ok {
        failures.push(ReadinessFailure::IdentityProvider);
    }
    if !quota_ok {
        failures.push(ReadinessFailure::QuotaBackend);
    }
    if !runtime_ok {
        failures.push(ReadinessFailure::SearchBackend);
    }
    if !audit_ok {
        failures.push(ReadinessFailure::AuditSink);
    }
    let projection = AdminStatusProjection {
        ready: failures.is_empty(),
        draining,
        failures,
        checks: AdminReadinessChecks {
            lifecycle: lifecycle_ok && !draining,
            identity: identity_ok,
            quota: quota_ok,
            runtime: runtime_ok,
            oauth: oauth_ok,
            audit: audit_ok,
        },
    };
    let mut resp = HttpResponse::json(200, serialize_admin_status(&projection));
    resp.headers
        .push(("cache-control".into(), "no-store".into()));
    resp.into_axum_response()
}

async fn handle_admin_config<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if let Err(response) =
        authorize_admin_request(&state, peer, &headers, "policy:read", false).await
    {
        return response;
    }
    let Some(base_config) = &state.effective_config else {
        return redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    };
    let mut config = base_config.clone();
    if let Some(store) = &state.dynamic_policy {
        config.control_plane_revision = store.revision();
        config.control_plane_sync_lag_secs = store.sync_lag_secs();
        let dynamic_mappings = store.dynamic_org_mappings();
        if !dynamic_mappings.is_empty() {
            config.organization_mappings = dynamic_mappings
                .into_iter()
                .filter(|m| m.enabled)
                .map(|m| crate::EffectiveOrgMappingProjection {
                    provider: m.provider,
                    organization: m.organization,
                    tenant_id: m.tenant_id,
                    permissions: m.permissions,
                    data_scopes: m.data_scopes,
                })
                .collect();
        }
    }
    let mut resp = HttpResponse::json(200, serialize_effective_config(&config));
    resp.headers
        .push(("cache-control".into(), "no-store".into()));
    resp.into_axum_response()
}

async fn authorize_any_admin_permission<I, Q, OA>(
    state: &CompositeServerRouter<I, Q, OA>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    accepted_permissions: &[&str],
) -> std::result::Result<crate::AuthenticatedIdentity, Response>
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity = authenticate_admin_request(state, peer, headers, false).await?;
    if accepted_permissions
        .iter()
        .any(|perm| identity.permissions().iter().any(|granted| granted == perm))
    {
        return Ok(identity);
    }
    Err(redacted_oauth_error(
        403,
        PublicError {
            code: PublicErrorCode::Unauthorized,
            retryable: false,
        },
    )
    .into_axum_response())
}

async fn handle_admin_models<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity = match authorize_any_admin_permission(
        &state,
        peer,
        &headers,
        &["model:read", "policy:read", "ops:read", "search:read"],
    )
    .await
    {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let can_view_catalog = identity
        .permissions()
        .iter()
        .any(|perm| matches!(perm.as_str(), "model:read" | "policy:read" | "ops:read"));
    let (providers, active) = match &state.model_catalog {
        Some(catalog) => (
            catalog.list_providers(),
            catalog.resolve_tenant_model(identity.tenant_id()),
        ),
        None => (Vec::new(), None),
    };
    let synthesis_enabled = active.is_some() || !providers.is_empty();
    let visible_providers = if can_view_catalog {
        providers.as_slice()
    } else {
        &[]
    };
    let providers_json: Vec<serde_json::Value> = visible_providers
        .iter()
        .map(|p| {
            serde_json::json!({
                "provider_id": p.provider_id,
                "display_name": p.display_name,
                "default_model": p.default_model,
                "allowed_models": p.allowed_models,
                "secret_source": p.secret_source,
                "timeout_secs": p.timeout_secs,
            })
        })
        .collect();
    let active_json = active.map(|(pid, model)| {
        serde_json::json!({
            "provider_id": pid,
            "model": model,
        })
    });
    let reranker_json = if can_view_catalog {
        state.effective_config.as_ref().map(|cfg| {
            serde_json::json!({
                "enabled": cfg.reranker_enabled,
                "model": cfg.reranker_model,
                "secret_source": cfg.reranker_secret_source,
            })
        })
    } else {
        None
    };
    let body = serde_json::json!({
        "providers": providers_json,
        "active_tenant_model": active_json,
        "synthesis_enabled": synthesis_enabled,
        "reranker": reranker_json,
    })
    .to_string();
    let mut resp = HttpResponse::json(200, body);
    resp.headers
        .push(("cache-control".into(), "no-store".into()));
    resp.into_axum_response()
}

async fn handle_admin_model_probe<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    Path(provider_id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if let Err(resp) =
        authorize_any_admin_permission(&state, peer, &headers, &["model:write", "policy:write"])
            .await
    {
        return resp;
    }
    let Some(catalog) = &state.model_catalog else {
        return redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    };
    let raw = match read_bounded_body(body, 4096, state.read_timeout).await {
        Ok(b) => b,
        Err(err) => return body_read_error_response(err).into_axum_response(),
    };
    let model_override = if raw.is_empty() {
        None
    } else {
        match crate::wire::parse_json(&raw, 4) {
            Ok(val) => val
                .as_object()
                .and_then(|o| o.get("model"))
                .and_then(|m| m.as_string())
                .map(str::to_owned),
            Err(_) => {
                return redacted_oauth_error(
                    400,
                    PublicError {
                        code: PublicErrorCode::InvalidRequest,
                        retryable: false,
                    },
                )
                .into_axum_response();
            }
        }
    };
    match catalog.probe(&provider_id, model_override.as_deref()).await {
        Ok(outcome) => {
            let json = serde_json::json!({
                "provider_id": outcome.provider_id,
                "model": outcome.model,
                "ok": outcome.ok,
                "latency_ms": outcome.latency_ms,
                "error_code": outcome.error_code,
            })
            .to_string();
            let mut resp = HttpResponse::json(200, json);
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            resp.into_axum_response()
        }
        Err(_) => redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response(),
    }
}

async fn handle_admin_control_plane_sync<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if let Err(resp) = authorize_any_admin_permission(
        &state,
        peer,
        &headers,
        &["policy:write", "tenant:write", "model:write"],
    )
    .await
    {
        return resp;
    }
    let Some(trigger) = &state.control_plane_sync else {
        let mut resp = HttpResponse::json(
            200,
            serde_json::json!({"enabled": false, "synced": false, "revision": 0}).to_string(),
        );
        resp.headers
            .push(("cache-control".into(), "no-store".into()));
        return resp.into_axum_response();
    };
    match trigger.sync_now().await {
        Ok((changed, revision)) => {
            let mut resp = HttpResponse::json(
                200,
                serde_json::json!({
                    "enabled": true,
                    "synced": true,
                    "changed": changed,
                    "revision": revision,
                })
                .to_string(),
            );
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            resp.into_axum_response()
        }
        Err(_) => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    }
}

async fn handle_admin_fingerprint_ids<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if let Err(response) = authorize_admin_request(&state, peer, &headers, "eval:run", false).await
    {
        return response;
    }
    let raw = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
        Ok(body) => body,
        Err(error) => {
            let mut resp = body_read_error_response(error);
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            return resp.into_axum_response();
        }
    };
    let ids = match parse_fingerprint_ids_request(&raw) {
        Ok(ids) => ids,
        Err(_) => {
            return redacted_oauth_error(
                400,
                PublicError {
                    code: PublicErrorCode::InvalidRequest,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    };
    let pairs: Vec<(String, String)> = ids
        .into_iter()
        .map(|id| {
            let fp = crate::observability::redact_doc_identifier(&id);
            (id, fp)
        })
        .collect();
    let mut resp = HttpResponse::json(200, serialize_fingerprints(&pairs));
    resp.headers
        .push(("cache-control".into(), "no-store".into()));
    resp.into_axum_response()
}

async fn handle_admin_revoke_api_key<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    Path(key_id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity = match authorize_any_admin_permission(
        &state,
        peer,
        &headers,
        &["tenant:write", "policy:write"],
    )
    .await
    {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if !is_valid_api_key_id(&key_id) {
        return redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    let Some(revocations) = &state.api_key_revocations else {
        return redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    };
    let raw = match read_bounded_body(body, MAX_REVOKE_BODY_BYTES, state.read_timeout).await {
        Ok(bytes) => bytes,
        Err(error) => {
            let mut resp = body_read_error_response(error);
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            return resp.into_axum_response();
        }
    };
    let mut body_expires_at: Option<u64> = None;
    let mut body_ttl_secs: Option<u64> = None;
    if !raw.is_empty() {
        let parsed = match parse_json(&raw, 4) {
            Ok(value) => value,
            Err(_) => {
                return redacted_oauth_error(
                    400,
                    PublicError {
                        code: PublicErrorCode::InvalidRequest,
                        retryable: false,
                    },
                )
                .into_axum_response();
            }
        };
        let Some(obj) = parsed.as_object() else {
            return redacted_oauth_error(
                400,
                PublicError {
                    code: PublicErrorCode::InvalidRequest,
                    retryable: false,
                },
            )
            .into_axum_response();
        };
        if let Some(ttl_val) = obj.get("ttl_secs") {
            match ttl_val.as_u64() {
                Some(secs) if secs >= API_KEY_REVOCATION_TTL_GRACE_SECS => {
                    body_ttl_secs = Some(secs.min(DEFAULT_API_KEY_REVOCATION_TTL_SECS));
                }
                _ => {
                    return redacted_oauth_error(
                        400,
                        PublicError {
                            code: PublicErrorCode::InvalidRequest,
                            retryable: false,
                        },
                    )
                    .into_axum_response();
                }
            }
        }
        if let Some(exp_val) = obj.get("expires_at") {
            match exp_val {
                JsonValue::String(raw_ts) if !raw_ts.trim().is_empty() => {
                    match crate::control_plane::parse_rfc3339_unix_secs(raw_ts.trim()) {
                        Ok(secs) => body_expires_at = Some(secs),
                        Err(_) => {
                            return redacted_oauth_error(
                                400,
                                PublicError {
                                    code: PublicErrorCode::InvalidRequest,
                                    retryable: false,
                                },
                            )
                            .into_axum_response();
                        }
                    }
                }
                JsonValue::Number(_) => match exp_val.as_u64() {
                    Some(secs) if secs <= MAX_API_KEY_EXPIRES_AT_UNIX_SECS => {
                        body_expires_at = Some(secs);
                    }
                    _ => {
                        return redacted_oauth_error(
                            400,
                            PublicError {
                                code: PublicErrorCode::InvalidRequest,
                                retryable: false,
                            },
                        )
                        .into_axum_response();
                    }
                },
                JsonValue::Null => {}
                _ => {
                    return redacted_oauth_error(
                        400,
                        PublicError {
                            code: PublicErrorCode::InvalidRequest,
                            retryable: false,
                        },
                    )
                    .into_axum_response();
                }
            }
        } else if let Some(exp_val) = obj.get("expires_at_unix_secs") {
            match exp_val {
                JsonValue::Number(_) => match exp_val.as_u64() {
                    Some(secs) if secs <= MAX_API_KEY_EXPIRES_AT_UNIX_SECS => {
                        body_expires_at = Some(secs);
                    }
                    _ => {
                        return redacted_oauth_error(
                            400,
                            PublicError {
                                code: PublicErrorCode::InvalidRequest,
                                retryable: false,
                            },
                        )
                        .into_axum_response();
                    }
                },
                JsonValue::Null => {}
                _ => {
                    return redacted_oauth_error(
                        400,
                        PublicError {
                            code: PublicErrorCode::InvalidRequest,
                            retryable: false,
                        },
                    )
                    .into_axum_response();
                }
            }
        }
    }

    let snapshot_record = state
        .dynamic_policy
        .as_ref()
        .and_then(|store| store.lookup_api_key_by_id(&key_id));
    let can_revoke_cross_tenant = identity.authentication_source() != "api_key"
        && identity
            .permissions()
            .iter()
            .any(|perm| perm == "policy:write");
    if !can_revoke_cross_tenant {
        let Some(record) = &snapshot_record else {
            return redacted_oauth_error(
                403,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response();
        };
        if record.tenant_id != identity.tenant_id() {
            return redacted_oauth_error(
                403,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    }

    let ttl = match body_ttl_secs {
        Some(secs) => Duration::from_secs(secs),
        None => {
            let expires_at = body_expires_at.or_else(|| {
                snapshot_record
                    .as_ref()
                    .and_then(|r| r.expires_at_unix_secs)
            });
            revocation_ttl_for_expiry(expires_at, SystemTime::now())
        }
    };

    let request_id = resolve_correlation_id(&headers, "x-request-id", "req")
        .unwrap_or_else(|_| crate::http_server::generate_correlation_id("req"));
    let (trace_id, _, _, _) = resolve_w3c_trace_context(&headers);
    if let Err(response) = record_router_audit(
        state.audit_sink.as_deref(),
        &request_id,
        &trace_id,
        AuditEventKind::Release,
        AuditOutcome::Allowed,
        "api_key_revoke",
        "admin_revoked",
        &identity,
    )
    .await
    {
        return response;
    }

    if revocations.revoke(&key_id, ttl).await.is_err() {
        return redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response();
    }

    let payload = serde_json::json!({
        "revoked": true,
        "key_id": key_id,
        "ttl_secs": ttl.as_secs(),
    })
    .to_string();
    let mut resp = HttpResponse::json(200, payload);
    resp.headers
        .push(("cache-control".into(), "no-store".into()));
    resp.into_axum_response()
}

async fn handle_documents_list<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let (identity, proxy, lease, _, _) =
        match authenticate_and_acquire_document_quota(&state, peer, &headers, "documents:read")
            .await
        {
            Ok(ctx) => ctx,
            Err(response) => {
                guard.mark_completed();
                return response;
            }
        };
    let resp = async {
        let query_params = match sanitize_document_query_params(&uri, &identity, true, true) {
            Ok(params) => params,
            Err(response) => return response,
        };
        forward_document_proxy(
            proxy.as_ref(),
            DocumentProxyRequest {
                method: "GET".into(),
                path: "/v1/documents".into(),
                query_params,
                content_type: None,
                body: Vec::new(),
            },
            &cancellation,
        )
        .await
    }
    .await;
    lease.release().await;
    guard.mark_completed();
    resp
}

async fn handle_documents_get<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    Path(doc_id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let (identity, proxy, lease, _, _) =
        match authenticate_and_acquire_document_quota(&state, peer, &headers, "documents:read")
            .await
        {
            Ok(ctx) => ctx,
            Err(response) => {
                guard.mark_completed();
                return response;
            }
        };
    let resp = async {
        if let Err(response) = validate_document_id_param(&doc_id) {
            return response;
        }
        let query_params = match sanitize_document_query_params(&uri, &identity, true, false) {
            Ok(params) => params,
            Err(response) => return response,
        };
        forward_document_proxy(
            proxy.as_ref(),
            DocumentProxyRequest {
                method: "GET".into(),
                path: format!("/v1/documents/{doc_id}"),
                query_params,
                content_type: None,
                body: Vec::new(),
            },
            &cancellation,
        )
        .await
    }
    .await;
    lease.release().await;
    guard.mark_completed();
    resp
}

async fn handle_documents_upsert<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let (identity, proxy, lease, request_id, trace_id) =
        match authenticate_and_acquire_document_quota(&state, peer, &headers, "documents:write")
            .await
        {
            Ok(ctx) => ctx,
            Err(response) => {
                guard.mark_completed();
                return response;
            }
        };
    let resp = async {
        let query_params = match sanitize_document_query_params(&uri, &identity, false, false) {
            Ok(params) => params,
            Err(response) => return response,
        };
        let raw = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
            Ok(bytes) => bytes,
            Err(error) => {
                let mut resp = body_read_error_response(error);
                resp.headers
                    .push(("cache-control".into(), "no-store".into()));
                return resp.into_axum_response();
            }
        };
        let sanitized_body = match sanitize_documents_upsert_json(&raw, &identity) {
            Ok(bytes) => bytes,
            Err(response) => return response,
        };
        if let Err(response) = record_router_audit(
            state.audit_sink.as_deref(),
            &request_id,
            &trace_id,
            AuditEventKind::Mutation,
            AuditOutcome::Allowed,
            "documents_upsert",
            "authorized_pre_write",
            &identity,
        )
        .await
        {
            return response;
        }
        forward_document_proxy(
            proxy.as_ref(),
            DocumentProxyRequest {
                method: "POST".into(),
                path: "/v1/documents".into(),
                query_params,
                content_type: Some("application/json; charset=utf-8".into()),
                body: sanitized_body,
            },
            &cancellation,
        )
        .await
    }
    .await;
    lease.release().await;
    guard.mark_completed();
    resp
}

async fn handle_documents_upload<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let (identity, proxy, lease, request_id, trace_id) =
        match authenticate_and_acquire_document_quota(&state, peer, &headers, "documents:write")
            .await
        {
            Ok(ctx) => ctx,
            Err(response) => {
                guard.mark_completed();
                return response;
            }
        };
    let resp = async {
        let query_params = match sanitize_document_query_params(&uri, &identity, false, false) {
            Ok(params) => params,
            Err(response) => return response,
        };
        let boundary = match extract_multipart_boundary(&headers) {
            Ok(b) => b,
            Err(response) => return response,
        };
        let raw = match read_bounded_body(body, state.max_upload_bytes, state.read_timeout).await {
            Ok(bytes) => bytes,
            Err(error) => {
                let mut resp = body_read_error_response(error);
                resp.headers
                    .push(("cache-control".into(), "no-store".into()));
                return resp.into_axum_response();
            }
        };
        let (new_content_type, rebuilt_body) =
            match sanitize_and_rebuild_upload_multipart(&raw, &boundary, &identity) {
                Ok(built) => built,
                Err(response) => return response,
            };
        if let Err(response) = record_router_audit(
            state.audit_sink.as_deref(),
            &request_id,
            &trace_id,
            AuditEventKind::Mutation,
            AuditOutcome::Allowed,
            "documents_upload",
            "authorized_pre_write",
            &identity,
        )
        .await
        {
            return response;
        }
        forward_document_proxy(
            proxy.as_ref(),
            DocumentProxyRequest {
                method: "POST".into(),
                path: "/v1/documents/upload".into(),
                query_params,
                content_type: Some(new_content_type),
                body: rebuilt_body,
            },
            &cancellation,
        )
        .await
    }
    .await;
    lease.release().await;
    guard.mark_completed();
    resp
}

async fn handle_documents_delete<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    Path(doc_id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let (identity, proxy, lease, request_id, trace_id) =
        match authenticate_and_acquire_document_quota(&state, peer, &headers, "documents:delete")
            .await
        {
            Ok(ctx) => ctx,
            Err(response) => {
                guard.mark_completed();
                return response;
            }
        };
    let resp = async {
        if let Err(response) = validate_document_id_param(&doc_id) {
            return response;
        }
        let query_params = match sanitize_document_query_params(&uri, &identity, true, false) {
            Ok(params) => params,
            Err(response) => return response,
        };
        if let Err(response) = record_router_audit(
            state.audit_sink.as_deref(),
            &request_id,
            &trace_id,
            AuditEventKind::Mutation,
            AuditOutcome::Allowed,
            "documents_delete",
            "authorized_pre_delete",
            &identity,
        )
        .await
        {
            return response;
        }
        forward_document_proxy(
            proxy.as_ref(),
            DocumentProxyRequest {
                method: "DELETE".into(),
                path: format!("/v1/documents/{doc_id}"),
                query_params,
                content_type: None,
                body: Vec::new(),
            },
            &cancellation,
        )
        .await
    }
    .await;
    lease.release().await;
    guard.mark_completed();
    resp
}

async fn authenticate_and_acquire_document_quota<I, Q, OA>(
    state: &CompositeServerRouter<I, Q, OA>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    required_permission: &str,
) -> std::result::Result<
    (
        AuthenticatedIdentity,
        Arc<dyn DocumentProxyClient>,
        QuotaLease,
        String,
        String,
    ),
    Response,
>
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity =
        authorize_admin_request(state, peer, headers, required_permission, false).await?;
    if identity.data_scopes().is_empty() {
        return Err(redacted_oauth_error(
            403,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response());
    }
    let Some(proxy) = &state.document_proxy else {
        return Err(redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response());
    };
    let lease = state
        .endpoint
        .service()
        .acquire_tenant_quota(&identity, 1)
        .await
        .map_err(|err| match err {
            AginixError::BudgetExceeded => redacted_oauth_error(
                429,
                PublicError {
                    code: PublicErrorCode::BudgetExceeded,
                    retryable: true,
                },
            )
            .into_axum_response(),
            AginixError::Unauthorized => redacted_oauth_error(
                401,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response(),
            AginixError::InvalidRequest(_) => redacted_oauth_error(
                400,
                PublicError {
                    code: PublicErrorCode::InvalidRequest,
                    retryable: false,
                },
            )
            .into_axum_response(),
            _ => redacted_oauth_error(
                503,
                PublicError {
                    code: PublicErrorCode::DependencyFailure,
                    retryable: true,
                },
            )
            .into_axum_response(),
        })?;
    let request_id = resolve_correlation_id(headers, "x-request-id", "req")
        .unwrap_or_else(|_| crate::http_server::generate_correlation_id("req"));
    let (trace_id, _, _, _) = resolve_w3c_trace_context(headers);
    Ok((identity, Arc::clone(proxy), lease, request_id, trace_id))
}

#[allow(clippy::too_many_arguments)]
async fn record_router_audit(
    audit_sink: Option<&dyn AsyncAuditSink>,
    request_id: &str,
    trace_id: &str,
    kind: AuditEventKind,
    outcome: AuditOutcome,
    operation: &str,
    reason: &str,
    identity: &AuthenticatedIdentity,
) -> std::result::Result<(), Response> {
    let Some(sink) = audit_sink else {
        return Ok(());
    };
    let context = TraceContext::new(request_id.to_owned(), trace_id.to_owned()).map_err(|_| {
        redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response()
    })?;
    let event = AuditEvent::tool_decision(
        &context,
        AuditDecision {
            kind,
            outcome,
            subject_id: Some(identity.subject_id()),
            tenant_id: Some(identity.tenant_id()),
            policy_version: Some(identity.policy_version()),
            operation,
            reason,
            related_event_id: None,
        },
    );
    sink.record(event).await.map_err(|_| {
        redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response()
    })
}

async fn forward_document_proxy(
    proxy: &dyn DocumentProxyClient,
    request: DocumentProxyRequest,
    cancellation: &CancellationToken,
) -> Response {
    let forward_result = tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(AginixError::Cancelled),
        res = proxy.forward(request) => res,
    };
    match forward_result {
        Ok(proxied) => {
            let mut resp = HttpResponse {
                status: proxied.status,
                headers: vec![
                    ("content-type".into(), proxied.content_type),
                    ("cache-control".into(), "no-store".into()),
                ],
                body: proxied.body,
            };
            if resp.headers[0]
                .1
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b <= 0x1f || b == 0x7f)
            {
                resp.headers[0].1 = "application/json; charset=utf-8".into();
            }
            resp.into_axum_response()
        }
        Err(AginixError::Timeout) => redacted_oauth_error(
            504,
            PublicError {
                code: PublicErrorCode::Timeout,
                retryable: true,
            },
        )
        .into_axum_response(),
        Err(AginixError::Cancelled) => redacted_oauth_error(
            499,
            PublicError {
                code: PublicErrorCode::Cancelled,
                retryable: false,
            },
        )
        .into_axum_response(),
        Err(AginixError::InvalidRequest(_)) => redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response(),
        Err(_) => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    }
}

fn is_valid_api_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= MAX_API_KEY_ID_BYTES
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_document_id_param(doc_id: &str) -> std::result::Result<(), Response> {
    if doc_id.is_empty()
        || doc_id.len() > MAX_DOCUMENT_ID_BYTES
        || doc_id == "."
        || doc_id == ".."
        || doc_id.contains("..")
        || doc_id
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err(redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response());
    }
    Ok(())
}

fn identity_allows_scope(identity: &AuthenticatedIdentity, scope: &str) -> bool {
    identity
        .data_scopes()
        .iter()
        .any(|allowed| allowed == scope)
}

fn sanitize_document_query_params(
    uri: &Uri,
    identity: &AuthenticatedIdentity,
    inject_tenant_id: bool,
    allow_list_filters: bool,
) -> std::result::Result<Vec<(String, String)>, Response> {
    let mut forwarded = Vec::new();
    if let Some(raw_query) = uri.query() {
        let parsed =
            reqwest::Url::parse(&format!("http://localhost/?{raw_query}")).map_err(|_| {
                redacted_oauth_error(
                    400,
                    PublicError {
                        code: PublicErrorCode::InvalidRequest,
                        retryable: false,
                    },
                )
                .into_axum_response()
            })?;
        for (key, value) in parsed.query_pairs() {
            let k = key.as_ref();
            let trimmed = value.trim();
            match k {
                "tenant_id" => {
                    if !trimmed.is_empty() && trimmed != identity.tenant_id() {
                        return Err(redacted_oauth_error(
                            403,
                            PublicError {
                                code: PublicErrorCode::Unauthorized,
                                retryable: false,
                            },
                        )
                        .into_axum_response());
                    }
                }
                "data_scopes" | "allowed_data_scopes" => {
                    for part in trimmed.split(',') {
                        let scope = part.trim();
                        if !scope.is_empty() && !identity_allows_scope(identity, scope) {
                            return Err(redacted_oauth_error(
                                403,
                                PublicError {
                                    code: PublicErrorCode::Unauthorized,
                                    retryable: false,
                                },
                            )
                            .into_axum_response());
                        }
                    }
                }
                "data_scope" => {
                    if !trimmed.is_empty() {
                        if !identity_allows_scope(identity, trimmed) {
                            return Err(redacted_oauth_error(
                                403,
                                PublicError {
                                    code: PublicErrorCode::Unauthorized,
                                    retryable: false,
                                },
                            )
                            .into_axum_response());
                        }
                        if allow_list_filters {
                            forwarded.push(("data_scope".into(), trimmed.to_owned()));
                        }
                    }
                }
                "sensitivity" | "q" | "limit" | "cursor" | "offset" | "space_id" | "folder_id"
                | "folder_path_prefix" | "include_subfolders" | "source_id"
                    if allow_list_filters && !trimmed.is_empty() =>
                {
                    forwarded.push((k.to_owned(), trimmed.to_owned()));
                }
                _ => {}
            }
        }
    }
    if inject_tenant_id {
        forwarded.push(("tenant_id".into(), identity.tenant_id().to_owned()));
    }
    forwarded.push(("data_scopes".into(), identity.data_scopes().join(",")));
    Ok(forwarded)
}

fn fold_key_for_collision_check(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for c in key.chars() {
        match c {
            '\u{017F}' => out.push('s'),
            '\u{212A}' => out.push('k'),
            _ => {
                for lc in c.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

fn collides_with_security_key(key: &str) -> bool {
    let folded = fold_key_for_collision_check(key);
    matches!(
        folded.as_str(),
        "tenant_id" | "data_scope" | "allowed_data_scopes" | "data_scopes"
    )
}

fn is_allowed_document_upsert_key(key: &str) -> bool {
    matches!(
        key,
        "id" | "title"
            | "content"
            | "data_scope"
            | "space_id"
            | "folder_id"
            | "source_id"
            | "external_id"
            | "source_url"
            | "chunk_max_chars"
            | "chunk_overlap_chars"
            | "sensitivity"
            | "metadata"
            | "index_version"
            | "embedding"
            | "tenant_id"
    )
}

fn sanitize_documents_upsert_json(
    raw: &[u8],
    identity: &AuthenticatedIdentity,
) -> std::result::Result<Vec<u8>, Response> {
    let bad_request = || {
        redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response()
    };
    let forbidden = || {
        redacted_oauth_error(
            403,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response()
    };

    let parsed = parse_json(raw, 16).map_err(|_| bad_request())?;
    let mut docs: Vec<BTreeMap<String, JsonValue>> = match parsed {
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    JsonValue::Object(map) => out.push(map),
                    _ => return Err(bad_request()),
                }
            }
            out
        }
        JsonValue::Object(mut obj) => {
            if obj.contains_key("documents") {
                // Top-level wrapper object strictly allows ONLY `"documents"`.
                for key in obj.keys() {
                    if key == "documents" {
                        continue;
                    }
                    if collides_with_security_key(key) {
                        return Err(forbidden());
                    }
                    return Err(bad_request());
                }
                let Some(docs_val) = obj.remove("documents") else {
                    return Err(bad_request());
                };
                let JsonValue::Array(items) = docs_val else {
                    return Err(bad_request());
                };
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        JsonValue::Object(map) => out.push(map),
                        _ => return Err(bad_request()),
                    }
                }
                out
            } else {
                vec![obj]
            }
        }
        _ => return Err(bad_request()),
    };

    if docs.is_empty() || docs.len() > MAX_DOCUMENT_BATCH_SIZE {
        return Err(bad_request());
    }

    for doc in &mut docs {
        for key in doc.keys() {
            if !is_allowed_document_upsert_key(key) {
                if collides_with_security_key(key) {
                    return Err(forbidden());
                }
                return Err(bad_request());
            }
        }
        if let Some(tid_val) = doc.get("tenant_id") {
            match tid_val {
                JsonValue::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && trimmed != identity.tenant_id() {
                        return Err(forbidden());
                    }
                }
                JsonValue::Null => {}
                _ => return Err(bad_request()),
            }
        }
        let scope = doc
            .get("data_scope")
            .and_then(JsonValue::as_string)
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        if scope.is_empty() {
            return Err(bad_request());
        }
        if !identity_allows_scope(identity, &scope) {
            return Err(forbidden());
        }
        doc.insert(
            "tenant_id".into(),
            JsonValue::String(identity.tenant_id().to_owned()),
        );
        doc.insert("data_scope".into(), JsonValue::String(scope));
    }

    let mut envelope = BTreeMap::new();
    envelope.insert(
        "documents".into(),
        JsonValue::Array(docs.into_iter().map(JsonValue::Object).collect()),
    );
    envelope.insert(
        "allowed_data_scopes".into(),
        JsonValue::Array(
            identity
                .data_scopes()
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    Ok(JsonValue::Object(envelope).to_json().into_bytes())
}

fn extract_multipart_boundary(headers: &HeaderMap) -> std::result::Result<String, Response> {
    let bad_request = || {
        redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response()
    };
    let raw_ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(bad_request)?;
    let mut parts = raw_ct.split(';');
    let media_type = parts.next().map(str::trim).unwrap_or("");
    if !media_type.eq_ignore_ascii_case("multipart/form-data") {
        return Err(bad_request());
    }
    for param in parts {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let raw_val = v.trim();
                let unquoted = raw_val
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(raw_val);
                if !unquoted.is_empty()
                    && unquoted.len() <= 70
                    && unquoted
                        .bytes()
                        .all(|b| (0x21..=0x7e).contains(&b) && b != b'"')
                {
                    return Ok(unquoted.to_owned());
                }
                return Err(bad_request());
            }
        }
    }
    Err(bad_request())
}

fn build_kmp_table(needle: &[u8]) -> Vec<usize> {
    let mut lps = vec![0usize; needle.len()];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < needle.len() {
        if needle[i] == needle[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len != 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }
    lps
}

fn kmp_find(haystack: &[u8], needle: &[u8], lps: &[usize]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < haystack.len() {
        if haystack[i] == needle[j] {
            i += 1;
            j += 1;
            if j == needle.len() {
                return Some(i - j);
            }
        } else if j != 0 {
            j = lps[j - 1];
        } else {
            i += 1;
        }
    }
    None
}

fn find_multipart_boundary(
    raw: &[u8],
    search_from: usize,
    allow_at_start: bool,
    delim: &[u8],
    lps: &[usize],
) -> Option<usize> {
    if delim.is_empty() || search_from >= raw.len() || raw.len() - search_from < delim.len() {
        return None;
    }
    let mut i = search_from;
    let mut j = 0usize;
    while i < raw.len() {
        if raw[i] == delim[j] {
            i += 1;
            j += 1;
            if j == delim.len() {
                let match_start = i - j;
                let valid_before = (allow_at_start && match_start == 0)
                    || (match_start > search_from && raw[match_start - 1] == b'\n')
                    || (allow_at_start && match_start > 0 && raw[match_start - 1] == b'\n');
                let valid_after = raw.get(i..i + 2) == Some(b"\r\n")
                    || raw.get(i) == Some(&b'\n')
                    || raw.get(i..i + 2) == Some(b"--");
                if valid_before && valid_after {
                    return Some(match_start);
                }
                j = lps[j - 1];
            }
        } else if j != 0 {
            j = lps[j - 1];
        } else {
            i += 1;
        }
    }
    None
}

fn parse_content_disposition_params(header_value: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    let mut chars = header_value.chars().peekable();
    for c in chars.by_ref() {
        if c == ';' {
            break;
        }
    }
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ';') {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        let mut found_eq = false;
        while let Some(&c) = chars.peek() {
            if c == '=' {
                chars.next();
                found_eq = true;
                break;
            }
            if c == ';' {
                chars.next();
                break;
            }
            key.push(c);
            chars.next();
        }
        if !found_eq {
            continue;
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut val = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(escaped) = chars.next() {
                        val.push(escaped);
                    }
                } else if c == '"' {
                    break;
                } else {
                    val.push(c);
                }
            }
            for c in chars.by_ref() {
                if c == ';' {
                    break;
                }
            }
        } else {
            for c in chars.by_ref() {
                if c == ';' {
                    break;
                }
                val.push(c);
            }
            val = val.trim().to_owned();
        }
        let trimmed_key = key.trim();
        if !trimmed_key.is_empty() {
            params.push((trimmed_key.to_owned(), val));
        }
    }
    params
}

struct ParsedMultipartFile<'a> {
    filename: String,
    content_type: String,
    bytes: &'a [u8],
}

fn sanitize_and_rebuild_upload_multipart(
    raw: &[u8],
    boundary: &str,
    identity: &AuthenticatedIdentity,
) -> std::result::Result<(String, Vec<u8>), Response> {
    let bad_request = || {
        redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response()
    };
    let forbidden = || {
        redacted_oauth_error(
            403,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response()
    };

    let delim = format!("--{boundary}").into_bytes();
    let delim_lps = build_kmp_table(&delim);
    let crlf_lps = build_kmp_table(b"\r\n\r\n");
    let lf_lps = build_kmp_table(b"\n\n");
    let start =
        find_multipart_boundary(raw, 0, true, &delim, &delim_lps).ok_or_else(bad_request)?;
    let mut pos = start + delim.len();

    let mut file_part: Option<ParsedMultipartFile<'_>> = None;
    let mut data_scope: Option<String> = None;
    let mut allowed_fields: Vec<(String, String)> = Vec::new();
    let mut parts_seen = 0usize;

    loop {
        if raw.get(pos..pos + 2) == Some(b"--") {
            break;
        }
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else if raw.get(pos) == Some(&b'\n') {
            pos += 1;
        } else {
            return Err(bad_request());
        }

        parts_seen += 1;
        if parts_seen > MAX_UPLOAD_MULTIPART_PARTS {
            return Err(bad_request());
        }

        let next_idx =
            find_multipart_boundary(raw, pos, false, &delim, &delim_lps).ok_or_else(bad_request)?;
        let mut part_end = next_idx;
        if part_end >= pos + 2 && raw.get(part_end - 2..part_end) == Some(b"\r\n") {
            part_end -= 2;
        } else if part_end > pos && raw.get(part_end - 1) == Some(&b'\n') {
            part_end -= 1;
        } else {
            return Err(bad_request());
        }
        let part_bytes = raw.get(pos..part_end).ok_or_else(bad_request)?;
        pos = next_idx + delim.len();

        let crlf_idx = kmp_find(part_bytes, b"\r\n\r\n", &crlf_lps);
        let lf_idx = kmp_find(part_bytes, b"\n\n", &lf_lps);
        let (hdr_bytes, body_bytes) = match (crlf_idx, lf_idx) {
            (Some(c), Some(l)) if c <= l => (&part_bytes[..c], &part_bytes[c + 4..]),
            (Some(_), Some(l)) => (&part_bytes[..l], &part_bytes[l + 2..]),
            (Some(c), None) => (&part_bytes[..c], &part_bytes[c + 4..]),
            (None, Some(l)) => (&part_bytes[..l], &part_bytes[l + 2..]),
            (None, None) => return Err(bad_request()),
        };

        let hdr_text = std::str::from_utf8(hdr_bytes).map_err(|_| bad_request())?;
        let mut field_name: Option<String> = None;
        let mut filename: Option<String> = None;
        let mut part_ct = String::from("application/octet-stream");
        for line in hdr_text.lines() {
            let line = line.trim_end_matches('\r');
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("content-disposition") {
                    for (pk, pv) in parse_content_disposition_params(v) {
                        if pk.eq_ignore_ascii_case("name") {
                            field_name = Some(pv);
                        } else if pk.eq_ignore_ascii_case("filename") {
                            filename = Some(pv);
                        }
                    }
                } else if k.eq_ignore_ascii_case("content-type")
                    && !v.is_empty()
                    && !v.bytes().any(|b| b <= 0x1f || b == 0x7f)
                {
                    part_ct = v.to_owned();
                }
            }
        }
        let Some(name) = field_name else {
            return Err(bad_request());
        };

        if name == "file" {
            if file_part.is_some() || body_bytes.is_empty() {
                return Err(bad_request());
            }
            let raw_name = filename.unwrap_or_default();
            let clean_name: String = raw_name
                .trim()
                .chars()
                .filter(|c| !c.is_control() && *c != '"' && *c != '\\' && *c != '/')
                .collect();
            if clean_name.is_empty() {
                return Err(bad_request());
            }
            file_part = Some(ParsedMultipartFile {
                filename: clean_name,
                content_type: part_ct,
                bytes: body_bytes,
            });
            continue;
        }

        if body_bytes.len() > MAX_UPLOAD_FIELD_BYTES {
            return Err(bad_request());
        }
        let val = std::str::from_utf8(body_bytes)
            .map_err(|_| bad_request())?
            .trim()
            .to_owned();

        match name.as_str() {
            "tenant_id" => {
                if !val.is_empty() && val != identity.tenant_id() {
                    return Err(forbidden());
                }
            }
            "allowed_data_scopes" | "data_scopes" => {
                return Err(forbidden());
            }
            "data_scope" => {
                if val.is_empty() {
                    return Err(bad_request());
                }
                if !identity_allows_scope(identity, &val) {
                    return Err(forbidden());
                }
                data_scope = Some(val);
            }
            "id"
            | "title"
            | "space_id"
            | "folder_id"
            | "source_id"
            | "external_id"
            | "source_url"
            | "chunk_max_chars"
            | "chunk_overlap_chars"
            | "sensitivity"
            | "metadata"
            | "index_version"
                if !val.is_empty() =>
            {
                allowed_fields.push((name, val));
            }
            other if collides_with_security_key(other) => {
                return Err(forbidden());
            }
            _ => {}
        }
    }

    let Some(file) = file_part else {
        return Err(bad_request());
    };
    let Some(data_scope) = data_scope else {
        return Err(bad_request());
    };

    // Generate a collision-free random boundary for the sanitized upstream multipart body.
    let out_boundary = loop {
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let mut hex = String::with_capacity(32);
        for b in bytes {
            use fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let candidate = format!("aginix-proxy-{hex}");
        let lps = build_kmp_table(candidate.as_bytes());
        if kmp_find(file.bytes, candidate.as_bytes(), &lps).is_none() {
            break candidate;
        }
    };

    let mut out = Vec::with_capacity(file.bytes.len().saturating_add(1024));
    let mut write_text_part = |name: &str, value: &str| {
        out.extend_from_slice(b"--");
        out.extend_from_slice(out_boundary.as_bytes());
        out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"\"\r\n\r\n");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    };
    write_text_part("tenant_id", identity.tenant_id());
    write_text_part("allowed_data_scopes", &identity.data_scopes().join(","));
    write_text_part("data_scope", &data_scope);
    for (k, v) in &allowed_fields {
        write_text_part(k, v);
    }

    out.extend_from_slice(b"--");
    out.extend_from_slice(out_boundary.as_bytes());
    out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"file\"; filename=\"");
    out.extend_from_slice(file.filename.as_bytes());
    out.extend_from_slice(b"\"\r\nContent-Type: ");
    out.extend_from_slice(file.content_type.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(file.bytes);
    out.extend_from_slice(b"\r\n--");
    out.extend_from_slice(out_boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");

    Ok((format!("multipart/form-data; boundary={out_boundary}"), out))
}

async fn handle_rpc<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(_) => {
            guard.mark_completed();
            return HttpResponse::json(
                403,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"request is not authorized\"}}".into(),
            )
            .into_axum_response();
        }
    };
    if state.endpoint.check_transport_security(&security).is_err() {
        guard.mark_completed();
        return HttpResponse::json(
            403,
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"request is not authorized\"}}".into(),
        )
        .into_axum_response();
    }
    let body = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
        Ok(body) => body,
        Err(BodyReadError::TooLarge) => {
            guard.mark_completed();
            return HttpResponse::json(
                413,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"request is invalid\"}}".into(),
            )
            .into_axum_response();
        }
        Err(BodyReadError::Timeout) => {
            guard.mark_completed();
            return HttpResponse::json(
                408,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32004,\"message\":\"request timed out\"}}".into(),
            )
            .into_axum_response();
        }
        Err(BodyReadError::Io) => {
            guard.mark_completed();
            return HttpResponse::json(
                400,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}".into(),
            )
            .into_axum_response();
        }
    };
    let resp = state
        .rpc
        .handle_rpc(&headers, &body, peer_addr, cancellation)
        .await;
    guard.mark_completed();
    resp.into_axum_response()
}

async fn handle_oauth<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(_) => {
            guard.mark_completed();
            return redacted_oauth_error(
                401,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    };
    if state.endpoint.check_transport_security(&security).is_err() {
        guard.mark_completed();
        return redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    if state.endpoint.service().is_draining() {
        guard.mark_completed();
        return redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response();
    }
    let body = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
        Ok(body) => body,
        Err(error) => {
            guard.mark_completed();
            let mut resp = body_read_error_response(error);
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            return resp.into_axum_response();
        }
    };
    let request = HttpRequest {
        method: method.as_str().to_owned(),
        path: uri.path().to_owned(),
        query: uri.query().map(str::to_owned),
        headers: headers_to_map(&headers),
        body: body.to_vec(),
        scheme: security.scheme,
        peer_addr,
        cancellation,
    };
    let resp = state.oauth.handle_oauth(request).await;
    guard.mark_completed();
    resp.into_axum_response()
}

async fn handle_oidc<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let (guard, cancellation) = DisconnectCancelGuard::new();
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(_) => {
            guard.mark_completed();
            return redacted_oauth_error(
                401,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    };
    if state.endpoint.check_transport_security(&security).is_err() {
        guard.mark_completed();
        return redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    if state.endpoint.service().is_draining() {
        guard.mark_completed();
        return redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response();
    }
    let Some(oidc) = &state.oidc else {
        guard.mark_completed();
        return redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    };
    let body = match read_bounded_body(body, state.max_body_bytes, state.read_timeout).await {
        Ok(body) => body,
        Err(error) => {
            guard.mark_completed();
            let mut resp = body_read_error_response(error);
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            return resp.into_axum_response();
        }
    };
    let request = HttpRequest {
        method: method.as_str().to_owned(),
        path: uri.path().to_owned(),
        query: uri.query().map(str::to_owned),
        headers: headers_to_map(&headers),
        body: body.to_vec(),
        scheme: security.scheme,
        peer_addr,
        cancellation,
    };
    let resp = oidc.handle_oauth(request).await;
    guard.mark_completed();
    resp.into_axum_response()
}

async fn handle_auth_providers<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let peer_addr = peer.map(|ConnectInfo(addr)| addr);
    let security = match build_security_context(&headers, peer_addr, state.trusted_proxy.as_ref()) {
        Ok(security) => security,
        Err(_) => {
            return redacted_oauth_error(
                401,
                PublicError {
                    code: PublicErrorCode::Unauthorized,
                    retryable: false,
                },
            )
            .into_axum_response();
        }
    };
    if state.endpoint.check_transport_security(&security).is_err() {
        return redacted_oauth_error(
            401,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    if state.endpoint.service().is_draining() {
        return redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response();
    }
    let mut merged_oidc: BTreeMap<String, crate::PublicOidcProviderInfo> = BTreeMap::new();
    for info in &state.auth_providers.oidc_providers {
        merged_oidc.insert(info.provider_id.clone(), info.clone());
    }
    if let Some(oidc) = &state.oidc {
        for info in oidc.public_oidc_providers() {
            merged_oidc.entry(info.provider_id.clone()).or_insert(info);
        }
    }
    let effective_providers = PublicAuthProviders {
        github_enabled: state.auth_providers.github_enabled,
        oidc_providers: merged_oidc.into_values().collect(),
    };
    let body = serde_json::to_string(&effective_providers)
        .unwrap_or_else(|_| "{\"github_enabled\":true,\"oidc_providers\":[]}".into());
    let mut resp = HttpResponse::json(200, body);
    resp.headers
        .push(("cache-control".into(), "no-store".into()));
    resp.into_axum_response()
}

fn direct_probe_context() -> TransportSecurityContext {
    TransportSecurityContext {
        scheme: "http".into(),
        authority: "localhost".into(),
        mtls_peer_authenticated: false,
        mtls_peer_identity: None,
    }
}

fn redacted_oauth_error(status: u16, error: PublicError) -> HttpResponse {
    let mut response = HttpResponse::json(status, public_error_json(error));
    response
        .headers
        .push(("cache-control".into(), "no-store".into()));
    response
}

fn body_read_error_response(error: BodyReadError) -> HttpResponse {
    match error {
        BodyReadError::TooLarge => HttpResponse::json(
            413,
            public_error_json(PublicError {
                code: PublicErrorCode::BudgetExceeded,
                retryable: false,
            }),
        ),
        BodyReadError::Timeout => HttpResponse::json(
            408,
            public_error_json(PublicError {
                code: PublicErrorCode::Timeout,
                retryable: true,
            }),
        ),
        BodyReadError::Io => HttpResponse::json(
            400,
            public_error_json(PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            }),
        ),
    }
}

async fn handle_admin_reranker_probe<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if let Err(resp) =
        authorize_any_admin_permission(&state, peer, &headers, &["model:read", "ops:read"]).await
    {
        return resp;
    }
    let Some(probe) = &state.reranker_probe else {
        let mut resp = HttpResponse::json(
            200,
            serde_json::json!({
                "configured": false,
                "reachable": false,
                "model": null,
                "latency_ms": 0,
                "status_code": "not_configured",
            })
            .to_string(),
        );
        resp.headers
            .push(("cache-control".into(), "no-store".into()));
        return resp.into_axum_response();
    };
    let outcome = probe.probe().await;
    let mut resp = HttpResponse::json(
        200,
        serde_json::json!({
            "configured": true,
            "reachable": outcome.reachable,
            "model": outcome.model,
            "latency_ms": outcome.latency_ms,
            "status_code": outcome.status_code,
        })
        .to_string(),
    );
    resp.headers
        .push(("cache-control".into(), "no-store".into()));
    resp.into_axum_response()
}

fn is_valid_dlq_record_id(record_id: &str) -> bool {
    !record_id.is_empty()
        && record_id.len() <= 128
        && record_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn handle_admin_list_revoke_dlq<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    peer: Option<ConnectInfo<SocketAddr>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    if let Err(resp) = authorize_any_admin_permission(&state, peer, &headers, &["ops:read"]).await {
        return resp;
    }
    let limit = uri
        .query()
        .and_then(|q| {
            q.split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(k, _)| *k == "limit")
                .map(|(_, v)| v)
        })
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 100);
    let Some(admin) = &state.revoke_outbox_admin else {
        let mut resp = HttpResponse::json(
            200,
            serde_json::json!({"configured": false, "items": []}).to_string(),
        );
        resp.headers
            .push(("cache-control".into(), "no-store".into()));
        return resp.into_axum_response();
    };
    match admin.list_dead_letters(limit).await {
        Ok(items) => {
            let json_items: Vec<serde_json::Value> = items
                .into_iter()
                .map(|item| {
                    serde_json::json!({
                        "record_id": item.record_id,
                        "attempt": item.attempt,
                        "enqueued_at_unix_ms": item.enqueued_at_unix_ms,
                        "dead_lettered_at_unix_ms": item.dead_lettered_at_unix_ms,
                        "replayable": item.replayable,
                    })
                })
                .collect();
            let mut resp = HttpResponse::json(
                200,
                serde_json::json!({"configured": true, "items": json_items}).to_string(),
            );
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            resp.into_axum_response()
        }
        Err(_) => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    }
}

async fn handle_admin_replay_revoke_dlq<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    Path(record_id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity =
        match authorize_any_admin_permission(&state, peer, &headers, &["policy:write"]).await {
            Ok(id) => id,
            Err(resp) => return resp,
        };
    if identity.authentication_source() == "api_key" {
        return redacted_oauth_error(
            403,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    if !is_valid_dlq_record_id(&record_id) {
        return redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    let Some(admin) = &state.revoke_outbox_admin else {
        return redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    };
    let request_id = resolve_correlation_id(&headers, "x-request-id", "req")
        .unwrap_or_else(|_| crate::http_server::generate_correlation_id("req"));
    let (trace_id, _, _, _) = resolve_w3c_trace_context(&headers);
    if let Err(response) = record_router_audit(
        state.audit_sink.as_deref(),
        &request_id,
        &trace_id,
        AuditEventKind::Mutation,
        AuditOutcome::Allowed,
        "revoke_outbox.dead_letter.replay",
        "admin_replayed",
        &identity,
    )
    .await
    {
        return response;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(1))
        .unwrap_or(1);
    match admin.replay_dead_letter(&record_id, now_ms).await {
        Ok(DeadLetterReplayOutcome::Replayed) => {
            let mut resp = HttpResponse::json(
                200,
                serde_json::json!({"replayed": true, "record_id": record_id}).to_string(),
            );
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            resp.into_axum_response()
        }
        Ok(DeadLetterReplayOutcome::NotFound) => redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response(),
        Ok(DeadLetterReplayOutcome::PayloadNotRetained) => {
            let mut resp = HttpResponse::json(
                409,
                serde_json::json!({"error": "payload_not_retained", "record_id": record_id})
                    .to_string(),
            );
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            resp.into_axum_response()
        }
        Err(AginixError::BudgetExceeded) => redacted_oauth_error(
            429,
            PublicError {
                code: PublicErrorCode::BudgetExceeded,
                retryable: true,
            },
        )
        .into_axum_response(),
        Err(_) => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    }
}

async fn handle_admin_purge_revoke_dlq<I, Q, OA>(
    State(state): State<Arc<CompositeServerRouter<I, Q, OA>>>,
    Path(record_id): Path<String>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response
where
    I: IdentityProvider + 'static,
    Q: QuotaLimiter + 'static,
    OA: OAuthRouteHandler + 'static,
{
    let identity =
        match authorize_any_admin_permission(&state, peer, &headers, &["policy:write"]).await {
            Ok(id) => id,
            Err(resp) => return resp,
        };
    if identity.authentication_source() == "api_key" {
        return redacted_oauth_error(
            403,
            PublicError {
                code: PublicErrorCode::Unauthorized,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    if !is_valid_dlq_record_id(&record_id) {
        return redacted_oauth_error(
            400,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    }
    let Some(admin) = &state.revoke_outbox_admin else {
        return redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response();
    };
    let request_id = resolve_correlation_id(&headers, "x-request-id", "req")
        .unwrap_or_else(|_| crate::http_server::generate_correlation_id("req"));
    let (trace_id, _, _, _) = resolve_w3c_trace_context(&headers);
    if let Err(response) = record_router_audit(
        state.audit_sink.as_deref(),
        &request_id,
        &trace_id,
        AuditEventKind::Mutation,
        AuditOutcome::Allowed,
        "revoke_outbox.dead_letter.purge",
        "admin_purged",
        &identity,
    )
    .await
    {
        return response;
    }
    match admin.purge_dead_letter(&record_id).await {
        Ok(true) => {
            let mut resp = HttpResponse::json(
                200,
                serde_json::json!({"purged": true, "record_id": record_id}).to_string(),
            );
            resp.headers
                .push(("cache-control".into(), "no-store".into()));
            resp.into_axum_response()
        }
        Ok(false) => redacted_oauth_error(
            404,
            PublicError {
                code: PublicErrorCode::InvalidRequest,
                retryable: false,
            },
        )
        .into_axum_response(),
        Err(_) => redacted_oauth_error(
            503,
            PublicError {
                code: PublicErrorCode::DependencyFailure,
                retryable: true,
            },
        )
        .into_axum_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    use super::*;
    use crate::{
        ApiKeyRevocationStore, AsyncAgentRuntime, AsyncRetriever, AuthenticatedIdentity,
        AuthenticationRequest, BoxFuture, DataGovernancePolicy, DefaultQueryPlanner,
        DefaultReranker, DeliveryService, DeliveryServicePolicy, Document, DynamicPolicySnapshot,
        DynamicPolicyStore, DynamicTenant, DynamicTenantApiKey, GitHubClaimMapper,
        GlobalHardCeilings, HttpRequest, HttpResponse, InMemoryApiKeyRevocationStore,
        InMemoryQuota, OAuthRouteHandler, RetrievalCapabilities, SearchHit, SearchRequest,
    };

    #[derive(Debug)]
    struct StaticProductionRetriever;

    impl AsyncRetriever for StaticProductionRetriever {
        fn capabilities(&self) -> RetrievalCapabilities {
            RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 50,
                max_response_bytes: 64 * 1024,
            }
        }

        fn search<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _token: &'a crate::CancellationToken,
        ) -> BoxFuture<'a, crate::Result<Vec<SearchHit>>> {
            Box::pin(async {
                Ok(vec![SearchHit {
                    document: Document::new("doc-1", "Title", "Body"),
                    score: 1.0,
                    matched_query: "q".into(),
                    provenance: crate::HitProvenance {
                        backend: "test-gateway".into(),
                        index_version: Some("v1".into()),
                        matched_queries: vec!["q".into()],
                    },
                }])
            })
        }
    }

    #[derive(Debug)]
    struct TokenMapIdentityProvider {
        tokens: BTreeMap<String, AuthenticatedIdentity>,
    }

    impl IdentityProvider for TokenMapIdentityProvider {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, crate::Result<AuthenticatedIdentity>> {
            let found = self.tokens.get(request.credential).cloned();
            Box::pin(async move { found.ok_or(AginixError::Unauthorized) })
        }
    }

    #[derive(Debug)]
    struct NoopOAuthHandler;

    impl OAuthRouteHandler for NoopOAuthHandler {
        fn handle_oauth(&self, _request: HttpRequest) -> BoxFuture<'_, HttpResponse> {
            Box::pin(async { HttpResponse::json(404, "{}".to_string()) })
        }
    }

    fn build_revoke_test_router() -> (
        Arc<CompositeServerRouter<TokenMapIdentityProvider, InMemoryQuota, NoopOAuthHandler>>,
        Arc<InMemoryApiKeyRevocationStore>,
    ) {
        let mut tokens = BTreeMap::new();
        tokens.insert(
            "oauth-tenant-a-write".into(),
            AuthenticatedIdentity::new(
                "user-a",
                "tenant-a",
                vec!["tenant:write".into()],
                vec!["docs".into()],
                "github_session",
                "policy-v1",
            )
            .unwrap(),
        );
        tokens.insert(
            "oidc-policy-write".into(),
            AuthenticatedIdentity::new(
                "global-admin",
                "tenant-a",
                vec!["policy:write".into()],
                vec!["docs".into()],
                "oidc_session",
                "policy-v1",
            )
            .unwrap(),
        );
        tokens.insert(
            "apikey-policy-write".into(),
            AuthenticatedIdentity::new(
                "apikey-a",
                "tenant-a",
                vec!["tenant:write".into(), "policy:write".into()],
                vec!["docs".into()],
                "api_key",
                "policy-v1",
            )
            .unwrap(),
        );

        let runtime = AsyncAgentRuntime::new(
            DefaultQueryPlanner,
            StaticProductionRetriever,
            DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .unwrap()
        .require_production_retriever()
        .unwrap();
        let service = DeliveryService::new(
            runtime,
            TokenMapIdentityProvider { tokens },
            InMemoryQuota::default(),
            DeliveryServicePolicy::default(),
        )
        .unwrap();
        let endpoint = Arc::new(DeliveryEndpoint::new(service, None).unwrap());

        let policy_store = Arc::new(DynamicPolicyStore::new(
            GlobalHardCeilings {
                max_iterations: 4,
                max_tasks: 16,
                max_candidates: 100,
                max_limit: 50,
                quota_window_secs: 60,
                quota_max_requests: 600,
                quota_max_active: 32,
                require_grounding: true,
            },
            BTreeMap::new(),
            GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap(),
            "policy-v1",
        ));
        policy_store
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 1,
                tenants: vec![
                    DynamicTenant {
                        tenant_id: "tenant-a".into(),
                        display_name: "Tenant A".into(),
                        status: "active".into(),
                        revision: 1,
                    },
                    DynamicTenant {
                        tenant_id: "tenant-b".into(),
                        display_name: "Tenant B".into(),
                        status: "active".into(),
                        revision: 1,
                    },
                ],
                api_keys: vec![
                    DynamicTenantApiKey {
                        key_id: "key-a".into(),
                        tenant_id: "tenant-a".into(),
                        name: "A key".into(),
                        key_prefix: "agx_aaaaaaaa".into(),
                        key_hash: "a".repeat(64),
                        permissions: vec!["search:read".into()],
                        data_scopes: vec!["docs".into()],
                        status: "active".into(),
                        expires_at_unix_secs: None,
                        revision: 1,
                    },
                    DynamicTenantApiKey {
                        key_id: "key-b".into(),
                        tenant_id: "tenant-b".into(),
                        name: "B key".into(),
                        key_prefix: "agx_bbbbbbbb".into(),
                        key_hash: "b".repeat(64),
                        permissions: vec!["search:read".into()],
                        data_scopes: vec!["docs".into()],
                        status: "active".into(),
                        expires_at_unix_secs: None,
                        revision: 1,
                    },
                ],
                ..Default::default()
            })
            .unwrap();

        let revocations = Arc::new(InMemoryApiKeyRevocationStore::default());
        let router = CompositeServerRouter::new(endpoint, NoopOAuthHandler, 64 * 1024, None)
            .unwrap()
            .with_dynamic_policy(policy_store)
            .with_api_key_revocation_store(
                Arc::clone(&revocations) as Arc<dyn ApiKeyRevocationStore>
            );
        (Arc::new(router), revocations)
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn admin_revoke_api_key_enforces_cross_tenant_policy_write_boundary() {
        let (state, revocations) = build_revoke_test_router();

        // 1. tenant:write-only OAuth session revoking another tenant's key -> 403
        let resp = handle_admin_revoke_api_key(
            State(Arc::clone(&state)),
            Path("key-b".into()),
            None,
            bearer_headers("oauth-tenant-a-write"),
            Body::empty(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!revocations.is_revoked("key-b").await.unwrap());

        // 2. tenant:write-only OAuth session revoking unknown key -> 403 (fail closed)
        let resp = handle_admin_revoke_api_key(
            State(Arc::clone(&state)),
            Path("key-unknown".into()),
            None,
            bearer_headers("oauth-tenant-a-write"),
            Body::empty(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!revocations.is_revoked("key-unknown").await.unwrap());

        // 3. api_key with policy:write attempting cross-tenant revoke -> 403
        let resp = handle_admin_revoke_api_key(
            State(Arc::clone(&state)),
            Path("key-b".into()),
            None,
            bearer_headers("apikey-policy-write"),
            Body::empty(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!revocations.is_revoked("key-b").await.unwrap());

        // 4. tenant:write-only OAuth session revoking own tenant's key -> 200
        let resp = handle_admin_revoke_api_key(
            State(Arc::clone(&state)),
            Path("key-a".into()),
            None,
            bearer_headers("oauth-tenant-a-write"),
            Body::empty(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(revocations.is_revoked("key-a").await.unwrap());

        // 5. policy:write OIDC session revoking another tenant's key -> 200
        let resp = handle_admin_revoke_api_key(
            State(Arc::clone(&state)),
            Path("key-b".into()),
            None,
            bearer_headers("oidc-policy-write"),
            Body::empty(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(revocations.is_revoked("key-b").await.unwrap());
    }
}
