//! Asynchronous Axum/Hyper HTTP server, reverse-proxy policy, request decoding, and redacted access logs.

use std::{
    collections::BTreeMap,
    fmt, io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{Body, Bytes},
    extract::DefaultBodyLimit,
    http::{header::HeaderName, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use rand::{rngs::OsRng, RngCore as _};
use tokio::sync::{Notify, Semaphore};

use crate::{
    endpoint::{
        EndpointBody, EndpointMethod, EndpointRequest, EndpointResponse, EndpointResponseBody,
    },
    wire::{parse_json, JsonValue},
    AdminStatusProjection, AginixError, Budget, CancellationToken, DeliverySearchRequest,
    EffectiveConfigProjection, GitHubRevokeWorkerHandle, PublicError, PublicErrorCode,
    PublicIdentityProjection, QuotaSnapshot, ReadinessFailure, SearchStatus, StopReason,
    TransportProtocol, TransportSecurityContext,
};

/// Server framing, concurrency, and graceful shutdown limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpServerConfig {
    /// Local socket address to bind.
    pub bind_addr: SocketAddr,
    /// Maximum accepted HTTP header section size in bytes (retained for config compatibility;
    /// header framing is managed by Hyper under `axum::serve`).
    pub max_header_bytes: usize,
    /// Maximum accepted HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum time allowed to ingest a request body before aborting with `408 Request Timeout`.
    pub read_timeout: Duration,
    /// Per-response write timeout budget (retained for config compatibility; socket flushing is
    /// managed by Hyper under `axum::serve`).
    pub write_timeout: Duration,
    /// Delay after entering draining state (marking `/readyz` unready) before stopping HTTP
    /// connection acceptance, allowing orchestrators such as Kubernetes to finish endpoint removal.
    pub pre_drain_delay: Duration,
    /// Maximum time to wait for in-flight requests to drain during shutdown.
    pub drain_timeout: Duration,
    /// Force-stop grace window retained for config compatibility.
    pub force_stop_timeout: Duration,
    /// Maximum concurrently served HTTP requests.
    pub max_connections: usize,
}

impl HttpServerConfig {
    /// Creates a bounded HTTP configuration for a local socket address.
    pub fn new(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            max_header_bytes: 16 * 1024,
            max_body_bytes: 256 * 1024,
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            pre_drain_delay: Duration::ZERO,
            drain_timeout: Duration::from_secs(30),
            force_stop_timeout: Duration::from_secs(1),
            max_connections: 1024,
        }
    }

    /// Sets header and body byte limits.
    pub fn with_limits(mut self, max_header_bytes: usize, max_body_bytes: usize) -> Self {
        self.max_header_bytes = max_header_bytes;
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Sets read, write, and graceful drain timeouts.
    pub fn with_timeouts(
        mut self,
        read_timeout: Duration,
        write_timeout: Duration,
        drain_timeout: Duration,
    ) -> Self {
        self.read_timeout = read_timeout;
        self.write_timeout = write_timeout;
        self.drain_timeout = drain_timeout;
        self
    }

    /// Sets the pre-drain delay elapsed before stopping HTTP accept during graceful shutdown.
    ///
    /// When [`AxumServer::with_pre_drain_hook`] is installed and `pre_drain_delay` is positive,
    /// `on_pre_drain` runs immediately on shutdown (for example to flip `/readyz` to `503`) and
    /// `on_drain` is deferred until `pre_drain_delay` elapses.
    pub fn with_pre_drain_delay(mut self, pre_drain_delay: Duration) -> Self {
        self.pre_drain_delay = pre_drain_delay;
        self
    }

    /// Sets the force-stop grace window after the drain timeout elapses.
    pub fn with_force_stop_timeout(mut self, force_stop_timeout: Duration) -> Self {
        self.force_stop_timeout = force_stop_timeout;
        self
    }

    /// Sets the maximum concurrently active requests.
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    /// Validates all server bounds before binding a listener.
    pub fn validate(&self) -> io::Result<()> {
        if self.max_header_bytes == 0
            || self.max_body_bytes == 0
            || self.read_timeout.is_zero()
            || self.write_timeout.is_zero()
            || self.drain_timeout.is_zero()
            || self.force_stop_timeout.is_zero()
            || self.max_connections == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP server limits and timeouts must be positive",
            ));
        }
        Ok(())
    }
}

/// Canonical IPv4/IPv6 CIDR network permitted to act as a reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedProxyNetwork {
    network: IpAddr,
    prefix_length: u8,
}

impl TrustedProxyNetwork {
    /// Parses a canonical CIDR notation such as `10.0.0.0/8` or `127.0.0.1/32`.
    pub fn parse(cidr: &str) -> io::Result<Self> {
        let (ip_str, prefix_str) = cidr.split_once('/').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "trusted proxy CIDR is invalid")
        })?;
        let network = ip_str.parse::<IpAddr>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "trusted proxy IP is invalid")
        })?;
        let prefix_length = prefix_str.parse::<u8>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "trusted proxy prefix length is invalid",
            )
        })?;
        if !network_is_canonical(network, prefix_length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "trusted proxy CIDR must be canonical and non-wildcard",
            ));
        }
        Ok(Self {
            network,
            prefix_length,
        })
    }

    /// Returns whether `address` falls inside this CIDR network.
    pub fn contains(&self, address: IpAddr) -> bool {
        network_matches_prefix(self.network, address, self.prefix_length)
    }
}

/// Optional reverse-proxy trust policy validated on business and OAuth routes when configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxyPolicy {
    /// Canonical source CIDR networks allowed to supply `X-Forwarded-*` headers.
    pub allowed_networks: Vec<TrustedProxyNetwork>,
    /// Retained for configuration compatibility; standalone deployments keep this `false`.
    pub require_mtls: bool,
    /// Expected external scheme (`https`).
    pub external_scheme: String,
    /// Exact external authority (`Host` / `X-Forwarded-Host`) allowlist.
    pub allowed_authorities: Vec<String>,
}

impl TrustedProxyPolicy {
    /// Creates a policy requiring HTTPS forwarded requests from `allowed_networks`.
    pub fn https<I, S>(allowed_networks: Vec<TrustedProxyNetwork>, allowed_authorities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_networks,
            require_mtls: false,
            external_scheme: "https".into(),
            allowed_authorities: allowed_authorities.into_iter().map(Into::into).collect(),
        }
    }

    /// Sets whether proxy-hop mTLS verification is required.
    pub fn with_mtls(mut self, require_mtls: bool) -> Self {
        self.require_mtls = require_mtls;
        self
    }

    /// Validates network and authority allowlists before binding.
    pub fn validate(&self) -> io::Result<()> {
        if self.allowed_networks.is_empty()
            || self.allowed_authorities.is_empty()
            || self.external_scheme != "https"
            || self.allowed_authorities.iter().any(|authority| {
                authority.trim().is_empty()
                    || authority.contains('*')
                    || authority
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "trusted proxy policy requires non-empty networks and exact authorities",
            ));
        }
        Ok(())
    }

    /// Validates reverse-proxy source IP and single-hop `X-Forwarded-*` headers from an Axum `HeaderMap`.
    pub fn security_context_from_headers(
        &self,
        headers: &HeaderMap,
        peer_addr: Option<SocketAddr>,
    ) -> crate::Result<TransportSecurityContext> {
        self.validate()
            .map_err(|_| AginixError::InvalidRequest("trusted proxy policy is invalid".into()))?;
        let Some(peer) = peer_addr else {
            return Err(AginixError::Unauthorized);
        };
        if !self
            .allowed_networks
            .iter()
            .any(|network| network.contains(peer.ip()))
        {
            return Err(AginixError::Unauthorized);
        }
        if headers.contains_key("forwarded") {
            return Err(AginixError::Unauthorized);
        }
        let scheme = single_forwarded_header_map(headers, "x-forwarded-proto")?;
        let authority = single_forwarded_header_map(headers, "x-forwarded-host")?;
        if scheme != self.external_scheme
            || !self
                .allowed_authorities
                .iter()
                .any(|allowed| allowed == &authority)
        {
            return Err(AginixError::Unauthorized);
        }
        Ok(TransportSecurityContext {
            scheme,
            authority,
            mtls_peer_authenticated: false,
            mtls_peer_identity: None,
        })
    }
}

/// Lightweight HTTP request representation passed to OAuth and contract handlers.
///
/// Headers, query string, and body are always redacted in `Debug`.
pub struct HttpRequest {
    /// HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// Request path without query string.
    pub path: String,
    /// Optional raw query string (redacted in `Debug`).
    pub query: Option<String>,
    /// Lowercased HTTP headers (multiple `cookie` values joined with `"; "`).
    pub headers: BTreeMap<String, String>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
    /// Transport scheme (`http` or `https`).
    pub scheme: String,
    /// Peer socket address when known.
    pub peer_addr: Option<SocketAddr>,
    /// Cooperative/async cancellation token bound to request lifetime.
    pub cancellation: CancellationToken,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("has_query", &self.query.is_some())
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .field("scheme", &self.scheme)
            .field("peer_addr", &self.peer_addr)
            .finish()
    }
}

/// Lightweight HTTP response representation returned by internal route handlers.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl HttpResponse {
    /// Creates a JSON response with no sensitive diagnostic details.
    pub fn json(status: u16, body: String) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.into_bytes(),
        }
    }

    /// Creates a Prometheus text exposition response.
    pub fn prometheus(status: u16, body: String) -> Self {
        Self {
            status,
            headers: vec![(
                "content-type".into(),
                prometheus_client::encoding::prometheus_text::CONTENT_TYPE.into(),
            )],
            body: body.into_bytes(),
        }
    }

    /// Creates an OpenMetrics 1.0 text exposition response.
    pub fn openmetrics(status: u16, body: String) -> Self {
        Self {
            status,
            headers: vec![(
                "content-type".into(),
                "application/openmetrics-text; version=1.0.0; charset=utf-8".into(),
            )],
            body: body.into_bytes(),
        }
    }

    /// Converts this lightweight response into an Axum HTTP response.
    pub(crate) fn into_axum_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = (status, Body::from(self.body)).into_response();
        let headers = response.headers_mut();
        for (name, value) in self.headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&value),
            ) {
                headers.append(name, value);
            }
        }
        response
    }
}

/// Structured, redacted access log entry emitted once per HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AccessLogEntry {
    /// Unix timestamp in milliseconds when the response completed.
    pub ts_unix_ms: u128,
    /// HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// Request path without query string.
    pub path: String,
    /// HTTP status code.
    pub status: u16,
    /// Request handling latency in milliseconds.
    pub latency_ms: u128,
    /// Correlation request ID (`X-Request-Id` or auto-generated).
    pub request_id: String,
    /// W3C 32-hex trace ID (`traceparent` / `X-Trace-Id` or auto-generated).
    pub trace_id: String,
    /// W3C 16-hex span ID for this HTTP server span.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub span_id: String,
}

/// Formats an [`AccessLogEntry`] as a single-line redacted JSON log record.
pub fn format_access_log(entry: &AccessLogEntry) -> String {
    serde_json::to_string(entry).unwrap_or_else(|_| "{}".into())
}

type ShutdownCallback = Arc<dyn Fn() + Send + Sync>;
type PostDrainHook = Box<dyn FnOnce() -> crate::BoxFuture<'static, ()> + Send>;

/// Clonable handle used to initiate graceful draining and shutdown of [`AxumServer`].
#[derive(Clone)]
pub struct AxumShutdownHandle {
    notify: Arc<Notify>,
    triggered: Arc<AtomicBool>,
    pre_drain_invoked: Arc<AtomicBool>,
    drain_invoked: Arc<AtomicBool>,
    pre_drain_delay: Duration,
    on_pre_drain: Arc<Mutex<Option<ShutdownCallback>>>,
    on_drain: ShutdownCallback,
    worker_shutdowns: Arc<Mutex<Vec<CancellationToken>>>,
}

impl fmt::Debug for AxumShutdownHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AxumShutdownHandle")
            .field("triggered", &self.triggered.load(Ordering::Acquire))
            .field(
                "pre_drain_invoked",
                &self.pre_drain_invoked.load(Ordering::Acquire),
            )
            .field("drain_invoked", &self.drain_invoked.load(Ordering::Acquire))
            .finish()
    }
}

impl AxumShutdownHandle {
    /// Begins draining new requests and wakes the Axum graceful shutdown future.
    pub fn shutdown(&self) {
        if !self.triggered.swap(true, Ordering::AcqRel) {
            let has_pre_drain = self.invoke_on_pre_drain();
            if self.pre_drain_delay.is_zero() || !has_pre_drain {
                self.invoke_on_drain();
            }
            if let Ok(tokens) = self.worker_shutdowns.lock() {
                for token in tokens.iter() {
                    token.cancel();
                }
            }
            self.notify.notify_waiters();
        }
    }

    fn pre_drain_hook(&self) -> Option<ShutdownCallback> {
        self.on_pre_drain
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone))
    }

    fn invoke_on_pre_drain(&self) -> bool {
        let Some(hook) = self.pre_drain_hook() else {
            return false;
        };
        if !self.pre_drain_invoked.swap(true, Ordering::AcqRel) {
            (hook)();
        }
        true
    }

    fn invoke_on_drain(&self) {
        if !self.drain_invoked.swap(true, Ordering::AcqRel) {
            (self.on_drain)();
        }
    }

    fn register_pre_drain_hook(&self, hook: ShutdownCallback) {
        if let Ok(mut guard) = self.on_pre_drain.lock() {
            *guard = Some(hook);
        }
        if self.triggered.load(Ordering::Acquire) {
            let _ = self.invoke_on_pre_drain();
        }
    }

    fn register_worker_shutdown(&self, token: CancellationToken) {
        if self.triggered.load(Ordering::Acquire) {
            token.cancel();
            return;
        }
        if let Ok(mut tokens) = self.worker_shutdowns.lock() {
            tokens.push(token.clone());
        }
        if self.triggered.load(Ordering::Acquire) {
            token.cancel();
        }
    }
}

/// Asynchronous Axum/Hyper HTTP server supporting HTTP/1.1 Keep-Alive, HTTP/2, bounded
/// concurrency, and graceful draining.
pub struct AxumServer {
    listener: tokio::net::TcpListener,
    local_addr: SocketAddr,
    router: Router,
    config: HttpServerConfig,
    shutdown: AxumShutdownHandle,
    in_flight: Arc<Semaphore>,
    background_worker: Option<GitHubRevokeWorkerHandle>,
    control_plane_syncer: Option<crate::ControlPlaneSyncHandle>,
    post_drain_hooks: Vec<PostDrainHook>,
}

impl fmt::Debug for AxumServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AxumServer")
            .field("local_addr", &self.local_addr)
            .field("config", &self.config)
            .field(
                "background_worker_attached",
                &self.background_worker.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl AxumServer {
    /// Binds a Tokio TCP listener for the supplied Axum router and validated server limits.
    pub async fn bind(
        config: HttpServerConfig,
        router: Router,
        on_drain: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<Self> {
        config.validate()?;
        let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let shutdown = AxumShutdownHandle {
            notify: Arc::new(Notify::new()),
            triggered: Arc::new(AtomicBool::new(false)),
            pre_drain_invoked: Arc::new(AtomicBool::new(false)),
            drain_invoked: Arc::new(AtomicBool::new(false)),
            pre_drain_delay: config.pre_drain_delay,
            on_pre_drain: Arc::new(Mutex::new(None)),
            on_drain: Arc::new(on_drain),
            worker_shutdowns: Arc::new(Mutex::new(Vec::new())),
        };
        let in_flight = Arc::new(Semaphore::new(config.max_connections));
        Ok(Self {
            listener,
            local_addr,
            router,
            config,
            shutdown,
            in_flight,
            background_worker: None,
            control_plane_syncer: None,
            post_drain_hooks: Vec::new(),
        })
    }

    /// Installs a pre-drain readiness callback invoked immediately on [`AxumShutdownHandle::shutdown`].
    ///
    /// When `pre_drain_delay` is positive, `on_pre_drain` runs immediately so `/readyz` can flip to
    /// `503` while the server continues serving residual traffic during the pre-drain window; the
    /// primary `on_drain` callback passed to [`AxumServer::bind`] is deferred until `pre_drain_delay`
    /// elapses and graceful connection draining begins.
    pub fn with_pre_drain_hook(self, on_pre_drain: impl Fn() + Send + Sync + 'static) -> Self {
        self.shutdown
            .register_pre_drain_hook(Arc::new(on_pre_drain));
        self
    }

    /// Attaches a managed background [`GitHubRevokeWorkerHandle`] whose lifecycle is bound to this
    /// server's shutdown and `Drop` boundaries.
    pub fn with_background_worker(mut self, worker: GitHubRevokeWorkerHandle) -> Self {
        self.shutdown
            .register_worker_shutdown(worker.shutdown_token());
        self.background_worker = Some(worker);
        self
    }

    /// Attaches a managed background [`crate::ControlPlaneSyncHandle`] whose lifecycle ends with this server.
    pub fn with_control_plane_syncer(mut self, syncer: crate::ControlPlaneSyncHandle) -> Self {
        self.control_plane_syncer = Some(syncer);
        self
    }

    /// Registers an additional background worker cancellation token to be triggered during shutdown.
    pub fn with_shutdown_token(self, token: CancellationToken) -> Self {
        self.shutdown.register_worker_shutdown(token);
        self
    }

    /// Registers an asynchronous cleanup hook executed after HTTP draining finishes.
    ///
    /// Use this for final telemetry/ledger flushers whose channels must stay open while
    /// `pre_drain_delay` and in-flight HTTP requests finish draining.
    pub fn with_post_drain_hook<F, Fut>(mut self, hook: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        self.post_drain_hooks
            .push(Box::new(move || Box::pin(hook())));
        self
    }

    /// Returns the OS-assigned local address of the bound listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a clonable handle to trigger graceful shutdown (for example from signal handlers).
    pub fn shutdown_handle(&self) -> AxumShutdownHandle {
        self.shutdown.clone()
    }

    /// Runs the Axum server until shutdown is triggered and in-flight requests drain.
    pub async fn run(self) -> io::Result<()> {
        let shutdown_for_signal = self.shutdown.clone();
        let pre_drain_delay = self.config.pre_drain_delay;
        let drain_timeout = self.config.drain_timeout;
        let force_stop_timeout = self.config.force_stop_timeout;
        let max_connections = self.config.max_connections;
        let in_flight = Arc::clone(&self.in_flight);

        let shutdown_signal = async move {
            wait_for_shutdown(&shutdown_for_signal.notify, &shutdown_for_signal.triggered).await;
            if !pre_drain_delay.is_zero() {
                tokio::time::sleep(pre_drain_delay).await;
            }
            shutdown_for_signal.invoke_on_drain();
        };

        let concurrency_guard = Arc::clone(&self.in_flight);
        let guarded_router = self
            .router
            .layer(DefaultBodyLimit::max(self.config.max_body_bytes))
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let semaphore = Arc::clone(&concurrency_guard);
                    async move {
                        if is_operational_probe_request(req.method(), req.uri().path()) {
                            return next.run(req).await;
                        }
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
                },
            ));

        let serve_future = axum::serve(
            self.listener,
            guarded_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal);

        // Bound graceful draining once shutdown has been requested so stuck peers cannot hang exit.
        let notify_drain = Arc::clone(&self.shutdown.notify);
        let triggered_drain = Arc::clone(&self.shutdown.triggered);
        let drain_guard = async move {
            wait_for_shutdown(&notify_drain, &triggered_drain).await;
            tokio::time::sleep(pre_drain_delay.saturating_add(drain_timeout)).await;
        };

        let result = tokio::select! {
            result = serve_future => result,
            _ = drain_guard => {
                if in_flight.available_permits() < max_connections {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP graceful drain timed out",
                    ))
                } else {
                    Ok(())
                }
            }
        };

        for hook in self.post_drain_hooks {
            hook().await;
        }
        if let Some(worker) = self.background_worker {
            let _ = tokio::time::timeout(force_stop_timeout, worker.join()).await;
        }
        result
    }
}

fn is_operational_probe_request(method: &Method, path: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
        && matches!(path, "/healthz" | "/readyz" | "/metrics")
}

async fn wait_for_shutdown(notify: &Notify, triggered: &AtomicBool) {
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if triggered.load(Ordering::Acquire) {
            return;
        }
        notified.await;
        if triggered.load(Ordering::Acquire) {
            return;
        }
    }
}

/// Failure kind returned when reading a bounded HTTP request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyReadError {
    /// Request body exceeded `max_body_bytes`.
    TooLarge,
    /// Request body did not finish arriving within `read_timeout`.
    Timeout,
    /// Underlying transport/framing error while reading the body.
    Io,
}

/// Reads an Axum request body while enforcing both `max_body_bytes` and `read_timeout`.
pub(crate) async fn read_bounded_body(
    body: Body,
    max_body_bytes: usize,
    read_timeout: Duration,
) -> std::result::Result<Bytes, BodyReadError> {
    match tokio::time::timeout(read_timeout, axum::body::to_bytes(body, max_body_bytes)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(error)) => {
            if error.to_string().contains("length limit exceeded") {
                Err(BodyReadError::TooLarge)
            } else {
                Err(BodyReadError::Io)
            }
        }
        Err(_) => Err(BodyReadError::Timeout),
    }
}

/// Parses a `/v1/search` (or JSON-RPC `params`) body and HTTP headers into a
/// [`DeliverySearchRequest`], using the service's configured `max_timeout` and `max_limit`.
///
/// - Missing `"limit"` defaults to `10.min(max_limit).max(1)`.
/// - Partial `"budget"` objects override only the supplied fields; omitted fields use defaults.
/// - Missing `X-Request-Id` / `X-Trace-Id` headers are auto-generated with bounded random IDs.
pub(crate) fn parse_search_request(
    headers: &HeaderMap,
    body: &[u8],
    max_timeout: Duration,
    max_limit: usize,
    cancellation: CancellationToken,
) -> crate::Result<DeliverySearchRequest> {
    let object = match parse_json(body, 8)? {
        JsonValue::Object(object) => object,
        _ => {
            return Err(AginixError::InvalidRequest(
                "search body must be a JSON object".into(),
            ))
        }
    };
    let query = string_field(&object, "query")?;
    let default_limit = 10usize.min(max_limit).max(1);
    let limit = match object.get("limit") {
        None | Some(JsonValue::Null) => default_limit,
        Some(_) => {
            let parsed = number_field(&object, "limit")?;
            let parsed = usize::try_from(parsed).map_err(|_| AginixError::BudgetExceeded)?;
            if parsed == 0 {
                return Err(AginixError::InvalidRequest(
                    "search limit must be positive".into(),
                ));
            }
            parsed
        }
    };
    let answer_mode = match object.get("answer_mode") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Bool(enabled)) => Some(*enabled),
        _ => {
            return Err(AginixError::InvalidRequest(
                "answer_mode must be a boolean".into(),
            ))
        }
    };
    let space_id = match object.get("space_id") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 128 || trimmed.bytes().any(|b| b.is_ascii_control()) {
                return Err(AginixError::InvalidRequest(
                    "space_id must be <= 128 chars without control characters".into(),
                ));
            } else {
                Some(trimmed.to_owned())
            }
        }
        _ => {
            return Err(AginixError::InvalidRequest(
                "space_id must be a string".into(),
            ))
        }
    };
    let folder_path_prefix = match object.get("folder_path_prefix") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().count() > 512 || trimmed.bytes().any(|b| b.is_ascii_control())
            {
                return Err(AginixError::InvalidRequest(
                    "folder_path_prefix must be <= 512 chars without control characters".into(),
                ));
            } else {
                Some(trimmed.to_owned())
            }
        }
        _ => {
            return Err(AginixError::InvalidRequest(
                "folder_path_prefix must be a string".into(),
            ))
        }
    };
    let data_scopes = match object.get("data_scopes") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Array(items)) => {
            if items.is_empty() || items.len() > 64 {
                return Err(AginixError::InvalidRequest(
                    "data_scopes must contain 1..=64 entries".into(),
                ));
            }
            let mut scopes = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    JsonValue::String(raw) => {
                        let trimmed = raw.trim();
                        if trimmed.is_empty()
                            || trimmed.len() > 128
                            || trimmed.bytes().any(|b| b.is_ascii_control())
                        {
                            return Err(AginixError::InvalidRequest(
                                "data_scopes entries must be non-empty strings without control characters"
                                    .into(),
                            ));
                        }
                        scopes.push(trimmed.to_owned());
                    }
                    _ => {
                        return Err(AginixError::InvalidRequest(
                            "data_scopes entries must be strings".into(),
                        ));
                    }
                }
            }
            Some(scopes.into_boxed_slice())
        }
        _ => {
            return Err(AginixError::InvalidRequest(
                "data_scopes must be an array of strings".into(),
            ));
        }
    };
    let budget = match object.get("budget") {
        None | Some(JsonValue::Null) => Budget::default(),
        Some(JsonValue::Object(value)) => {
            let defaults = Budget::default();
            Budget {
                max_iterations: optional_number_object_field(
                    value,
                    "max_iterations",
                    defaults.max_iterations,
                )?,
                max_tasks: optional_number_object_field(value, "max_tasks", defaults.max_tasks)?,
                max_candidates: optional_number_object_field(
                    value,
                    "max_candidates",
                    defaults.max_candidates,
                )?,
            }
        }
        _ => {
            return Err(AginixError::InvalidRequest(
                "budget must be an object".into(),
            ))
        }
    };
    let request_id = resolve_correlation_id(headers, "x-request-id", "req")?;
    let (trace_id, _, _, _) = resolve_w3c_trace_context(headers);
    let credential = extract_bearer_credential(headers)?;
    let deadline = Instant::now()
        .checked_add(max_timeout)
        .ok_or(AginixError::Timeout)?;
    Ok(DeliverySearchRequest {
        request_id,
        trace_id,
        credential,
        query,
        limit,
        answer_mode,
        data_scopes,
        space_id,
        folder_path_prefix,
        budget,
        deadline,
        body_bytes: body.len(),
        quota_cost: limit.min(100),
        cancellation,
    })
}

pub(crate) fn parse_eval_compare_request(
    headers: &HeaderMap,
    body: &[u8],
    max_timeout: Duration,
    max_limit: usize,
    cancellation: CancellationToken,
) -> crate::Result<(DeliverySearchRequest, crate::EvalCompareOverrides)> {
    let search = parse_search_request(headers, body, max_timeout, max_limit, cancellation)?;
    let object = match parse_json(body, 8)? {
        JsonValue::Object(object) => object,
        _ => {
            return Err(AginixError::InvalidRequest(
                "eval compare body must be a JSON object".into(),
            ))
        }
    };
    let mut overrides = crate::EvalCompareOverrides::default();
    if let Some(ov_val) = object.get("overrides") {
        match ov_val {
            JsonValue::Null => {}
            JsonValue::Object(ov_obj) => {
                let parse_opt_str = |key: &str| -> crate::Result<Option<String>> {
                    match ov_obj.get(key) {
                        None | Some(JsonValue::Null) => Ok(None),
                        Some(JsonValue::String(s)) => {
                            let trimmed = s.trim();
                            if trimmed.is_empty() {
                                Ok(None)
                            } else if trimmed.len() > 128 {
                                Err(AginixError::InvalidRequest(format!(
                                    "overrides.{key} exceeds 128 bytes"
                                )))
                            } else {
                                Ok(Some(trimmed.to_owned()))
                            }
                        }
                        _ => Err(AginixError::InvalidRequest(format!(
                            "overrides.{key} must be a string"
                        ))),
                    }
                };
                overrides.chat_provider_id = parse_opt_str("chat_provider_id")?;
                overrides.chat_model = parse_opt_str("chat_model")?;
                overrides.prompt_profile_id = parse_opt_str("prompt_profile_id")?;
                overrides.reranker_enabled = match ov_obj.get("reranker_enabled") {
                    None | Some(JsonValue::Null) => None,
                    Some(JsonValue::Bool(b)) => Some(*b),
                    _ => {
                        return Err(AginixError::InvalidRequest(
                            "overrides.reranker_enabled must be a boolean".into(),
                        ));
                    }
                };
                overrides.reranker_top_n = match ov_obj.get("reranker_top_n") {
                    None | Some(JsonValue::Null) => None,
                    Some(_) => {
                        let parsed = number_field(ov_obj, "reranker_top_n")?;
                        let val = usize::try_from(parsed).map_err(|_| {
                            AginixError::InvalidRequest(
                                "overrides.reranker_top_n must be within 1..=100".into(),
                            )
                        })?;
                        if !(1..=100).contains(&val) {
                            return Err(AginixError::InvalidRequest(
                                "overrides.reranker_top_n must be within 1..=100".into(),
                            ));
                        }
                        Some(val)
                    }
                };
            }
            _ => {
                return Err(AginixError::InvalidRequest(
                    "overrides must be a JSON object".into(),
                ));
            }
        }
    }
    Ok((search, overrides))
}

pub(crate) fn parse_fingerprint_ids_request(body: &[u8]) -> crate::Result<Vec<String>> {
    const MAX_FINGERPRINT_IDS: usize = 500;
    const MAX_ID_BYTES: usize = 256;
    let object = match parse_json(body, 4)? {
        JsonValue::Object(object) => object,
        _ => {
            return Err(AginixError::InvalidRequest(
                "fingerprint request body must be a JSON object".into(),
            ))
        }
    };
    let Some(JsonValue::Array(items)) = object.get("ids") else {
        return Err(AginixError::InvalidRequest(
            "ids must be a non-empty JSON array".into(),
        ));
    };
    if items.is_empty() || items.len() > MAX_FINGERPRINT_IDS {
        return Err(AginixError::InvalidRequest(
            "ids must contain 1..=500 entries".into(),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::String(id) = item else {
            return Err(AginixError::InvalidRequest(
                "each id must be a string".into(),
            ));
        };
        if id.trim().is_empty()
            || id.len() > MAX_ID_BYTES
            || id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(AginixError::InvalidRequest(
                "id must be a bounded printable string".into(),
            ));
        }
        out.push(id.clone());
    }
    Ok(out)
}

pub(crate) fn serialize_fingerprints(pairs: &[(String, String)]) -> String {
    let fingerprints: serde_json::Map<String, serde_json::Value> = pairs
        .iter()
        .map(|(raw, fp)| (raw.clone(), serde_json::Value::String(fp.clone())))
        .collect();
    serde_json::json!({ "fingerprints": fingerprints }).to_string()
}

pub(crate) fn extract_bearer_credential(headers: &HeaderMap) -> crate::Result<String> {
    const MAX_BEARER_TOKEN_BYTES: usize = 16 * 1024;
    let token = single_header_str(headers, "authorization")?
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| {
            !value.is_empty()
                && value.len() <= MAX_BEARER_TOKEN_BYTES
                && !value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        })
        .ok_or(AginixError::Unauthorized)?;
    Ok(token.to_owned())
}

pub(crate) fn serialize_identity_projection(projection: &PublicIdentityProjection) -> String {
    #[derive(serde::Serialize)]
    struct WireIdentity<'a> {
        subject_fingerprint: &'a str,
        tenant_fingerprint: &'a str,
        tenant_id: &'a str,
        permissions: &'a [String],
        data_scopes: &'a [String],
        available_tenants: &'a [String],
        policy_version: &'a str,
        authentication_source: &'a str,
        expires_at_unix_secs: Option<u64>,
    }
    serde_json::to_string(&WireIdentity {
        subject_fingerprint: &projection.subject_fingerprint,
        tenant_fingerprint: &projection.tenant_fingerprint,
        tenant_id: &projection.tenant_id,
        permissions: &projection.permissions,
        data_scopes: &projection.data_scopes,
        available_tenants: &projection.available_tenants,
        policy_version: &projection.policy_version,
        authentication_source: &projection.authentication_source,
        expires_at_unix_secs: projection.expires_at_unix_secs,
    })
    .unwrap_or_else(|_| "{}".into())
}

pub(crate) fn serialize_quota_snapshot(snapshot: &QuotaSnapshot) -> String {
    #[derive(serde::Serialize)]
    struct WireQuota<'a> {
        tenant_id: &'a str,
        window_secs: u64,
        window_remaining_secs: u64,
        max_requests: usize,
        current_requests: usize,
        max_active: usize,
        active_leases: usize,
    }
    serde_json::to_string(&WireQuota {
        tenant_id: &snapshot.tenant_id,
        window_secs: snapshot.window_secs,
        window_remaining_secs: snapshot.window_remaining_secs,
        max_requests: snapshot.max_requests,
        current_requests: snapshot.current_requests,
        max_active: snapshot.max_active,
        active_leases: snapshot.active_leases,
    })
    .unwrap_or_else(|_| "{}".into())
}

pub(crate) fn serialize_admin_status(status: &AdminStatusProjection) -> String {
    let failures: Vec<&'static str> = status
        .failures
        .iter()
        .map(|failure| match failure {
            ReadinessFailure::Configuration => "configuration",
            ReadinessFailure::IdentityProvider => "identity_provider",
            ReadinessFailure::QuotaBackend => "quota_backend",
            ReadinessFailure::SearchBackend => "search_backend",
            ReadinessFailure::ModelProvider => "model_provider",
            ReadinessFailure::AuditSink => "audit_sink",
            ReadinessFailure::Draining => "draining",
        })
        .collect();
    serde_json::json!({
        "ready": status.ready,
        "draining": status.draining,
        "failures": failures,
        "checks": {
            "lifecycle": status.checks.lifecycle,
            "identity": status.checks.identity,
            "quota": status.checks.quota,
            "runtime": status.checks.runtime,
            "oauth": status.checks.oauth,
            "audit": status.checks.audit,
        }
    })
    .to_string()
}

pub(crate) fn serialize_effective_config(config: &EffectiveConfigProjection) -> String {
    serde_json::to_string(config).unwrap_or_else(|_| "{}".into())
}

pub(crate) fn resolve_correlation_id(
    headers: &HeaderMap,
    name: &str,
    prefix: &str,
) -> crate::Result<String> {
    match single_header_str(headers, name)? {
        Some(value) => {
            if value.is_empty()
                || value.len() > 128
                || value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            {
                return Err(AginixError::InvalidRequest(
                    "request identifier is invalid".into(),
                ));
            }
            Ok(value.to_owned())
        }
        None => Ok(generate_correlation_id(prefix)),
    }
}

pub(crate) fn generate_correlation_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut id = String::with_capacity(prefix.len() + 1 + 16);
    id.push_str(prefix);
    id.push('-');
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut id, "{byte:02x}");
    }
    id
}

/// Resolves W3C Trace Context from `traceparent` (preferred) or a valid 32-hex `X-Trace-Id`.
/// Returns `(trace_id, parent_span_id, trace_flags, invalid_traceparent)`.
pub(crate) fn resolve_w3c_trace_context(headers: &HeaderMap) -> (String, Option<String>, u8, bool) {
    if let Ok(Some(raw_tp)) = single_header_str(headers, "traceparent") {
        let trimmed = raw_tp.trim();
        if !trimmed.is_empty() {
            if let Some(tp) = crate::observability::W3cTraceParent::parse(trimmed) {
                return (tp.trace_id, Some(tp.span_id), tp.trace_flags, false);
            }
            return (crate::observability::generate_w3c_trace_id(), None, 1, true);
        }
    }
    if let Ok(Some(raw_tid)) = single_header_str(headers, "x-trace-id") {
        let trimmed = raw_tid.trim().to_ascii_lowercase();
        if crate::observability::is_valid_w3c_hex_id(&trimmed, 32) {
            return (trimmed, None, 1, false);
        }
    }
    (
        crate::observability::generate_w3c_trace_id(),
        None,
        1,
        false,
    )
}

pub(crate) fn build_security_context(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxy: Option<&TrustedProxyPolicy>,
) -> crate::Result<TransportSecurityContext> {
    match trusted_proxy {
        Some(policy) => policy.security_context_from_headers(headers, peer_addr),
        None => {
            let authority = headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("localhost")
                .to_owned();
            Ok(TransportSecurityContext {
                scheme: "http".into(),
                authority,
                mtls_peer_authenticated: false,
                mtls_peer_identity: None,
            })
        }
    }
}

pub(crate) fn headers_to_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        let Ok(value_str) = value.to_str() else {
            continue;
        };
        let key = name.as_str().to_ascii_lowercase();
        let sep = if key == "cookie" { "; " } else { ", " };
        map.entry(key)
            .and_modify(|existing| {
                existing.push_str(sep);
                existing.push_str(value_str);
            })
            .or_insert_with(|| value_str.to_owned());
    }
    map
}

pub(crate) fn endpoint_request_for_search(
    security: TransportSecurityContext,
    search: DeliverySearchRequest,
) -> EndpointRequest {
    EndpointRequest {
        protocol: TransportProtocol::Http,
        method: EndpointMethod::Post,
        path: "/v1/search".into(),
        security,
        body: EndpointBody::Search(Box::new(search)),
    }
}

pub(crate) fn endpoint_error(error: AginixError) -> EndpointResponse {
    EndpointResponse {
        status: public_error_status(error.public_error().code),
        body: EndpointResponseBody::Error(error.public_error()),
    }
}

pub(crate) fn endpoint_response(response: EndpointResponse) -> HttpResponse {
    let body = match response.body {
        EndpointResponseBody::Metrics(metrics) => {
            return HttpResponse::prometheus(response.status, metrics)
        }
        EndpointResponseBody::Empty => "{\"status\":\"ok\"}".into(),
        EndpointResponseBody::Readiness(readiness) => format!(
            "{{\"status\":\"{}\"}}",
            if readiness.http_status() == 200 {
                "ready"
            } else {
                "not_ready"
            }
        ),
        EndpointResponseBody::Error(error) => public_error_json(error),
        EndpointResponseBody::Search(response) => search_response_json(&response),
    };
    HttpResponse::json(response.status, body)
}

pub(crate) fn public_error_status(code: PublicErrorCode) -> u16 {
    match code {
        PublicErrorCode::InvalidRequest | PublicErrorCode::InvalidToolCall => 400,
        PublicErrorCode::Unauthorized => 403,
        PublicErrorCode::Cancelled => 499,
        PublicErrorCode::Timeout => 504,
        PublicErrorCode::BudgetExceeded => 429,
        PublicErrorCode::DependencyFailure => 503,
        PublicErrorCode::InternalFailure => 500,
    }
}

pub(crate) fn public_error_json(error: PublicError) -> String {
    serde_json::json!({
        "error": {
            "code": public_error_code(error.code),
            "retryable": error.retryable,
        }
    })
    .to_string()
}

pub(crate) fn public_error_code(code: PublicErrorCode) -> &'static str {
    match code {
        PublicErrorCode::InvalidRequest => "invalid_request",
        PublicErrorCode::Unauthorized => "unauthorized",
        PublicErrorCode::Cancelled => "cancelled",
        PublicErrorCode::Timeout => "timeout",
        PublicErrorCode::BudgetExceeded => "budget_exceeded",
        PublicErrorCode::InvalidToolCall => "invalid_tool_call",
        PublicErrorCode::DependencyFailure => "dependency_failure",
        PublicErrorCode::InternalFailure => "internal_failure",
    }
}

pub(crate) fn search_response_json(response: &crate::PublicSearchResponse) -> String {
    #[derive(serde::Serialize)]
    struct WireHit<'a> {
        id: &'a str,
        title: &'a str,
        content: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        space_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        folder_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_url: Option<&'a str>,
        metadata: &'a BTreeMap<String, String>,
        score: f32,
    }
    #[derive(serde::Serialize)]
    struct WireCitation<'a> {
        document_id: &'a str,
        backend: &'a str,
    }
    #[derive(serde::Serialize)]
    struct WireError {
        code: &'static str,
        retryable: bool,
    }
    #[derive(serde::Serialize)]
    struct WireUsage {
        cost_units: usize,
        input_tokens: usize,
        output_tokens: usize,
    }
    #[derive(serde::Serialize)]
    struct WireSearchResponse<'a> {
        request_id: &'a str,
        trace_id: &'a str,
        hits: Vec<WireHit<'a>>,
        answer: Option<&'a str>,
        citations: Vec<WireCitation<'a>>,
        grounding: &'static str,
        status: &'static str,
        stop_reason: &'static str,
        error: Option<WireError>,
        synthesis_model: Option<&'a str>,
        fallback_used: bool,
        resource_usage: Option<WireUsage>,
        budget_degraded: bool,
    }

    let status = match response.status {
        SearchStatus::Completed => "completed",
        SearchStatus::Partial => "partial",
        SearchStatus::Cancelled => "cancelled",
        SearchStatus::Failed => "failed",
    };
    let stop_reason = match &response.stop_reason {
        StopReason::BudgetExhausted { .. } => "budget_exhausted",
        StopReason::Cancelled => "cancelled",
        StopReason::Timeout => "timeout",
        StopReason::CleanupPending { .. } => "cleanup_pending",
        StopReason::TargetReached => "target_reached",
        StopReason::PlanExhausted => "plan_exhausted",
        StopReason::Failed => "failed",
    };
    let grounding = match &response.grounding {
        crate::GroundingStatus::NotRequested => "not_requested",
        crate::GroundingStatus::Unverified => "unverified",
        crate::GroundingStatus::Grounded { .. } => "grounded",
        crate::GroundingStatus::NoEvidence => "no_evidence",
        crate::GroundingStatus::LowCoverage => "low_coverage",
    };
    let wire = WireSearchResponse {
        request_id: &response.request_id,
        trace_id: &response.trace_id,
        hits: response
            .hits
            .iter()
            .map(|hit| WireHit {
                id: &hit.document.id,
                title: &hit.document.title,
                content: &hit.document.content,
                space_id: hit.document.space_id.as_deref(),
                folder_id: hit.document.folder_id.as_deref(),
                source_url: hit.document.source_url.as_deref(),
                metadata: &hit.document.metadata,
                score: if hit.score.is_finite() {
                    hit.score
                } else {
                    0.0
                },
            })
            .collect(),
        answer: response.answer.as_deref(),
        citations: response
            .citations
            .iter()
            .map(|citation| WireCitation {
                document_id: &citation.document_id,
                backend: &citation.backend,
            })
            .collect(),
        grounding,
        status,
        stop_reason,
        error: response.error.map(|error| WireError {
            code: public_error_code(error.code),
            retryable: error.retryable,
        }),
        synthesis_model: response.synthesis_model.as_deref(),
        fallback_used: response.fallback_used,
        resource_usage: response.resource_usage.as_deref().map(|u| WireUsage {
            cost_units: u.cost_units,
            input_tokens: u.input_tokens,
            output_tokens: u.output_tokens,
        }),
        budget_degraded: response.budget_degraded,
    };
    serde_json::to_string(&wire).unwrap_or_else(|_| "{}".into())
}

pub(crate) fn search_stream_event_sse_frame(event: &crate::PublicSearchStreamEvent) -> String {
    #[derive(serde::Serialize)]
    struct WireHit<'a> {
        id: &'a str,
        title: &'a str,
        content: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        space_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        folder_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_url: Option<&'a str>,
        metadata: &'a BTreeMap<String, String>,
        score: f32,
    }
    #[derive(serde::Serialize)]
    struct WireCitation<'a> {
        document_id: &'a str,
        backend: &'a str,
    }
    #[derive(serde::Serialize)]
    struct WireUsage {
        cost_units: usize,
        input_tokens: usize,
        output_tokens: usize,
    }
    let encode_status = |status: SearchStatus| match status {
        SearchStatus::Completed => "completed",
        SearchStatus::Partial => "partial",
        SearchStatus::Cancelled => "cancelled",
        SearchStatus::Failed => "failed",
    };
    let encode_stop = |stop: &StopReason| match stop {
        StopReason::BudgetExhausted { .. } => "budget_exhausted",
        StopReason::Cancelled => "cancelled",
        StopReason::Timeout => "timeout",
        StopReason::CleanupPending { .. } => "cleanup_pending",
        StopReason::TargetReached => "target_reached",
        StopReason::PlanExhausted => "plan_exhausted",
        StopReason::Failed => "failed",
    };
    let encode_grounding = |g: &crate::GroundingStatus| match g {
        crate::GroundingStatus::NotRequested => "not_requested",
        crate::GroundingStatus::Unverified => "unverified",
        crate::GroundingStatus::Grounded { .. } => "grounded",
        crate::GroundingStatus::NoEvidence => "no_evidence",
        crate::GroundingStatus::LowCoverage => "low_coverage",
    };

    let (event_name, json) = match event {
        crate::PublicSearchStreamEvent::Meta {
            request_id,
            trace_id,
        } => (
            "meta",
            serde_json::json!({
                "request_id": request_id,
                "trace_id": trace_id,
            })
            .to_string(),
        ),
        crate::PublicSearchStreamEvent::Hits { hits } => {
            let wire_hits: Vec<WireHit<'_>> = hits
                .iter()
                .map(|hit| WireHit {
                    id: &hit.document.id,
                    title: &hit.document.title,
                    content: &hit.document.content,
                    space_id: hit.document.space_id.as_deref(),
                    folder_id: hit.document.folder_id.as_deref(),
                    source_url: hit.document.source_url.as_deref(),
                    metadata: &hit.document.metadata,
                    score: if hit.score.is_finite() {
                        hit.score
                    } else {
                        0.0
                    },
                })
                .collect();
            (
                "hits",
                serde_json::to_string(&serde_json::json!({ "hits": wire_hits }))
                    .unwrap_or_else(|_| "{\"hits\":[]}".into()),
            )
        }
        crate::PublicSearchStreamEvent::Delta { text } => {
            ("delta", serde_json::json!({ "text": text }).to_string())
        }
        crate::PublicSearchStreamEvent::Done {
            status,
            stop_reason,
            grounding,
            citations,
            synthesis_model,
            fallback_used,
            resource_usage,
            budget_degraded,
        } => {
            #[derive(serde::Serialize)]
            struct WireDone<'a> {
                status: &'static str,
                stop_reason: &'static str,
                grounding: &'static str,
                citations: Vec<WireCitation<'a>>,
                synthesis_model: Option<&'a str>,
                fallback_used: bool,
                resource_usage: Option<WireUsage>,
                budget_degraded: bool,
            }
            let payload = WireDone {
                status: encode_status(*status),
                stop_reason: encode_stop(stop_reason),
                grounding: encode_grounding(grounding),
                citations: citations
                    .iter()
                    .map(|c| WireCitation {
                        document_id: &c.document_id,
                        backend: &c.backend,
                    })
                    .collect(),
                synthesis_model: synthesis_model.as_deref(),
                fallback_used: *fallback_used,
                resource_usage: resource_usage.as_deref().map(|u| WireUsage {
                    cost_units: u.cost_units,
                    input_tokens: u.input_tokens,
                    output_tokens: u.output_tokens,
                }),
                budget_degraded: *budget_degraded,
            };
            (
                "done",
                serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into()),
            )
        }
        crate::PublicSearchStreamEvent::GroundingRejected {
            reason,
            status,
            stop_reason,
            grounding,
            synthesis_model,
            resource_usage,
        } => {
            #[derive(serde::Serialize)]
            struct WireRejected<'a> {
                reason: &'a str,
                status: &'static str,
                stop_reason: &'static str,
                grounding: &'static str,
                synthesis_model: Option<&'a str>,
                resource_usage: Option<WireUsage>,
            }
            let payload = WireRejected {
                reason,
                status: encode_status(*status),
                stop_reason: encode_stop(stop_reason),
                grounding: encode_grounding(grounding),
                synthesis_model: synthesis_model.as_deref(),
                resource_usage: resource_usage.as_deref().map(|u| WireUsage {
                    cost_units: u.cost_units,
                    input_tokens: u.input_tokens,
                    output_tokens: u.output_tokens,
                }),
            };
            (
                "grounding_rejected",
                serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into()),
            )
        }
        crate::PublicSearchStreamEvent::Error { error } => ("error", public_error_json(*error)),
    };
    format!("event: {event_name}\ndata: {json}\n\n")
}

pub(crate) fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> crate::Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AginixError::InvalidRequest(format!(
            "duplicate {name} header is not allowed"
        )));
    }
    let text = first
        .to_str()
        .map_err(|_| AginixError::InvalidRequest(format!("{name} header must be valid UTF-8")))?;
    Ok(Some(text))
}

fn single_forwarded_header_map(headers: &HeaderMap, name: &str) -> crate::Result<String> {
    let Some(value) = single_header_str(headers, name).map_err(|_| AginixError::Unauthorized)?
    else {
        return Err(AginixError::Unauthorized);
    };
    if value.is_empty()
        || value.contains(',')
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(AginixError::Unauthorized);
    }
    Ok(value.to_owned())
}

fn string_field(object: &BTreeMap<String, JsonValue>, name: &str) -> crate::Result<String> {
    match object.get(name) {
        Some(JsonValue::String(value)) if !value.is_empty() => Ok(value.clone()),
        _ => Err(AginixError::InvalidRequest(format!(
            "{name} must be a non-empty string"
        ))),
    }
}

fn number_field(object: &BTreeMap<String, JsonValue>, name: &str) -> crate::Result<u64> {
    object
        .get(name)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| AginixError::InvalidRequest(format!("{name} must be a positive integer")))
}

fn optional_number_object_field(
    object: &BTreeMap<String, JsonValue>,
    name: &str,
    default: usize,
) -> crate::Result<usize> {
    match object.get(name) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(_) => {
            let value = number_field(object, name)?;
            usize::try_from(value).map_err(|_| AginixError::BudgetExceeded)
        }
    }
}

fn network_matches_prefix(network: IpAddr, address: IpAddr, prefix_length: u8) -> bool {
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            if prefix_length > 32 {
                return false;
            }
            let network = u32::from(network);
            let address = u32::from(address);
            let mask = if prefix_length == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_length)
            };
            (network & mask) == (address & mask)
        }
        (IpAddr::V4(network), IpAddr::V6(address)) => {
            address.to_ipv4_mapped().is_some_and(|address| {
                network_matches_prefix(IpAddr::V4(network), IpAddr::V4(address), prefix_length)
            })
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            if prefix_length > 128 {
                return false;
            }
            let network = u128::from(network);
            let address = u128::from(address);
            let mask = if prefix_length == 0 {
                0
            } else {
                u128::MAX << (128 - prefix_length)
            };
            (network & mask) == (address & mask)
        }
        _ => false,
    }
}

fn network_is_canonical(network: IpAddr, prefix_length: u8) -> bool {
    match network {
        IpAddr::V4(address) => {
            if prefix_length == 0 || prefix_length > 32 {
                return false;
            }
            let address = u32::from(address);
            let mask = u32::MAX << (32 - prefix_length);
            address & !mask == 0
        }
        IpAddr::V6(address) => {
            if prefix_length == 0 || prefix_length > 128 {
                return false;
            }
            let address = u128::from(address);
            let mask = u128::MAX << (128 - prefix_length);
            address & !mask == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_proxy_cidr_rejects_non_canonical_and_wildcards() {
        assert!(TrustedProxyNetwork::parse("10.0.0.0/8").is_ok());
        assert!(TrustedProxyNetwork::parse("127.0.0.1/32").is_ok());
        assert!(TrustedProxyNetwork::parse("10.0.0.1/8").is_err());
        assert!(TrustedProxyNetwork::parse("0.0.0.0/0").is_err());
        assert!(TrustedProxyNetwork::parse("::/0").is_err());
    }

    #[test]
    fn parse_search_request_supports_default_limit_partial_budget_auto_ids_and_policy_timeout() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer sess-123"));

        let req = parse_search_request(
            &headers,
            br#"{"query":"rust","budget":{"max_iterations":2}}"#,
            Duration::from_secs(7),
            50,
            CancellationToken::new(),
        )
        .expect("parses cleanly");

        assert_eq!(req.query, "rust");
        assert_eq!(req.limit, 10);
        assert_eq!(req.budget.max_iterations, 2);
        assert_eq!(req.budget.max_tasks, Budget::default().max_tasks);
        assert_eq!(req.budget.max_candidates, Budget::default().max_candidates);
        assert!(req.request_id.starts_with("req-"));
        assert!(crate::observability::is_valid_w3c_hex_id(&req.trace_id, 32));
        let remaining = req.deadline.saturating_duration_since(Instant::now());
        assert!(remaining <= Duration::from_secs(7));
        assert!(remaining >= Duration::from_secs(5));
    }

    #[test]
    fn resolve_w3c_trace_context_propagates_valid_traceparent_and_rejects_malformed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                .parse()
                .unwrap(),
        );
        let (tid, parent, flags, invalid) = resolve_w3c_trace_context(&headers);
        assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parent.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(flags, 1);
        assert!(!invalid);

        let mut bad = HeaderMap::new();
        bad.insert(
            "traceparent",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
                .parse()
                .unwrap(),
        );
        let (tid2, parent2, _, invalid2) = resolve_w3c_trace_context(&bad);
        assert!(invalid2);
        assert!(parent2.is_none());
        assert!(crate::observability::is_valid_w3c_hex_id(&tid2, 32));
    }

    #[test]
    fn access_log_format_contains_fixed_fields_and_no_secrets() {
        let entry = AccessLogEntry {
            ts_unix_ms: 1_700_000_000_000,
            method: "POST".into(),
            path: "/v1/search".into(),
            status: 200,
            latency_ms: 12,
            request_id: "req-abc".into(),
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            span_id: "00f067aa0ba902b7".into(),
        };
        let line = format_access_log(&entry);
        assert!(line.contains("\"method\":\"POST\""));
        assert!(line.contains("\"path\":\"/v1/search\""));
        assert!(line.contains("\"status\":200"));
        assert!(line.contains("\"latency_ms\":12"));
        assert!(line.contains("\"request_id\":\"req-abc\""));
        assert!(line.contains("\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\""));
        assert!(line.contains("\"span_id\":\"00f067aa0ba902b7\""));
    }

    #[test]
    fn http_request_debug_redacts_query_headers_and_body() {
        let mut headers = BTreeMap::new();
        headers.insert("authorization".into(), "Bearer secret-tok".into());
        let request = HttpRequest {
            method: "GET".into(),
            path: "/auth/github/callback".into(),
            query: Some("code=secret-code&state=secret-state".into()),
            headers,
            body: b"secret-body".to_vec(),
            scheme: "http".into(),
            peer_addr: None,
            cancellation: CancellationToken::new(),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("secret-tok"));
        assert!(!debug.contains("secret-code"));
        assert!(!debug.contains("secret-state"));
        assert!(!debug.contains("secret-body"));
    }

    #[tokio::test]
    async fn pre_drain_hook_runs_at_most_once_under_concurrent_or_late_registration() {
        use std::sync::atomic::AtomicUsize;

        let pre_drain_calls = Arc::new(AtomicUsize::new(0));
        let drain_calls = Arc::new(AtomicUsize::new(0));
        let drain_cb = Arc::clone(&drain_calls);
        let config = HttpServerConfig::new("127.0.0.1:0".parse().expect("addr"))
            .with_pre_drain_delay(Duration::from_secs(5));
        let server = AxumServer::bind(config, Router::new(), move || {
            drain_cb.fetch_add(1, Ordering::AcqRel);
        })
        .await
        .expect("bind");

        let shutdown = server.shutdown_handle();
        let pre_drain_cb_1 = Arc::clone(&pre_drain_calls);
        shutdown.register_pre_drain_hook(Arc::new(move || {
            pre_drain_cb_1.fetch_add(1, Ordering::AcqRel);
        }));

        // Repeated shutdown() calls must invoke on_pre_drain once and defer on_drain.
        shutdown.shutdown();
        shutdown.shutdown();
        assert_eq!(pre_drain_calls.load(Ordering::Acquire), 1);
        assert_eq!(drain_calls.load(Ordering::Acquire), 0);

        // Subsequent registration after shutdown must NOT invoke on_pre_drain a second time.
        let pre_drain_cb_2 = Arc::clone(&pre_drain_calls);
        shutdown.register_pre_drain_hook(Arc::new(move || {
            pre_drain_cb_2.fetch_add(1, Ordering::AcqRel);
        }));
        assert_eq!(pre_drain_calls.load(Ordering::Acquire), 1);

        // Late registration when shutdown happened before any hook existed fires exactly once.
        let late_calls = Arc::new(AtomicUsize::new(0));
        let late_server = AxumServer::bind(
            HttpServerConfig::new("127.0.0.1:0".parse().expect("addr")),
            Router::new(),
            || {},
        )
        .await
        .expect("bind late");
        let late_shutdown = late_server.shutdown_handle();
        late_shutdown.shutdown();
        let late_cb = Arc::clone(&late_calls);
        let _late_server = late_server.with_pre_drain_hook(move || {
            late_cb.fetch_add(1, Ordering::AcqRel);
        });
        late_shutdown.shutdown();
        assert_eq!(late_calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn into_axum_response_does_not_emit_duplicate_content_type_headers() {
        let json_response = HttpResponse::json(200, "{\"ok\":true}".into()).into_axum_response();
        let json_cts: Vec<&str> = json_response
            .headers()
            .get_all("content-type")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(json_cts, vec!["application/json"]);

        let prom_response =
            HttpResponse::prometheus(200, "aginix_up 1\n".into()).into_axum_response();
        let prom_cts: Vec<&str> = prom_response
            .headers()
            .get_all("content-type")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(prom_cts, vec!["text/plain; version=0.0.4; charset=utf-8"]);

        let redirect_response = HttpResponse {
            status: 302,
            headers: vec![
                (
                    "location".into(),
                    "https://github.com/login/oauth/authorize".into(),
                ),
                ("set-cookie".into(), "a=1; HttpOnly".into()),
                ("set-cookie".into(), "b=2; HttpOnly".into()),
            ],
            body: Vec::new(),
        }
        .into_axum_response();
        assert_eq!(
            redirect_response
                .headers()
                .get_all("content-type")
                .iter()
                .count(),
            0
        );
        let cookies: Vec<&str> = redirect_response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["a=1; HttpOnly", "b=2; HttpOnly"]);
    }

    #[tokio::test]
    async fn post_drain_hook_keeps_usage_flusher_open_until_in_flight_requests_finish() {
        use crate::{OperationalMetrics, TokenUsageFlusher, TokenUsageRecord, UsageBatchTransport};
        use axum::routing::get;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Debug, Default)]
        struct RecordingTransport {
            records: Mutex<Vec<TokenUsageRecord>>,
        }
        impl UsageBatchTransport for RecordingTransport {
            fn post_batch<'a>(
                &'a self,
                batch: Vec<TokenUsageRecord>,
            ) -> crate::BoxFuture<'a, crate::Result<()>> {
                Box::pin(async move {
                    self.records.lock().unwrap().extend(batch);
                    Ok(())
                })
            }
        }

        let metrics = Arc::new(OperationalMetrics::default());
        let transport = Arc::new(RecordingTransport::default());
        let flusher = TokenUsageFlusher::spawn_with_transport(
            Arc::clone(&transport) as Arc<dyn UsageBatchTransport>,
            Arc::clone(&metrics),
            16,
            8,
            Duration::from_secs(60),
        );

        let handler_started = Arc::new(Notify::new());
        let allow_finish = Arc::new(Notify::new());
        let started_for_handler = Arc::clone(&handler_started);
        let finish_for_handler = Arc::clone(&allow_finish);
        let flusher_for_handler = Arc::clone(&flusher);
        let enqueued_ok = Arc::new(AtomicBool::new(false));
        let enqueued_for_handler = Arc::clone(&enqueued_ok);

        let router = Router::new().route(
            "/slow",
            get(move || {
                let started = Arc::clone(&started_for_handler);
                let finish = Arc::clone(&finish_for_handler);
                let flusher = Arc::clone(&flusher_for_handler);
                let enqueued = Arc::clone(&enqueued_for_handler);
                async move {
                    started.notify_one();
                    finish.notified().await;
                    let ok = flusher.try_enqueue(TokenUsageRecord {
                        request_id: "req-in-flight-drain".into(),
                        tenant_id: "tenant-a".into(),
                        provider_id: "openai".into(),
                        model: "gpt-4o".into(),
                        input_tokens: 12,
                        output_tokens: 8,
                        cost_micros: 50,
                        estimated: false,
                        usage_date: "2026-12-28".into(),
                    });
                    enqueued.store(ok, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );

        let config = HttpServerConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)))
            .with_pre_drain_delay(Duration::from_millis(40))
            .with_timeouts(
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::from_secs(2),
            );
        let post_drain_flusher = Arc::clone(&flusher);
        let server = AxumServer::bind(config, router, || {})
            .await
            .expect("bind server")
            .with_pre_drain_hook(|| {})
            .with_post_drain_hook(move || async move {
                post_drain_flusher.shutdown_and_flush().await;
            });
        let addr = server.local_addr();
        let shutdown = server.shutdown_handle();
        let server_task = tokio::spawn(server.run());

        // Start one in-flight HTTP request and wait until the handler is active.
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        handler_started.notified().await;

        // Trigger shutdown (pre_drain_delay starts immediately), wait past pre_drain_delay
        // while the request is still draining, then let the request finish and enqueue usage.
        shutdown.shutdown();
        tokio::time::sleep(Duration::from_millis(70)).await;
        allow_finish.notify_one();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read response");
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"),
            "in-flight request should complete cleanly during drain"
        );
        server_task
            .await
            .expect("server task join")
            .expect("server clean shutdown");

        assert!(
            enqueued_ok.load(Ordering::SeqCst),
            "flusher channel must stay open while in-flight requests drain"
        );
        assert_eq!(metrics.snapshot().usage_flush_dropped, 0);
        let flushed = transport.records.lock().unwrap();
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].request_id, "req-in-flight-drain");
    }
}
