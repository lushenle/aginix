use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rand::Rng as _;
use reqwest::{redirect::Policy, Client, RequestBuilder, Response};

/// Returns `true` only if `ip` is a globally routable public IP address.
///
/// Rejects loopback, RFC1918 private, link-local (including cloud metadata `169.254.169.254`),
/// CGNAT (`100.64.0.0/10`), multicast, broadcast, unspecified, reserved (`0.0.0.0/8`,
/// `240.0.0.0/4`), IPv6 ULA (`fc00::/7`), and IPv4-mapped private IPv6 addresses.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
            let is_reserved = octets[0] >= 240 || octets[0] == 0;
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || is_cgnat
                || is_reserved)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_site_local = (seg0 & 0xffc0) == 0xfec0;
            let is_nat64_well_known = segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0];
            let is_ipv4_compatible = segs[0..6] == [0; 6];
            !(v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || is_unique_local
                || is_link_local
                || is_site_local
                || is_nat64_well_known
                || is_ipv4_compatible)
        }
    }
}

/// Validates that a dynamic provider hostname or IP literal targets a public external host.
pub(crate) fn is_public_dynamic_provider_host(raw: &str) -> bool {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let unwrapped = h.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unwrapped.parse::<IpAddr>() {
        return is_public_ip(ip);
    }
    if matches!(
        h.as_str(),
        "localhost" | "localhost.localdomain" | "metadata.google.internal" | "metadata.goog"
    ) {
        return false;
    }
    if [
        ".local",
        ".internal",
        ".localhost",
        ".svc",
        ".cluster.local",
    ]
    .iter()
    .any(|suffix| h.ends_with(suffix))
    {
        return false;
    }
    h.contains('.')
}

/// Validates resolved socket addresses for public-only egress (fail-closed on any non-public IP).
pub(crate) fn filter_public_resolved_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> std::io::Result<Vec<SocketAddr>> {
    let resolved: Vec<SocketAddr> = addrs.into_iter().collect();
    if resolved.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "DNS resolution returned no addresses",
        ));
    }
    if resolved.iter().any(|addr| !is_public_ip(addr.ip())) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "resolved address is not a public IP",
        ));
    }
    Ok(resolved)
}

/// Resolves `url`'s host, enforces that every resolved IP is globally routable/public, and
/// constructs a single-use `reqwest::Client` pinned to those validated addresses via
/// `resolve_to_addrs` so TLS SNI/certificate validation stays intact while preventing DNS rebinding.
///
/// Note: `reqwest` 0.11 does not publicly re-export `reqwest::dns::Name`, so dynamic providers
/// currently pin resolved IPs via a per-request client rather than sharing one pooled `Client`
/// across requests; once `reqwest` is upgraded to 0.12+, this can switch to a pooled `Client`
/// with a custom `reqwest::dns::Resolve` implementation.
pub(crate) async fn build_public_pinned_https_client(
    url: &str,
    user_agent: Option<&str>,
    timeout: Duration,
) -> Result<Client> {
    let parsed = reqwest::Url::parse(url).map_err(|_| {
        AginixError::InvalidRequest("dynamic provider endpoint URL is invalid".into())
    })?;
    let Some(host) = parsed.host_str() else {
        return Err(AginixError::InvalidRequest(
            "dynamic provider endpoint host is missing".into(),
        ));
    };
    if !is_public_dynamic_provider_host(host) {
        return Err(AginixError::InvalidRequest(
            "dynamic provider host targets a blocked internal or private address".into(),
        ));
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let lookup_target = host.trim_start_matches('[').trim_end_matches(']');
    let resolved_iter =
        tokio::time::timeout(timeout, tokio::net::lookup_host((lookup_target, port)))
            .await
            .map_err(|_| adapter_error(AdapterErrorKind::Timeout, "DNS resolution timed out"))?
            .map_err(|_| transport_error("DNS resolution failed for dynamic provider".into()))?;
    let addrs = filter_public_resolved_addrs(resolved_iter).map_err(|_| {
        AginixError::InvalidRequest(
            "dynamic provider DNS resolved to a non-public IP address".into(),
        )
    })?;
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .use_rustls_tls()
        .resolve_to_addrs(host, &addrs);
    if let Some(ua) = user_agent {
        builder = builder.user_agent(ua);
    }
    builder
        .build()
        .map_err(|error| transport_error(error.to_string()))
}

use crate::observability::{audit_outcome_code, event_kind_code};
use crate::openai::{http_error as openai_http_error, OpenAiSseLineParser};
use crate::wire::{parse_json, JsonValue};
use crate::{
    AdapterError, AdapterErrorKind, AginixError, AsyncAuditSink, AsyncReranker, AuditDurability,
    AuditError, AuditEvent, BoxFuture, CancellationToken, DataSensitivity, DependencyOutcome,
    Document, ExecutionContext, GitHubAccessToken, GitHubClaims, GitHubOAuthConfig,
    GitHubOAuthTransport, GitHubTokenRequest, HitProvenance, ModelEndpointPolicy,
    OpenAiHttpRequest, OpenAiHttpResponse, OpenAiHttpSender, OperationalMetrics, Result,
    RetrievalBackend, RetrievalBackendRequest, RetrievalPage, SearchHit, SearchRequest, SecretRef,
    StreamSynthesisChunk,
};

const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const DEFAULT_RERANK_MAX_REQUEST_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_ATTEMPTS: usize = 3;
const CIRCUIT_FAILURE_THRESHOLD: usize = 3;
const CIRCUIT_COOLDOWN: Duration = Duration::from_secs(30);
const GITHUB_PAGE_SIZE: usize = 100;
const GITHUB_MAX_PAGES: usize = 100;
const MAX_CA_CERT_BYTES: usize = 1024 * 1024;

fn attach_trace_headers(mut builder: RequestBuilder) -> RequestBuilder {
    if let Some(ctx) = crate::observability::current_trace_context() {
        builder = builder
            .header("traceparent", ctx.traceparent())
            .header("X-Trace-Id", ctx.trace_id)
            .header("X-Request-Id", ctx.request_id);
    }
    builder
}

/// Concrete rustls-backed HTTPS client for GitHub OAuth and identity calls.
pub struct ReqwestGitHubOAuthTransport {
    client: Client,
    token_endpoint: String,
    api_endpoint: String,
    max_response_bytes: usize,
    max_attempts: usize,
    circuit: Mutex<CircuitState>,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl std::fmt::Debug for ReqwestGitHubOAuthTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReqwestGitHubOAuthTransport")
            .field("token_endpoint", &self.token_endpoint)
            .field("api_endpoint", &self.api_endpoint)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_attempts", &self.max_attempts)
            .field("circuit", &"<protected>")
            .field("metrics_configured", &self.metrics.is_some())
            .finish()
    }
}

impl ReqwestGitHubOAuthTransport {
    /// Creates the approved GitHub client with certificate and hostname verification enabled.
    pub fn new(config: &GitHubOAuthConfig) -> Result<Self> {
        config.validate()?;
        Self::with_limits(config, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_ATTEMPTS)
    }

    /// Creates a GitHub client with bounded response and retry policies.
    pub fn with_limits(
        config: &GitHubOAuthConfig,
        max_response_bytes: usize,
        max_attempts: usize,
    ) -> Result<Self> {
        config.validate()?;
        if max_response_bytes == 0 || max_attempts == 0 {
            return Err(AginixError::InvalidRequest(
                "GitHub HTTP limits must be positive".into(),
            ));
        }
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .user_agent("aginix-github-client/1")
            .build()
            .map_err(|error| transport_error(error.to_string()))?;
        Ok(Self {
            client,
            token_endpoint: config.token_endpoint.clone(),
            api_endpoint: "https://api.github.com".into(),
            max_response_bytes,
            max_attempts,
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
        })
    }

    /// Sets the shared process metrics collector used for dependency attempts.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    async fn request<F>(&self, timeout: Duration, build: F) -> Result<HttpBody>
    where
        F: Fn() -> RequestBuilder,
    {
        if timeout.is_zero() {
            return Err(AginixError::InvalidRequest(
                "GitHub request timeout must be positive".into(),
            ));
        }
        if let Err(error) = self.check_circuit() {
            self.observe_dependency(DependencyOutcome::CircuitOpen);
            return Err(error);
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(timeout_error)?;
        self.request_until(deadline, build).await
    }

    async fn request_until<F>(&self, deadline: Instant, build: F) -> Result<HttpBody>
    where
        F: Fn() -> RequestBuilder,
    {
        for attempt in 0..self.max_attempts {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(timeout_error)?;
            let body_result = match build()
                .timeout(remaining)
                .send()
                .await
                .map_err(|error| map_reqwest_error(error, remaining))
            {
                Ok(response) => read_response(response, self.max_response_bytes, remaining).await,
                Err(error) => Err(error),
            };
            match body_result {
                Ok(body) => {
                    self.observe_dependency(dependency_outcome_for_status(body.status));
                    let retryable = body.status == 429 || (500..=599).contains(&body.status);
                    if retryable && attempt + 1 < self.max_attempts {
                        self.backoff(deadline, attempt).await?;
                        continue;
                    }
                    if (200..300).contains(&body.status) {
                        self.record_success();
                    } else if retryable {
                        self.record_failure();
                    }
                    return Ok(body);
                }
                Err(error) => {
                    self.observe_dependency(dependency_outcome_for_error(&error));
                    if is_retryable(&error) && attempt + 1 < self.max_attempts {
                        self.backoff(deadline, attempt).await?;
                        continue;
                    }
                    if is_retryable(&error) {
                        self.record_failure();
                    }
                    return Err(error);
                }
            }
        }
        Err(timeout_error())
    }

    async fn backoff(&self, deadline: Instant, attempt: usize) -> Result<()> {
        let delay = jittered_backoff(attempt);
        if Instant::now()
            .checked_add(delay)
            .map_or(true, |end| end > deadline)
        {
            return Err(timeout_error());
        }
        tokio::time::sleep(delay).await;
        Ok(())
    }

    fn check_circuit(&self) -> Result<()> {
        let mut circuit = lock_circuit(&self.circuit);
        if let Some(opened_until) = circuit.opened_until {
            if opened_until > Instant::now() {
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Server,
                    "GitHub dependency circuit is open",
                )));
            }
            circuit.opened_until = None;
            circuit.failures = 0;
        }
        Ok(())
    }

    fn record_success(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = 0;
        circuit.opened_until = None;
    }

    fn record_failure(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = circuit.failures.saturating_add(1);
        if circuit.failures >= CIRCUIT_FAILURE_THRESHOLD {
            circuit.opened_until = Instant::now().checked_add(CIRCUIT_COOLDOWN);
        }
    }

    fn observe_dependency(&self, outcome: DependencyOutcome) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_dependency(outcome);
        }
    }

    fn parse_error(body: &HttpBody) -> AginixError {
        match body.status {
            401 => adapter_error(
                AdapterErrorKind::Unauthorized,
                "GitHub rejected credentials",
            ),
            403 => adapter_error(AdapterErrorKind::Forbidden, "GitHub denied access"),
            404 => adapter_error(AdapterErrorKind::NotFound, "GitHub resource was not found"),
            408 => adapter_error(AdapterErrorKind::Timeout, "GitHub request timed out"),
            429 => adapter_error(AdapterErrorKind::RateLimited, "GitHub rate limited request"),
            400..=499 => adapter_error(AdapterErrorKind::InvalidRequest, "GitHub rejected request"),
            500..=599 => adapter_error(AdapterErrorKind::Server, "GitHub server failure"),
            _ => adapter_error(
                AdapterErrorKind::Protocol,
                "GitHub returned an unexpected status",
            ),
        }
    }
}

impl GitHubOAuthTransport for ReqwestGitHubOAuthTransport {
    fn exchange_code<'a>(
        &'a self,
        request: &'a GitHubTokenRequest,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<GitHubAccessToken>> {
        Box::pin(async move {
            let response = self
                .request(timeout, || {
                    self.client
                        .post(&self.token_endpoint)
                        .header("Accept", "application/json")
                        .form(&[
                            ("client_id", request.client_id.as_str()),
                            ("client_secret", request.client_secret.as_str()),
                            ("code", request.code.as_str()),
                            ("redirect_uri", request.redirect_uri.as_str()),
                            ("code_verifier", request.code_verifier.as_str()),
                        ])
                })
                .await?;
            if !(200..300).contains(&response.status) {
                return Err(Self::parse_error(&response));
            }
            let object = parse_object(&response.body, self.max_response_bytes)?;
            let token = object
                .get("access_token")
                .and_then(as_string)
                .ok_or_else(|| protocol_error("GitHub token response is missing access_token"))?;
            GitHubAccessToken::from_verified_transport(token)
        })
    }

    fn fetch_claims<'a>(
        &'a self,
        token: &'a GitHubAccessToken,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<GitHubClaims>> {
        Box::pin(async move {
            if timeout.is_zero() {
                return Err(AginixError::InvalidRequest(
                    "GitHub request timeout must be positive".into(),
                ));
            }
            if let Err(error) = self.check_circuit() {
                self.observe_dependency(DependencyOutcome::CircuitOpen);
                return Err(error);
            }
            let deadline = Instant::now()
                .checked_add(timeout)
                .ok_or_else(timeout_error)?;
            let auth = format!("Bearer {}", token.as_str());
            let user = self
                .request_until(deadline, || {
                    self.client
                        .get(format!("{}/user", self.api_endpoint))
                        .header("Accept", "application/vnd.github+json")
                        .header("Authorization", &auth)
                })
                .await?;
            if !(200..300).contains(&user.status) {
                return Err(Self::parse_error(&user));
            }
            let user_object = parse_object(&user.body, self.max_response_bytes)?;
            let user_id = json_scalar_string(user_object.get("id"))?;
            let login = required_string(&user_object, "login")?;

            let mut organizations = Vec::new();
            let mut teams = Vec::new();
            let organization_values = fetch_github_pages(deadline, |page, request_deadline| {
                let auth = auth.clone();
                Box::pin(async move {
                    let response = self
                        .request_until(request_deadline, || {
                            self.client
                                .get(format!(
                                    "{}/user/orgs?per_page={GITHUB_PAGE_SIZE}&page={page}",
                                    self.api_endpoint
                                ))
                                .header("Accept", "application/vnd.github+json")
                                .header("Authorization", &auth)
                        })
                        .await?;
                    if !(200..300).contains(&response.status) {
                        return Err(Self::parse_error(&response));
                    }
                    parse_array(&response.body, self.max_response_bytes)
                })
            })
            .await?;
            for value in organization_values {
                let object = object_ref(&value)?;
                organizations.push(required_string(object, "login")?);
            }

            let team_values = fetch_github_pages(deadline, |page, request_deadline| {
                let auth = auth.clone();
                Box::pin(async move {
                    let response = self
                        .request_until(request_deadline, || {
                            self.client
                                .get(format!(
                                    "{}/user/teams?per_page={GITHUB_PAGE_SIZE}&page={page}",
                                    self.api_endpoint
                                ))
                                .header("Accept", "application/vnd.github+json")
                                .header("Authorization", &auth)
                        })
                        .await?;
                    if !(200..300).contains(&response.status) {
                        return Err(Self::parse_error(&response));
                    }
                    parse_array(&response.body, self.max_response_bytes)
                })
            })
            .await?;
            for value in team_values {
                let object = object_ref(&value)?;
                let team = required_string(object, "slug")?;
                let organization = object
                    .get("organization")
                    .ok_or_else(|| protocol_error("GitHub team organization is missing"))?;
                let organization = object_ref(organization)?;
                teams.push(format!(
                    "{}:{team}",
                    required_string(organization, "login")?
                ));
            }
            organizations.sort();
            organizations.dedup();
            teams.sort();
            teams.dedup();
            Ok(GitHubClaims {
                user_id,
                login,
                organizations,
                teams,
            })
        })
    }

    fn revoke_token<'a>(
        &'a self,
        client_id: &'a str,
        client_secret: &'a str,
        token: &'a GitHubAccessToken,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let endpoint = format!("{}/applications/{client_id}/token", self.api_endpoint);
            let body = serde_json::json!({ "access_token": token.as_str() }).to_string();
            let response = self
                .request(timeout, || {
                    self.client
                        .delete(&endpoint)
                        .header("Accept", "application/vnd.github+json")
                        .basic_auth(client_id, Some(client_secret))
                        .header("Content-Type", "application/json")
                        .body(body.clone())
                })
                .await?;
            if !((200..300).contains(&response.status) || response.status == 404) {
                return Err(Self::parse_error(&response));
            }
            Ok(())
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        let ready = self.check_circuit().is_ok();
        Box::pin(async move { ready })
    }
}

/// Concrete rustls-backed HTTP sender for OpenAI-compatible model adapters.
pub struct ReqwestOpenAiHttpSender {
    client: Client,
    endpoint_policy: ModelEndpointPolicy,
    circuit: Mutex<CircuitState>,
    metrics: Option<Arc<OperationalMetrics>>,
    public_dns_only: bool,
}

impl std::fmt::Debug for ReqwestOpenAiHttpSender {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ReqwestOpenAiHttpSender(<configured>)")
    }
}

impl ReqwestOpenAiHttpSender {
    /// Creates an HTTPS sender with redirects disabled and certificate verification enabled.
    ///
    /// The policy must contain an explicit host allowlist. Keeping the policy inside the sender
    /// prevents callers of the low-level transport trait from bypassing the egress boundary.
    pub fn new(endpoint_policy: ModelEndpointPolicy) -> Result<Self> {
        Self::new_with_ca_cert(endpoint_policy, None)
    }

    /// Creates an HTTPS sender with an optional PEM CA certificate for private/internal CAs.
    ///
    /// Full TLS certificate and hostname verification remain strictly enforced.
    pub fn new_with_ca_cert(
        endpoint_policy: ModelEndpointPolicy,
        ca_cert_path: Option<&str>,
    ) -> Result<Self> {
        Self::new_internal(endpoint_policy, ca_cert_path, false)
    }

    fn new_internal(
        endpoint_policy: ModelEndpointPolicy,
        ca_cert_path: Option<&str>,
        public_dns_only: bool,
    ) -> Result<Self> {
        if endpoint_policy.allowed_hosts.is_empty() || !endpoint_policy.require_https {
            return Err(AginixError::InvalidRequest(
                "production model sender requires an explicit HTTPS host allowlist".into(),
            ));
        }
        let mut builder = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .user_agent("aginix-model-client/1");
        if let Some(path) = ca_cert_path {
            for cert in load_ca_certificates(path)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|error| transport_error(error.to_string()))?;
        Ok(Self {
            client,
            endpoint_policy,
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
            public_dns_only,
        })
    }

    /// Creates an HTTPS sender for the supplied exact host allowlist.
    pub fn new_production<I, S>(allowed_hosts: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(ModelEndpointPolicy::production(allowed_hosts))
    }

    /// Creates an HTTPS sender for dynamically configured providers that rejects non-public
    /// hostnames and blocks DNS rebinding to private, loopback, or metadata IP addresses.
    pub(crate) fn new_production_public_only<I, S>(allowed_hosts: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let policy = ModelEndpointPolicy::production(allowed_hosts);
        if !policy
            .allowed_hosts
            .iter()
            .all(|host| is_public_dynamic_provider_host(host))
        {
            return Err(AginixError::InvalidRequest(
                "dynamic model sender requires public external allowed_hosts".into(),
            ));
        }
        Self::new_internal(policy, None, true)
    }

    /// Creates an HTTPS sender for the supplied exact host allowlist and optional PEM CA bundle.
    pub fn new_production_with_ca_cert<I, S>(
        allowed_hosts: I,
        ca_cert_path: Option<&str>,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new_with_ca_cert(ModelEndpointPolicy::production(allowed_hosts), ca_cert_path)
    }

    /// Sets the shared process metrics collector used for dependency attempts.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn check_circuit(&self) -> Result<()> {
        let mut circuit = lock_circuit(&self.circuit);
        if let Some(opened_until) = circuit.opened_until {
            if opened_until > Instant::now() {
                return Err(adapter_error(
                    AdapterErrorKind::Server,
                    "model dependency circuit is open",
                ));
            }
            circuit.opened_until = None;
            circuit.failures = 0;
        }
        Ok(())
    }

    fn record_success(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = 0;
        circuit.opened_until = None;
    }

    fn record_failure(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = circuit.failures.saturating_add(1);
        if circuit.failures >= CIRCUIT_FAILURE_THRESHOLD {
            circuit.opened_until = Instant::now().checked_add(CIRCUIT_COOLDOWN);
        }
    }

    fn observe_dependency(&self, outcome: DependencyOutcome) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_dependency(outcome);
        }
    }
}

impl OpenAiHttpSender for ReqwestOpenAiHttpSender {
    fn readiness(&self) -> BoxFuture<'_, bool> {
        let ready = self.check_circuit().is_ok();
        Box::pin(async move { ready })
    }

    fn send<'a>(
        &'a self,
        request: &'a OpenAiHttpRequest,
    ) -> BoxFuture<'a, Result<OpenAiHttpResponse>> {
        Box::pin(async move {
            if request.timeout.is_zero() || request.max_response_chars == 0 {
                return Err(AginixError::InvalidRequest(
                    "model HTTP timeout and response limit must be positive".into(),
                ));
            }
            self.endpoint_policy.validate_endpoint(&request.url)?;
            if let Err(error) = self.check_circuit() {
                self.observe_dependency(DependencyOutcome::CircuitOpen);
                return Err(error);
            }
            if request.body.len() > request.max_response_chars.saturating_mul(16) {
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::PayloadTooLarge,
                    "model request body exceeds transport limit",
                )));
            }
            let started = Instant::now();
            let pinned_client;
            let active_client = if self.public_dns_only {
                pinned_client = match build_public_pinned_https_client(
                    &request.url,
                    Some("aginix-model-client/1"),
                    request.timeout,
                )
                .await
                {
                    Ok(client) => client,
                    Err(error) => {
                        self.observe_dependency(dependency_outcome_for_error(&error));
                        if is_retryable(&error) {
                            self.record_failure();
                        }
                        return Err(error);
                    }
                };
                &pinned_client
            } else {
                &self.client
            };
            let remaining_timeout = match request.timeout.checked_sub(started.elapsed()) {
                Some(rem) if !rem.is_zero() => rem,
                _ => {
                    let error = adapter_error(AdapterErrorKind::Timeout, "HTTP request timed out");
                    self.observe_dependency(DependencyOutcome::Timeout);
                    self.record_failure();
                    return Err(error);
                }
            };
            let mut builder = active_client
                .request(
                    request.method.parse().map_err(|_| {
                        AginixError::InvalidRequest("model HTTP method is invalid".into())
                    })?,
                    &request.url,
                )
                .timeout(remaining_timeout)
                .body(request.body.clone());
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }
            let response = match builder.send().await {
                Ok(response) => response,
                Err(error) => {
                    let error = map_reqwest_error(error, remaining_timeout);
                    self.observe_dependency(dependency_outcome_for_error(&error));
                    if is_retryable(&error) {
                        self.record_failure();
                    }
                    return Err(error);
                }
            };
            let read_timeout = request
                .timeout
                .saturating_sub(started.elapsed())
                .max(Duration::from_millis(1));
            let body = match read_response(response, request.max_response_chars, read_timeout).await
            {
                Ok(body) => body,
                Err(error) => {
                    self.observe_dependency(dependency_outcome_for_error(&error));
                    if is_retryable(&error) {
                        self.record_failure();
                    }
                    return Err(error);
                }
            };
            self.observe_dependency(dependency_outcome_for_status(body.status));
            if (200..300).contains(&body.status) {
                self.record_success();
            } else if body.status == 429 || (500..=599).contains(&body.status) {
                self.record_failure();
            }
            let mut output = OpenAiHttpResponse::new(body.status, body.body);
            for (name, value) in body.headers {
                if name.eq_ignore_ascii_case("retry-after") {
                    output = output.with_header(name, value);
                }
            }
            Ok(output)
        })
    }

    fn send_stream<'a>(
        &'a self,
        request: &'a OpenAiHttpRequest,
        execution: &'a ExecutionContext,
        tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if request.timeout.is_zero() || request.max_response_chars == 0 {
                return Err(AginixError::InvalidRequest(
                    "model HTTP timeout and response limit must be positive".into(),
                ));
            }
            if execution.is_cancelled() {
                return Err(AginixError::Cancelled);
            }
            self.endpoint_policy.validate_endpoint(&request.url)?;
            if let Err(error) = self.check_circuit() {
                self.observe_dependency(DependencyOutcome::CircuitOpen);
                return Err(error);
            }
            if request.body.len() > request.max_response_chars.saturating_mul(16) {
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::PayloadTooLarge,
                    "model request body exceeds transport limit",
                )));
            }
            let req_deadline = Instant::now().checked_add(request.timeout).ok_or_else(|| {
                adapter_error(AdapterErrorKind::Timeout, "HTTP request timed out")
            })?;
            let deadline = match execution.deadline() {
                Some(exec_deadline) => req_deadline.min(exec_deadline),
                None => req_deadline,
            };
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| {
                    adapter_error(AdapterErrorKind::Timeout, "HTTP request timed out")
                })?;

            let pinned_client;
            let active_client = if self.public_dns_only {
                let dns_fut = build_public_pinned_https_client(
                    &request.url,
                    Some("aginix-model-client/1"),
                    remaining,
                );
                let dns_res = tokio::select! {
                    biased;
                    _ = execution.cancellation().cancelled() => return Err(AginixError::Cancelled),
                    res = dns_fut => res,
                };
                pinned_client = match dns_res {
                    Ok(client) => client,
                    Err(error) => {
                        self.observe_dependency(dependency_outcome_for_error(&error));
                        if is_retryable(&error) {
                            self.record_failure();
                        }
                        return Err(error);
                    }
                };
                &pinned_client
            } else {
                &self.client
            };
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => rem,
                _ => {
                    let error = adapter_error(AdapterErrorKind::Timeout, "HTTP request timed out");
                    self.observe_dependency(DependencyOutcome::Timeout);
                    self.record_failure();
                    return Err(error);
                }
            };
            let mut builder = active_client
                .request(
                    request.method.parse().map_err(|_| {
                        AginixError::InvalidRequest("model HTTP method is invalid".into())
                    })?,
                    &request.url,
                )
                .body(request.body.clone());
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }

            let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
            tokio::pin!(sleep);
            let mut response = tokio::select! {
                biased;
                _ = execution.cancellation().cancelled() => return Err(AginixError::Cancelled),
                _ = &mut sleep => {
                    let error = adapter_error(AdapterErrorKind::Timeout, "HTTP request timed out");
                    self.observe_dependency(DependencyOutcome::Timeout);
                    self.record_failure();
                    return Err(error);
                }
                res = builder.send() => match res {
                    Ok(response) => response,
                    Err(error) => {
                        let error = map_reqwest_error(error, remaining);
                        self.observe_dependency(dependency_outcome_for_error(&error));
                        if is_retryable(&error) {
                            self.record_failure();
                        }
                        return Err(error);
                    }
                }
            };

            let status = response.status().as_u16();
            if !(200..300).contains(&status) {
                let retry_after = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                self.observe_dependency(dependency_outcome_for_status(status));
                if status == 429 || (500..=599).contains(&status) {
                    self.record_failure();
                }
                let mut err_resp = OpenAiHttpResponse::new(status, String::new());
                if let Some(ra) = retry_after {
                    err_resp = err_resp.with_header("retry-after", ra);
                }
                return Err(openai_http_error(&err_resp));
            }

            let mut parser = OpenAiSseLineParser::new(request.max_response_chars);
            loop {
                let maybe_chunk = tokio::select! {
                    biased;
                    _ = execution.cancellation().cancelled() => return Err(AginixError::Cancelled),
                    _ = &mut sleep => {
                        let error = adapter_error(AdapterErrorKind::Timeout, "HTTP stream timed out");
                        self.observe_dependency(DependencyOutcome::Timeout);
                        self.record_failure();
                        return Err(error);
                    }
                    chunk_res = response.chunk() => match chunk_res {
                        Ok(chunk) => chunk,
                        Err(error) => {
                            let rem = deadline.saturating_duration_since(Instant::now());
                            let error = map_reqwest_error(error, rem);
                            self.observe_dependency(dependency_outcome_for_error(&error));
                            if is_retryable(&error) {
                                self.record_failure();
                            }
                            return Err(error);
                        }
                    }
                };
                let Some(bytes) = maybe_chunk else {
                    break;
                };
                let decoded = match parser.feed(&bytes) {
                    Ok(items) => items,
                    Err(error) => {
                        self.observe_dependency(dependency_outcome_for_error(&error));
                        if is_retryable(&error) {
                            self.record_failure();
                        }
                        return Err(error);
                    }
                };
                for item in decoded {
                    let sent = tokio::select! {
                        biased;
                        _ = execution.cancellation().cancelled() => return Err(AginixError::Cancelled),
                        _ = &mut sleep => {
                            let error = adapter_error(AdapterErrorKind::Timeout, "HTTP stream timed out");
                            self.observe_dependency(DependencyOutcome::Timeout);
                            self.record_failure();
                            return Err(error);
                        }
                        res = tx.send(Ok(item)) => res,
                    };
                    if sent.is_err() {
                        return Err(AginixError::Cancelled);
                    }
                }
                if parser.is_done() {
                    break;
                }
            }

            let trailing = match parser.finish() {
                Ok(items) => items,
                Err(error) => {
                    self.observe_dependency(dependency_outcome_for_error(&error));
                    if is_retryable(&error) {
                        self.record_failure();
                    }
                    return Err(error);
                }
            };
            for item in trailing {
                let sent = tokio::select! {
                    biased;
                    _ = execution.cancellation().cancelled() => return Err(AginixError::Cancelled),
                    _ = &mut sleep => {
                        let error = adapter_error(AdapterErrorKind::Timeout, "HTTP stream timed out");
                        self.observe_dependency(DependencyOutcome::Timeout);
                        self.record_failure();
                        return Err(error);
                    }
                    res = tx.send(Ok(item)) => res,
                };
                if sent.is_err() {
                    return Err(AginixError::Cancelled);
                }
            }

            self.observe_dependency(DependencyOutcome::Success);
            self.record_success();
            Ok(())
        })
    }
}

/// Secret lookup boundary for a search backend credential.
pub trait SearchCredentialProvider: Send + Sync {
    /// Resolves one short-lived backend credential.
    fn resolve(&self, secret_ref: &str) -> Result<String>;

    /// Reports whether the credential provider is ready.
    fn readiness(&self) -> bool {
        true
    }
}

/// Connection pool tuning options for outbound HTTPS clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpPoolConfig {
    /// Forces HTTP/1.1 connections rather than HTTP/2 multiplexing (useful for L4 load balancing).
    pub http1_only: bool,
    /// Optional idle timeout before pooled keep-alive connections are closed.
    pub pool_idle_timeout: Option<Duration>,
}

impl HttpPoolConfig {
    /// Validates connection pool bounds.
    pub fn validate(&self) -> Result<()> {
        if self.pool_idle_timeout.is_some_and(|idle| idle.is_zero()) {
            return Err(AginixError::InvalidRequest(
                "HTTP pool idle timeout must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// Bounds and connection pool policy for an outbound HTTPS audit sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpAuditPolicy {
    /// Per-request deadline for persisting one audit record.
    pub timeout: Duration,
    /// Maximum response body size in bytes accepted from the audit endpoint.
    pub max_response_bytes: usize,
    /// Connection pool options for the underlying HTTPS client.
    pub pool: HttpPoolConfig,
}

impl HttpAuditPolicy {
    /// Creates a validated HTTP audit policy using default connection pool settings.
    pub fn new(timeout: Duration, max_response_bytes: usize) -> Result<Self> {
        let policy = Self {
            timeout,
            max_response_bytes,
            pool: HttpPoolConfig::default(),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Applies validated connection pool options to this audit policy.
    pub fn with_pool(mut self, pool: HttpPoolConfig) -> Result<Self> {
        pool.validate()?;
        self.pool = pool;
        Ok(self)
    }

    /// Validates timeout, response limit, and connection pool options.
    pub fn validate(&self) -> Result<()> {
        if self.timeout.is_zero() || self.max_response_bytes == 0 {
            return Err(AginixError::InvalidRequest(
                "HTTP audit policy limits must be positive".into(),
            ));
        }
        self.pool.validate()
    }
}

/// Bounds and retry policy for a concrete search backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchBackendPolicy {
    /// Maximum number of candidates returned in one page.
    pub max_page_items: usize,
    /// Maximum response body size in bytes.
    pub max_response_bytes: usize,
    /// Per-request timeout when the caller has no earlier deadline.
    pub timeout: Duration,
    /// Maximum transport attempts, including the first attempt.
    pub max_attempts: usize,
}

impl SearchBackendPolicy {
    /// Creates a validated search backend policy.
    pub fn new(
        max_page_items: usize,
        max_response_bytes: usize,
        timeout: Duration,
        max_attempts: usize,
    ) -> Result<Self> {
        if max_page_items == 0 || max_response_bytes == 0 || timeout.is_zero() || max_attempts == 0
        {
            return Err(AginixError::InvalidRequest(
                "search backend policy limits must be positive".into(),
            ));
        }
        Ok(Self {
            max_page_items,
            max_response_bytes,
            timeout,
            max_attempts,
        })
    }
}

/// Concrete rustls-backed JSON search backend with ACL pushdown and bounded pagination.
pub struct ReqwestSearchBackend<C> {
    client: Client,
    endpoint: String,
    backend_name: String,
    secret_ref: String,
    credentials: C,
    policy: SearchBackendPolicy,
    circuit: Mutex<CircuitState>,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl<C> std::fmt::Debug for ReqwestSearchBackend<C> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReqwestSearchBackend")
            .field("endpoint", &self.endpoint)
            .field("backend_name", &self.backend_name)
            .field("secret_ref", &"<redacted>")
            .field("policy", &self.policy)
            .field("circuit", &"<protected>")
            .field("metrics_configured", &self.metrics.is_some())
            .finish()
    }
}

impl<C> ReqwestSearchBackend<C>
where
    C: SearchCredentialProvider,
{
    /// Creates an allowlisted HTTPS search backend client.
    pub fn new_production<I, S>(
        endpoint: impl Into<String>,
        backend_name: impl Into<String>,
        allowed_hosts: I,
        secret_ref: impl Into<String>,
        credentials: C,
        policy: SearchBackendPolicy,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new_production_with_ca_cert(
            endpoint,
            backend_name,
            allowed_hosts,
            secret_ref,
            credentials,
            policy,
            None,
        )
    }

    /// Creates an allowlisted HTTPS search backend client with an optional PEM CA certificate for
    /// internal/private CAs while keeping full TLS certificate and hostname verification enabled.
    pub fn new_production_with_ca_cert<I, S>(
        endpoint: impl Into<String>,
        backend_name: impl Into<String>,
        allowed_hosts: I,
        secret_ref: impl Into<String>,
        credentials: C,
        policy: SearchBackendPolicy,
        ca_cert_path: Option<&str>,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new_production_with_options(
            endpoint,
            backend_name,
            allowed_hosts,
            secret_ref,
            credentials,
            policy,
            ca_cert_path,
            HttpPoolConfig::default(),
        )
    }

    /// Creates an allowlisted HTTPS search backend client with an optional PEM CA certificate and
    /// explicit connection pool options (`http1_only`, `pool_idle_timeout`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_production_with_options<I, S>(
        endpoint: impl Into<String>,
        backend_name: impl Into<String>,
        allowed_hosts: I,
        secret_ref: impl Into<String>,
        credentials: C,
        policy: SearchBackendPolicy,
        ca_cert_path: Option<&str>,
        pool: HttpPoolConfig,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let endpoint = endpoint.into();
        ModelEndpointPolicy::production(allowed_hosts).validate_endpoint(&endpoint)?;
        let backend_name = backend_name.into();
        let secret_ref = secret_ref.into();
        if backend_name.trim().is_empty()
            || secret_ref.trim().is_empty()
            || policy.max_page_items == 0
            || policy.max_response_bytes == 0
            || policy.timeout.is_zero()
        {
            return Err(AginixError::InvalidRequest(
                "search backend configuration is incomplete".into(),
            ));
        }
        let client = build_https_client("aginix-search-client/1", ca_cert_path, pool)?;
        Ok(Self {
            client,
            endpoint,
            backend_name,
            secret_ref,
            credentials,
            policy,
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
        })
    }

    /// Sets the shared process metrics collector used for dependency attempts.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    async fn request(
        &self,
        request: &RetrievalBackendRequest,
        context: &ExecutionContext,
    ) -> Result<HttpBody> {
        if context.is_cancelled() {
            return Err(AginixError::Cancelled);
        }
        let credential = self.credentials.resolve(&self.secret_ref)?;
        if credential.trim().is_empty() {
            return Err(AginixError::Unauthorized);
        }
        if let Err(error) = self.check_circuit() {
            self.observe_dependency(DependencyOutcome::CircuitOpen);
            return Err(error);
        }
        let body = search_request_json(request);
        let mut deadline = Instant::now()
            .checked_add(self.policy.timeout)
            .ok_or_else(timeout_error)?;
        if let Some(caller_deadline) = context.deadline() {
            deadline = deadline.min(caller_deadline);
        }
        if let Some(request_deadline) = request.deadline {
            deadline = deadline.min(request_deadline);
        }
        let max_bytes = self
            .policy
            .max_response_bytes
            .min(request.max_response_bytes);
        for attempt in 0..self.policy.max_attempts {
            if context.is_cancelled() {
                return Err(AginixError::Cancelled);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(timeout_error)?;
            let builder = attach_trace_headers(
                self.client
                    .post(&self.endpoint)
                    .timeout(remaining)
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .header("Authorization", format!("Bearer {credential}"))
                    .body(body.clone()),
            );
            match send_cancellable_request(builder, remaining, max_bytes, context).await {
                Ok(body) => {
                    self.observe_dependency(dependency_outcome_for_status(body.status));
                    let retryable = body.status == 429 || (500..=599).contains(&body.status);
                    if retryable && attempt + 1 < self.policy.max_attempts {
                        sleep_retry_backoff(attempt, deadline, context).await?;
                        continue;
                    }
                    if (200..300).contains(&body.status) {
                        self.record_success();
                    } else if retryable {
                        self.record_failure();
                    }
                    return Ok(body);
                }
                Err(AginixError::Cancelled) => return Err(AginixError::Cancelled),
                Err(error) => {
                    self.observe_dependency(dependency_outcome_for_error(&error));
                    if is_retryable(&error) && attempt + 1 < self.policy.max_attempts {
                        sleep_retry_backoff(attempt, deadline, context).await?;
                        continue;
                    }
                    if is_retryable(&error) {
                        self.record_failure();
                    }
                    return Err(error);
                }
            }
        }
        Err(timeout_error())
    }

    fn check_circuit(&self) -> Result<()> {
        let mut circuit = lock_circuit(&self.circuit);
        if let Some(opened_until) = circuit.opened_until {
            if opened_until > Instant::now() {
                return Err(adapter_error(
                    AdapterErrorKind::Server,
                    "search dependency circuit is open",
                ));
            }
            circuit.opened_until = None;
            circuit.failures = 0;
        }
        Ok(())
    }

    fn record_success(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = 0;
        circuit.opened_until = None;
    }

    fn record_failure(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = circuit.failures.saturating_add(1);
        if circuit.failures >= CIRCUIT_FAILURE_THRESHOLD {
            circuit.opened_until = Instant::now().checked_add(CIRCUIT_COOLDOWN);
        }
    }

    fn observe_dependency(&self, outcome: DependencyOutcome) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_dependency(outcome);
        }
    }
}

impl<C> RetrievalBackend for ReqwestSearchBackend<C>
where
    C: SearchCredentialProvider,
{
    fn search_page<'a>(
        &'a self,
        request: &'a RetrievalBackendRequest,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<RetrievalPage>> {
        Box::pin(async move {
            if request.page_size == 0 || request.page_size > self.policy.max_page_items {
                return Err(AginixError::BudgetExceeded);
            }
            if request.max_response_bytes > self.policy.max_response_bytes {
                return Err(AginixError::BudgetExceeded);
            }
            let response = self.request(request, context).await?;
            if !(200..300).contains(&response.status) {
                return Err(match response.status {
                    401 => adapter_error(
                        AdapterErrorKind::Unauthorized,
                        "search backend rejected credentials",
                    ),
                    403 => {
                        adapter_error(AdapterErrorKind::Forbidden, "search backend denied access")
                    }
                    404 => adapter_error(
                        AdapterErrorKind::NotFound,
                        "search backend endpoint was not found",
                    ),
                    408 => adapter_error(AdapterErrorKind::Timeout, "search backend timed out"),
                    429 => adapter_error(
                        AdapterErrorKind::RateLimited,
                        "search backend rate limited request",
                    ),
                    500..=599 => {
                        adapter_error(AdapterErrorKind::Server, "search backend server failure")
                    }
                    _ => adapter_error(
                        AdapterErrorKind::Protocol,
                        "search backend returned an unexpected status",
                    ),
                });
            }
            let object = parse_object(&response.body, self.policy.max_response_bytes)?;
            let backend = required_string(&object, "backend")?;
            if backend != self.backend_name {
                return Err(AginixError::InvalidRequest(
                    "search backend provenance does not match configured backend".into(),
                ));
            }
            let index_version = optional_string(&object, "index_version")?;
            let next_page_token = optional_string(&object, "next_page_token")?;
            let values = match object.get("hits") {
                Some(JsonValue::Array(values)) => values,
                _ => return Err(protocol_error("search backend hits are missing")),
            };
            if values.len() > request.page_size {
                return Err(AginixError::BudgetExceeded);
            }
            let hits = values
                .iter()
                .map(|value| {
                    parse_search_hit(value, &backend, index_version.as_deref(), &request.query)
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(RetrievalPage {
                hits,
                next_page_token,
                backend,
                index_version,
                response_bytes: response.body.len(),
            })
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        let ready = self.credentials.readiness() && self.check_circuit().is_ok();
        Box::pin(async move { ready })
    }
}

/// Concrete rustls-backed HTTPS audit sink that posts redacted [`AuditEvent`] records to a shared
/// durable audit endpoint with exact host allowlisting, circuit breaking, and fail-closed errors.
pub struct ReqwestHttpAuditSink<C> {
    client: Client,
    endpoint: String,
    secret_ref: String,
    credentials: C,
    policy: HttpAuditPolicy,
    circuit: Mutex<CircuitState>,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl<C> std::fmt::Debug for ReqwestHttpAuditSink<C> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReqwestHttpAuditSink")
            .field("endpoint", &self.endpoint)
            .field("secret_ref", &"<redacted>")
            .field("policy", &self.policy)
            .field("circuit", &"<protected>")
            .field("metrics_configured", &self.metrics.is_some())
            .finish()
    }
}

impl<C> ReqwestHttpAuditSink<C>
where
    C: SearchCredentialProvider,
{
    /// Creates an allowlisted HTTPS audit sink using the system trust store.
    pub fn new_production<I, S>(
        endpoint: impl Into<String>,
        allowed_hosts: I,
        secret_ref: impl Into<String>,
        credentials: C,
        policy: HttpAuditPolicy,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new_production_with_ca_cert(
            endpoint,
            allowed_hosts,
            secret_ref,
            credentials,
            policy,
            None,
        )
    }

    /// Creates an allowlisted HTTPS audit sink with an optional PEM CA certificate bundle.
    pub fn new_production_with_ca_cert<I, S>(
        endpoint: impl Into<String>,
        allowed_hosts: I,
        secret_ref: impl Into<String>,
        credentials: C,
        policy: HttpAuditPolicy,
        ca_cert_path: Option<&str>,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let endpoint = endpoint.into();
        ModelEndpointPolicy::production(allowed_hosts).validate_endpoint(&endpoint)?;
        let secret_ref = secret_ref.into();
        if secret_ref.trim().is_empty() {
            return Err(AginixError::InvalidRequest(
                "HTTP audit secret reference must not be empty".into(),
            ));
        }
        policy.validate()?;
        let client = build_https_client("aginix-audit-client/1", ca_cert_path, policy.pool)?;
        Ok(Self {
            client,
            endpoint,
            secret_ref,
            credentials,
            policy,
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
        })
    }

    #[cfg(test)]
    fn new_for_test(
        endpoint: impl Into<String>,
        secret_ref: impl Into<String>,
        credentials: C,
        policy: HttpAuditPolicy,
    ) -> Self {
        let client = build_https_client("aginix-audit-client/1", None, policy.pool)
            .expect("test audit client");
        Self {
            client,
            endpoint: endpoint.into(),
            secret_ref: secret_ref.into(),
            credentials,
            policy,
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
        }
    }

    /// Sets the shared process metrics collector used for dependency and audit failure accounting.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn check_circuit(&self) -> Result<()> {
        let mut circuit = lock_circuit(&self.circuit);
        if let Some(opened_until) = circuit.opened_until {
            if opened_until > Instant::now() {
                return Err(adapter_error(
                    AdapterErrorKind::Server,
                    "audit dependency circuit is open",
                ));
            }
            circuit.opened_until = None;
            circuit.failures = 0;
        }
        Ok(())
    }

    fn record_success(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = 0;
        circuit.opened_until = None;
    }

    fn record_failure(&self) {
        let mut circuit = lock_circuit(&self.circuit);
        circuit.failures = circuit.failures.saturating_add(1);
        if circuit.failures >= CIRCUIT_FAILURE_THRESHOLD {
            circuit.opened_until = Instant::now().checked_add(CIRCUIT_COOLDOWN);
        }
    }

    fn observe_dependency(&self, outcome: DependencyOutcome) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_dependency(outcome);
        }
    }

    fn observe_audit_failure(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_audit_failure();
        }
    }
}

impl<C> AsyncAuditSink for ReqwestHttpAuditSink<C>
where
    C: SearchCredentialProvider,
{
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, std::result::Result<(), AuditError>> {
        Box::pin(async move {
            let credential = match self.credentials.resolve(&self.secret_ref) {
                Ok(value) if !value.trim().is_empty() => value,
                _ => {
                    self.observe_audit_failure();
                    return Err(AuditError::Unavailable);
                }
            };
            if self.check_circuit().is_err() {
                self.observe_dependency(DependencyOutcome::CircuitOpen);
                self.observe_audit_failure();
                return Err(AuditError::Unavailable);
            }
            let Some(deadline) = Instant::now().checked_add(self.policy.timeout) else {
                self.observe_dependency(DependencyOutcome::Timeout);
                self.record_failure();
                self.observe_audit_failure();
                return Err(AuditError::Unavailable);
            };
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::ZERO);
            if remaining.is_zero() {
                self.observe_dependency(DependencyOutcome::Timeout);
                self.record_failure();
                self.observe_audit_failure();
                return Err(AuditError::Unavailable);
            }
            let payload = audit_event_json(&event);
            let send_result = attach_trace_headers(
                self.client
                    .post(&self.endpoint)
                    .timeout(remaining)
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .header("Authorization", format!("Bearer {credential}"))
                    .body(payload),
            )
            .send()
            .await
            .map_err(|error| map_reqwest_error(error, remaining));
            let body_result = match send_result {
                Ok(response) => {
                    let read_remaining = deadline
                        .checked_duration_since(Instant::now())
                        .unwrap_or(Duration::ZERO);
                    if read_remaining.is_zero() {
                        Err(timeout_error())
                    } else {
                        match tokio::time::timeout(
                            read_remaining,
                            read_response(response, self.policy.max_response_bytes, read_remaining),
                        )
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => Err(timeout_error()),
                        }
                    }
                }
                Err(error) => Err(error),
            };
            match body_result {
                Ok(http_body) => {
                    self.observe_dependency(dependency_outcome_for_status(http_body.status));
                    match http_body.status {
                        200..=299 => {
                            self.record_success();
                            Ok(())
                        }
                        401 | 403 | 408 | 429 | 500..=599 => {
                            self.record_failure();
                            self.observe_audit_failure();
                            Err(AuditError::Unavailable)
                        }
                        400..=499 => {
                            self.observe_audit_failure();
                            Err(AuditError::Rejected)
                        }
                        _ => {
                            self.record_failure();
                            self.observe_audit_failure();
                            Err(AuditError::Unavailable)
                        }
                    }
                }
                Err(error) => {
                    self.observe_dependency(dependency_outcome_for_error(&error));
                    if is_retryable(&error) {
                        self.record_failure();
                    }
                    self.observe_audit_failure();
                    Err(AuditError::Unavailable)
                }
            }
        })
    }

    fn durability(&self) -> AuditDurability {
        AuditDurability::Durable
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        let ready = self.credentials.readiness() && self.check_circuit().is_ok();
        Box::pin(async move { ready })
    }
}

fn audit_event_json(event: &AuditEvent) -> String {
    serde_json::json!({
        "event_id": event.event_id(),
        "kind": event_kind_code(event.kind()),
        "outcome": audit_outcome_code(event.outcome()),
        "request_id": event.request_id(),
        "trace_id": event.trace_id(),
        "tenant_fingerprint": event.tenant_fingerprint(),
        "subject_fingerprint": event.subject_fingerprint(),
        "policy_version": event.policy_version(),
        "operation": event.operation(),
        "reason": event.reason(),
        "related_event_id": event.related_event_id(),
    })
    .to_string()
}

/// Bounds, retry, and connection pool policy for an outbound HTTPS reranker client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RerankerPolicy {
    /// Per-request timeout when the caller has no earlier deadline.
    pub timeout: Duration,
    /// Maximum transport attempts, including the initial request.
    pub max_attempts: usize,
    /// Maximum response body size in bytes accepted from the rerank endpoint.
    pub max_response_bytes: usize,
    /// Maximum serialized request body size in bytes sent to the rerank endpoint.
    pub max_request_bytes: usize,
    /// Optional upper bound on `top_n` candidates returned by the reranker.
    pub top_n: Option<usize>,
    /// Connection pool options for the underlying HTTPS client.
    pub pool: HttpPoolConfig,
}

impl RerankerPolicy {
    /// Creates a validated reranker policy with bounded request/response sizes and default pooling.
    pub fn new(
        timeout: Duration,
        max_attempts: usize,
        max_response_bytes: usize,
        top_n: Option<usize>,
    ) -> Result<Self> {
        let policy = Self {
            timeout,
            max_attempts,
            max_response_bytes,
            max_request_bytes: DEFAULT_RERANK_MAX_REQUEST_BYTES,
            top_n,
            pool: HttpPoolConfig::default(),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Sets the maximum serialized request body size in bytes.
    pub fn with_max_request_bytes(mut self, max_request_bytes: usize) -> Result<Self> {
        self.max_request_bytes = max_request_bytes;
        self.validate()?;
        Ok(self)
    }

    /// Applies validated connection pool options to this reranker policy.
    pub fn with_pool(mut self, pool: HttpPoolConfig) -> Result<Self> {
        pool.validate()?;
        self.pool = pool;
        Ok(self)
    }

    /// Validates timeout, attempt, payload, `top_n`, and connection pool bounds.
    pub fn validate(&self) -> Result<()> {
        if self.timeout.is_zero()
            || self.max_attempts == 0
            || self.max_response_bytes == 0
            || self.max_request_bytes == 0
            || self.top_n == Some(0)
        {
            return Err(AginixError::InvalidRequest(
                "reranker policy limits must be positive".into(),
            ));
        }
        self.pool.validate()
    }
}

#[derive(Debug, Default)]
struct RerankerCircuitState {
    failures: usize,
    opened_until: Option<Instant>,
    half_open_probe_in_flight: bool,
}

fn lock_reranker_circuit(
    mutex: &Mutex<RerankerCircuitState>,
) -> std::sync::MutexGuard<'_, RerankerCircuitState> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct RerankerCircuitPermit<'a> {
    circuit: &'a Mutex<RerankerCircuitState>,
    is_half_open_probe: bool,
    settled: bool,
}

impl RerankerCircuitPermit<'_> {
    fn record_success(mut self) {
        self.settled = true;
        let mut state = lock_reranker_circuit(self.circuit);
        state.failures = 0;
        state.opened_until = None;
        state.half_open_probe_in_flight = false;
    }

    fn record_failure(mut self) {
        self.settled = true;
        let mut state = lock_reranker_circuit(self.circuit);
        if self.is_half_open_probe {
            state.half_open_probe_in_flight = false;
            state.failures = CIRCUIT_FAILURE_THRESHOLD;
            state.opened_until = Instant::now().checked_add(CIRCUIT_COOLDOWN);
        } else {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= CIRCUIT_FAILURE_THRESHOLD {
                state.opened_until = Instant::now().checked_add(CIRCUIT_COOLDOWN);
            }
        }
    }
}

impl Drop for RerankerCircuitPermit<'_> {
    fn drop(&mut self) {
        if !self.settled && self.is_half_open_probe {
            let mut state = lock_reranker_circuit(self.circuit);
            state.half_open_probe_in_flight = false;
        }
    }
}

/// Concrete rustls-backed HTTPS reranker client with strict endpoint allowlisting, zero redirects,
/// `env:`/`file:` credential resolution, an independent half-open single-probe circuit breaker,
/// bounded request/response payloads, and redacted [`std::fmt::Debug`].
pub struct ReqwestRerankerClient<C> {
    client: Client,
    endpoint: String,
    api_key_ref: String,
    model: String,
    credentials: C,
    policy: RerankerPolicy,
    circuit: Mutex<RerankerCircuitState>,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl<C> std::fmt::Debug for ReqwestRerankerClient<C> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReqwestRerankerClient")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key_ref", &"<redacted>")
            .field("policy", &self.policy)
            .field("circuit", &"<protected>")
            .field("metrics_configured", &self.metrics.is_some())
            .finish()
    }
}

impl<C> ReqwestRerankerClient<C>
where
    C: SearchCredentialProvider,
{
    /// Creates an allowlisted HTTPS reranker client using the system trust store.
    pub fn new_production<I, S>(
        endpoint: impl Into<String>,
        allowed_hosts: I,
        api_key_ref: impl Into<String>,
        model: impl Into<String>,
        credentials: C,
        policy: RerankerPolicy,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new_production_with_ca_cert(
            endpoint,
            allowed_hosts,
            api_key_ref,
            model,
            credentials,
            policy,
            None,
        )
    }

    /// Creates an allowlisted HTTPS reranker client with an optional PEM CA certificate bundle.
    #[allow(clippy::too_many_arguments)]
    pub fn new_production_with_ca_cert<I, S>(
        endpoint: impl Into<String>,
        allowed_hosts: I,
        api_key_ref: impl Into<String>,
        model: impl Into<String>,
        credentials: C,
        policy: RerankerPolicy,
        ca_cert_path: Option<&str>,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let endpoint = endpoint.into();
        let hosts: Vec<String> = allowed_hosts.into_iter().map(Into::into).collect();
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
            return Err(AginixError::InvalidRequest(
                "reranker allowed_hosts must contain exact non-empty hosts without wildcards"
                    .into(),
            ));
        }
        ModelEndpointPolicy::production(hosts).validate_endpoint(&endpoint)?;
        let api_key_ref = api_key_ref.into();
        let _ = SecretRef::parse(&api_key_ref)?;
        let model = model.into();
        if model.trim().is_empty() || model.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(AginixError::InvalidRequest(
                "reranker model must be non-empty without control characters".into(),
            ));
        }
        policy.validate()?;
        let client = build_https_client("aginix-reranker-client/1", ca_cert_path, policy.pool)?;
        Ok(Self {
            client,
            endpoint,
            api_key_ref,
            model,
            credentials,
            policy,
            circuit: Mutex::new(RerankerCircuitState::default()),
            metrics: None,
        })
    }

    /// Sets the shared process metrics collector used for dependency attempts.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Reports whether the reranker credentials are ready and the circuit is closed or ready to probe.
    pub fn readiness(&self) -> bool {
        if !self.credentials.readiness() {
            return false;
        }
        let state = lock_reranker_circuit(&self.circuit);
        if state.half_open_probe_in_flight {
            return false;
        }
        state
            .opened_until
            .map_or(true, |opened_until| opened_until <= Instant::now())
    }

    /// Executes a bounded connectivity probe against the configured HTTPS reranker endpoint
    /// and returns a redacted outcome without leaking credentials or upstream response bodies.
    pub async fn probe(&self) -> crate::RerankerProbeOutcome {
        let started = Instant::now();
        let token = match self.credentials.resolve(&self.api_key_ref) {
            Ok(tok) => tok,
            Err(_) => {
                return crate::RerankerProbeOutcome {
                    model: self.model.clone(),
                    reachable: false,
                    latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    status_code: Some("credential_error".into()),
                };
            }
        };
        let body = serde_json::json!({
            "model": self.model,
            "query": "healthcheck",
            "documents": ["aginix reranker probe"],
            "top_n": 1
        })
        .to_string();
        let timeout = self.policy.timeout.min(Duration::from_secs(3));
        let resp = self
            .client
            .post(&self.endpoint)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .timeout(timeout)
            .body(body)
            .send()
            .await;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match resp {
            Ok(r) if r.status().is_success() => crate::RerankerProbeOutcome {
                model: self.model.clone(),
                reachable: true,
                latency_ms,
                status_code: Some(r.status().as_u16().to_string()),
            },
            Ok(r) => crate::RerankerProbeOutcome {
                model: self.model.clone(),
                reachable: false,
                latency_ms,
                status_code: Some(format!("http_{}", r.status().as_u16())),
            },
            Err(err) => crate::RerankerProbeOutcome {
                model: self.model.clone(),
                reachable: false,
                latency_ms,
                status_code: Some(if err.is_timeout() {
                    "timeout".into()
                } else {
                    "transport_error".into()
                }),
            },
        }
    }

    fn try_acquire_circuit(&self) -> Result<RerankerCircuitPermit<'_>> {
        let mut state = lock_reranker_circuit(&self.circuit);
        if state.half_open_probe_in_flight {
            return Err(adapter_error(
                AdapterErrorKind::Server,
                "reranker dependency circuit is open",
            ));
        }
        if let Some(opened_until) = state.opened_until {
            if opened_until > Instant::now() {
                return Err(adapter_error(
                    AdapterErrorKind::Server,
                    "reranker dependency circuit is open",
                ));
            }
            state.half_open_probe_in_flight = true;
            return Ok(RerankerCircuitPermit {
                circuit: &self.circuit,
                is_half_open_probe: true,
                settled: false,
            });
        }
        Ok(RerankerCircuitPermit {
            circuit: &self.circuit,
            is_half_open_probe: false,
            settled: false,
        })
    }

    fn observe_dependency(&self, outcome: DependencyOutcome) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_dependency(outcome);
        }
    }

    fn map_status_error(status: u16) -> AginixError {
        match status {
            401 => adapter_error(
                AdapterErrorKind::Unauthorized,
                "reranker rejected credentials",
            ),
            403 => adapter_error(AdapterErrorKind::Forbidden, "reranker denied access"),
            404 => adapter_error(
                AdapterErrorKind::NotFound,
                "reranker endpoint was not found",
            ),
            408 => adapter_error(AdapterErrorKind::Timeout, "reranker timed out"),
            429 => adapter_error(
                AdapterErrorKind::RateLimited,
                "reranker rate limited request",
            ),
            400..=499 => adapter_error(
                AdapterErrorKind::InvalidRequest,
                "reranker rejected request",
            ),
            500..=599 => adapter_error(AdapterErrorKind::Server, "reranker server failure"),
            _ => adapter_error(
                AdapterErrorKind::Protocol,
                "reranker returned an unexpected status",
            ),
        }
    }

    async fn rerank_internal(
        &self,
        request: &SearchRequest,
        candidates: Vec<SearchHit>,
        context: &ExecutionContext,
    ) -> Result<Vec<SearchHit>> {
        if context.is_cancelled() {
            return Err(AginixError::Cancelled);
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let credential = self.credentials.resolve(&self.api_key_ref)?;
        if credential.trim().is_empty() {
            return Err(AginixError::Unauthorized);
        }

        let limit = request.limit.max(1);
        let effective_top_n = self
            .policy
            .top_n
            .map_or(limit, |configured| configured.min(limit))
            .min(candidates.len())
            .max(1);

        let payload =
            rerank_request_json(&self.model, &request.query, &candidates, effective_top_n);
        if payload.len() > self.policy.max_request_bytes {
            return Err(adapter_error(
                AdapterErrorKind::PayloadTooLarge,
                "reranker request exceeds configured limit",
            ));
        }

        let mut deadline = Instant::now()
            .checked_add(self.policy.timeout)
            .ok_or_else(timeout_error)?;
        if let Some(caller_deadline) = context.deadline() {
            deadline = deadline.min(caller_deadline);
        }
        if deadline.checked_duration_since(Instant::now()).is_none() {
            return Err(timeout_error());
        }

        let permit = match self.try_acquire_circuit() {
            Ok(permit) => permit,
            Err(error) => {
                self.observe_dependency(DependencyOutcome::CircuitOpen);
                return Err(error);
            }
        };

        for attempt in 0..self.policy.max_attempts {
            if context.is_cancelled() {
                return Err(AginixError::Cancelled);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                self.observe_dependency(DependencyOutcome::Timeout);
                permit.record_failure();
                return Err(timeout_error());
            };
            let builder = attach_trace_headers(
                self.client
                    .post(&self.endpoint)
                    .timeout(remaining)
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json")
                    .header("Authorization", format!("Bearer {credential}"))
                    .body(payload.clone()),
            );
            let send_result = match tokio::time::timeout(
                remaining,
                send_cancellable_request(
                    builder,
                    remaining,
                    self.policy.max_response_bytes,
                    context,
                ),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    if context.is_cancelled() {
                        Err(AginixError::Cancelled)
                    } else {
                        Err(timeout_error())
                    }
                }
            };

            match send_result {
                Ok(http_body) => {
                    if (200..300).contains(&http_body.status) {
                        match parse_rerank_scores(
                            &http_body.body,
                            self.policy.max_response_bytes,
                            &candidates,
                        ) {
                            Ok(mut scored) => {
                                scored.truncate(effective_top_n);
                                let mut slots: Vec<Option<SearchHit>> =
                                    candidates.into_iter().map(Some).collect();
                                let mut reranked = Vec::with_capacity(scored.len());
                                for (index, score) in scored {
                                    if let Some(mut hit) =
                                        slots.get_mut(index).and_then(Option::take)
                                    {
                                        hit.score = score;
                                        reranked.push(hit);
                                    }
                                }
                                self.observe_dependency(DependencyOutcome::Success);
                                permit.record_success();
                                return Ok(reranked);
                            }
                            Err(error) => {
                                self.observe_dependency(DependencyOutcome::Failure);
                                permit.record_failure();
                                return Err(error);
                            }
                        }
                    }
                    self.observe_dependency(dependency_outcome_for_status(http_body.status));
                    let retryable =
                        http_body.status == 429 || (500..=599).contains(&http_body.status);
                    if retryable && attempt + 1 < self.policy.max_attempts {
                        match sleep_retry_backoff(attempt, deadline, context).await {
                            Ok(()) => continue,
                            Err(AginixError::Cancelled) => return Err(AginixError::Cancelled),
                            Err(backoff_err) => {
                                permit.record_failure();
                                return Err(backoff_err);
                            }
                        }
                    }
                    if !matches!(http_body.status, 400 | 413 | 422) {
                        permit.record_failure();
                    }
                    return Err(Self::map_status_error(http_body.status));
                }
                Err(AginixError::Cancelled) => return Err(AginixError::Cancelled),
                Err(error) => {
                    if context.is_cancelled() {
                        return Err(AginixError::Cancelled);
                    }
                    self.observe_dependency(dependency_outcome_for_error(&error));
                    if is_retryable(&error) && attempt + 1 < self.policy.max_attempts {
                        match sleep_retry_backoff(attempt, deadline, context).await {
                            Ok(()) => continue,
                            Err(AginixError::Cancelled) => return Err(AginixError::Cancelled),
                            Err(backoff_err) => {
                                permit.record_failure();
                                return Err(backoff_err);
                            }
                        }
                    }
                    permit.record_failure();
                    return Err(error);
                }
            }
        }
        permit.record_failure();
        Err(timeout_error())
    }
}

impl<C> AsyncReranker for ReqwestRerankerClient<C>
where
    C: SearchCredentialProvider,
{
    fn rerank<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            let context = ExecutionContext::new(token.clone(), None);
            self.rerank_internal(request, candidates, &context).await
        })
    }

    fn rerank_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move { self.rerank_internal(request, candidates, context).await })
    }
}

fn rerank_request_json(model: &str, query: &str, candidates: &[SearchHit], top_n: usize) -> String {
    let documents: Vec<String> = candidates
        .iter()
        .map(|hit| {
            if hit.document.title.trim().is_empty() {
                hit.document.content.clone()
            } else {
                format!("{}\n{}", hit.document.title, hit.document.content)
            }
        })
        .collect();
    serde_json::json!({
        "model": model,
        "query": query,
        "documents": documents,
        "top_n": top_n,
    })
    .to_string()
}

fn parse_rerank_scores(
    body: &str,
    max_bytes: usize,
    candidates: &[SearchHit],
) -> Result<Vec<(usize, f32)>> {
    let object = parse_object(body, max_bytes)?;
    let results = match object.get("results") {
        Some(JsonValue::Array(items)) => items,
        _ => return Err(protocol_error("reranker results array is missing")),
    };
    if results.is_empty() || results.len() > candidates.len() {
        return Err(protocol_error("reranker results length is invalid"));
    }
    let mut seen = vec![false; candidates.len()];
    let mut scored = Vec::with_capacity(results.len());
    for item in results {
        let entry = object_ref(item)?;
        let index = entry
            .get("index")
            .and_then(JsonValue::as_usize)
            .ok_or_else(|| protocol_error("reranker result index is invalid"))?;
        let Some(slot) = seen.get_mut(index) else {
            return Err(protocol_error("reranker result index is out of bounds"));
        };
        if *slot {
            return Err(protocol_error(
                "reranker returned duplicate candidate index",
            ));
        }
        *slot = true;
        let score = entry
            .get("relevance_score")
            .and_then(JsonValue::as_f32)
            .ok_or_else(|| protocol_error("reranker relevance_score is invalid"))?;
        if !score.is_finite() {
            return Err(protocol_error("reranker relevance_score must be finite"));
        }
        scored.push((index, score));
    }
    scored.sort_by(|left, right| {
        let left_id = candidates
            .get(left.0)
            .map_or("", |hit| hit.document.id.as_str());
        let right_id = candidates
            .get(right.0)
            .map_or("", |hit| hit.document.id.as_str());
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| left_id.cmp(right_id))
            .then_with(|| left.0.cmp(&right.0))
    });
    Ok(scored)
}

fn build_https_client(
    user_agent: &str,
    ca_cert_path: Option<&str>,
    pool: HttpPoolConfig,
) -> Result<Client> {
    pool.validate()?;
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .user_agent(user_agent);
    if pool.http1_only {
        builder = builder.http1_only();
    }
    if let Some(idle_timeout) = pool.pool_idle_timeout {
        builder = builder.pool_idle_timeout(idle_timeout);
    }
    if let Some(path) = ca_cert_path {
        for cert in load_ca_certificates(path)? {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|error| transport_error(error.to_string()))
}

fn search_request_json(request: &RetrievalBackendRequest) -> String {
    let mut body = serde_json::json!({
        "query": request.query,
        "tenant_id": request.tenant_id,
        "data_scopes": request.data_scopes,
        "policy_version": request.policy_version,
        "page_size": request.page_size,
        "page_token": request.page_token,
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(space_id) = request.space_id.as_deref().filter(|v| !v.is_empty()) {
            obj.insert(
                "space_id".into(),
                serde_json::Value::String(space_id.into()),
            );
        }
        if let Some(prefix) = request
            .folder_path_prefix
            .as_deref()
            .filter(|v| !v.is_empty())
        {
            obj.insert(
                "folder_path_prefix".into(),
                serde_json::Value::String(prefix.into()),
            );
        }
    }
    body.to_string()
}

fn parse_search_hit(
    value: &JsonValue,
    backend: &str,
    page_index_version: Option<&str>,
    query: &str,
) -> Result<SearchHit> {
    let object = object_ref(value)?;
    let document = object
        .get("document")
        .map(object_ref)
        .transpose()?
        .unwrap_or(object);
    let id = required_string(document, "id")?;
    let title = optional_string(document, "title")?.unwrap_or_default();
    let content = optional_string(document, "content")?.unwrap_or_default();
    let sensitivity = match optional_string(document, "sensitivity")?.as_deref() {
        None | Some("internal") => DataSensitivity::Internal,
        Some("public") => DataSensitivity::Public,
        Some("confidential") => DataSensitivity::Confidential,
        Some("restricted") => DataSensitivity::Restricted,
        Some(_) => return Err(protocol_error("search document sensitivity is invalid")),
    };
    let space_id = optional_string(document, "space_id")?.filter(|v| !v.trim().is_empty());
    let folder_id = optional_string(document, "folder_id")?.filter(|v| !v.trim().is_empty());
    let source_url =
        crate::model::sanitize_https_source_url(optional_string(document, "source_url")?);
    let metadata = match document.get("metadata") {
        None | Some(JsonValue::Null) => BTreeMap::new(),
        Some(JsonValue::Object(values)) => values
            .iter()
            .map(|(key, value)| {
                let value = match value {
                    JsonValue::String(value) => value.clone(),
                    _ => return Err(protocol_error("search document metadata is invalid")),
                };
                Ok((key.clone(), value))
            })
            .collect::<Result<BTreeMap<_, _>>>()?,
        _ => return Err(protocol_error("search document metadata is invalid")),
    };
    let score = match object.get("score") {
        Some(JsonValue::String(value)) => value
            .parse::<f32>()
            .map_err(|_| protocol_error("search hit score is invalid"))?,
        Some(value) => value
            .as_f32()
            .ok_or_else(|| protocol_error("search hit score is invalid"))?,
        _ => return Err(protocol_error("search hit score is missing")),
    };
    if !score.is_finite() {
        return Err(protocol_error("search hit score is invalid"));
    }
    let matched_query =
        optional_string(object, "matched_query")?.unwrap_or_else(|| query.to_owned());
    let provenance = object.get("provenance").map(object_ref).transpose()?;
    let hit_backend = match provenance {
        Some(value) => optional_string(value, "backend")?.unwrap_or_else(|| backend.to_owned()),
        None => backend.to_owned(),
    };
    let hit_index_version = match provenance {
        Some(value) => optional_string(value, "index_version")?
            .or_else(|| page_index_version.map(str::to_owned)),
        None => page_index_version.map(str::to_owned),
    };
    Ok(SearchHit {
        document: Document {
            id,
            title,
            content,
            sensitivity,
            space_id,
            folder_id,
            source_url,
            metadata,
        },
        score,
        matched_query: matched_query.clone(),
        provenance: HitProvenance {
            backend: hit_backend,
            index_version: hit_index_version,
            matched_queries: vec![matched_query],
        },
    })
}

fn optional_string(object: &BTreeMap<String, JsonValue>, field: &str) -> Result<Option<String>> {
    match object.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
        _ => Err(protocol_error("search backend string field is invalid")),
    }
}

#[derive(Debug, Default)]
struct CircuitState {
    failures: usize,
    opened_until: Option<Instant>,
}

struct HttpBody {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn lock_circuit(mutex: &Mutex<CircuitState>) -> std::sync::MutexGuard<'_, CircuitState> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn jittered_backoff(attempt: usize) -> Duration {
    let base_ms = 25u64.saturating_mul((attempt as u64).saturating_add(1));
    let jitter_ms = rand::thread_rng().gen_range(0..=25u64);
    Duration::from_millis(base_ms.saturating_add(jitter_ms))
}

async fn sleep_retry_backoff(
    attempt: usize,
    deadline: Instant,
    context: &ExecutionContext,
) -> Result<()> {
    if context.is_cancelled() {
        return Err(AginixError::Cancelled);
    }
    let delay = jittered_backoff(attempt);
    if Instant::now()
        .checked_add(delay)
        .map_or(true, |end| end > deadline)
    {
        return Err(timeout_error());
    }
    tokio::select! {
        biased;
        _ = context.cancellation().cancelled() => Err(AginixError::Cancelled),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

async fn send_cancellable_request(
    builder: RequestBuilder,
    remaining: Duration,
    max_bytes: usize,
    context: &ExecutionContext,
) -> Result<HttpBody> {
    let response = tokio::select! {
        biased;
        _ = context.cancellation().cancelled() => return Err(AginixError::Cancelled),
        result = builder.send() => result.map_err(|error| map_reqwest_error(error, remaining))?,
    };
    tokio::select! {
        biased;
        _ = context.cancellation().cancelled() => Err(AginixError::Cancelled),
        body = read_response(response, max_bytes, remaining) => body,
    }
}

async fn read_response(
    mut response: Response,
    max_bytes: usize,
    remaining: Duration,
) -> Result<HttpBody> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::PayloadTooLarge,
            "HTTP response exceeds configured limit",
        )));
    }
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect();
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| map_reqwest_error(error, remaining))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::PayloadTooLarge,
                "HTTP response exceeds configured limit",
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    let body =
        String::from_utf8(bytes).map_err(|_| protocol_error("HTTP response is not UTF-8"))?;
    Ok(HttpBody {
        status,
        headers,
        body,
    })
}

fn parse_object(body: &str, max_bytes: usize) -> Result<BTreeMap<String, JsonValue>> {
    if body.len() > max_bytes {
        return Err(AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::PayloadTooLarge,
            "JSON response exceeds configured limit",
        )));
    }
    match parse_json(body.as_bytes(), 16)? {
        JsonValue::Object(object) => Ok(object),
        _ => Err(protocol_error("JSON response object is missing")),
    }
}

async fn fetch_github_pages<'a, F>(deadline: Instant, mut fetch_page: F) -> Result<Vec<JsonValue>>
where
    F: FnMut(usize, Instant) -> BoxFuture<'a, Result<Vec<JsonValue>>>,
{
    let mut values = Vec::new();
    for page in 1..=GITHUB_MAX_PAGES {
        let page_values = fetch_page(page, deadline).await?;
        let count = page_values.len();
        values.extend(page_values);
        if count < GITHUB_PAGE_SIZE {
            return Ok(values);
        }
        if page == GITHUB_MAX_PAGES {
            return Err(AginixError::BudgetExceeded);
        }
        if deadline.checked_duration_since(Instant::now()).is_none() {
            return Err(timeout_error());
        }
    }
    Err(AginixError::BudgetExceeded)
}

fn parse_array(body: &str, max_bytes: usize) -> Result<Vec<JsonValue>> {
    if body.len() > max_bytes {
        return Err(AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::PayloadTooLarge,
            "JSON response exceeds configured limit",
        )));
    }
    match parse_json(body.as_bytes(), 16)? {
        JsonValue::Array(values) => Ok(values),
        _ => Err(protocol_error("JSON response array is missing")),
    }
}

fn as_string(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::String(value) => Some(value.clone()),
        _ => None,
    }
}

fn object_ref(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>> {
    match value {
        JsonValue::Object(object) => Ok(object),
        _ => Err(protocol_error("JSON response object is invalid")),
    }
}

fn json_scalar_string(value: Option<&JsonValue>) -> Result<String> {
    match value {
        Some(JsonValue::String(value)) => Ok(value.clone()),
        Some(value) => value
            .number_token()
            .map(str::to_owned)
            .ok_or_else(|| protocol_error("GitHub user id is missing")),
        _ => Err(protocol_error("GitHub user id is missing")),
    }
}

fn required_string(object: &BTreeMap<String, JsonValue>, field: &str) -> Result<String> {
    object
        .get(field)
        .and_then(as_string)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| protocol_error("GitHub response field is invalid"))
}

fn map_reqwest_error(error: reqwest::Error, timeout: Duration) -> AginixError {
    if error.is_timeout() || timeout.is_zero() {
        timeout_error()
    } else {
        transport_error(error.to_string())
    }
}

fn is_retryable(error: &AginixError) -> bool {
    matches!(
        error,
        AginixError::AdapterFailure(adapter) if adapter.kind().is_retryable()
    )
}

fn dependency_outcome_for_status(status: u16) -> DependencyOutcome {
    match status {
        200..=299 => DependencyOutcome::Success,
        429 => DependencyOutcome::RateLimited,
        _ => DependencyOutcome::Failure,
    }
}

fn dependency_outcome_for_error(error: &AginixError) -> DependencyOutcome {
    match error {
        AginixError::Timeout => DependencyOutcome::Timeout,
        AginixError::AdapterFailure(error) => match error.kind() {
            AdapterErrorKind::Timeout => DependencyOutcome::Timeout,
            AdapterErrorKind::RateLimited => DependencyOutcome::RateLimited,
            _ => DependencyOutcome::Failure,
        },
        _ => DependencyOutcome::Failure,
    }
}

fn adapter_error(kind: AdapterErrorKind, message: &'static str) -> AginixError {
    AginixError::AdapterFailure(AdapterError::new(kind, message))
}

fn transport_error(message: String) -> AginixError {
    AginixError::AdapterFailure(AdapterError::new(AdapterErrorKind::Transport, message))
}

fn timeout_error() -> AginixError {
    AginixError::AdapterFailure(AdapterError::new(
        AdapterErrorKind::Timeout,
        "HTTP request exceeded its deadline",
    ))
}

fn protocol_error(message: &'static str) -> AginixError {
    AginixError::AdapterFailure(AdapterError::new(AdapterErrorKind::Protocol, message))
}

pub(crate) fn load_ca_certificates(path: &str) -> Result<Vec<reqwest::Certificate>> {
    if path.trim().is_empty() || path.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(AginixError::InvalidRequest(
            "CA certificate path is invalid".into(),
        ));
    }
    let metadata = std::fs::metadata(path).map_err(|_| {
        AginixError::InvalidRequest("CA certificate file cannot be inspected".into())
    })?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_CA_CERT_BYTES as u64 {
        return Err(AginixError::InvalidRequest(
            "CA certificate file must be a non-empty bounded PEM file".into(),
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|_| AginixError::InvalidRequest("CA certificate file cannot be read".into()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| AginixError::InvalidRequest("CA certificate must be UTF-8 PEM".into()))?;
    let begin_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut cursor = text;
    while let Some(begin_idx) = cursor.find(begin_marker) {
        let rest = &cursor[begin_idx + begin_marker.len()..];
        let Some(end_idx) = rest.find(end_marker) else {
            return Err(AginixError::InvalidRequest(
                "CA certificate PEM block is truncated".into(),
            ));
        };
        let b64: String = rest[..end_idx]
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        if b64.is_empty() {
            return Err(AginixError::InvalidRequest(
                "CA certificate PEM block is empty".into(),
            ));
        }
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).map_err(
            |_| AginixError::InvalidRequest("CA certificate PEM base64 is invalid".into()),
        )?;
        let cert = reqwest::Certificate::from_der(&der)
            .map_err(|_| AginixError::InvalidRequest("CA certificate DER is invalid".into()))?;
        certs.push(cert);
        cursor = &rest[end_idx + end_marker.len()..];
    }
    if certs.is_empty() {
        return Err(AginixError::InvalidRequest(
            "CA certificate file contains no PEM certificates".into(),
        ));
    }
    Ok(certs)
}

/// Sanitized tenant document proxy request forwarded from `aginix-server` to internal `search-gateway`.
#[derive(Clone)]
pub struct DocumentProxyRequest {
    /// HTTP method (`GET`, `POST`, `DELETE`).
    pub method: String,
    /// Upstream path starting with `/v1/documents`.
    pub path: String,
    /// Query parameters already sanitized and injected with verified `tenant_id` and `data_scopes`.
    pub query_params: Vec<(String, String)>,
    /// Optional `Content-Type` header (`application/json` or `multipart/form-data; boundary=...`).
    pub content_type: Option<String>,
    /// Sanitized request body bytes.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for DocumentProxyRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DocumentProxyRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query_param_count", &self.query_params.len())
            .field("content_type", &self.content_type)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Bounded response returned by internal `search-gateway` for a proxied document request.
#[derive(Clone)]
pub struct DocumentProxyResponse {
    /// HTTP status code returned by `search-gateway`.
    pub status: u16,
    /// Response `Content-Type` header.
    pub content_type: String,
    /// Bounded response payload bytes.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for DocumentProxyResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DocumentProxyResponse")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Outbound proxy boundary forwarding verified `/v1/documents*` operations to internal `search-gateway`.
pub trait DocumentProxyClient: Send + Sync + std::fmt::Debug {
    /// Forwards one sanitized tenant document operation to `search-gateway`.
    fn forward<'a>(
        &'a self,
        request: DocumentProxyRequest,
    ) -> BoxFuture<'a, Result<DocumentProxyResponse>>;
}

/// Production rustls-backed HTTPS client forwarding sanitized `/v1/documents*` requests to
/// internal `search-gateway` using the allowlisted origin, private CA bundle, and search API key.
pub struct ReqwestDocumentProxyClient<C> {
    client: Client,
    base_origin: reqwest::Url,
    secret_ref: String,
    credentials: C,
    timeout: Duration,
    max_response_bytes: usize,
}

impl<C> std::fmt::Debug for ReqwestDocumentProxyClient<C> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReqwestDocumentProxyClient")
            .field("base_origin", &self.base_origin.as_str())
            .field("secret_ref", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl<C> ReqwestDocumentProxyClient<C>
where
    C: SearchCredentialProvider,
{
    /// Builds a validated HTTPS document proxy client derived from the configured `[search]`
    /// endpoint, exact host allowlist, optional private CA bundle, and connection pool options.
    #[allow(clippy::too_many_arguments)]
    pub fn new_production_with_options<I, S>(
        search_endpoint: impl AsRef<str>,
        allowed_hosts: I,
        secret_ref: impl Into<String>,
        credentials: C,
        timeout: Duration,
        max_response_bytes: usize,
        ca_cert_path: Option<&str>,
        pool: HttpPoolConfig,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if timeout.is_zero() || max_response_bytes == 0 {
            return Err(AginixError::InvalidRequest(
                "document proxy timeout and max_response_bytes must be positive".into(),
            ));
        }
        pool.validate()?;
        let policy = ModelEndpointPolicy::production(allowed_hosts);
        policy.validate_endpoint(search_endpoint.as_ref())?;
        let secret_ref = SecretRef::parse(&secret_ref.into())?.as_canonical_string();
        let parsed = reqwest::Url::parse(search_endpoint.as_ref()).map_err(|_| {
            AginixError::InvalidRequest("search endpoint URL is invalid for document proxy".into())
        })?;
        let mut base_origin = parsed.clone();
        base_origin.set_path("");
        base_origin.set_query(None);
        base_origin.set_fragment(None);

        let mut builder = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .use_rustls_tls()
            .user_agent("aginix-doc-proxy/1");
        if pool.http1_only {
            builder = builder.http1_only();
        }
        if let Some(idle) = pool.pool_idle_timeout {
            builder = builder.pool_idle_timeout(idle);
        }
        if let Some(path) = ca_cert_path {
            for cert in load_ca_certificates(path)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|error| transport_error(error.to_string()))?;

        Ok(Self {
            client,
            base_origin,
            secret_ref,
            credentials,
            timeout,
            max_response_bytes,
        })
    }
}

impl<C> DocumentProxyClient for ReqwestDocumentProxyClient<C>
where
    C: SearchCredentialProvider + 'static,
{
    fn forward<'a>(
        &'a self,
        request: DocumentProxyRequest,
    ) -> BoxFuture<'a, Result<DocumentProxyResponse>> {
        Box::pin(async move {
            let valid_prefix =
                request.path == "/v1/documents" || request.path.starts_with("/v1/documents/");
            if !valid_prefix
                || request.path.contains("/.")
                || request.path.contains("/..")
                || request.path.contains("..")
                || request.path.contains("//")
                || request.path.contains('%')
                || request.path.contains('\\')
                || request.path.contains('?')
                || request.path.contains('#')
                || request.path.bytes().any(|b| b <= 0x1f || b == 0x7f)
            {
                return Err(AginixError::InvalidRequest(
                    "invalid upstream document proxy path".into(),
                ));
            }
            let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| {
                AginixError::InvalidRequest("invalid upstream document proxy method".into())
            })?;
            let token = self.credentials.resolve(&self.secret_ref)?;
            let mut url = self.base_origin.clone();
            url.set_path(&request.path);
            if !request.query_params.is_empty() {
                let mut pairs = url.query_pairs_mut();
                for (k, v) in &request.query_params {
                    pairs.append_pair(k, v);
                }
            }
            let mut builder = attach_trace_headers(
                self.client
                    .request(method, url)
                    .bearer_auth(token)
                    .timeout(self.timeout),
            );
            if let Some(ct) = &request.content_type {
                builder = builder.header("Content-Type", ct);
            }
            if !request.body.is_empty() {
                builder = builder.body(request.body);
            }
            let response = builder
                .send()
                .await
                .map_err(|error| map_reqwest_error(error, self.timeout))?;
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json; charset=utf-8")
                .to_owned();
            let body = read_response(response, self.max_response_bytes, self.timeout).await?;
            Ok(DocumentProxyResponse {
                status: body.status,
                content_type,
                body: body.body.into_bytes(),
            })
        })
    }
}

impl<C> crate::RerankerProbe for ReqwestRerankerClient<C>
where
    C: SearchCredentialProvider + 'static,
{
    fn probe(&self) -> BoxFuture<'_, crate::RerankerProbeOutcome> {
        Box::pin(async move { ReqwestRerankerClient::probe(self).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Credentials;

    impl SearchCredentialProvider for Credentials {
        fn resolve(&self, _secret_ref: &str) -> Result<String> {
            Ok("credential".into())
        }
    }

    #[test]
    fn production_search_backend_requires_allowlisted_https() {
        assert!(ReqwestSearchBackend::new_production(
            "http://search.example.test/query",
            "search",
            ["search.example.test"],
            "secret/search",
            Credentials,
            SearchBackendPolicy::new(10, 1024, Duration::from_secs(1), 1).unwrap(),
        )
        .is_err());
        assert!(ReqwestSearchBackend::new_production(
            "https://search.example.test/query",
            "search",
            ["search.example.test"],
            "secret/search",
            Credentials,
            SearchBackendPolicy::new(10, 1024, Duration::from_secs(1), 1).unwrap(),
        )
        .is_ok());
    }

    #[tokio::test]
    async fn production_model_sender_rejects_plaintext_endpoint_before_network() {
        let sender = ReqwestOpenAiHttpSender::new_production(["model.example.test"]).unwrap();
        let error = sender
            .send(&OpenAiHttpRequest {
                method: "POST".into(),
                url: "http://model.example.test/v1/chat/completions".into(),
                headers: Vec::new(),
                body: "{}".into(),
                timeout: Duration::from_secs(1),
                max_response_chars: 1024,
            })
            .await
            .unwrap_err();
        assert!(matches!(error, AginixError::InvalidRequest(_)));
    }

    #[tokio::test]
    async fn production_model_sender_rejects_unallowlisted_https_endpoint_before_network() {
        let sender = ReqwestOpenAiHttpSender::new_production(["model.example.test"]).unwrap();
        let error = sender
            .send(&OpenAiHttpRequest {
                method: "POST".into(),
                url: "https://other.example.test/v1/chat/completions".into(),
                headers: vec![("Authorization".into(), "Bearer redacted".into())],
                body: "{}".into(),
                timeout: Duration::from_secs(1),
                max_response_chars: 1024,
            })
            .await
            .unwrap_err();
        assert!(matches!(error, AginixError::Unauthorized));
    }

    #[tokio::test]
    async fn production_model_sender_accepts_allowlisted_https_endpoint() {
        let sender = ReqwestOpenAiHttpSender::new_production(["model.example.test"]).unwrap();
        let error = sender
            .send(&OpenAiHttpRequest {
                method: "POST".into(),
                url: "https://model.example.test/v1/chat/completions".into(),
                headers: Vec::new(),
                body: "{}".into(),
                timeout: Duration::from_millis(1),
                max_response_chars: 1024,
            })
            .await
            .unwrap_err();
        assert!(!matches!(error, AginixError::Unauthorized));
    }

    #[test]
    fn dependency_metric_classification_is_fixed_and_low_cardinality() {
        assert_eq!(
            dependency_outcome_for_status(200),
            crate::DependencyOutcome::Success
        );
        assert_eq!(
            dependency_outcome_for_status(429),
            crate::DependencyOutcome::RateLimited
        );
        assert_eq!(
            dependency_outcome_for_status(503),
            crate::DependencyOutcome::Failure
        );
        assert_eq!(
            dependency_outcome_for_error(&timeout_error()),
            crate::DependencyOutcome::Timeout
        );
        assert_eq!(
            dependency_outcome_for_error(&transport_error("closed".into())),
            crate::DependencyOutcome::Failure
        );
    }

    #[tokio::test]
    async fn model_circuit_open_is_reported_without_an_http_attempt() {
        let metrics = Arc::new(crate::OperationalMetrics::default());
        let sender = ReqwestOpenAiHttpSender::new_production(["model.example.test"])
            .unwrap()
            .with_operational_metrics(Arc::clone(&metrics));
        sender.circuit.lock().unwrap().opened_until = Some(Instant::now() + Duration::from_secs(1));

        assert!(sender.check_circuit().is_err());
        assert_eq!(metrics.snapshot().dependency_circuit_open, 0);
        assert!(sender
            .send(&OpenAiHttpRequest {
                method: "POST".into(),
                url: "https://model.example.test/v1/chat/completions".into(),
                headers: Vec::new(),
                body: "{}".into(),
                timeout: Duration::from_secs(1),
                max_response_chars: 1024,
            })
            .await
            .is_err());
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.dependency_circuit_open, 1);
        assert_eq!(snapshot.dependency_call_failures, 0);
    }

    #[tokio::test]
    async fn github_pagination_reuses_one_deadline() {
        let deadline = Instant::now() + Duration::from_secs(1);
        let observed_deadlines = Arc::new(Mutex::new(Vec::new()));
        let observed_ref = Arc::clone(&observed_deadlines);
        let values = fetch_github_pages(deadline, move |page, page_deadline| {
            let observed = Arc::clone(&observed_ref);
            Box::pin(async move {
                observed.lock().unwrap().push(page_deadline);
                if page == 2 {
                    Ok(vec![JsonValue::Null])
                } else {
                    Ok(vec![JsonValue::Null; GITHUB_PAGE_SIZE])
                }
            })
        })
        .await
        .unwrap();
        assert_eq!(values.len(), GITHUB_PAGE_SIZE + 1);
        assert_eq!(
            *observed_deadlines.lock().unwrap(),
            vec![deadline, deadline]
        );
    }

    #[tokio::test]
    async fn github_pagination_rejects_full_page_cap_without_truncating_claims() {
        let deadline = Instant::now() + Duration::from_secs(1);
        let pages = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pages_ref = Arc::clone(&pages);
        let error = fetch_github_pages(deadline, move |_page, _deadline| {
            let pages = Arc::clone(&pages_ref);
            Box::pin(async move {
                pages.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec![JsonValue::Null; GITHUB_PAGE_SIZE])
            })
        })
        .await
        .unwrap_err();
        assert_eq!(
            pages.load(std::sync::atomic::Ordering::SeqCst),
            GITHUB_MAX_PAGES
        );
        assert_eq!(error, AginixError::BudgetExceeded);
    }

    #[tokio::test]
    async fn async_search_backend_cancels_in_flight_request_immediately() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let token = crate::CancellationToken::new();
        let cancel_handle = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            cancel_handle.cancel();
        });

        let started = Instant::now();
        let ctx = ExecutionContext::new(token, Some(Instant::now() + Duration::from_secs(5)));
        let client = Client::builder().no_proxy().build().expect("client");
        let result = send_cancellable_request(
            client.get(format!("http://{addr}/slow")),
            Duration::from_secs(5),
            1024,
            &ctx,
        )
        .await;

        assert!(matches!(result, Err(AginixError::Cancelled)));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn search_response_parser_preserves_decimal_scores_and_provenance() {
        let object = parse_object(
            r#"{"backend":"search","index_version":"v7","hits":[{"id":"doc-1","title":"Title","content":"Body","sensitivity":"internal","metadata":{"source":"kb"},"score":-0.25e+2,"provenance":{"backend":"search","index_version":"v7"}}]}"#,
            4096,
        )
        .unwrap();
        let values = match object.get("hits") {
            Some(JsonValue::Array(values)) => values,
            _ => panic!("hits missing"),
        };
        let hit = parse_search_hit(values.first().unwrap(), "search", Some("v7"), "query").unwrap();
        assert_eq!(hit.score, -25.0);
        assert_eq!(hit.provenance.backend, "search");
        assert_eq!(hit.provenance.index_version.as_deref(), Some("v7"));
    }

    #[test]
    fn github_numeric_id_preserves_large_token() {
        let object = parse_object(r#"{"id":18446744073709551616}"#, 128).unwrap();
        assert_eq!(
            json_scalar_string(object.get("id")).unwrap(),
            "18446744073709551616"
        );
    }

    #[tokio::test]
    async fn search_backend_enforces_policy_timeout_even_when_caller_deadline_is_later() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            if let Ok((_socket, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let backend = ReqwestSearchBackend {
            client: Client::builder().no_proxy().build().expect("client"),
            endpoint: format!("http://{addr}/v1/query"),
            backend_name: "test-search".into(),
            secret_ref: "env:TEST".into(),
            credentials: Credentials,
            policy: SearchBackendPolicy::new(10, 4096, Duration::from_millis(100), 1)
                .expect("policy"),
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
        };
        let request = RetrievalBackendRequest {
            query: "rust".into(),
            tenant_id: "tenant-a".into(),
            data_scopes: vec!["docs".into()],
            space_id: None,
            folder_path_prefix: None,
            policy_version: "v1".into(),
            page_size: 5,
            page_token: None,
            max_response_bytes: 4096,
            deadline: Some(Instant::now() + Duration::from_secs(10)),
        };
        // Caller deadline is 10s away, far beyond the backend policy's 100ms timeout.
        let ctx = ExecutionContext::new(
            crate::CancellationToken::new(),
            Some(Instant::now() + Duration::from_secs(10)),
        );
        let started = Instant::now();
        let err = backend
            .search_page(&request, &ctx)
            .await
            .expect_err("slow search backend must honor policy.timeout");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "elapsed {:?} should respect 100ms policy timeout",
            started.elapsed()
        );
        assert!(matches!(
            err,
            AginixError::AdapterFailure(ref adapter) if adapter.kind() == AdapterErrorKind::Timeout
        ));
        server.abort();
    }

    #[tokio::test]
    async fn github_transport_classifies_body_stall_as_timeout_and_trips_circuit() {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        // Immediately return HTTP 200 headers promising 100 bytes, then stall forever mid-body.
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
                    .await;
                held.push(socket);
            }
        });

        let transport = ReqwestGitHubOAuthTransport {
            client: Client::builder().no_proxy().build().expect("client"),
            token_endpoint: format!("http://{addr}/token"),
            api_endpoint: format!("http://{addr}"),
            max_response_bytes: 1024,
            max_attempts: 1,
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
        };

        for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
            let err = match transport
                .request(Duration::from_millis(120), || {
                    transport.client.get(format!("http://{addr}/stall"))
                })
                .await
            {
                Ok(_) => panic!("stalled body must time out"),
                Err(err) => err,
            };
            assert!(
                matches!(
                    err,
                    AginixError::AdapterFailure(ref adapter)
                        if adapter.kind() == AdapterErrorKind::Timeout
                ),
                "expected Timeout classification, got {err:?}"
            );
        }
        assert!(
            !transport.readiness().await,
            "repeated body-stall timeouts must open the GitHub circuit breaker"
        );
        server.abort();
    }

    #[test]
    fn ca_certificate_loader_fails_closed_on_missing_or_invalid_pem() {
        assert!(ReqwestOpenAiHttpSender::new_production_with_ca_cert(
            ["models.example.test"],
            Some("/nonexistent/path/to/ca.pem"),
        )
        .is_err());

        let bad_pem =
            std::env::temp_dir().join(format!("aginix-bad-ca-{}.pem", std::process::id()));
        std::fs::write(&bad_pem, b"not a valid PEM certificate").expect("write bad pem");
        let result = ReqwestSearchBackend::new_production_with_ca_cert(
            "https://search.example.test/v1/query",
            "search",
            ["search.example.test"],
            "env:TEST",
            Credentials,
            SearchBackendPolicy::new(10, 4096, Duration::from_secs(2), 1).expect("policy"),
            bad_pem.to_str(),
        );
        let _ = std::fs::remove_file(&bad_pem);
        assert!(result.is_err());
    }

    #[test]
    fn http_pool_config_and_audit_policy_reject_zero_bounds() {
        let invalid_pool = HttpPoolConfig {
            http1_only: true,
            pool_idle_timeout: Some(Duration::ZERO),
        };
        assert!(invalid_pool.validate().is_err());
        assert!(HttpAuditPolicy::new(Duration::ZERO, 1024).is_err());
        assert!(HttpAuditPolicy::new(Duration::from_secs(1), 0).is_err());
        assert!(HttpAuditPolicy::new(Duration::from_secs(1), 1024)
            .unwrap()
            .with_pool(invalid_pool)
            .is_err());

        let valid_pool = HttpPoolConfig {
            http1_only: true,
            pool_idle_timeout: Some(Duration::from_secs(30)),
        };
        assert!(ReqwestSearchBackend::new_production_with_options(
            "https://search.example.test/v1/query",
            "search",
            ["search.example.test"],
            "env:SEARCH_KEY",
            Credentials,
            SearchBackendPolicy::new(10, 4096, Duration::from_secs(2), 1).unwrap(),
            None,
            valid_pool,
        )
        .is_ok());
        assert!(ReqwestSearchBackend::new_production_with_options(
            "https://search.example.test/v1/query",
            "search",
            ["search.example.test"],
            "env:SEARCH_KEY",
            Credentials,
            SearchBackendPolicy::new(10, 4096, Duration::from_secs(2), 1).unwrap(),
            None,
            invalid_pool,
        )
        .is_err());
    }

    #[test]
    fn production_http_audit_sink_enforces_https_allowlist_and_redacts_debug() {
        let policy = HttpAuditPolicy::new(Duration::from_secs(2), 4096).unwrap();
        assert!(ReqwestHttpAuditSink::new_production_with_ca_cert(
            "http://audit.example.test/internal/v1/audit",
            ["audit.example.test"],
            "env:AUDIT_KEY",
            Credentials,
            policy,
            None,
        )
        .is_err());
        assert!(ReqwestHttpAuditSink::new_production_with_ca_cert(
            "https://other.example.test/internal/v1/audit",
            ["audit.example.test"],
            "env:AUDIT_KEY",
            Credentials,
            policy,
            None,
        )
        .is_err());
        assert!(ReqwestHttpAuditSink::new_production_with_ca_cert(
            "https://audit.example.test/internal/v1/audit",
            ["audit.example.test"],
            "   ",
            Credentials,
            policy,
            None,
        )
        .is_err());

        let sink = ReqwestHttpAuditSink::new_production_with_ca_cert(
            "https://audit.example.test/internal/v1/audit",
            ["audit.example.test"],
            "env:SUPER_SECRET_AUDIT_KEY_REF",
            Credentials,
            policy,
            None,
        )
        .expect("allowlisted HTTPS audit sink");
        assert_eq!(sink.durability(), crate::AuditDurability::Durable);
        let debug_output = format!("{sink:?}");
        assert!(!debug_output.contains("SUPER_SECRET_AUDIT_KEY_REF"));
        assert!(!debug_output.contains("credential"));
        assert!(debug_output.contains("<redacted>"));
    }

    #[tokio::test]
    async fn http_audit_sink_posts_redacted_json_and_handles_fail_closed_circuit_and_limits() {
        use crate::observability::{AuditDecision, AuditEvent, AuditEventKind, AuditOutcome};
        use crate::{AsyncAuditSink, AuditError, TraceContext};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_server = Arc::clone(&captured);
        let response_mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let mode_server = Arc::clone(&response_mode);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                captured_server.lock().unwrap().push(raw);
                let mode = mode_server.load(std::sync::atomic::Ordering::SeqCst);
                match mode {
                    0 => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                            )
                            .await;
                    }
                    1 => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    2 => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    3 => {
                        let body = "x".repeat(256);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(resp.as_bytes()).await;
                    }
                    5 => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    6 => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    7 => {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        });

        let metrics = Arc::new(OperationalMetrics::default());
        let sink = ReqwestHttpAuditSink::new_for_test(
            format!("http://{addr}/internal/v1/audit"),
            "env:AUDIT_TOKEN",
            Credentials,
            HttpAuditPolicy::new(Duration::from_millis(150), 64).unwrap(),
        )
        .with_operational_metrics(Arc::clone(&metrics));

        let ctx = TraceContext::new("req-audit-1", "trace-audit-1").unwrap();
        let make_event = || {
            AuditEvent::tool_decision(
                &ctx,
                AuditDecision {
                    kind: AuditEventKind::Authorization,
                    outcome: AuditOutcome::Allowed,
                    subject_id: Some("raw-canary-subject@example.com"),
                    tenant_id: Some("raw-canary-tenant"),
                    policy_version: Some("v2"),
                    operation: "oauth.github.callback",
                    reason: "session_issued",
                    related_event_id: None,
                },
            )
        };

        // 1. 200 OK succeeds and sends redacted JSON + Bearer auth.
        assert!(sink.readiness().await);
        sink.record(make_event()).await.expect("200 audit write");
        {
            let reqs = captured.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert!(reqs[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer credential"));
            assert!(!reqs[0].contains("raw-canary-subject@example.com"));
            assert!(!reqs[0].contains("raw-canary-tenant"));
            let body_part = reqs[0].split("\r\n\r\n").nth(1).unwrap();
            let parsed = parse_object(body_part, 4096).expect("valid JSON audit payload");
            assert_eq!(
                as_string(parsed.get("kind").unwrap()).as_deref(),
                Some("authorization")
            );
            assert_eq!(
                as_string(parsed.get("outcome").unwrap()).as_deref(),
                Some("allowed")
            );
            assert_eq!(
                as_string(parsed.get("operation").unwrap()).as_deref(),
                Some("oauth.github.callback")
            );
            assert_eq!(
                as_string(parsed.get("reason").unwrap()).as_deref(),
                Some("session_issued")
            );
            assert!(as_string(parsed.get("tenant_fingerprint").unwrap())
                .unwrap()
                .starts_with("h:"));
            assert!(as_string(parsed.get("subject_fingerprint").unwrap())
                .unwrap()
                .starts_with("h:"));
            assert_eq!(parsed.get("related_event_id"), Some(&JsonValue::Null));
        }

        // 2. 400 Bad Request returns Rejected and records audit failure.
        response_mode.store(2, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(sink.record(make_event()).await, Err(AuditError::Rejected));
        assert!(sink.readiness().await);

        // 3. Oversized response (> 64 bytes) fails closed with Unavailable.
        response_mode.store(3, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            sink.record(make_event()).await,
            Err(AuditError::Unavailable)
        );

        // 4. Timeout fails closed with Unavailable.
        response_mode.store(4, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            sink.record(make_event()).await,
            Err(AuditError::Unavailable)
        );

        // 5. Repeated 500 responses trip circuit breaker and flip readiness to false.
        response_mode.store(1, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
            assert_eq!(
                sink.record(make_event()).await,
                Err(AuditError::Unavailable)
            );
        }
        assert!(
            !sink.readiness().await,
            "open circuit breaker must report audit sink not ready"
        );
        let before_circuit_reject = captured.lock().unwrap().len();
        assert_eq!(
            sink.record(make_event()).await,
            Err(AuditError::Unavailable)
        );
        assert_eq!(
            captured.lock().unwrap().len(),
            before_circuit_reject,
            "open circuit must fail closed without issuing an HTTP attempt"
        );
        let snap = metrics.snapshot();
        assert!(snap.audit_failures >= 5);
        assert!(snap.dependency_circuit_open >= 1);

        // 6. Empty resolved credential fails closed without hitting the network.
        struct EmptyCreds;
        impl SearchCredentialProvider for EmptyCreds {
            fn resolve(&self, _secret_ref: &str) -> Result<String> {
                Ok("   ".into())
            }
        }
        let empty_cred_sink = ReqwestHttpAuditSink::new_for_test(
            format!("http://{addr}/internal/v1/audit"),
            "env:AUDIT_TOKEN",
            EmptyCreds,
            HttpAuditPolicy::new(Duration::from_millis(150), 64).unwrap(),
        );
        assert_eq!(
            empty_cred_sink.record(make_event()).await,
            Err(AuditError::Unavailable)
        );

        // 7. 401, 403, and 408 responses map to Unavailable and trip the circuit breaker.
        for (mode, label) in [(5u8, "401"), (6u8, "403"), (7u8, "408")] {
            response_mode.store(mode, std::sync::atomic::Ordering::SeqCst);
            let status_sink = ReqwestHttpAuditSink::new_for_test(
                format!("http://{addr}/internal/v1/audit"),
                "env:AUDIT_TOKEN",
                Credentials,
                HttpAuditPolicy::new(Duration::from_millis(150), 64).unwrap(),
            );
            assert!(status_sink.readiness().await);
            for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
                assert_eq!(
                    status_sink.record(make_event()).await,
                    Err(AuditError::Unavailable),
                    "expected HTTP {label} to return AuditError::Unavailable"
                );
            }
            assert!(
                !status_sink.readiness().await,
                "repeated HTTP {label} audit failures must open the circuit breaker"
            );
        }

        server.abort();
    }

    #[tokio::test]
    async fn github_revoke_token_treats_404_as_idempotent_success_while_failing_on_500_and_401() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let status_code = Arc::new(std::sync::atomic::AtomicU16::new(204));
        let server_status = Arc::clone(&status_code);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let code = server_status.load(std::sync::atomic::Ordering::SeqCst);
                let response = match code {
                    204 => "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    404 => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    401 => "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    _ => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                };
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        let transport = ReqwestGitHubOAuthTransport {
            client: Client::builder().no_proxy().build().expect("client"),
            token_endpoint: format!("http://{addr}/token"),
            api_endpoint: format!("http://{addr}"),
            max_response_bytes: 1024,
            max_attempts: 1,
            circuit: Mutex::new(CircuitState::default()),
            metrics: None,
        };
        let token = GitHubAccessToken::from_verified_transport("gho_revoke_404_test").unwrap();

        // 204 No Content -> Ok(())
        status_code.store(204, std::sync::atomic::Ordering::SeqCst);
        transport
            .revoke_token("client-1", "secret-1", &token, Duration::from_secs(2))
            .await
            .expect("204 should succeed");

        // 404 Not Found (token already revoked) -> idempotent Ok(()) and circuit remains ready
        status_code.store(404, std::sync::atomic::Ordering::SeqCst);
        transport
            .revoke_token("client-1", "secret-1", &token, Duration::from_secs(2))
            .await
            .expect("404 should succeed idempotently");
        assert!(transport.readiness().await);

        // 401 Unauthorized -> Unauthorized error
        status_code.store(401, std::sync::atomic::Ordering::SeqCst);
        let err_401 = transport
            .revoke_token("client-1", "secret-1", &token, Duration::from_secs(2))
            .await
            .expect_err("401 must fail");
        assert!(matches!(
            err_401,
            AginixError::AdapterFailure(ref adapter)
                if adapter.kind() == AdapterErrorKind::Unauthorized
        ));

        // 500 Internal Server Error -> Server error
        status_code.store(500, std::sync::atomic::Ordering::SeqCst);
        let err_500 = transport
            .revoke_token("client-1", "secret-1", &token, Duration::from_secs(2))
            .await
            .expect_err("500 must fail");
        assert!(matches!(
            err_500,
            AginixError::AdapterFailure(ref adapter)
                if adapter.kind() == AdapterErrorKind::Server
        ));

        server.abort();
    }

    struct StaticCreds(String);

    impl SearchCredentialProvider for StaticCreds {
        fn resolve(&self, _secret_ref: &str) -> Result<String> {
            Ok(self.0.clone())
        }
    }

    fn rerank_hit(id: &str, score: f32) -> SearchHit {
        SearchHit {
            document: Document {
                id: id.into(),
                title: format!("Doc {id}"),
                content: format!("Body for {id}"),
                sensitivity: DataSensitivity::Internal,
                space_id: None,
                folder_id: None,
                source_url: None,
                metadata: BTreeMap::from([("parent_document_id".into(), format!("parent-{id}"))]),
            },
            score,
            matched_query: "refund flow".into(),
            provenance: HitProvenance {
                backend: "pgvector".into(),
                index_version: Some("v3".into()),
                matched_queries: vec!["refund flow".into()],
            },
        }
    }

    struct LoopbackHttpsRerankServer {
        port: u16,
        ca_cert_path: std::path::PathBuf,
        child: std::process::Child,
        temp_dir: std::path::PathBuf,
    }

    impl LoopbackHttpsRerankServer {
        fn start(expected_bearer: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let temp_dir = std::env::temp_dir()
                .join(format!("aginix-https-rerank-{}-{id}", std::process::id()));
            std::fs::create_dir_all(&temp_dir).expect("create temp dir");
            let ca_key_path = temp_dir.join("ca.key");
            let ca_cert_path = temp_dir.join("ca.pem");
            let key_path = temp_dir.join("server.key");
            let csr_path = temp_dir.join("server.csr");
            let cert_path = temp_dir.join("server.pem");
            let ext_path = temp_dir.join("server.ext");
            std::fs::write(
                &ext_path,
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
            )
            .expect("write ext file");

            let ca_out = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    ca_key_path.to_str().unwrap(),
                    "-out",
                    ca_cert_path.to_str().unwrap(),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=aginix-test-ca",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                ])
                .output()
                .expect("generate test CA");
            assert!(
                ca_out.status.success(),
                "openssl CA failed: {}",
                String::from_utf8_lossy(&ca_out.stderr)
            );

            let csr_out = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-new",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    key_path.to_str().unwrap(),
                    "-out",
                    csr_path.to_str().unwrap(),
                    "-subj",
                    "/CN=localhost",
                ])
                .output()
                .expect("generate server CSR");
            assert!(
                csr_out.status.success(),
                "openssl CSR failed: {}",
                String::from_utf8_lossy(&csr_out.stderr)
            );

            let sign_out = std::process::Command::new("openssl")
                .args([
                    "x509",
                    "-req",
                    "-in",
                    csr_path.to_str().unwrap(),
                    "-CA",
                    ca_cert_path.to_str().unwrap(),
                    "-CAkey",
                    ca_key_path.to_str().unwrap(),
                    "-CAcreateserial",
                    "-out",
                    cert_path.to_str().unwrap(),
                    "-days",
                    "1",
                    "-extfile",
                    ext_path.to_str().unwrap(),
                ])
                .output()
                .expect("sign server cert");
            assert!(
                sign_out.status.success(),
                "openssl sign failed: {}",
                String::from_utf8_lossy(&sign_out.stderr)
            );

            let script = r#"
import http.server, json, ssl, sys, threading, time

cert_path, key_path, expected_auth = sys.argv[1], sys.argv[2], sys.argv[3]
state_lock = threading.Lock()
path_counts = {}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {expected_auth}":
            body = b'{"error":"unauthorized"}'
            self.send_response(401)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/v1/rerank" or self.path.startswith("/v1/rerank/expect_top_n/"):
            req = json.loads(raw.decode("utf-8"))
            docs = req.get("documents", [])
            if self.path.startswith("/v1/rerank/expect_top_n/"):
                expected_top_n = int(self.path.rsplit("/", 1)[1])
                if req.get("top_n") != expected_top_n:
                    body = json.dumps({"error": "unexpected top_n", "got": req.get("top_n")}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
            results = [
                {"index": i, "relevance_score": float(i + 1) / 10.0}
                for i in range(len(docs))
            ]
            body = json.dumps({"results": results}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/v1/flaky503") or self.path.startswith("/v1/flaky429"):
            with state_lock:
                count = path_counts.get(self.path, 0) + 1
                path_counts[self.path] = count
            if count == 1:
                status = 503 if self.path.startswith("/v1/flaky503") else 429
                body = b'{"error":"transient"}'
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            req = json.loads(raw.decode("utf-8"))
            docs = req.get("documents", [])
            results = [
                {"index": i, "relevance_score": float(i + 1) / 10.0}
                for i in range(len(docs))
            ]
            body = json.dumps({"results": results}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/v1/always503"):
            with state_lock:
                path_counts[self.path] = path_counts.get(self.path, 0) + 1
            body = b'{"error":"unavailable"}'
            self.send_response(503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/redirect":
            self.send_response(302)
            self.send_header("Location", "https://127.0.0.1/v1/rerank")
            self.end_headers()
        elif self.path == "/v1/error500":
            body = b'{"error":"boom"}'
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/v1/status/"):
            code = int(self.path.rsplit("/", 1)[1])
            body = b'{"error":"client_rejected"}'
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/slow":
            time.sleep(2.0)
            body = b'{"results":[{"index":0,"relevance_score":0.9}]}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/oob":
            body = b'{"results":[{"index":99,"relevance_score":0.9}]}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/dup":
            body = b'{"results":[{"index":0,"relevance_score":0.9},{"index":0,"relevance_score":0.8}]}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/nan":
            body = b'{"results":[{"index":0,"relevance_score":"NaN"}]}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/huge":
            body = b'{"results":[' + (b' ' * 4096) + b'{"index":0,"relevance_score":0.9}]}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/chat/completions":
            req = json.loads(raw.decode("utf-8"))
            if req.get("stream") is not True or req.get("stream_options", {}).get("include_usage") is not True:
                body = b'{"error":"stream options missing"}'
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            frames = [
                b'data: {"choices":[{"delta":{"content":"\xe9\x80\x80\xe6\xac\xbe"}}]}\n\n',
                b'data: {"choices":[{"delta":{"content":" [1]"}}]}\n\n',
                b'data: {"choices":[],"usage":{"prompt_tokens":15,"completion_tokens":6,"total_tokens":21}}\n\n',
                b'data: [DONE]\n\n',
            ]
            for frame in frames:
                self.wfile.write(frame)
                self.wfile.flush()
                time.sleep(0.01)
        elif self.path == "/v1/chat/completions/slow":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.end_headers()
            try:
                self.wfile.write(b'data: {"choices":[{"delta":{"content":"first "}}]}\n\n')
                self.wfile.flush()
                for _ in range(40):
                    time.sleep(0.05)
                    self.wfile.write(b': keepalive\n\n')
                    self.wfile.flush()
            except Exception:
                pass
        elif self.path == "/v1/chat/completions/sse-invalid-request":
            body = b'data: {"error":{"type":"invalid_request_error","status":400,"message":"bad prompt"}}\n\n'
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/chat/completions/sse-rate-limit":
            body = b'data: {"error":{"type":"rate_limit_exceeded","message":"slow down"}}\n\n'
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/v1/chat/completions/sse-server-error-trailing":
            body = b'data: {"error":{"type":"server_error","message":"upstream crash"}}'
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(httpd.server_address[1], flush=True)
httpd.serve_forever()
"#;
            let mut child = std::process::Command::new("python3")
                .args([
                    "-c",
                    script,
                    cert_path.to_str().unwrap(),
                    key_path.to_str().unwrap(),
                    expected_bearer,
                ])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn python3 loopback HTTPS rerank server");

            use std::io::BufRead as _;
            let stdout = child.stdout.take().expect("child stdout");
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            reader.read_line(&mut line).expect("read bound port");
            let port: u16 = line.trim().parse().expect("parse bound port");
            Self {
                port,
                ca_cert_path,
                child,
                temp_dir,
            }
        }

        fn url(&self, path: &str) -> String {
            format!("https://127.0.0.1:{}{path}", self.port)
        }
    }

    impl Drop for LoopbackHttpsRerankServer {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.temp_dir);
        }
    }

    #[test]
    fn reranker_client_validates_https_allowlist_secrets_policy_and_redacts_debug() {
        let policy = RerankerPolicy::new(Duration::from_secs(2), 1, 64 * 1024, Some(5)).unwrap();
        let canary = "canary-rerank-secret-884422";

        // Non-HTTPS rejected
        assert!(ReqwestRerankerClient::new_production(
            "http://rerank.example.test/v1/rerank",
            ["rerank.example.test"],
            "env:RERANK_KEY",
            "bge-reranker",
            StaticCreds(canary.into()),
            policy,
        )
        .is_err());

        // Non-allowlisted host rejected
        assert!(ReqwestRerankerClient::new_production(
            "https://evil.example.test/v1/rerank",
            ["rerank.example.test"],
            "env:RERANK_KEY",
            "bge-reranker",
            StaticCreds(canary.into()),
            policy,
        )
        .is_err());

        // Wildcard host rejected
        assert!(ReqwestRerankerClient::new_production(
            "https://rerank.example.test/v1/rerank",
            ["*.example.test"],
            "env:RERANK_KEY",
            "bge-reranker",
            StaticCreds(canary.into()),
            policy,
        )
        .is_err());

        // Plaintext secret ref rejected
        assert!(ReqwestRerankerClient::new_production(
            "https://rerank.example.test/v1/rerank",
            ["rerank.example.test"],
            canary,
            "bge-reranker",
            StaticCreds(canary.into()),
            policy,
        )
        .is_err());

        // Invalid policy limits rejected
        assert!(RerankerPolicy::new(Duration::ZERO, 1, 1024, None).is_err());
        assert!(RerankerPolicy::new(Duration::from_secs(1), 0, 1024, None).is_err());
        assert!(RerankerPolicy::new(Duration::from_secs(1), 1, 0, None).is_err());
        assert!(RerankerPolicy::new(Duration::from_secs(1), 1, 1024, Some(0)).is_err());
        assert!(policy.with_max_request_bytes(0).is_err());

        // Valid client redacts api_key_ref and credentials in Debug
        let client = ReqwestRerankerClient::new_production(
            "https://rerank.example.test/v1/rerank",
            ["rerank.example.test"],
            "env:RERANK_SECRET_VAR",
            "bge-reranker",
            StaticCreds(canary.into()),
            policy,
        )
        .expect("valid reranker client");
        let debug = format!("{client:?}");
        assert!(!debug.contains(canary));
        assert!(!debug.contains("RERANK_SECRET_VAR"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn reranker_response_parser_validates_bounds_dedup_scores_and_deterministic_tie_break() {
        let candidates = vec![
            rerank_hit("doc-b", 0.9),
            rerank_hit("doc-a", 0.5),
            rerank_hit("doc-c", 0.2),
        ];

        // Deterministic tie-break by document.id ascending when relevance_score matches
        let scored = parse_rerank_scores(
            r#"{"results":[{"index":0,"relevance_score":0.8},{"index":1,"relevance_score":0.8},{"index":2,"relevance_score":0.95}]}"#,
            4096,
            &candidates,
        )
        .expect("valid scores");
        assert_eq!(scored, vec![(2, 0.95), (1, 0.8), (0, 0.8)]);

        // Out-of-bounds index rejected
        assert!(parse_rerank_scores(
            r#"{"results":[{"index":3,"relevance_score":0.9}]}"#,
            4096,
            &candidates,
        )
        .is_err());

        // Duplicate index rejected
        assert!(parse_rerank_scores(
            r#"{"results":[{"index":1,"relevance_score":0.9},{"index":1,"relevance_score":0.7}]}"#,
            4096,
            &candidates,
        )
        .is_err());

        // Infinite / NaN / string relevance_score rejected
        assert!(parse_rerank_scores(
            r#"{"results":[{"index":0,"relevance_score":1e400}]}"#,
            4096,
            &candidates,
        )
        .is_err());
        assert!(parse_rerank_scores(
            r#"{"results":[{"index":0,"relevance_score":"NaN"}]}"#,
            4096,
            &candidates,
        )
        .is_err());

        // Empty results rejected
        assert!(parse_rerank_scores(r#"{"results":[]}"#, 4096, &candidates).is_err());

        // Duplicate JSON keys rejected
        assert!(parse_rerank_scores(
            r#"{"results":[{"index":0,"index":1,"relevance_score":0.9}]}"#,
            4096,
            &candidates,
        )
        .is_err());
    }

    #[test]
    fn reranker_circuit_breaker_enforces_half_open_single_probe_and_cleanup_on_drop() {
        let policy = RerankerPolicy::new(Duration::from_secs(2), 1, 64 * 1024, None).unwrap();
        let client = ReqwestRerankerClient::new_production(
            "https://rerank.example.test/v1/rerank",
            ["rerank.example.test"],
            "env:RERANK_KEY",
            "bge-reranker",
            StaticCreds("secret".into()),
            policy,
        )
        .unwrap();

        // Trip circuit after CIRCUIT_FAILURE_THRESHOLD failures
        for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
            let permit = client.try_acquire_circuit().expect("closed permit");
            permit.record_failure();
        }
        assert!(!client.readiness());
        assert!(client.try_acquire_circuit().is_err());

        // Simulate cooldown expiration -> half-open single probe
        lock_reranker_circuit(&client.circuit).opened_until =
            Some(Instant::now() - Duration::from_millis(1));
        assert!(client.readiness());
        let probe = client
            .try_acquire_circuit()
            .expect("first caller acquires half-open probe");
        assert!(
            client.try_acquire_circuit().is_err(),
            "concurrent caller must be rejected while half-open probe is in flight"
        );
        assert!(!client.readiness());

        // Dropping probe (e.g. caller cancellation) releases half-open slot cleanly
        drop(probe);
        let probe2 = client
            .try_acquire_circuit()
            .expect("next caller can probe after cancelled probe");
        probe2.record_failure();
        assert!(
            client.try_acquire_circuit().is_err(),
            "failed half-open probe must re-open circuit"
        );

        // Next cooldown expiry + successful probe closes circuit
        lock_reranker_circuit(&client.circuit).opened_until =
            Some(Instant::now() - Duration::from_millis(1));
        let probe3 = client.try_acquire_circuit().expect("recovery probe");
        probe3.record_success();
        assert!(client.readiness());
        assert!(client.try_acquire_circuit().is_ok());
    }

    #[tokio::test]
    async fn reranker_client_loopback_https_reorders_and_fallback_degrades_on_faults() {
        let canary = "canary-https-rerank-token-13579";
        let server = LoopbackHttpsRerankServer::start(canary);
        let ca_path = server.ca_cert_path.to_str().unwrap();
        let metrics = Arc::new(OperationalMetrics::default());
        let request = SearchRequest::new("refund flow").with_limit(2);
        let candidates = vec![
            rerank_hit("doc-1", 0.9),
            rerank_hit("doc-2", 0.5),
            rerank_hit("doc-3", 0.2),
        ];
        let ctx = ExecutionContext::new(CancellationToken::new(), None);

        // 1. Happy path: loopback HTTPS reorders Top-N and preserves Document + Provenance
        let happy_policy =
            RerankerPolicy::new(Duration::from_secs(3), 1, 64 * 1024, Some(2)).expect("policy");
        let happy_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/rerank"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            happy_policy,
            Some(ca_path),
        )
        .expect("https reranker client")
        .with_operational_metrics(Arc::clone(&metrics));
        let happy_fallback = crate::FallbackReranker::new(
            happy_client,
            crate::DefaultReranker,
            Arc::clone(&metrics),
        );
        let reranked = happy_fallback
            .rerank_with_context(&request, candidates.clone(), &ctx)
            .await
            .expect("loopback https rerank succeeds");
        let happy_snap = metrics.snapshot();
        assert_eq!(happy_snap.rerank_degraded, 0);
        assert_eq!(happy_snap.dependency_success, 1);
        assert_eq!(happy_snap.dependency_call_failures, 0);
        assert_eq!(reranked.len(), 2);
        assert_eq!(reranked[0].document.id, "doc-3");
        assert_eq!(reranked[1].document.id, "doc-2");
        assert_eq!(
            reranked[0]
                .document
                .metadata
                .get("parent_document_id")
                .map(String::as_str),
            Some("parent-doc-3")
        );
        assert_eq!(reranked[0].provenance.backend, "pgvector");
        assert_eq!(reranked[0].provenance.index_version.as_deref(), Some("v3"));

        // 2. Fault cases: 302 redirect, 500, timeout, out-of-bounds index, duplicate index, NaN, oversized body
        let fault_paths = [
            ("/v1/redirect", Duration::from_secs(2), 64 * 1024),
            ("/v1/error500", Duration::from_secs(2), 64 * 1024),
            ("/v1/slow", Duration::from_millis(120), 64 * 1024),
            ("/v1/oob", Duration::from_secs(2), 64 * 1024),
            ("/v1/dup", Duration::from_secs(2), 64 * 1024),
            ("/v1/nan", Duration::from_secs(2), 64 * 1024),
            ("/v1/huge", Duration::from_secs(2), 512),
        ];
        for (idx, (path, timeout, max_resp)) in fault_paths.iter().enumerate() {
            let before = metrics.snapshot();
            let fault_policy =
                RerankerPolicy::new(*timeout, 1, *max_resp, Some(2)).expect("fault policy");
            let fault_client = ReqwestRerankerClient::new_production_with_ca_cert(
                server.url(path),
                ["127.0.0.1"],
                "env:RERANK_KEY",
                "bge-reranker-v2-m3",
                StaticCreds(canary.into()),
                fault_policy,
                Some(ca_path),
            )
            .expect("fault client")
            .with_operational_metrics(Arc::clone(&metrics));
            let wrapper = crate::FallbackReranker::new(
                fault_client,
                crate::DefaultReranker,
                Arc::clone(&metrics),
            );
            let out = wrapper
                .rerank_with_context(&request, candidates.clone(), &ctx)
                .await
                .unwrap_or_else(|err| panic!("path {path} must degrade cleanly, got {err:?}"));
            assert_eq!(out.len(), 2, "path {path} must preserve limit");
            assert_eq!(
                out[0].document.id, "doc-1",
                "path {path} must preserve RRF order"
            );
            assert_eq!(
                out[1].document.id, "doc-2",
                "path {path} must preserve RRF order"
            );
            let after = metrics.snapshot();
            assert_eq!(
                after.rerank_degraded,
                (idx + 1) as u64,
                "path {path} must increment aginix_rerank_degraded_total"
            );
            assert_eq!(
                after.dependency_success, before.dependency_success,
                "path {path} must never record DependencyOutcome::Success"
            );
            if matches!(*path, "/v1/oob" | "/v1/dup" | "/v1/nan") {
                assert_eq!(
                    after.dependency_call_failures,
                    before.dependency_call_failures + 1,
                    "malformed 2xx path {path} must record DependencyOutcome::Failure"
                );
            }
        }
        assert_eq!(
            metrics.snapshot().dependency_success,
            1,
            "only the initial happy-path rerank should record DependencyOutcome::Success"
        );

        // 3. Oversized request body degrades without tripping circuit
        let tiny_req_policy = RerankerPolicy::new(Duration::from_secs(2), 1, 64 * 1024, Some(2))
            .unwrap()
            .with_max_request_bytes(16)
            .unwrap();
        let tiny_req_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/rerank"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            tiny_req_policy,
            Some(ca_path),
        )
        .unwrap();
        let tiny_wrapper = crate::FallbackReranker::new(
            tiny_req_client,
            crate::DefaultReranker,
            Arc::clone(&metrics),
        );
        let degraded_out = tiny_wrapper
            .rerank_with_context(&request, candidates.clone(), &ctx)
            .await
            .expect("oversized request degrades to RRF");
        assert_eq!(degraded_out[0].document.id, "doc-1");
        let degraded_before_cancel = metrics.snapshot().rerank_degraded;
        assert_eq!(degraded_before_cancel, (fault_paths.len() + 1) as u64);

        // 4. Caller cancellation mid-request propagates Cancelled and does NOT increment degraded
        let slow_policy = RerankerPolicy::new(Duration::from_secs(5), 1, 64 * 1024, Some(2))
            .expect("slow policy");
        let slow_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/slow"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            slow_policy,
            Some(ca_path),
        )
        .unwrap();
        let cancel_wrapper =
            crate::FallbackReranker::new(slow_client, crate::DefaultReranker, Arc::clone(&metrics));
        let cancel_token = CancellationToken::new();
        let trigger = cancel_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            trigger.cancel();
        });
        let cancel_ctx = ExecutionContext::new(cancel_token, None);
        let started = Instant::now();
        let cancel_err = cancel_wrapper
            .rerank_with_context(&request, candidates, &cancel_ctx)
            .await
            .expect_err("caller cancellation must propagate");
        assert_eq!(cancel_err, AginixError::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            metrics.snapshot().rerank_degraded,
            degraded_before_cancel,
            "caller cancellation must not increment rerank_degraded"
        );
    }

    #[tokio::test]
    async fn sleep_retry_backoff_fails_fast_when_exceeding_deadline_and_respects_cancellation() {
        let ctx = ExecutionContext::new(CancellationToken::new(), None);
        let tight_deadline = Instant::now() + Duration::from_millis(10);
        let started = Instant::now();
        let err = sleep_retry_backoff(0, tight_deadline, &ctx)
            .await
            .expect_err("backoff exceeding remaining deadline must fail fast");
        assert!(
            matches!(
                err,
                AginixError::AdapterFailure(ref adapter) if adapter.kind() == AdapterErrorKind::Timeout
            ),
            "expected adapter timeout, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(25),
            "must fail fast without sleeping through backoff"
        );

        // Pre-cancelled context returns Cancelled immediately
        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        let pre_ctx = ExecutionContext::new(pre_cancelled, None);
        let err = sleep_retry_backoff(0, Instant::now() + Duration::from_secs(5), &pre_ctx)
            .await
            .expect_err("pre-cancelled context must return Cancelled");
        assert_eq!(err, AginixError::Cancelled);

        // Cancellation during a longer retry sleep interrupts promptly
        let cancel_token = CancellationToken::new();
        let trigger = cancel_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            trigger.cancel();
        });
        let cancel_ctx = ExecutionContext::new(cancel_token, None);
        let started = Instant::now();
        let err = sleep_retry_backoff(20, Instant::now() + Duration::from_secs(10), &cancel_ctx)
            .await
            .expect_err("cancellation must interrupt retry sleep");
        assert_eq!(err, AginixError::Cancelled);
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "cancellation must interrupt retry sleep well before full >=525ms backoff"
        );
    }

    #[tokio::test]
    async fn reranker_client_retries_503_and_429_respects_deadline_and_cancels_during_backoff() {
        let canary = "canary-https-rerank-retry-24680";
        let server = LoopbackHttpsRerankServer::start(canary);
        let ca_path = server.ca_cert_path.to_str().unwrap();
        let request = SearchRequest::new("refund flow").with_limit(2);
        let candidates = vec![
            rerank_hit("doc-1", 0.9),
            rerank_hit("doc-2", 0.5),
            rerank_hit("doc-3", 0.2),
        ];
        let ctx = ExecutionContext::new(CancellationToken::new(), None);

        // 1. max_attempts > 1 retries 503 and succeeds on attempt 2
        let metrics_503 = Arc::new(OperationalMetrics::default());
        let retry_policy =
            RerankerPolicy::new(Duration::from_secs(3), 2, 64 * 1024, Some(2)).unwrap();
        let client_503 = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/flaky503/attempt2"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            retry_policy,
            Some(ca_path),
        )
        .unwrap()
        .with_operational_metrics(Arc::clone(&metrics_503));
        let reranked_503 = client_503
            .rerank_with_context(&request, candidates.clone(), &ctx)
            .await
            .expect("503 on attempt 1 must succeed on attempt 2");
        assert_eq!(reranked_503.len(), 2);
        assert_eq!(reranked_503[0].document.id, "doc-3");
        assert_eq!(reranked_503[1].document.id, "doc-2");
        let snap_503 = metrics_503.snapshot();
        assert_eq!(snap_503.dependency_call_failures, 1);
        assert_eq!(snap_503.dependency_success, 1);
        assert!(client_503.readiness());

        // 2. max_attempts > 1 retries 429 and succeeds on attempt 2
        let metrics_429 = Arc::new(OperationalMetrics::default());
        let client_429 = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/flaky429/attempt2"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            retry_policy,
            Some(ca_path),
        )
        .unwrap()
        .with_operational_metrics(Arc::clone(&metrics_429));
        let reranked_429 = client_429
            .rerank_with_context(&request, candidates.clone(), &ctx)
            .await
            .expect("429 on attempt 1 must succeed on attempt 2");
        assert_eq!(reranked_429.len(), 2);
        assert_eq!(reranked_429[0].document.id, "doc-3");
        assert_eq!(reranked_429[1].document.id, "doc-2");
        let snap_429 = metrics_429.snapshot();
        assert_eq!(snap_429.dependency_rate_limited, 1);
        assert_eq!(snap_429.dependency_success, 1);
        assert!(client_429.readiness());

        // 3. Backoff exceeding remaining deadline fails fast without exhausting max_attempts
        let metrics_deadline = Arc::new(OperationalMetrics::default());
        let tight_policy =
            RerankerPolicy::new(Duration::from_millis(220), 10, 64 * 1024, Some(2)).unwrap();
        let deadline_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/always503/deadline"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            tight_policy,
            Some(ca_path),
        )
        .unwrap()
        .with_operational_metrics(Arc::clone(&metrics_deadline));
        let started = Instant::now();
        let deadline_err = deadline_client
            .rerank_with_context(&request, candidates.clone(), &ctx)
            .await
            .expect_err("backoff exceeding remaining deadline must fail fast");
        assert!(
            matches!(
                deadline_err,
                AginixError::AdapterFailure(ref adapter) if adapter.kind() == AdapterErrorKind::Timeout
            ),
            "expected timeout when backoff exceeds deadline, got {deadline_err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "must fail fast once backoff exceeds remaining deadline"
        );
        let snap_deadline = metrics_deadline.snapshot();
        assert!(
            snap_deadline.dependency_call_failures >= 1
                && snap_deadline.dependency_call_failures < 10,
            "expected fast-fail before exhausting 10 attempts, got {} failures",
            snap_deadline.dependency_call_failures
        );
        assert_eq!(lock_reranker_circuit(&deadline_client.circuit).failures, 1);

        // 4. Cancellation interrupts retry backoff sleep cleanly without recording failure/degradation
        let metrics_cancel = Arc::new(OperationalMetrics::default());
        let many_retry_policy =
            RerankerPolicy::new(Duration::from_secs(10), 20, 64 * 1024, Some(2)).unwrap();
        let cancel_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/always503/cancel"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            many_retry_policy,
            Some(ca_path),
        )
        .unwrap()
        .with_operational_metrics(Arc::clone(&metrics_cancel));
        let cancel_token = CancellationToken::new();
        let trigger = cancel_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            trigger.cancel();
        });
        let cancel_ctx = ExecutionContext::new(cancel_token, None);
        let started = Instant::now();
        let cancel_err = cancel_client
            .rerank_with_context(&request, candidates, &cancel_ctx)
            .await
            .expect_err("cancellation must interrupt retry backoff");
        assert_eq!(cancel_err, AginixError::Cancelled);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancellation must abort retry loop promptly"
        );
        assert_eq!(
            lock_reranker_circuit(&cancel_client.circuit).failures,
            0,
            "caller cancellation during retry sleep must not penalize circuit state"
        );
        assert!(cancel_client.readiness());
        assert_eq!(metrics_cancel.snapshot().rerank_degraded, 0);
    }

    #[tokio::test]
    async fn reranker_client_top_n_boundaries_empty_candidates_401_and_circuit_open_fallback() {
        let canary = "canary-https-rerank-bounds-97531";
        let server = LoopbackHttpsRerankServer::start(canary);
        let ca_path = server.ca_cert_path.to_str().unwrap();
        let candidates = vec![
            rerank_hit("doc-1", 0.9),
            rerank_hit("doc-2", 0.7),
            rerank_hit("doc-3", 0.5),
            rerank_hit("doc-4", 0.2),
        ];
        let ctx = ExecutionContext::new(CancellationToken::new(), None);

        // 1. effective_top_n vs request.limit boundaries (wire top_n and truncated result length)
        let boundary_cases = [
            ("top_n < limit", Some(2), 4, 2, vec!["doc-4", "doc-3"]),
            ("top_n > limit", Some(10), 2, 2, vec!["doc-4", "doc-3"]),
            ("top_n: None", None, 3, 3, vec!["doc-4", "doc-3", "doc-2"]),
            ("limit == 0 with top_n", Some(3), 0, 1, vec!["doc-4"]),
            ("limit == 0 without top_n", None, 0, 1, vec!["doc-4"]),
        ];
        for (label, configured_top_n, request_limit, expected_top_n, expected_ids) in boundary_cases
        {
            let policy =
                RerankerPolicy::new(Duration::from_secs(3), 1, 64 * 1024, configured_top_n)
                    .unwrap();
            let client = ReqwestRerankerClient::new_production_with_ca_cert(
                server.url(&format!("/v1/rerank/expect_top_n/{expected_top_n}")),
                ["127.0.0.1"],
                "env:RERANK_KEY",
                "bge-reranker-v2-m3",
                StaticCreds(canary.into()),
                policy,
                Some(ca_path),
            )
            .unwrap();
            let req = SearchRequest::new("refund flow").with_limit(request_limit);
            let hits = client
                .rerank_with_context(&req, candidates.clone(), &ctx)
                .await
                .unwrap_or_else(|err| panic!("case '{label}' must succeed, got {err:?}"));
            let actual_ids: Vec<&str> = hits.iter().map(|h| h.document.id.as_str()).collect();
            assert_eq!(actual_ids, expected_ids, "case '{label}' result mismatch");
        }

        // 2. Empty candidates short-circuits cleanly without calling remote server
        let metrics_empty = Arc::new(OperationalMetrics::default());
        let empty_policy =
            RerankerPolicy::new(Duration::from_secs(2), 1, 64 * 1024, Some(2)).unwrap();
        let empty_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/error500"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            empty_policy,
            Some(ca_path),
        )
        .unwrap()
        .with_operational_metrics(Arc::clone(&metrics_empty));
        let req = SearchRequest::new("refund flow").with_limit(2);
        let empty_out = empty_client
            .rerank_with_context(&req, Vec::new(), &ctx)
            .await
            .expect("empty candidates must return empty without remote call");
        assert!(empty_out.is_empty());
        let empty_snap = metrics_empty.snapshot();
        assert_eq!(empty_snap.dependency_success, 0);
        assert_eq!(empty_snap.dependency_call_failures, 0);

        // 3. HTTP 401 is non-retryable and degrades cleanly via FallbackReranker
        let metrics_401 = Arc::new(OperationalMetrics::default());
        let auth_policy =
            RerankerPolicy::new(Duration::from_secs(2), 3, 64 * 1024, Some(2)).unwrap();
        let auth_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/rerank"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds("wrong-bearer-token".into()),
            auth_policy,
            Some(ca_path),
        )
        .unwrap()
        .with_operational_metrics(Arc::clone(&metrics_401));
        let auth_fallback = crate::FallbackReranker::new(
            auth_client,
            crate::DefaultReranker,
            Arc::clone(&metrics_401),
        );
        let degraded_401 = auth_fallback
            .rerank_with_context(&req, candidates.clone(), &ctx)
            .await
            .expect("HTTP 401 must degrade cleanly through FallbackReranker");
        assert_eq!(degraded_401.len(), 2);
        assert_eq!(degraded_401[0].document.id, "doc-1");
        assert_eq!(degraded_401[1].document.id, "doc-2");
        let snap_401 = metrics_401.snapshot();
        assert_eq!(snap_401.rerank_degraded, 1);
        assert_eq!(snap_401.dependency_call_failures, 1);
        assert_eq!(snap_401.dependency_success, 0);

        // 3b. Client-side 400 / 413 / 422 responses must NOT open the reranker circuit breaker.
        for status_code in [400u16, 413, 422] {
            let client_4xx_policy =
                RerankerPolicy::new(Duration::from_secs(2), 1, 64 * 1024, Some(2)).unwrap();
            let client_4xx = ReqwestRerankerClient::new_production_with_ca_cert(
                server.url(&format!("/v1/status/{status_code}")),
                ["127.0.0.1"],
                "env:RERANK_KEY",
                "bge-reranker-v2-m3",
                StaticCreds(canary.into()),
                client_4xx_policy,
                Some(ca_path),
            )
            .unwrap();
            for _ in 0..(CIRCUIT_FAILURE_THRESHOLD + 2) {
                let err = client_4xx
                    .rerank_with_context(&req, candidates.clone(), &ctx)
                    .await
                    .expect_err("client 4xx must return error");
                assert!(
                    matches!(
                        err,
                        AginixError::AdapterFailure(ref e)
                            if e.kind() == AdapterErrorKind::InvalidRequest
                    ),
                    "status {status_code} must map to InvalidRequest, got {err:?}"
                );
            }
            assert!(
                client_4xx.readiness(),
                "repeated HTTP {status_code} must NOT trip reranker circuit breaker"
            );
        }

        // 4. Circuit-open fast-fails through FallbackReranker without hitting slow endpoint
        let metrics_open = Arc::new(OperationalMetrics::default());
        let open_policy =
            RerankerPolicy::new(Duration::from_secs(5), 1, 64 * 1024, Some(2)).unwrap();
        let open_client = ReqwestRerankerClient::new_production_with_ca_cert(
            server.url("/v1/slow"),
            ["127.0.0.1"],
            "env:RERANK_KEY",
            "bge-reranker-v2-m3",
            StaticCreds(canary.into()),
            open_policy,
            Some(ca_path),
        )
        .unwrap()
        .with_operational_metrics(Arc::clone(&metrics_open));
        for _ in 0..CIRCUIT_FAILURE_THRESHOLD {
            open_client
                .try_acquire_circuit()
                .expect("acquire permit to trip circuit")
                .record_failure();
        }
        assert!(!open_client.readiness());
        let open_fallback = crate::FallbackReranker::new(
            open_client,
            crate::DefaultReranker,
            Arc::clone(&metrics_open),
        );
        let started = Instant::now();
        let degraded_open = open_fallback
            .rerank_with_context(&req, candidates, &ctx)
            .await
            .expect("open circuit must fast-fail and degrade via FallbackReranker");
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "open circuit must fast-fail without calling 2s /v1/slow"
        );
        assert_eq!(degraded_open.len(), 2);
        assert_eq!(degraded_open[0].document.id, "doc-1");
        assert_eq!(degraded_open[1].document.id, "doc-2");
        let snap_open = metrics_open.snapshot();
        assert_eq!(snap_open.dependency_circuit_open, 1);
        assert_eq!(snap_open.rerank_degraded, 1);
        assert_eq!(snap_open.dependency_success, 0);
    }

    #[tokio::test]
    async fn document_proxy_client_rejects_malformed_and_traversal_paths() {
        let client = ReqwestDocumentProxyClient::new_production_with_options(
            "https://gateway.internal:8443/v1/query",
            ["gateway.internal"],
            "env:SEARCH_KEY",
            Credentials,
            Duration::from_secs(2),
            64 * 1024,
            None,
            HttpPoolConfig::default(),
        )
        .expect("build document proxy client");

        for bad_path in [
            "/v1/documents-evil",
            "/v1/documents/.",
            "/v1/documents/..",
            "/v1/documents/./doc",
            "/v1/documents/../admin",
            "/v1/documents//doc",
            "/v1/documents/%2e%2e",
            "/v1/documents/%2f",
            "/v1/documents/a\\b",
            "/v1/documents/doc\n",
            "/v1/documents/doc?tenant_id=other",
            "/v1/documents/doc#frag",
            "/v1/query",
        ] {
            let err = client
                .forward(DocumentProxyRequest {
                    method: "GET".into(),
                    path: bad_path.into(),
                    query_params: Vec::new(),
                    content_type: None,
                    body: Vec::new(),
                })
                .await
                .expect_err(&format!("expected path {bad_path:?} to be rejected"));
            assert!(
                matches!(err, AginixError::InvalidRequest(_)),
                "expected InvalidRequest for {bad_path:?}, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn reqwest_openai_sender_streams_loopback_https_sse_and_cancels_cleanly() {
        let server = LoopbackHttpsRerankServer::start("stream-secret-token");
        let sender = ReqwestOpenAiHttpSender::new_production_with_ca_cert(
            ["127.0.0.1"],
            Some(server.ca_cert_path.to_str().unwrap()),
        )
        .expect("build stream sender");
        let request = OpenAiHttpRequest {
            method: "POST".into(),
            url: format!("https://127.0.0.1:{}/v1/chat/completions", server.port),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Accept".into(), "text/event-stream".into()),
                ("Authorization".into(), "Bearer stream-secret-token".into()),
            ],
            body: r#"{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"include_usage":true}}"#.into(),
            timeout: Duration::from_secs(5),
            max_response_chars: 4096,
        };
        let exec = ExecutionContext::new(
            CancellationToken::new(),
            Some(Instant::now() + Duration::from_secs(5)),
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        sender
            .send_stream(&request, &exec, tx)
            .await
            .expect("loopback HTTPS SSE stream succeeds");
        let mut chunks = Vec::new();
        while let Some(item) = rx.recv().await {
            chunks.push(item.expect("chunk ok"));
        }
        assert_eq!(
            chunks,
            vec![
                StreamSynthesisChunk::Delta("退款".into()),
                StreamSynthesisChunk::Delta(" [1]".into()),
                StreamSynthesisChunk::Usage(crate::ResourceCharge::new(1, 15, 6)),
            ]
        );

        // Cancellation mid-stream aborts promptly without tripping the circuit breaker.
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let slow_request = OpenAiHttpRequest {
            url: format!("https://127.0.0.1:{}/v1/chat/completions/slow", server.port),
            ..request
        };
        let slow_exec =
            ExecutionContext::new(cancel, Some(Instant::now() + Duration::from_secs(5)));
        let (tx2, mut rx2) = tokio::sync::mpsc::channel::<Result<StreamSynthesisChunk>>(16);
        let cancel_task = tokio::spawn(async move {
            let first = rx2.recv().await.expect("first delta").expect("ok");
            assert_eq!(first, StreamSynthesisChunk::Delta("first ".into()));
            cancel_trigger.cancel();
        });
        let err = sender
            .send_stream(&slow_request, &slow_exec, tx2)
            .await
            .expect_err("cancelled stream must return Cancelled");
        cancel_task.await.unwrap();
        assert_eq!(err, AginixError::Cancelled);
        assert!(
            sender.readiness().await,
            "client cancel must not open circuit"
        );
    }

    #[tokio::test]
    async fn reqwest_openai_sender_records_circuit_failures_only_for_retryable_sse_error_frames() {
        let server = LoopbackHttpsRerankServer::start("stream-secret-token");
        let sender = ReqwestOpenAiHttpSender::new_production_with_ca_cert(
            ["127.0.0.1"],
            Some(server.ca_cert_path.to_str().unwrap()),
        )
        .expect("build stream sender");
        let make_request = |path: &str| OpenAiHttpRequest {
            method: "POST".into(),
            url: format!("https://127.0.0.1:{}{path}", server.port),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Accept".into(), "text/event-stream".into()),
                ("Authorization".into(), "Bearer stream-secret-token".into()),
            ],
            body:
                r#"{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}"#
                    .into(),
            timeout: Duration::from_secs(5),
            max_response_chars: 4096,
        };
        let make_exec = || {
            ExecutionContext::new(
                CancellationToken::new(),
                Some(Instant::now() + Duration::from_secs(5)),
            )
        };

        // Non-retryable HTTP 200 SSE invalid_request_error must not increment circuit failures.
        let invalid_req = make_request("/v1/chat/completions/sse-invalid-request");
        for _ in 0..(CIRCUIT_FAILURE_THRESHOLD + 1) {
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            let err = sender
                .send_stream(&invalid_req, &make_exec(), tx)
                .await
                .expect_err("invalid_request_error SSE frame must fail");
            assert!(
                matches!(&err, AginixError::AdapterFailure(a) if a.kind() == AdapterErrorKind::InvalidRequest),
                "expected InvalidRequest, got {err:?}"
            );
        }
        assert_eq!(lock_circuit(&sender.circuit).failures, 0);
        assert!(
            sender.readiness().await,
            "non-retryable SSE errors must not open circuit"
        );

        // Retryable HTTP 200 SSE frames (via parser.feed and parser.finish) increment failures and open the circuit at threshold.
        let rate_limit_req = make_request("/v1/chat/completions/sse-rate-limit");
        let trailing_server_err_req =
            make_request("/v1/chat/completions/sse-server-error-trailing");
        for attempt in 0..CIRCUIT_FAILURE_THRESHOLD {
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            let (req, expected_kind) = if attempt + 1 == CIRCUIT_FAILURE_THRESHOLD {
                (&trailing_server_err_req, AdapterErrorKind::Server)
            } else {
                (&rate_limit_req, AdapterErrorKind::RateLimited)
            };
            let err = sender
                .send_stream(req, &make_exec(), tx)
                .await
                .expect_err("retryable SSE error frame must fail");
            assert!(
                matches!(&err, AginixError::AdapterFailure(a) if a.kind() == expected_kind),
                "expected {expected_kind:?}, got {err:?}"
            );
            assert_eq!(lock_circuit(&sender.circuit).failures, attempt + 1);
        }

        assert!(
            !sender.readiness().await,
            "retryable SSE errors reaching threshold must open circuit"
        );
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let open_err = sender
            .send_stream(&rate_limit_req, &make_exec(), tx)
            .await
            .expect_err("open circuit must reject subsequent stream requests");
        assert!(
            matches!(
                &open_err,
                AginixError::AdapterFailure(a)
                    if a.kind() == AdapterErrorKind::Server
                        && a.message().contains("circuit is open")
            ),
            "expected circuit-open error, got {open_err:?}"
        );
    }

    #[test]
    fn filter_public_resolved_addrs_blocks_private_metadata_and_mixed_dns_rebinding() {
        let public_v4: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let public_v6: SocketAddr = "[2606:2800:220:1:248:1893:25c8:1946]:443".parse().unwrap();
        assert_eq!(
            filter_public_resolved_addrs([public_v4, public_v6]).unwrap(),
            vec![public_v4, public_v6]
        );

        assert!(filter_public_resolved_addrs([]).is_err());

        for blocked in [
            "127.0.0.1:443",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "169.254.169.254:443",
            "10.0.0.5:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "100.64.0.1:443",
            "0.0.0.0:443",
            "[fc00::1]:443",
            "[fe80::1]:443",
            "[fec0::1]:443",
            "[64:ff9b::127.0.0.1]:443",
            "[::127.0.0.1]:443",
        ] {
            let addr: SocketAddr = blocked.parse().unwrap();
            assert!(
                filter_public_resolved_addrs([addr]).is_err(),
                "expected resolved IP {blocked} to be rejected"
            );
            // Mixed public + private DNS responses must fail closed.
            assert!(
                filter_public_resolved_addrs([public_v4, addr]).is_err(),
                "expected mixed DNS response containing {blocked} to fail closed"
            );
        }

        assert!(ReqwestOpenAiHttpSender::new_production_public_only(["127.0.0.1"]).is_err());
        assert!(ReqwestOpenAiHttpSender::new_production_public_only(["169.254.169.254"]).is_err());
        assert!(ReqwestOpenAiHttpSender::new_production_public_only(["api.openai.com"]).is_ok());
    }

    #[tokio::test]
    async fn public_only_sender_records_circuit_failures_and_honors_stream_cancellation() {
        let metrics = Arc::new(OperationalMetrics::default());
        let sender =
            ReqwestOpenAiHttpSender::new_production_public_only(["nonexistent.invalid.example"])
                .unwrap()
                .with_operational_metrics(Arc::clone(&metrics));

        let req = OpenAiHttpRequest {
            method: "POST".into(),
            url: "https://nonexistent.invalid.example/v1/chat/completions".into(),
            headers: vec![],
            body: "{}".into(),
            timeout: Duration::from_millis(50),
            max_response_chars: 1024,
        };
        for attempt in 0..CIRCUIT_FAILURE_THRESHOLD {
            let err = sender
                .send(&req)
                .await
                .expect_err("unresolvable dynamic provider host must fail");
            assert!(
                matches!(err, AginixError::AdapterFailure(_)),
                "expected AdapterFailure, got {err:?}"
            );
            assert_eq!(lock_circuit(&sender.circuit).failures, attempt + 1);
        }
        assert!(
            !sender.readiness().await,
            "repeated dynamic provider DNS failures must open circuit breaker"
        );

        // Stream path must honor immediate cancellation before touching DNS/circuit.
        let cancel_sender =
            ReqwestOpenAiHttpSender::new_production_public_only(["api.openai.com"]).unwrap();
        let cancel_token = CancellationToken::new();
        cancel_token.cancel();
        let exec = ExecutionContext::new(cancel_token, None);
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let stream_req = OpenAiHttpRequest {
            method: "POST".into(),
            url: "https://api.openai.com/v1/chat/completions".into(),
            headers: vec![],
            body: "{}".into(),
            timeout: Duration::from_secs(5),
            max_response_chars: 1024,
        };
        let stream_err = cancel_sender
            .send_stream(&stream_req, &exec, tx)
            .await
            .expect_err("pre-cancelled stream must fail immediately");
        assert!(matches!(stream_err, AginixError::Cancelled));
    }
}
