use std::fmt;

use crate::{
    AginixError, DeliverySearchRequest, DeliveryService, IdentityProvider, PublicError,
    PublicErrorCode, PublicSearchResponse, QuotaLimiter, Readiness, Result,
};

/// Protocol metadata supplied by an HTTP or RPC adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProtocol {
    /// HTTP/1.1, HTTP/2 or HTTP/3 request.
    Http,
    /// RPC request whose wire encoding is owned by the host application.
    Rpc,
}

/// HTTP-like method used by the framework-independent endpoint contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointMethod {
    /// Read-only health or readiness probe.
    Get,
    /// Bounded search request.
    Post,
}

/// Transport security facts asserted by the trusted HTTP/RPC adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportSecurityContext {
    /// Negotiated scheme, for example `https` or `h2`.
    pub scheme: String,
    /// Authority or RPC service name selected by the adapter.
    pub authority: String,
    /// Whether the adapter completed an approved mTLS peer verification.
    pub mtls_peer_authenticated: bool,
    /// Stable peer identity asserted only by the trusted TLS or proxy adapter after mTLS
    /// verification. It must not be copied from a client-controlled HTTP header.
    pub mtls_peer_identity: Option<String>,
}

/// Transport security policy that can be enforced before Delivery invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportSecurityPolicy {
    /// Require an encrypted transport scheme.
    pub require_tls: bool,
    /// Require an authenticated client certificate.
    pub require_mtls: bool,
    /// Exact authorities accepted by this endpoint. Wildcards are not accepted.
    pub allowed_authorities: Vec<String>,
}

/// Access policy for the Prometheus metrics endpoint.
///
/// Exposed directly on the primary HTTP port without mandatory mTLS or authentication; public
/// internet deployments should isolate `/metrics` at the reverse proxy or network layer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricsAccessPolicy {
    /// Whether `GET /metrics` is served by this endpoint.
    pub enabled: bool,
}

impl MetricsAccessPolicy {
    /// Validates metrics access configuration.
    pub fn validate(&self) -> Result<()> {
        Ok(())
    }
}

impl Default for TransportSecurityPolicy {
    fn default() -> Self {
        Self {
            require_tls: true,
            require_mtls: false,
            allowed_authorities: Vec::new(),
        }
    }
}

impl TransportSecurityPolicy {
    /// Validates configuration before a host binds a listener.
    pub fn validate(&self) -> Result<()> {
        if self.allowed_authorities.is_empty()
            || self.allowed_authorities.iter().any(|authority| {
                authority.trim().is_empty()
                    || authority.contains('*')
                    || authority.bytes().any(|byte| byte.is_ascii_whitespace())
            })
        {
            return Err(AginixError::InvalidRequest(
                "transport authority allowlist must contain exact non-empty values".into(),
            ));
        }
        Ok(())
    }

    /// Checks transport facts before any credential or request payload is processed.
    pub fn check(&self, context: &TransportSecurityContext) -> Result<()> {
        self.validate()?;
        if self.require_tls && !matches!(context.scheme.as_str(), "https" | "h2" | "h3") {
            return Err(AginixError::Unauthorized);
        }
        if self.require_mtls && !context.mtls_peer_authenticated {
            return Err(AginixError::Unauthorized);
        }
        if !self
            .allowed_authorities
            .iter()
            .any(|authority| authority == &context.authority)
        {
            return Err(AginixError::Unauthorized);
        }
        Ok(())
    }
}

/// Parsed request passed from an HTTP/RPC adapter to the endpoint contract.
#[derive(Debug)]
pub struct EndpointRequest {
    /// Underlying wire protocol.
    pub protocol: TransportProtocol,
    /// Parsed method.
    pub method: EndpointMethod,
    /// Normalized route path or RPC method name.
    pub path: String,
    /// Security facts supplied by the trusted transport adapter.
    pub security: TransportSecurityContext,
    /// Parsed request body. HTTP/RPC decoding remains outside this crate.
    pub body: EndpointBody,
}

/// Parsed endpoint body.
#[derive(Debug)]
pub enum EndpointBody {
    /// No body, used by health and readiness probes.
    Empty,
    /// Parsed bounded search body.
    Search(Box<DeliverySearchRequest>),
}

/// Safe response body produced by the endpoint contract.
#[derive(Debug)]
pub enum EndpointResponseBody {
    /// Empty liveness response.
    Empty,
    /// Readiness state for operational probes.
    Readiness(Readiness),
    /// Prometheus text exposition payload containing fixed-cardinality process metrics.
    Metrics(String),
    /// Public search response after governance projection.
    Search(PublicSearchResponse),
    /// Stable error projection without internal messages.
    Error(PublicError),
}

/// Framework-independent response envelope.
#[derive(Debug)]
pub struct EndpointResponse {
    /// HTTP-compatible status code for HTTP adapters and default RPC mapping.
    pub status: u16,
    /// Safe response body.
    pub body: EndpointResponseBody,
}

/// Routes parsed HTTP/RPC requests into [`DeliveryService`].
pub struct DeliveryEndpoint<I, Q> {
    service: DeliveryService<I, Q>,
    security: Option<TransportSecurityPolicy>,
    metrics_access: MetricsAccessPolicy,
}

impl<I, Q> fmt::Debug for DeliveryEndpoint<I, Q>
where
    I: fmt::Debug,
    Q: fmt::Debug,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveryEndpoint")
            .field("service", &self.service)
            .field("security", &self.security)
            .field("metrics_access", &self.metrics_access)
            .finish()
    }
}

impl<I, Q> DeliveryEndpoint<I, Q>
where
    I: IdentityProvider,
    Q: QuotaLimiter,
{
    pub(crate) fn check_transport_security(
        &self,
        context: &TransportSecurityContext,
    ) -> Result<()> {
        match &self.security {
            Some(policy) => policy.check(context),
            None => Ok(()),
        }
    }

    /// Creates an endpoint after validating optional transport policy.
    pub fn new(
        service: DeliveryService<I, Q>,
        security: Option<TransportSecurityPolicy>,
    ) -> Result<Self> {
        if let Some(policy) = &security {
            policy.validate()?;
        }
        Ok(Self {
            service,
            security,
            metrics_access: MetricsAccessPolicy { enabled: true },
        })
    }

    /// Enables or disables the Prometheus metrics endpoint.
    pub fn with_metrics_access(mut self, policy: MetricsAccessPolicy) -> Result<Self> {
        policy.validate()?;
        self.metrics_access = policy;
        Ok(self)
    }

    /// Routes one already decoded request without parsing or serializing a wire format.
    ///
    /// Operational endpoints (`/healthz`, `/readyz`, `/metrics`) bypass reverse-proxy transport
    /// security checks so local/K8s/LB probes and Prometheus scrapers work directly over HTTP.
    pub async fn handle(&self, request: EndpointRequest) -> EndpointResponse {
        match (request.method, request.path.as_str(), request.body) {
            (EndpointMethod::Get, "/healthz", EndpointBody::Empty) => EndpointResponse {
                status: 200,
                body: EndpointResponseBody::Empty,
            },
            (EndpointMethod::Get, "/readyz", EndpointBody::Empty) => {
                let readiness = self.service.readiness().await;
                EndpointResponse {
                    status: readiness.http_status(),
                    body: EndpointResponseBody::Readiness(readiness),
                }
            }
            (EndpointMethod::Get, "/metrics", EndpointBody::Empty) => {
                if !self.metrics_access.enabled {
                    return EndpointResponse {
                        status: 404,
                        body: EndpointResponseBody::Error(PublicError {
                            code: PublicErrorCode::InvalidRequest,
                            retryable: false,
                        }),
                    };
                }
                EndpointResponse {
                    status: 200,
                    body: EndpointResponseBody::Metrics(
                        self.service.operational_metrics().prometheus_text(),
                    ),
                }
            }
            (EndpointMethod::Post, "/v1/search", EndpointBody::Search(search_request)) => {
                if let Err(error) = self.check_transport_security(&request.security) {
                    return Self::error_response(error);
                }
                match self.service.handle(*search_request).await {
                    Ok(response) => EndpointResponse {
                        status: response.http_status(),
                        body: EndpointResponseBody::Search(response),
                    },
                    Err(error) => Self::error_response(error),
                }
            }
            (EndpointMethod::Get, "/v1/search", _) => Self::error_response(
                AginixError::InvalidRequest("search endpoint requires POST".into()),
            ),
            _ => Self::error_response(AginixError::InvalidRequest(
                "endpoint route or method is not supported".into(),
            )),
        }
    }

    /// Returns the configured transport policy.
    pub fn security_policy(&self) -> Option<&TransportSecurityPolicy> {
        self.security.as_ref()
    }

    /// Returns the metrics endpoint access policy.
    pub fn metrics_access_policy(&self) -> &MetricsAccessPolicy {
        &self.metrics_access
    }

    /// Returns the endpoint's Delivery service for host-owned lifecycle wiring.
    pub fn service(&self) -> &DeliveryService<I, Q> {
        &self.service
    }

    fn error_response(error: AginixError) -> EndpointResponse {
        let public_error = error.public_error();
        EndpointResponse {
            status: match public_error.code {
                PublicErrorCode::InvalidRequest | PublicErrorCode::InvalidToolCall => 400,
                PublicErrorCode::Unauthorized => 403,
                PublicErrorCode::Cancelled => 499,
                PublicErrorCode::Timeout => 504,
                PublicErrorCode::BudgetExceeded => 429,
                PublicErrorCode::DependencyFailure => 503,
                PublicErrorCode::InternalFailure => 500,
            },
            body: EndpointResponseBody::Error(public_error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    use crate::{
        AuthenticatedIdentity, Budget, DataGovernancePolicy, Document, HitProvenance,
        InMemoryQuota, Readiness, SearchHit,
    };

    struct TestIdentity;

    impl IdentityProvider for TestIdentity {
        fn authenticate<'a>(
            &'a self,
            _request: &'a crate::AuthenticationRequest<'a>,
        ) -> crate::BoxFuture<'a, Result<AuthenticatedIdentity>> {
            Box::pin(async {
                AuthenticatedIdentity::new(
                    "subject-1",
                    "tenant-a",
                    vec!["search:read".into()],
                    vec!["documents".into()],
                    "test-issuer",
                    "policy-v1",
                )
            })
        }
    }

    #[derive(Debug)]
    struct ScopedTestRetriever {
        document: Document,
    }

    impl crate::AsyncRetriever for ScopedTestRetriever {
        fn capabilities(&self) -> crate::RetrievalCapabilities {
            crate::RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 256,
                max_response_bytes: 1024 * 1024,
            }
        }

        fn search<'a>(
            &'a self,
            _request: &'a crate::SearchRequest,
            _token: &'a crate::CancellationToken,
        ) -> crate::BoxFuture<'a, Result<Vec<SearchHit>>> {
            Box::pin(async { Err(AginixError::Unauthorized) })
        }

        fn search_page<'a>(
            &'a self,
            request: &'a crate::SearchRequest,
            scope: &'a crate::AccessScope,
            _context: &'a crate::ExecutionContext,
            page_size: usize,
        ) -> crate::BoxFuture<'a, Result<crate::RetrievalPage>> {
            Box::pin(async move {
                if scope.tenant_id() != "tenant-a"
                    || !scope.permits("documents")
                    || page_size == 0
                    || page_size > self.capabilities().max_page_items
                {
                    return Err(AginixError::Unauthorized);
                }
                Ok(crate::RetrievalPage {
                    hits: vec![SearchHit {
                        document: self.document.clone(),
                        score: 1.0,
                        matched_query: request.query.clone(),
                        provenance: HitProvenance {
                            backend: "test-search".into(),
                            index_version: Some("test-v1".into()),
                            matched_queries: vec![request.query.clone()],
                        },
                    }],
                    next_page_token: None,
                    backend: "test-search".into(),
                    index_version: Some("test-v1".into()),
                    response_bytes: self.document.content.len(),
                })
            })
        }
    }

    fn endpoint(
        security: Option<TransportSecurityPolicy>,
    ) -> DeliveryEndpoint<TestIdentity, InMemoryQuota> {
        let runtime = crate::AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever {
                document: Document::new("doc", "Rust", "safe"),
            },
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime builds");
        let service = DeliveryService::new(
            runtime,
            TestIdentity,
            InMemoryQuota::default(),
            crate::DeliveryServicePolicy::default(),
        )
        .expect("service builds");
        DeliveryEndpoint::new(service, security).expect("endpoint builds")
    }

    fn strict_security() -> TransportSecurityPolicy {
        TransportSecurityPolicy {
            allowed_authorities: vec!["search.example.internal".into()],
            ..TransportSecurityPolicy::default()
        }
    }

    #[test]
    fn transport_policy_requires_encryption_and_exact_authority() {
        let policy = TransportSecurityPolicy {
            require_tls: true,
            require_mtls: true,
            allowed_authorities: vec!["search.example.internal".into()],
        };
        assert!(policy
            .check(&TransportSecurityContext {
                scheme: "http".into(),
                authority: "search.example.internal".into(),
                mtls_peer_authenticated: true,
                mtls_peer_identity: None,
            })
            .is_err());
        assert!(policy
            .check(&TransportSecurityContext {
                scheme: "https".into(),
                authority: "other.example.internal".into(),
                mtls_peer_authenticated: true,
                mtls_peer_identity: None,
            })
            .is_err());
        assert!(policy
            .check(&TransportSecurityContext {
                scheme: "https".into(),
                authority: "search.example.internal".into(),
                mtls_peer_authenticated: true,
                mtls_peer_identity: None,
            })
            .is_ok());
    }

    #[test]
    fn transport_policy_rejects_wildcard_authorities() {
        assert!(TransportSecurityPolicy {
            allowed_authorities: vec!["*.example.internal".into()],
            ..TransportSecurityPolicy::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn transport_policy_requires_an_authority_allowlist() {
        assert!(TransportSecurityPolicy::default().validate().is_err());
    }

    #[tokio::test]
    async fn endpoint_routes_health_readiness_and_search_without_wire_parsing() {
        let endpoint = endpoint(Some(strict_security()));
        let security = TransportSecurityContext {
            scheme: "https".into(),
            authority: "search.example.internal".into(),
            mtls_peer_authenticated: false,
            mtls_peer_identity: None,
        };
        let health = endpoint
            .handle(EndpointRequest {
                protocol: TransportProtocol::Http,
                method: EndpointMethod::Get,
                path: "/healthz".into(),
                security: security.clone(),
                body: EndpointBody::Empty,
            })
            .await;
        assert_eq!(health.status, 200);
        assert!(matches!(health.body, EndpointResponseBody::Empty));

        let ready = endpoint
            .handle(EndpointRequest {
                protocol: TransportProtocol::Rpc,
                method: EndpointMethod::Get,
                path: "/readyz".into(),
                security: security.clone(),
                body: EndpointBody::Empty,
            })
            .await;
        assert_eq!(ready.status, 200);
        assert!(matches!(
            ready.body,
            EndpointResponseBody::Readiness(Readiness::Ready)
        ));

        let search = endpoint
            .handle(EndpointRequest {
                protocol: TransportProtocol::Http,
                method: EndpointMethod::Post,
                path: "/v1/search".into(),
                security,
                body: EndpointBody::Search(Box::new(crate::DeliverySearchRequest {
                    request_id: "request-endpoint".into(),
                    trace_id: "trace-endpoint".into(),
                    credential: "opaque-credential".into(),
                    query: "rust".into(),
                    limit: 1,
                    answer_mode: None,
                    data_scopes: None,
                    space_id: None,
                    folder_path_prefix: None,
                    budget: Budget::default(),
                    deadline: Instant::now() + Duration::from_secs(5),
                    body_bytes: 64,
                    quota_cost: 1,
                    cancellation: crate::CancellationToken::new(),
                })),
            })
            .await;
        assert_eq!(search.status, 200);
        assert!(matches!(search.body, EndpointResponseBody::Search(_)));
    }

    #[tokio::test]
    async fn probes_and_metrics_bypass_transport_security_and_metrics_require_no_mtls() {
        let direct_http = TransportSecurityContext {
            scheme: "http".into(),
            authority: "127.0.0.1:8080".into(),
            mtls_peer_authenticated: false,
            mtls_peer_identity: None,
        };
        let ep = endpoint(Some(strict_security()));
        for path in ["/healthz", "/readyz", "/metrics"] {
            let response = ep
                .handle(EndpointRequest {
                    protocol: TransportProtocol::Http,
                    method: EndpointMethod::Get,
                    path: path.into(),
                    security: direct_http.clone(),
                    body: EndpointBody::Empty,
                })
                .await;
            assert_eq!(response.status, 200, "{path} must bypass transport checks");
        }

        let disabled = endpoint(None)
            .with_metrics_access(MetricsAccessPolicy { enabled: false })
            .expect("valid")
            .handle(EndpointRequest {
                protocol: TransportProtocol::Http,
                method: EndpointMethod::Get,
                path: "/metrics".into(),
                security: direct_http,
                body: EndpointBody::Empty,
            })
            .await;
        assert_eq!(disabled.status, 404);
    }

    #[tokio::test]
    async fn endpoint_rejects_insecure_search_when_policy_configured_and_allows_direct_when_omitted(
    ) {
        let search_body = EndpointBody::Search(Box::new(crate::DeliverySearchRequest {
            request_id: "request-sec".into(),
            trace_id: "trace-sec".into(),
            credential: "opaque-credential".into(),
            query: "rust".into(),
            limit: 1,
            answer_mode: None,
            data_scopes: None,
            space_id: None,
            folder_path_prefix: None,
            budget: Budget::default(),
            deadline: Instant::now() + Duration::from_secs(5),
            body_bytes: 64,
            quota_cost: 1,
            cancellation: crate::CancellationToken::new(),
        }));
        let direct_http = TransportSecurityContext {
            scheme: "http".into(),
            authority: "127.0.0.1:8080".into(),
            mtls_peer_authenticated: false,
            mtls_peer_identity: None,
        };

        let strict_resp = endpoint(Some(strict_security()))
            .handle(EndpointRequest {
                protocol: TransportProtocol::Http,
                method: EndpointMethod::Post,
                path: "/v1/search".into(),
                security: direct_http.clone(),
                body: search_body,
            })
            .await;
        assert_eq!(strict_resp.status, 403);

        let direct_resp = endpoint(None)
            .handle(EndpointRequest {
                protocol: TransportProtocol::Http,
                method: EndpointMethod::Post,
                path: "/v1/search".into(),
                security: direct_http,
                body: EndpointBody::Search(Box::new(crate::DeliverySearchRequest {
                    request_id: "request-direct".into(),
                    trace_id: "trace-direct".into(),
                    credential: "opaque-credential".into(),
                    query: "rust".into(),
                    limit: 1,
                    answer_mode: None,
                    data_scopes: None,
                    space_id: None,
                    folder_path_prefix: None,
                    budget: Budget::default(),
                    deadline: Instant::now() + Duration::from_secs(5),
                    body_bytes: 64,
                    quota_cost: 1,
                    cancellation: crate::CancellationToken::new(),
                })),
            })
            .await;
        assert_eq!(direct_resp.status, 200);
    }
}
