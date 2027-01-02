use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    async_runtime::StreamSynthesisOutcome,
    observability::{
        current_trace_context, generate_w3c_span_id, now_unix_us, redact_subject_identifier,
        redact_tenant_identifier, with_active_trace_context, ActiveTraceContext, SpanAttrValue,
        SpanSink, TraceSpanRecord,
    },
    AdapterError, AdapterErrorKind, AginixError, AsyncAgentRuntime, BoxFuture, Budget,
    CancellationToken, Citation, DataGovernancePolicy, GroundingStatus, OperationalMetrics,
    PublicError, PublicErrorCode, RequestOutcome, ResourceCharge, ResourceLedger, ResourceUsage,
    Result, SearchHit, SearchRequest, SearchResponse, SearchStatus, StopReason, TokioAsyncExecutor,
    TraceContext, VerifiedPolicyContext,
};

/// Input passed from a Delivery adapter to the trusted identity boundary.
///
/// The credential is borrowed for the duration of authentication and is intentionally redacted
/// from `Debug`. Core does not retain bearer tokens or authorization headers.
pub struct AuthenticationRequest<'a> {
    /// Delivery-issued request identifier.
    pub request_id: &'a str,
    /// Delivery-issued trace identifier.
    pub trace_id: &'a str,
    /// Opaque credential presented by the caller.
    pub credential: &'a str,
}

impl fmt::Debug for AuthenticationRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticationRequest")
            .field("request_id", &self.request_id)
            .field("trace_id", &self.trace_id)
            .field("credential", &"<redacted>")
            .finish()
    }
}

impl<'a> AuthenticationRequest<'a> {
    /// Builds an authentication request after validating the externally supplied IDs.
    pub fn new(request_id: &'a str, trace_id: &'a str, credential: &'a str) -> Result<Self> {
        let context = TraceContext::new(request_id, trace_id)?;
        validate_trace_context(&context)?;
        if credential.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        Ok(Self {
            request_id,
            trace_id,
            credential,
        })
    }
}

/// Claims returned by a trusted identity provider after authentication and authorization.
///
/// This is not a Core authorization capability. The Delivery boundary must obtain these claims
/// from the provider, validate the credential and requested operation, then call
/// [`authenticate`] so Core alone signs the opaque `VerifiedPolicyContext`. Callers must not copy
/// request fields into this type or treat its public constructor as authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedIdentity {
    subject_id: String,
    tenant_id: String,
    permissions: Vec<String>,
    data_scopes: Vec<String>,
    available_tenants: Vec<String>,
    authentication_source: String,
    policy_version: String,
}

impl AuthenticatedIdentity {
    /// Creates provider output after the provider has independently verified the credential.
    pub fn new(
        subject_id: impl Into<String>,
        tenant_id: impl Into<String>,
        permissions: Vec<String>,
        data_scopes: Vec<String>,
        authentication_source: impl Into<String>,
        policy_version: impl Into<String>,
    ) -> Result<Self> {
        let tenant_id = tenant_id.into();
        let identity = Self {
            subject_id: subject_id.into(),
            available_tenants: vec![tenant_id.clone()],
            tenant_id,
            permissions,
            data_scopes,
            authentication_source: authentication_source.into(),
            policy_version: policy_version.into(),
        };
        if identity.subject_id.is_empty()
            || identity.tenant_id.is_empty()
            || identity.authentication_source.is_empty()
            || identity.policy_version.is_empty()
            || identity.permissions.iter().any(String::is_empty)
            || identity.data_scopes.iter().any(String::is_empty)
        {
            return Err(AginixError::Unauthorized);
        }
        Ok(identity)
    }

    /// Sets the list of tenant identifiers this authenticated user may explicitly switch between.
    ///
    /// Rejects empty entries, deduplicates while preserving order, and ensures the active
    /// `tenant_id` is always included.
    pub fn with_available_tenants(mut self, tenants: Vec<String>) -> Result<Self> {
        if tenants.iter().any(|t| t.trim().is_empty()) {
            return Err(AginixError::Unauthorized);
        }
        let mut deduped = Vec::with_capacity(tenants.len().max(1));
        for tenant in tenants {
            if !deduped.contains(&tenant) {
                deduped.push(tenant);
            }
        }
        if !deduped.contains(&self.tenant_id) {
            deduped.insert(0, self.tenant_id.clone());
        }
        self.available_tenants = deduped;
        Ok(self)
    }

    /// Returns the stable authenticated subject identifier.
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Returns the tenant selected by the trusted identity provider.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Returns the permissions selected by the trusted identity provider.
    pub fn permissions(&self) -> &[String] {
        &self.permissions
    }

    /// Returns the data scopes selected by the trusted identity provider.
    pub fn data_scopes(&self) -> &[String] {
        &self.data_scopes
    }

    /// Returns the list of tenant identifiers available to this authenticated user.
    pub fn available_tenants(&self) -> &[String] {
        &self.available_tenants
    }

    /// Returns the authentication source label.
    pub fn authentication_source(&self) -> &str {
        &self.authentication_source
    }

    /// Returns the policy version used for this identity snapshot.
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }

    fn into_verified_context(self) -> VerifiedPolicyContext {
        VerifiedPolicyContext::from_principal(crate::VerifiedPrincipal::new(
            self.subject_id,
            self.tenant_id,
            self.permissions,
            self.data_scopes,
            self.authentication_source,
            self.policy_version,
        ))
    }
}

/// Trusted identity and policy provider boundary.
///
/// Implementations must authenticate the borrowed credential and authorize the requested
/// operation. The core deliberately does not expose a public constructor for
/// `VerifiedPolicyContext`; [`authenticate`] is the controlled issuer path.
pub trait IdentityProvider: Send + Sync {
    /// Authenticates one externally received request.
    fn authenticate<'a>(
        &'a self,
        request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, Result<AuthenticatedIdentity>>;

    /// Authenticates one externally received request and returns its optional session expiry.
    fn authenticate_with_expiry<'a>(
        &'a self,
        request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, Result<(AuthenticatedIdentity, Option<SystemTime>)>> {
        Box::pin(async move {
            let identity = self.authenticate(request).await?;
            Ok((identity, None))
        })
    }

    /// Reports whether this provider can currently issue verified contexts.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

/// Read-only point-in-time quota snapshot for one verified tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaSnapshot {
    /// Tenant identifier bound to this snapshot.
    pub tenant_id: String,
    /// Configured fixed rate-limit window duration in seconds.
    pub window_secs: u64,
    /// Remaining seconds in the current window (`0` when no active window is open).
    pub window_remaining_secs: u64,
    /// Maximum requests allowed per fixed window.
    pub max_requests: usize,
    /// Requests consumed in the current fixed window.
    pub current_requests: usize,
    /// Maximum concurrently active leases allowed for this tenant.
    pub max_active: usize,
    /// Currently active unexpired leases for this tenant.
    pub active_leases: usize,
}

/// Per-component readiness flags returned by `GET /v1/admin/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminReadinessChecks {
    /// Delivery lifecycle is running and not draining.
    pub lifecycle: bool,
    /// Identity provider is ready.
    pub identity: bool,
    /// Quota backend is ready.
    pub quota: bool,
    /// Retrieval/model runtime is ready.
    pub runtime: bool,
    /// OAuth handler dependencies are ready.
    pub oauth: bool,
    /// Audit sink is ready (or not configured).
    pub audit: bool,
}

/// Structured readiness projection returned by `GET /v1/admin/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminStatusProjection {
    /// Overall readiness (`true` only when not unready and every check passes).
    pub ready: bool,
    /// Whether the delivery service is currently draining or stopped.
    pub draining: bool,
    /// Fixed failure categories currently blocking readiness.
    pub failures: Vec<ReadinessFailure>,
    /// Individual component check results.
    pub checks: AdminReadinessChecks,
}

/// Safe, redacted identity projection returned by `GET /v1/auth/me`.
///
/// Deliberately excludes raw credentials, provider tokens, and unredacted subject identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentityProjection {
    /// Keyed `HMAC-SHA256` fingerprint of the authenticated subject identifier.
    pub subject_fingerprint: String,
    /// Keyed `HMAC-SHA256` fingerprint of the authenticated tenant identifier.
    pub tenant_fingerprint: String,
    /// Tenant identifier selected by the trusted identity provider.
    pub tenant_id: String,
    /// Granted permission strings for UI guidance and downstream authorization.
    pub permissions: Vec<String>,
    /// Granted retrieval data scopes.
    pub data_scopes: Vec<String>,
    /// Distinct tenant identifiers this user may explicitly switch between.
    pub available_tenants: Vec<String>,
    /// Active policy version bound to the authenticated session.
    pub policy_version: String,
    /// Authentication source name (for example `github-oauth`).
    pub authentication_source: String,
    /// Optional Unix timestamp in seconds when the session expires.
    pub expires_at_unix_secs: Option<u64>,
}

impl PublicIdentityProjection {
    /// Projects an authenticated identity and optional session expiry into a safe public summary.
    pub fn from_identity(identity: &AuthenticatedIdentity, expires_at: Option<SystemTime>) -> Self {
        let expires_at_unix_secs = expires_at.and_then(|timestamp| {
            timestamp
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|duration| duration.as_secs())
        });
        Self {
            subject_fingerprint: redact_subject_identifier(identity.subject_id()),
            tenant_fingerprint: redact_tenant_identifier(identity.tenant_id()),
            tenant_id: identity.tenant_id().to_owned(),
            permissions: identity.permissions().to_vec(),
            data_scopes: identity.data_scopes().to_vec(),
            available_tenants: identity.available_tenants().to_vec(),
            policy_version: identity.policy_version().to_owned(),
            authentication_source: identity.authentication_source().to_owned(),
            expires_at_unix_secs,
        }
    }
}

/// Authenticates a request and issues the opaque Core policy capability.
pub async fn authenticate<P: IdentityProvider>(
    provider: &P,
    request: &AuthenticationRequest<'_>,
) -> Result<VerifiedPolicyContext> {
    Ok(provider
        .authenticate(request)
        .await?
        .into_verified_context())
}

async fn authenticate_with_scope_filter<P: IdentityProvider>(
    provider: &P,
    request: &AuthenticationRequest<'_>,
    requested_scopes: Option<&[String]>,
) -> Result<VerifiedPolicyContext> {
    let mut identity = provider.authenticate(request).await?;
    if let Some(req_scopes) = requested_scopes {
        if req_scopes.is_empty() {
            return Err(AginixError::InvalidRequest(
                "data_scopes must not be empty".into(),
            ));
        }
        let mut narrowed = Vec::with_capacity(req_scopes.len());
        for scope in req_scopes {
            if !identity.data_scopes.iter().any(|allowed| allowed == scope) {
                return Err(AginixError::Unauthorized);
            }
            if !narrowed.iter().any(|existing| existing == scope) {
                narrowed.push(scope.clone());
            }
        }
        identity.data_scopes = narrowed;
    }
    Ok(identity.into_verified_context())
}

/// Parsed and bounded input handed to the framework-independent Delivery service.
#[derive(Clone)]
pub struct DeliverySearchRequest {
    /// Delivery-issued request identifier.
    pub request_id: String,
    /// Delivery-issued trace identifier.
    pub trace_id: String,
    /// Credential that is verified and discarded by the identity provider.
    pub credential: String,
    /// Search query.
    pub query: String,
    /// Requested result count.
    pub limit: usize,
    /// Optional per-request answer synthesis switch (`Some(false)` disables synthesis).
    pub answer_mode: Option<bool>,
    /// Optional per-request data scope subset filter (must be a subset of authenticated scopes).
    pub data_scopes: Option<Box<[String]>>,
    /// Optional knowledge space filter narrowed within authorized scopes.
    pub space_id: Option<String>,
    /// Optional folder path prefix filter narrowed within authorized scopes.
    pub folder_path_prefix: Option<String>,
    /// Request-local budget override.
    pub budget: Budget,
    /// Absolute deadline issued by the Delivery adapter.
    pub deadline: Instant,
    /// Encoded request body size measured by the wire adapter.
    pub body_bytes: usize,
    /// Bounded quota cost assigned by the Delivery adapter.
    pub quota_cost: usize,
    /// Cooperative cancellation signal owned by the serving transport.
    pub cancellation: CancellationToken,
}

impl PartialEq for DeliverySearchRequest {
    fn eq(&self, other: &Self) -> bool {
        self.request_id == other.request_id
            && self.trace_id == other.trace_id
            && self.credential == other.credential
            && self.query == other.query
            && self.limit == other.limit
            && self.answer_mode == other.answer_mode
            && self.data_scopes == other.data_scopes
            && self.space_id == other.space_id
            && self.folder_path_prefix == other.folder_path_prefix
            && self.budget == other.budget
            && self.deadline == other.deadline
            && self.body_bytes == other.body_bytes
            && self.quota_cost == other.quota_cost
    }
}

impl Eq for DeliverySearchRequest {}

impl fmt::Debug for DeliverySearchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliverySearchRequest")
            .field("request_id", &self.request_id)
            .field("trace_id", &self.trace_id)
            .field("credential", &"<redacted>")
            .field("query", &"<redacted>")
            .field("limit", &self.limit)
            .field("answer_mode", &self.answer_mode)
            .field("data_scopes", &self.data_scopes)
            .field("space_id_present", &self.space_id.is_some())
            .field(
                "folder_path_prefix_present",
                &self.folder_path_prefix.is_some(),
            )
            .field("budget", &self.budget)
            .field("deadline", &self.deadline)
            .field("body_bytes", &self.body_bytes)
            .field("quota_cost", &self.quota_cost)
            .field("cancellation", &"<opaque>")
            .finish()
    }
}

/// Delivery-owned policy for the framework-independent request handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryServicePolicy {
    /// Body, query, deadline and budget admission policy.
    pub admission: DeliveryAdmissionPolicy,
    /// Permission required before a request may invoke the search runtime.
    pub required_permission: String,
    /// Projection applied before constructing the public response.
    pub data_governance: DataGovernancePolicy,
    /// Maximum conservative encoded response size exposed by the Delivery boundary.
    pub max_response_bytes: usize,
}

impl Default for DeliveryServicePolicy {
    fn default() -> Self {
        Self {
            admission: DeliveryAdmissionPolicy::default(),
            required_permission: "search:read".into(),
            data_governance: DataGovernancePolicy::production_strict(),
            max_response_bytes: 1024 * 1024,
        }
    }
}

impl DeliveryServicePolicy {
    /// Validates the policy before the service is made available.
    pub fn validate(&self) -> Result<()> {
        self.admission.validate_policy()?;
        self.data_governance.validate()?;
        if self.required_permission.trim().is_empty() || self.max_response_bytes == 0 {
            return Err(AginixError::InvalidRequest(
                "delivery required permission must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Framework-independent asynchronous Delivery implementation used by HTTP/RPC adapters.
///
/// This type deliberately stops at a parsed request boundary. An HTTP/TLS or RPC server must
/// still own wire parsing, credential extraction, request-id issuance and graceful shutdown.
pub struct DeliveryService<I, Q> {
    runtime: AsyncAgentRuntime,
    identity: I,
    quota: Q,
    policy: DeliveryServicePolicy,
    lifecycle: Arc<DeliveryLifecycle>,
    metrics: Arc<OperationalMetrics>,
    readiness_healthy: AtomicBool,
    dynamic_policy: Option<Arc<crate::DynamicPolicyStore>>,
    model_catalog: Option<Arc<crate::ModelProviderCatalog>>,
    span_sink: Option<Arc<dyn SpanSink>>,
    token_budget: Option<Arc<crate::TokenBudgetEnforcer>>,
}

impl<I, Q> fmt::Debug for DeliveryService<I, Q>
where
    I: fmt::Debug,
    Q: fmt::Debug,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeliveryService")
            .field("runtime", &self.runtime)
            .field("identity", &self.identity)
            .field("quota", &self.quota)
            .field("policy", &self.policy)
            .field("lifecycle", &self.lifecycle)
            .field("metrics", &self.metrics)
            .field("readiness_healthy", &self.readiness_healthy)
            .finish()
    }
}

impl<I, Q> DeliveryService<I, Q>
where
    I: IdentityProvider,
    Q: QuotaLimiter,
{
    /// Builds a Delivery service after validating all local policy bounds.
    pub fn new(
        runtime: AsyncAgentRuntime,
        identity: I,
        quota: Q,
        policy: DeliveryServicePolicy,
    ) -> Result<Self> {
        policy.validate()?;
        runtime.validate_delivery_ready()?;
        if runtime.data_governance_policy() != &policy.data_governance {
            return Err(AginixError::InvalidRequest(
                "delivery and runtime data governance policies must match".into(),
            ));
        }
        Ok(Self {
            runtime,
            identity,
            quota,
            policy,
            lifecycle: Arc::new(DeliveryLifecycle::new()),
            metrics: Arc::new(OperationalMetrics::default()),
            readiness_healthy: AtomicBool::new(true),
            dynamic_policy: None,
            model_catalog: None,
            span_sink: None,
            token_budget: None,
        })
    }

    /// Attaches an optional [`crate::TokenBudgetEnforcer`] for real-time per-tenant token and cost budgeting.
    pub fn with_token_budget(mut self, enforcer: Arc<crate::TokenBudgetEnforcer>) -> Self {
        self.token_budget = Some(enforcer);
        self
    }

    /// Attaches an optional non-blocking [`SpanSink`] for emitting per-stage redacted spans.
    pub fn with_span_sink(mut self, sink: Arc<dyn SpanSink>) -> Self {
        self.span_sink = Some(sink);
        self
    }

    /// Attaches an optional [`crate::DynamicPolicyStore`] for per-tenant suspension, budget, and governance overrides.
    pub fn with_dynamic_policy(mut self, store: Arc<crate::DynamicPolicyStore>) -> Self {
        self.dynamic_policy = Some(store);
        self
    }

    /// Attaches an optional [`crate::ModelProviderCatalog`] so public search responses include the active synthesis model.
    pub fn with_model_catalog(mut self, catalog: Arc<crate::ModelProviderCatalog>) -> Self {
        self.model_catalog = Some(catalog);
        self
    }

    /// Replaces the process metrics collector before the service is shared with a listener.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Returns the maximum configured per-request timeout accepted by this service.
    pub fn max_timeout(&self) -> Duration {
        self.policy.admission.request.max_timeout
    }

    /// Returns the maximum configured result limit accepted by this service.
    pub fn max_limit(&self) -> usize {
        self.policy.admission.request.max_limit
    }

    /// Authenticates a bearer credential and returns a safe, redacted identity projection.
    pub async fn introspect_identity(
        &self,
        credential: &str,
        request_id: &str,
        trace_id: &str,
    ) -> Result<PublicIdentityProjection> {
        if credential.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        let _in_flight = self
            .lifecycle
            .try_begin()
            .map_err(|_| AginixError::Component("delivery service is draining".into()))?;
        let (identity, expires_at) = self
            .identity
            .authenticate_with_expiry(&AuthenticationRequest {
                credential,
                request_id,
                trace_id,
            })
            .await?;
        if let Some(store) = &self.dynamic_policy {
            if store.is_tenant_suspended(identity.tenant_id()) {
                return Err(AginixError::Unauthorized);
            }
        }
        Ok(PublicIdentityProjection::from_identity(
            &identity, expires_at,
        ))
    }

    /// Authenticates a bearer credential for an admin read-only endpoint without consuming quota.
    pub async fn authenticate_admin(
        &self,
        credential: &str,
        request_id: &str,
        trace_id: &str,
    ) -> Result<AuthenticatedIdentity> {
        if credential.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        let _in_flight = self
            .lifecycle
            .try_begin()
            .map_err(|_| AginixError::Component("delivery service is draining".into()))?;
        let identity = self
            .identity
            .authenticate(&AuthenticationRequest {
                credential,
                request_id,
                trace_id,
            })
            .await?;
        if let Some(store) = &self.dynamic_policy {
            if store.is_tenant_suspended(identity.tenant_id()) {
                return Err(AginixError::Unauthorized);
            }
        }
        Ok(identity)
    }

    /// Authenticates an admin credential even while draining so `/v1/admin/status` can report
    /// structured draining diagnostics to authorized operators.
    pub async fn authenticate_admin_allow_draining(
        &self,
        credential: &str,
        request_id: &str,
        trace_id: &str,
    ) -> Result<AuthenticatedIdentity> {
        if credential.is_empty() {
            return Err(AginixError::Unauthorized);
        }
        let identity = self
            .identity
            .authenticate(&AuthenticationRequest {
                credential,
                request_id,
                trace_id,
            })
            .await?;
        if let Some(store) = &self.dynamic_policy {
            if store.is_tenant_suspended(identity.tenant_id()) {
                return Err(AginixError::Unauthorized);
            }
        }
        Ok(identity)
    }

    fn effective_tenant_quota(&self, tenant_id: &str) -> Option<QuotaPolicy> {
        let store = self.dynamic_policy.as_ref()?;
        let tp = store.tenant_policy(tenant_id)?;
        let base = self.quota.base_policy().unwrap_or_else(|| QuotaPolicy {
            max_requests_per_window: store.ceilings().quota_max_requests.max(1),
            window: Duration::from_secs(store.ceilings().quota_window_secs.max(1)),
            max_concurrent_requests: store.ceilings().quota_max_active.max(1),
            max_cost_per_request: QuotaPolicy::default().max_cost_per_request,
        });
        Some(tp.effective_quota(base, store.ceilings()))
    }

    /// Returns a read-only quota snapshot for `tenant_id` when supported by the quota limiter.
    pub async fn quota_snapshot(&self, tenant_id: &str) -> Result<Option<QuotaSnapshot>> {
        if tenant_id.is_empty() {
            return Err(AginixError::InvalidRequest(
                "tenant_id must not be empty".into(),
            ));
        }
        let policy_override = self.effective_tenant_quota(tenant_id);
        self.quota
            .snapshot_with_policy(tenant_id, policy_override)
            .await
    }

    /// Atomically acquires a tenant quota lease for a verified non-search operation
    /// (such as `/v1/documents*` proxy routes), honoring dynamic per-tenant quota overrides.
    pub async fn acquire_tenant_quota(
        &self,
        identity: &AuthenticatedIdentity,
        cost: usize,
    ) -> Result<QuotaLease> {
        let tenant_id = identity.tenant_id();
        if tenant_id.is_empty() || cost == 0 {
            return Err(AginixError::InvalidRequest(
                "quota request must contain a tenant and positive cost".into(),
            ));
        }
        let quota_override = self.effective_tenant_quota(tenant_id);
        let request = QuotaRequest {
            tenant_id,
            cost,
            now: Instant::now(),
        };
        self.quota
            .acquire_with_policy(request, quota_override)
            .await
            .into_result()
    }

    /// Probes delivery lifecycle, identity, quota, and runtime readiness individually.
    pub async fn readiness_checks(&self) -> (bool, bool, bool, bool) {
        let lifecycle_ok = matches!(self.lifecycle.readiness(), Readiness::Ready);
        let identity_ok = self.identity.readiness().await;
        let quota_ok = self.quota.readiness().await;
        let runtime_ok = self.runtime.readiness().await;
        (lifecycle_ok, identity_ok, quota_ok, runtime_ok)
    }

    /// Handles one already parsed request and returns only the public response projection.
    pub async fn handle(&self, input: DeliverySearchRequest) -> Result<PublicSearchResponse> {
        let _active_request = self.metrics.start_request();
        let started = Instant::now();
        let result = self.handle_inner(input).await;
        self.metrics
            .record_request(request_outcome(&result), started.elapsed());
        result
    }

    /// Handles one parsed search request as a bounded SSE event stream (`Meta -> Hits -> Delta* ->
    /// Done | GroundingRejected | Error`).
    ///
    /// Authentication, admission, lifecycle draining, and tenant quota acquisition execute before
    /// returning `Ok(rx)`, so pre-stream failures surface as standard HTTP error status codes.
    /// The acquired [`QuotaLease`], lifecycle guard, and active-request counter move into the
    /// producer task and release deterministically upon completion or client disconnect.
    pub async fn search_stream(
        &self,
        input: DeliverySearchRequest,
    ) -> Result<tokio::sync::mpsc::Receiver<PublicSearchStreamEvent>> {
        let active_request = self.metrics.start_request_owned();
        let started = Instant::now();
        match self
            .search_stream_inner(input, active_request, started)
            .await
        {
            Ok(rx) => Ok(rx),
            Err(err) => {
                self.metrics
                    .record_request(error_request_outcome(&err), started.elapsed());
                Err(err)
            }
        }
    }

    async fn evaluate_token_budget_precheck(
        &self,
        tenant_id: &str,
        tenant_budget: &crate::TenantTokenBudget,
        effective_answer_mode: &mut Option<bool>,
    ) -> Result<bool> {
        let will_synthesize =
            self.runtime.synthesis_enabled() && *effective_answer_mode != Some(false);
        if !will_synthesize || !tenant_budget.has_any_limit() {
            return Ok(false);
        }
        let Some(enforcer) = &self.token_budget else {
            return Ok(false);
        };
        match enforcer.precheck(tenant_id, tenant_budget).await {
            Ok(crate::BudgetDecision::Allow) => Ok(false),
            Ok(crate::BudgetDecision::DegradeToRetrieval) => {
                *effective_answer_mode = Some(false);
                self.metrics.record_token_budget_degraded();
                Ok(true)
            }
            Ok(crate::BudgetDecision::Reject429) => {
                self.metrics.record_token_budget_rejected();
                Err(AginixError::BudgetExceeded)
            }
            Err(err) => {
                self.metrics
                    .observe_dependency(crate::DependencyOutcome::Failure);
                match tenant_budget.exceeded_action {
                    crate::BudgetExceededAction::DegradeToRetrieval => {
                        *effective_answer_mode = Some(false);
                        self.metrics.record_token_budget_degraded();
                        Ok(true)
                    }
                    crate::BudgetExceededAction::Reject429 => Err(err),
                }
            }
        }
    }

    async fn search_stream_inner(
        &self,
        input: DeliverySearchRequest,
        active_request: crate::observability::OwnedActiveRequestGuard,
        started: Instant,
    ) -> Result<tokio::sync::mpsc::Receiver<PublicSearchStreamEvent>> {
        let trace_context = TraceContext::new(&input.request_id, &input.trace_id)?;
        let authentication =
            AuthenticationRequest::new(&input.request_id, &input.trace_id, &input.credential)?;
        let parent_ctx = current_trace_context().unwrap_or_else(|| ActiveTraceContext {
            request_id: input.request_id.clone(),
            trace_id: input.trace_id.clone(),
            span_id: generate_w3c_span_id(),
            parent_span_id: None,
            trace_flags: 1,
            tenant_fp: None,
        });

        let auth_start = Instant::now();
        let auth_start_us = now_unix_us();
        let auth_result = authenticate_with_scope_filter(
            &self.identity,
            &authentication,
            input.data_scopes.as_deref(),
        )
        .await;
        let auth_elapsed = auth_start.elapsed();
        self.metrics.observe_stage("auth", auth_elapsed);
        let verified = match auth_result {
            Ok(verified) => verified,
            Err(err) => {
                if let Some(sink) = &self.span_sink {
                    let mut sp = TraceSpanRecord {
                        trace_id: parent_ctx.trace_id.clone(),
                        span_id: generate_w3c_span_id(),
                        parent_span_id: parent_ctx.span_id.clone(),
                        request_id: parent_ctx.request_id.clone(),
                        service_name: "aginix".into(),
                        operation_name: "aginix.auth.authenticate".into(),
                        span_kind: "internal".into(),
                        tenant_fp: String::new(),
                        status_code: "error".into(),
                        http_status: None,
                        start_time_us: auth_start_us,
                        duration_us: auth_elapsed.as_micros().min(i64::MAX as u128) as i64,
                        attributes: BTreeMap::new(),
                    };
                    sp.set_attr(
                        "aginix.error_code",
                        SpanAttrValue::String("unauthorized".into()),
                    );
                    let _ = sink.try_record(sp);
                }
                return Err(err);
            }
        };
        let tenant_id = verified.tenant_id().to_owned();
        let tenant_fp = redact_tenant_identifier(&tenant_id);
        let auth_denied_reason = if !verified.has_permission(&self.policy.required_permission) {
            Some("permission_denied")
        } else if self
            .dynamic_policy
            .as_ref()
            .is_some_and(|store| store.is_tenant_suspended(&tenant_id))
        {
            Some("tenant_suspended")
        } else {
            None
        };
        if auth_denied_reason.is_some() {
            return Err(AginixError::Unauthorized);
        }
        let mut enriched_ctx = parent_ctx.clone();
        enriched_ctx.tenant_fp = Some(tenant_fp.clone());

        let dynamic_tenant_policy = self
            .dynamic_policy
            .as_ref()
            .and_then(|store| store.tenant_policy(&tenant_id));
        let min_citations_override = self.dynamic_policy.as_ref().and_then(|store| {
            let tp = store.tenant_policy(&tenant_id)?;
            let pid = tp.prompt_profile_id.as_deref()?;
            Some(store.prompt_profile(pid)?.min_citations)
        });
        let effective_limit = match (&self.dynamic_policy, &dynamic_tenant_policy) {
            (Some(store), Some(tp)) => {
                let cap = tp
                    .max_limit
                    .unwrap_or(store.ceilings().max_limit)
                    .clamp(1, store.ceilings().max_limit.max(1));
                input.limit.min(cap).max(1)
            }
            _ => input.limit,
        };
        let effective_budget = match (&self.dynamic_policy, &dynamic_tenant_policy) {
            (Some(store), Some(tp)) => tp.clamp_budget(input.budget, store.ceilings()),
            _ => input.budget,
        };
        let mut effective_answer_mode = match (input.answer_mode, &dynamic_tenant_policy) {
            (Some(explicit), _) => Some(explicit),
            (None, Some(tp)) => Some(tp.default_answer_mode),
            (None, None) => None,
        };
        let tenant_token_budget = dynamic_tenant_policy
            .as_ref()
            .map(crate::DynamicTenantPolicy::token_budget)
            .unwrap_or_default();
        let policy_version = verified.policy_version().to_owned();
        let effective_governance = match &dynamic_tenant_policy {
            Some(tp) => tp.effective_governance(&self.policy.data_governance),
            None => self.policy.data_governance.clone(),
        };
        let mut delivery_governance = effective_governance;
        if self.policy.data_governance.redact_source_ids {
            delivery_governance.redact_source_ids = false;
        }
        if self.policy.data_governance.redact_query_provenance {
            delivery_governance.redact_query_provenance = false;
        }
        delivery_governance.validate()?;

        let request_id = input.request_id.clone();
        let trace_id = input.trace_id.clone();
        let cancellation = input.cancellation.clone();
        let in_flight = self.lifecycle.try_begin_owned().map_err(|error| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Server,
                match error {
                    LifecycleError::Draining => "delivery service is draining",
                    LifecycleError::Stopped => "delivery service is stopped",
                },
            ))
        })?;
        let mut request = SearchRequest::new(input.query)
            .with_limit(effective_limit)
            .with_budget(effective_budget)
            .with_trace_context(trace_context)
            .with_deadline(input.deadline)
            .with_verified_context(verified);
        if let Some(answer_mode) = effective_answer_mode {
            request = request.with_answer_mode(answer_mode);
        }
        if let Some(space_id) = input.space_id {
            request = request.with_space_id(space_id);
        }
        if let Some(folder_path_prefix) = input.folder_path_prefix {
            request = request.with_folder_path_prefix(folder_path_prefix);
        }
        self.policy
            .admission
            .validate(&request, input.body_bytes, input.quota_cost)?;
        let budget_degraded = self
            .evaluate_token_budget_precheck(
                &tenant_id,
                &tenant_token_budget,
                &mut effective_answer_mode,
            )
            .await?;
        if let Some(answer_mode) = effective_answer_mode {
            request = request.with_answer_mode(answer_mode);
        }

        let quota_override = self.effective_tenant_quota(&tenant_id);
        let quota_request = QuotaRequest::from_search_request(&request, input.quota_cost)?;
        let quota_start = Instant::now();
        let quota_res = self
            .quota
            .acquire_with_policy(quota_request, quota_override)
            .await
            .into_result();
        self.metrics.observe_stage("quota", quota_start.elapsed());
        let quota_lease = quota_res?;
        self.metrics.admit_request();

        let synthesis_model = self
            .model_catalog
            .as_ref()
            .and_then(|catalog| catalog.resolve_tenant_model(&tenant_id))
            .map(|(provider_id, model)| format!("{provider_id}/{model}"));
        let max_response_bytes = self.policy.max_response_bytes;
        let runtime = self.runtime.clone();
        let metrics = Arc::clone(&self.metrics);
        let span_sink = self.span_sink.clone();
        let stream_budget = StreamBudgetContext {
            enforcer: self.token_budget.clone(),
            dynamic_policy: self.dynamic_policy.clone(),
            tenant_id,
            policy_version,
            tenant_budget: tenant_token_budget,
            budget_degraded,
        };

        let (tx, rx) = tokio::sync::mpsc::channel(32);
        tokio::spawn(async move {
            let _in_flight = in_flight;
            let _active_request = active_request;
            let outcome = run_delivery_stream_producer(
                runtime,
                request,
                request_id,
                trace_id,
                cancellation,
                delivery_governance,
                max_response_bytes,
                synthesis_model,
                min_citations_override,
                enriched_ctx,
                tenant_fp,
                Arc::clone(&metrics),
                span_sink,
                stream_budget,
                tx,
            )
            .await;
            quota_lease.release().await;
            metrics.record_request(outcome, started.elapsed());
        });
        Ok(rx)
    }

    async fn handle_inner(&self, input: DeliverySearchRequest) -> Result<PublicSearchResponse> {
        let trace_context = TraceContext::new(&input.request_id, &input.trace_id)?;
        let authentication =
            AuthenticationRequest::new(&input.request_id, &input.trace_id, &input.credential)?;
        let parent_ctx = current_trace_context().unwrap_or_else(|| ActiveTraceContext {
            request_id: input.request_id.clone(),
            trace_id: input.trace_id.clone(),
            span_id: generate_w3c_span_id(),
            parent_span_id: None,
            trace_flags: 1,
            tenant_fp: None,
        });

        let auth_start = Instant::now();
        let auth_start_us = now_unix_us();
        let auth_result = authenticate_with_scope_filter(
            &self.identity,
            &authentication,
            input.data_scopes.as_deref(),
        )
        .await;
        let auth_elapsed = auth_start.elapsed();
        self.metrics.observe_stage("auth", auth_elapsed);
        let verified = match auth_result {
            Ok(verified) => verified,
            Err(err) => {
                if let Some(sink) = &self.span_sink {
                    let mut sp = TraceSpanRecord {
                        trace_id: parent_ctx.trace_id.clone(),
                        span_id: generate_w3c_span_id(),
                        parent_span_id: parent_ctx.span_id.clone(),
                        request_id: parent_ctx.request_id.clone(),
                        service_name: "aginix".into(),
                        operation_name: "aginix.auth.authenticate".into(),
                        span_kind: "internal".into(),
                        tenant_fp: String::new(),
                        status_code: "error".into(),
                        http_status: None,
                        start_time_us: auth_start_us,
                        duration_us: auth_elapsed.as_micros().min(i64::MAX as u128) as i64,
                        attributes: BTreeMap::new(),
                    };
                    sp.set_attr(
                        "aginix.error_code",
                        SpanAttrValue::String("unauthorized".into()),
                    );
                    let _ = sink.try_record(sp);
                }
                return Err(err);
            }
        };
        let tenant_id = verified.tenant_id().to_owned();
        let tenant_fp = redact_tenant_identifier(&tenant_id);
        let auth_denied_reason = if !verified.has_permission(&self.policy.required_permission) {
            Some("permission_denied")
        } else if self
            .dynamic_policy
            .as_ref()
            .is_some_and(|store| store.is_tenant_suspended(&tenant_id))
        {
            Some("tenant_suspended")
        } else {
            None
        };
        if let Some(sink) = &self.span_sink {
            let mut sp = TraceSpanRecord {
                trace_id: parent_ctx.trace_id.clone(),
                span_id: generate_w3c_span_id(),
                parent_span_id: parent_ctx.span_id.clone(),
                request_id: parent_ctx.request_id.clone(),
                service_name: "aginix".into(),
                operation_name: "aginix.auth.authenticate".into(),
                span_kind: "internal".into(),
                tenant_fp: tenant_fp.clone(),
                status_code: if auth_denied_reason.is_some() {
                    "error".into()
                } else {
                    "ok".into()
                },
                http_status: None,
                start_time_us: auth_start_us,
                duration_us: auth_elapsed.as_micros().min(i64::MAX as u128) as i64,
                attributes: BTreeMap::new(),
            };
            sp.set_attr("aginix.tenant_fp", SpanAttrValue::String(tenant_fp.clone()));
            if let Some(reason) = auth_denied_reason {
                sp.set_attr("aginix.error_code", SpanAttrValue::String(reason.into()));
            }
            let _ = sink.try_record(sp);
        }
        if auth_denied_reason.is_some() {
            return Err(AginixError::Unauthorized);
        }
        let mut enriched_ctx = parent_ctx.clone();
        enriched_ctx.tenant_fp = Some(tenant_fp.clone());
        let dynamic_tenant_policy = self
            .dynamic_policy
            .as_ref()
            .and_then(|store| store.tenant_policy(&tenant_id));
        let effective_limit = match (&self.dynamic_policy, &dynamic_tenant_policy) {
            (Some(store), Some(tp)) => {
                let cap = tp
                    .max_limit
                    .unwrap_or(store.ceilings().max_limit)
                    .clamp(1, store.ceilings().max_limit.max(1));
                input.limit.min(cap).max(1)
            }
            _ => input.limit,
        };
        let effective_budget = match (&self.dynamic_policy, &dynamic_tenant_policy) {
            (Some(store), Some(tp)) => tp.clamp_budget(input.budget, store.ceilings()),
            _ => input.budget,
        };
        let mut effective_answer_mode = match (input.answer_mode, &dynamic_tenant_policy) {
            (Some(explicit), _) => Some(explicit),
            (None, Some(tp)) => Some(tp.default_answer_mode),
            (None, None) => None,
        };
        let tenant_token_budget = dynamic_tenant_policy
            .as_ref()
            .map(crate::DynamicTenantPolicy::token_budget)
            .unwrap_or_default();
        let policy_version = verified.policy_version().to_owned();
        let effective_governance = match &dynamic_tenant_policy {
            Some(tp) => tp.effective_governance(&self.policy.data_governance),
            None => self.policy.data_governance.clone(),
        };

        let runtime_context = verified.clone();
        let _in_flight = self.lifecycle.try_begin().map_err(|error| {
            AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::Server,
                match error {
                    LifecycleError::Draining => "delivery service is draining",
                    LifecycleError::Stopped => "delivery service is stopped",
                },
            ))
        })?;
        let mut request = SearchRequest::new(input.query)
            .with_limit(effective_limit)
            .with_budget(effective_budget)
            .with_trace_context(trace_context)
            .with_deadline(input.deadline)
            .with_verified_context(verified);
        if let Some(answer_mode) = effective_answer_mode {
            request = request.with_answer_mode(answer_mode);
        }
        if let Some(space_id) = input.space_id {
            request = request.with_space_id(space_id);
        }
        if let Some(folder_path_prefix) = input.folder_path_prefix {
            request = request.with_folder_path_prefix(folder_path_prefix);
        }
        self.policy
            .admission
            .validate(&request, input.body_bytes, input.quota_cost)?;
        let budget_degraded = self
            .evaluate_token_budget_precheck(
                &tenant_id,
                &tenant_token_budget,
                &mut effective_answer_mode,
            )
            .await?;
        if let Some(answer_mode) = effective_answer_mode {
            request = request.with_answer_mode(answer_mode);
        }
        let answer_requested = request.answer_mode != Some(false);

        let quota_override = self.effective_tenant_quota(&tenant_id);
        let quota_request = QuotaRequest::from_search_request(&request, input.quota_cost)?;
        let quota_start = Instant::now();
        let quota_start_us = now_unix_us();
        let quota_res = self
            .quota
            .acquire_with_policy(quota_request, quota_override)
            .await
            .into_result();
        let quota_elapsed = quota_start.elapsed();
        self.metrics.observe_stage("quota", quota_elapsed);
        if let Some(sink) = &self.span_sink {
            let mut sp = TraceSpanRecord {
                trace_id: enriched_ctx.trace_id.clone(),
                span_id: generate_w3c_span_id(),
                parent_span_id: enriched_ctx.span_id.clone(),
                request_id: enriched_ctx.request_id.clone(),
                service_name: "aginix".into(),
                operation_name: "aginix.quota.acquire".into(),
                span_kind: "client".into(),
                tenant_fp: tenant_fp.clone(),
                status_code: if quota_res.is_ok() {
                    "ok".into()
                } else {
                    "error".into()
                },
                http_status: None,
                start_time_us: quota_start_us,
                duration_us: quota_elapsed.as_micros().min(i64::MAX as u128) as i64,
                attributes: BTreeMap::new(),
            };
            sp.set_attr("aginix.tenant_fp", SpanAttrValue::String(tenant_fp.clone()));
            if quota_res.is_err() {
                sp.set_attr(
                    "aginix.error_code",
                    SpanAttrValue::String("quota_exceeded".into()),
                );
            }
            let _ = sink.try_record(sp);
        }
        let quota_lease = quota_res?;
        self.metrics.admit_request();
        let runtime_ctx = enriched_ctx.child();
        let runtime_span_id = runtime_ctx.span_id.clone();
        let runtime_start = Instant::now();
        let runtime_start_us = now_unix_us();
        let search_result = with_active_trace_context(
            runtime_ctx,
            self.runtime.search_with_verified_context_and_token(
                request,
                runtime_context,
                input.cancellation,
                TokioAsyncExecutor,
            ),
        )
        .await;
        let runtime_elapsed = runtime_start.elapsed();
        quota_lease.release().await;
        let response = search_result?;
        let delivery_start = Instant::now();
        let delivery_start_us = now_unix_us();
        let response_iterations = response.iterations;
        let synthesis_usage = response.synthesis_usage;
        // `DeliveryService::new` guarantees `self.runtime.data_governance_policy() ==
        // &self.policy.data_governance`, so hits (and any citations derived from them)
        // were already one-way redacted inside the runtime when those flags are enabled.
        // Keep all other per-tenant governance bounds (sensitivity, truncation, metadata
        // allowlist) enforced here without double-hashing already-redacted identifiers.
        let mut delivery_governance = effective_governance;
        if self.policy.data_governance.redact_source_ids {
            delivery_governance.redact_source_ids = false;
        }
        if self.policy.data_governance.redact_query_provenance {
            delivery_governance.redact_query_provenance = false;
        }
        let mut public = PublicSearchResponse::from_core_with_policy_and_limit(
            response,
            &delivery_governance,
            self.policy.max_response_bytes,
        )?;
        public.budget_degraded = budget_degraded;
        if (public.answer.is_some() || public.grounding != GroundingStatus::NotRequested)
            && public.synthesis_model.is_none()
        {
            public.synthesis_model = self
                .model_catalog
                .as_ref()
                .and_then(|catalog| catalog.resolve_tenant_model(&tenant_id))
                .map(|(provider_id, model)| format!("{provider_id}/{model}"));
        }
        if let Some(enforcer) = &self.token_budget {
            if !budget_degraded && answer_requested {
                let billing = match &synthesis_usage {
                    Some(usage) if usage.input_tokens > 0 || usage.output_tokens > 0 => Some((
                        u64::try_from(usage.input_tokens).unwrap_or(0),
                        u64::try_from(usage.output_tokens).unwrap_or(0),
                        false,
                    )),
                    _ => match &public.answer {
                        Some(ans) if !ans.is_empty() => {
                            let est_out = crate::estimate_stream_output_tokens(ans.chars().count());
                            (est_out > 0).then_some((0, est_out, true))
                        }
                        _ => None,
                    },
                };
                if let Some((in_tok, out_tok, estimated)) = billing {
                    record_synthesis_token_usage(
                        enforcer,
                        self.dynamic_policy.as_deref(),
                        &self.metrics,
                        &tenant_id,
                        &public.request_id,
                        &public.trace_id,
                        &policy_version,
                        public.synthesis_model.as_deref(),
                        in_tok,
                        out_tok,
                        estimated,
                        &tenant_token_budget,
                    )
                    .await;
                }
            }
        }
        let delivery_elapsed = delivery_start.elapsed();
        self.metrics.observe_stage("delivery", delivery_elapsed);
        self.metrics.observe_hits_returned(public.hits.len());
        let grounding_label = match public.grounding {
            GroundingStatus::Grounded { .. } => "grounded",
            GroundingStatus::NoEvidence
            | GroundingStatus::LowCoverage
            | GroundingStatus::Unverified => "no_evidence",
            GroundingStatus::NotRequested => "not_requested",
        };
        self.metrics.observe_grounding(grounding_label);
        let stop_label = match public.stop_reason {
            StopReason::TargetReached => "target_reached",
            StopReason::PlanExhausted => "converged",
            StopReason::BudgetExhausted { .. } | StopReason::CleanupPending { .. } => {
                "budget_exceeded"
            }
            StopReason::Timeout => "timeout",
            StopReason::Cancelled => "cancelled",
            StopReason::Failed => "error",
        };
        self.metrics.observe_stop_reason(stop_label);
        if let Some(usage) = &synthesis_usage {
            if let Some(model) = public.synthesis_model.as_deref() {
                self.metrics.observe_llm_tokens(
                    model,
                    u64::try_from(usage.input_tokens).unwrap_or(0),
                    u64::try_from(usage.output_tokens).unwrap_or(0),
                );
            }
        }
        if let Some(sink) = &self.span_sink {
            let mut rt_sp = TraceSpanRecord {
                trace_id: enriched_ctx.trace_id.clone(),
                span_id: runtime_span_id,
                parent_span_id: enriched_ctx.span_id.clone(),
                request_id: enriched_ctx.request_id.clone(),
                service_name: "aginix".into(),
                operation_name: "aginix.runtime.search".into(),
                span_kind: "internal".into(),
                tenant_fp: tenant_fp.clone(),
                status_code: if public.status == SearchStatus::Failed {
                    "error".into()
                } else {
                    "ok".into()
                },
                http_status: None,
                start_time_us: runtime_start_us,
                duration_us: runtime_elapsed.as_micros().min(i64::MAX as u128) as i64,
                attributes: BTreeMap::new(),
            };
            rt_sp.set_attr(
                "aginix.iteration",
                SpanAttrValue::Int(i64::try_from(response_iterations).unwrap_or(0)),
            );
            rt_sp.set_attr(
                "aginix.hit_count",
                SpanAttrValue::Int(i64::try_from(public.hits.len()).unwrap_or(0)),
            );
            rt_sp.set_attr(
                "aginix.stop_reason",
                SpanAttrValue::String(stop_label.into()),
            );
            rt_sp.set_attr(
                "aginix.grounding",
                SpanAttrValue::String(grounding_label.into()),
            );
            if let Some(model) = &public.synthesis_model {
                rt_sp.set_attr(
                    "aginix.synthesis_model",
                    SpanAttrValue::String(model.clone()),
                );
                rt_sp.set_attr(
                    "aginix.model.fallback_used",
                    SpanAttrValue::Bool(public.fallback_used),
                );
            }
            if let Some(usage) = &synthesis_usage {
                rt_sp.set_attr(
                    "aginix.prompt_tokens",
                    SpanAttrValue::Int(i64::try_from(usage.input_tokens).unwrap_or(0)),
                );
                rt_sp.set_attr(
                    "aginix.completion_tokens",
                    SpanAttrValue::Int(i64::try_from(usage.output_tokens).unwrap_or(0)),
                );
            }
            let _ = sink.try_record(rt_sp);

            let mut del_sp = TraceSpanRecord {
                trace_id: enriched_ctx.trace_id.clone(),
                span_id: generate_w3c_span_id(),
                parent_span_id: enriched_ctx.span_id.clone(),
                request_id: enriched_ctx.request_id.clone(),
                service_name: "aginix".into(),
                operation_name: "aginix.delivery.project_response".into(),
                span_kind: "internal".into(),
                tenant_fp: tenant_fp.clone(),
                status_code: "ok".into(),
                http_status: None,
                start_time_us: delivery_start_us,
                duration_us: delivery_elapsed.as_micros().min(i64::MAX as u128) as i64,
                attributes: BTreeMap::new(),
            };
            del_sp.set_attr(
                "aginix.response_bytes",
                SpanAttrValue::Int(i64::try_from(estimated_response_bytes(&public)).unwrap_or(0)),
            );
            let _ = sink.try_record(del_sp);
        }
        Ok(public)
    }

    /// Starts graceful shutdown and rejects new requests while existing requests drain.
    pub fn begin_draining(&self) {
        self.lifecycle.begin_draining();
    }

    /// Stops the service and rejects all subsequent requests.
    pub fn stop(&self) {
        self.lifecycle.stop();
    }

    /// Returns the lifecycle readiness of this service.
    pub async fn readiness(&self) -> Readiness {
        let readiness = match self.lifecycle.readiness() {
            Readiness::NotReady(failure) => Readiness::NotReady(failure),
            Readiness::Ready if !self.identity.readiness().await => {
                Readiness::NotReady(ReadinessFailure::IdentityProvider)
            }
            Readiness::Ready if !self.quota.readiness().await => {
                Readiness::NotReady(ReadinessFailure::QuotaBackend)
            }
            Readiness::Ready if !self.runtime.readiness().await => {
                Readiness::NotReady(ReadinessFailure::SearchBackend)
            }
            Readiness::Ready => Readiness::Ready,
        };
        let healthy = matches!(readiness, Readiness::Ready);
        let was_healthy = self.readiness_healthy.swap(healthy, Ordering::AcqRel);
        if was_healthy && !healthy {
            self.metrics.observe_readiness_loss();
        }
        readiness
    }

    /// Reports whether the delivery lifecycle is draining or stopped without probing dependencies.
    pub fn is_draining(&self) -> bool {
        !matches!(self.lifecycle.state(), DrainState::Running)
    }

    /// Returns the shared process metrics collector used by this delivery service.
    pub fn operational_metrics(&self) -> &Arc<OperationalMetrics> {
        &self.metrics
    }
}

fn request_outcome(result: &Result<PublicSearchResponse>) -> RequestOutcome {
    match result {
        Ok(response) => match &response.stop_reason {
            StopReason::Timeout => RequestOutcome::Timeout,
            StopReason::BudgetExhausted { .. } => RequestOutcome::BudgetExceeded,
            StopReason::Cancelled => RequestOutcome::Cancelled,
            _ => match response.status {
                SearchStatus::Completed => RequestOutcome::Completed,
                SearchStatus::Partial => RequestOutcome::Partial,
                SearchStatus::Cancelled => RequestOutcome::Cancelled,
                SearchStatus::Failed => RequestOutcome::Failed,
            },
        },
        Err(err) => error_request_outcome(err),
    }
}

fn error_request_outcome(error: &AginixError) -> RequestOutcome {
    match error {
        AginixError::Cancelled => RequestOutcome::Cancelled,
        AginixError::Timeout => RequestOutcome::Timeout,
        AginixError::BudgetExceeded => RequestOutcome::BudgetExceeded,
        AginixError::AdapterFailure(_) => RequestOutcome::DependencyFailure,
        _ => RequestOutcome::Failed,
    }
}

fn stream_status_outcome(status: SearchStatus, stop_reason: &StopReason) -> RequestOutcome {
    match stop_reason {
        StopReason::Timeout => RequestOutcome::Timeout,
        StopReason::BudgetExhausted { .. } => RequestOutcome::BudgetExceeded,
        StopReason::Cancelled => RequestOutcome::Cancelled,
        _ => match status {
            SearchStatus::Completed => RequestOutcome::Completed,
            SearchStatus::Partial => RequestOutcome::Partial,
            SearchStatus::Cancelled => RequestOutcome::Cancelled,
            SearchStatus::Failed => RequestOutcome::Failed,
        },
    }
}

struct StreamBudgetContext {
    enforcer: Option<Arc<crate::TokenBudgetEnforcer>>,
    dynamic_policy: Option<Arc<crate::DynamicPolicyStore>>,
    tenant_id: String,
    policy_version: String,
    tenant_budget: crate::TenantTokenBudget,
    budget_degraded: bool,
}

#[allow(clippy::too_many_arguments)]
async fn record_synthesis_token_usage(
    enforcer: &crate::TokenBudgetEnforcer,
    dynamic_policy: Option<&crate::DynamicPolicyStore>,
    metrics: &OperationalMetrics,
    tenant_id: &str,
    request_id: &str,
    trace_id: &str,
    policy_version: &str,
    combined_model: Option<&str>,
    input_tokens: u64,
    output_tokens: u64,
    estimated: bool,
    tenant_budget: &crate::TenantTokenBudget,
) {
    if input_tokens == 0 && output_tokens == 0 {
        return;
    }
    let (provider_id, model) = crate::split_provider_and_model(combined_model);
    let pricing = dynamic_policy.and_then(|store| store.model_pricing(&provider_id, &model));
    let cost_micros = crate::compute_cost_micros(input_tokens, output_tokens, pricing.as_ref());
    if enforcer
        .record_usage(
            crate::RecordTokenUsage {
                tenant_id,
                request_id,
                trace_id,
                policy_version: Some(policy_version),
                provider_id: &provider_id,
                model: &model,
                input_tokens,
                output_tokens,
                cost_micros,
                estimated,
            },
            tenant_budget,
        )
        .await
        .is_err()
    {
        metrics.observe_dependency(crate::DependencyOutcome::Failure);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_delivery_stream_producer(
    runtime: AsyncAgentRuntime,
    request: SearchRequest,
    request_id: String,
    trace_id: String,
    cancellation: CancellationToken,
    delivery_governance: DataGovernancePolicy,
    max_response_bytes: usize,
    synthesis_model: Option<String>,
    min_citations_override: Option<usize>,
    enriched_ctx: ActiveTraceContext,
    tenant_fp: String,
    metrics: Arc<OperationalMetrics>,
    span_sink: Option<Arc<dyn SpanSink>>,
    stream_budget: StreamBudgetContext,
    tx: tokio::sync::mpsc::Sender<PublicSearchStreamEvent>,
) -> RequestOutcome {
    if cancellation.is_cancelled() {
        return RequestOutcome::Cancelled;
    }
    match send_stream_event(
        &tx,
        PublicSearchStreamEvent::Meta {
            request_id: request_id.clone(),
            trace_id: trace_id.clone(),
        },
        &cancellation,
        request.deadline,
    )
    .await
    {
        StreamSendOutcome::Sent => {}
        StreamSendOutcome::Cancelled => return RequestOutcome::Cancelled,
        StreamSendOutcome::TimedOut => return RequestOutcome::Timeout,
    }

    let runtime_ctx = enriched_ctx.child();
    let runtime_span_id = runtime_ctx.span_id.clone();
    let runtime_start = Instant::now();
    let runtime_start_us = now_unix_us();

    let mut stage = match with_active_trace_context(
        runtime_ctx.clone(),
        runtime.run_retrieval_and_rerank(&request, &cancellation, &TokioAsyncExecutor),
    )
    .await
    {
        Ok(stage) => stage,
        Err(err) => {
            let outcome = error_request_outcome(&err);
            let _ = send_terminal_stream_event(
                &tx,
                PublicSearchStreamEvent::Error {
                    error: err.public_error(),
                },
                &cancellation,
                request.deadline,
            )
            .await;
            return outcome;
        }
    };

    let delivery_start = Instant::now();
    let projected_hits = match delivery_governance.project_hits(std::mem::take(&mut stage.hits)) {
        Ok(hits) => hits,
        Err(err) => {
            let outcome = error_request_outcome(&err);
            let _ = send_terminal_stream_event(
                &tx,
                PublicSearchStreamEvent::Error {
                    error: err.public_error(),
                },
                &cancellation,
                stage.deadline,
            )
            .await;
            return outcome;
        }
    };
    let (mut bounded_hits, _, mut truncated) = runtime
        .admission_policy()
        .bound_response(projected_hits, None);
    while estimated_hits_bytes(&request_id, &trace_id, &bounded_hits) > max_response_bytes
        && !bounded_hits.is_empty()
    {
        bounded_hits.pop();
        truncated = true;
    }
    if truncated && !cancellation.is_cancelled() && stage.status == SearchStatus::Completed {
        stage.status = SearchStatus::Partial;
        stage.stop_reason = StopReason::BudgetExhausted {
            budget: stage.budget,
        };
    }
    stage.hits = bounded_hits;
    metrics.observe_stage("delivery", delivery_start.elapsed());
    metrics.observe_hits_returned(stage.hits.len());

    match send_stream_event(
        &tx,
        PublicSearchStreamEvent::Hits {
            hits: stage.hits.clone(),
        },
        &cancellation,
        stage.deadline,
    )
    .await
    {
        StreamSendOutcome::Sent => {}
        StreamSendOutcome::Cancelled => return RequestOutcome::Cancelled,
        StreamSendOutcome::TimedOut => {
            let _ = send_terminal_stream_event(
                &tx,
                PublicSearchStreamEvent::Error {
                    error: AginixError::Timeout.public_error(),
                },
                &cancellation,
                stage.deadline,
            )
            .await;
            return RequestOutcome::Timeout;
        }
    }

    if let Some(err) = stage.failure.take() {
        let outcome = error_request_outcome(&err);
        let _ = send_terminal_stream_event(
            &tx,
            PublicSearchStreamEvent::Error {
                error: err.public_error(),
            },
            &cancellation,
            stage.deadline,
        )
        .await;
        return outcome;
    }

    let remaining_answer_bytes = max_response_bytes
        .saturating_sub(estimated_hits_bytes(&request_id, &trace_id, &stage.hits))
        .min(delivery_governance.max_content_bytes);
    let stage_deadline = stage.deadline;
    let mut provider_usage: Option<ResourceCharge> = None;
    let emitted_chars = Arc::new(AtomicUsize::new(0));
    let emitted_chars_cb = Arc::clone(&emitted_chars);
    let synth_outcome = with_active_trace_context(
        runtime_ctx,
        runtime.stream_synthesis_stage(
            &request,
            &mut stage,
            min_citations_override,
            Some(remaining_answer_bytes),
            &mut provider_usage,
            |delta| {
                emitted_chars_cb.fetch_add(delta.chars().count(), Ordering::Relaxed);
                let tx = tx.clone();
                let cancellation = cancellation.clone();
                Box::pin(async move {
                    matches!(
                        send_stream_event(
                            &tx,
                            PublicSearchStreamEvent::Delta { text: delta },
                            &cancellation,
                            stage_deadline,
                        )
                        .await,
                        StreamSendOutcome::Sent
                    )
                })
            },
        ),
    )
    .await;

    let runtime_elapsed = runtime_start.elapsed();
    let resource_usage = stage
        .resource_ledger
        .as_ref()
        .map(ResourceLedger::usage)
        .or_else(|| {
            provider_usage.map(|charge| ResourceUsage {
                cost_units: charge.cost_units,
                input_tokens: charge.input_tokens,
                output_tokens: charge.output_tokens,
                active_concurrency: 0,
            })
        });

    let synthesis_skipped = matches!(synth_outcome, StreamSynthesisOutcome::Skipped);
    let (final_grounding, emitted_model, emitted_fallback_used, outcome) = match synth_outcome {
        StreamSynthesisOutcome::Skipped => {
            let outcome = stream_status_outcome(stage.status, &stage.stop_reason);
            let _ = send_terminal_stream_event(
                &tx,
                PublicSearchStreamEvent::Done {
                    status: stage.status,
                    stop_reason: stage.stop_reason.clone(),
                    grounding: GroundingStatus::NotRequested,
                    citations: Vec::new(),
                    synthesis_model: None,
                    fallback_used: false,
                    resource_usage: resource_usage.map(Box::new),
                    budget_degraded: stream_budget.budget_degraded,
                },
                &cancellation,
                stage_deadline,
            )
            .await;
            (GroundingStatus::NotRequested, None, false, outcome)
        }
        StreamSynthesisOutcome::Completed {
            grounding,
            citations,
            synthesis_model: actual_model,
            fallback_used,
        } => {
            let outcome = stream_status_outcome(stage.status, &stage.stop_reason);
            let resolved_model = actual_model.or_else(|| synthesis_model.clone());
            let _ = send_terminal_stream_event(
                &tx,
                PublicSearchStreamEvent::Done {
                    status: stage.status,
                    stop_reason: stage.stop_reason.clone(),
                    grounding: grounding.clone(),
                    citations,
                    synthesis_model: resolved_model.clone(),
                    fallback_used,
                    resource_usage: resource_usage.map(Box::new),
                    budget_degraded: false,
                },
                &cancellation,
                stage_deadline,
            )
            .await;
            (grounding, resolved_model, fallback_used, outcome)
        }
        StreamSynthesisOutcome::GroundingRejected {
            reason,
            grounding,
            synthesis_model: actual_model,
            fallback_used,
        } => {
            let outcome = stream_status_outcome(stage.status, &stage.stop_reason);
            let resolved_model = actual_model.or_else(|| synthesis_model.clone());
            let _ = send_terminal_stream_event(
                &tx,
                PublicSearchStreamEvent::GroundingRejected {
                    reason,
                    status: stage.status,
                    stop_reason: stage.stop_reason.clone(),
                    grounding: grounding.clone(),
                    synthesis_model: resolved_model.clone(),
                    resource_usage: resource_usage.map(Box::new),
                },
                &cancellation,
                stage_deadline,
            )
            .await;
            (grounding, resolved_model, fallback_used, outcome)
        }
        StreamSynthesisOutcome::Cancelled {
            synthesis_model: actual_model,
            fallback_used,
        } => {
            let resolved_model = actual_model.or_else(|| synthesis_model.clone());
            (
                GroundingStatus::NotRequested,
                resolved_model,
                fallback_used,
                RequestOutcome::Cancelled,
            )
        }
        StreamSynthesisOutcome::Failed {
            error: err,
            synthesis_model: actual_model,
            fallback_used,
        } => {
            let outcome = error_request_outcome(&err);
            let resolved_model = actual_model.or_else(|| synthesis_model.clone());
            let _ = send_terminal_stream_event(
                &tx,
                PublicSearchStreamEvent::Error {
                    error: err.public_error(),
                },
                &cancellation,
                stage_deadline,
            )
            .await;
            (
                GroundingStatus::NoEvidence,
                resolved_model,
                fallback_used,
                outcome,
            )
        }
    };

    let grounding_label = match final_grounding {
        GroundingStatus::Grounded { .. } => "grounded",
        GroundingStatus::NoEvidence
        | GroundingStatus::LowCoverage
        | GroundingStatus::Unverified => "no_evidence",
        GroundingStatus::NotRequested => "not_requested",
    };
    metrics.observe_grounding(grounding_label);
    let stop_label = match stage.stop_reason {
        StopReason::TargetReached => "target_reached",
        StopReason::PlanExhausted => "converged",
        StopReason::BudgetExhausted { .. } | StopReason::CleanupPending { .. } => "budget_exceeded",
        StopReason::Timeout => "timeout",
        StopReason::Cancelled => "cancelled",
        StopReason::Failed => "error",
    };
    metrics.observe_stop_reason(stop_label);
    if let (Some(charge), Some(model)) = (provider_usage, emitted_model.as_deref()) {
        metrics.observe_llm_tokens(
            model,
            u64::try_from(charge.input_tokens).unwrap_or(0),
            u64::try_from(charge.output_tokens).unwrap_or(0),
        );
    }
    if let Some(enforcer) = &stream_budget.enforcer {
        if !stream_budget.budget_degraded && !synthesis_skipped {
            let billing = match provider_usage {
                Some(charge) if charge.input_tokens > 0 || charge.output_tokens > 0 => Some((
                    u64::try_from(charge.input_tokens).unwrap_or(0),
                    u64::try_from(charge.output_tokens).unwrap_or(0),
                    false,
                )),
                _ => {
                    let chars = emitted_chars.load(Ordering::Relaxed);
                    let est_out = crate::estimate_stream_output_tokens(chars);
                    (est_out > 0).then_some((0, est_out, true))
                }
            };
            if let Some((in_tok, out_tok, estimated)) = billing {
                record_synthesis_token_usage(
                    enforcer,
                    stream_budget.dynamic_policy.as_deref(),
                    &metrics,
                    &stream_budget.tenant_id,
                    &request_id,
                    &trace_id,
                    &stream_budget.policy_version,
                    emitted_model.as_deref().or(synthesis_model.as_deref()),
                    in_tok,
                    out_tok,
                    estimated,
                    &stream_budget.tenant_budget,
                )
                .await;
            }
        }
    }
    if let Some(sink) = &span_sink {
        let mut rt_sp = TraceSpanRecord {
            trace_id: enriched_ctx.trace_id.clone(),
            span_id: runtime_span_id,
            parent_span_id: enriched_ctx.span_id.clone(),
            request_id: enriched_ctx.request_id.clone(),
            service_name: "aginix".into(),
            operation_name: "aginix.runtime.search_stream".into(),
            span_kind: "internal".into(),
            tenant_fp,
            status_code: if stage.status == SearchStatus::Failed
                || matches!(
                    outcome,
                    RequestOutcome::Failed
                        | RequestOutcome::DependencyFailure
                        | RequestOutcome::Timeout
                ) {
                "error".into()
            } else {
                "ok".into()
            },
            http_status: None,
            start_time_us: runtime_start_us,
            duration_us: runtime_elapsed.as_micros().min(i64::MAX as u128) as i64,
            attributes: BTreeMap::new(),
        };
        rt_sp.set_attr(
            "aginix.iteration",
            SpanAttrValue::Int(i64::try_from(stage.iterations).unwrap_or(0)),
        );
        rt_sp.set_attr(
            "aginix.hit_count",
            SpanAttrValue::Int(i64::try_from(stage.hits.len()).unwrap_or(0)),
        );
        rt_sp.set_attr(
            "aginix.stop_reason",
            SpanAttrValue::String(stop_label.into()),
        );
        rt_sp.set_attr(
            "aginix.grounding",
            SpanAttrValue::String(grounding_label.into()),
        );
        if let Some(model) = &emitted_model {
            rt_sp.set_attr(
                "aginix.synthesis_model",
                SpanAttrValue::String(model.clone()),
            );
            rt_sp.set_attr(
                "aginix.model.fallback_used",
                SpanAttrValue::Bool(emitted_fallback_used),
            );
        } else if emitted_fallback_used {
            rt_sp.set_attr("aginix.model.fallback_used", SpanAttrValue::Bool(true));
        }
        if let Some(charge) = provider_usage {
            rt_sp.set_attr(
                "aginix.prompt_tokens",
                SpanAttrValue::Int(i64::try_from(charge.input_tokens).unwrap_or(0)),
            );
            rt_sp.set_attr(
                "aginix.completion_tokens",
                SpanAttrValue::Int(i64::try_from(charge.output_tokens).unwrap_or(0)),
            );
        }
        let _ = sink.try_record(rt_sp);
    }
    outcome
}

enum StreamSendOutcome {
    Sent,
    Cancelled,
    TimedOut,
}

async fn send_stream_event(
    tx: &tokio::sync::mpsc::Sender<PublicSearchStreamEvent>,
    event: PublicSearchStreamEvent,
    cancellation: &CancellationToken,
    deadline: Option<Instant>,
) -> StreamSendOutcome {
    if cancellation.is_cancelled() {
        return StreamSendOutcome::Cancelled;
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return StreamSendOutcome::TimedOut;
    }
    match deadline {
        Some(deadline_instant) => {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => StreamSendOutcome::Cancelled,
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline_instant)) => {
                    StreamSendOutcome::TimedOut
                }
                res = tx.send(event) => match res {
                    Ok(()) => StreamSendOutcome::Sent,
                    Err(_) => {
                        cancellation.cancel();
                        StreamSendOutcome::Cancelled
                    }
                }
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => StreamSendOutcome::Cancelled,
                res = tx.send(event) => match res {
                    Ok(()) => StreamSendOutcome::Sent,
                    Err(_) => {
                        cancellation.cancel();
                        StreamSendOutcome::Cancelled
                    }
                }
            }
        }
    }
}

async fn send_terminal_stream_event(
    tx: &tokio::sync::mpsc::Sender<PublicSearchStreamEvent>,
    event: PublicSearchStreamEvent,
    cancellation: &CancellationToken,
    deadline: Option<Instant>,
) -> StreamSendOutcome {
    if cancellation.is_cancelled() {
        return StreamSendOutcome::Cancelled;
    }
    match tx.try_send(event) {
        Ok(()) => StreamSendOutcome::Sent,
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            cancellation.cancel();
            StreamSendOutcome::Cancelled
        }
        Err(tokio::sync::mpsc::error::TrySendError::Full(event)) => {
            send_stream_event(tx, event, cancellation, deadline).await
        }
    }
}

fn estimated_hits_bytes(request_id: &str, trace_id: &str, hits: &[SearchHit]) -> usize {
    let mut bytes = 256usize;
    bytes = bytes.saturating_add(encoded_string_bytes(request_id));
    bytes = bytes.saturating_add(encoded_string_bytes(trace_id));
    for hit in hits {
        bytes = bytes
            .saturating_add(encoded_string_bytes(&hit.document.id))
            .saturating_add(encoded_string_bytes(&hit.document.title))
            .saturating_add(encoded_string_bytes(&hit.document.content))
            .saturating_add(
                hit.document
                    .space_id
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(
                hit.document
                    .folder_id
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(
                hit.document
                    .source_url
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(encoded_string_bytes(&hit.matched_query))
            .saturating_add(encoded_string_bytes(&hit.provenance.backend))
            .saturating_add(
                hit.provenance
                    .index_version
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(64);
        for (key, value) in &hit.document.metadata {
            bytes = bytes
                .saturating_add(encoded_string_bytes(key))
                .saturating_add(encoded_string_bytes(value));
        }
    }
    bytes
}

/// Applies Delivery-owned body and cost limits before Core invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryAdmissionPolicy {
    /// Existing request-level query, result, identity, trace and deadline policy.
    pub request: DeliveryRequestPolicy,
    /// Maximum encoded request body size in bytes.
    pub max_body_bytes: usize,
    /// Maximum quota cost admitted for one request.
    pub max_quota_cost: usize,
}

impl Default for DeliveryAdmissionPolicy {
    fn default() -> Self {
        Self {
            request: DeliveryRequestPolicy::default(),
            max_body_bytes: 256 * 1024,
            max_quota_cost: 100,
        }
    }
}

impl DeliveryAdmissionPolicy {
    /// Validates policy configuration.
    pub fn validate_policy(&self) -> Result<()> {
        if self.max_body_bytes == 0 || self.max_quota_cost == 0 {
            return Err(AginixError::InvalidRequest(
                "delivery admission limits must be greater than zero".into(),
            ));
        }
        if self.request.max_query_bytes == 0
            || self.request.max_limit == 0
            || self.request.max_timeout.is_zero()
        {
            return Err(AginixError::InvalidRequest(
                "delivery request limits must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Validates the raw body and the Core request before any expensive work starts.
    pub fn validate(
        &self,
        request: &SearchRequest,
        body_bytes: usize,
        quota_cost: usize,
    ) -> Result<()> {
        self.validate_policy()?;
        if body_bytes > self.max_body_bytes {
            return Err(AginixError::BudgetExceeded);
        }
        if quota_cost == 0 || quota_cost > self.max_quota_cost {
            return Err(AginixError::BudgetExceeded);
        }
        self.request.validate(request)
    }

    /// Computes the least-permissive budget across service, tenant, request and adapter policy.
    pub fn effective_budget(
        service: Budget,
        tenant: Budget,
        request: Budget,
        adapter: Budget,
    ) -> Budget {
        Budget {
            max_iterations: service
                .max_iterations
                .min(tenant.max_iterations)
                .min(request.max_iterations)
                .min(adapter.max_iterations),
            max_tasks: service
                .max_tasks
                .min(tenant.max_tasks)
                .min(request.max_tasks)
                .min(adapter.max_tasks),
            max_candidates: service
                .max_candidates
                .min(tenant.max_candidates)
                .min(request.max_candidates)
                .min(adapter.max_candidates),
        }
    }
}

/// Tenant-scoped quota and fixed-window rate-limit policy for a local Delivery fake.
///
/// `InMemoryQuota` is deterministic and useful for contract tests or a single-process staging
/// adapter. It is not a distributed production limiter; production traffic requires an approved
/// shared backend with atomic reservation and fail-closed behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaPolicy {
    /// Maximum accepted requests in one fixed window per tenant.
    pub max_requests_per_window: usize,
    /// Fixed rate-limit window.
    pub window: Duration,
    /// Maximum concurrently admitted requests per tenant.
    pub max_concurrent_requests: usize,
    /// Maximum cost of one request.
    pub max_cost_per_request: usize,
}

impl Default for QuotaPolicy {
    fn default() -> Self {
        Self {
            max_requests_per_window: 600,
            window: Duration::from_secs(60),
            max_concurrent_requests: 32,
            max_cost_per_request: 100,
        }
    }
}

impl QuotaPolicy {
    /// Validates quota configuration.
    pub fn validate(&self) -> Result<()> {
        if self.max_requests_per_window == 0
            || self.window.is_zero()
            || self.max_concurrent_requests == 0
            || self.max_cost_per_request == 0
        {
            return Err(AginixError::InvalidRequest(
                "quota limits must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// Inputs used by a quota limiter. The tenant comes from a verified policy context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaRequest<'a> {
    /// Verified tenant identifier.
    pub tenant_id: &'a str,
    /// Bounded, caller-independent cost assigned by Delivery.
    pub cost: usize,
    /// Clock supplied by the caller to make local fakes deterministic.
    pub now: Instant,
}

impl<'a> QuotaRequest<'a> {
    /// Creates a quota request from a Core request without trusting caller-provided tenant data.
    pub fn from_search_request(request: &'a SearchRequest, cost: usize) -> Result<Self> {
        request.context.require_verified()?;
        let Some(tenant_id) = request.context.tenant_id() else {
            return Err(AginixError::Unauthorized);
        };
        if tenant_id.is_empty() || cost == 0 {
            return Err(AginixError::InvalidRequest(
                "quota request must contain a tenant and positive cost".into(),
            ));
        }
        Ok(Self {
            tenant_id,
            cost,
            now: Instant::now(),
        })
    }
}

/// Why a quota acquisition was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaRejection {
    /// The request cost is above the tenant policy.
    CostExceeded,
    /// The tenant has no remaining request slots in the current window.
    RateLimited,
    /// The tenant has reached its active request limit.
    ConcurrencyLimited,
    /// The shared quota backend could not make an atomic decision.
    BackendUnavailable,
}

/// Result of a quota acquisition attempt.
pub enum QuotaAcquisition {
    /// The request owns an active reservation until the lease is dropped.
    Allowed {
        /// RAII reservation that releases active concurrency on every path.
        lease: QuotaLease,
        /// Requests remaining in the current fixed window.
        remaining_requests: usize,
    },
    /// The request must not enter Core.
    Rejected {
        /// Stable rejection category.
        reason: QuotaRejection,
        /// Suggested delay, when a fixed-window retry is meaningful.
        retry_after: Option<Duration>,
    },
}

impl fmt::Debug for QuotaAcquisition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed {
                remaining_requests, ..
            } => formatter
                .debug_struct("Allowed")
                .field("remaining_requests", remaining_requests)
                .finish(),
            Self::Rejected {
                reason,
                retry_after,
            } => formatter
                .debug_struct("Rejected")
                .field("reason", reason)
                .field("retry_after", retry_after)
                .finish(),
        }
    }
}

impl QuotaAcquisition {
    /// Returns whether the request was admitted.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    /// Maps a rejected acquisition to a safe Core error.
    pub fn into_result(self) -> Result<QuotaLease> {
        match self {
            Self::Allowed { lease, .. } => Ok(lease),
            Self::Rejected { reason, .. } => match reason {
                QuotaRejection::CostExceeded => Err(AginixError::BudgetExceeded),
                QuotaRejection::RateLimited | QuotaRejection::ConcurrencyLimited => {
                    Err(AginixError::BudgetExceeded)
                }
                QuotaRejection::BackendUnavailable => Err(AginixError::AdapterFailure(
                    AdapterError::new(AdapterErrorKind::Server, "quota backend is unavailable"),
                )),
            },
        }
    }
}

/// Contract implemented by Delivery quota backends.
pub trait QuotaLimiter: Send + Sync {
    /// Atomically admits a bounded request or returns a safe rejection.
    fn acquire<'a>(&'a self, request: QuotaRequest<'a>) -> BoxFuture<'a, QuotaAcquisition>;

    /// Returns the baseline [`QuotaPolicy`] when this limiter supports per-tenant overrides.
    fn base_policy(&self) -> Option<QuotaPolicy> {
        None
    }

    /// Atomically admits a bounded request using an optional per-tenant [`QuotaPolicy`] override.
    fn acquire_with_policy<'a>(
        &'a self,
        request: QuotaRequest<'a>,
        _policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, QuotaAcquisition> {
        self.acquire(request)
    }

    /// Returns a read-only point-in-time quota snapshot for `tenant_id` when supported.
    fn snapshot<'a>(&'a self, _tenant_id: &'a str) -> BoxFuture<'a, Result<Option<QuotaSnapshot>>> {
        Box::pin(async { Ok(None) })
    }

    /// Returns a read-only point-in-time quota snapshot for `tenant_id` using an optional per-tenant
    /// [`QuotaPolicy`] override.
    fn snapshot_with_policy<'a>(
        &'a self,
        tenant_id: &'a str,
        _policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, Result<Option<QuotaSnapshot>>> {
        self.snapshot(tenant_id)
    }

    /// Reports whether this limiter can make reliable admission decisions.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

struct QuotaState {
    window_started: Instant,
    requests: usize,
    active: usize,
}

struct QuotaInner {
    policy: QuotaPolicy,
    tenants: Mutex<BTreeMap<String, QuotaState>>,
}

/// Local quota limiter with atomic-in-process reservation and RAII release.
#[derive(Clone)]
pub struct InMemoryQuota {
    inner: Arc<QuotaInner>,
}

impl fmt::Debug for InMemoryQuota {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InMemoryQuota")
            .field("policy", &self.inner.policy)
            .finish()
    }
}

impl InMemoryQuota {
    /// Creates a local limiter after validating its policy.
    pub fn new(policy: QuotaPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            inner: Arc::new(QuotaInner {
                policy,
                tenants: Mutex::new(BTreeMap::new()),
            }),
        })
    }
}

impl Default for InMemoryQuota {
    fn default() -> Self {
        Self::new(QuotaPolicy::default()).expect("default quota policy is valid")
    }
}

impl QuotaLimiter for InMemoryQuota {
    fn base_policy(&self) -> Option<QuotaPolicy> {
        Some(self.inner.policy)
    }

    fn acquire<'a>(&'a self, request: QuotaRequest<'a>) -> BoxFuture<'a, QuotaAcquisition> {
        self.acquire_with_policy(request, None)
    }

    fn acquire_with_policy<'a>(
        &'a self,
        request: QuotaRequest<'a>,
        policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, QuotaAcquisition> {
        let policy = policy_override.unwrap_or(self.inner.policy);
        if policy.validate().is_err() {
            return Box::pin(async {
                QuotaAcquisition::Rejected {
                    reason: QuotaRejection::CostExceeded,
                    retry_after: None,
                }
            });
        }
        if request.tenant_id.is_empty() || request.cost == 0 {
            return Box::pin(async {
                QuotaAcquisition::Rejected {
                    reason: QuotaRejection::CostExceeded,
                    retry_after: None,
                }
            });
        }
        if request.cost > policy.max_cost_per_request {
            return Box::pin(async {
                QuotaAcquisition::Rejected {
                    reason: QuotaRejection::CostExceeded,
                    retry_after: None,
                }
            });
        }
        let mut tenants = self
            .inner
            .tenants
            .lock()
            .expect("quota mutex is not poisoned");
        let state = tenants
            .entry(request.tenant_id.to_owned())
            .or_insert(QuotaState {
                window_started: request.now,
                requests: 0,
                active: 0,
            });
        let window_end = state.window_started.checked_add(policy.window);
        if window_end.is_some_and(|end| request.now >= end) {
            state.window_started = request.now;
            state.requests = 0;
        }
        if state.active >= policy.max_concurrent_requests {
            return Box::pin(async {
                QuotaAcquisition::Rejected {
                    reason: QuotaRejection::ConcurrencyLimited,
                    retry_after: None,
                }
            });
        }
        if state.requests >= policy.max_requests_per_window {
            let retry_after = state
                .window_started
                .checked_add(policy.window)
                .and_then(|end| end.checked_duration_since(request.now));
            return Box::pin(async move {
                QuotaAcquisition::Rejected {
                    reason: QuotaRejection::RateLimited,
                    retry_after,
                }
            });
        }
        state.requests += 1;
        state.active += 1;
        let remaining_requests = policy.max_requests_per_window - state.requests;
        drop(tenants);
        let lease = QuotaLease::local(self.inner.clone(), request.tenant_id.to_owned());
        Box::pin(async move {
            QuotaAcquisition::Allowed {
                lease,
                remaining_requests,
            }
        })
    }

    fn snapshot<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Option<QuotaSnapshot>>> {
        self.snapshot_with_policy(tenant_id, None)
    }

    fn snapshot_with_policy<'a>(
        &'a self,
        tenant_id: &'a str,
        policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, Result<Option<QuotaSnapshot>>> {
        let policy = policy_override.unwrap_or(self.inner.policy);
        if let Err(err) = policy.validate() {
            return Box::pin(async move { Err(err) });
        }
        let now = Instant::now();
        let tenants = self
            .inner
            .tenants
            .lock()
            .expect("quota mutex is not poisoned");
        let (current_requests, window_remaining_secs, active_leases) = match tenants.get(tenant_id)
        {
            Some(state) => {
                let window_end = state.window_started.checked_add(policy.window);
                if window_end.is_some_and(|end| now >= end) {
                    (0, 0, state.active)
                } else {
                    let remaining = window_end
                        .and_then(|end| end.checked_duration_since(now))
                        .map_or(0, |d| d.as_secs());
                    (state.requests, remaining, state.active)
                }
            }
            None => (0, 0, 0),
        };
        let snapshot = QuotaSnapshot {
            tenant_id: tenant_id.to_owned(),
            window_secs: policy.window.as_secs(),
            window_remaining_secs,
            max_requests: policy.max_requests_per_window,
            current_requests,
            max_active: policy.max_concurrent_requests,
            active_leases,
        };
        Box::pin(async move { Ok(Some(snapshot)) })
    }
}

enum LeaseRelease {
    Sync(Box<dyn FnOnce() + Send>),
    Async(Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>),
}

/// RAII reservation held while a request is in flight.
///
/// Call [`Self::release`] on the normal async completion path for deterministic remote cleanup;
/// dropping the lease early falls back to an idempotent asynchronous release task.
pub struct QuotaLease {
    release: Option<LeaseRelease>,
}

impl fmt::Debug for QuotaLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuotaLease")
            .field("active", &self.release.is_some())
            .finish()
    }
}

impl QuotaLease {
    fn local(inner: Arc<QuotaInner>, tenant_id: String) -> Self {
        Self {
            release: Some(LeaseRelease::Sync(Box::new(move || {
                let Ok(mut tenants) = inner.tenants.lock() else {
                    return;
                };
                if let Some(state) = tenants.get_mut(&tenant_id) {
                    state.active = state.active.saturating_sub(1);
                }
            }))),
        }
    }

    /// Creates a lease backed by an external asynchronous atomic quota reservation.
    pub(crate) fn external_async(
        release: impl FnOnce() -> BoxFuture<'static, ()> + Send + 'static,
    ) -> Self {
        Self {
            release: Some(LeaseRelease::Async(Box::new(release))),
        }
    }

    /// Deterministically releases the quota reservation before the caller returns.
    pub async fn release(mut self) {
        if let Some(release) = self.release.take() {
            match release {
                LeaseRelease::Sync(callback) => callback(),
                LeaseRelease::Async(future_fn) => future_fn().await,
            }
        }
    }
}

impl Drop for QuotaLease {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            match release {
                LeaseRelease::Sync(callback) => callback(),
                LeaseRelease::Async(future_fn) => {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(future_fn());
                    }
                }
            }
        }
    }
}

/// Delivery-owned request limits applied before invoking the Core runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryRequestPolicy {
    /// Maximum request query byte length.
    pub max_query_bytes: usize,
    /// Maximum number of hits requested by the caller.
    pub max_limit: usize,
    /// Maximum request deadline accepted by the service.
    pub max_timeout: Duration,
}

impl Default for DeliveryRequestPolicy {
    fn default() -> Self {
        Self {
            max_query_bytes: 16 * 1024,
            max_limit: 100,
            max_timeout: Duration::from_secs(30),
        }
    }
}

impl DeliveryRequestPolicy {
    /// Validates the authenticated, bounded request before Core invocation.
    pub fn validate(&self, request: &SearchRequest) -> Result<()> {
        if self.max_query_bytes == 0
            || self.max_limit == 0
            || self.max_timeout.is_zero()
            || request.query.len() > self.max_query_bytes
            || request.limit == 0
            || request.limit > self.max_limit
        {
            return Err(AginixError::InvalidRequest(
                "delivery request exceeds configured limits".into(),
            ));
        }
        request.context.require_verified()?;
        if request.trace_context.is_process_local() {
            return Err(AginixError::InvalidRequest(
                "delivery requests require issued request and trace identifiers".into(),
            ));
        }
        let Some(deadline) = request.deadline else {
            return Err(AginixError::InvalidRequest(
                "delivery requests require an absolute deadline".into(),
            ));
        };
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(AginixError::InvalidRequest(
                "delivery request deadline has elapsed".into(),
            ));
        };
        if remaining.is_zero() || remaining > self.max_timeout {
            return Err(AginixError::InvalidRequest(
                "delivery request deadline exceeds configured timeout".into(),
            ));
        }
        Ok(())
    }
}

/// Safe delivery response. It intentionally has no internal error field.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicSearchResponse {
    /// Request identifier returned for support correlation.
    pub request_id: String,
    /// Trace identifier returned for distributed tracing correlation.
    pub trace_id: String,
    /// Ranked, already projected hits.
    pub hits: Vec<SearchHit>,
    /// Optional answer after grounding and data policy checks.
    pub answer: Option<String>,
    /// Answer source citations.
    pub citations: Vec<crate::Citation>,
    /// Answer evidence state.
    pub grounding: GroundingStatus,
    /// Core terminal status.
    pub status: SearchStatus,
    /// Core stop reason.
    pub stop_reason: StopReason,
    /// Safe public error projection.
    pub error: Option<PublicError>,
    /// Optional redacted model identifier that synthesized the grounded answer.
    pub synthesis_model: Option<String>,
    /// Whether a fallback model handled synthesis after a primary fault.
    pub fallback_used: bool,
    /// Optional aggregated token and resource accounting for diagnostics.
    pub resource_usage: Option<Box<crate::ResourceUsage>>,
    /// Whether LLM answer synthesis was skipped due to tenant token budget degradation.
    pub budget_degraded: bool,
}

/// Incremental SSE event emitted by [`DeliveryService::search_stream`].
#[derive(Clone, PartialEq)]
pub enum PublicSearchStreamEvent {
    /// Initial correlation metadata sent as the first SSE frame.
    Meta {
        /// Request identifier for support correlation.
        request_id: String,
        /// Distributed trace identifier.
        trace_id: String,
    },
    /// Ranked, governance-projected hits emitted immediately after retrieval and rerank.
    Hits {
        /// Ranked hits with the same structure as [`PublicSearchResponse::hits`].
        hits: Vec<SearchHit>,
    },
    /// Verified incremental text fragment from streaming answer synthesis.
    Delta {
        /// Incremental UTF-8 answer text validated by [`crate::InlineCitationGuard`].
        text: String,
    },
    /// Terminal completion event with authoritative citations and resource accounting.
    Done {
        /// Core terminal status.
        status: SearchStatus,
        /// Core stop reason.
        stop_reason: StopReason,
        /// Final answer grounding status.
        grounding: GroundingStatus,
        /// Authoritative citations mapped from inline `[n]` markers.
        citations: Vec<Citation>,
        /// Optional redacted synthesis model identifier.
        synthesis_model: Option<String>,
        /// Whether a fallback model handled synthesis.
        fallback_used: bool,
        /// Optional aggregated token and resource accounting.
        resource_usage: Option<Box<crate::ResourceUsage>>,
        /// Whether synthesis was skipped due to token budget degradation.
        budget_degraded: bool,
    },
    /// Terminal grounding rejection instructing clients to retract streamed answer text while keeping `hits`.
    GroundingRejected {
        /// Machine-readable rejection reason.
        reason: String,
        /// Core terminal status.
        status: SearchStatus,
        /// Core stop reason.
        stop_reason: StopReason,
        /// Resulting grounding status.
        grounding: GroundingStatus,
        /// Optional redacted synthesis model identifier.
        synthesis_model: Option<String>,
        /// Optional aggregated token and resource accounting.
        resource_usage: Option<Box<crate::ResourceUsage>>,
    },
    /// Terminal sanitized error event.
    Error {
        /// Safe public error projection.
        error: PublicError,
    },
}

impl fmt::Debug for PublicSearchStreamEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Meta {
                request_id,
                trace_id,
            } => formatter
                .debug_struct("PublicSearchStreamEvent::Meta")
                .field("request_id", request_id)
                .field("trace_id", trace_id)
                .finish(),
            Self::Hits { hits } => formatter
                .debug_struct("PublicSearchStreamEvent::Hits")
                .field("hit_count", &hits.len())
                .finish(),
            Self::Delta { text } => formatter
                .debug_struct("PublicSearchStreamEvent::Delta")
                .field("bytes", &text.len())
                .field("text", &"<redacted>")
                .finish(),
            Self::Done {
                status,
                stop_reason,
                grounding,
                citations,
                synthesis_model,
                fallback_used,
                resource_usage,
                budget_degraded,
            } => formatter
                .debug_struct("PublicSearchStreamEvent::Done")
                .field("status", status)
                .field("stop_reason", stop_reason)
                .field("grounding", grounding)
                .field("citation_count", &citations.len())
                .field("synthesis_model", synthesis_model)
                .field("fallback_used", fallback_used)
                .field("resource_usage", resource_usage)
                .field("budget_degraded", budget_degraded)
                .finish(),
            Self::GroundingRejected {
                reason,
                status,
                stop_reason,
                grounding,
                synthesis_model,
                resource_usage,
            } => formatter
                .debug_struct("PublicSearchStreamEvent::GroundingRejected")
                .field("reason", reason)
                .field("status", status)
                .field("stop_reason", stop_reason)
                .field("grounding", grounding)
                .field("synthesis_model", synthesis_model)
                .field("resource_usage", resource_usage)
                .finish(),
            Self::Error { error } => formatter
                .debug_struct("PublicSearchStreamEvent::Error")
                .field("error", error)
                .finish(),
        }
    }
}

impl PublicSearchResponse {
    /// Projects an internal response into the delivery contract.
    pub fn from_core(response: SearchResponse) -> Self {
        let request_id = response.trace.context.request_id().to_owned();
        let trace_id = response.trace.context.trace_id().to_owned();
        let policy = DataGovernancePolicy::production_strict();
        match Self::from_core_with_policy(response, &policy) {
            Ok(response) => response,
            Err(error) => Self::governance_failure(request_id, trace_id, error),
        }
    }

    /// Projects an internal response with an explicitly approved data policy.
    pub fn from_core_with_policy(
        response: SearchResponse,
        policy: &DataGovernancePolicy,
    ) -> Result<Self> {
        policy.validate()?;
        let request_id = response.trace.context.request_id().to_owned();
        let trace_id = response.trace.context.trace_id().to_owned();
        let error = response.public_error();
        let hits = policy.project_hits(response.hits)?;
        let citations = policy.project_citations(response.citations);
        let has_grounded_answer = grounded_answer_matches_hits(
            response.answer.as_deref(),
            &response.grounding,
            &citations,
            &hits,
        );
        let grounding = if has_grounded_answer {
            response.grounding
        } else if response.answer.is_some() {
            GroundingStatus::NoEvidence
        } else {
            response.grounding
        };
        Ok(Self {
            request_id,
            trace_id,
            hits,
            answer: if has_grounded_answer {
                policy.project_answer(response.answer)
            } else {
                None
            },
            citations: if has_grounded_answer {
                citations
            } else {
                Vec::new()
            },
            grounding,
            status: response.status,
            stop_reason: response.stop_reason,
            error,
            synthesis_model: response.synthesis_model,
            fallback_used: response.fallback_used,
            resource_usage: response.resource_usage.map(Box::new),
            budget_degraded: false,
        })
    }

    /// Projects and conservatively bounds a response before it crosses Delivery.
    pub fn from_core_with_policy_and_limit(
        response: SearchResponse,
        policy: &DataGovernancePolicy,
        max_response_bytes: usize,
    ) -> Result<Self> {
        if max_response_bytes == 0 {
            return Err(AginixError::InvalidRequest(
                "delivery response limit must be greater than zero".into(),
            ));
        }
        let response = Self::from_core_with_policy(response, policy)?;
        response.bound(max_response_bytes)
    }

    fn bound(mut self, max_response_bytes: usize) -> Result<Self> {
        while estimated_response_bytes(&self) > max_response_bytes && !self.hits.is_empty() {
            self.hits.pop();
        }
        if self.answer.is_some()
            && !grounded_answer_matches_hits(
                self.answer.as_deref(),
                &self.grounding,
                &self.citations,
                &self.hits,
            )
        {
            self.answer = None;
            self.citations.clear();
            self.grounding = GroundingStatus::NoEvidence;
        }
        if estimated_response_bytes(&self) > max_response_bytes {
            self.answer = None;
            self.citations.clear();
            self.grounding = GroundingStatus::NoEvidence;
        }
        if estimated_response_bytes(&self) > max_response_bytes {
            self.hits.clear();
        }
        if estimated_response_bytes(&self) > max_response_bytes {
            return Err(AginixError::BudgetExceeded);
        }
        Ok(self)
    }

    fn governance_failure(request_id: String, trace_id: String, error: AginixError) -> Self {
        Self {
            request_id,
            trace_id,
            hits: Vec::new(),
            answer: None,
            citations: Vec::new(),
            grounding: GroundingStatus::NoEvidence,
            status: SearchStatus::Failed,
            stop_reason: StopReason::Failed,
            error: Some(error.public_error()),
            synthesis_model: None,
            fallback_used: false,
            resource_usage: None,
            budget_degraded: false,
        }
    }

    /// Returns the stable HTTP status code a framework adapter should use.
    pub fn http_status(&self) -> u16 {
        if let Some(error) = self.error {
            return public_error_status(error.code);
        }
        match self.status {
            SearchStatus::Completed => 200,
            SearchStatus::Partial => 206,
            SearchStatus::Cancelled => 499,
            SearchStatus::Failed => 500,
        }
    }
}

fn grounded_answer_matches_hits(
    answer: Option<&str>,
    grounding: &GroundingStatus,
    citations: &[crate::Citation],
    hits: &[SearchHit],
) -> bool {
    answer.is_some()
        && matches!(
            grounding,
            GroundingStatus::Grounded { citation_count }
                if *citation_count > 0 && *citation_count == citations.len()
        )
        && citations.iter().all(|citation| {
            hits.iter()
                .any(|hit| hit.document.id == citation.document_id)
        })
}

fn estimated_response_bytes(response: &PublicSearchResponse) -> usize {
    let mut bytes = 256usize;
    bytes = bytes.saturating_add(encoded_string_bytes(&response.request_id));
    bytes = bytes.saturating_add(encoded_string_bytes(&response.trace_id));
    bytes = bytes.saturating_add(response.answer.as_deref().map_or(0, encoded_string_bytes));
    for hit in &response.hits {
        bytes = bytes
            .saturating_add(encoded_string_bytes(&hit.document.id))
            .saturating_add(encoded_string_bytes(&hit.document.title))
            .saturating_add(encoded_string_bytes(&hit.document.content))
            .saturating_add(
                hit.document
                    .space_id
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(
                hit.document
                    .folder_id
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(
                hit.document
                    .source_url
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(encoded_string_bytes(&hit.matched_query))
            .saturating_add(encoded_string_bytes(&hit.provenance.backend))
            .saturating_add(
                hit.provenance
                    .index_version
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(64);
        for (key, value) in &hit.document.metadata {
            bytes = bytes
                .saturating_add(encoded_string_bytes(key))
                .saturating_add(encoded_string_bytes(value));
        }
        for query in &hit.provenance.matched_queries {
            bytes = bytes.saturating_add(encoded_string_bytes(query));
        }
    }
    for citation in &response.citations {
        bytes = bytes
            .saturating_add(encoded_string_bytes(&citation.document_id))
            .saturating_add(encoded_string_bytes(&citation.backend))
            .saturating_add(
                citation
                    .index_version
                    .as_deref()
                    .map_or(0, encoded_string_bytes),
            )
            .saturating_add(32);
    }
    // String estimates include quotes and worst-case JSON escaping; the fixed envelope covers
    // status, grounding, error, numeric fields and separators.
    bytes
}

fn encoded_string_bytes(value: &str) -> usize {
    value.len().saturating_mul(6).saturating_add(2)
}

fn public_error_status(code: PublicErrorCode) -> u16 {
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

/// Fixed safe message for a public error code.
pub fn public_error_message(code: PublicErrorCode) -> &'static str {
    match code {
        PublicErrorCode::InvalidRequest => "request is invalid",
        PublicErrorCode::Unauthorized => "request is not authorized",
        PublicErrorCode::Cancelled => "request was cancelled",
        PublicErrorCode::Timeout => "request timed out",
        PublicErrorCode::BudgetExceeded => "request limit was exceeded",
        PublicErrorCode::InvalidToolCall => "tool call was rejected",
        PublicErrorCode::DependencyFailure => "dependency is unavailable",
        PublicErrorCode::InternalFailure => "internal failure",
    }
}

/// Fixed readiness failure categories safe to expose to operational callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessFailure {
    /// Configuration or secret injection is incomplete.
    Configuration,
    /// Identity or policy issuer is unavailable.
    IdentityProvider,
    /// Shared quota backend is unavailable or cannot make atomic decisions.
    QuotaBackend,
    /// Search backend is unavailable or cannot enforce scope.
    SearchBackend,
    /// Model provider is unavailable.
    ModelProvider,
    /// Required audit sink is unavailable.
    AuditSink,
    /// Service is draining during graceful shutdown.
    Draining,
}

/// Liveness/readiness state independent of an HTTP framework.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// Process is able to serve traffic.
    Ready,
    /// Process is alive but must not receive new traffic.
    NotReady(ReadinessFailure),
}

impl Readiness {
    /// Returns the standard status code for the readiness endpoint.
    pub fn http_status(self) -> u16 {
        match self {
            Self::Ready => 200,
            Self::NotReady(_) => 503,
        }
    }

    /// Aggregates required dependency probes into one safe readiness state.
    ///
    /// Probe order is preserved for deterministic failure reporting. Callers should place
    /// configuration and identity probes before optional dependencies so the first failure is the
    /// most actionable one.
    pub fn aggregate<'a, I>(probes: I) -> Self
    where
        I: IntoIterator<Item = &'a dyn ReadinessProbe>,
    {
        for probe in probes {
            if let Err(failure) = probe.check() {
                return Self::NotReady(failure);
            }
        }
        Self::Ready
    }
}

/// Framework-independent required dependency readiness probe.
pub trait ReadinessProbe: Send + Sync {
    /// Returns a fixed, externally safe failure category when the dependency is unavailable.
    fn check(&self) -> std::result::Result<(), ReadinessFailure>;
}

/// Process lifecycle state used by Delivery adapters during graceful shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainState {
    /// New requests may be admitted.
    Running,
    /// New requests are rejected while accepted requests drain.
    Draining,
    /// The process has stopped accepting and completing service work.
    Stopped,
}

/// Reason a Delivery request could not enter the lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleError {
    /// Shutdown has started and new traffic must be drained elsewhere.
    Draining,
    /// The process has stopped.
    Stopped,
}

impl LifecycleError {
    /// Returns the safe readiness category represented by this lifecycle failure.
    pub fn readiness(self) -> ReadinessFailure {
        ReadinessFailure::Draining
    }
}

const RUNNING: u8 = 0;
const DRAINING: u8 = 1;
const STOPPED: u8 = 2;

/// Tracks admission and in-flight request count without binding Core to an async runtime.
#[derive(Debug)]
pub struct DeliveryLifecycle {
    state: AtomicU8,
    active_requests: AtomicUsize,
}

impl Default for DeliveryLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl DeliveryLifecycle {
    /// Creates a lifecycle in the Running state.
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(RUNNING),
            active_requests: AtomicUsize::new(0),
        }
    }

    /// Returns the current lifecycle state.
    pub fn state(&self) -> DrainState {
        match self.state.load(Ordering::Acquire) {
            RUNNING => DrainState::Running,
            DRAINING => DrainState::Draining,
            _ => DrainState::Stopped,
        }
    }

    /// Attempts to admit one request and returns a lease released on drop.
    pub fn try_begin(&self) -> std::result::Result<InFlightRequest<'_>, LifecycleError> {
        if self.state.load(Ordering::Acquire) != RUNNING {
            return Err(self.lifecycle_error());
        }
        self.active_requests.fetch_add(1, Ordering::AcqRel);
        if self.state.load(Ordering::Acquire) != RUNNING {
            self.active_requests.fetch_sub(1, Ordering::AcqRel);
            return Err(self.lifecycle_error());
        }
        Ok(InFlightRequest {
            lifecycle: self,
            released: false,
        })
    }

    /// Owned variant of [`Self::try_begin`] for spawned streaming producer tasks.
    pub(crate) fn try_begin_owned(
        self: &Arc<Self>,
    ) -> std::result::Result<OwnedInFlightRequest, LifecycleError> {
        if self.state.load(Ordering::Acquire) != RUNNING {
            return Err(self.lifecycle_error());
        }
        self.active_requests.fetch_add(1, Ordering::AcqRel);
        if self.state.load(Ordering::Acquire) != RUNNING {
            self.active_requests.fetch_sub(1, Ordering::AcqRel);
            return Err(self.lifecycle_error());
        }
        Ok(OwnedInFlightRequest {
            lifecycle: Arc::clone(self),
            released: false,
        })
    }

    /// Transitions the process to Draining. Existing requests remain admitted.
    pub fn begin_draining(&self) {
        let _ = self
            .state
            .compare_exchange(RUNNING, DRAINING, Ordering::AcqRel, Ordering::Acquire);
    }

    /// Transitions the process to Stopped and rejects all subsequent requests.
    pub fn stop(&self) {
        self.state.store(STOPPED, Ordering::Release);
    }

    /// Returns the number of requests whose leases have not been released.
    pub fn active_requests(&self) -> usize {
        self.active_requests.load(Ordering::Acquire)
    }

    /// Returns readiness for the process lifecycle alone.
    pub fn readiness(&self) -> Readiness {
        match self.state() {
            DrainState::Running => Readiness::Ready,
            DrainState::Draining | DrainState::Stopped => {
                Readiness::NotReady(ReadinessFailure::Draining)
            }
        }
    }

    fn lifecycle_error(&self) -> LifecycleError {
        match self.state() {
            DrainState::Stopped => LifecycleError::Stopped,
            DrainState::Draining | DrainState::Running => LifecycleError::Draining,
        }
    }
}

/// Lease for one accepted Delivery request.
#[derive(Debug)]
pub struct InFlightRequest<'a> {
    lifecycle: &'a DeliveryLifecycle,
    released: bool,
}

impl InFlightRequest<'_> {
    /// Explicitly releases the request slot before the lease is dropped.
    pub fn release(mut self) {
        self.release_once();
    }
}

impl Drop for InFlightRequest<'_> {
    fn drop(&mut self) {
        self.release_once();
    }
}

impl InFlightRequest<'_> {
    fn release_once(&mut self) {
        if !self.released {
            self.lifecycle
                .active_requests
                .fetch_sub(1, Ordering::AcqRel);
            self.released = true;
        }
    }
}

/// Owned RAII in-flight lifecycle guard for spawned streaming tasks.
#[derive(Debug)]
pub(crate) struct OwnedInFlightRequest {
    lifecycle: Arc<DeliveryLifecycle>,
    released: bool,
}

impl Drop for OwnedInFlightRequest {
    fn drop(&mut self) {
        if !self.released {
            self.lifecycle
                .active_requests
                .fetch_sub(1, Ordering::AcqRel);
            self.released = true;
        }
    }
}

/// Validates externally issued correlation identifiers for Delivery callers.
pub fn validate_trace_context(context: &TraceContext) -> Result<()> {
    if context.is_process_local() {
        return Err(AginixError::InvalidRequest(
            "delivery requires non-local correlation identifiers".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Citation, Document, HitProvenance, MemoryRetrieverBuilder, SynthesisContext, TraceContext,
    };

    fn request_with_issued_ids() -> SearchRequest {
        SearchRequest::new("rust").with_trace_context(
            TraceContext::new("request-1", "trace-1").expect("valid test identifiers"),
        )
    }

    #[test]
    fn request_outcome_prefers_timeout_and_budget_stop_reasons_over_partial_status() {
        let response = |stop_reason| PublicSearchResponse {
            request_id: "request-1".into(),
            trace_id: "trace-1".into(),
            hits: Vec::new(),
            answer: None,
            citations: Vec::new(),
            grounding: GroundingStatus::NotRequested,
            status: SearchStatus::Partial,
            stop_reason,
            error: None,
            synthesis_model: None,
            fallback_used: false,
            resource_usage: None,
            budget_degraded: false,
        };
        assert_eq!(
            request_outcome(&Ok(response(StopReason::Timeout))),
            RequestOutcome::Timeout
        );
        assert_eq!(
            request_outcome(&Ok(response(StopReason::BudgetExhausted {
                budget: Budget::default(),
            }))),
            RequestOutcome::BudgetExceeded
        );
    }

    #[test]
    fn public_projection_does_not_expose_internal_error_text() {
        let response = PublicSearchResponse::from_core(SearchResponse::failed(
            AginixError::Component("provider secret".into()),
        ));
        assert_eq!(response.http_status(), 500);
        assert!(!format!("{response:?}").contains("provider secret"));
    }

    #[test]
    fn request_policy_requires_verified_identity_and_issued_ids() {
        let policy = DeliveryRequestPolicy::default();
        assert_eq!(
            policy.validate(&request_with_issued_ids()),
            Err(AginixError::Unauthorized)
        );
        assert!(validate_trace_context(&TraceContext::default()).is_err());
    }

    #[test]
    fn request_policy_rejects_missing_or_overlong_deadline() {
        let policy = DeliveryRequestPolicy::default();
        let request = request_with_issued_ids();
        assert!(matches!(
            policy.validate(&request),
            Err(AginixError::Unauthorized)
        ));
        let context = crate::VerifiedPolicyContext::from_principal(crate::VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "test-issuer",
            "policy-v1",
        ));
        let missing_deadline = request.clone().with_verified_context(context.clone());
        assert!(matches!(
            policy.validate(&missing_deadline),
            Err(AginixError::InvalidRequest(_))
        ));
        let too_long = request
            .with_verified_context(context)
            .with_deadline(Instant::now() + Duration::from_secs(31));
        assert!(matches!(
            policy.validate(&too_long),
            Err(AginixError::InvalidRequest(_))
        ));
    }

    #[test]
    fn readiness_maps_to_safe_operational_status() {
        assert_eq!(Readiness::Ready.http_status(), 200);
        assert_eq!(
            Readiness::NotReady(ReadinessFailure::AuditSink).http_status(),
            503
        );
    }

    #[test]
    fn public_projection_preserves_grounding_contract() {
        let runtime = crate::AgentRuntime::builder(
            MemoryRetrieverBuilder::new()
                .document(Document::new("doc", "Rust", "safe"))
                .build(),
        )
        .data_governance_policy(crate::DataGovernancePolicy::production_strict())
        .build()
        .unwrap();
        let response =
            PublicSearchResponse::from_core(runtime.search(SearchRequest::new("rust")).unwrap());
        assert_eq!(response.grounding, GroundingStatus::NotRequested);
        assert_eq!(response.status, SearchStatus::Completed);
    }

    #[test]
    fn default_delivery_projection_redacts_source_identifiers() {
        let runtime = crate::AgentRuntime::builder(
            MemoryRetrieverBuilder::new()
                .document(Document::new("secret-doc", "Rust", "safe"))
                .build(),
        )
        .build()
        .unwrap();
        let response =
            PublicSearchResponse::from_core(runtime.search(SearchRequest::new("rust")).unwrap());
        assert_eq!(response.hits.len(), 1);
        assert_ne!(response.hits[0].document.id, "secret-doc");
    }

    struct TestIdentityProvider;

    impl IdentityProvider for TestIdentityProvider {
        fn authenticate<'a>(
            &'a self,
            _request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, Result<AuthenticatedIdentity>> {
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

    impl ScopedTestRetriever {
        fn new(document: Document) -> Self {
            Self { document }
        }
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
            _request: &'a SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
            Box::pin(async { Err(AginixError::Unauthorized) })
        }

        fn search_page<'a>(
            &'a self,
            request: &'a SearchRequest,
            scope: &'a crate::AccessScope,
            _context: &'a crate::ExecutionContext,
            page_size: usize,
        ) -> BoxFuture<'a, Result<crate::RetrievalPage>> {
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

    #[test]
    fn delivery_rejects_non_production_runtime_at_construction() {
        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            MemoryRetrieverBuilder::new()
                .document(Document::new("doc", "Rust", "safe"))
                .build(),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("local runtime builds");

        assert!(matches!(
            DeliveryService::new(
                runtime,
                TestIdentityProvider,
                InMemoryQuota::default(),
                DeliveryServicePolicy::default(),
            ),
            Err(AginixError::InvalidRequest(message))
                if message.contains("require_production_retriever")
        ));
    }

    struct TestProbe(std::result::Result<(), ReadinessFailure>);

    impl ReadinessProbe for TestProbe {
        fn check(&self) -> std::result::Result<(), ReadinessFailure> {
            self.0
        }
    }

    #[tokio::test]
    async fn authentication_request_redacts_credential_and_provider_returns_capability() {
        let request = AuthenticationRequest::new("request-1", "trace-1", "secret-token")
            .expect("valid authentication request");
        assert!(!format!("{request:?}").contains("secret-token"));
        let context = authenticate(&TestIdentityProvider, &request)
            .await
            .expect("test provider authenticates");
        assert_eq!(context.tenant_id(), "tenant-a");
        assert!(context.has_permission("search:read"));
    }

    #[test]
    fn admission_applies_body_cost_and_least_budget_limits() {
        let policy = DeliveryAdmissionPolicy::default();
        let request = request_with_issued_ids()
            .with_verified_context(crate::VerifiedPolicyContext::from_principal(
                crate::VerifiedPrincipal::new(
                    "subject-1",
                    "tenant-a",
                    vec!["search:read".into()],
                    vec!["documents".into()],
                    "test-issuer",
                    "policy-v1",
                ),
            ))
            .with_deadline(Instant::now() + Duration::from_secs(1));
        assert!(policy.validate(&request, 32, 1).is_ok());
        assert_eq!(
            policy.validate(&request, policy.max_body_bytes + 1, 1),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(
            DeliveryAdmissionPolicy::effective_budget(
                Budget {
                    max_iterations: 4,
                    max_tasks: 8,
                    max_candidates: 100,
                },
                Budget {
                    max_iterations: 3,
                    max_tasks: 6,
                    max_candidates: 90,
                },
                Budget {
                    max_iterations: 2,
                    max_tasks: 7,
                    max_candidates: 80,
                },
                Budget {
                    max_iterations: 3,
                    max_tasks: 5,
                    max_candidates: 70,
                },
            ),
            Budget {
                max_iterations: 2,
                max_tasks: 5,
                max_candidates: 70,
            }
        );
    }

    #[tokio::test]
    async fn in_memory_quota_releases_concurrency_on_lease_drop() {
        let quota = InMemoryQuota::new(QuotaPolicy {
            max_requests_per_window: 2,
            window: Duration::from_secs(60),
            max_concurrent_requests: 1,
            max_cost_per_request: 10,
        })
        .expect("valid quota policy");
        let now = Instant::now();
        let request = QuotaRequest {
            tenant_id: "tenant-a",
            cost: 1,
            now,
        };
        let first = quota.acquire(request).await;
        assert!(first.is_allowed());
        let second = quota.acquire(request).await;
        assert!(matches!(
            second,
            QuotaAcquisition::Rejected {
                reason: QuotaRejection::ConcurrencyLimited,
                ..
            }
        ));
        drop(first);
        assert!(quota.acquire(request).await.is_allowed());
    }

    #[test]
    fn readiness_aggregation_fails_closed_and_lifecycle_drains_in_flight_work() {
        let identity = TestProbe(Ok(()));
        let audit = TestProbe(Err(ReadinessFailure::AuditSink));
        let probes: [&dyn ReadinessProbe; 2] = [&identity, &audit];
        assert_eq!(
            Readiness::aggregate(probes),
            Readiness::NotReady(ReadinessFailure::AuditSink)
        );

        let lifecycle = DeliveryLifecycle::new();
        let request = lifecycle.try_begin().expect("request admitted");
        lifecycle.begin_draining();
        assert_eq!(lifecycle.active_requests(), 1);
        assert_eq!(
            lifecycle.readiness(),
            Readiness::NotReady(ReadinessFailure::Draining)
        );
        assert!(matches!(
            lifecycle.try_begin(),
            Err(LifecycleError::Draining)
        ));
        drop(request);
        assert_eq!(lifecycle.active_requests(), 0);
        lifecycle.stop();
        assert!(matches!(
            lifecycle.try_begin(),
            Err(LifecycleError::Stopped)
        ));
    }

    #[tokio::test]
    async fn delivery_service_authenticates_admits_and_returns_public_projection() {
        let _key_guard = crate::observability::test_redaction_key_lock().read().await;
        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc", "Rust", "safe")),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime builds");
        let service = DeliveryService::new(
            runtime,
            TestIdentityProvider,
            InMemoryQuota::default(),
            DeliveryServicePolicy::default(),
        )
        .expect("delivery service builds");
        let response = service
            .handle(DeliverySearchRequest {
                request_id: "request-service".into(),
                trace_id: "trace-service".into(),
                credential: "opaque-credential".into(),
                query: "rust".into(),
                limit: 10,
                answer_mode: None,
                data_scopes: None,
                space_id: None,
                folder_path_prefix: None,
                budget: Budget::default(),
                deadline: Instant::now() + Duration::from_secs(5),
                body_bytes: 64,
                quota_cost: 1,
                cancellation: CancellationToken::new(),
            })
            .await
            .expect("request admitted");
        assert_eq!(response.http_status(), 200);
        assert_eq!(response.request_id, "request-service");
        assert_eq!(response.hits.len(), 1);
        // Identifiers must be redacted exactly once so they match `/v1/admin/fingerprint-ids`.
        assert_eq!(
            response.hits[0].document.id,
            crate::observability::redact_doc_identifier("doc")
        );
        assert_eq!(
            response.hits[0].matched_query,
            crate::observability::redact_query_identifier("rust")
        );
        assert_eq!(service.readiness().await, Readiness::Ready);

        service.begin_draining();
        assert!(matches!(
            service.readiness().await,
            Readiness::NotReady(ReadinessFailure::Draining)
        ));
        assert!(matches!(
            service.readiness().await,
            Readiness::NotReady(ReadinessFailure::Draining)
        ));
        let rejected = service
            .handle(DeliverySearchRequest {
                request_id: "request-drained".into(),
                trace_id: "trace-drained".into(),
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
                cancellation: CancellationToken::new(),
            })
            .await;
        assert!(matches!(
            rejected,
            Err(AginixError::AdapterFailure(error))
                if error.kind() == AdapterErrorKind::Server
        ));
        let metrics = service.operational_metrics().snapshot();
        assert_eq!(metrics.requests_started, 2);
        assert_eq!(metrics.requests_admitted, 1);
        assert_eq!(metrics.requests_completed, 2);
        assert_eq!(metrics.completed, 1);
        assert_eq!(metrics.dependency_failures, 1);
        assert_eq!(metrics.readiness_losses, 1);
        assert_eq!(metrics.active_requests, 0);
    }

    #[test]
    fn delivery_rejects_a_governance_policy_mismatch_at_construction() {
        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc", "Rust", "safe")),
            crate::DefaultReranker,
        )
        .require_production_retriever()
        .expect("production runtime builds");
        assert!(matches!(
            DeliveryService::new(
                runtime,
                TestIdentityProvider,
                InMemoryQuota::default(),
                DeliveryServicePolicy::default(),
            ),
            Err(AginixError::InvalidRequest(_))
        ));
    }

    struct SecretAnswerSynthesizer;

    impl crate::AsyncAnswerSynthesizer for SecretAnswerSynthesizer {
        fn synthesize<'a>(
            &'a self,
            _context: SynthesisContext,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<crate::SynthesisOutput>> {
            Box::pin(async { Ok(crate::SynthesisOutput::without_usage("secret model answer")) })
        }
    }

    #[tokio::test]
    async fn restricted_hits_are_rejected_before_a_model_answer_can_cross_delivery() {
        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(
                Document::new("restricted-doc", "Restricted", "secret body")
                    .with_sensitivity(crate::DataSensitivity::Restricted),
            ),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .with_synthesizer(SecretAnswerSynthesizer)
        .with_synthesis_config(crate::SynthesisConfig {
            enabled: true,
            max_context_chars: 256,
            require_grounding: false,
            min_citations: 1,
        })
        .require_production_retriever()
        .expect("runtime builds");
        let service = DeliveryService::new(
            runtime,
            TestIdentityProvider,
            InMemoryQuota::default(),
            DeliveryServicePolicy::default(),
        )
        .expect("delivery service builds");

        let response = service
            .handle(DeliverySearchRequest {
                request_id: "request-governance".into(),
                trace_id: "trace-governance".into(),
                credential: "opaque-credential".into(),
                query: "restricted".into(),
                limit: 10,
                answer_mode: None,
                data_scopes: None,
                space_id: None,
                folder_path_prefix: None,
                budget: Budget::default(),
                deadline: Instant::now() + Duration::from_secs(5),
                body_bytes: 64,
                quota_cost: 1,
                cancellation: CancellationToken::new(),
            })
            .await
            .expect("delivery must return a safe projection");
        assert!(response.answer.is_none());
        assert!(response.citations.is_empty());
        assert_eq!(response.grounding, GroundingStatus::NotRequested);
        assert_eq!(response.status, SearchStatus::Failed);
        assert_eq!(response.http_status(), 403);
    }

    fn response_with_all_size_components() -> SearchResponse {
        SearchResponse {
            hits: vec![
                SearchHit {
                    document: Document::new("doc-1", "Title 1", "content 1"),
                    score: 1.0,
                    matched_query: "query 1".into(),
                    provenance: HitProvenance {
                        backend: "search".into(),
                        index_version: Some("v1".into()),
                        matched_queries: vec!["query 1".into()],
                    },
                },
                SearchHit {
                    document: Document::new("doc-2", "Title 2", "content 2"),
                    score: 0.9,
                    matched_query: "query 2".into(),
                    provenance: HitProvenance {
                        backend: "search".into(),
                        index_version: Some("v1".into()),
                        matched_queries: vec!["query 2".into()],
                    },
                },
            ],
            answer: Some("model answer ".repeat(80)),
            citations: vec![
                Citation {
                    document_id: "doc-1".into(),
                    backend: "search".into(),
                    index_version: Some("v1".into()),
                },
                Citation {
                    document_id: "doc-2".into(),
                    backend: "search".into(),
                    index_version: Some("v1".into()),
                },
            ],
            grounding: GroundingStatus::Grounded { citation_count: 2 },
            synthesis_model: None,
            fallback_used: false,
            resource_usage: None,
            synthesis_usage: None,
            iterations: 1,
            trace: crate::SearchTrace::new(
                TraceContext::new("request-size", "trace-size").expect("valid trace"),
            ),
            status: SearchStatus::Completed,
            stop_reason: StopReason::TargetReached,
            error: None,
        }
    }

    #[test]
    fn response_limit_accounts_for_hits_answer_and_citations() {
        let policy = DataGovernancePolicy::production_strict();
        let full = PublicSearchResponse::from_core_with_policy(
            response_with_all_size_components(),
            &policy,
        )
        .expect("projection succeeds");
        let limit = estimated_response_bytes(&full).saturating_sub(1);
        let bounded = PublicSearchResponse::from_core_with_policy_and_limit(
            response_with_all_size_components(),
            &policy,
            limit,
        )
        .expect("response can be bounded");

        assert!(estimated_response_bytes(&bounded) <= limit);
        assert!(bounded.answer.is_none() || bounded.hits.len() < full.hits.len());
        assert_eq!(
            PublicSearchResponse::from_core_with_policy_and_limit(
                response_with_all_size_components(),
                &policy,
                1,
            ),
            Err(AginixError::BudgetExceeded)
        );
    }

    #[test]
    fn response_limit_drops_answer_when_a_cited_hit_is_removed() {
        let policy = DataGovernancePolicy::production_strict();
        let full = PublicSearchResponse::from_core_with_policy(
            response_with_all_size_components(),
            &policy,
        )
        .expect("projection succeeds");
        let limit = estimated_response_bytes(&full) - 1;

        let bounded = PublicSearchResponse::from_core_with_policy_and_limit(
            response_with_all_size_components(),
            &policy,
            limit,
        )
        .expect("one hit can be trimmed");

        assert_eq!(bounded.hits.len(), 1);
        assert!(bounded.answer.is_none());
        assert!(bounded.citations.is_empty());
        assert_eq!(bounded.grounding, GroundingStatus::NoEvidence);
        assert!(estimated_response_bytes(&bounded) <= limit);
    }

    #[test]
    fn response_limit_keeps_answer_when_only_uncited_hits_are_removed() {
        let policy = DataGovernancePolicy::production_strict();
        let mut core = response_with_all_size_components();
        core.citations.truncate(1);
        core.grounding = GroundingStatus::Grounded { citation_count: 1 };
        let full = PublicSearchResponse::from_core_with_policy(core.clone(), &policy)
            .expect("projection succeeds");
        let limit = estimated_response_bytes(&full) - 1;

        let bounded = PublicSearchResponse::from_core_with_policy_and_limit(core, &policy, limit)
            .expect("one hit can be trimmed");

        assert_eq!(bounded.hits.len(), 1);
        assert!(bounded.answer.is_some());
        assert_eq!(bounded.citations.len(), 1);
        assert_eq!(
            bounded.grounding,
            GroundingStatus::Grounded { citation_count: 1 }
        );
        assert_eq!(
            bounded.citations[0].document_id,
            bounded.hits[0].document.id
        );
    }

    #[derive(Debug, Default)]
    struct RecordingSpanSink {
        spans: Mutex<Vec<TraceSpanRecord>>,
    }

    impl SpanSink for RecordingSpanSink {
        fn try_record(&self, span: TraceSpanRecord) -> bool {
            self.spans.lock().unwrap().push(span);
            true
        }
    }

    #[derive(Debug)]
    struct StrictTestIdentityProvider;

    impl IdentityProvider for StrictTestIdentityProvider {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, Result<AuthenticatedIdentity>> {
            let cred = request.credential.to_owned();
            Box::pin(async move {
                if cred == "invalid-token" {
                    return Err(AginixError::Unauthorized);
                }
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

    #[tokio::test]
    async fn delivery_service_emits_error_spans_on_auth_and_quota_rejections() {
        let sink = Arc::new(RecordingSpanSink::default());
        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc", "Rust", "safe")),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime builds");
        let policy = DeliveryServicePolicy {
            required_permission: "search:read".into(),
            ..DeliveryServicePolicy::default()
        };
        let quota = InMemoryQuota::new(QuotaPolicy {
            max_requests_per_window: 1,
            window: Duration::from_secs(60),
            max_concurrent_requests: 1,
            max_cost_per_request: 100,
        })
        .expect("quota");
        let service = DeliveryService::new(runtime, StrictTestIdentityProvider, quota, policy)
            .expect("service")
            .with_span_sink(Arc::clone(&sink) as Arc<dyn SpanSink>);

        let _ = service
            .handle(DeliverySearchRequest {
                request_id: "req-auth-fail".into(),
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
                credential: "invalid-token".into(),
                query: "rust".into(),
                limit: 1,
                answer_mode: None,
                data_scopes: None,
                space_id: None,
                folder_path_prefix: None,
                budget: Budget::default(),
                deadline: Instant::now() + Duration::from_secs(5),
                body_bytes: 32,
                quota_cost: 1,
                cancellation: CancellationToken::new(),
            })
            .await;
        for req_id in ["req-q-1", "req-q-2"] {
            let _ = service
                .handle(DeliverySearchRequest {
                    request_id: req_id.into(),
                    trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
                    credential: "opaque-credential".into(),
                    query: "rust".into(),
                    limit: 1,
                    answer_mode: None,
                    data_scopes: None,
                    space_id: None,
                    folder_path_prefix: None,
                    budget: Budget::default(),
                    deadline: Instant::now() + Duration::from_secs(5),
                    body_bytes: 32,
                    quota_cost: 1,
                    cancellation: CancellationToken::new(),
                })
                .await;
        }

        let recorded = sink.spans.lock().unwrap();
        assert!(
            recorded
                .iter()
                .any(|s| s.operation_name == "aginix.auth.authenticate" && s.status_code == "error"),
            "expected auth error span in {recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|s| s.operation_name == "aginix.quota.acquire" && s.status_code == "error"),
            "expected quota error span in {recorded:?}"
        );
    }

    #[tokio::test]
    async fn stream_producer_does_not_double_redact_citations_when_delivery_governance_redacts_source_ids(
    ) {
        use crate::{
            AsyncAgentRuntime, AsyncAnswerSynthesizer, DefaultQueryPlanner, DefaultReranker,
            Document, ExecutionContext, HitProvenance, ProductionRetriever, RetrievalBackend,
            RetrievalBackendRequest, RetrievalCapabilities, RetrievalPage, SearchHit,
            StreamSynthesisChunk, SynthesisConfig, SynthesisContext, SynthesisOutput,
        };

        struct OneDocBackend;
        impl RetrievalBackend for OneDocBackend {
            fn search_page<'a>(
                &'a self,
                _request: &'a RetrievalBackendRequest,
                _context: &'a ExecutionContext,
            ) -> crate::BoxFuture<'a, Result<RetrievalPage>> {
                Box::pin(async {
                    Ok(RetrievalPage {
                        hits: vec![SearchHit {
                            document: Document::new("doc-secret-1", "Guide", "Refund steps"),
                            score: 0.99,
                            matched_query: "refund".into(),
                            provenance: HitProvenance {
                                backend: "pg".into(),
                                index_version: Some("v1".into()),
                                matched_queries: vec!["refund".into()],
                            },
                        }],
                        next_page_token: None,
                        backend: "pg".into(),
                        index_version: Some("v1".into()),
                        response_bytes: 128,
                    })
                })
            }
        }

        struct GroundedStreamSynth;
        impl AsyncAnswerSynthesizer for GroundedStreamSynth {
            fn synthesize<'a>(
                &'a self,
                _context: SynthesisContext,
                _token: &'a CancellationToken,
            ) -> crate::BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async { Ok(SynthesisOutput::without_usage("unused")) })
            }

            fn synthesize_stream<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> crate::BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta(
                            "Follow refund steps [1].".into(),
                        )))
                        .await;
                    Ok(())
                })
            }
        }

        // Global runtime governance has redact_source_ids = false, while per-tenant delivery
        // governance enables redact_source_ids = true. Citations must match projected hits
        // (single hash), never double-hashed.
        let mut global_gov = DataGovernancePolicy::production_strict();
        global_gov.redact_source_ids = false;
        let mut tenant_delivery_gov = global_gov.clone();
        tenant_delivery_gov.redact_source_ids = true;

        let retriever = ProductionRetriever::new(
            OneDocBackend,
            "pg",
            RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 10,
                max_response_bytes: 64 * 1024,
            },
        )
        .unwrap();
        let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
            .with_data_governance_policy(global_gov)
            .unwrap()
            .with_synthesizer(GroundedStreamSynth)
            .with_synthesis_config(SynthesisConfig {
                enabled: true,
                max_context_chars: 2048,
                require_grounding: true,
                min_citations: 1,
            })
            .require_production_retriever()
            .unwrap();

        let verified = AuthenticatedIdentity::new(
            "tenant-a",
            "subject-1",
            vec!["search:read".into()],
            vec!["docs".into()],
            "test-auth",
            "policy-v1",
        )
        .unwrap()
        .into_verified_context();
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let request = SearchRequest::new("refund")
            .with_limit(5)
            .with_trace_context(TraceContext::new("req-redact-1", trace_id).unwrap())
            .with_deadline(Instant::now() + Duration::from_secs(5))
            .with_verified_context(verified)
            .with_answer_mode(true);

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let ctx = ActiveTraceContext {
            request_id: "req-redact-1".into(),
            trace_id: trace_id.into(),
            span_id: generate_w3c_span_id(),
            parent_span_id: None,
            trace_flags: 1,
            tenant_fp: Some(redact_tenant_identifier("tenant-a")),
        };
        let outcome = run_delivery_stream_producer(
            runtime,
            request,
            "req-redact-1".into(),
            trace_id.into(),
            CancellationToken::new(),
            tenant_delivery_gov,
            64 * 1024,
            Some("gpt-test".into()),
            None,
            ctx,
            redact_tenant_identifier("tenant-a"),
            Arc::new(OperationalMetrics::default()),
            None,
            StreamBudgetContext {
                enforcer: None,
                dynamic_policy: None,
                tenant_id: "tenant-a".into(),
                policy_version: "policy-v1".into(),
                tenant_budget: crate::TenantTokenBudget::default(),
                budget_degraded: false,
            },
            tx,
        )
        .await;
        assert_eq!(outcome, RequestOutcome::Completed);

        let mut hit_doc_id = None;
        let mut citation_doc_id = None;
        while let Some(ev) = rx.recv().await {
            match ev {
                PublicSearchStreamEvent::Hits { hits } => {
                    hit_doc_id = Some(hits[0].document.id.clone());
                }
                PublicSearchStreamEvent::Done { citations, .. } => {
                    citation_doc_id = Some(citations[0].document_id.clone());
                }
                _ => {}
            }
        }
        let expected_single_hash = crate::observability::redact_doc_identifier("doc-secret-1");
        assert_eq!(hit_doc_id.as_deref(), Some(expected_single_hash.as_str()));
        assert_eq!(
            citation_doc_id, hit_doc_id,
            "done.citations[0].document_id must equal hits[0].document.id (no double hashing)"
        );
    }

    #[tokio::test]
    async fn delivery_sync_and_stream_surface_fallback_model_metrics_and_span_attrs() {
        use std::collections::{BTreeMap, BTreeSet};

        use crate::{
            AdapterError, AdapterErrorKind, DynChatProvider, DynamicPolicySnapshot,
            DynamicPolicyStore, DynamicTenant, DynamicTenantPolicy,
            EffectiveModelProviderProjection, ExecutionContext, GitHubClaimMapper,
            GitHubOrganizationMapping, GlobalHardCeilings, ModelProbeOutcome, ModelProviderCatalog,
            ModelRouteTarget, RoutingChatSynthesizer, StreamSynthesisChunk, SynthesisConfig,
            SynthesisContext, SynthesisOutput, SynthesisOverrides,
        };

        #[derive(Debug)]
        struct FailingPrimaryProvider;
        impl DynChatProvider for FailingPrimaryProvider {
            fn projection(&self) -> EffectiveModelProviderProjection {
                EffectiveModelProviderProjection {
                    provider_id: "primary".into(),
                    display_name: "Primary".into(),
                    default_model: "gpt-a".into(),
                    allowed_models: vec!["gpt-a".into()],
                    secret_source: "env:PRIMARY".into(),
                    timeout_secs: 5,
                }
            }
            fn readiness(&self) -> crate::BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn synthesize_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
            ) -> crate::BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "503",
                    )))
                })
            }
            fn synthesize_stream_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
                _tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> crate::BoxFuture<'a, Result<()>> {
                Box::pin(async {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::RateLimited,
                        "429",
                    )))
                })
            }
            fn probe<'a>(
                &'a self,
                _model_override: Option<&'a str>,
            ) -> crate::BoxFuture<'a, ModelProbeOutcome> {
                Box::pin(async {
                    ModelProbeOutcome {
                        provider_id: "primary".into(),
                        model: "gpt-a".into(),
                        ok: false,
                        latency_ms: 1,
                        error_code: Some("server".into()),
                    }
                })
            }
        }

        #[derive(Debug)]
        struct HealthySecondaryProvider;
        impl DynChatProvider for HealthySecondaryProvider {
            fn projection(&self) -> EffectiveModelProviderProjection {
                EffectiveModelProviderProjection {
                    provider_id: "secondary".into(),
                    display_name: "Secondary".into(),
                    default_model: "gpt-b".into(),
                    allowed_models: vec!["gpt-b".into()],
                    secret_source: "env:SECONDARY".into(),
                    timeout_secs: 5,
                }
            }
            fn readiness(&self) -> crate::BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn synthesize_with_overrides<'a>(
                &'a self,
                context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
            ) -> crate::BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async move {
                    Ok(SynthesisOutput::grounded(
                        "Recovered grounded answer.",
                        context.citations,
                        Some(crate::ResourceCharge::new(1, 20, 10)),
                    ))
                })
            }
            fn synthesize_stream_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> crate::BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta(
                            "Recovered streamed answer [1].".into(),
                        )))
                        .await;
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Usage(crate::ResourceCharge::new(
                            1, 20, 10,
                        ))))
                        .await;
                    Ok(())
                })
            }
            fn probe<'a>(
                &'a self,
                _model_override: Option<&'a str>,
            ) -> crate::BoxFuture<'a, ModelProbeOutcome> {
                Box::pin(async {
                    ModelProbeOutcome {
                        provider_id: "secondary".into(),
                        model: "gpt-b".into(),
                        ok: true,
                        latency_ms: 1,
                        error_code: None,
                    }
                })
            }
        }

        let mut allowed = BTreeMap::new();
        allowed.insert("primary".into(), BTreeSet::from(["gpt-a".into()]));
        allowed.insert("secondary".into(), BTreeSet::from(["gpt-b".into()]));
        let seed = GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "org".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["documents".into()],
            }],
            "policy-v1",
        )
        .unwrap();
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
            allowed,
            seed,
            "policy-v1",
        ));
        policy_store
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 1,
                tenants: vec![DynamicTenant {
                    tenant_id: "tenant-a".into(),
                    display_name: "Tenant A".into(),
                    status: "active".into(),
                    revision: 1,
                }],
                tenant_policies: vec![DynamicTenantPolicy {
                    tenant_id: "tenant-a".into(),
                    quota_window_secs: None,
                    quota_max_requests: None,
                    quota_max_active: None,
                    max_iterations: None,
                    max_tasks: None,
                    max_candidates: None,
                    max_limit: None,
                    default_answer_mode: true,
                    require_grounding: true,
                    max_sensitivity: "internal".into(),
                    allowed_metadata_fields: vec!["source".into()],
                    chat_provider_id: Some("primary".into()),
                    chat_model: Some("gpt-a".into()),
                    chat_fallback_models: vec![ModelRouteTarget {
                        provider_id: "secondary".into(),
                        model: "gpt-b".into(),
                    }],
                    prompt_profile_id: None,
                    revision: 1,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();

        let metrics = Arc::new(OperationalMetrics::default());
        let sink = Arc::new(RecordingSpanSink::default());
        let mut providers: BTreeMap<String, Arc<dyn DynChatProvider>> = BTreeMap::new();
        providers.insert("primary".into(), Arc::new(FailingPrimaryProvider));
        providers.insert("secondary".into(), Arc::new(HealthySecondaryProvider));
        let catalog = Arc::new(
            ModelProviderCatalog::new(providers, Some(Arc::clone(&policy_store)))
                .with_operational_metrics(Arc::clone(&metrics)),
        );

        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc-1", "Rust", "safe memory")),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 4096,
            require_grounding: true,
            min_citations: 1,
        })
        .with_synthesizer(RoutingChatSynthesizer::new(Arc::clone(&catalog)))
        .with_span_sink(Arc::clone(&sink) as Arc<dyn SpanSink>)
        .require_production_retriever()
        .expect("runtime builds");

        let quota = InMemoryQuota::new(QuotaPolicy {
            max_requests_per_window: 10,
            window: Duration::from_secs(60),
            max_concurrent_requests: 4,
            max_cost_per_request: 100,
        })
        .expect("quota");
        let policy = DeliveryServicePolicy {
            required_permission: "search:read".into(),
            ..DeliveryServicePolicy::default()
        };
        let service = DeliveryService::new(runtime, StrictTestIdentityProvider, quota, policy)
            .expect("service")
            .with_operational_metrics(Arc::clone(&metrics))
            .with_model_catalog(Arc::clone(&catalog))
            .with_dynamic_policy(Arc::clone(&policy_store))
            .with_span_sink(Arc::clone(&sink) as Arc<dyn SpanSink>);

        // 1. Synchronous search falls back to secondary/gpt-b.
        let sync_resp = service
            .handle(DeliverySearchRequest {
                request_id: "req-sync-fb".into(),
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
                credential: "opaque-credential".into(),
                query: "rust".into(),
                limit: 1,
                answer_mode: Some(true),
                data_scopes: None,
                space_id: None,
                folder_path_prefix: None,
                budget: Budget::default(),
                deadline: Instant::now() + Duration::from_secs(10),
                body_bytes: 32,
                quota_cost: 1,
                cancellation: CancellationToken::new(),
            })
            .await
            .expect("sync search recovers via secondary");
        assert!(sync_resp.fallback_used);
        assert_eq!(
            sync_resp.synthesis_model.as_deref(),
            Some("secondary/gpt-b")
        );
        assert_eq!(
            sync_resp.answer.as_deref(),
            Some("Recovered grounded answer.")
        );
        assert_eq!(metrics.snapshot().model_fallback, 1);

        // 2. Streaming search falls back pre-delta to secondary/gpt-b.
        let mut rx = service
            .search_stream(DeliverySearchRequest {
                request_id: "req-stream-fb".into(),
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4737".into(),
                credential: "opaque-credential".into(),
                query: "rust".into(),
                limit: 1,
                answer_mode: Some(true),
                data_scopes: None,
                space_id: None,
                folder_path_prefix: None,
                budget: Budget::default(),
                deadline: Instant::now() + Duration::from_secs(10),
                body_bytes: 32,
                quota_cost: 1,
                cancellation: CancellationToken::new(),
            })
            .await
            .expect("stream starts");
        let mut done_model = None;
        let mut done_fallback = false;
        while let Some(ev) = rx.recv().await {
            if let PublicSearchStreamEvent::Done {
                synthesis_model,
                fallback_used,
                ..
            } = ev
            {
                done_model = synthesis_model;
                done_fallback = fallback_used;
            }
        }
        assert!(done_fallback);
        assert_eq!(done_model.as_deref(), Some("secondary/gpt-b"));
        assert_eq!(metrics.snapshot().model_fallback, 2);

        // 3. Verify synthesis and runtime spans carry aginix.model.fallback_used = true
        // and aginix.synthesis_model = "secondary/gpt-b".
        let spans = sink.spans.lock().unwrap();
        for op in [
            "aginix.synthesis.generate",
            "aginix.runtime.search",
            "aginix.synthesis.stream",
            "aginix.runtime.search_stream",
        ] {
            let span = spans
                .iter()
                .find(|s| s.operation_name == op)
                .unwrap_or_else(|| panic!("missing span {op} in {spans:?}"));
            assert_eq!(
                span.attributes.get("aginix.synthesis_model"),
                Some(&SpanAttrValue::String("secondary/gpt-b".into())),
                "span {op} must record actual fallback model"
            );
            assert_eq!(
                span.attributes.get("aginix.model.fallback_used"),
                Some(&SpanAttrValue::Bool(true)),
                "span {op} must record fallback_used=true"
            );
        }
    }

    #[tokio::test]
    async fn delivery_search_stream_fallback_mid_stream_failure_preserves_span_attribution() {
        use crate::{
            AdapterError, AdapterErrorKind, DynChatProvider, DynamicPolicySnapshot,
            DynamicPolicyStore, DynamicTenant, DynamicTenantPolicy,
            EffectiveModelProviderProjection, ExecutionContext, GitHubClaimMapper,
            GitHubOrganizationMapping, GlobalHardCeilings, ModelProbeOutcome, ModelProviderCatalog,
            ModelRouteTarget, OperationalMetrics, RoutingChatSynthesizer, SpanAttrValue, SpanSink,
            StreamSynthesisChunk, SynthesisConfig, SynthesisContext, SynthesisOutput,
            SynthesisOverrides, TraceSpanRecord,
        };
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::Mutex;

        #[derive(Debug, Default)]
        struct RecordingSpanSink {
            spans: Mutex<Vec<TraceSpanRecord>>,
        }
        impl SpanSink for RecordingSpanSink {
            fn try_record(&self, span: TraceSpanRecord) -> bool {
                self.spans.lock().unwrap().push(span);
                true
            }
        }

        #[derive(Debug)]
        struct FailingPrimaryProvider;
        impl DynChatProvider for FailingPrimaryProvider {
            fn projection(&self) -> EffectiveModelProviderProjection {
                EffectiveModelProviderProjection {
                    provider_id: "primary".into(),
                    display_name: "Primary".into(),
                    default_model: "gpt-a".into(),
                    allowed_models: vec!["gpt-a".into()],
                    secret_source: "env:PRIMARY".into(),
                    timeout_secs: 10,
                }
            }
            fn readiness(&self) -> crate::BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn synthesize_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
            ) -> crate::BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "503",
                    )))
                })
            }
            fn synthesize_stream_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
                _tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> crate::BoxFuture<'a, Result<()>> {
                Box::pin(async {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::RateLimited,
                        "429",
                    )))
                })
            }
            fn probe<'a>(
                &'a self,
                _model_override: Option<&'a str>,
            ) -> crate::BoxFuture<'a, ModelProbeOutcome> {
                Box::pin(async {
                    ModelProbeOutcome {
                        provider_id: "primary".into(),
                        model: "gpt-a".into(),
                        ok: false,
                        latency_ms: 1,
                        error_code: Some("server".into()),
                    }
                })
            }
        }

        #[derive(Debug)]
        struct MidStreamFailingSecondaryProvider;
        impl DynChatProvider for MidStreamFailingSecondaryProvider {
            fn projection(&self) -> EffectiveModelProviderProjection {
                EffectiveModelProviderProjection {
                    provider_id: "secondary".into(),
                    display_name: "Secondary".into(),
                    default_model: "gpt-b".into(),
                    allowed_models: vec!["gpt-b".into()],
                    secret_source: "env:SECONDARY".into(),
                    timeout_secs: 10,
                }
            }
            fn readiness(&self) -> crate::BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn synthesize_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
            ) -> crate::BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "unused",
                    )))
                })
            }
            fn synthesize_stream_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> crate::BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta(
                            "Partial fallback answer [1] ".into(),
                        )))
                        .await;
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "mid-stream reset",
                    )))
                })
            }
            fn probe<'a>(
                &'a self,
                _model_override: Option<&'a str>,
            ) -> crate::BoxFuture<'a, ModelProbeOutcome> {
                Box::pin(async {
                    ModelProbeOutcome {
                        provider_id: "secondary".into(),
                        model: "gpt-b".into(),
                        ok: true,
                        latency_ms: 1,
                        error_code: None,
                    }
                })
            }
        }

        let mut allowed = BTreeMap::new();
        allowed.insert("primary".into(), BTreeSet::from(["gpt-a".into()]));
        allowed.insert("secondary".into(), BTreeSet::from(["gpt-b".into()]));
        let seed = GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "org".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["documents".into()],
            }],
            "policy-v1",
        )
        .unwrap();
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
            allowed,
            seed,
            "policy-v1",
        ));
        policy_store
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 1,
                tenants: vec![DynamicTenant {
                    tenant_id: "tenant-a".into(),
                    display_name: "Tenant A".into(),
                    status: "active".into(),
                    revision: 1,
                }],
                tenant_policies: vec![DynamicTenantPolicy {
                    tenant_id: "tenant-a".into(),
                    quota_window_secs: None,
                    quota_max_requests: None,
                    quota_max_active: None,
                    max_iterations: None,
                    max_tasks: None,
                    max_candidates: None,
                    max_limit: None,
                    default_answer_mode: true,
                    require_grounding: true,
                    max_sensitivity: "internal".into(),
                    allowed_metadata_fields: vec!["source".into()],
                    chat_provider_id: Some("primary".into()),
                    chat_model: Some("gpt-a".into()),
                    chat_fallback_models: vec![ModelRouteTarget {
                        provider_id: "secondary".into(),
                        model: "gpt-b".into(),
                    }],
                    prompt_profile_id: None,
                    revision: 1,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();

        let metrics = Arc::new(OperationalMetrics::default());
        let sink = Arc::new(RecordingSpanSink::default());
        let mut providers: BTreeMap<String, Arc<dyn DynChatProvider>> = BTreeMap::new();
        providers.insert("primary".into(), Arc::new(FailingPrimaryProvider));
        providers.insert(
            "secondary".into(),
            Arc::new(MidStreamFailingSecondaryProvider),
        );
        let catalog = Arc::new(
            ModelProviderCatalog::new(providers, Some(Arc::clone(&policy_store)))
                .with_operational_metrics(Arc::clone(&metrics)),
        );

        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc-1", "Rust", "safe memory")),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 4096,
            require_grounding: true,
            min_citations: 1,
        })
        .with_synthesizer(RoutingChatSynthesizer::new(Arc::clone(&catalog)))
        .with_span_sink(Arc::clone(&sink) as Arc<dyn SpanSink>)
        .require_production_retriever()
        .expect("runtime builds");

        let quota = InMemoryQuota::new(QuotaPolicy {
            max_requests_per_window: 10,
            window: Duration::from_secs(60),
            max_concurrent_requests: 4,
            max_cost_per_request: 100,
        })
        .expect("quota");
        let policy = DeliveryServicePolicy {
            required_permission: "search:read".into(),
            ..DeliveryServicePolicy::default()
        };
        let service = DeliveryService::new(runtime, StrictTestIdentityProvider, quota, policy)
            .expect("service")
            .with_operational_metrics(Arc::clone(&metrics))
            .with_model_catalog(Arc::clone(&catalog))
            .with_dynamic_policy(Arc::clone(&policy_store))
            .with_span_sink(Arc::clone(&sink) as Arc<dyn SpanSink>);

        let mut rx = service
            .search_stream(DeliverySearchRequest {
                request_id: "req-stream-fb-fail".into(),
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4738".into(),
                credential: "opaque-credential".into(),
                query: "rust".into(),
                limit: 1,
                answer_mode: Some(true),
                data_scopes: None,
                space_id: None,
                folder_path_prefix: None,
                budget: Budget::default(),
                deadline: Instant::now() + Duration::from_secs(10),
                body_bytes: 32,
                quota_cost: 1,
                cancellation: CancellationToken::new(),
            })
            .await
            .expect("stream starts");

        let mut saw_delta = false;
        let mut saw_error = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                PublicSearchStreamEvent::Delta { text } if !text.is_empty() => {
                    saw_delta = true;
                }
                PublicSearchStreamEvent::Error { error } => {
                    assert_eq!(error.code, PublicErrorCode::DependencyFailure);
                    saw_error = true;
                }
                _ => {}
            }
        }
        assert!(saw_delta, "fallback must have emitted at least one delta");
        assert!(
            saw_error,
            "mid-stream fallback failure must emit error event"
        );
        assert_eq!(metrics.snapshot().model_fallback, 1);

        let spans = sink.spans.lock().unwrap();
        for op in ["aginix.synthesis.stream", "aginix.runtime.search_stream"] {
            let span = spans
                .iter()
                .find(|s| s.operation_name == op)
                .unwrap_or_else(|| panic!("missing span {op} in {spans:?}"));
            assert_eq!(
                span.status_code, "error",
                "span {op} must record error status on mid-stream failure"
            );
            assert_eq!(
                span.attributes.get("aginix.synthesis_model"),
                Some(&SpanAttrValue::String("secondary/gpt-b".into())),
                "span {op} must record actual fallback model on mid-stream failure"
            );
            assert_eq!(
                span.attributes.get("aginix.model.fallback_used"),
                Some(&SpanAttrValue::Bool(true)),
                "span {op} must record fallback_used=true on mid-stream failure"
            );
        }
    }

    #[tokio::test]
    async fn delivery_stream_mid_stream_fallback_cancellation_records_runtime_span_attribution() {
        use crate::{
            AdapterError, AdapterErrorKind, DynChatProvider, DynamicPolicySnapshot,
            DynamicPolicyStore, DynamicTenant, DynamicTenantPolicy,
            EffectiveModelProviderProjection, ExecutionContext, GitHubClaimMapper,
            GitHubOrganizationMapping, GlobalHardCeilings, ModelProbeOutcome, ModelProviderCatalog,
            ModelRouteTarget, OperationalMetrics, RoutingChatSynthesizer, SpanAttrValue, SpanSink,
            StreamSynthesisChunk, SynthesisConfig, SynthesisContext, SynthesisOutput,
            SynthesisOverrides, TraceSpanRecord,
        };
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::Mutex;

        #[derive(Debug, Default)]
        struct RecordingSpanSink {
            spans: Mutex<Vec<TraceSpanRecord>>,
        }
        impl SpanSink for RecordingSpanSink {
            fn try_record(&self, span: TraceSpanRecord) -> bool {
                self.spans.lock().unwrap().push(span);
                true
            }
        }

        #[derive(Debug)]
        struct FailingPrimaryProvider;
        impl DynChatProvider for FailingPrimaryProvider {
            fn projection(&self) -> EffectiveModelProviderProjection {
                EffectiveModelProviderProjection {
                    provider_id: "primary".into(),
                    display_name: "Primary".into(),
                    default_model: "gpt-a".into(),
                    allowed_models: vec!["gpt-a".into()],
                    secret_source: "env:PRIMARY".into(),
                    timeout_secs: 10,
                }
            }
            fn readiness(&self) -> crate::BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn synthesize_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
            ) -> crate::BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "503",
                    )))
                })
            }
            fn synthesize_stream_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
                _tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> crate::BoxFuture<'a, Result<()>> {
                Box::pin(async {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "503",
                    )))
                })
            }
            fn probe<'a>(
                &'a self,
                _model_override: Option<&'a str>,
            ) -> crate::BoxFuture<'a, ModelProbeOutcome> {
                Box::pin(async {
                    ModelProbeOutcome {
                        provider_id: "primary".into(),
                        model: "gpt-a".into(),
                        ok: false,
                        latency_ms: 1,
                        error_code: Some("503".into()),
                    }
                })
            }
        }

        #[derive(Debug)]
        struct SlowSecondaryProvider;
        impl DynChatProvider for SlowSecondaryProvider {
            fn projection(&self) -> EffectiveModelProviderProjection {
                EffectiveModelProviderProjection {
                    provider_id: "secondary".into(),
                    display_name: "Secondary".into(),
                    default_model: "gpt-b".into(),
                    allowed_models: vec!["gpt-b".into()],
                    secret_source: "env:SECONDARY".into(),
                    timeout_secs: 10,
                }
            }
            fn readiness(&self) -> crate::BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn synthesize_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
            ) -> crate::BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async { Ok(SynthesisOutput::without_usage("unused")) })
            }
            fn synthesize_stream_with_overrides<'a>(
                &'a self,
                _context: SynthesisContext,
                execution: &'a ExecutionContext,
                _overrides: SynthesisOverrides<'a>,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> crate::BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta(
                            "Fallback stream chunk [1] ".into(),
                        )))
                        .await;
                    execution.cancellation().cancelled().await;
                    Err(AginixError::Cancelled)
                })
            }
            fn probe<'a>(
                &'a self,
                _model_override: Option<&'a str>,
            ) -> crate::BoxFuture<'a, ModelProbeOutcome> {
                Box::pin(async {
                    ModelProbeOutcome {
                        provider_id: "secondary".into(),
                        model: "gpt-b".into(),
                        ok: true,
                        latency_ms: 1,
                        error_code: None,
                    }
                })
            }
        }

        let mut allowed = BTreeMap::new();
        allowed.insert("primary".into(), BTreeSet::from(["gpt-a".into()]));
        allowed.insert("secondary".into(), BTreeSet::from(["gpt-b".into()]));
        let seed = GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "org".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["documents".into()],
            }],
            "policy-v1",
        )
        .unwrap();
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
            allowed,
            seed,
            "policy-v1",
        ));
        policy_store
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 1,
                tenants: vec![DynamicTenant {
                    tenant_id: "tenant-a".into(),
                    display_name: "Tenant A".into(),
                    status: "active".into(),
                    revision: 1,
                }],
                tenant_policies: vec![DynamicTenantPolicy {
                    tenant_id: "tenant-a".into(),
                    quota_window_secs: None,
                    quota_max_requests: None,
                    quota_max_active: None,
                    max_iterations: None,
                    max_tasks: None,
                    max_candidates: None,
                    max_limit: None,
                    default_answer_mode: true,
                    require_grounding: true,
                    max_sensitivity: "internal".into(),
                    allowed_metadata_fields: vec!["source".into()],
                    chat_provider_id: Some("primary".into()),
                    chat_model: Some("gpt-a".into()),
                    chat_fallback_models: vec![ModelRouteTarget {
                        provider_id: "secondary".into(),
                        model: "gpt-b".into(),
                    }],
                    prompt_profile_id: None,
                    revision: 1,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();

        let metrics = Arc::new(OperationalMetrics::default());
        let sink = Arc::new(RecordingSpanSink::default());
        let mut providers: BTreeMap<String, Arc<dyn DynChatProvider>> = BTreeMap::new();
        providers.insert("primary".into(), Arc::new(FailingPrimaryProvider));
        providers.insert("secondary".into(), Arc::new(SlowSecondaryProvider));
        let catalog = Arc::new(
            ModelProviderCatalog::new(providers, Some(Arc::clone(&policy_store)))
                .with_operational_metrics(Arc::clone(&metrics)),
        );

        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc-1", "Rust", "safe memory")),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 4096,
            require_grounding: true,
            min_citations: 1,
        })
        .with_synthesizer(RoutingChatSynthesizer::new(Arc::clone(&catalog)))
        .with_span_sink(Arc::clone(&sink) as Arc<dyn SpanSink>)
        .require_production_retriever()
        .expect("runtime builds");

        let quota = InMemoryQuota::new(QuotaPolicy {
            max_requests_per_window: 10,
            window: Duration::from_secs(60),
            max_concurrent_requests: 4,
            max_cost_per_request: 100,
        })
        .expect("quota");
        let policy = DeliveryServicePolicy {
            required_permission: "search:read".into(),
            ..DeliveryServicePolicy::default()
        };
        let service = DeliveryService::new(runtime, StrictTestIdentityProvider, quota, policy)
            .expect("service")
            .with_operational_metrics(Arc::clone(&metrics))
            .with_model_catalog(Arc::clone(&catalog))
            .with_dynamic_policy(Arc::clone(&policy_store))
            .with_span_sink(Arc::clone(&sink) as Arc<dyn SpanSink>);

        let cancellation = CancellationToken::new();
        let mut rx = service
            .search_stream(DeliverySearchRequest {
                request_id: "req-stream-fb-cancel".into(),
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4738".into(),
                credential: "opaque-credential".into(),
                query: "rust".into(),
                limit: 1,
                answer_mode: Some(true),
                data_scopes: None,
                space_id: None,
                folder_path_prefix: None,
                budget: Budget::default(),
                deadline: Instant::now() + Duration::from_secs(10),
                body_bytes: 32,
                quota_cost: 1,
                cancellation: cancellation.clone(),
            })
            .await
            .expect("stream starts");

        let mut saw_delta = false;
        while let Some(ev) = rx.recv().await {
            if let PublicSearchStreamEvent::Delta { text } = ev {
                if !text.is_empty() {
                    saw_delta = true;
                    cancellation.cancel();
                }
            }
        }
        assert!(saw_delta, "fallback must emit a delta before cancellation");

        let spans = sink.spans.lock().unwrap();
        for op in ["aginix.synthesis.stream", "aginix.runtime.search_stream"] {
            let span = spans
                .iter()
                .find(|s| s.operation_name == op)
                .unwrap_or_else(|| panic!("missing span {op} in {spans:?}"));
            assert_eq!(
                span.attributes.get("aginix.synthesis_model"),
                Some(&SpanAttrValue::String("secondary/gpt-b".into())),
                "span {op} must record actual fallback model on mid-stream cancellation"
            );
            assert_eq!(
                span.attributes.get("aginix.model.fallback_used"),
                Some(&SpanAttrValue::Bool(true)),
                "span {op} must record fallback_used=true on mid-stream cancellation"
            );
        }
    }

    #[tokio::test]
    async fn delivery_token_budget_degrades_rejects_estimates_stream_disconnect_and_fails_closed() {
        use crate::{
            token_budget::tests::build_fake_enforcer, BudgetExceededAction, DynamicModelPricing,
            DynamicPolicySnapshot, DynamicPolicyStore, DynamicTenant, DynamicTenantPolicy,
            GitHubClaimMapper, GlobalHardCeilings, StreamSynthesisChunk, SynthesisConfig,
            SynthesisContext, SynthesisOutput, TokenUsageFlusher, TokenUsageRecord,
            UsageBatchTransport,
        };

        #[derive(Debug, Default)]
        struct CountingSynth {
            sync_calls: AtomicUsize,
            stream_calls: AtomicUsize,
            emit_usage_on_stream: AtomicBool,
        }
        impl crate::AsyncAnswerSynthesizer for CountingSynth {
            fn synthesize<'a>(
                &'a self,
                context: SynthesisContext,
                _token: &'a CancellationToken,
            ) -> BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async move {
                    self.sync_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(SynthesisOutput {
                        answer: "Grounded answer [1].".into(),
                        usage: Some(ResourceCharge::new(1, 600, 400)),
                        citations: context.citations,
                        grounding: GroundingStatus::Grounded { citation_count: 1 },
                        synthesis_model: Some("openai/gpt-4o".into()),
                        fallback_used: false,
                    })
                })
            }

            fn synthesize_stream<'a>(
                &'a self,
                _context: SynthesisContext,
                execution: &'a crate::ExecutionContext,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    self.stream_calls.fetch_add(1, Ordering::SeqCst);
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Metadata {
                            synthesis_model: Some("openai/gpt-4o".into()),
                            fallback_used: false,
                        }))
                        .await;
                    // Emit 10 UTF-8 characters ("1234567890") -> ceil(10/3) = 4 estimated tokens.
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta("1234567890".into())))
                        .await;
                    if self.emit_usage_on_stream.load(Ordering::SeqCst) {
                        let _ = tx
                            .send(Ok(StreamSynthesisChunk::Usage(ResourceCharge::new(
                                1, 200, 100,
                            ))))
                            .await;
                        return Ok(());
                    }
                    // Wait for client cancellation (simulating mid-stream disconnect without usage).
                    execution.cancellation().cancelled().await;
                    Err(AginixError::Cancelled)
                })
            }
        }

        #[derive(Debug, Default)]
        struct RecordingTransport {
            records: Mutex<Vec<TokenUsageRecord>>,
        }
        impl UsageBatchTransport for RecordingTransport {
            fn post_batch<'a>(&'a self, batch: Vec<TokenUsageRecord>) -> BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    self.records.lock().unwrap().extend(batch);
                    Ok(())
                })
            }
        }

        let metrics = Arc::new(OperationalMetrics::default());
        let (enforcer, fake_redis) = build_fake_enforcer(Arc::clone(&metrics));
        let transport = Arc::new(RecordingTransport::default());
        let flusher = TokenUsageFlusher::spawn_with_transport(
            Arc::clone(&transport) as Arc<dyn UsageBatchTransport>,
            Arc::clone(&metrics),
            64,
            8,
            Duration::from_secs(60),
        );
        enforcer.install_flusher(Arc::clone(&flusher));

        let ceilings = GlobalHardCeilings {
            max_iterations: 4,
            max_tasks: 16,
            max_candidates: 100,
            max_limit: 50,
            quota_window_secs: 60,
            quota_max_requests: 600,
            quota_max_active: 32,
            require_grounding: true,
        };
        let dynamic_policy = Arc::new(DynamicPolicyStore::new(
            ceilings,
            BTreeMap::new(),
            GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap(),
            "policy-v1",
        ));
        let apply_tenant_budget = |limit: u64, action: BudgetExceededAction| {
            dynamic_policy
                .apply_snapshot(DynamicPolicySnapshot {
                    revision: 1,
                    tenants: vec![DynamicTenant {
                        tenant_id: "tenant-a".into(),
                        display_name: "A".into(),
                        status: "active".into(),
                        revision: 1,
                    }],
                    tenant_policies: vec![DynamicTenantPolicy {
                        tenant_id: "tenant-a".into(),
                        default_answer_mode: true,
                        require_grounding: true,
                        max_sensitivity: "internal".into(),
                        allowed_metadata_fields: vec!["source".into()],
                        daily_token_limit: Some(limit),
                        budget_warn_percent: 80,
                        budget_exceeded_action: action,
                        revision: 1,
                        ..Default::default()
                    }],
                    model_pricing: vec![DynamicModelPricing {
                        provider_id: "openai".into(),
                        model: "gpt-4o".into(),
                        input_cost_per_million_micros: 2_000_000,
                        output_cost_per_million_micros: 4_000_000,
                    }],
                    ..Default::default()
                })
                .unwrap();
        };
        apply_tenant_budget(1_000, BudgetExceededAction::DegradeToRetrieval);

        let synth = Arc::new(CountingSynth::default());
        struct SharedSynth(Arc<CountingSynth>);
        impl crate::AsyncAnswerSynthesizer for SharedSynth {
            fn synthesize<'a>(
                &'a self,
                context: SynthesisContext,
                token: &'a CancellationToken,
            ) -> BoxFuture<'a, Result<SynthesisOutput>> {
                self.0.synthesize(context, token)
            }
            fn synthesize_stream<'a>(
                &'a self,
                context: SynthesisContext,
                execution: &'a crate::ExecutionContext,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> BoxFuture<'a, Result<()>> {
                self.0.synthesize_stream(context, execution, tx)
            }
        }

        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc-1", "Rust", "safe systems programming")),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .with_synthesizer(SharedSynth(Arc::clone(&synth)))
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 4000,
            require_grounding: true,
            min_citations: 1,
        })
        .require_production_retriever()
        .expect("production runtime");

        let service = DeliveryService::new(
            runtime,
            TestIdentityProvider,
            InMemoryQuota::default(),
            DeliveryServicePolicy::default(),
        )
        .expect("delivery service")
        .with_operational_metrics(Arc::clone(&metrics))
        .with_dynamic_policy(Arc::clone(&dynamic_policy))
        .with_token_budget(Arc::clone(&enforcer));

        let make_req = |req_id: &str| DeliverySearchRequest {
            request_id: req_id.into(),
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            credential: "valid-token".into(),
            query: "Rust".into(),
            limit: 5,
            budget: Budget::default(),
            answer_mode: Some(true),
            data_scopes: None,
            space_id: None,
            folder_path_prefix: None,
            body_bytes: 64,
            quota_cost: 1,
            deadline: Instant::now() + Duration::from_secs(5),
            cancellation: CancellationToken::new(),
        };

        // 1. Streaming disconnect mid-stream without usage estimates ceil(10/3) = 4 tokens.
        let stream_cancel = CancellationToken::new();
        let mut stream_req = make_req("req-stream-abort");
        stream_req.cancellation = stream_cancel.clone();
        let mut rx = service
            .search_stream(stream_req)
            .await
            .expect("stream starts");
        while let Some(ev) = rx.recv().await {
            if matches!(ev, PublicSearchStreamEvent::Delta { .. }) {
                stream_cancel.cancel();
            }
        }
        // Give spawned producer a moment to finish post-cancel recording.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(synth.stream_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            fake_redis.day_tokens_for_tenant("aginix", "tenant-a"),
            4,
            "mid-stream disconnect without usage must conservatively record ceil(10/3)=4 tokens"
        );

        // 2. First sync search runs LLM, consumes 1000 tokens (600+400), bringing total to 1004 >= 1000.
        let first = service
            .handle(make_req("req-sync-1"))
            .await
            .expect("first sync search succeeds");
        assert!(!first.budget_degraded);
        assert!(first.answer.is_some());
        assert_eq!(synth.sync_calls.load(Ordering::SeqCst), 1);
        assert_eq!(metrics.snapshot().token_budget_warnings, 1);

        // 3. Second sync search hits 100% under degrade_to_retrieval -> skips LLM, returns 200 + hits + budget_degraded=true.
        let degraded = service
            .handle(make_req("req-sync-degraded"))
            .await
            .expect("degraded sync search succeeds with hits");
        assert!(degraded.budget_degraded);
        assert_eq!(degraded.http_status(), 200);
        assert!(degraded.answer.is_none());
        assert!(!degraded.hits.is_empty());
        assert_eq!(
            synth.sync_calls.load(Ordering::SeqCst),
            1,
            "degrade_to_retrieval must NOT call LLM"
        );
        let wire_json = crate::http_server::search_response_json(&degraded);
        assert!(wire_json.contains("\"budget_degraded\":true"));
        assert_eq!(metrics.snapshot().token_budget_degraded, 1);

        // 4. Streaming search under degrade_to_retrieval skips LLM and emits hits -> done(budget_degraded: true).
        let mut rx_deg = service
            .search_stream(make_req("req-stream-degraded"))
            .await
            .expect("degraded stream starts");
        let mut saw_hits = false;
        let mut saw_done_degraded = false;
        while let Some(ev) = rx_deg.recv().await {
            match ev {
                PublicSearchStreamEvent::Hits { hits } => {
                    saw_hits = !hits.is_empty();
                }
                PublicSearchStreamEvent::Delta { .. } => {
                    panic!("degraded stream must not emit synthesis deltas");
                }
                PublicSearchStreamEvent::Done {
                    budget_degraded, ..
                } => {
                    saw_done_degraded = budget_degraded;
                }
                _ => {}
            }
        }
        assert!(saw_hits && saw_done_degraded);
        assert_eq!(synth.stream_calls.load(Ordering::SeqCst), 1);
        assert_eq!(metrics.snapshot().token_budget_degraded, 2);

        // 5. Switching policy to reject_429 rejects sync & stream with 429 BudgetExceeded without calling LLM.
        apply_tenant_budget(1_000, BudgetExceededAction::Reject429);
        let rejected_sync = service.handle(make_req("req-sync-429")).await;
        assert_eq!(rejected_sync, Err(AginixError::BudgetExceeded));
        let rejected_stream = service.search_stream(make_req("req-stream-429")).await;
        assert!(matches!(rejected_stream, Err(AginixError::BudgetExceeded)));
        assert_eq!(synth.sync_calls.load(Ordering::SeqCst), 1);
        assert_eq!(synth.stream_calls.load(Ordering::SeqCst), 1);
        assert_eq!(metrics.snapshot().token_budget_rejected, 2);

        // 5b. Malformed/oversized requests must fail admission (400) BEFORE hitting Redis or mutating budget metrics.
        let redis_calls_before = fake_redis.recorded_call_count();
        let mut invalid_sync = make_req("req-invalid-sync");
        invalid_sync.query = "q".repeat(100_000);
        assert!(matches!(
            service.handle(invalid_sync).await,
            Err(AginixError::InvalidRequest(_))
        ));
        let mut invalid_stream = make_req("req-invalid-stream");
        invalid_stream.query = "q".repeat(100_000);
        assert!(matches!(
            service.search_stream(invalid_stream).await,
            Err(AginixError::InvalidRequest(_))
        ));
        let mut oversized_stream = make_req("req-oversized-stream");
        oversized_stream.body_bytes = 10_000_000;
        assert!(matches!(
            service.search_stream(oversized_stream).await,
            Err(AginixError::BudgetExceeded)
        ));
        assert_eq!(
            fake_redis.recorded_call_count(),
            redis_calls_before,
            "admission failures must not invoke Redis budget precheck"
        );
        assert_eq!(
            metrics.snapshot().token_budget_rejected,
            2,
            "admission failures must not mutate token_budget_rejected metric"
        );

        // 6. Redis outage fail-closed: never calls LLM!
        fake_redis.set_unavailable(true);
        let err_outage = service.handle(make_req("req-outage-reject")).await;
        assert!(
            matches!(err_outage, Err(AginixError::AdapterFailure(_))),
            "reject_429 tenant must fail closed with DependencyFailure on Redis outage"
        );
        apply_tenant_budget(1_000, BudgetExceededAction::DegradeToRetrieval);
        let degraded_outage = service.handle(make_req("req-outage-degrade")).await.expect(
            "degrade_to_retrieval tenant degrades safely without calling LLM on Redis outage",
        );
        assert!(degraded_outage.budget_degraded);
        assert!(degraded_outage.answer.is_none());
        assert_eq!(
            synth.sync_calls.load(Ordering::SeqCst),
            1,
            "LLM must NEVER be invoked while Redis budget store is unavailable"
        );

        // 7. Verify flusher recorded both estimated stream-abort usage and real sync usage with computed cost.
        flusher.shutdown_and_flush().await;
        let flushed = transport.records.lock().unwrap();
        let abort_rec = flushed
            .iter()
            .find(|r| r.request_id == "req-stream-abort")
            .expect("stream-abort record flushed");
        assert!(abort_rec.estimated);
        assert_eq!(abort_rec.output_tokens, 4);
        let sync_rec = flushed
            .iter()
            .find(|r| r.request_id == "req-sync-1")
            .expect("sync-1 record flushed");
        assert!(!sync_rec.estimated);
        assert_eq!(sync_rec.input_tokens, 600);
        assert_eq!(sync_rec.output_tokens, 400);
        // (600 * 2_000_000)/1e6 + (400 * 4_000_000)/1e6 = 1200 + 1600 = 2800 micros
        assert_eq!(sync_rec.cost_micros, 2_800);
    }

    #[tokio::test]
    async fn delivery_token_budget_and_llm_metrics_decouple_from_resource_ledger() {
        use crate::{
            token_budget::tests::build_fake_enforcer, BudgetExceededAction, DynamicModelPricing,
            DynamicPolicySnapshot, DynamicPolicyStore, DynamicTenant, DynamicTenantPolicy,
            GitHubClaimMapper, GlobalHardCeilings, ResourceBudget, StreamSynthesisChunk,
            SynthesisConfig, SynthesisContext, SynthesisOutput, TokenUsageFlusher,
            TokenUsageRecord, UsageBatchTransport,
        };

        #[derive(Debug, Default)]
        struct ConfigurableSynth {
            // 0 = provider usage, 1 = no provider usage (estimate from answer)
            sync_mode: AtomicUsize,
            // 0 = pre-delta failure, 1 = deltas without provider usage
            stream_mode: AtomicUsize,
        }
        impl crate::AsyncAnswerSynthesizer for ConfigurableSynth {
            fn synthesize<'a>(
                &'a self,
                context: SynthesisContext,
                _token: &'a CancellationToken,
            ) -> BoxFuture<'a, Result<SynthesisOutput>> {
                Box::pin(async move {
                    let usage = if self.sync_mode.load(Ordering::SeqCst) == 0 {
                        Some(ResourceCharge::new(1, 50, 20))
                    } else {
                        None
                    };
                    Ok(SynthesisOutput {
                        answer: "Short answer [1].".into(),
                        usage,
                        citations: context.citations,
                        grounding: GroundingStatus::Grounded { citation_count: 1 },
                        synthesis_model: Some("openai/gpt-4o".into()),
                        fallback_used: false,
                    })
                })
            }

            fn synthesize_stream<'a>(
                &'a self,
                _context: SynthesisContext,
                _execution: &'a crate::ExecutionContext,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Metadata {
                            synthesis_model: Some("openai/gpt-4o".into()),
                            fallback_used: false,
                        }))
                        .await;
                    if self.stream_mode.load(Ordering::SeqCst) == 0 {
                        return Err(AginixError::AdapterFailure(AdapterError::new(
                            AdapterErrorKind::Server,
                            "pre-delta upstream failure",
                        )));
                    }
                    let _ = tx
                        .send(Ok(StreamSynthesisChunk::Delta("1234567890 [1]".into())))
                        .await;
                    Ok(())
                })
            }
        }

        struct SharedSynth(Arc<ConfigurableSynth>);
        impl crate::AsyncAnswerSynthesizer for SharedSynth {
            fn synthesize<'a>(
                &'a self,
                context: SynthesisContext,
                token: &'a CancellationToken,
            ) -> BoxFuture<'a, Result<SynthesisOutput>> {
                self.0.synthesize(context, token)
            }
            fn synthesize_stream<'a>(
                &'a self,
                context: SynthesisContext,
                execution: &'a crate::ExecutionContext,
                tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
            ) -> BoxFuture<'a, Result<()>> {
                self.0.synthesize_stream(context, execution, tx)
            }
        }

        #[derive(Debug, Default)]
        struct RecordingTransport {
            records: Mutex<Vec<TokenUsageRecord>>,
        }
        impl UsageBatchTransport for RecordingTransport {
            fn post_batch<'a>(&'a self, batch: Vec<TokenUsageRecord>) -> BoxFuture<'a, Result<()>> {
                Box::pin(async move {
                    self.records.lock().unwrap().extend(batch);
                    Ok(())
                })
            }
        }

        let metrics = Arc::new(OperationalMetrics::default());
        let (enforcer, _fake_redis) = build_fake_enforcer(Arc::clone(&metrics));
        let transport = Arc::new(RecordingTransport::default());
        let flusher = TokenUsageFlusher::spawn_with_transport(
            Arc::clone(&transport) as Arc<dyn UsageBatchTransport>,
            Arc::clone(&metrics),
            64,
            8,
            Duration::from_secs(60),
        );
        enforcer.install_flusher(Arc::clone(&flusher));

        let ceilings = GlobalHardCeilings {
            max_iterations: 4,
            max_tasks: 16,
            max_candidates: 100,
            max_limit: 50,
            quota_window_secs: 60,
            quota_max_requests: 600,
            quota_max_active: 32,
            require_grounding: true,
        };
        let dynamic_policy = Arc::new(DynamicPolicyStore::new(
            ceilings,
            BTreeMap::new(),
            GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap(),
            "policy-v1",
        ));
        dynamic_policy
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 1,
                tenants: vec![DynamicTenant {
                    tenant_id: "tenant-a".into(),
                    display_name: "A".into(),
                    status: "active".into(),
                    revision: 1,
                }],
                tenant_policies: vec![DynamicTenantPolicy {
                    tenant_id: "tenant-a".into(),
                    default_answer_mode: true,
                    require_grounding: true,
                    max_sensitivity: "internal".into(),
                    allowed_metadata_fields: vec!["source".into()],
                    daily_token_limit: Some(100_000),
                    budget_warn_percent: 80,
                    budget_exceeded_action: BudgetExceededAction::DegradeToRetrieval,
                    revision: 1,
                    ..Default::default()
                }],
                model_pricing: vec![DynamicModelPricing {
                    provider_id: "openai".into(),
                    model: "gpt-4o".into(),
                    input_cost_per_million_micros: 2_000_000,
                    output_cost_per_million_micros: 4_000_000,
                }],
                ..Default::default()
            })
            .unwrap();

        let synth = Arc::new(ConfigurableSynth::default());
        let large_doc_body = "Rust systems safety documentation ".repeat(120);
        let runtime = AsyncAgentRuntime::new(
            crate::DefaultQueryPlanner,
            ScopedTestRetriever::new(Document::new("doc-1", "Rust", large_doc_body)),
            crate::DefaultReranker,
        )
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .with_resource_budget(ResourceBudget::new(100, 100_000, 100_000, 8))
        .expect("resource budget")
        .with_synthesizer(SharedSynth(Arc::clone(&synth)))
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 4000,
            require_grounding: true,
            min_citations: 1,
        })
        .require_production_retriever()
        .expect("production runtime");

        let service = DeliveryService::new(
            runtime,
            TestIdentityProvider,
            InMemoryQuota::default(),
            DeliveryServicePolicy::default(),
        )
        .expect("delivery service")
        .with_operational_metrics(Arc::clone(&metrics))
        .with_dynamic_policy(Arc::clone(&dynamic_policy))
        .with_token_budget(Arc::clone(&enforcer));

        let make_req = |req_id: &str, answer_mode: Option<bool>| DeliverySearchRequest {
            request_id: req_id.into(),
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            credential: "valid-token".into(),
            query: "Rust".into(),
            limit: 5,
            budget: Budget::default(),
            answer_mode,
            data_scopes: None,
            space_id: None,
            folder_path_prefix: None,
            body_bytes: 64,
            quota_cost: 1,
            deadline: Instant::now() + Duration::from_secs(5),
            cancellation: CancellationToken::new(),
        };

        // (i) Sync retrieval-only (`answer_mode: Some(false)`) with ResourceBudget bills 0 LLM tokens.
        let no_answer = service
            .handle(make_req("req-no-answer", Some(false)))
            .await
            .expect("retrieval-only search succeeds");
        assert!(no_answer.answer.is_none());
        let ledger_usage = no_answer
            .resource_usage
            .expect("ResourceBudget populates retrieval ledger usage");
        assert!(
            ledger_usage.output_tokens > 200,
            "expected large retrieval doc-body estimate in ResourceLedger, got {}",
            ledger_usage.output_tokens
        );
        let prom_after_no_answer = metrics.prometheus_text();
        assert!(
            !prom_after_no_answer.contains("aginix_llm_tokens_total{"),
            "retrieval-only request must not record LLM token metrics"
        );

        // (ii-a) Sync synthesis with provider_usage bills ONLY provider_usage (50/20), not retrieval estimates.
        synth.sync_mode.store(0, Ordering::SeqCst);
        let sync_real = service
            .handle(make_req("req-sync-real", Some(true)))
            .await
            .expect("sync synthesis succeeds");
        assert!(sync_real.answer.is_some());
        assert!(
            sync_real.resource_usage.as_ref().unwrap().output_tokens > 200,
            "ResourceLedger still includes retrieval tokens"
        );
        let prom_after_real = metrics.prometheus_text();
        assert!(
            prom_after_real.contains(
                "aginix_llm_tokens_total{direction=\"prompt\",model=\"openai/gpt-4o\"} 50"
            ),
            "LLM prompt metrics must match synthesis provider_usage (50), got:\n{prom_after_real}"
        );
        assert!(
            prom_after_real.contains(
                "aginix_llm_tokens_total{direction=\"completion\",model=\"openai/gpt-4o\"} 20"
            ),
            "LLM completion metrics must match synthesis provider_usage (20), got:\n{prom_after_real}"
        );

        // (ii-b) Sync synthesis without provider_usage estimates strictly from answer chars, never retrieval tokens.
        synth.sync_mode.store(1, Ordering::SeqCst);
        let sync_est = service
            .handle(make_req("req-sync-est", Some(true)))
            .await
            .expect("sync synthesis without usage succeeds");
        let expected_sync_est =
            crate::estimate_stream_output_tokens(sync_est.answer.as_ref().unwrap().chars().count());

        // (iii) Streaming pre-delta synthesis failure with ResourceBudget bills 0 LLM tokens.
        synth.stream_mode.store(0, Ordering::SeqCst);
        let mut rx_fail = service
            .search_stream(make_req("req-stream-predelta-fail", Some(true)))
            .await
            .expect("stream starts");
        let mut saw_error = false;
        while let Some(ev) = rx_fail.recv().await {
            if matches!(ev, PublicSearchStreamEvent::Error { .. }) {
                saw_error = true;
            }
        }
        assert!(saw_error, "expected pre-delta stream error event");

        // (iv) Streaming deltas without provider_usage bills (0, est_out, estimated = true) — never ResourceLedger input_tokens.
        synth.stream_mode.store(1, Ordering::SeqCst);
        let mut rx_est = service
            .search_stream(make_req("req-stream-est", Some(true)))
            .await
            .expect("stream starts");
        let mut streamed_chars = 0usize;
        while let Some(ev) = rx_est.recv().await {
            if let PublicSearchStreamEvent::Delta { text } = ev {
                streamed_chars += text.chars().count();
            }
        }
        let expected_stream_est = crate::estimate_stream_output_tokens(streamed_chars);
        assert!(expected_stream_est > 0);

        flusher.shutdown_and_flush().await;
        let flushed = transport.records.lock().unwrap();
        assert!(
            flushed.iter().all(|r| r.request_id != "req-no-answer"),
            "answer_mode=false must not bill token budget: {flushed:?}"
        );
        assert!(
            flushed
                .iter()
                .all(|r| r.request_id != "req-stream-predelta-fail"),
            "pre-delta stream failure must not bill token budget: {flushed:?}"
        );

        let real_rec = flushed
            .iter()
            .find(|r| r.request_id == "req-sync-real")
            .expect("sync-real billed");
        assert!(!real_rec.estimated);
        assert_eq!(real_rec.input_tokens, 50);
        assert_eq!(real_rec.output_tokens, 20);

        let est_sync_rec = flushed
            .iter()
            .find(|r| r.request_id == "req-sync-est")
            .expect("sync-est billed");
        assert!(est_sync_rec.estimated);
        assert_eq!(est_sync_rec.input_tokens, 0);
        assert_eq!(est_sync_rec.output_tokens, expected_sync_est);

        let est_stream_rec = flushed
            .iter()
            .find(|r| r.request_id == "req-stream-est")
            .expect("stream-est billed");
        assert!(est_stream_rec.estimated);
        assert_eq!(est_stream_rec.input_tokens, 0);
        assert_eq!(est_stream_rec.output_tokens, expected_stream_est);
    }
}
