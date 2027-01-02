use std::{collections::BTreeSet, fmt, time::Instant};

use crate::{
    AccessScope, AsyncRetriever, BoxFuture, CancellationToken, ExecutionContext, Result, SearchHit,
    SearchRequest,
};

const MAX_PAGE_TOKEN_BYTES: usize = 4096;
const MAX_PAGES_PER_REQUEST: usize = 1024;

/// Capabilities required from a retriever before it can be used by a production service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetrievalCapabilities {
    /// The backend applies the tenant predicate before returning candidates.
    pub tenant_filter_pushdown: bool,
    /// The backend applies data-scope predicates before returning candidates.
    pub data_scope_filter_pushdown: bool,
    /// The backend or adapter enforces page size before decoding/materialization.
    pub bounded_pagination: bool,
    /// The adapter bounds response bytes before decoding untrusted bodies.
    pub bounded_response: bool,
    /// Each hit carries backend and index provenance suitable for audit/grounding.
    pub provenance: bool,
    /// Maximum page size accepted by the adapter.
    pub max_page_items: usize,
    /// Maximum response body accepted by the adapter.
    pub max_response_bytes: usize,
}

impl RetrievalCapabilities {
    /// Capabilities of the in-process compatibility retrievers.
    pub const fn local_compatibility() -> Self {
        Self {
            tenant_filter_pushdown: false,
            data_scope_filter_pushdown: false,
            bounded_pagination: false,
            bounded_response: false,
            provenance: false,
            max_page_items: 0,
            max_response_bytes: 0,
        }
    }

    /// Validates that an adapter can enforce the production retrieval boundary.
    pub fn validate_production(self) -> Result<()> {
        if !self.tenant_filter_pushdown
            || !self.data_scope_filter_pushdown
            || !self.bounded_pagination
            || !self.bounded_response
            || !self.provenance
            || self.max_page_items == 0
            || self.max_response_bytes == 0
        {
            return Err(crate::AginixError::Unauthorized);
        }
        Ok(())
    }
}

/// One bounded retrieval page returned by a production adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct RetrievalPage {
    /// Candidates decoded within the requested item and byte limits.
    pub hits: Vec<SearchHit>,
    /// Opaque continuation token, if more candidates are available.
    pub next_page_token: Option<String>,
    /// Backend identifier used for provenance and dependency metrics.
    pub backend: String,
    /// Index version observed by the adapter, when available.
    pub index_version: Option<String>,
    /// Response bytes consumed by the adapter.
    pub response_bytes: usize,
}

/// Backend-facing request with the verified scope already separated from the user query.
#[derive(Clone, PartialEq, Eq)]
pub struct RetrievalBackendRequest {
    /// Planned query text. The backend adapter owns any provider-specific encoding.
    pub query: String,
    /// Tenant predicate that must be applied before candidate materialization.
    pub tenant_id: String,
    /// Data-scope predicates that must be applied before candidate materialization.
    pub data_scopes: Vec<String>,
    /// Optional knowledge space filter narrowed within authorized `data_scopes`.
    pub space_id: Option<String>,
    /// Optional folder path prefix filter narrowed within authorized `data_scopes`.
    pub folder_path_prefix: Option<String>,
    /// Policy version used to authorize the predicates.
    pub policy_version: String,
    /// Maximum number of candidates the backend may return.
    pub page_size: usize,
    /// Maximum response bytes the adapter may decode.
    pub max_response_bytes: usize,
    /// Opaque continuation token from the previous page, if any.
    pub page_token: Option<String>,
    /// Absolute request deadline, if supplied by Delivery.
    pub deadline: Option<Instant>,
}

impl fmt::Debug for RetrievalBackendRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RetrievalBackendRequest")
            .field("query", &"<redacted>")
            .field("tenant_id", &"<redacted>")
            .field("data_scope_count", &self.data_scopes.len())
            .field("space_id_present", &self.space_id.is_some())
            .field(
                "folder_path_prefix_present",
                &self.folder_path_prefix.is_some(),
            )
            .field("policy_version", &self.policy_version)
            .field("page_size", &self.page_size)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("page_token_present", &self.page_token.is_some())
            .field("deadline", &self.deadline)
            .finish()
    }
}

/// Application-owned lexical/vector/hybrid backend transport.
pub trait RetrievalBackend: Send + Sync {
    /// Executes one bounded query after the adapter has supplied the verified ACL scope.
    fn search_page<'a>(
        &'a self,
        request: &'a RetrievalBackendRequest,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<RetrievalPage>>;

    /// Reports whether the backend can accept requests now.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

/// Production retrieval adapter around an application-owned backend client.
pub struct ProductionRetriever<B> {
    backend: B,
    capabilities: RetrievalCapabilities,
    backend_name: String,
}

impl<B> fmt::Debug for ProductionRetriever<B>
where
    B: fmt::Debug,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProductionRetriever")
            .field("backend", &self.backend)
            .field("capabilities", &self.capabilities)
            .field("backend_name", &self.backend_name)
            .finish()
    }
}

impl<B> ProductionRetriever<B> {
    /// Creates an adapter and validates the production retrieval capability declaration.
    pub fn new(
        backend: B,
        backend_name: impl Into<String>,
        capabilities: RetrievalCapabilities,
    ) -> Result<Self> {
        let backend_name = backend_name.into();
        if backend_name.trim().is_empty() {
            return Err(crate::AginixError::InvalidRequest(
                "retrieval backend name must not be empty".into(),
            ));
        }
        capabilities.validate_production()?;
        Ok(Self {
            backend,
            capabilities,
            backend_name,
        })
    }

    /// Returns the wrapped backend client.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns the configured backend name used for provenance verification.
    pub fn backend_name(&self) -> &str {
        &self.backend_name
    }

    async fn search_page_with_token(
        &self,
        request: &SearchRequest,
        scope: &AccessScope,
        context: &ExecutionContext,
        page_size: usize,
        page_token: Option<String>,
    ) -> Result<RetrievalPage>
    where
        B: RetrievalBackend,
    {
        let backend_request = RetrievalBackendRequest {
            query: request.query.clone(),
            tenant_id: scope.tenant_id().to_owned(),
            data_scopes: scope.data_scopes().to_vec(),
            space_id: request.space_id.clone(),
            folder_path_prefix: request.folder_path_prefix.clone(),
            policy_version: scope.policy_version().to_owned(),
            page_size,
            max_response_bytes: self.capabilities.max_response_bytes,
            page_token,
            deadline: context.deadline(),
        };
        let page = self.backend.search_page(&backend_request, context).await?;
        page.validate(self.capabilities)?;
        if page.backend != self.backend_name {
            return Err(crate::AginixError::InvalidRequest(
                "retrieval provenance backend does not match adapter".into(),
            ));
        }
        Ok(page)
    }

    async fn search_all_pages(
        &self,
        request: &SearchRequest,
        scope: &AccessScope,
        context: &ExecutionContext,
        max_items: usize,
    ) -> Result<Vec<SearchHit>>
    where
        B: RetrievalBackend,
    {
        if max_items == 0 {
            return Err(crate::AginixError::BudgetExceeded);
        }
        let mut hits = Vec::with_capacity(max_items.min(self.capabilities.max_page_items));
        let mut page_token = None;
        let mut seen_tokens = BTreeSet::new();

        for _ in 0..MAX_PAGES_PER_REQUEST {
            if context.is_cancelled() {
                return Err(crate::AginixError::Cancelled);
            }
            if context.is_expired() {
                return Err(crate::AginixError::Timeout);
            }
            let page_size = (max_items - hits.len()).min(self.capabilities.max_page_items);
            if page_size == 0 {
                break;
            }
            let page = self
                .search_page_with_token(request, scope, context, page_size, page_token.clone())
                .await?;
            if page.hits.len() > page_size {
                return Err(crate::AginixError::BudgetExceeded);
            }
            hits.extend(page.hits);
            if hits.len() >= max_items {
                break;
            }
            page_token = match page.next_page_token {
                None => {
                    page_token = None;
                    break;
                }
                Some(token) if token.is_empty() || token.len() > MAX_PAGE_TOKEN_BYTES => {
                    return Err(crate::AginixError::InvalidRequest(
                        "retrieval continuation token is invalid".into(),
                    ));
                }
                Some(token) if !seen_tokens.insert(token.clone()) => {
                    return Err(crate::AginixError::InvalidRequest(
                        "retrieval continuation token repeated".into(),
                    ));
                }
                Some(token) => Some(token),
            };
        }

        if page_token.is_some() && hits.len() < max_items {
            return Err(crate::AginixError::BudgetExceeded);
        }
        Ok(hits)
    }
}

impl<B> AsyncRetriever for ProductionRetriever<B>
where
    B: RetrievalBackend,
{
    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.backend.readiness()
    }

    fn capabilities(&self) -> RetrievalCapabilities {
        self.capabilities
    }

    fn search<'a>(
        &'a self,
        request: &'a SearchRequest,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            let context = ExecutionContext::new(token.clone(), request.deadline);
            let scope = request.context.access_scope()?;
            self.search_all_pages(request, &scope, &context, request.limit)
                .await
        })
    }

    fn search_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            let scope = request.context.access_scope()?;
            self.search_all_pages(request, &scope, context, request.limit)
                .await
        })
    }

    fn search_with_scope_limit<'a>(
        &'a self,
        request: &'a SearchRequest,
        scope: &'a AccessScope,
        context: &'a ExecutionContext,
        max_items: usize,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            self.search_all_pages(request, scope, context, max_items)
                .await
        })
    }

    fn search_page<'a>(
        &'a self,
        request: &'a SearchRequest,
        scope: &'a AccessScope,
        context: &'a ExecutionContext,
        page_size: usize,
    ) -> BoxFuture<'a, Result<RetrievalPage>> {
        Box::pin(async move {
            if context.is_cancelled() || context.is_expired() {
                return Err(if context.is_cancelled() {
                    crate::AginixError::Cancelled
                } else {
                    crate::AginixError::Timeout
                });
            }
            request.context.require_verified()?;
            if page_size == 0 || page_size > self.capabilities.max_page_items {
                return Err(crate::AginixError::BudgetExceeded);
            }
            self.search_page_with_token(request, scope, context, page_size, None)
                .await
        })
    }
}

impl RetrievalPage {
    /// Validates page accounting before the page enters the merge stage.
    pub fn validate(&self, capabilities: RetrievalCapabilities) -> Result<()> {
        if self.hits.len() > capabilities.max_page_items
            || self.response_bytes > capabilities.max_response_bytes
            || self.backend.trim().is_empty()
        {
            return Err(crate::AginixError::BudgetExceeded);
        }
        if self.hits.iter().any(|hit| {
            hit.document.id.is_empty()
                || hit.provenance.backend.is_empty()
                || hit.provenance.backend != self.backend
        }) {
            return Err(crate::AginixError::InvalidRequest(
                "retrieval provenance is incomplete".into(),
            ));
        }
        if self
            .next_page_token
            .as_deref()
            .is_some_and(|token| token.is_empty() || token.len() > MAX_PAGE_TOKEN_BYTES)
        {
            return Err(crate::AginixError::InvalidRequest(
                "retrieval continuation token is invalid".into(),
            ));
        }
        Ok(())
    }
}

/// Pluggable retrieval backend.
pub trait Retriever: Send + Sync {
    /// Reports whether the retrieval dependency can accept bounded requests.
    fn readiness(&self) -> bool {
        true
    }

    /// Reports whether this adapter can enforce the production retrieval contract.
    fn capabilities(&self) -> RetrievalCapabilities {
        RetrievalCapabilities::local_compatibility()
    }

    /// Validates the production adapter boundary before service startup.
    fn validate_production(&self) -> Result<()> {
        self.capabilities().validate_production()
    }

    /// Retrieves candidate documents for one planned query.
    fn search(&self, request: &SearchRequest) -> Result<Vec<SearchHit>>;

    /// Retrieves candidates while observing the caller-owned cancellation token.
    ///
    /// Existing implementations can keep implementing [`Self::search`]. Adapters that can
    /// interrupt in-flight work should override this method and propagate the token downstream.
    fn search_with_token(
        &self,
        request: &SearchRequest,
        _token: &CancellationToken,
    ) -> Result<Vec<SearchHit>> {
        self.search(request)
    }

    /// Retrieves candidates while observing cancellation and an optional deadline.
    fn search_with_context(
        &self,
        request: &SearchRequest,
        context: &ExecutionContext,
    ) -> Result<Vec<SearchHit>> {
        self.search_with_token(request, context.cancellation())
    }

    /// Retrieves candidates with an explicit materialization limit.
    ///
    /// Network adapters should override this method and enforce the limit while decoding or
    /// paginating. The default validates immediately after the legacy vector is returned.
    fn search_with_limit(
        &self,
        request: &SearchRequest,
        context: &ExecutionContext,
        max_items: usize,
    ) -> Result<Vec<SearchHit>> {
        let hits = self.search_with_context(request, context)?;
        if hits.len() > max_items {
            return Err(crate::AginixError::BudgetExceeded);
        }
        Ok(hits)
    }

    /// Returns a bounded page while preserving compatibility with legacy vector adapters.
    ///
    /// Production adapters should override this method and apply `scope` in the backend query
    /// before decoding. The compatibility implementation fails closed because a legacy adapter
    /// cannot prove that it enforced tenant/data-scope predicates.
    fn search_page(
        &self,
        _request: &SearchRequest,
        _scope: &AccessScope,
        _context: &ExecutionContext,
        _page_size: usize,
    ) -> Result<RetrievalPage> {
        Err(crate::AginixError::Unauthorized)
    }

    /// Retrieves all available pages up to the caller's materialization limit.
    ///
    /// The compatibility implementation fails closed when a legacy adapter returns a
    /// continuation token, because it cannot safely consume provider-specific pagination.
    fn search_with_scope_limit(
        &self,
        request: &SearchRequest,
        scope: &AccessScope,
        context: &ExecutionContext,
        max_items: usize,
    ) -> Result<Vec<SearchHit>> {
        let page = self.search_page(request, scope, context, max_items)?;
        page.validate(self.capabilities())?;
        if page.next_page_token.is_some() {
            return Err(crate::AginixError::InvalidRequest(
                "retrieval continuation token was not consumed".into(),
            ));
        }
        if page.hits.len() > max_items {
            return Err(crate::AginixError::BudgetExceeded);
        }
        Ok(page.hits)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug, Clone)]
    struct RecordingBackend {
        request: Arc<Mutex<Option<RetrievalBackendRequest>>>,
    }

    impl RetrievalBackend for RecordingBackend {
        fn search_page<'a>(
            &'a self,
            request: &'a RetrievalBackendRequest,
            _context: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<RetrievalPage>> {
            *self.request.lock().expect("recording mutex") = Some(request.clone());
            Box::pin(async {
                Ok(RetrievalPage {
                    hits: Vec::new(),
                    next_page_token: None,
                    backend: "search".into(),
                    index_version: Some("v1".into()),
                    response_bytes: 1,
                })
            })
        }
    }

    #[derive(Debug, Clone)]
    struct PaginatedBackend {
        tokens: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl RetrievalBackend for PaginatedBackend {
        fn search_page<'a>(
            &'a self,
            request: &'a RetrievalBackendRequest,
            _context: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<RetrievalPage>> {
            Box::pin(async move {
                self.tokens
                    .lock()
                    .expect("pagination mutex")
                    .push(request.page_token.clone());
                let (id, next_page_token) = match request.page_token.as_deref() {
                    None => ("first", Some("page-2".into())),
                    Some("page-2") => ("second", None),
                    Some(_) => {
                        return Err(crate::AginixError::InvalidRequest(
                            "unexpected token".into(),
                        ))
                    }
                };
                Ok(RetrievalPage {
                    hits: vec![SearchHit {
                        document: crate::Document::new(id, id, "bounded"),
                        score: 1.0,
                        matched_query: request.query.clone(),
                        provenance: crate::HitProvenance {
                            backend: "search".into(),
                            index_version: Some("v1".into()),
                            matched_queries: vec![request.query.clone()],
                        },
                    }],
                    next_page_token,
                    backend: "search".into(),
                    index_version: Some("v1".into()),
                    response_bytes: 32,
                })
            })
        }
    }

    #[test]
    fn compatibility_capabilities_fail_closed_for_production() {
        assert!(RetrievalCapabilities::local_compatibility()
            .validate_production()
            .is_err());
    }

    #[test]
    fn retrieval_page_checks_item_and_response_bounds() {
        let capabilities = RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 1,
            max_response_bytes: 16,
        };
        let page = RetrievalPage {
            hits: Vec::new(),
            next_page_token: Some("opaque".into()),
            backend: "search".into(),
            index_version: Some("v1".into()),
            response_bytes: 16,
        };
        assert!(page.validate(capabilities).is_ok());
    }

    #[tokio::test]
    async fn production_adapter_pushes_verified_scope_before_backend_call() {
        let recorded = Arc::new(Mutex::new(None));
        let capabilities = RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 10,
            max_response_bytes: 1024,
        };
        let retriever = ProductionRetriever::new(
            RecordingBackend {
                request: Arc::clone(&recorded),
            },
            "search",
            capabilities,
        )
        .expect("production capabilities are valid");
        let verified = crate::VerifiedPolicyContext::from_principal(crate::VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "issuer",
            "policy-v1",
        ));
        let request = SearchRequest::new("rust")
            .with_limit(2)
            .with_verified_context(verified);
        let context = ExecutionContext::new(CancellationToken::new(), None);
        let scope = request.context.access_scope().expect("verified scope");
        retriever
            .search_page(&request, &scope, &context, 2)
            .await
            .expect("backend call succeeds");
        let request = recorded
            .lock()
            .expect("recording mutex")
            .clone()
            .expect("backend received request");
        assert_eq!(request.tenant_id, "tenant-a");
        assert_eq!(request.data_scopes, vec!["documents"]);
        assert_eq!(request.policy_version, "policy-v1");
        assert_eq!(request.page_size, 2);
    }

    #[tokio::test]
    async fn production_adapter_consumes_continuation_pages_without_exceeding_limit() {
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let capabilities = RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 1,
            max_response_bytes: 1024,
        };
        let retriever = ProductionRetriever::new(
            PaginatedBackend {
                tokens: Arc::clone(&tokens),
            },
            "search",
            capabilities,
        )
        .expect("production capabilities are valid");
        let verified = crate::VerifiedPolicyContext::from_principal(crate::VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "issuer",
            "policy-v1",
        ));
        let request = SearchRequest::new("rust")
            .with_limit(2)
            .with_verified_context(verified);
        let context = ExecutionContext::new(CancellationToken::new(), None);
        let scope = request.context.access_scope().expect("verified scope");
        let hits = retriever
            .search_with_scope_limit(&request, &scope, &context, 2)
            .await
            .expect("all pages are consumed");

        assert_eq!(hits.len(), 2);
        assert_eq!(
            *tokens.lock().expect("pagination mutex"),
            vec![None, Some("page-2".into())]
        );
    }

    #[tokio::test]
    async fn production_adapter_returns_short_final_page_without_false_budget_exhaustion() {
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let retriever = ProductionRetriever::new(
            PaginatedBackend {
                tokens: Arc::clone(&tokens),
            },
            "search",
            RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 1,
                max_response_bytes: 1024,
            },
        )
        .unwrap();
        let verified = crate::VerifiedPolicyContext::from_principal(crate::VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "issuer",
            "policy-v1",
        ));
        let request = SearchRequest::new("rust")
            .with_limit(3)
            .with_verified_context(verified);
        let context = ExecutionContext::new(CancellationToken::new(), None);
        let scope = request.context.access_scope().unwrap();

        let hits = retriever
            .search_with_scope_limit(&request, &scope, &context, 3)
            .await
            .expect("short final page is a complete result");
        assert_eq!(hits.len(), 2);
        assert_eq!(*tokens.lock().unwrap(), vec![None, Some("page-2".into())]);
    }

    #[tokio::test]
    async fn production_adapter_rejects_repeated_continuation_tokens() {
        #[derive(Debug)]
        struct RepeatingBackend;

        impl RetrievalBackend for RepeatingBackend {
            fn search_page<'a>(
                &'a self,
                _request: &'a RetrievalBackendRequest,
                _context: &'a ExecutionContext,
            ) -> BoxFuture<'a, Result<RetrievalPage>> {
                Box::pin(async {
                    Ok(RetrievalPage {
                        hits: Vec::new(),
                        next_page_token: Some("same".into()),
                        backend: "search".into(),
                        index_version: None,
                        response_bytes: 1,
                    })
                })
            }
        }

        let capabilities = RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 1,
            max_response_bytes: 1024,
        };
        let retriever = ProductionRetriever::new(RepeatingBackend, "search", capabilities)
            .expect("production capabilities are valid");
        let verified = crate::VerifiedPolicyContext::from_principal(crate::VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "issuer",
            "policy-v1",
        ));
        let request = SearchRequest::new("rust").with_verified_context(verified);
        let context = ExecutionContext::new(CancellationToken::new(), None);
        let scope = request.context.access_scope().expect("verified scope");
        assert!(matches!(
            retriever
                .search_with_scope_limit(&request, &scope, &context, 2)
                .await,
            Err(crate::AginixError::InvalidRequest(_))
        ));
    }
}
