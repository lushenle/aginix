use std::{
    fmt,
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use crate::{
    AginixError, AsyncReranker, BoxFuture, CancellationToken, ExecutionContext, OperationalMetrics,
    Result, SearchHit, SearchRequest,
};

tokio::task_local! {
    static RERANK_DEGRADED_FLAG: AtomicBool;
}

pub(crate) async fn scope_rerank_degradation_flag<F, T>(future: F) -> (T, bool)
where
    F: Future<Output = T>,
{
    RERANK_DEGRADED_FLAG
        .scope(AtomicBool::new(false), async move {
            let output = future.await;
            let degraded = RERANK_DEGRADED_FLAG
                .try_with(|flag| flag.load(Ordering::Acquire))
                .unwrap_or(false);
            (output, degraded)
        })
        .await
}

fn mark_current_rerank_degraded() {
    let _ = RERANK_DEGRADED_FLAG.try_with(|flag| flag.store(true, Ordering::Release));
}

/// Pluggable candidate reranker.
pub trait Reranker: Send + Sync {
    /// Reranks candidates and may truncate them to the request limit.
    fn rerank(&self, request: &SearchRequest, candidates: Vec<SearchHit>)
        -> Result<Vec<SearchHit>>;

    /// Reranks candidates while observing the caller-owned cancellation token.
    ///
    /// Existing implementations can keep implementing [`Self::rerank`]. Rerankers that can
    /// interrupt in-flight work should override this method and propagate the token downstream.
    fn rerank_with_token(
        &self,
        request: &SearchRequest,
        candidates: Vec<SearchHit>,
        _token: &CancellationToken,
    ) -> Result<Vec<SearchHit>> {
        self.rerank(request, candidates)
    }

    /// Reranks candidates while observing cancellation and an optional deadline.
    fn rerank_with_context(
        &self,
        request: &SearchRequest,
        candidates: Vec<SearchHit>,
        context: &ExecutionContext,
    ) -> Result<Vec<SearchHit>> {
        self.rerank_with_token(request, candidates, context.cancellation())
    }
}

/// Stable score-descending reranker used by the local MVP.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultReranker;

impl Reranker for DefaultReranker {
    fn rerank(
        &self,
        request: &SearchRequest,
        mut candidates: Vec<SearchHit>,
    ) -> Result<Vec<SearchHit>> {
        candidates.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| left.document.id.cmp(&right.document.id))
        });
        candidates.truncate(request.limit.max(1));
        Ok(candidates)
    }
}

impl AsyncReranker for DefaultReranker {
    fn rerank<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        let result = if token.is_cancelled() {
            Err(AginixError::Cancelled)
        } else {
            Reranker::rerank(self, request, candidates)
        };
        Box::pin(async move { result })
    }
}

impl<T> AsyncReranker for Arc<T>
where
    T: AsyncReranker + ?Sized,
{
    fn rerank<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        (**self).rerank(request, candidates, token)
    }

    fn rerank_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        (**self).rerank_with_context(request, candidates, context)
    }
}

/// Fail-safe asynchronous reranker wrapper that degrades to a fallback reranker (such as
/// [`DefaultReranker`]) on upstream errors, timeouts, malformed responses, or open circuits,
/// while still propagating explicit caller cancellation.
pub struct FallbackReranker<P, F> {
    primary: P,
    fallback: F,
    metrics: Arc<OperationalMetrics>,
}

impl<P, F> fmt::Debug for FallbackReranker<P, F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FallbackReranker")
            .field("primary", &"<reranker>")
            .field("fallback", &"<reranker>")
            .field("metrics_configured", &true)
            .finish()
    }
}

impl<P, F> FallbackReranker<P, F>
where
    P: AsyncReranker,
    F: AsyncReranker,
{
    /// Wraps a primary asynchronous reranker with a fail-safe fallback and shared operational metrics.
    pub fn new(primary: P, fallback: F, metrics: Arc<OperationalMetrics>) -> Self {
        Self {
            primary,
            fallback,
            metrics,
        }
    }
}

impl<P, F> AsyncReranker for FallbackReranker<P, F>
where
    P: AsyncReranker,
    F: AsyncReranker,
{
    fn rerank<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            let context = ExecutionContext::new(token.clone(), None);
            self.rerank_with_context(request, candidates, &context)
                .await
        })
    }

    fn rerank_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            if context.is_cancelled() {
                return Err(AginixError::Cancelled);
            }
            if candidates.is_empty() {
                return Ok(Vec::new());
            }
            let fallback_candidates = candidates.clone();
            match self
                .primary
                .rerank_with_context(request, candidates, context)
                .await
            {
                Ok(hits) => Ok(hits),
                Err(AginixError::Cancelled) => Err(AginixError::Cancelled),
                Err(_) if context.is_cancelled() => Err(AginixError::Cancelled),
                Err(_) => {
                    self.metrics.record_rerank_degraded();
                    mark_current_rerank_degraded();
                    self.fallback
                        .rerank_with_context(request, fallback_candidates, context)
                        .await
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{
        AdapterError, AdapterErrorKind, AginixError, AsyncReranker, BoxFuture, CancellationToken,
        DataSensitivity, DefaultReranker, Document, ExecutionContext, FallbackReranker,
        HitProvenance, OperationalMetrics, Result, SearchHit, SearchRequest,
    };

    fn sample_hit(id: &str, score: f32) -> SearchHit {
        SearchHit {
            document: Document {
                id: id.into(),
                title: format!("Title {id}"),
                content: format!("Content {id}"),
                sensitivity: DataSensitivity::Internal,
                space_id: None,
                folder_id: None,
                source_url: None,
                metadata: Default::default(),
            },
            score,
            matched_query: "query".into(),
            provenance: HitProvenance {
                backend: "pgvector".into(),
                index_version: Some("v1".into()),
                matched_queries: vec!["query".into()],
            },
        }
    }

    struct FailingAsyncReranker;

    impl AsyncReranker for FailingAsyncReranker {
        fn rerank<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _candidates: Vec<SearchHit>,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
            Box::pin(async {
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Server,
                    "upstream reranker failed",
                )))
            })
        }
    }

    #[tokio::test]
    async fn fallback_reranker_preserves_rrf_order_on_upstream_error_and_records_metric() {
        let metrics = Arc::new(OperationalMetrics::default());
        let reranker =
            FallbackReranker::new(FailingAsyncReranker, DefaultReranker, Arc::clone(&metrics));
        let req = SearchRequest::new("退款排查").with_limit(2);
        let hits = vec![
            sample_hit("doc-2", 0.5),
            sample_hit("doc-1", 0.9),
            sample_hit("doc-3", 0.2),
        ];
        let ctx = ExecutionContext::new(CancellationToken::new(), None);
        let (res, degraded) =
            super::scope_rerank_degradation_flag(reranker.rerank_with_context(&req, hits, &ctx))
                .await;
        let out = res.expect("must degrade gracefully instead of failing search");
        assert!(degraded, "degradation flag must be set when primary fails");
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].document.id, "doc-1");
        assert_eq!(out[1].document.id, "doc-2");
        assert_eq!(metrics.snapshot().rerank_degraded, 1);
        assert!(metrics
            .prometheus_text()
            .contains("aginix_rerank_degraded_total 1\n"));
        assert!(metrics
            .render_openmetrics()
            .contains("aginix_rerank_degraded_total 1\n"));
    }

    #[tokio::test]
    async fn fallback_reranker_propagates_caller_cancellation_without_degrading() {
        let metrics = Arc::new(OperationalMetrics::default());
        let reranker =
            FallbackReranker::new(FailingAsyncReranker, DefaultReranker, Arc::clone(&metrics));
        let req = SearchRequest::new("退款排查").with_limit(2);
        let hits = vec![sample_hit("doc-1", 0.9)];
        let token = CancellationToken::new();
        token.cancel();
        let ctx = ExecutionContext::new(token, None);
        let err = reranker
            .rerank_with_context(&req, hits, &ctx)
            .await
            .expect_err("caller cancellation must propagate instead of degrading");
        assert_eq!(err, AginixError::Cancelled);
        assert_eq!(metrics.snapshot().rerank_degraded, 0);
    }
}
