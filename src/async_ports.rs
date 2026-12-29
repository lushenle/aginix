use std::{future::Future, pin::Pin};

use crate::{
    AccessScope, CancellationToken, ExecutionContext, QueryPlan, Result, RetrievalCapabilities,
    RetrievalPage, SearchHit, SearchRequest, StreamSynthesisChunk, SynthesisContext,
    SynthesisOutput,
};

/// Executor-independent boxed future used by asynchronous ports.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asynchronous query planning boundary.
pub trait AsyncQueryPlanner: Send + Sync {
    /// Builds a bounded plan while observing the caller-owned cancellation token.
    fn plan<'a>(
        &'a self,
        request: &'a SearchRequest,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>>;

    /// Builds a bounded plan while observing the full execution context.
    fn plan_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        self.plan(request, context.cancellation())
    }

    /// Builds a plan with an explicit materialization limit.
    ///
    /// Adapters that can bound output before allocation should override this method. The default
    /// preserves compatibility with existing implementations and validates after the legacy
    /// vector is returned.
    fn plan_with_limit<'a>(
        &'a self,
        request: &'a SearchRequest,
        context: &'a ExecutionContext,
        max_items: usize,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(async move {
            let plans = self.plan_with_context(request, context).await?;
            if plans.len() > max_items {
                return Err(crate::AginixError::BudgetExceeded);
            }
            Ok(plans)
        })
    }
}

/// Asynchronous retrieval boundary.
pub trait AsyncRetriever: Send + Sync {
    /// Reports whether the retriever can currently accept bounded requests.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }

    /// Reports whether this adapter can enforce the production retrieval contract.
    fn capabilities(&self) -> RetrievalCapabilities {
        RetrievalCapabilities::local_compatibility()
    }

    /// Validates the production adapter boundary before service startup.
    fn validate_production(&self) -> Result<()> {
        self.capabilities().validate_production()
    }

    /// Retrieves candidates while observing the caller-owned cancellation token.
    fn search<'a>(
        &'a self,
        request: &'a SearchRequest,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>>;

    /// Retrieves candidates while observing the full execution context.
    fn search_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        self.search(request, context.cancellation())
    }

    /// Retrieves candidates with an explicit materialization limit.
    ///
    /// Network adapters should override this method and enforce the limit while decoding or
    /// paginating. The default validates after the legacy vector is returned.
    fn search_with_limit<'a>(
        &'a self,
        request: &'a SearchRequest,
        context: &'a ExecutionContext,
        max_items: usize,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            let hits = self.search_with_context(request, context).await?;
            if hits.len() > max_items {
                return Err(crate::AginixError::BudgetExceeded);
            }
            Ok(hits)
        })
    }

    /// Retrieves one bounded page after applying the verified backend access scope.
    ///
    /// Production adapters must override this method. The compatibility implementation fails
    /// closed because a legacy vector method cannot prove ACL pushdown or response accounting.
    fn search_page<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _scope: &'a AccessScope,
        _context: &'a ExecutionContext,
        _page_size: usize,
    ) -> BoxFuture<'a, Result<RetrievalPage>> {
        Box::pin(async { Err(crate::AginixError::Unauthorized) })
    }

    /// Retrieves all available pages up to the caller's materialization limit.
    ///
    /// The compatibility implementation fails closed when a legacy adapter returns a
    /// continuation token, because it cannot safely consume provider-specific pagination.
    fn search_with_scope_limit<'a>(
        &'a self,
        request: &'a SearchRequest,
        scope: &'a AccessScope,
        context: &'a ExecutionContext,
        max_items: usize,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async move {
            let page = self.search_page(request, scope, context, max_items).await?;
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
        })
    }
}

/// Asynchronous reranking boundary.
pub trait AsyncReranker: Send + Sync {
    /// Reranks candidates while observing the caller-owned cancellation token.
    fn rerank<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>>;

    /// Reranks candidates while observing the full execution context.
    fn rerank_with_context<'a>(
        &'a self,
        request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        self.rerank(request, candidates, context.cancellation())
    }
}

/// Asynchronous answer synthesis boundary.
pub trait AsyncAnswerSynthesizer: Send + Sync {
    /// Reports whether the model dependency can accept bounded requests.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }

    /// Produces an answer from bounded context while observing cancellation.
    fn synthesize<'a>(
        &'a self,
        context: SynthesisContext,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<SynthesisOutput>>;

    /// Produces an answer while observing the full execution context.
    fn synthesize_with_context<'a>(
        &'a self,
        context: SynthesisContext,
        execution: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<SynthesisOutput>> {
        self.synthesize(context, execution.cancellation())
    }

    /// Streams incremental answer chunks while observing cancellation and an optional deadline.
    ///
    /// Streaming-capable synthesizers override this method to emit [`StreamSynthesisChunk::Delta`]
    /// and [`StreamSynthesisChunk::Usage`] incrementally over `tx`. The default fallback invokes
    /// [`Self::synthesize_with_context`] and emits the completed answer as one delta chunk.
    fn synthesize_stream<'a>(
        &'a self,
        context: SynthesisContext,
        execution: &'a ExecutionContext,
        tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let output = self.synthesize_with_context(context, execution).await?;
            if !output.answer.is_empty() {
                let _ = tx
                    .send(Ok(StreamSynthesisChunk::Delta(output.answer)))
                    .await;
            }
            if let Some(usage) = output.usage {
                let _ = tx.send(Ok(StreamSynthesisChunk::Usage(usage))).await;
            }
            Ok(())
        })
    }
}
