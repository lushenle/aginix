use crate::{
    AginixError, AsyncQueryPlanner, BoxFuture, CancellationToken, ExecutionContext, Result,
    SearchRequest,
};

/// A planned query variant.
#[derive(Clone, PartialEq, Eq)]
pub struct QueryPlan {
    /// Query sent to a retriever.
    pub query: String,
    /// Position in the plan, starting at zero.
    pub step: usize,
}

impl std::fmt::Debug for QueryPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryPlan")
            .field("query", &"<redacted>")
            .field("query_bytes", &self.query.len())
            .field("step", &self.step)
            .finish()
    }
}

/// Produces one or more retrievable query variants from a user request.
pub trait QueryPlanner: Send + Sync {
    /// Builds a bounded plan. Implementations must not perform external side effects.
    fn plan(&self, request: &SearchRequest) -> Result<Vec<QueryPlan>>;

    /// Builds a plan while observing the caller-owned cancellation token.
    ///
    /// Existing implementations can keep implementing [`Self::plan`]. Planners that can
    /// interrupt in-flight work should override this method and propagate the token downstream.
    fn plan_with_token(
        &self,
        request: &SearchRequest,
        _token: &CancellationToken,
    ) -> Result<Vec<QueryPlan>> {
        self.plan(request)
    }

    /// Builds a plan while observing cancellation and an optional deadline.
    fn plan_with_context(
        &self,
        request: &SearchRequest,
        context: &ExecutionContext,
    ) -> Result<Vec<QueryPlan>> {
        self.plan_with_token(request, context.cancellation())
    }

    /// Builds a plan with an explicit materialization limit.
    ///
    /// Adapters that can bound output before allocation should override this method. The default
    /// preserves compatibility with existing implementations and validates immediately after the
    /// legacy vector is returned.
    fn plan_with_limit(
        &self,
        request: &SearchRequest,
        context: &ExecutionContext,
        max_items: usize,
    ) -> Result<Vec<QueryPlan>> {
        let plans = self.plan_with_context(request, context)?;
        if plans.len() > max_items {
            return Err(crate::AginixError::BudgetExceeded);
        }
        Ok(plans)
    }
}

/// A deterministic planner for the local MVP.
///
/// It keeps the original query and adds clauses split on common conjunctions. A model-backed
/// planner can replace it without changing the runtime or retriever contracts.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultQueryPlanner;

impl QueryPlanner for DefaultQueryPlanner {
    fn plan(&self, request: &SearchRequest) -> Result<Vec<QueryPlan>> {
        let query = request.query.trim();
        if query.is_empty() {
            return Err(AginixError::InvalidRequest(
                "query must not be empty".into(),
            ));
        }

        let mut queries = vec![query.to_owned()];
        for separator in [" and ", " then ", " 并且 ", " 以及 "] {
            for clause in query.split(separator) {
                let clause = clause.trim();
                if !clause.is_empty()
                    && clause.len() >= 2
                    && !queries.iter().any(|item| item == clause)
                {
                    queries.push(clause.to_owned());
                }
            }
        }

        Ok(queries
            .into_iter()
            .enumerate()
            .map(|(step, query)| QueryPlan { query, step })
            .collect())
    }
}

impl AsyncQueryPlanner for DefaultQueryPlanner {
    fn plan<'a>(
        &'a self,
        request: &'a SearchRequest,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        let result = if token.is_cancelled() {
            Err(AginixError::Cancelled)
        } else {
            QueryPlanner::plan(self, request)
        };
        Box::pin(async move { result })
    }
}
