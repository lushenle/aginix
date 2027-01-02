use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::observability::redact_query_identifier;
use crate::resource::estimate_tokens;
use crate::runtime_common::{
    bound_runtime_output, budget_stop, classify_component_error, effective_budget,
    effective_deadline, error_category, execution_stop, finalize_synthesis_output, merge_hit,
    record_elapsed as record_runtime_elapsed, record_failure as record_runtime_failure,
    record_trace as record_runtime_trace, reserve_synthesis_input, response,
    response_with_grounding, terminal_trace_event, validate_request_preflight,
};
use crate::{
    AdmissionPolicy, AginixError, AnswerSynthesizer, Budget, CancellationToken, Citation,
    DataGovernancePolicy, DefaultQueryPlanner, DefaultReranker, ExecutionContext, GroundingStatus,
    NoopTraceSink, QueryPlanner, Reranker, ResourceBudget, ResourceCharge, ResourceLedger,
    ResourceUsage, Result, Retriever, RuntimeConfig, SearchHit, SearchRequest, SearchResponse,
    SearchStatus, SearchTrace, StopReason, SynthesisConfig, SynthesisContext, TraceEvent,
    TraceSink, VerifiedPolicyContext,
};

/// Agentic search runtime coordinating planning, retrieval, merging and reranking.
pub struct AgentRuntime<R, P = DefaultQueryPlanner, O = DefaultReranker> {
    retriever: R,
    planner: P,
    reranker: O,
    config: RuntimeConfig,
    budget: Budget,
    timeout: Option<Duration>,
    trace_sink: Arc<dyn TraceSink>,
    synthesizer: Option<Arc<dyn AnswerSynthesizer>>,
    synthesis_config: SynthesisConfig,
    resource_budget: Option<ResourceBudget>,
    admission_policy: AdmissionPolicy,
    data_policy: DataGovernancePolicy,
    require_verified_context: bool,
}

impl<R, P, O> fmt::Debug for AgentRuntime<R, P, O> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentRuntime")
            .field("config", &self.config)
            .field("budget", &self.budget)
            .field("timeout", &self.timeout)
            .field("synthesis_config", &self.synthesis_config)
            .field("resource_budget", &self.resource_budget)
            .field("admission_policy", &self.admission_policy)
            .field("data_policy", &self.data_policy)
            .field("require_verified_context", &self.require_verified_context)
            .finish_non_exhaustive()
    }
}

impl<R> AgentRuntime<R> {
    /// Starts a builder with deterministic local planner and reranker defaults.
    pub fn builder(retriever: R) -> AgentRuntimeBuilder<R> {
        AgentRuntimeBuilder::new(retriever)
    }

    /// Starts a runtime with deterministic local planner and reranker defaults.
    pub fn new(retriever: R) -> Self {
        Self {
            retriever,
            planner: DefaultQueryPlanner,
            reranker: DefaultReranker,
            config: RuntimeConfig::default(),
            budget: Budget::default(),
            timeout: None,
            trace_sink: Arc::new(NoopTraceSink),
            synthesizer: None,
            synthesis_config: SynthesisConfig::default(),
            resource_budget: None,
            admission_policy: AdmissionPolicy::default(),
            data_policy: DataGovernancePolicy::default(),
            require_verified_context: false,
        }
    }
}

impl<R, P, O> AgentRuntime<R, P, O>
where
    R: Retriever,
    P: QueryPlanner,
    O: Reranker,
{
    /// Creates a fully configured runtime.
    pub fn with_components(
        retriever: R,
        planner: P,
        reranker: O,
        config: RuntimeConfig,
    ) -> Result<Self> {
        if config.max_iterations == 0 {
            return Err(AginixError::InvalidRequest(
                "max_iterations must be greater than zero".into(),
            ));
        }
        Ok(Self {
            retriever,
            planner,
            reranker,
            config,
            budget: Budget {
                max_iterations: config.max_iterations,
                ..Budget::default()
            },
            timeout: None,
            trace_sink: Arc::new(NoopTraceSink),
            synthesizer: None,
            synthesis_config: SynthesisConfig::default(),
            resource_budget: None,
            admission_policy: AdmissionPolicy::default(),
            data_policy: DataGovernancePolicy::default(),
            require_verified_context: false,
        })
    }

    /// Executes a bounded agentic search.
    pub fn search(&self, request: SearchRequest) -> Result<SearchResponse> {
        self.search_with_token(request, CancellationToken::new())
    }

    /// Returns the data governance policy enforced before synthesis and response projection.
    pub fn data_governance_policy(&self) -> &DataGovernancePolicy {
        &self.data_policy
    }

    /// Reports whether required runtime dependencies can accept bounded requests.
    pub fn readiness(&self) -> bool {
        self.retriever.readiness()
            && (!self.synthesis_config.enabled
                || self
                    .synthesizer
                    .as_ref()
                    .is_some_and(|synthesizer| synthesizer.readiness()))
    }

    /// Executes a search using a delivery-issued verified identity and data scope.
    pub fn search_with_verified_context(
        &self,
        request: SearchRequest,
        context: VerifiedPolicyContext,
    ) -> Result<SearchResponse> {
        self.search_with_token(
            request.with_verified_context(context),
            CancellationToken::new(),
        )
    }

    /// Executes a verified search with a caller-owned cancellation token.
    pub fn search_with_verified_context_and_token(
        &self,
        request: SearchRequest,
        context: VerifiedPolicyContext,
        token: CancellationToken,
    ) -> Result<SearchResponse> {
        self.search_with_token(request.with_verified_context(context), token)
    }

    /// Executes a bounded search with a caller-owned cancellation token.
    pub fn search_with_token(
        &self,
        request: SearchRequest,
        token: CancellationToken,
    ) -> Result<SearchResponse> {
        validate_request_preflight(&request, self.require_verified_context)?;
        self.admission_policy.validate_query(&request.query)?;

        let budget = effective_budget(
            self.budget,
            request.budget,
            self.admission_policy.max_candidate_items,
        );
        let started_at = Instant::now();
        let mut resource_ledger = self.resource_budget.map(ResourceLedger::new);
        let deadline = effective_deadline(started_at, self.timeout, request.deadline);
        let execution = ExecutionContext::new(token.clone(), deadline);

        if let Some((status, stop_reason)) = execution_stop(&execution) {
            let mut trace = SearchTrace::new(request.trace_context.clone());
            self.record_elapsed(&mut trace, started_at);
            return Ok(response(
                Vec::new(),
                None,
                0,
                trace,
                status,
                stop_reason,
                None,
                resource_ledger.as_ref().map(ResourceLedger::usage),
            ));
        }

        let plans = match self.planner.plan_with_limit(
            &request,
            &execution,
            self.admission_policy.max_plan_items,
        ) {
            Ok(plans) => plans,
            Err(error) => {
                let mut trace = SearchTrace::new(request.trace_context.clone());
                self.record_failure(&mut trace, "planner", &error);
                self.record_elapsed(&mut trace, started_at);
                let (status, stop_reason, response_error) =
                    classify_component_error(&error, &execution, budget);
                return Ok(response(
                    Vec::new(),
                    None,
                    0,
                    trace,
                    status,
                    stop_reason,
                    response_error,
                    resource_ledger.as_ref().map(ResourceLedger::usage),
                ));
            }
        };
        if let Err(error) = self.admission_policy.validate_plans(&plans) {
            let mut trace = SearchTrace::new(request.trace_context.clone());
            self.record_failure(&mut trace, "admission", &error);
            self.record_elapsed(&mut trace, started_at);
            let (status, stop_reason, response_error) =
                classify_component_error(&error, &execution, budget);
            return Ok(response(
                Vec::new(),
                None,
                0,
                trace,
                status,
                stop_reason,
                response_error,
                resource_ledger.as_ref().map(ResourceLedger::usage),
            ));
        }
        let mut trace = SearchTrace::new(request.trace_context.clone());
        let mut merged = BTreeMap::<String, SearchHit>::new();
        let mut iterations = 0;
        let mut tasks_started = 0;
        let mut stop_reason = StopReason::PlanExhausted;
        let mut status = SearchStatus::Completed;
        let mut failure = None;
        let mut plans = plans.into_iter();

        loop {
            if let Some((execution_status, execution_stop_reason)) = execution_stop(&execution) {
                status = execution_status;
                stop_reason = execution_stop_reason;
                break;
            }
            if iterations >= budget.max_iterations.min(self.config.max_iterations)
                || tasks_started >= budget.max_tasks
            {
                (status, stop_reason) = budget_stop(budget);
                break;
            }
            let Some(plan) = plans.next() else {
                break;
            };
            if let Some(ledger) = resource_ledger.as_mut() {
                if ledger.try_acquire().is_err() {
                    (status, stop_reason) = budget_stop(budget);
                    break;
                }
                if ledger
                    .try_charge(ResourceCharge::new(1, estimate_tokens(&plan.query), 0))
                    .is_err()
                {
                    let _ = ledger.release();
                    (status, stop_reason) = budget_stop(budget);
                    break;
                }
            }
            iterations += 1;
            tasks_started += 1;
            self.record_trace(
                &mut trace,
                TraceEvent::Planned {
                    query: redact_query_identifier(&plan.query),
                },
            );
            let planned_request = SearchRequest {
                query: plan.query.clone(),
                ..request.clone()
            };
            let retrieval_result = if self.require_verified_context {
                planned_request.context.access_scope().and_then(|scope| {
                    self.retriever.search_with_scope_limit(
                        &planned_request,
                        &scope,
                        &execution,
                        self.admission_policy.max_candidate_items,
                    )
                })
            } else {
                self.retriever.search_with_limit(
                    &planned_request,
                    &execution,
                    self.admission_policy.max_candidate_items,
                )
            };
            if let Some(ledger) = resource_ledger.as_mut() {
                let _ = ledger.release();
            }
            let hits = match retrieval_result {
                Ok(hits) => hits,
                Err(error) => {
                    self.record_failure(&mut trace, "retriever", &error);
                    let (error_status, error_stop_reason, response_error) =
                        classify_component_error(&error, &execution, budget);
                    status = error_status;
                    stop_reason = error_stop_reason;
                    failure = response_error;
                    break;
                }
            };
            if let Err(error) = self.admission_policy.validate_hits(&hits) {
                self.record_failure(&mut trace, "admission", &error);
                (status, stop_reason) = budget_stop(budget);
                break;
            }
            let hits = match self.data_policy.project_hits(hits) {
                Ok(hits) => hits,
                Err(error) => {
                    self.record_failure(&mut trace, "governance", &error);
                    let (error_status, error_stop_reason, response_error) =
                        classify_component_error(&error, &execution, budget);
                    status = error_status;
                    stop_reason = error_stop_reason;
                    failure = response_error;
                    break;
                }
            };
            let mut resource_exhausted = false;
            if let Some(ledger) = resource_ledger.as_mut() {
                let output_tokens = hits.iter().fold(0usize, |total, hit| {
                    total.saturating_add(estimate_tokens(&hit.document.content))
                });
                if ledger
                    .record_consumed(ResourceCharge::new(0, 0, output_tokens))
                    .is_err()
                {
                    resource_exhausted = true;
                }
            }
            if resource_exhausted {
                (status, stop_reason) =
                    execution_stop(&execution).unwrap_or_else(|| budget_stop(budget));
                break;
            }
            self.record_trace(
                &mut trace,
                TraceEvent::Retrieved {
                    query: redact_query_identifier(&plan.query),
                    hit_count: hits.len(),
                },
            );
            for hit in hits {
                merge_hit(&mut merged, hit, budget.max_candidates);
            }

            if let Some((execution_status, execution_stop_reason)) = execution_stop(&execution) {
                status = execution_status;
                stop_reason = execution_stop_reason;
                break;
            }
            if merged.len() >= self.config.target_hits.max(1) {
                stop_reason = StopReason::TargetReached;
                break;
            }
        }

        let hits = match self.reranker.rerank_with_context(
            &request,
            merged.into_values().collect(),
            &execution,
        ) {
            Ok(hits) => hits,
            Err(error) => {
                self.record_failure(&mut trace, "reranker", &error);
                self.record_elapsed(&mut trace, started_at);
                let (status, stop_reason, response_error) =
                    classify_component_error(&error, &execution, budget);
                return Ok(response(
                    Vec::new(),
                    None,
                    iterations,
                    trace,
                    status,
                    stop_reason,
                    response_error,
                    resource_ledger.as_ref().map(ResourceLedger::usage),
                ));
            }
        };
        self.record_trace(
            &mut trace,
            TraceEvent::Ranked {
                hit_count: hits.len(),
            },
        );
        if let Some(event) = terminal_trace_event(&stop_reason, iterations, failure.is_some()) {
            self.record_trace(&mut trace, event);
        }

        let synth = if failure.is_none()
            && request.answer_mode != Some(false)
            && status != SearchStatus::Cancelled
            && !matches!(stop_reason, StopReason::Timeout)
            && execution_stop(&execution).is_none()
        {
            self.synthesize(
                &request.query,
                &hits,
                &mut trace,
                &mut resource_ledger,
                &execution,
            )
        } else {
            SyncSynthesisOutcome::not_requested()
        };
        let SyncSynthesisOutcome {
            answer,
            citations,
            grounding,
            synthesis_model,
            fallback_used,
            provider_usage,
            error: synthesis_error,
        } = synth;
        if let Some(error) = synthesis_error {
            if matches!(
                error,
                AginixError::Cancelled | AginixError::Timeout | AginixError::BudgetExceeded
            ) {
                let (error_status, error_stop_reason, response_error) =
                    classify_component_error(&error, &execution, budget);
                status = error_status;
                stop_reason = error_stop_reason;
                failure = response_error;
            }
        }
        if let Some((execution_status, execution_stop_reason)) = execution_stop(&execution) {
            status = execution_status;
            stop_reason = execution_stop_reason;
            failure = None;
        }
        let bounded =
            bound_runtime_output(&self.admission_policy, hits, answer, citations, grounding);
        if bounded.truncated {
            let error = AginixError::BudgetExceeded;
            self.record_failure(&mut trace, "admission", &error);
            if execution_stop(&execution).is_none() {
                (status, stop_reason) = budget_stop(budget);
                failure = None;
            }
        }
        self.record_elapsed(&mut trace, started_at);

        let synthesis_usage = provider_usage.map(|charge| ResourceUsage {
            cost_units: charge.cost_units,
            input_tokens: charge.input_tokens,
            output_tokens: charge.output_tokens,
            active_concurrency: 0,
        });
        let final_usage = resource_ledger
            .as_ref()
            .map(ResourceLedger::usage)
            .or(synthesis_usage);
        let mut out = response_with_grounding(
            bounded.hits,
            bounded.answer,
            bounded.citations,
            bounded.grounding,
            iterations,
            trace,
            status,
            stop_reason,
            failure,
            final_usage,
        );
        out.synthesis_model = synthesis_model;
        out.fallback_used = fallback_used;
        out.synthesis_usage = synthesis_usage;
        Ok(out)
    }

    fn record_trace(&self, trace: &mut SearchTrace, event: TraceEvent) {
        record_runtime_trace(self.trace_sink.as_ref(), trace, event);
    }

    fn record_failure(&self, trace: &mut SearchTrace, component: &str, error: &AginixError) {
        record_runtime_failure(self.trace_sink.as_ref(), trace, component, error);
    }

    fn record_elapsed(&self, trace: &mut SearchTrace, started_at: Instant) {
        record_runtime_elapsed(self.trace_sink.as_ref(), trace, started_at);
    }

    fn synthesize(
        &self,
        query: &str,
        hits: &[SearchHit],
        trace: &mut SearchTrace,
        resource_ledger: &mut Option<ResourceLedger>,
        execution: &ExecutionContext,
    ) -> SyncSynthesisOutcome {
        if !self.synthesis_config.enabled {
            return SyncSynthesisOutcome::not_requested();
        }
        let Some(synthesizer) = &self.synthesizer else {
            return SyncSynthesisOutcome::not_requested();
        };
        let context =
            SynthesisContext::from_hits(query, hits, self.synthesis_config.max_context_chars);
        if let Err(error) = self.admission_policy.validate_context(&context) {
            self.record_trace(
                trace,
                TraceEvent::SynthesisFailed {
                    reason: "context_too_large".into(),
                },
            );
            return SyncSynthesisOutcome::failed(error);
        }
        let reservation = match reserve_synthesis_input(&context, resource_ledger.as_mut()) {
            Ok(reservation) => reservation,
            Err(_) => {
                self.record_trace(
                    trace,
                    TraceEvent::SynthesisFailed {
                        reason: "budget_exceeded".into(),
                    },
                );
                return SyncSynthesisOutcome::not_requested();
            }
        };
        let result = synthesizer.synthesize_with_context(context, execution);
        if reservation.is_some() {
            if let Some(ledger) = resource_ledger.as_mut() {
                let _ = ledger.release();
            }
        }
        match result {
            Ok(output) => {
                let provider_usage = output.usage;
                let decision = finalize_synthesis_output(
                    output,
                    self.synthesis_config,
                    resource_ledger.as_mut(),
                    reservation,
                );
                if let Some(reason) = decision.failure_reason {
                    self.record_trace(
                        trace,
                        TraceEvent::SynthesisFailed {
                            reason: reason.into(),
                        },
                    );
                }
                SyncSynthesisOutcome {
                    answer: decision.answer,
                    citations: decision.citations,
                    grounding: decision.grounding,
                    synthesis_model: decision.synthesis_model,
                    fallback_used: decision.fallback_used,
                    provider_usage,
                    error: None,
                }
            }
            Err(error) => {
                self.record_trace(
                    trace,
                    TraceEvent::SynthesisFailed {
                        reason: error_category(&error).into(),
                    },
                );
                SyncSynthesisOutcome::failed(error)
            }
        }
    }
}

struct SyncSynthesisOutcome {
    answer: Option<String>,
    citations: Vec<Citation>,
    grounding: GroundingStatus,
    synthesis_model: Option<String>,
    fallback_used: bool,
    provider_usage: Option<ResourceCharge>,
    error: Option<AginixError>,
}

impl SyncSynthesisOutcome {
    fn not_requested() -> Self {
        Self {
            answer: None,
            citations: Vec::new(),
            grounding: GroundingStatus::NotRequested,
            synthesis_model: None,
            fallback_used: false,
            provider_usage: None,
            error: None,
        }
    }

    fn failed(error: AginixError) -> Self {
        Self {
            error: Some(error),
            ..Self::not_requested()
        }
    }
}

/// Builder for [`AgentRuntime`].
pub struct AgentRuntimeBuilder<R, P = DefaultQueryPlanner, O = DefaultReranker> {
    retriever: R,
    planner: P,
    reranker: O,
    config: RuntimeConfig,
    budget: Option<Budget>,
    timeout: Option<Duration>,
    trace_sink: Arc<dyn TraceSink>,
    synthesizer: Option<Arc<dyn AnswerSynthesizer>>,
    synthesis_config: SynthesisConfig,
    resource_budget: Option<ResourceBudget>,
    admission_policy: AdmissionPolicy,
    data_policy: DataGovernancePolicy,
    require_verified_context: bool,
}

impl<R, P, O> fmt::Debug for AgentRuntimeBuilder<R, P, O> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentRuntimeBuilder")
            .field("config", &self.config)
            .field("budget", &self.budget)
            .field("timeout", &self.timeout)
            .field("synthesis_config", &self.synthesis_config)
            .field("resource_budget", &self.resource_budget)
            .field("admission_policy", &self.admission_policy)
            .field("data_policy", &self.data_policy)
            .finish_non_exhaustive()
    }
}

impl<R> AgentRuntimeBuilder<R> {
    /// Creates a builder with deterministic local planner and reranker defaults.
    pub fn new(retriever: R) -> Self {
        Self {
            retriever,
            planner: DefaultQueryPlanner,
            reranker: DefaultReranker,
            config: RuntimeConfig::default(),
            budget: None,
            timeout: None,
            trace_sink: Arc::new(NoopTraceSink),
            synthesizer: None,
            synthesis_config: SynthesisConfig::default(),
            resource_budget: None,
            admission_policy: AdmissionPolicy::default(),
            data_policy: DataGovernancePolicy::default(),
            require_verified_context: false,
        }
    }
}

impl<R, P, O> AgentRuntimeBuilder<R, P, O> {
    /// Replaces the query planner.
    pub fn planner<NP>(self, planner: NP) -> AgentRuntimeBuilder<R, NP, O> {
        AgentRuntimeBuilder {
            retriever: self.retriever,
            planner,
            reranker: self.reranker,
            config: self.config,
            budget: self.budget,
            timeout: self.timeout,
            trace_sink: self.trace_sink,
            synthesizer: self.synthesizer,
            synthesis_config: self.synthesis_config,
            resource_budget: self.resource_budget,
            admission_policy: self.admission_policy,
            data_policy: self.data_policy,
            require_verified_context: self.require_verified_context,
        }
    }

    /// Replaces the reranker.
    pub fn reranker<NO>(self, reranker: NO) -> AgentRuntimeBuilder<R, P, NO> {
        AgentRuntimeBuilder {
            retriever: self.retriever,
            planner: self.planner,
            reranker,
            config: self.config,
            budget: self.budget,
            timeout: self.timeout,
            trace_sink: self.trace_sink,
            synthesizer: self.synthesizer,
            synthesis_config: self.synthesis_config,
            resource_budget: self.resource_budget,
            admission_policy: self.admission_policy,
            data_policy: self.data_policy,
            require_verified_context: self.require_verified_context,
        }
    }

    /// Sets the runtime configuration.
    pub fn config(mut self, config: RuntimeConfig) -> Self {
        self.config = config;
        self
    }

    /// Sets per-request execution limits for the runtime.
    pub fn budget(mut self, budget: Budget) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Sets an optional wall-clock deadline for one search.
    ///
    /// Final reranking still runs so [`SearchResponse::hits`] remains ranked; answer synthesis is
    /// skipped once the deadline has elapsed.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets the sink used for structured runtime events.
    pub fn trace_sink(mut self, trace_sink: Arc<dyn TraceSink>) -> Self {
        self.trace_sink = trace_sink;
        self
    }

    /// Sets the optional answer synthesizer.
    pub fn synthesizer<S>(mut self, synthesizer: S) -> Self
    where
        S: AnswerSynthesizer + 'static,
    {
        self.synthesizer = Some(Arc::new(synthesizer));
        self
    }

    /// Sets configuration for the optional answer synthesis stage.
    pub fn synthesis_config(mut self, config: SynthesisConfig) -> Self {
        self.synthesis_config = config;
        self
    }

    /// Sets optional cumulative cost, token and concurrency limits.
    pub fn resource_budget(mut self, budget: ResourceBudget) -> Self {
        self.resource_budget = Some(budget);
        self
    }

    /// Sets byte, materialization, context and response admission limits.
    pub fn admission_policy(mut self, policy: AdmissionPolicy) -> Self {
        self.admission_policy = policy;
        self
    }

    /// Sets document classification and field projection rules.
    pub fn data_governance_policy(mut self, policy: DataGovernancePolicy) -> Self {
        self.data_policy = policy;
        self
    }
}

impl<R, P, O> AgentRuntimeBuilder<R, P, O>
where
    R: Retriever,
    P: QueryPlanner,
    O: Reranker,
{
    /// Validates and builds the runtime.
    pub fn build(self) -> Result<AgentRuntime<R, P, O>> {
        let mut runtime = AgentRuntime::with_components(
            self.retriever,
            self.planner,
            self.reranker,
            self.config,
        )?;
        if let Some(budget) = self.budget {
            if budget.max_iterations == 0 || budget.max_tasks == 0 || budget.max_candidates == 0 {
                return Err(AginixError::InvalidRequest(
                    "runtime budget values must be greater than zero".into(),
                ));
            }
            runtime.budget = budget;
        }
        runtime.timeout = self.timeout;
        runtime.require_verified_context = self.require_verified_context;
        runtime.trace_sink = self.trace_sink;
        runtime.synthesizer = self.synthesizer;
        self.synthesis_config.validate()?;
        runtime.synthesis_config = self.synthesis_config;
        self.admission_policy.validate()?;
        runtime.admission_policy = self.admission_policy;
        self.data_policy.validate()?;
        runtime.data_policy = self.data_policy;
        if let Some(resource_budget) = self.resource_budget {
            if resource_budget.max_concurrency == 0 {
                return Err(AginixError::InvalidRequest(
                    "resource budget max_concurrency must be greater than zero".into(),
                ));
            }
            runtime.resource_budget = Some(resource_budget);
        }
        Ok(runtime)
    }

    /// Builds a runtime only when the retriever proves production ACL and bounded-page support.
    ///
    /// This does not create a network client or verify external credentials. The Delivery layer
    /// and the adapter remain responsible for issuing identity and enforcing transport policy.
    pub fn build_production(self) -> Result<AgentRuntime<R, P, O>> {
        let mut runtime = self.build()?;
        runtime.retriever.validate_production()?;
        runtime.require_verified_context = true;
        Ok(runtime)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::{Document, HitProvenance, MemoryRetrieverBuilder, RetrievalCapabilities};

    #[derive(Debug)]
    struct VerifiedContextRetriever;

    struct StrictTimeoutRetriever {
        calls: Arc<AtomicUsize>,
    }

    impl Retriever for StrictTimeoutRetriever {
        fn search(&self, _request: &SearchRequest) -> Result<Vec<SearchHit>> {
            panic!("strict retriever must use scoped search")
        }

        fn capabilities(&self) -> RetrievalCapabilities {
            RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 10,
                max_response_bytes: 1024,
            }
        }

        fn search_with_scope_limit(
            &self,
            request: &SearchRequest,
            scope: &crate::AccessScope,
            _context: &ExecutionContext,
            _max_items: usize,
        ) -> Result<Vec<SearchHit>> {
            assert_eq!(scope.tenant_id(), "tenant-a");
            let call_index = self.calls.fetch_add(1, Ordering::SeqCst);
            if request.query == "denied" {
                return Err(AginixError::Unauthorized);
            }
            if call_index > 0 {
                return Err(AginixError::Timeout);
            }
            Ok(vec![SearchHit {
                document: Document::new("doc", "Rust", "rust memory"),
                score: 1.0,
                matched_query: "rust".into(),
                provenance: HitProvenance {
                    backend: "strict-test".into(),
                    index_version: None,
                    matched_queries: vec!["rust".into()],
                },
            }])
        }
    }

    impl Retriever for VerifiedContextRetriever {
        fn search(&self, request: &SearchRequest) -> Result<Vec<SearchHit>> {
            assert!(request.context.is_verified());
            assert_eq!(request.context.tenant_id(), Some("tenant-a"));
            assert!(request.context.has_data_scope("documents"));
            Ok(Vec::new())
        }
    }

    fn verified_context() -> VerifiedPolicyContext {
        VerifiedPolicyContext::from_principal(crate::VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "test-issuer",
            "policy-v1",
        ))
    }

    #[test]
    fn runtime_merges_results_from_query_variants() {
        let retriever = MemoryRetrieverBuilder::new()
            .document(Document::new("rust", "Rust", "memory safety"))
            .document(Document::new("agent", "Agent", "query planning"))
            .build();
        let runtime = AgentRuntimeBuilder::new(retriever)
            .config(RuntimeConfig {
                max_iterations: 3,
                target_hits: 10,
            })
            .build()
            .unwrap();

        let response = runtime
            .search(SearchRequest::new("rust and agent").with_limit(5))
            .unwrap();
        assert_eq!(response.hits.len(), 2);
        assert_eq!(response.iterations, 3);
        assert!(response
            .trace
            .events
            .iter()
            .any(|event| matches!(event, TraceEvent::Retrieved { .. })));
    }

    #[test]
    fn runtime_rejects_zero_iterations() {
        let retriever = MemoryRetrieverBuilder::new().build();
        let result = AgentRuntimeBuilder::new(retriever)
            .config(RuntimeConfig {
                max_iterations: 0,
                target_hits: 1,
            })
            .build();
        assert!(matches!(result, Err(AginixError::InvalidRequest(_))));
    }

    #[test]
    fn verified_runtime_entry_passes_identity_and_scope_to_retriever() {
        let runtime = AgentRuntime::new(VerifiedContextRetriever);
        let response = runtime
            .search_with_verified_context(SearchRequest::new("rust"), verified_context())
            .unwrap();

        assert_eq!(response.status, SearchStatus::Completed);
    }

    #[test]
    fn strict_retrieval_timeout_preserves_hits_trace_and_releases_slot() {
        let calls = Arc::new(AtomicUsize::new(0));
        let runtime = AgentRuntime::builder(StrictTimeoutRetriever {
            calls: Arc::clone(&calls),
        })
        .resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .build_production()
        .unwrap();
        let request = SearchRequest::new("rust and memory")
            .with_trace_context(crate::TraceContext::new("request-strict", "trace-strict").unwrap())
            .with_deadline(Instant::now() + Duration::from_secs(5));

        let response = runtime
            .search_with_verified_context(request, verified_context())
            .expect("timeout is represented as a bounded response");

        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(response.status, SearchStatus::Partial);
        assert_eq!(response.stop_reason, StopReason::Timeout);
        assert_eq!(response.hits.len(), 1);
        assert_eq!(response.resource_usage.unwrap().active_concurrency, 0);
        assert!(response.trace.events.iter().any(|event| matches!(
            event,
            TraceEvent::Failed { component, reason }
                if component == "retriever" && reason == "timeout"
        )));
        assert!(response
            .trace
            .events
            .iter()
            .any(|event| matches!(event, TraceEvent::Elapsed { .. })));
    }

    #[test]
    fn strict_retrieval_denial_is_classified_and_releases_slot() {
        let calls = Arc::new(AtomicUsize::new(0));
        let runtime = AgentRuntime::builder(StrictTimeoutRetriever {
            calls: Arc::clone(&calls),
        })
        .resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .build_production()
        .unwrap();
        let request = SearchRequest::new("denied")
            .with_trace_context(crate::TraceContext::new("request-denied", "trace-denied").unwrap())
            .with_deadline(Instant::now() + Duration::from_secs(5));

        let response = runtime
            .search_with_verified_context(request, verified_context())
            .expect("retriever denial is represented as a failed response");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(response.status, SearchStatus::Failed);
        assert_eq!(response.stop_reason, StopReason::Failed);
        assert_eq!(
            response.public_error().unwrap().code,
            crate::PublicErrorCode::Unauthorized
        );
        assert_eq!(response.resource_usage.unwrap().active_concurrency, 0);
        assert!(response.trace.events.iter().any(|event| matches!(
            event,
            TraceEvent::Failed { component, reason }
                if component == "retriever" && reason == "unauthorized"
        )));
    }

    #[test]
    fn sync_runtime_populates_synthesis_usage_independently_of_resource_ledger() {
        #[derive(Debug)]
        struct UsageSynthesizer;
        impl AnswerSynthesizer for UsageSynthesizer {
            fn synthesize(&self, _context: SynthesisContext) -> Result<String> {
                Ok("Synthesized answer [1]".into())
            }

            fn synthesize_with_context(
                &self,
                context: SynthesisContext,
                _execution: &ExecutionContext,
            ) -> Result<crate::SynthesisOutput> {
                Ok(crate::SynthesisOutput {
                    answer: "Synthesized answer [1]".into(),
                    usage: Some(ResourceCharge::new(1, 30, 12)),
                    citations: context.citations,
                    grounding: GroundingStatus::Grounded { citation_count: 1 },
                    synthesis_model: Some("openai/gpt-4o".into()),
                    fallback_used: false,
                })
            }
        }

        let make_index = || {
            let index = crate::MemoryRetriever::new();
            index.upsert(crate::Document::new(
                "doc-1",
                "Rust",
                "safe systems programming ".repeat(80),
            ));
            index
        };
        let synth_cfg = SynthesisConfig {
            enabled: true,
            max_context_chars: 4000,
            require_grounding: true,
            min_citations: 1,
        };

        // Without ResourceBudget: both synthesis_usage and resource_usage fallback carry provider_usage.
        let no_budget_rt = AgentRuntime::builder(make_index())
            .synthesizer(UsageSynthesizer)
            .synthesis_config(synth_cfg)
            .build()
            .unwrap();
        let resp_no_budget = no_budget_rt.search(SearchRequest::new("Rust")).unwrap();
        assert_eq!(resp_no_budget.synthesis_usage.unwrap().input_tokens, 30);
        assert_eq!(resp_no_budget.synthesis_usage.unwrap().output_tokens, 12);
        assert_eq!(
            resp_no_budget.resource_usage,
            resp_no_budget.synthesis_usage
        );

        // With ResourceBudget: synthesis_usage stays provider-only while resource_usage includes retrieval.
        let budgeted_rt = AgentRuntime::builder(make_index())
            .resource_budget(ResourceBudget::new(100, 100_000, 100_000, 4))
            .synthesizer(UsageSynthesizer)
            .synthesis_config(synth_cfg)
            .build()
            .unwrap();
        let resp_budgeted = budgeted_rt.search(SearchRequest::new("Rust")).unwrap();
        assert_eq!(resp_budgeted.synthesis_usage.unwrap().input_tokens, 30);
        assert_eq!(resp_budgeted.synthesis_usage.unwrap().output_tokens, 12);
        assert!(
            resp_budgeted.resource_usage.unwrap().output_tokens > 100,
            "resource_usage includes retrieval doc body tokens"
        );
    }
}
