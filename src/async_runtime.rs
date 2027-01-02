use std::task::Poll;

use std::{
    collections::BTreeMap,
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::observability::{
    current_trace_context, generate_w3c_span_id, now_unix_us, redact_query_identifier,
    with_active_trace_context, OperationalMetrics, SpanAttrValue, SpanSink, TraceSpanRecord,
};
use crate::resource::estimate_tokens;
use crate::runtime_common::{
    bound_runtime_output, budget_stop, classify_component_error, classify_component_errors,
    effective_budget, effective_deadline, error_category, execution_stop,
    finalize_synthesis_output, merge_hit, record_elapsed as record_runtime_elapsed,
    record_failure as record_runtime_failure, record_trace as record_runtime_trace,
    reserve_synthesis_input, response, response_with_grounding, terminal_trace_event,
    validate_request_preflight,
};
use crate::{
    AdmissionPolicy, AginixError, AsyncAnswerSynthesizer, AsyncQueryPlanner, AsyncReranker,
    AsyncRetriever, BoxFuture, Budget, CancellationToken, Citation, DataGovernancePolicy,
    ExecutionContext, GroundingStatus, InlineCitationGuard, NoopTraceSink, PublicError,
    ResourceBudget, ResourceCharge, ResourceLedger, ResourceUsage, Result, RuntimeConfig,
    SearchHit, SearchRequest, SearchResponse, SearchStatus, SearchTrace, StopReason,
    StreamGroundingDecision, StreamSynthesisChunk, SynthesisConfig, SynthesisContext, TraceEvent,
    TraceSink, VerifiedPolicyContext,
};

/// Terminal cleanup state reported for an asynchronous batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchStop {
    /// Every submitted future completed and its result is available.
    Completed,
    /// Cancellation was requested; the executor confirms no submitted future remains running.
    Cancelled,
    /// The deadline elapsed; the executor confirms no submitted future remains running.
    TimedOut,
    /// One or more futures were not completed and remain accounted for outside this request.
    Detached,
}

/// Result of driving a batch until completion, cancellation, or deadline.
#[derive(Debug)]
pub struct BatchOutcome<T> {
    /// Completed values paired with their original input index.
    pub completed: Vec<(usize, T)>,
    /// Number of submitted futures not represented in [`Self::completed`].
    pub pending: usize,
    /// Cleanup state reported by the executor.
    pub stop: BatchStop,
}

impl<T> BatchOutcome<T> {
    fn completed(
        values: Vec<T>,
        cancellation: &CancellationToken,
        deadline: Option<Instant>,
    ) -> Self {
        let stop = if cancellation.is_cancelled() {
            BatchStop::Cancelled
        } else if deadline.is_some_and(|value| Instant::now() >= value) {
            BatchStop::TimedOut
        } else {
            BatchStop::Completed
        };
        Self {
            completed: values.into_iter().enumerate().collect(),
            pending: 0,
            stop,
        }
    }

    /// Creates an outcome for an executor that confirmed cancellation before polling futures.
    pub fn cancelled(pending: usize) -> Self {
        Self {
            completed: Vec::new(),
            pending,
            stop: BatchStop::Cancelled,
        }
    }

    /// Creates an outcome for an executor that confirmed deadline cleanup before polling futures.
    pub fn timed_out(pending: usize) -> Self {
        Self {
            completed: Vec::new(),
            pending,
            stop: BatchStop::TimedOut,
        }
    }

    /// Creates an outcome for work moved to an explicitly accounted cleanup/quarantine pool.
    pub fn detached(completed: Vec<(usize, T)>, pending: usize) -> Self {
        Self {
            completed,
            pending,
            stop: BatchStop::Detached,
        }
    }
}

/// Executor boundary for batching asynchronous operations.
pub trait AsyncBatchExecutor: Send + Sync {
    /// Drives a batch of futures and returns results in input order.
    fn join_all<'a, T>(&self, futures: Vec<BoxFuture<'a, T>>) -> BoxFuture<'a, Vec<T>>
    where
        T: Send + 'a;

    /// Drives a batch until completion or an explicit cancellation/deadline outcome.
    ///
    /// The default is a compatibility implementation over [`Self::join_all`]. It cannot interrupt
    /// an already-running future and therefore must not be used as the production hard-cancel
    /// implementation. A production executor must override this method and abort or quarantine
    /// pending operations before returning, reporting the count in [`BatchOutcome::pending`].
    fn join_until<'a, T>(
        &'a self,
        futures: Vec<BoxFuture<'a, T>>,
        cancellation: &'a CancellationToken,
        deadline: Option<Instant>,
    ) -> BoxFuture<'a, BatchOutcome<T>>
    where
        T: Send + 'a,
    {
        if cancellation.is_cancelled() {
            return Box::pin(async move { BatchOutcome::cancelled(futures.len()) });
        }
        let joined = self.join_all(futures);
        Box::pin(async move {
            let values = joined.await;
            BatchOutcome::completed(values, cancellation, deadline)
        })
    }
}

impl<E> AsyncBatchExecutor for &E
where
    E: AsyncBatchExecutor + ?Sized,
{
    fn join_all<'a, T>(&self, futures: Vec<BoxFuture<'a, T>>) -> BoxFuture<'a, Vec<T>>
    where
        T: Send + 'a,
    {
        (*self).join_all(futures)
    }

    fn join_until<'a, T>(
        &'a self,
        futures: Vec<BoxFuture<'a, T>>,
        cancellation: &'a CancellationToken,
        deadline: Option<Instant>,
    ) -> BoxFuture<'a, BatchOutcome<T>>
    where
        T: Send + 'a,
    {
        (*self).join_until(futures, cancellation, deadline)
    }
}

/// Executor boundary for driving an Aginix asynchronous operation.
pub trait AsyncExecutor: AsyncBatchExecutor {
    /// Drives one future to completion using the caller's executor.
    fn block_on<'a, T>(&self, future: BoxFuture<'a, T>) -> T;
}

#[derive(Debug, Default, Clone, Copy)]
struct SerialBatchExecutor;

impl AsyncBatchExecutor for SerialBatchExecutor {
    fn join_all<'a, T>(&self, futures: Vec<BoxFuture<'a, T>>) -> BoxFuture<'a, Vec<T>>
    where
        T: Send + 'a,
    {
        Box::pin(async move {
            let mut values = Vec::with_capacity(futures.len());
            for future in futures {
                values.push(future.await);
            }
            values
        })
    }
}

/// Production Tokio batch executor with concurrent polling and hard deadline/cancellation abort.
///
/// When a deadline elapses or [`CancellationToken::cancel`] fires, every unfinished future in the
/// batch is dropped immediately before returning [`BatchOutcome`], ensuring no detached in-flight
/// work leaks past request completion.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioAsyncExecutor;

async fn drive_concurrent_batch<'a, T>(
    slots: &mut [Option<BoxFuture<'a, T>>],
    completed: &mut Vec<(usize, T)>,
) where
    T: Send + 'a,
{
    std::future::poll_fn(|cx| {
        let mut remaining = 0usize;
        for (index, slot) in slots.iter_mut().enumerate() {
            let Some(future) = slot.as_mut() else {
                continue;
            };
            match future.as_mut().poll(cx) {
                Poll::Ready(value) => {
                    *slot = None;
                    completed.push((index, value));
                }
                Poll::Pending => {
                    remaining += 1;
                }
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

impl AsyncBatchExecutor for TokioAsyncExecutor {
    fn join_all<'a, T>(&self, futures: Vec<BoxFuture<'a, T>>) -> BoxFuture<'a, Vec<T>>
    where
        T: Send + 'a,
    {
        Box::pin(async move {
            let total = futures.len();
            let mut slots: Vec<Option<BoxFuture<'a, T>>> = futures.into_iter().map(Some).collect();
            let mut completed = Vec::with_capacity(total);
            drive_concurrent_batch(&mut slots, &mut completed).await;
            completed.sort_by_key(|(index, _)| *index);
            completed.into_iter().map(|(_, value)| value).collect()
        })
    }

    fn join_until<'a, T>(
        &'a self,
        futures: Vec<BoxFuture<'a, T>>,
        cancellation: &'a CancellationToken,
        deadline: Option<Instant>,
    ) -> BoxFuture<'a, BatchOutcome<T>>
    where
        T: Send + 'a,
    {
        Box::pin(async move {
            let total = futures.len();
            if total == 0 {
                return BatchOutcome {
                    completed: Vec::new(),
                    pending: 0,
                    stop: if cancellation.is_cancelled() {
                        BatchStop::Cancelled
                    } else if deadline.is_some_and(|value| Instant::now() >= value) {
                        BatchStop::TimedOut
                    } else {
                        BatchStop::Completed
                    },
                };
            }
            if cancellation.is_cancelled() {
                return BatchOutcome::cancelled(total);
            }
            if deadline.is_some_and(|value| Instant::now() >= value) {
                return BatchOutcome::timed_out(total);
            }

            let mut slots: Vec<Option<BoxFuture<'a, T>>> = futures.into_iter().map(Some).collect();
            let mut completed = Vec::with_capacity(total);

            let stop = match deadline {
                Some(deadline_instant) => {
                    let sleep =
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline_instant));
                    tokio::pin!(sleep);
                    tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => BatchStop::Cancelled,
                        _ = &mut sleep => BatchStop::TimedOut,
                        _ = drive_concurrent_batch(&mut slots, &mut completed) => BatchStop::Completed,
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => BatchStop::Cancelled,
                        _ = drive_concurrent_batch(&mut slots, &mut completed) => BatchStop::Completed,
                    }
                }
            };

            // Explicitly drop all unfinished futures before reporting cleanup confirmation.
            drop(slots);
            completed.sort_by_key(|(index, _)| *index);
            let pending = total.saturating_sub(completed.len());
            BatchOutcome {
                completed,
                pending,
                stop,
            }
        })
    }
}

/// Incremental event emitted by [`AsyncAgentRuntime::search_stream`].
#[derive(Clone, PartialEq)]
pub enum SearchStreamEvent {
    /// Initial correlation metadata emitted before retrieval results.
    Meta {
        /// Request identifier for correlation.
        request_id: String,
        /// Distributed trace identifier.
        trace_id: String,
    },
    /// Ranked search hits emitted immediately after retrieval and reranking complete.
    Hits {
        /// Governance-projected, bounded hits.
        hits: Vec<SearchHit>,
    },
    /// Verified incremental text fragment emitted during streaming answer synthesis.
    Delta {
        /// Incremental UTF-8 text chunk.
        text: String,
    },
    /// Terminal completion event with finalized grounding and authoritative citations.
    Done {
        /// Terminal search status.
        status: SearchStatus,
        /// Terminal stop reason.
        stop_reason: StopReason,
        /// Final grounding status.
        grounding: GroundingStatus,
        /// Authoritative citations mapped from inline `[n]` markers.
        citations: Vec<Citation>,
        /// Optional aggregated token and resource accounting.
        resource_usage: Option<ResourceUsage>,
    },
    /// Terminal grounding rejection event instructing callers to retract streamed text.
    GroundingRejected {
        /// Machine-readable rejection reason.
        reason: String,
        /// Terminal search status.
        status: SearchStatus,
        /// Terminal stop reason.
        stop_reason: StopReason,
        /// Resulting grounding status.
        grounding: GroundingStatus,
        /// Optional aggregated token and resource accounting.
        resource_usage: Option<ResourceUsage>,
    },
    /// Terminal sanitized error event.
    Error {
        /// Safe public error projection.
        error: PublicError,
    },
}

impl fmt::Debug for SearchStreamEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Meta {
                request_id,
                trace_id,
            } => formatter
                .debug_struct("SearchStreamEvent::Meta")
                .field("request_id", request_id)
                .field("trace_id", trace_id)
                .finish(),
            Self::Hits { hits } => formatter
                .debug_struct("SearchStreamEvent::Hits")
                .field("hit_count", &hits.len())
                .finish(),
            Self::Delta { text } => formatter
                .debug_struct("SearchStreamEvent::Delta")
                .field("bytes", &text.len())
                .field("text", &"<redacted>")
                .finish(),
            Self::Done {
                status,
                stop_reason,
                grounding,
                citations,
                resource_usage,
            } => formatter
                .debug_struct("SearchStreamEvent::Done")
                .field("status", status)
                .field("stop_reason", stop_reason)
                .field("grounding", grounding)
                .field("citation_count", &citations.len())
                .field("resource_usage", resource_usage)
                .finish(),
            Self::GroundingRejected {
                reason,
                status,
                stop_reason,
                grounding,
                resource_usage,
            } => formatter
                .debug_struct("SearchStreamEvent::GroundingRejected")
                .field("reason", reason)
                .field("status", status)
                .field("stop_reason", stop_reason)
                .field("grounding", grounding)
                .field("resource_usage", resource_usage)
                .finish(),
            Self::Error { error } => formatter
                .debug_struct("SearchStreamEvent::Error")
                .field("error", error)
                .finish(),
        }
    }
}

/// Output of the shared retrieval + rerank phase before synchronous or streaming synthesis.
pub(crate) struct RetrievalStageOutcome {
    pub(crate) hits: Vec<SearchHit>,
    pub(crate) iterations: usize,
    pub(crate) trace: SearchTrace,
    pub(crate) status: SearchStatus,
    pub(crate) stop_reason: StopReason,
    pub(crate) failure: Option<AginixError>,
    pub(crate) resource_ledger: Option<ResourceLedger>,
    pub(crate) execution: ExecutionContext,
    pub(crate) budget: Budget,
    pub(crate) started_at: Instant,
    pub(crate) deadline: Option<Instant>,
    pub(crate) early_exit: bool,
}

/// Terminal outcome produced by [`AsyncAgentRuntime::stream_synthesis_stage`].
#[derive(Debug)]
pub(crate) enum StreamSynthesisOutcome {
    /// Synthesis skipped (disabled, `answer_mode == false`, or retrieval failed/stopped early).
    Skipped,
    /// Synthesis passed grounding checks (or grounding was not required).
    Completed {
        grounding: GroundingStatus,
        citations: Vec<Citation>,
        synthesis_model: Option<String>,
        fallback_used: bool,
    },
    /// Synthesis failed grounding checks and streamed text must be retracted.
    GroundingRejected {
        reason: String,
        grounding: GroundingStatus,
        synthesis_model: Option<String>,
        fallback_used: bool,
    },
    /// Synthesis failed due to cancellation (client disconnect or explicit cancel).
    Cancelled {
        synthesis_model: Option<String>,
        fallback_used: bool,
    },
    /// Synthesis failed due to an upstream/runtime error.
    Failed {
        error: AginixError,
        synthesis_model: Option<String>,
        fallback_used: bool,
    },
}

/// Minimal serial asynchronous runtime.
#[derive(Clone)]
pub struct AsyncAgentRuntime {
    planner: Arc<dyn AsyncQueryPlanner>,
    retriever: Arc<dyn AsyncRetriever>,
    reranker: Arc<dyn AsyncReranker>,
    config: RuntimeConfig,
    budget: Budget,
    trace_sink: Arc<dyn TraceSink>,
    synthesizer: Option<Arc<dyn AsyncAnswerSynthesizer>>,
    synthesis_config: SynthesisConfig,
    max_concurrency: usize,
    timeout: Option<Duration>,
    resource_budget: Option<ResourceBudget>,
    admission_policy: AdmissionPolicy,
    data_policy: DataGovernancePolicy,
    require_verified_context: bool,
    span_sink: Option<Arc<dyn SpanSink>>,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl fmt::Debug for AsyncAgentRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AsyncAgentRuntime")
            .field("config", &self.config)
            .field("budget", &self.budget)
            .field("synthesis_config", &self.synthesis_config)
            .field("max_concurrency", &self.max_concurrency)
            .field("timeout", &self.timeout)
            .field("resource_budget", &self.resource_budget)
            .field("admission_policy", &self.admission_policy)
            .field("data_policy", &self.data_policy)
            .field("require_verified_context", &self.require_verified_context)
            .finish_non_exhaustive()
    }
}

impl AsyncAgentRuntime {
    /// Creates a serial runtime from asynchronous ports.
    pub fn new<P, R, O>(planner: P, retriever: R, reranker: O) -> Self
    where
        P: AsyncQueryPlanner + 'static,
        R: AsyncRetriever + 'static,
        O: AsyncReranker + 'static,
    {
        Self {
            planner: Arc::new(planner),
            retriever: Arc::new(retriever),
            reranker: Arc::new(reranker),
            config: RuntimeConfig::default(),
            budget: Budget::default(),
            trace_sink: Arc::new(NoopTraceSink),
            synthesizer: None,
            synthesis_config: SynthesisConfig::default(),
            max_concurrency: 1,
            timeout: None,
            resource_budget: None,
            admission_policy: AdmissionPolicy::default(),
            data_policy: DataGovernancePolicy::default(),
            require_verified_context: false,
            span_sink: None,
            metrics: None,
        }
    }

    /// Attaches an optional non-blocking [`SpanSink`] for emitting stage spans.
    pub fn with_span_sink(mut self, sink: Arc<dyn SpanSink>) -> Self {
        self.span_sink = Some(sink);
        self
    }

    /// Attaches a shared [`OperationalMetrics`] collector for recording stage latency histograms.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Sets runtime limits and rejects an unbounded configuration.
    pub fn with_config(mut self, config: RuntimeConfig) -> Result<Self> {
        if config.max_iterations == 0 {
            return Err(AginixError::InvalidRequest(
                "max_iterations must be greater than zero".into(),
            ));
        }
        self.config = config;
        Ok(self)
    }

    /// Sets request task and candidate limits.
    pub fn with_budget(mut self, budget: Budget) -> Result<Self> {
        if budget.max_iterations == 0 || budget.max_tasks == 0 || budget.max_candidates == 0 {
            return Err(AginixError::InvalidRequest(
                "runtime budget values must be greater than zero".into(),
            ));
        }
        self.budget = budget;
        Ok(self)
    }

    /// Sets the sink used for structured runtime events.
    pub fn with_trace_sink(mut self, trace_sink: Arc<dyn TraceSink>) -> Self {
        self.trace_sink = trace_sink;
        self
    }

    /// Enables an asynchronous answer synthesizer.
    pub fn with_synthesizer<S>(mut self, synthesizer: S) -> Self
    where
        S: AsyncAnswerSynthesizer + 'static,
    {
        self.synthesizer = Some(Arc::new(synthesizer));
        self
    }

    /// Sets configuration for the optional answer synthesis stage.
    pub fn with_synthesis_config(mut self, config: SynthesisConfig) -> Self {
        self.synthesis_config = config;
        self
    }

    /// Reports whether answer synthesis is both configured and backed by an attached synthesizer.
    pub fn synthesis_enabled(&self) -> bool {
        self.synthesis_config.enabled && self.synthesizer.is_some()
    }

    /// Sets the maximum number of retrieval futures submitted in one batch.
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Result<Self> {
        if max_concurrency == 0 {
            return Err(AginixError::InvalidRequest(
                "max_concurrency must be greater than zero".into(),
            ));
        }
        self.max_concurrency = max_concurrency;
        Ok(self)
    }

    /// Sets a cooperative wall-clock timeout for one search.
    ///
    /// Final reranking still runs so [`SearchResponse::hits`] remains ranked; answer synthesis is
    /// skipped once the deadline has elapsed.
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        self.timeout = Some(timeout);
        Ok(self)
    }

    /// Sets cumulative resource and active-concurrency limits.
    pub fn with_resource_budget(mut self, budget: ResourceBudget) -> Result<Self> {
        if budget.max_concurrency == 0 {
            return Err(AginixError::InvalidRequest(
                "resource budget max_concurrency must be greater than zero".into(),
            ));
        }
        self.resource_budget = Some(budget);
        Ok(self)
    }

    /// Sets byte, materialization, context and response admission limits.
    pub fn with_admission_policy(mut self, policy: AdmissionPolicy) -> Result<Self> {
        policy.validate()?;
        self.admission_policy = policy;
        Ok(self)
    }

    /// Sets document classification and field projection rules.
    pub fn with_data_governance_policy(mut self, policy: DataGovernancePolicy) -> Result<Self> {
        policy.validate()?;
        self.data_policy = policy;
        Ok(self)
    }

    /// Requires the async retriever to prove production ACL and bounded-page support.
    pub fn require_production_retriever(self) -> Result<Self> {
        self.retriever.validate_production()?;
        Ok(Self {
            require_verified_context: true,
            ..self
        })
    }

    /// Returns the runtime data governance policy for cross-module consistency checks.
    pub fn data_governance_policy(&self) -> &DataGovernancePolicy {
        &self.data_policy
    }

    /// Reports whether the configured async retrieval and optional synthesis backends are ready.
    pub fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            if !self.retriever.readiness().await {
                return false;
            }
            if self.synthesis_config.enabled {
                let Some(synthesizer) = &self.synthesizer else {
                    return false;
                };
                if !synthesizer.readiness().await {
                    return false;
                }
            }
            true
        })
    }

    /// Ensures this runtime was constructed for production delivery with verified-context enforcement.
    pub fn validate_delivery_ready(&self) -> Result<()> {
        if !self.require_verified_context {
            return Err(AginixError::InvalidRequest(
                "delivery requires a runtime validated with require_production_retriever".into(),
            ));
        }
        self.retriever.validate_production()?;
        self.admission_policy.validate()?;
        self.data_policy.validate()?;
        self.synthesis_config.validate()?;
        Ok(())
    }

    /// Creates an executor-independent asynchronous search operation.
    pub fn search<'a>(
        &'a self,
        request: SearchRequest,
        token: CancellationToken,
    ) -> BoxFuture<'a, Result<SearchResponse>> {
        Box::pin(self.search_inner(request, token, SerialBatchExecutor))
    }

    /// Executes one asynchronous search using the supplied [`AsyncBatchExecutor`].
    pub fn search_with_batch_executor<'a, E>(
        &'a self,
        request: SearchRequest,
        token: CancellationToken,
        executor: E,
    ) -> BoxFuture<'a, Result<SearchResponse>>
    where
        E: AsyncBatchExecutor + 'a,
    {
        Box::pin(self.search_inner(request, token, executor))
    }

    /// Executes a search using a delivery-issued verified identity and data scope.
    pub fn search_with_verified_context<'a>(
        &'a self,
        request: SearchRequest,
        context: VerifiedPolicyContext,
        token: CancellationToken,
    ) -> BoxFuture<'a, Result<SearchResponse>> {
        self.search(request.with_verified_context(context), token)
    }

    /// Executes a verified search using a caller-owned cancellation token and batch executor.
    pub fn search_with_verified_context_and_token<'a, E>(
        &'a self,
        request: SearchRequest,
        context: VerifiedPolicyContext,
        token: CancellationToken,
        executor: E,
    ) -> BoxFuture<'a, Result<SearchResponse>>
    where
        E: AsyncBatchExecutor + 'a,
    {
        self.search_with_batch_executor(request.with_verified_context(context), token, executor)
    }

    /// Runs one asynchronous search through a caller-supplied executor.
    pub fn search_with_executor<E>(
        &self,
        request: SearchRequest,
        token: CancellationToken,
        executor: &E,
    ) -> Result<SearchResponse>
    where
        E: AsyncExecutor,
    {
        executor.block_on(Box::pin(self.search_inner(request, token, executor)))
    }

    /// Executes one asynchronous search as a bounded incremental event stream (`Meta -> Hits ->
    /// Delta* -> Done | GroundingRejected | Error`).
    pub fn search_stream(
        &self,
        request: SearchRequest,
        token: CancellationToken,
    ) -> Result<tokio::sync::mpsc::Receiver<SearchStreamEvent>> {
        validate_request_preflight(&request, self.require_verified_context)?;
        self.synthesis_config.validate()?;
        self.admission_policy.validate_query(&request.query)?;

        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let runtime = self.clone();
        let active_ctx = current_trace_context();
        tokio::spawn(async move {
            let fut = runtime.run_core_stream(request, token, tx);
            match active_ctx {
                Some(ctx) => with_active_trace_context(ctx, fut).await,
                None => fut.await,
            }
        });
        Ok(rx)
    }

    async fn run_core_stream(
        self,
        request: SearchRequest,
        token: CancellationToken,
        tx: tokio::sync::mpsc::Sender<SearchStreamEvent>,
    ) {
        let request_id = request.trace_context.request_id().to_owned();
        let trace_id = request.trace_context.trace_id().to_owned();
        if tx
            .send(SearchStreamEvent::Meta {
                request_id,
                trace_id,
            })
            .await
            .is_err()
        {
            return;
        }
        let mut stage = match self
            .run_retrieval_and_rerank(&request, &token, &TokioAsyncExecutor)
            .await
        {
            Ok(stage) => stage,
            Err(err) => {
                let _ = tx
                    .send(SearchStreamEvent::Error {
                        error: err.public_error(),
                    })
                    .await;
                return;
            }
        };
        let (bounded_hits, _, truncated) = self.admission_policy.bound_response(stage.hits, None);
        stage.hits = bounded_hits;
        if truncated {
            self.record_failure(&mut stage.trace, "admission", &AginixError::BudgetExceeded);
            if execution_stop(&stage.execution).is_none() {
                (stage.status, stage.stop_reason) = budget_stop(stage.budget);
                stage.failure = None;
            }
        }
        if tx
            .send(SearchStreamEvent::Hits {
                hits: stage.hits.clone(),
            })
            .await
            .is_err()
        {
            return;
        }
        if let Some(err) = stage.failure.take() {
            let _ = tx
                .send(SearchStreamEvent::Error {
                    error: err.public_error(),
                })
                .await;
            return;
        }
        let mut provider_usage: Option<ResourceCharge> = None;
        let outcome = self
            .stream_synthesis_stage(
                &request,
                &mut stage,
                None,
                None,
                &mut provider_usage,
                |delta| {
                    let tx = tx.clone();
                    Box::pin(async move {
                        tx.send(SearchStreamEvent::Delta { text: delta })
                            .await
                            .is_ok()
                    })
                },
            )
            .await;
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
        self.record_elapsed(&mut stage.trace, stage.started_at);
        match outcome {
            StreamSynthesisOutcome::Skipped => {
                let _ = tx
                    .send(SearchStreamEvent::Done {
                        status: stage.status,
                        stop_reason: stage.stop_reason,
                        grounding: GroundingStatus::NotRequested,
                        citations: Vec::new(),
                        resource_usage,
                    })
                    .await;
            }
            StreamSynthesisOutcome::Completed {
                grounding,
                citations,
                synthesis_model: _,
                fallback_used: _,
            } => {
                let _ = tx
                    .send(SearchStreamEvent::Done {
                        status: stage.status,
                        stop_reason: stage.stop_reason,
                        grounding,
                        citations,
                        resource_usage,
                    })
                    .await;
            }
            StreamSynthesisOutcome::GroundingRejected {
                reason,
                grounding,
                synthesis_model: _,
                fallback_used: _,
            } => {
                let _ = tx
                    .send(SearchStreamEvent::GroundingRejected {
                        reason,
                        status: stage.status,
                        stop_reason: stage.stop_reason,
                        grounding,
                        resource_usage,
                    })
                    .await;
            }
            StreamSynthesisOutcome::Cancelled {
                synthesis_model: _,
                fallback_used: _,
            } => {}
            StreamSynthesisOutcome::Failed {
                error,
                synthesis_model: _,
                fallback_used: _,
            } => {
                let _ = tx
                    .send(SearchStreamEvent::Error {
                        error: error.public_error(),
                    })
                    .await;
            }
        }
    }

    pub(crate) fn admission_policy(&self) -> &AdmissionPolicy {
        &self.admission_policy
    }

    pub(crate) async fn run_retrieval_and_rerank<E>(
        &self,
        request: &SearchRequest,
        token: &CancellationToken,
        executor: &E,
    ) -> Result<RetrievalStageOutcome>
    where
        E: AsyncBatchExecutor,
    {
        validate_request_preflight(request, self.require_verified_context)?;
        self.synthesis_config.validate()?;
        self.admission_policy.validate_query(&request.query)?;

        let started_at = Instant::now();
        let deadline = effective_deadline(started_at, self.timeout, request.deadline);
        let execution = ExecutionContext::new(token.clone(), deadline);
        let mut resource_ledger = self.resource_budget.map(ResourceLedger::new);
        let budget = effective_budget(
            self.budget,
            request.budget,
            self.admission_policy.max_candidate_items,
        );
        let mut trace = SearchTrace::new(request.trace_context.clone());

        if let Some((status, stop_reason)) = execution_stop(&execution) {
            return Ok(RetrievalStageOutcome {
                hits: Vec::new(),
                iterations: 0,
                trace,
                status,
                stop_reason,
                failure: None,
                resource_ledger,
                execution,
                budget,
                started_at,
                deadline,
                early_exit: true,
            });
        }

        let plan_start = Instant::now();
        let plan_start_us = now_unix_us();
        let plans = match self
            .planner
            .plan_with_limit(request, &execution, self.admission_policy.max_plan_items)
            .await
        {
            Ok(plans) => {
                let plan_elapsed = plan_start.elapsed();
                if let Some(m) = &self.metrics {
                    m.observe_stage("plan", plan_elapsed);
                }
                if let (Some(sink), Some(ctx)) = (&self.span_sink, current_trace_context()) {
                    let mut sp = TraceSpanRecord {
                        trace_id: ctx.trace_id,
                        span_id: generate_w3c_span_id(),
                        parent_span_id: ctx.span_id,
                        request_id: ctx.request_id,
                        service_name: "aginix".into(),
                        operation_name: "aginix.planner.plan".into(),
                        span_kind: "internal".into(),
                        tenant_fp: ctx.tenant_fp.unwrap_or_default(),
                        status_code: "ok".into(),
                        http_status: None,
                        start_time_us: plan_start_us,
                        duration_us: plan_elapsed.as_micros().min(i64::MAX as u128) as i64,
                        attributes: BTreeMap::new(),
                    };
                    sp.set_attr(
                        "aginix.hit_count",
                        SpanAttrValue::Int(i64::try_from(plans.len()).unwrap_or(0)),
                    );
                    let _ = sink.try_record(sp);
                }
                plans
            }
            Err(error) => {
                let plan_elapsed = plan_start.elapsed();
                if let Some(m) = &self.metrics {
                    m.observe_stage("plan", plan_elapsed);
                }
                if let (Some(sink), Some(ctx)) = (&self.span_sink, current_trace_context()) {
                    let mut sp = TraceSpanRecord {
                        trace_id: ctx.trace_id,
                        span_id: generate_w3c_span_id(),
                        parent_span_id: ctx.span_id,
                        request_id: ctx.request_id,
                        service_name: "aginix".into(),
                        operation_name: "aginix.planner.plan".into(),
                        span_kind: "internal".into(),
                        tenant_fp: ctx.tenant_fp.unwrap_or_default(),
                        status_code: "error".into(),
                        http_status: None,
                        start_time_us: plan_start_us,
                        duration_us: plan_elapsed.as_micros().min(i64::MAX as u128) as i64,
                        attributes: BTreeMap::new(),
                    };
                    sp.set_attr(
                        "aginix.error_code",
                        SpanAttrValue::String(error_category(&error).into()),
                    );
                    let _ = sink.try_record(sp);
                }
                self.record_failure(&mut trace, "planner", &error);
                let (status, stop_reason, response_error) =
                    classify_component_error(&error, &execution, budget);
                return Ok(RetrievalStageOutcome {
                    hits: Vec::new(),
                    iterations: 0,
                    trace,
                    status,
                    stop_reason,
                    failure: response_error,
                    resource_ledger,
                    execution,
                    budget,
                    started_at,
                    deadline,
                    early_exit: true,
                });
            }
        };
        if let Err(error) = self.admission_policy.validate_plans(&plans) {
            self.record_failure(&mut trace, "admission", &error);
            let (status, stop_reason, response_error) =
                classify_component_error(&error, &execution, budget);
            return Ok(RetrievalStageOutcome {
                hits: Vec::new(),
                iterations: 0,
                trace,
                status,
                stop_reason,
                failure: response_error,
                resource_ledger,
                execution,
                budget,
                started_at,
                deadline,
                early_exit: true,
            });
        }

        let mut merged = BTreeMap::<String, SearchHit>::new();
        let mut iterations = 0;
        let mut tasks_started = 0;
        let mut status = SearchStatus::Completed;
        let mut stop_reason = StopReason::PlanExhausted;
        let mut failure = None;
        let mut plans = plans.into_iter();
        let max_concurrency = self.resource_budget.map_or(self.max_concurrency, |budget| {
            self.max_concurrency.min(budget.max_concurrency)
        });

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
            let mut queries = Vec::new();
            let mut retrievals = Vec::new();
            let mut resource_blocked = false;
            while queries.len() < max_concurrency {
                if iterations >= budget.max_iterations.min(self.config.max_iterations)
                    || tasks_started >= budget.max_tasks
                {
                    break;
                }
                let Some(plan) = plans.next() else {
                    break;
                };
                if let Some(ledger) = resource_ledger.as_mut() {
                    if ledger.try_acquire().is_err() {
                        resource_blocked = true;
                        break;
                    }
                    if ledger
                        .try_charge(ResourceCharge::new(1, estimate_tokens(&plan.query), 0))
                        .is_err()
                    {
                        let _ = ledger.release();
                        resource_blocked = true;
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
                queries.push(plan.query);
                let retriever = Arc::clone(&self.retriever);
                let retrieval_context = execution.clone();
                let max_candidate_items = self.admission_policy.max_candidate_items;
                let production = self.require_verified_context;
                let scope = if production {
                    Some(planned_request.context.access_scope()?)
                } else {
                    None
                };
                let child_trace_ctx = current_trace_context().map(|ctx| ctx.child());
                let span_sink = self.span_sink.clone();
                let metrics = self.metrics.clone();
                let query_fp = redact_query_identifier(&planned_request.query);
                let retrieval: BoxFuture<'static, Result<Vec<SearchHit>>> = Box::pin(async move {
                    let ret_start = Instant::now();
                    let ret_start_us = now_unix_us();
                    let run_call = async {
                        if let Some(scope) = scope {
                            retriever
                                .search_with_scope_limit(
                                    &planned_request,
                                    &scope,
                                    &retrieval_context,
                                    max_candidate_items,
                                )
                                .await
                        } else {
                            retriever
                                .search_with_limit(
                                    &planned_request,
                                    &retrieval_context,
                                    max_candidate_items,
                                )
                                .await
                        }
                    };
                    let outcome = match child_trace_ctx.clone() {
                        Some(ctx) => with_active_trace_context(ctx, run_call).await,
                        None => run_call.await,
                    };
                    let ret_elapsed = ret_start.elapsed();
                    if let Some(m) = &metrics {
                        m.observe_stage("retrieve", ret_elapsed);
                    }
                    if let (Some(sink), Some(ctx)) = (&span_sink, &child_trace_ctx) {
                        let mut sp = TraceSpanRecord {
                            trace_id: ctx.trace_id.clone(),
                            span_id: ctx.span_id.clone(),
                            parent_span_id: ctx.parent_span_id.clone().unwrap_or_default(),
                            request_id: ctx.request_id.clone(),
                            service_name: "aginix".into(),
                            operation_name: "aginix.retriever.query".into(),
                            span_kind: "client".into(),
                            tenant_fp: ctx.tenant_fp.clone().unwrap_or_default(),
                            status_code: if outcome.is_ok() {
                                "ok".into()
                            } else {
                                "error".into()
                            },
                            http_status: None,
                            start_time_us: ret_start_us,
                            duration_us: ret_elapsed.as_micros().min(i64::MAX as u128) as i64,
                            attributes: std::collections::BTreeMap::new(),
                        };
                        sp.set_attr("aginix.query_fp", SpanAttrValue::String(query_fp));
                        if let Ok(hits) = &outcome {
                            sp.set_attr(
                                "aginix.hit_count",
                                SpanAttrValue::Int(i64::try_from(hits.len()).unwrap_or(0)),
                            );
                        }
                        let _ = sink.try_record(sp);
                    }
                    outcome
                });
                retrievals.push(retrieval);
            }

            if retrievals.is_empty() {
                if resource_blocked
                    || iterations >= budget.max_iterations.min(self.config.max_iterations)
                    || tasks_started >= budget.max_tasks
                {
                    (status, stop_reason) = budget_stop(budget);
                }
                break;
            }

            let submitted = queries.len();
            let outcome = executor.join_until(retrievals, token, deadline).await;
            let mut resource_exhausted = false;
            let mut batch_failures = Vec::new();
            let mut processed = 0;
            for (index, result) in outcome.completed {
                let Some(query) = queries.get(index).cloned() else {
                    continue;
                };
                processed += 1;
                if let Some(ledger) = resource_ledger.as_mut() {
                    let _ = ledger.release();
                }
                let hits = match result {
                    Ok(hits) => hits,
                    Err(error) => {
                        self.record_failure(&mut trace, "retriever", &error);
                        batch_failures.push(error);
                        continue;
                    }
                };
                if let Err(error) = self.admission_policy.validate_hits(&hits) {
                    self.record_failure(&mut trace, "admission", &error);
                    resource_exhausted = true;
                    continue;
                }
                let hits = match self.data_policy.project_hits(hits) {
                    Ok(hits) => hits,
                    Err(error) => {
                        self.record_failure(&mut trace, "governance", &error);
                        batch_failures.push(error);
                        continue;
                    }
                };
                if let Some(ledger) = resource_ledger.as_mut() {
                    let output_tokens = hits.iter().fold(0usize, |total, hit| {
                        total.saturating_add(estimate_tokens(&hit.document.content))
                    });
                    if ledger
                        .record_consumed(ResourceCharge::new(0, 0, output_tokens))
                        .is_err()
                    {
                        resource_exhausted = true;
                        continue;
                    }
                }
                self.record_trace(
                    &mut trace,
                    TraceEvent::Retrieved {
                        query: redact_query_identifier(&query),
                        hit_count: hits.len(),
                    },
                );
                for hit in hits {
                    merge_hit(&mut merged, hit, budget.max_candidates);
                }
            }

            let cleanup_confirmed =
                matches!(outcome.stop, BatchStop::Cancelled | BatchStop::TimedOut);
            if outcome.pending == 0 || cleanup_confirmed {
                if let Some(ledger) = resource_ledger.as_mut() {
                    for _ in processed..submitted {
                        let _ = ledger.release();
                    }
                }
            }

            match outcome.stop {
                BatchStop::Cancelled => {
                    status = SearchStatus::Cancelled;
                    stop_reason = StopReason::Cancelled;
                    break;
                }
                BatchStop::TimedOut => {
                    status = SearchStatus::Partial;
                    stop_reason = StopReason::Timeout;
                    break;
                }
                BatchStop::Detached => {
                    status = SearchStatus::Partial;
                    stop_reason = StopReason::CleanupPending {
                        pending: outcome.pending,
                    };
                    break;
                }
                BatchStop::Completed => {}
            }
            if outcome.pending > 0 {
                status = SearchStatus::Partial;
                stop_reason = StopReason::CleanupPending {
                    pending: outcome.pending,
                };
                break;
            }
            if let Some((execution_status, execution_stop_reason)) = execution_stop(&execution) {
                status = execution_status;
                stop_reason = execution_stop_reason;
                break;
            }
            if !batch_failures.is_empty() {
                let (error_status, error_stop_reason, response_error) =
                    classify_component_errors(&batch_failures, &execution, budget);
                if error_status != SearchStatus::Failed {
                    status = error_status;
                    stop_reason = error_stop_reason;
                    failure = response_error;
                    break;
                }
                if resource_blocked || resource_exhausted {
                    (status, stop_reason) = budget_stop(budget);
                    break;
                }
                status = error_status;
                stop_reason = error_stop_reason;
                failure = response_error;
                break;
            }
            if resource_blocked || resource_exhausted {
                (status, stop_reason) = budget_stop(budget);
                break;
            }

            if merged.len() >= self.config.target_hits.max(1) {
                stop_reason = StopReason::TargetReached;
                break;
            }
        }

        let rerank_start = Instant::now();
        let rerank_start_us = now_unix_us();
        let (rerank_result, rerank_degraded) = crate::reranker::scope_rerank_degradation_flag(
            self.reranker
                .rerank_with_context(request, merged.into_values().collect(), &execution),
        )
        .await;
        let hits = match rerank_result {
            Ok(hits) => hits,
            Err(error) => {
                self.record_failure(&mut trace, "reranker", &error);
                let (status, stop_reason, response_error) =
                    classify_component_error(&error, &execution, budget);
                return Ok(RetrievalStageOutcome {
                    hits: Vec::new(),
                    iterations,
                    trace,
                    status,
                    stop_reason,
                    failure: response_error,
                    resource_ledger,
                    execution,
                    budget,
                    started_at,
                    deadline,
                    early_exit: true,
                });
            }
        };
        let rerank_elapsed = rerank_start.elapsed();
        if let Some(m) = &self.metrics {
            m.observe_stage("rerank", rerank_elapsed);
        }
        if let (Some(sink), Some(ctx)) = (&self.span_sink, current_trace_context()) {
            let mut sp = TraceSpanRecord {
                trace_id: ctx.trace_id,
                span_id: generate_w3c_span_id(),
                parent_span_id: ctx.span_id,
                request_id: ctx.request_id,
                service_name: "aginix".into(),
                operation_name: "aginix.reranker.rerank".into(),
                span_kind: "internal".into(),
                tenant_fp: ctx.tenant_fp.unwrap_or_default(),
                status_code: "ok".into(),
                http_status: None,
                start_time_us: rerank_start_us,
                duration_us: rerank_elapsed.as_micros().min(i64::MAX as u128) as i64,
                attributes: std::collections::BTreeMap::new(),
            };
            sp.set_attr(
                "aginix.hit_count",
                SpanAttrValue::Int(i64::try_from(hits.len()).unwrap_or(0)),
            );
            sp.set_attr(
                "aginix.rerank.degraded",
                SpanAttrValue::Bool(rerank_degraded),
            );
            let _ = sink.try_record(sp);
        }
        self.record_trace(
            &mut trace,
            TraceEvent::Ranked {
                hit_count: hits.len(),
            },
        );
        if let Some(event) = terminal_trace_event(&stop_reason, iterations, failure.is_some()) {
            self.record_trace(&mut trace, event);
        }

        Ok(RetrievalStageOutcome {
            hits,
            iterations,
            trace,
            status,
            stop_reason,
            failure,
            resource_ledger,
            execution,
            budget,
            started_at,
            deadline,
            early_exit: false,
        })
    }

    pub(crate) async fn stream_synthesis_stage<F>(
        &self,
        request: &SearchRequest,
        stage: &mut RetrievalStageOutcome,
        min_citations_override: Option<usize>,
        max_answer_bytes_override: Option<usize>,
        provider_usage: &mut Option<ResourceCharge>,
        mut on_delta: F,
    ) -> StreamSynthesisOutcome
    where
        F: FnMut(String) -> BoxFuture<'static, bool>,
    {
        if !(!stage.early_exit
            && self.synthesis_config.enabled
            && request.answer_mode != Some(false)
            && stage.status != SearchStatus::Cancelled
            && stage.status != SearchStatus::Failed
            && !matches!(stage.stop_reason, StopReason::Timeout)
            && execution_stop(&stage.execution).is_none())
        {
            return StreamSynthesisOutcome::Skipped;
        }
        let Some(synthesizer) = &self.synthesizer else {
            return StreamSynthesisOutcome::Skipped;
        };

        let mut context = SynthesisContext::from_hits_numbered(
            request.query.clone(),
            &stage.hits,
            self.synthesis_config.max_context_chars,
        );
        if let Some(tenant_id) = request.context.tenant_id() {
            context = context.with_tenant_id(tenant_id);
        }
        if let Err(_error) = self.admission_policy.validate_context(&context) {
            self.record_trace(
                &mut stage.trace,
                TraceEvent::SynthesisFailed {
                    reason: "context_too_large".into(),
                },
            );
            (stage.status, stage.stop_reason) = budget_stop(stage.budget);
            stage.failure = None;
            return StreamSynthesisOutcome::Skipped;
        }
        let Ok(reservation) = reserve_synthesis_input(&context, stage.resource_ledger.as_mut())
        else {
            self.record_trace(
                &mut stage.trace,
                TraceEvent::SynthesisFailed {
                    reason: "budget_exceeded".into(),
                },
            );
            return StreamSynthesisOutcome::Skipped;
        };

        let mut guard = InlineCitationGuard::new(context.citations.clone());
        let (chunk_tx, mut chunk_rx) =
            tokio::sync::mpsc::channel::<Result<StreamSynthesisChunk>>(32);
        let synth_start = Instant::now();
        let synth_start_us = now_unix_us();
        let mut synth_fut: Option<BoxFuture<'_, Result<()>>> =
            Some(synthesizer.synthesize_stream(context, &stage.execution, chunk_tx));
        let mut synth_result: Option<Result<()>> = None;
        let mut stream_err: Option<AginixError> = None;
        let mut synthesis_model: Option<String> = None;
        let mut fallback_used = false;
        let mut emitted_bytes: usize = 0;
        let mut emitted_text = String::new();
        let mut answer_truncated = false;
        let mut max_answer_bytes = self
            .admission_policy
            .max_response_bytes
            .saturating_sub(self.admission_policy.response_bytes(&stage.hits, None))
            .min(self.data_policy.max_content_bytes);
        if let Some(limit) = max_answer_bytes_override {
            max_answer_bytes = max_answer_bytes.min(limit);
        }
        let mut deadline_sleep = stage
            .deadline
            .map(|d| Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(d))));

        loop {
            if synth_fut.is_none() {
                // Drain any remaining chunks buffered before synth_fut finished.
                let maybe_chunk = tokio::select! {
                    biased;
                    _ = stage.execution.cancellation().cancelled() => {
                        stream_err = Some(AginixError::Cancelled);
                        break;
                    }
                    _ = await_stream_deadline(&mut deadline_sleep) => {
                        stream_err = Some(AginixError::Timeout);
                        break;
                    }
                    chunk = chunk_rx.recv() => chunk,
                };
                match maybe_chunk {
                    Some(Ok(StreamSynthesisChunk::Delta(raw))) => {
                        if !answer_truncated {
                            if emitted_bytes >= max_answer_bytes {
                                if !raw.is_empty() {
                                    answer_truncated = true;
                                }
                            } else {
                                let safe = guard.push_delta(&raw);
                                if !safe.is_empty() {
                                    let clipped = clip_utf8_bytes(
                                        &safe,
                                        max_answer_bytes.saturating_sub(emitted_bytes),
                                    );
                                    if clipped.len() < safe.len() {
                                        answer_truncated = true;
                                    }
                                    if !clipped.is_empty() {
                                        let clipped_len = clipped.len();
                                        let clipped_copy = clipped.clone();
                                        match emit_stream_delta(
                                            &mut on_delta,
                                            clipped,
                                            &stage.execution,
                                            stage.deadline,
                                            &mut deadline_sleep,
                                        )
                                        .await
                                        {
                                            DeltaEmitOutcome::Sent => {
                                                emitted_bytes =
                                                    emitted_bytes.saturating_add(clipped_len);
                                                emitted_text.push_str(&clipped_copy);
                                            }
                                            DeltaEmitOutcome::Cancelled => {
                                                stream_err = Some(AginixError::Cancelled);
                                                break;
                                            }
                                            DeltaEmitOutcome::TimedOut => {
                                                stream_err = Some(AginixError::Timeout);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(StreamSynthesisChunk::Usage(charge))) => {
                        *provider_usage = Some(charge);
                    }
                    Some(Ok(StreamSynthesisChunk::Metadata {
                        synthesis_model: model,
                        fallback_used: used,
                    })) => {
                        synthesis_model = model;
                        fallback_used = used;
                    }
                    Some(Err(err)) => {
                        stream_err = Some(err);
                        break;
                    }
                    None => break,
                }
                continue;
            }

            tokio::select! {
                biased;
                _ = stage.execution.cancellation().cancelled() => {
                    synth_fut = None;
                    stream_err = Some(AginixError::Cancelled);
                    break;
                }
                _ = await_stream_deadline(&mut deadline_sleep) => {
                    synth_fut = None;
                    stream_err = Some(AginixError::Timeout);
                    break;
                }
                res = async {
                    match synth_fut.as_mut() {
                        Some(fut) => fut.await,
                        None => Ok(()),
                    }
                } => {
                    // Drop synth_fut immediately so its captured `chunk_tx` is dropped and
                    // `chunk_rx` can terminate once buffered chunks are drained.
                    synth_fut = None;
                    synth_result = Some(res);
                }
                maybe_chunk = chunk_rx.recv() => {
                    match maybe_chunk {
                        Some(Ok(StreamSynthesisChunk::Delta(raw))) => {
                            if !answer_truncated {
                                if emitted_bytes >= max_answer_bytes {
                                    if !raw.is_empty() {
                                        answer_truncated = true;
                                    }
                                } else {
                                    let safe = guard.push_delta(&raw);
                                    if !safe.is_empty() {
                                        let clipped = clip_utf8_bytes(
                                            &safe,
                                            max_answer_bytes.saturating_sub(emitted_bytes),
                                        );
                                        if clipped.len() < safe.len() {
                                            answer_truncated = true;
                                        }
                                        if !clipped.is_empty() {
                                            let clipped_len = clipped.len();
                                            let clipped_copy = clipped.clone();
                                            match emit_stream_delta(
                                                &mut on_delta,
                                                clipped,
                                                &stage.execution,
                                                stage.deadline,
                                                &mut deadline_sleep,
                                            )
                                            .await
                                            {
                                                DeltaEmitOutcome::Sent => {
                                                    emitted_bytes =
                                                        emitted_bytes.saturating_add(clipped_len);
                                                    emitted_text.push_str(&clipped_copy);
                                                }
                                                DeltaEmitOutcome::Cancelled => {
                                                    synth_fut = None;
                                                    stream_err = Some(AginixError::Cancelled);
                                                    break;
                                                }
                                                DeltaEmitOutcome::TimedOut => {
                                                    synth_fut = None;
                                                    stream_err = Some(AginixError::Timeout);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Some(Ok(StreamSynthesisChunk::Usage(charge))) => {
                            *provider_usage = Some(charge);
                        }
                        Some(Ok(StreamSynthesisChunk::Metadata {
                            synthesis_model: model,
                            fallback_used: used,
                        })) => {
                            synthesis_model = model;
                            fallback_used = used;
                        }
                        Some(Err(err)) => {
                            synth_fut = None;
                            stream_err = Some(err);
                            break;
                        }
                        None => {
                            if let Some(fut) = synth_fut.take() {
                                tokio::select! {
                                    biased;
                                    _ = stage.execution.cancellation().cancelled() => {
                                        stream_err = Some(AginixError::Cancelled);
                                    }
                                    _ = await_stream_deadline(&mut deadline_sleep) => {
                                        stream_err = Some(AginixError::Timeout);
                                    }
                                    res = fut => {
                                        synth_result = Some(res);
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
        drop(synth_fut);

        let mut terminal_err = stream_err.or_else(|| synth_result.and_then(Result::err));
        if terminal_err.is_none() && !answer_truncated {
            let tail = guard.flush();
            if !tail.is_empty() {
                let clipped =
                    clip_utf8_bytes(&tail, max_answer_bytes.saturating_sub(emitted_bytes));
                if clipped.len() < tail.len() {
                    answer_truncated = true;
                }
                if !clipped.is_empty() {
                    let clipped_copy = clipped.clone();
                    match emit_stream_delta(
                        &mut on_delta,
                        clipped,
                        &stage.execution,
                        stage.deadline,
                        &mut deadline_sleep,
                    )
                    .await
                    {
                        DeltaEmitOutcome::Sent => {
                            emitted_text.push_str(&clipped_copy);
                        }
                        DeltaEmitOutcome::Cancelled => {
                            terminal_err = Some(AginixError::Cancelled);
                        }
                        DeltaEmitOutcome::TimedOut => {
                            terminal_err = Some(AginixError::Timeout);
                        }
                    }
                }
            }
        }
        if answer_truncated || terminal_err.is_some() {
            guard.recompute_for_truncated_emitted(&emitted_text);
        }

        if let Some(ledger) = stage.resource_ledger.as_mut() {
            let _ = ledger.release();
            if let Some(charge) = *provider_usage {
                if let Some(res) = reservation {
                    let _ = ledger.replace_charge(res, charge);
                }
            } else if guard.emitted_chars() > 0 {
                let est_out = guard.emitted_chars().div_ceil(3);
                let _ = ledger.record_consumed(ResourceCharge::new(0, 0, est_out));
            }
        }

        let synth_elapsed = synth_start.elapsed();
        if let Some(m) = &self.metrics {
            m.observe_stage("synthesize", synth_elapsed);
        }

        if let Some(err) = terminal_err {
            if let (Some(sink), Some(ctx)) = (&self.span_sink, current_trace_context()) {
                let mut sp = TraceSpanRecord {
                    trace_id: ctx.trace_id,
                    span_id: generate_w3c_span_id(),
                    parent_span_id: ctx.span_id,
                    request_id: ctx.request_id,
                    service_name: "aginix".into(),
                    operation_name: "aginix.synthesis.stream".into(),
                    span_kind: "client".into(),
                    tenant_fp: ctx.tenant_fp.unwrap_or_default(),
                    status_code: "error".into(),
                    http_status: None,
                    start_time_us: synth_start_us,
                    duration_us: synth_elapsed.as_micros().min(i64::MAX as u128) as i64,
                    attributes: BTreeMap::new(),
                };
                sp.set_attr(
                    "aginix.error_code",
                    SpanAttrValue::String(error_category(&err).into()),
                );
                if let Some(model) = &synthesis_model {
                    sp.set_attr(
                        "aginix.synthesis_model",
                        SpanAttrValue::String(model.clone()),
                    );
                }
                sp.set_attr(
                    "aginix.model.fallback_used",
                    SpanAttrValue::Bool(fallback_used),
                );
                let _ = sink.try_record(sp);
            }
            self.record_trace(
                &mut stage.trace,
                TraceEvent::SynthesisFailed {
                    reason: error_category(&err).into(),
                },
            );
            if matches!(err, AginixError::Cancelled) || stage.execution.is_cancelled() {
                stage.status = SearchStatus::Cancelled;
                stage.stop_reason = StopReason::Cancelled;
                return StreamSynthesisOutcome::Cancelled {
                    synthesis_model,
                    fallback_used,
                };
            }
            if matches!(err, AginixError::Timeout | AginixError::BudgetExceeded) {
                let (s, r, _) = classify_component_error(&err, &stage.execution, stage.budget);
                stage.status = s;
                stage.stop_reason = r;
            } else {
                stage.status = SearchStatus::Failed;
                stage.stop_reason = StopReason::Failed;
            }
            return StreamSynthesisOutcome::Failed {
                error: err,
                synthesis_model,
                fallback_used,
            };
        }

        if answer_truncated
            && stage.status == SearchStatus::Completed
            && execution_stop(&stage.execution).is_none()
        {
            (stage.status, stage.stop_reason) = budget_stop(stage.budget);
        }

        let min_citations = self
            .synthesis_config
            .min_citations
            .max(min_citations_override.unwrap_or(0));
        let decision = guard.finalize(self.synthesis_config.require_grounding, min_citations);
        let (grounding_label, result) = match decision {
            StreamGroundingDecision::Grounded {
                citations,
                grounding,
            } => {
                let label = match grounding {
                    GroundingStatus::Grounded { .. } => "grounded",
                    GroundingStatus::NoEvidence
                    | GroundingStatus::LowCoverage
                    | GroundingStatus::Unverified => "no_evidence",
                    GroundingStatus::NotRequested => "not_requested",
                };
                (
                    label,
                    StreamSynthesisOutcome::Completed {
                        grounding,
                        citations,
                        synthesis_model: synthesis_model.clone(),
                        fallback_used,
                    },
                )
            }
            StreamGroundingDecision::Rejected { reason, grounding } => {
                self.record_trace(
                    &mut stage.trace,
                    TraceEvent::SynthesisFailed {
                        reason: reason.clone(),
                    },
                );
                (
                    "no_evidence",
                    StreamSynthesisOutcome::GroundingRejected {
                        reason,
                        grounding,
                        synthesis_model: synthesis_model.clone(),
                        fallback_used,
                    },
                )
            }
        };

        if let (Some(sink), Some(ctx)) = (&self.span_sink, current_trace_context()) {
            let mut sp = TraceSpanRecord {
                trace_id: ctx.trace_id,
                span_id: generate_w3c_span_id(),
                parent_span_id: ctx.span_id,
                request_id: ctx.request_id,
                service_name: "aginix".into(),
                operation_name: "aginix.synthesis.stream".into(),
                span_kind: "client".into(),
                tenant_fp: ctx.tenant_fp.unwrap_or_default(),
                status_code: "ok".into(),
                http_status: None,
                start_time_us: synth_start_us,
                duration_us: synth_elapsed.as_micros().min(i64::MAX as u128) as i64,
                attributes: BTreeMap::new(),
            };
            sp.set_attr(
                "aginix.grounding",
                SpanAttrValue::String(grounding_label.into()),
            );
            if let Some(model) = &synthesis_model {
                sp.set_attr(
                    "aginix.synthesis_model",
                    SpanAttrValue::String(model.clone()),
                );
            }
            sp.set_attr(
                "aginix.model.fallback_used",
                SpanAttrValue::Bool(fallback_used),
            );
            let _ = sink.try_record(sp);
        }
        result
    }

    async fn search_inner<E>(
        &self,
        request: SearchRequest,
        token: CancellationToken,
        executor: E,
    ) -> Result<SearchResponse>
    where
        E: AsyncBatchExecutor,
    {
        let RetrievalStageOutcome {
            hits,
            iterations,
            mut trace,
            mut status,
            mut stop_reason,
            mut failure,
            mut resource_ledger,
            execution,
            budget,
            started_at,
            deadline,
            early_exit,
        } = self
            .run_retrieval_and_rerank(&request, &token, &executor)
            .await?;
        if early_exit {
            self.record_elapsed(&mut trace, started_at);
            return Ok(response(
                hits,
                None,
                iterations,
                trace,
                status,
                stop_reason,
                failure,
                resource_ledger.as_ref().map(ResourceLedger::usage),
            ));
        }

        let mut answer = None;
        let mut citations = Vec::new();
        let mut grounding = GroundingStatus::NotRequested;
        let mut synthesis_model = None;
        let mut fallback_used = false;
        let mut provider_usage: Option<ResourceCharge> = None;
        if self.synthesis_config.enabled
            && request.answer_mode != Some(false)
            && status != SearchStatus::Cancelled
            && status != SearchStatus::Failed
            && !matches!(stop_reason, StopReason::Timeout)
            && execution_stop(&execution).is_none()
        {
            if let Some(synthesizer) = &self.synthesizer {
                let mut context = SynthesisContext::from_hits(
                    request.query.clone(),
                    &hits,
                    self.synthesis_config.max_context_chars,
                );
                if let Some(tenant_id) = request.context.tenant_id() {
                    context = context.with_tenant_id(tenant_id);
                }
                if let Err(_error) = self.admission_policy.validate_context(&context) {
                    self.record_trace(
                        &mut trace,
                        TraceEvent::SynthesisFailed {
                            reason: "context_too_large".into(),
                        },
                    );
                    (status, stop_reason) = budget_stop(budget);
                    failure = None;
                    self.record_elapsed(&mut trace, started_at);
                    return Ok(response(
                        hits,
                        None,
                        iterations,
                        trace,
                        status,
                        stop_reason,
                        failure,
                        resource_ledger.as_ref().map(ResourceLedger::usage),
                    ));
                }
                let reservation = reserve_synthesis_input(&context, resource_ledger.as_mut());
                if reservation.is_err() {
                    self.record_trace(
                        &mut trace,
                        TraceEvent::SynthesisFailed {
                            reason: "budget_exceeded".into(),
                        },
                    );
                }

                if let Ok(reservation) = reservation {
                    let synth_start = Instant::now();
                    let synth_start_us = now_unix_us();
                    let synth_outcome = executor
                        .join_until(
                            vec![synthesizer.synthesize_with_context(context, &execution)],
                            &token,
                            deadline,
                        )
                        .await;
                    let synth_elapsed = synth_start.elapsed();
                    if let Some(m) = &self.metrics {
                        m.observe_stage("synthesize", synth_elapsed);
                    }
                    let synth_cleanup_confirmed = matches!(
                        synth_outcome.stop,
                        BatchStop::Completed | BatchStop::Cancelled | BatchStop::TimedOut
                    );
                    if synth_outcome.pending == 0 || synth_cleanup_confirmed {
                        if let Some(ledger) = resource_ledger.as_mut() {
                            let _ = ledger.release();
                        }
                    }
                    let result = match synth_outcome.completed.into_iter().next() {
                        Some((_, result)) => result,
                        None => match synth_outcome.stop {
                            BatchStop::Cancelled => Err(AginixError::Cancelled),
                            BatchStop::TimedOut => Err(AginixError::Timeout),
                            BatchStop::Detached | BatchStop::Completed => Err(AginixError::Timeout),
                        },
                    };
                    match result {
                        Ok(output) => {
                            provider_usage = output.usage;
                            let decision = finalize_synthesis_output(
                                output,
                                self.synthesis_config,
                                resource_ledger.as_mut(),
                                reservation,
                            );
                            if let Some(reason) = decision.failure_reason {
                                self.record_trace(
                                    &mut trace,
                                    TraceEvent::SynthesisFailed {
                                        reason: reason.into(),
                                    },
                                );
                            }
                            answer = decision.answer;
                            citations = decision.citations;
                            grounding = decision.grounding;
                            synthesis_model = decision.synthesis_model;
                            fallback_used = decision.fallback_used;
                            if let (Some(sink), Some(ctx)) =
                                (&self.span_sink, current_trace_context())
                            {
                                let mut sp = TraceSpanRecord {
                                    trace_id: ctx.trace_id,
                                    span_id: generate_w3c_span_id(),
                                    parent_span_id: ctx.span_id,
                                    request_id: ctx.request_id,
                                    service_name: "aginix".into(),
                                    operation_name: "aginix.synthesis.generate".into(),
                                    span_kind: "client".into(),
                                    tenant_fp: ctx.tenant_fp.unwrap_or_default(),
                                    status_code: "ok".into(),
                                    http_status: None,
                                    start_time_us: synth_start_us,
                                    duration_us: synth_elapsed.as_micros().min(i64::MAX as u128)
                                        as i64,
                                    attributes: std::collections::BTreeMap::new(),
                                };
                                sp.set_attr(
                                    "aginix.grounding",
                                    SpanAttrValue::String(
                                        match grounding {
                                            GroundingStatus::Grounded { .. } => "grounded",
                                            GroundingStatus::NoEvidence
                                            | GroundingStatus::LowCoverage
                                            | GroundingStatus::Unverified => "no_evidence",
                                            GroundingStatus::NotRequested => "not_requested",
                                        }
                                        .into(),
                                    ),
                                );
                                if let Some(model) = &synthesis_model {
                                    sp.set_attr(
                                        "aginix.synthesis_model",
                                        SpanAttrValue::String(model.clone()),
                                    );
                                }
                                sp.set_attr(
                                    "aginix.model.fallback_used",
                                    SpanAttrValue::Bool(fallback_used),
                                );
                                let _ = sink.try_record(sp);
                            }
                        }
                        Err(error) => {
                            if let (Some(sink), Some(ctx)) =
                                (&self.span_sink, current_trace_context())
                            {
                                let mut sp = TraceSpanRecord {
                                    trace_id: ctx.trace_id,
                                    span_id: generate_w3c_span_id(),
                                    parent_span_id: ctx.span_id,
                                    request_id: ctx.request_id,
                                    service_name: "aginix".into(),
                                    operation_name: "aginix.synthesis.generate".into(),
                                    span_kind: "client".into(),
                                    tenant_fp: ctx.tenant_fp.unwrap_or_default(),
                                    status_code: "error".into(),
                                    http_status: None,
                                    start_time_us: synth_start_us,
                                    duration_us: synth_elapsed.as_micros().min(i64::MAX as u128)
                                        as i64,
                                    attributes: std::collections::BTreeMap::new(),
                                };
                                sp.set_attr(
                                    "aginix.error_code",
                                    SpanAttrValue::String(error_category(&error).into()),
                                );
                                let _ = sink.try_record(sp);
                            }
                            if matches!(
                                error,
                                AginixError::Cancelled
                                    | AginixError::Timeout
                                    | AginixError::BudgetExceeded
                            ) {
                                let (error_status, error_stop_reason, response_error) =
                                    classify_component_error(&error, &execution, budget);
                                status = error_status;
                                stop_reason = error_stop_reason;
                                failure = response_error;
                            }
                            self.record_trace(
                                &mut trace,
                                TraceEvent::SynthesisFailed {
                                    reason: error_category(&error).into(),
                                },
                            );
                        }
                    }
                }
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
}

enum DeltaEmitOutcome {
    Sent,
    Cancelled,
    TimedOut,
}

async fn await_stream_deadline(sleep: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>) {
    match sleep.as_mut() {
        Some(timer) => timer.as_mut().await,
        None => std::future::pending::<()>().await,
    }
}

async fn emit_stream_delta<F>(
    on_delta: &mut F,
    delta: String,
    execution: &ExecutionContext,
    deadline: Option<Instant>,
    deadline_sleep: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
) -> DeltaEmitOutcome
where
    F: FnMut(String) -> BoxFuture<'static, bool>,
{
    if execution.is_cancelled() {
        return DeltaEmitOutcome::Cancelled;
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return DeltaEmitOutcome::TimedOut;
    }
    tokio::select! {
        biased;
        _ = execution.cancellation().cancelled() => DeltaEmitOutcome::Cancelled,
        _ = await_stream_deadline(deadline_sleep) => DeltaEmitOutcome::TimedOut,
        ok = on_delta(delta) => {
            if ok {
                DeltaEmitOutcome::Sent
            } else if execution.is_cancelled() {
                DeltaEmitOutcome::Cancelled
            } else if deadline.is_some_and(|d| Instant::now() >= d) {
                DeltaEmitOutcome::TimedOut
            } else {
                DeltaEmitOutcome::Cancelled
            }
        }
    }
}

fn clip_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = 0;
    for (idx, ch) in input.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    input[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::{
        AdapterError, AdapterErrorKind, DefaultQueryPlanner, DefaultReranker, Document,
        HitProvenance, MemoryRetriever, SearchHit, SearchRequest, StreamSynthesisChunk,
        SynthesisConfig, SynthesisContext, SynthesisOutput,
    };

    #[derive(Debug)]
    struct DropTxThenFailSynthesizer;

    impl AsyncAnswerSynthesizer for DropTxThenFailSynthesizer {
        fn synthesize<'a>(
            &'a self,
            _context: SynthesisContext,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<SynthesisOutput>> {
            Box::pin(async { Ok(SynthesisOutput::without_usage("unused")) })
        }

        fn synthesize_stream<'a>(
            &'a self,
            _context: SynthesisContext,
            _execution: &'a ExecutionContext,
            tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                // Drop tx BEFORE returning Err so chunk_rx.recv() yields None while fut is pending.
                drop(tx);
                tokio::task::yield_now().await;
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Server,
                    "late upstream failure after closing tx",
                )))
            })
        }
    }

    #[derive(Debug)]
    struct TrailingCitationSynthesizer;

    impl AsyncAnswerSynthesizer for TrailingCitationSynthesizer {
        fn synthesize<'a>(
            &'a self,
            _context: SynthesisContext,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<SynthesisOutput>> {
            Box::pin(async { Ok(SynthesisOutput::without_usage("unused")) })
        }

        fn synthesize_stream<'a>(
            &'a self,
            _context: SynthesisContext,
            _execution: &'a ExecutionContext,
            tx: tokio::sync::mpsc::Sender<Result<StreamSynthesisChunk>>,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let _ = tx
                    .send(Ok(StreamSynthesisChunk::Delta(
                        "Answer body text [1]".into(),
                    )))
                    .await;
                Ok(())
            })
        }
    }

    fn make_stage_with_one_hit(deadline: Option<Instant>) -> RetrievalStageOutcome {
        let hit = SearchHit {
            document: Document::new("doc-1", "Title", "Body content"),
            score: 1.0,
            matched_query: "rust".into(),
            provenance: HitProvenance {
                backend: "memory".into(),
                index_version: Some("v1".into()),
                matched_queries: vec!["rust".into()],
            },
        };
        RetrievalStageOutcome {
            hits: vec![hit],
            iterations: 1,
            status: SearchStatus::Completed,
            stop_reason: StopReason::TargetReached,
            failure: None,
            trace: SearchTrace::default(),
            resource_ledger: None,
            budget: Budget::default(),
            execution: ExecutionContext::new(CancellationToken::new(), deadline),
            deadline,
            started_at: Instant::now(),
            early_exit: false,
        }
    }

    #[tokio::test]
    async fn stream_synthesis_stage_propagates_future_error_after_tx_drop() {
        let runtime =
            AsyncAgentRuntime::new(DefaultQueryPlanner, MemoryRetriever::new(), DefaultReranker)
                .with_synthesizer(DropTxThenFailSynthesizer)
                .with_synthesis_config(SynthesisConfig {
                    enabled: true,
                    max_context_chars: 4000,
                    require_grounding: false,
                    min_citations: 0,
                });
        let request = SearchRequest::new("rust").with_answer_mode(true);
        let mut stage = make_stage_with_one_hit(Some(Instant::now() + Duration::from_secs(5)));
        let mut provider_usage = None;
        let outcome = runtime
            .stream_synthesis_stage(
                &request,
                &mut stage,
                None,
                None,
                &mut provider_usage,
                |_| Box::pin(async { true }),
            )
            .await;
        assert!(
            matches!(
                outcome,
                StreamSynthesisOutcome::Failed {
                    error: AginixError::AdapterFailure(ref e),
                    ..
                } if e.kind() == AdapterErrorKind::Server
            ),
            "dropping tx then returning Err must yield Failed, got {outcome:?}"
        );
        assert_eq!(stage.status, SearchStatus::Failed);
    }

    #[tokio::test]
    async fn stream_synthesis_stage_drops_citations_truncated_by_max_answer_bytes() {
        let request = SearchRequest::new("rust").with_answer_mode(true);

        // 1. With require_grounding = true, clipping off trailing `[1]` must reject grounding.
        let strict_runtime =
            AsyncAgentRuntime::new(DefaultQueryPlanner, MemoryRetriever::new(), DefaultReranker)
                .with_synthesizer(TrailingCitationSynthesizer)
                .with_synthesis_config(SynthesisConfig {
                    enabled: true,
                    max_context_chars: 4000,
                    require_grounding: true,
                    min_citations: 1,
                });
        let mut strict_stage =
            make_stage_with_one_hit(Some(Instant::now() + Duration::from_secs(5)));
        let mut strict_usage = None;
        let emitted = Arc::new(std::sync::Mutex::new(String::new()));
        let emitted_cb = Arc::clone(&emitted);
        let strict_outcome = strict_runtime
            .stream_synthesis_stage(
                &request,
                &mut strict_stage,
                None,
                Some(16), // "Answer body text" — clips off " [1]"
                &mut strict_usage,
                move |delta| {
                    emitted_cb.lock().unwrap().push_str(&delta);
                    Box::pin(async { true })
                },
            )
            .await;
        assert_eq!(emitted.lock().unwrap().as_str(), "Answer body text");
        assert!(
            matches!(
                strict_outcome,
                StreamSynthesisOutcome::GroundingRejected { ref reason, .. }
                    if reason == "insufficient_citations"
            ),
            "truncated [1] must not satisfy require_grounding, got {strict_outcome:?}"
        );

        // 2. With require_grounding = false, truncated `[1]` must not appear in returned citations.
        let relaxed_runtime =
            AsyncAgentRuntime::new(DefaultQueryPlanner, MemoryRetriever::new(), DefaultReranker)
                .with_synthesizer(TrailingCitationSynthesizer)
                .with_synthesis_config(SynthesisConfig {
                    enabled: true,
                    max_context_chars: 4000,
                    require_grounding: false,
                    min_citations: 0,
                });
        let mut relaxed_stage =
            make_stage_with_one_hit(Some(Instant::now() + Duration::from_secs(5)));
        let mut relaxed_usage = None;
        let relaxed_outcome = relaxed_runtime
            .stream_synthesis_stage(
                &request,
                &mut relaxed_stage,
                None,
                Some(16),
                &mut relaxed_usage,
                |_| Box::pin(async { true }),
            )
            .await;
        match relaxed_outcome {
            StreamSynthesisOutcome::Completed {
                citations,
                grounding,
                ..
            } => {
                assert!(
                    citations.is_empty(),
                    "clipped [1] must not appear in citations: {citations:?}"
                );
                assert_eq!(grounding, GroundingStatus::Unverified);
            }
            other => panic!("expected Completed with empty citations, got {other:?}"),
        }
    }
}
