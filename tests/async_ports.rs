#![allow(missing_docs)]

use std::{
    future::ready,
    sync::Mutex,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll, Wake, Waker},
};

use aginix::{
    AdmissionPolicy, AsyncAgentRuntime, AsyncAnswerSynthesizer, AsyncBatchExecutor, AsyncExecutor,
    AsyncQueryPlanner, AsyncReranker, AsyncRetriever, BatchOutcome, BoxFuture, CancellationToken,
    Document, ExecutionContext, HitProvenance, QueryPlan, ResourceBudget, ResourceCharge, Result,
    SearchHit, SearchRequest, SearchStatus, StopReason, SynthesisConfig, SynthesisContext,
    SynthesisOutput, TraceEvent,
};

struct ImmediatePorts;

struct ThreePlanPlanner;

struct UsageSynthesizer;

struct CancellingAsyncRetriever {
    token: CancellationToken,
}

struct FailingAsyncRetriever;

struct SlowAsyncRetriever;

struct RecordingAsyncReranker {
    calls: Arc<AtomicUsize>,
}

struct RecordingAsyncSynthesizer {
    calls: Arc<AtomicUsize>,
}

struct MixedFailurePlanner;

struct MixedFailureRetriever;

struct MixedTerminalPlanner;

struct TimeoutTerminalPlanner;

struct BudgetTerminalPlanner;

struct TerminalFailureRetriever;

struct CancelledAsyncPlanner;

struct ContextAwareAsyncReranker {
    saw_expired_deadline: Arc<AtomicUsize>,
}

struct ManyHitsAsyncRetriever;

impl AsyncAnswerSynthesizer for UsageSynthesizer {
    fn synthesize<'a>(
        &'a self,
        _context: SynthesisContext,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<SynthesisOutput>> {
        Box::pin(ready(Ok(SynthesisOutput::with_usage(
            "answer",
            ResourceCharge::new(2, 3, 4),
        ))))
    }
}

impl AsyncRetriever for CancellingAsyncRetriever {
    fn search<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        self.token.cancel();
        Box::pin(ready(Ok(vec![async_hit("cancelled", 1.0, "rust")])))
    }
}

impl AsyncRetriever for FailingAsyncRetriever {
    fn search<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(ready(Err(aginix::AginixError::Component(
            "backend unavailable".into(),
        ))))
    }
}

impl AsyncRetriever for SlowAsyncRetriever {
    fn search<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(async {
            std::thread::sleep(std::time::Duration::from_millis(5));
            Ok(vec![async_hit("slow", 1.0, "rust")])
        })
    }
}

impl AsyncRetriever for MixedFailureRetriever {
    fn search<'a>(
        &'a self,
        request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        if request.query == "bad" {
            Box::pin(ready(Err(aginix::AginixError::Component(
                "backend unavailable".into(),
            ))))
        } else {
            Box::pin(ready(Ok(vec![async_hit("good", 1.0, "rust")])))
        }
    }
}

impl AsyncRetriever for TerminalFailureRetriever {
    fn search<'a>(
        &'a self,
        request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        let result = match request.query.as_str() {
            "component" => Err(aginix::AginixError::Component("backend unavailable".into())),
            "timeout" => Err(aginix::AginixError::Timeout),
            "cancelled" => Err(aginix::AginixError::Cancelled),
            "budget" => Err(aginix::AginixError::BudgetExceeded),
            _ => Ok(Vec::new()),
        };
        Box::pin(ready(result))
    }
}

impl AsyncReranker for RecordingAsyncReranker {
    fn rerank<'a>(
        &'a self,
        _request: &'a SearchRequest,
        mut candidates: Vec<SearchHit>,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        candidates.sort_by(|left, right| right.score.total_cmp(&left.score));
        Box::pin(ready(Ok(candidates)))
    }
}

impl AsyncReranker for ContextAwareAsyncReranker {
    fn rerank<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _candidates: Vec<SearchHit>,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(ready(Err(aginix::AginixError::Component(
            "legacy reranker entry point was used".into(),
        ))))
    }

    fn rerank_with_context<'a>(
        &'a self,
        _request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        if context.is_expired() {
            self.saw_expired_deadline.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(ready(Ok(candidates)))
    }
}

impl AsyncAnswerSynthesizer for RecordingAsyncSynthesizer {
    fn synthesize<'a>(
        &'a self,
        _context: SynthesisContext,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<SynthesisOutput>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(ready(Ok(SynthesisOutput::without_usage("answer"))))
    }
}

fn async_hit(id: &str, score: f32, content: &str) -> SearchHit {
    SearchHit {
        document: Document::new(id, id, content),
        score,
        matched_query: "rust".into(),
        provenance: HitProvenance {
            backend: "async-test".into(),
            index_version: None,
            matched_queries: vec!["rust".into()],
        },
    }
}

struct CountingAsyncPlanner {
    calls: Arc<AtomicUsize>,
}

impl AsyncQueryPlanner for CountingAsyncPlanner {
    fn plan<'a>(
        &'a self,
        request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(ready(Ok(vec![QueryPlan {
            query: request.query.clone(),
            step: 0,
        }])))
    }
}

impl AsyncQueryPlanner for ThreePlanPlanner {
    fn plan<'a>(
        &'a self,
        request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(ready(Ok((0..3)
            .map(|step| QueryPlan {
                query: request.query.clone(),
                step,
            })
            .collect())))
    }
}

impl AsyncQueryPlanner for MixedFailurePlanner {
    fn plan<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(ready(Ok(vec![
            QueryPlan {
                query: "good".into(),
                step: 0,
            },
            QueryPlan {
                query: "bad".into(),
                step: 1,
            },
        ])))
    }
}

impl AsyncQueryPlanner for MixedTerminalPlanner {
    fn plan<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(ready(Ok(vec![
            QueryPlan {
                query: "component".into(),
                step: 0,
            },
            QueryPlan {
                query: "timeout".into(),
                step: 1,
            },
            QueryPlan {
                query: "cancelled".into(),
                step: 2,
            },
        ])))
    }
}

impl AsyncQueryPlanner for TimeoutTerminalPlanner {
    fn plan<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(ready(Ok(vec![
            QueryPlan {
                query: "component".into(),
                step: 0,
            },
            QueryPlan {
                query: "timeout".into(),
                step: 1,
            },
        ])))
    }
}

impl AsyncQueryPlanner for BudgetTerminalPlanner {
    fn plan<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(ready(Ok(vec![
            QueryPlan {
                query: "component".into(),
                step: 0,
            },
            QueryPlan {
                query: "budget".into(),
                step: 1,
            },
        ])))
    }
}

impl AsyncQueryPlanner for CancelledAsyncPlanner {
    fn plan<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(ready(Err(aginix::AginixError::Cancelled)))
    }
}

impl AsyncQueryPlanner for ImmediatePorts {
    fn plan<'a>(
        &'a self,
        request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
        Box::pin(ready(Ok(vec![QueryPlan {
            query: request.query.clone(),
            step: 0,
        }])))
    }
}

impl AsyncRetriever for ImmediatePorts {
    fn search<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(ready(Ok(vec![SearchHit {
            document: Document::new("doc", "Rust", "rust"),
            score: 1.0,
            matched_query: "rust".into(),
            provenance: HitProvenance {
                backend: "async-test".into(),
                index_version: None,
                matched_queries: vec!["rust".into()],
            },
        }])))
    }
}

impl AsyncRetriever for ManyHitsAsyncRetriever {
    fn search<'a>(
        &'a self,
        _request: &'a SearchRequest,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(ready(Ok(vec![
            async_hit("one", 1.0, "rust"),
            async_hit("two", 0.9, "rust"),
        ])))
    }
}

impl AsyncReranker for ImmediatePorts {
    fn rerank<'a>(
        &'a self,
        _request: &'a SearchRequest,
        candidates: Vec<SearchHit>,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        Box::pin(ready(Ok(candidates)))
    }
}

impl AsyncAnswerSynthesizer for ImmediatePorts {
    fn synthesize<'a>(
        &'a self,
        _context: SynthesisContext,
        _token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<SynthesisOutput>> {
        Box::pin(ready(Ok(SynthesisOutput::without_usage("answer"))))
    }
}

#[test]
fn async_ports_are_executor_agnostic_and_share_cancellation_contract() {
    let ports = ImmediatePorts;
    let request = SearchRequest::new("rust");
    let token = CancellationToken::new();

    let _plan = AsyncQueryPlanner::plan(&ports, &request, &token);
    let _hits = AsyncRetriever::search(&ports, &request, &token);
    let _ranked = AsyncReranker::rerank(&ports, &request, Vec::new(), &token);
    let _answer = AsyncAnswerSynthesizer::synthesize(
        &ports,
        SynthesisContext {
            query: "rust".into(),
            content: "context".into(),
            citations: Vec::new(),
            tenant_id: None,
        },
        &token,
    );
}

#[derive(Debug)]
struct NoopWake;

impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
}

#[derive(Debug, Default)]
struct TestExecutor;

impl AsyncBatchExecutor for TestExecutor {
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

impl AsyncExecutor for TestExecutor {
    fn block_on<'a, T>(&self, mut future: BoxFuture<'a, T>) -> T {
        let waker = Waker::from(Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(value) => return value,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }
}

#[derive(Debug, Default)]
struct AbortingExecutor;

#[derive(Debug, Default)]
struct DetachingExecutor;

impl AsyncBatchExecutor for AbortingExecutor {
    fn join_all<'a, T>(&self, _futures: Vec<BoxFuture<'a, T>>) -> BoxFuture<'a, Vec<T>>
    where
        T: Send + 'a,
    {
        Box::pin(ready(Vec::new()))
    }

    fn join_until<'a, T>(
        &'a self,
        futures: Vec<BoxFuture<'a, T>>,
        _cancellation: &'a CancellationToken,
        _deadline: Option<std::time::Instant>,
    ) -> BoxFuture<'a, BatchOutcome<T>>
    where
        T: Send + 'a,
    {
        let pending = futures.len();
        drop(futures);
        Box::pin(ready(BatchOutcome::timed_out(pending)))
    }
}

impl AsyncExecutor for AbortingExecutor {
    fn block_on<'a, T>(&self, mut future: BoxFuture<'a, T>) -> T {
        let waker = Waker::from(Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(value) => return value,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }
}

impl AsyncBatchExecutor for DetachingExecutor {
    fn join_all<'a, T>(&self, _futures: Vec<BoxFuture<'a, T>>) -> BoxFuture<'a, Vec<T>>
    where
        T: Send + 'a,
    {
        Box::pin(ready(Vec::new()))
    }

    fn join_until<'a, T>(
        &'a self,
        futures: Vec<BoxFuture<'a, T>>,
        _cancellation: &'a CancellationToken,
        _deadline: Option<std::time::Instant>,
    ) -> BoxFuture<'a, BatchOutcome<T>>
    where
        T: Send + 'a,
    {
        let pending = futures.len();
        drop(futures);
        Box::pin(ready(BatchOutcome::detached(Vec::new(), pending)))
    }
}

impl AsyncExecutor for DetachingExecutor {
    fn block_on<'a, T>(&self, mut future: BoxFuture<'a, T>) -> T {
        let waker = Waker::from(Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(value) => return value,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct RecordingExecutor {
    batch_sizes: Arc<Mutex<Vec<usize>>>,
}

impl AsyncBatchExecutor for RecordingExecutor {
    fn join_all<'a, T>(&self, futures: Vec<BoxFuture<'a, T>>) -> BoxFuture<'a, Vec<T>>
    where
        T: Send + 'a,
    {
        self.batch_sizes.lock().unwrap().push(futures.len());
        Box::pin(async move {
            let mut values = Vec::with_capacity(futures.len());
            for future in futures {
                values.push(future.await);
            }
            values
        })
    }
}

impl AsyncExecutor for RecordingExecutor {
    fn block_on<'a, T>(&self, mut future: BoxFuture<'a, T>) -> T {
        let waker = Waker::from(Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(value) => return value,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }
}

#[test]
fn async_runtime_executes_serial_pipeline_with_injected_executor() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts);
    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Completed);
    assert_eq!(response.stop_reason, StopReason::PlanExhausted);
    assert_eq!(response.hits.len(), 1);
}

#[test]
fn async_runtime_updates_existing_candidate_at_capacity() {
    struct DuplicatePlanner;
    struct DuplicateRetriever;

    impl AsyncQueryPlanner for DuplicatePlanner {
        fn plan<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
            Box::pin(ready(Ok(vec![
                QueryPlan {
                    query: "first".into(),
                    step: 0,
                },
                QueryPlan {
                    query: "second".into(),
                    step: 1,
                },
            ])))
        }
    }

    impl AsyncRetriever for DuplicateRetriever {
        fn search<'a>(
            &'a self,
            request: &'a SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
            let mut hit = async_hit(
                "same",
                if request.query == "second" { 2.0 } else { 1.0 },
                "rust",
            );
            hit.matched_query = request.query.clone();
            hit.provenance.matched_queries = vec![request.query.clone()];
            Box::pin(ready(Ok(vec![hit])))
        }
    }

    let runtime = AsyncAgentRuntime::new(DuplicatePlanner, DuplicateRetriever, ImmediatePorts)
        .with_budget(aginix::Budget {
            max_candidates: 1,
            ..aginix::Budget::default()
        })
        .unwrap();
    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.hits.len(), 1);
    assert_eq!(response.hits[0].score, 2.0);
    assert_eq!(
        response.hits[0].provenance.matched_queries,
        ["first", "second"]
    );
}

#[test]
fn async_runtime_releases_lease_after_executor_confirms_cleanup() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .unwrap();
    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &AbortingExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert_eq!(response.resource_usage.unwrap().active_concurrency, 0);
}

#[test]
fn async_runtime_preserves_pending_lease_for_detached_cleanup() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .unwrap();
    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &DetachingExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(
        response.stop_reason,
        StopReason::CleanupPending { pending: 1 }
    );
    assert_eq!(response.resource_usage.unwrap().active_concurrency, 1);
}

#[test]
fn async_admission_limits_bound_plans_and_retrieval_hits() {
    let planner_runtime = AsyncAgentRuntime::new(ThreePlanPlanner, ImmediatePorts, ImmediatePorts)
        .with_admission_policy(AdmissionPolicy {
            max_plan_items: 2,
            ..AdmissionPolicy::default()
        })
        .unwrap();
    let response = planner_runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();
    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));

    let retriever_runtime =
        AsyncAgentRuntime::new(ImmediatePorts, ManyHitsAsyncRetriever, ImmediatePorts)
            .with_admission_policy(AdmissionPolicy {
                max_candidate_items: 1,
                ..AdmissionPolicy::default()
            })
            .unwrap();
    let response = retriever_runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();
    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
}

#[test]
fn async_runtime_rejects_an_oversized_planned_query_before_retrieval() {
    struct OversizedPlanner;
    struct RecordingRetriever(Arc<AtomicUsize>);

    impl AsyncQueryPlanner for OversizedPlanner {
        fn plan<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Vec<QueryPlan>>> {
            Box::pin(ready(Ok(vec![QueryPlan {
                query: "too-long".into(),
                step: 0,
            }])))
        }
    }

    impl AsyncRetriever for RecordingRetriever {
        fn search<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(ready(Ok(Vec::new())))
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = AsyncAgentRuntime::new(
        OversizedPlanner,
        RecordingRetriever(calls.clone()),
        ImmediatePorts,
    )
    .with_admission_policy(AdmissionPolicy {
        max_query_bytes: 4,
        ..AdmissionPolicy::default()
    })
    .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
    assert_eq!(response.iterations, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(response.trace.events.iter().any(|event| matches!(
        event,
        TraceEvent::Failed { component, reason }
            if component == "admission" && reason == "budget_exceeded"
    )));
}

#[test]
fn async_runtime_rejects_pre_cancelled_request_before_planning() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts);
    let token = CancellationToken::new();
    token.cancel();

    let response = runtime
        .search_with_executor(SearchRequest::new("rust"), token, &TestExecutor)
        .unwrap();

    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(response.stop_reason, StopReason::Cancelled);
    assert!(response.hits.is_empty());
}

#[test]
fn async_runtime_batches_retrieval_by_configured_concurrency() {
    let batch_sizes = Arc::new(Mutex::new(Vec::new()));
    let executor = RecordingExecutor {
        batch_sizes: batch_sizes.clone(),
    };
    let runtime = AsyncAgentRuntime::new(ThreePlanPlanner, ImmediatePorts, ImmediatePorts)
        .with_config(aginix::RuntimeConfig {
            max_iterations: 4,
            target_hits: 10,
        })
        .unwrap()
        .with_budget(aginix::Budget {
            max_iterations: 4,
            max_tasks: 16,
            max_candidates: 100,
        })
        .unwrap()
        .with_max_concurrency(2)
        .unwrap();

    let mut request = SearchRequest::new("rust");
    request.budget = aginix::Budget {
        max_iterations: 4,
        max_tasks: 16,
        max_candidates: 100,
    };
    let response = runtime
        .search_with_executor(request, CancellationToken::new(), &executor)
        .unwrap();

    assert_eq!(response.status, SearchStatus::Completed);
    assert_eq!(*batch_sizes.lock().unwrap(), vec![2, 1]);
}

#[test]
fn async_runtime_timeout_is_checked_before_planning() {
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = AsyncAgentRuntime::new(
        CountingAsyncPlanner {
            calls: calls.clone(),
        },
        ImmediatePorts,
        ImmediatePorts,
    )
    .with_timeout(std::time::Duration::ZERO)
    .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn async_runtime_reranks_partial_results_after_cancellation() {
    let token = CancellationToken::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = AsyncAgentRuntime::new(
        ImmediatePorts,
        CancellingAsyncRetriever {
            token: token.clone(),
        },
        RecordingAsyncReranker {
            calls: calls.clone(),
        },
    );

    let response = runtime
        .search_with_executor(SearchRequest::new("rust"), token, &TestExecutor)
        .unwrap();

    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(response.hits.len(), 1);
}

#[test]
fn async_runtime_timeout_skips_synthesis_after_retrieval() {
    let rerank_calls = Arc::new(AtomicUsize::new(0));
    let synthesis_calls = Arc::new(AtomicUsize::new(0));
    let runtime = AsyncAgentRuntime::new(
        ImmediatePorts,
        SlowAsyncRetriever,
        RecordingAsyncReranker {
            calls: rerank_calls.clone(),
        },
    )
    .with_timeout(std::time::Duration::from_millis(1))
    .unwrap()
    .with_synthesizer(RecordingAsyncSynthesizer {
        calls: synthesis_calls.clone(),
    })
    .with_synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 128,
        require_grounding: false,
        min_citations: 1,
    });

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert_eq!(rerank_calls.load(Ordering::SeqCst), 1);
    assert_eq!(synthesis_calls.load(Ordering::SeqCst), 0);
    assert!(response.answer.is_none());
    assert!(!response
        .trace
        .events
        .iter()
        .any(|event| matches!(event, TraceEvent::Converged { .. })));
}

#[test]
fn async_runtime_reranks_successes_after_partial_batch_failure() {
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = AsyncAgentRuntime::new(
        MixedFailurePlanner,
        MixedFailureRetriever,
        RecordingAsyncReranker {
            calls: calls.clone(),
        },
    )
    .with_max_concurrency(2)
    .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Failed);
    assert_eq!(response.stop_reason, StopReason::Failed);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(response.hits.len(), 1);
    assert!(response
        .trace
        .events
        .iter()
        .any(|event| matches!(event, TraceEvent::Ranked { hit_count: 1 })));
}

#[test]
fn async_runtime_aggregates_cancelled_batch_error_above_timeout_and_failure() {
    let runtime = AsyncAgentRuntime::new(
        MixedTerminalPlanner,
        TerminalFailureRetriever,
        ImmediatePorts,
    )
    .with_max_concurrency(3)
    .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(response.stop_reason, StopReason::Cancelled);
    assert!(response.error.is_none());
}

#[test]
fn async_runtime_aggregates_timeout_batch_error_above_failure() {
    let runtime = AsyncAgentRuntime::new(
        TimeoutTerminalPlanner,
        TerminalFailureRetriever,
        ImmediatePorts,
    )
    .with_max_concurrency(2)
    .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert!(response.error.is_none());
}

#[test]
fn async_runtime_aggregates_budget_batch_error_above_failure() {
    let runtime = AsyncAgentRuntime::new(
        BudgetTerminalPlanner,
        TerminalFailureRetriever,
        ImmediatePorts,
    )
    .with_max_concurrency(2)
    .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
    assert!(response.error.is_none());
}

#[test]
fn async_runtime_maps_cancelled_planner_error_to_cancelled_response() {
    let runtime = AsyncAgentRuntime::new(CancelledAsyncPlanner, ImmediatePorts, ImmediatePorts);

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(response.stop_reason, StopReason::Cancelled);
    assert!(response.error.is_none());
}

#[test]
fn async_runtime_passes_expired_deadline_to_final_reranker() {
    let saw_expired_deadline = Arc::new(AtomicUsize::new(0));
    let runtime = AsyncAgentRuntime::new(
        ImmediatePorts,
        SlowAsyncRetriever,
        ContextAwareAsyncReranker {
            saw_expired_deadline: saw_expired_deadline.clone(),
        },
    )
    .with_timeout(std::time::Duration::from_millis(1))
    .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert_eq!(saw_expired_deadline.load(Ordering::SeqCst), 1);
}

#[test]
fn async_runtime_preserves_resource_usage_on_retriever_failure() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, FailingAsyncRetriever, ImmediatePorts)
        .with_resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    let usage = response.resource_usage.unwrap();
    assert_eq!(usage.active_concurrency, 0);
    assert!(usage.cost_units > 0);
}

#[test]
fn async_runtime_prioritizes_timeout_over_resource_exhaustion() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, SlowAsyncRetriever, ImmediatePorts)
        .with_timeout(std::time::Duration::from_millis(1))
        .unwrap()
        .with_resource_budget(ResourceBudget::new(10, 100, 0, 1))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
}

#[test]
fn async_runtime_exposes_resource_usage() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    let usage = response.resource_usage.unwrap();
    assert!(usage.input_tokens > 0);
    assert!(usage.output_tokens > 0);
    assert_eq!(usage.active_concurrency, 0);
}

#[test]
fn async_runtime_records_retrieval_output_even_when_it_exceeds_budget() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_resource_budget(ResourceBudget::new(10, 100, 0, 1))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();
    let usage = response.resource_usage.unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
    assert!(response.hits.is_empty());
    assert_eq!(usage.output_tokens, 1);
    assert_eq!(usage.active_concurrency, 0);
}

#[test]
fn async_runtime_accounts_for_all_completed_batch_outputs_after_overrun() {
    let runtime = AsyncAgentRuntime::new(ThreePlanPlanner, ImmediatePorts, ImmediatePorts)
        .with_max_concurrency(2)
        .unwrap()
        .with_resource_budget(ResourceBudget::new(10, 100, 1, 2))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();
    let usage = response.resource_usage.unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
    assert_eq!(response.hits.len(), 1);
    assert_eq!(usage.output_tokens, 2);
    assert_eq!(usage.active_concurrency, 0);
}

#[test]
fn async_runtime_rejects_zero_resource_concurrency() {
    let result = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_resource_budget(ResourceBudget::new(10, 100, 100, 0));

    assert!(matches!(
        result,
        Err(aginix::AginixError::InvalidRequest(_))
    ));
}

#[test]
fn async_runtime_charges_provider_synthesis_usage() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_synthesizer(UsageSynthesizer)
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 128,
            require_grounding: false,
            min_citations: 1,
        })
        .with_resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.answer.as_deref(), Some("answer"));
    let usage = response.resource_usage.unwrap();
    assert_eq!(usage.cost_units, 3);
    assert_eq!(usage.input_tokens, 4);
    assert_eq!(usage.output_tokens, 5);
}

#[test]
fn async_runtime_accounts_for_provider_usage_when_grounding_rejects_answer() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_synthesizer(UsageSynthesizer)
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 128,
            require_grounding: true,
            min_citations: 1,
        })
        .with_resource_budget(ResourceBudget::new(10, 100, 100, 1))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();
    let usage = response.resource_usage.unwrap();

    assert!(response.answer.is_none());
    assert_eq!(response.grounding, aginix::GroundingStatus::LowCoverage);
    assert_eq!(usage.cost_units, 3);
    assert_eq!(usage.input_tokens, 4);
    assert_eq!(usage.output_tokens, 5);
    assert_eq!(usage.active_concurrency, 0);
}

#[test]
fn async_response_bound_drops_grounding_when_answer_does_not_fit() {
    struct GroundedAsyncSynthesizer;

    impl AsyncAnswerSynthesizer for GroundedAsyncSynthesizer {
        fn synthesize<'a>(
            &'a self,
            context: SynthesisContext,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<SynthesisOutput>> {
            Box::pin(ready(Ok(SynthesisOutput::grounded(
                "oversized answer",
                context.citations,
                None,
            ))))
        }
    }

    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_synthesizer(GroundedAsyncSynthesizer)
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 128,
            require_grounding: true,
            min_citations: 1,
        })
        .with_admission_policy(AdmissionPolicy {
            max_response_bytes: 11,
            ..AdmissionPolicy::default()
        })
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
    assert_eq!(response.hits.len(), 1);
    assert!(response.answer.is_none());
    assert!(response.citations.is_empty());
    assert_eq!(response.grounding, aginix::GroundingStatus::NoEvidence);
}

#[test]
fn async_runtime_degrades_answer_when_provider_usage_exceeds_budget() {
    let runtime = AsyncAgentRuntime::new(ImmediatePorts, ImmediatePorts, ImmediatePorts)
        .with_synthesizer(UsageSynthesizer)
        .with_synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 128,
            require_grounding: false,
            min_citations: 1,
        })
        .with_resource_budget(ResourceBudget::new(2, 100, 100, 1))
        .unwrap();

    let response = runtime
        .search_with_executor(
            SearchRequest::new("rust"),
            CancellationToken::new(),
            &TestExecutor,
        )
        .unwrap();

    assert!(response.answer.is_none());
    assert_eq!(response.hits.len(), 1);
    assert!(response.trace.events.iter().any(|event| matches!(
        event,
        TraceEvent::SynthesisFailed { reason } if reason == "budget_exceeded"
    )));
    assert_eq!(response.resource_usage.unwrap().cost_units, 3);
}

#[tokio::test]
async fn tokio_executor_aborts_slow_retrieval_at_deadline_and_on_cancel() {
    use std::time::{Duration, Instant};

    use aginix::{DefaultQueryPlanner, DefaultReranker, TokioAsyncExecutor};

    struct SleepingRetriever;

    impl AsyncRetriever for SleepingRetriever {
        fn search<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(Vec::new())
            })
        }
    }

    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, SleepingRetriever, DefaultReranker)
        .with_resource_budget(ResourceBudget::new(100, 1024, 1024, 1))
        .expect("resource budget");

    // 1. Deadline hard abort
    let started = Instant::now();
    let request =
        SearchRequest::new("slow query").with_deadline(Instant::now() + Duration::from_millis(80));
    let response = runtime
        .search_with_batch_executor(request, CancellationToken::new(), TokioAsyncExecutor)
        .await
        .expect("runtime returns structured timeout response");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert_eq!(
        response.resource_usage.map(|u| u.active_concurrency),
        Some(0)
    );

    // 2. CancellationToken instant async wakeup abort
    let token = CancellationToken::new();
    let cancel_handle = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        cancel_handle.cancel();
    });
    let started_cancel = Instant::now();
    let response = runtime
        .search_with_batch_executor(
            SearchRequest::new("cancel query")
                .with_deadline(Instant::now() + Duration::from_secs(5)),
            token,
            TokioAsyncExecutor,
        )
        .await
        .expect("runtime returns structured cancelled response");
    assert!(started_cancel.elapsed() < Duration::from_secs(1));
    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(response.stop_reason, StopReason::Cancelled);
    assert_eq!(
        response.resource_usage.map(|u| u.active_concurrency),
        Some(0)
    );
}
