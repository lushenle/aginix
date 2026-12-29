#![allow(missing_docs)]

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use aginix::{
    AdmissionPolicy, AgentRuntime, AgentRuntimeBuilder, AginixError, AnswerSynthesizer, Budget,
    Document, ExecutionContext, MemoryRetrieverBuilder, PolicyContext, QueryPlan, QueryPlanner,
    Reranker, ResourceBudget, Retriever, SearchHit, SearchRequest, SearchStatus, StopReason,
    SynthesisConfig, SynthesisContext, TraceEvent,
};

struct TestRetriever {
    starts: Arc<AtomicUsize>,
    token: aginix::CancellationToken,
}

impl TestRetriever {
    fn cancels_after_first_call(
        starts: Arc<AtomicUsize>,
        token: aginix::CancellationToken,
    ) -> Self {
        Self { starts, token }
    }
}

impl Retriever for TestRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        if self.starts.fetch_add(1, Ordering::SeqCst) == 0 {
            self.token.cancel();
        }
        Ok(Vec::new())
    }
}

struct FailingRetriever;

impl Retriever for FailingRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        Err(AginixError::Component("backend unavailable".into()))
    }
}

struct RequestContractRetriever;

impl Retriever for RequestContractRetriever {
    fn search(&self, request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        assert!(request.context.has_permission("search:read"));
        assert_eq!(request.budget.max_tasks, 1);
        Ok(Vec::new())
    }
}

struct CountingPlanner {
    calls: Arc<AtomicUsize>,
}

struct CancellingRetriever {
    token: aginix::CancellationToken,
}

struct SlowRetriever;

struct CountingReranker {
    calls: Arc<AtomicUsize>,
}

struct CountingSynthesizer {
    calls: Arc<AtomicUsize>,
}

struct CancelledRetriever;

struct ContextAwareReranker {
    saw_expired_deadline: Arc<AtomicUsize>,
}

struct OverLimitPlanner;

struct OverLimitRetriever {
    hit: SearchHit,
}

fn sync_hit(id: &str, score: f32, content: &str) -> SearchHit {
    SearchHit {
        document: Document::new(id, id, content),
        score,
        matched_query: "rust".into(),
        provenance: aginix::HitProvenance {
            backend: "sync-test".into(),
            index_version: None,
            matched_queries: vec!["rust".into()],
        },
    }
}
struct TokenAwarePlanner;

impl QueryPlanner for TokenAwarePlanner {
    fn plan(&self, _request: &SearchRequest) -> aginix::Result<Vec<QueryPlan>> {
        Err(AginixError::Component(
            "legacy planner entry point was used".into(),
        ))
    }

    fn plan_with_token(
        &self,
        request: &SearchRequest,
        token: &aginix::CancellationToken,
    ) -> aginix::Result<Vec<QueryPlan>> {
        assert!(!token.is_cancelled());
        Ok(vec![QueryPlan {
            query: request.query.clone(),
            step: 0,
        }])
    }
}

impl QueryPlanner for OverLimitPlanner {
    fn plan(&self, request: &SearchRequest) -> aginix::Result<Vec<QueryPlan>> {
        Ok(vec![
            QueryPlan {
                query: request.query.clone(),
                step: 0,
            },
            QueryPlan {
                query: request.query.clone(),
                step: 1,
            },
        ])
    }
}

impl Retriever for OverLimitRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        Ok(vec![self.hit.clone(), self.hit.clone()])
    }

    fn search_with_limit(
        &self,
        _request: &SearchRequest,
        _context: &ExecutionContext,
        _max_items: usize,
    ) -> aginix::Result<Vec<SearchHit>> {
        Ok(vec![self.hit.clone(), self.hit.clone()])
    }
}

struct TokenAwareReranker;

impl Reranker for TokenAwareReranker {
    fn rerank(
        &self,
        _request: &SearchRequest,
        _candidates: Vec<SearchHit>,
    ) -> aginix::Result<Vec<SearchHit>> {
        Err(AginixError::Component(
            "legacy reranker entry point was used".into(),
        ))
    }

    fn rerank_with_token(
        &self,
        _request: &SearchRequest,
        candidates: Vec<SearchHit>,
        token: &aginix::CancellationToken,
    ) -> aginix::Result<Vec<SearchHit>> {
        assert!(!token.is_cancelled());
        Ok(candidates)
    }
}

struct TokenAwareRetriever;

impl Retriever for TokenAwareRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        Err(AginixError::Component(
            "legacy retriever entry point was used".into(),
        ))
    }

    fn search_with_token(
        &self,
        _request: &SearchRequest,
        token: &aginix::CancellationToken,
    ) -> aginix::Result<Vec<SearchHit>> {
        assert!(!token.is_cancelled());
        Ok(Vec::new())
    }
}

impl QueryPlanner for CountingPlanner {
    fn plan(&self, request: &SearchRequest) -> aginix::Result<Vec<QueryPlan>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![QueryPlan {
            query: request.query.clone(),
            step: 0,
        }])
    }
}

impl Retriever for CancellingRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        self.token.cancel();
        Ok(vec![sync_hit("cancelled", 1.0, "rust")])
    }
}

impl Retriever for SlowRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        std::thread::sleep(std::time::Duration::from_millis(5));
        Ok(vec![sync_hit("slow", 1.0, "rust")])
    }
}

impl Retriever for CancelledRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        Err(AginixError::Cancelled)
    }
}

impl Reranker for CountingReranker {
    fn rerank(
        &self,
        _request: &SearchRequest,
        mut candidates: Vec<SearchHit>,
    ) -> aginix::Result<Vec<SearchHit>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        candidates.sort_by(|left, right| right.score.total_cmp(&left.score));
        Ok(candidates)
    }
}

impl Reranker for ContextAwareReranker {
    fn rerank(
        &self,
        _request: &SearchRequest,
        _candidates: Vec<SearchHit>,
    ) -> aginix::Result<Vec<SearchHit>> {
        Err(AginixError::Component(
            "legacy reranker entry point was used".into(),
        ))
    }

    fn rerank_with_context(
        &self,
        _request: &SearchRequest,
        candidates: Vec<SearchHit>,
        context: &ExecutionContext,
    ) -> aginix::Result<Vec<SearchHit>> {
        if context.is_expired() {
            self.saw_expired_deadline.fetch_add(1, Ordering::SeqCst);
        }
        Ok(candidates)
    }
}

impl AnswerSynthesizer for CountingSynthesizer {
    fn synthesize(&self, _context: SynthesisContext) -> aginix::Result<String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok("answer".into())
    }
}

#[test]
fn runtime_stops_when_iteration_budget_is_exhausted() {
    let runtime = AgentRuntimeBuilder::new(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "rust retrieval"))
            .build(),
    )
    .budget(Budget {
        max_iterations: 1,
        max_tasks: 4,
        max_candidates: 10,
    })
    .build()
    .unwrap();
    let response = runtime
        .search(SearchRequest::new("rust and retrieval"))
        .unwrap();
    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
}

#[test]
fn runtime_rejects_a_plan_that_exceeds_admission_limit() {
    let runtime = AgentRuntimeBuilder::new(MemoryRetrieverBuilder::new().build())
        .planner(OverLimitPlanner)
        .admission_policy(AdmissionPolicy {
            max_plan_items: 1,
            ..AdmissionPolicy::default()
        })
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
}

#[test]
fn runtime_rejects_an_oversized_planned_query_before_retrieval() {
    struct OversizedPlanner;
    struct RecordingRetriever(Arc<AtomicUsize>);

    impl QueryPlanner for OversizedPlanner {
        fn plan(&self, _request: &SearchRequest) -> aginix::Result<Vec<QueryPlan>> {
            Ok(vec![QueryPlan {
                query: "too-long".into(),
                step: 0,
            }])
        }
    }

    impl Retriever for RecordingRetriever {
        fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = AgentRuntimeBuilder::new(RecordingRetriever(calls.clone()))
        .planner(OversizedPlanner)
        .admission_policy(AdmissionPolicy {
            max_query_bytes: 4,
            ..AdmissionPolicy::default()
        })
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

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
fn runtime_rejects_oversized_query_and_candidates() {
    let query_runtime = AgentRuntimeBuilder::new(MemoryRetrieverBuilder::new().build())
        .admission_policy(AdmissionPolicy {
            max_query_bytes: 3,
            ..AdmissionPolicy::default()
        })
        .build()
        .unwrap();
    assert!(matches!(
        query_runtime.search(SearchRequest::new("long")),
        Err(AginixError::InvalidRequest(_))
    ));

    let candidate_runtime = AgentRuntimeBuilder::new(OverLimitRetriever {
        hit: sync_hit("doc", 1.0, "rust"),
    })
    .admission_policy(AdmissionPolicy {
        max_candidate_items: 1,
        ..AdmissionPolicy::default()
    })
    .build()
    .unwrap();
    let response = candidate_runtime
        .search(SearchRequest::new("rust"))
        .unwrap();
    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
}

#[test]
fn runtime_rejects_oversized_documents_and_invalid_admission_configuration() {
    let runtime = AgentRuntimeBuilder::new(OverLimitRetriever {
        hit: sync_hit("doc", 1.0, "oversized document"),
    })
    .admission_policy(AdmissionPolicy {
        max_document_bytes: 8,
        ..AdmissionPolicy::default()
    })
    .build()
    .unwrap();
    let response = runtime.search(SearchRequest::new("rust")).unwrap();
    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));

    let result = AgentRuntimeBuilder::new(MemoryRetrieverBuilder::new().build())
        .admission_policy(AdmissionPolicy {
            max_context_bytes: 0,
            ..AdmissionPolicy::default()
        })
        .build();
    assert!(matches!(result, Err(AginixError::InvalidRequest(_))));
}

#[test]
fn cancellation_prevents_the_next_task_from_starting() {
    let starts = Arc::new(AtomicUsize::new(0));
    let token = aginix::CancellationToken::new();
    let retriever = TestRetriever::cancels_after_first_call(starts.clone(), token.clone());
    let runtime = AgentRuntimeBuilder::new(retriever).build().unwrap();
    let response = runtime
        .search_with_token(SearchRequest::new("rust and agent"), token)
        .unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    assert_eq!(response.status, SearchStatus::Cancelled);
}

#[test]
fn runtime_reranks_partial_results_after_cancellation() {
    let token = aginix::CancellationToken::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = AgentRuntime::builder(CancellingRetriever {
        token: token.clone(),
    })
    .reranker(CountingReranker {
        calls: calls.clone(),
    })
    .build()
    .unwrap();

    let response = runtime
        .search_with_token(SearchRequest::new("rust"), token)
        .unwrap();

    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(response.hits.len(), 1);
}

#[test]
fn runtime_timeout_skips_synthesis_after_retrieval() {
    let rerank_calls = Arc::new(AtomicUsize::new(0));
    let synthesis_calls = Arc::new(AtomicUsize::new(0));
    let runtime = AgentRuntime::builder(SlowRetriever)
        .reranker(CountingReranker {
            calls: rerank_calls.clone(),
        })
        .synthesizer(CountingSynthesizer {
            calls: synthesis_calls.clone(),
        })
        .synthesis_config(SynthesisConfig {
            enabled: true,
            max_context_chars: 128,
            require_grounding: false,
            min_citations: 1,
        })
        .timeout(std::time::Duration::from_millis(1))
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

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
fn runtime_prioritizes_timeout_over_resource_exhaustion() {
    let runtime = AgentRuntime::builder(SlowRetriever)
        .timeout(std::time::Duration::from_millis(1))
        .resource_budget(ResourceBudget::new(10, 100, 0, 1))
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
}

#[test]
fn plan_exhaustion_is_a_completed_response() {
    let runtime = AgentRuntime::new(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "rust"))
            .build(),
    );

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Completed);
    assert_eq!(response.stop_reason, StopReason::PlanExhausted);
}

#[test]
fn component_failure_is_returned_as_failed_response() {
    let runtime = AgentRuntime::new(FailingRetriever);

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Failed);
    assert!(matches!(response.error, Some(AginixError::Component(_))));
}

#[test]
fn runtime_maps_cancelled_component_error_to_cancelled_response() {
    let runtime = AgentRuntime::new(CancelledRetriever);

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(response.stop_reason, StopReason::Cancelled);
    assert!(response.error.is_none());
}

#[test]
fn runtime_passes_expired_deadline_to_final_reranker() {
    let saw_expired_deadline = Arc::new(AtomicUsize::new(0));
    let runtime = AgentRuntime::builder(SlowRetriever)
        .reranker(ContextAwareReranker {
            saw_expired_deadline: saw_expired_deadline.clone(),
        })
        .timeout(std::time::Duration::from_millis(1))
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert_eq!(saw_expired_deadline.load(Ordering::SeqCst), 1);
}

#[test]
fn expired_deadline_is_partial_timeout_response() {
    let runtime = AgentRuntimeBuilder::new(MemoryRetrieverBuilder::new().build())
        .timeout(std::time::Duration::ZERO)
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
}

#[test]
fn runtime_preserves_request_context_and_applies_request_budget() {
    let runtime = AgentRuntime::new(RequestContractRetriever);
    let mut request = SearchRequest::new("rust");
    request.context = PolicyContext::for_local_permissions(vec!["search:read"]);
    request.budget = Budget {
        max_iterations: 1,
        max_tasks: 1,
        max_candidates: 1,
    };

    let response = runtime.search(request).unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
}

#[test]
fn pre_cancelled_request_does_not_invoke_planner() {
    let calls = Arc::new(AtomicUsize::new(0));
    let token = aginix::CancellationToken::new();
    token.cancel();
    let runtime = AgentRuntime::builder(MemoryRetrieverBuilder::new().build())
        .planner(CountingPlanner {
            calls: calls.clone(),
        })
        .build()
        .unwrap();

    let response = runtime
        .search_with_token(SearchRequest::new("rust"), token)
        .unwrap();

    assert_eq!(response.status, SearchStatus::Cancelled);
    assert_eq!(response.stop_reason, StopReason::Cancelled);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn expired_request_does_not_invoke_planner() {
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = AgentRuntime::builder(MemoryRetrieverBuilder::new().build())
        .planner(CountingPlanner {
            calls: calls.clone(),
        })
        .timeout(std::time::Duration::ZERO)
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn zero_resource_concurrency_is_rejected_at_build_time() {
    let result = AgentRuntime::builder(MemoryRetrieverBuilder::new().build())
        .resource_budget(ResourceBudget::new(10, 100, 100, 0))
        .build();

    assert!(matches!(result, Err(AginixError::InvalidRequest(_))));
}

#[test]
fn runtime_uses_cancellation_aware_retriever_entry_point() {
    let runtime = AgentRuntime::new(TokenAwareRetriever);

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Completed);
    assert_eq!(response.stop_reason, StopReason::PlanExhausted);
}

#[test]
fn runtime_uses_cancellation_aware_planner_entry_point() {
    let runtime = AgentRuntime::builder(MemoryRetrieverBuilder::new().build())
        .planner(TokenAwarePlanner)
        .build()
        .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Completed);
    assert_eq!(response.stop_reason, StopReason::PlanExhausted);
}

#[test]
fn runtime_uses_cancellation_aware_reranker_entry_point() {
    let runtime = AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "rust"))
            .build(),
    )
    .reranker(TokenAwareReranker)
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.status, SearchStatus::Completed);
    assert_eq!(response.hits.len(), 1);
}
