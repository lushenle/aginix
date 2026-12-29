#![allow(missing_docs)]

use aginix::{
    AdmissionPolicy, AginixError, AnswerSynthesizer, Document, GroundingStatus,
    MemoryRetrieverBuilder, SearchRequest, SearchStatus, StopReason, SynthesisConfig,
    SynthesisContext, SynthesisOutput, TraceEvent,
};

struct FailingSynthesizer;

struct TokenAwareSynthesizer;

impl AnswerSynthesizer for TokenAwareSynthesizer {
    fn synthesize(&self, _: SynthesisContext) -> aginix::Result<String> {
        Err(AginixError::Component(
            "legacy synthesizer entry point was used".into(),
        ))
    }

    fn synthesize_with_token(
        &self,
        _: SynthesisContext,
        token: &aginix::CancellationToken,
    ) -> aginix::Result<SynthesisOutput> {
        assert!(!token.is_cancelled());
        Ok(SynthesisOutput::without_usage("token-aware answer"))
    }
}

impl AnswerSynthesizer for FailingSynthesizer {
    fn synthesize(&self, _: SynthesisContext) -> aginix::Result<String> {
        Err(AginixError::Component(
            "model timeout with secret-token".into(),
        ))
    }
}

#[test]
fn synthesis_failure_keeps_search_hits_and_redacts_trace() {
    let runtime = aginix::AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "memory safety"))
            .build(),
    )
    .synthesizer(FailingSynthesizer)
    .synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 128,
        require_grounding: false,
        min_citations: 1,
    })
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.hits.len(), 1);
    assert!(response.answer.is_none());
    assert!(response.trace.events.iter().any(|event| matches!(
        event,
        TraceEvent::SynthesisFailed { reason } if reason == "component"
    )));
    let trace = format!("{:?}", response.trace);
    assert!(!trace.contains("secret-token"));
}

#[test]
fn runtime_uses_cancellation_aware_synthesizer_entry_point() {
    let runtime = aginix::AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "memory safety"))
            .build(),
    )
    .synthesizer(TokenAwareSynthesizer)
    .synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 128,
        require_grounding: false,
        min_citations: 1,
    })
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(response.answer.as_deref(), Some("token-aware answer"));
}

struct UngroundedSynthesizer;

impl AnswerSynthesizer for UngroundedSynthesizer {
    fn synthesize(&self, _context: SynthesisContext) -> aginix::Result<String> {
        Ok("unverified answer".into())
    }
}

#[test]
fn required_grounding_rejects_unverified_answer() {
    let runtime = aginix::AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "memory safety"))
            .build(),
    )
    .synthesizer(UngroundedSynthesizer)
    .synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 128,
        require_grounding: true,
        min_citations: 1,
    })
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert!(response.answer.is_none());
    assert_eq!(response.grounding, GroundingStatus::LowCoverage);
    assert!(response.trace.events.iter().any(|event| matches!(
        event,
        TraceEvent::SynthesisFailed { reason } if reason == "grounding_required"
    )));
}

struct GroundedSynthesizer;

impl AnswerSynthesizer for GroundedSynthesizer {
    fn synthesize(&self, _context: SynthesisContext) -> aginix::Result<String> {
        Ok("oversized answer".into())
    }

    fn synthesize_with_usage(&self, context: SynthesisContext) -> aginix::Result<SynthesisOutput> {
        Ok(SynthesisOutput::grounded(
            "oversized answer",
            context.citations,
            None,
        ))
    }
}

#[test]
fn response_bound_drops_grounding_when_answer_does_not_fit() {
    let runtime = aginix::AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "memory safety"))
            .build(),
    )
    .synthesizer(GroundedSynthesizer)
    .synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 128,
        require_grounding: true,
        min_citations: 1,
    })
    .admission_policy(AdmissionPolicy {
        max_response_bytes: 20,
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
    assert_eq!(response.hits.len(), 1);
    assert!(response.answer.is_none());
    assert!(response.citations.is_empty());
    assert_eq!(response.grounding, GroundingStatus::NoEvidence);
}

#[tokio::test]
async fn async_slow_model_timeout_degrades_gracefully_and_preserves_retrieved_hits() {
    use std::time::{Duration, Instant};

    struct SlowAsyncSynthesizer;

    impl aginix::AsyncAnswerSynthesizer for SlowAsyncSynthesizer {
        fn synthesize<'a>(
            &'a self,
            _context: SynthesisContext,
            _token: &'a aginix::CancellationToken,
        ) -> aginix::BoxFuture<'a, aginix::Result<SynthesisOutput>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(SynthesisOutput::without_usage("too late"))
            })
        }
    }

    let retriever = MemoryRetrieverBuilder::new()
        .document(Document::new("rust", "Rust", "safe systems language"))
        .build();
    let runtime = aginix::AsyncAgentRuntime::new(
        aginix::DefaultQueryPlanner,
        retriever,
        aginix::DefaultReranker,
    )
    .with_synthesizer(SlowAsyncSynthesizer)
    .with_synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 256,
        require_grounding: true,
        min_citations: 1,
    });

    let started = Instant::now();
    let request =
        SearchRequest::new("rust").with_deadline(Instant::now() + Duration::from_millis(80));
    let response = runtime
        .search_with_batch_executor(
            request,
            aginix::CancellationToken::new(),
            aginix::TokioAsyncExecutor,
        )
        .await
        .expect("timed-out synthesis must still return retrieved hits");

    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(response.hits.len(), 1);
    assert!(response.answer.is_none());
    assert_eq!(response.status, SearchStatus::Partial);
    assert_eq!(response.stop_reason, StopReason::Timeout);
}

#[tokio::test]
async fn answer_mode_false_skips_synthesizer_in_sync_and_async_runtimes() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct CountingSyncSynthesizer(Arc<AtomicUsize>);
    impl aginix::AnswerSynthesizer for CountingSyncSynthesizer {
        fn synthesize(&self, _context: SynthesisContext) -> aginix::Result<String> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Ok("should not run".into())
        }
    }

    struct CountingAsyncSynthesizer(Arc<AtomicUsize>);
    impl aginix::AsyncAnswerSynthesizer for CountingAsyncSynthesizer {
        fn synthesize<'a>(
            &'a self,
            _context: SynthesisContext,
            _token: &'a aginix::CancellationToken,
        ) -> aginix::BoxFuture<'a, aginix::Result<SynthesisOutput>> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Box::pin(async { Ok(SynthesisOutput::without_usage("should not run")) })
        }
    }

    let sync_calls = Arc::new(AtomicUsize::new(0));
    let sync_runtime = aginix::AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc-1", "Rust", "safe systems language"))
            .build(),
    )
    .synthesizer(CountingSyncSynthesizer(Arc::clone(&sync_calls)))
    .synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 256,
        require_grounding: false,
        min_citations: 1,
    })
    .build()
    .expect("sync runtime");

    let sync_resp = sync_runtime
        .search(SearchRequest::new("rust").with_answer_mode(false))
        .expect("sync search succeeds");
    assert_eq!(sync_calls.load(Ordering::Acquire), 0);
    assert!(sync_resp.answer.is_none());
    assert_eq!(sync_resp.grounding, GroundingStatus::NotRequested);
    assert_eq!(sync_resp.hits.len(), 1);

    let async_calls = Arc::new(AtomicUsize::new(0));
    let async_runtime = aginix::AsyncAgentRuntime::new(
        aginix::DefaultQueryPlanner,
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc-1", "Rust", "safe systems language"))
            .build(),
        aginix::DefaultReranker,
    )
    .with_synthesizer(CountingAsyncSynthesizer(Arc::clone(&async_calls)))
    .with_synthesis_config(SynthesisConfig {
        enabled: true,
        max_context_chars: 256,
        require_grounding: false,
        min_citations: 1,
    });

    let async_resp = async_runtime
        .search_with_batch_executor(
            SearchRequest::new("rust").with_answer_mode(false),
            aginix::CancellationToken::new(),
            aginix::TokioAsyncExecutor,
        )
        .await
        .expect("async search succeeds");
    assert_eq!(async_calls.load(Ordering::Acquire), 0);
    assert!(async_resp.answer.is_none());
    assert_eq!(async_resp.grounding, GroundingStatus::NotRequested);
    assert_eq!(async_resp.hits.len(), 1);
}
