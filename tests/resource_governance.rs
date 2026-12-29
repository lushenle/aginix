#![allow(missing_docs)]

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use aginix::{
    AdapterPolicy, AgentRuntime, AnswerSynthesizer, Document, GroundingStatus,
    MemoryRetrieverBuilder, OpenAiChatRequest, OpenAiChatResponse, OpenAiChatSynthesizer,
    OpenAiTransport, OpenAiUsage, ResourceBudget, ResourceCharge, Retriever, SearchHit,
    SearchRequest, SearchStatus, StopReason, SynthesisContext, SynthesisOutput, TraceEvent,
};
use std::time::Duration;

struct CountingRetriever {
    starts: Arc<AtomicUsize>,
}

impl Retriever for CountingRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
    }
}

struct FixedSynthesizer;

struct UngroundedUsageSynthesizer;

impl AnswerSynthesizer for FixedSynthesizer {
    fn synthesize(&self, _context: SynthesisContext) -> aginix::Result<String> {
        Ok("answer text".into())
    }
}

impl AnswerSynthesizer for UngroundedUsageSynthesizer {
    fn synthesize(&self, _context: SynthesisContext) -> aginix::Result<String> {
        Ok("unverified answer".into())
    }

    fn synthesize_with_usage(&self, _context: SynthesisContext) -> aginix::Result<SynthesisOutput> {
        Ok(SynthesisOutput::with_usage(
            "unverified answer",
            ResourceCharge::new(2, 3, 4),
        ))
    }
}

struct UsageTransport;

impl OpenAiTransport for UsageTransport {
    fn complete<'a>(
        &'a self,
        _request: &'a OpenAiChatRequest,
        _timeout: Duration,
        _max_response_chars: usize,
    ) -> aginix::BoxFuture<'a, aginix::Result<OpenAiChatResponse>> {
        Box::pin(async {
            Ok(OpenAiChatResponse::single(
                "provider answer",
                OpenAiUsage::new(2, 7),
            ))
        })
    }
}

#[test]
fn exhausted_resource_budget_prevents_retriever_start() {
    let starts = Arc::new(AtomicUsize::new(0));
    let runtime = AgentRuntime::builder(CountingRetriever {
        starts: starts.clone(),
    })
    .resource_budget(ResourceBudget::new(0, 100, 100, 1))
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert_eq!(starts.load(Ordering::SeqCst), 0);
    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
    assert_eq!(response.resource_usage.unwrap().cost_units, 0);
}

#[test]
fn runtime_exposes_resource_usage_after_bounded_search() {
    let runtime = AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("rust", "Rust", "rust"))
            .build(),
    )
    .resource_budget(ResourceBudget::new(10, 100, 100, 1))
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();
    let usage = response.resource_usage.unwrap();

    assert_eq!(usage.active_concurrency, 0);
    assert!(usage.cost_units > 0);
    assert!(usage.input_tokens > 0);
    assert!(usage.output_tokens > 0);
}

#[test]
fn runtime_records_retrieval_output_even_when_it_exceeds_budget() {
    let runtime = AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("rust", "Rust", "rust"))
            .build(),
    )
    .resource_budget(ResourceBudget::new(10, 100, 0, 1))
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();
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
fn resource_budget_can_degrade_answer_when_output_tokens_are_exhausted() {
    let runtime = AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("rust", "Rust", "rust"))
            .build(),
    )
    .resource_budget(ResourceBudget::new(10, 100, 1, 1))
    .synthesizer(FixedSynthesizer)
    .synthesis_config(aginix::SynthesisConfig {
        enabled: true,
        max_context_chars: 100,
        require_grounding: false,
        min_citations: 1,
    })
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();

    assert!(response.answer.is_none());
    assert!(response.trace.events.iter().any(|event| matches!(
        event,
        TraceEvent::SynthesisFailed { reason } if reason == "budget_exceeded"
    )));
    assert_eq!(response.resource_usage.unwrap().output_tokens, 4);
}

#[tokio::test]
async fn runtime_uses_provider_usage_when_synthesizer_reports_it() {
    let synthesizer =
        OpenAiChatSynthesizer::new(UsageTransport, "gpt-compatible", AdapterPolicy::default());
    let runtime = aginix::AsyncAgentRuntime::new(
        aginix::DefaultQueryPlanner,
        MemoryRetrieverBuilder::new()
            .document(Document::new("rust", "Rust", "rust"))
            .build(),
        aginix::DefaultReranker,
    )
    .with_resource_budget(ResourceBudget::new(10, 100, 20, 1))
    .unwrap()
    .with_synthesizer(synthesizer)
    .with_synthesis_config(aginix::SynthesisConfig {
        enabled: true,
        max_context_chars: 100,
        require_grounding: false,
        min_citations: 1,
    });

    let response = runtime
        .search_with_batch_executor(
            SearchRequest::new("rust"),
            aginix::CancellationToken::new(),
            aginix::TokioAsyncExecutor,
        )
        .await
        .unwrap();
    let usage = response.resource_usage.unwrap();

    assert_eq!(response.answer.as_deref(), Some("provider answer"));
    assert_eq!(usage.input_tokens, 3);
    assert_eq!(usage.output_tokens, 8);
}

#[test]
fn runtime_accounts_for_provider_usage_when_grounding_rejects_answer() {
    let runtime = AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("rust", "Rust", "rust"))
            .build(),
    )
    .resource_budget(ResourceBudget::new(10, 100, 100, 1))
    .synthesizer(UngroundedUsageSynthesizer)
    .synthesis_config(aginix::SynthesisConfig {
        enabled: true,
        max_context_chars: 100,
        require_grounding: true,
        min_citations: 1,
    })
    .build()
    .unwrap();

    let response = runtime.search(SearchRequest::new("rust")).unwrap();
    let usage = response.resource_usage.unwrap();

    assert!(response.answer.is_none());
    assert_eq!(response.grounding, GroundingStatus::LowCoverage);
    assert_eq!(usage.cost_units, 3);
    assert_eq!(usage.input_tokens, 4);
    assert_eq!(usage.output_tokens, 5);
    assert_eq!(usage.active_concurrency, 0);
}
