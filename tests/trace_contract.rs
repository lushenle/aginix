#![allow(missing_docs)]

use std::sync::{Arc, Mutex};

use aginix::{
    AginixError, AuditError, AuditEvent, AuditSink, Document, MemoryRetrieverBuilder,
    PolicyContext, Retriever, SearchHit, SearchRequest, ToolCall, ToolDescriptor, ToolRegistry,
    TraceContext, TraceEvent, TraceSink,
};

#[derive(Debug, Default)]
struct VecSink(Mutex<Vec<TraceEvent>>);

impl TraceSink for VecSink {
    fn record(&self, event: TraceEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[derive(Debug, Default)]
struct ContextSink(Mutex<Vec<(TraceContext, TraceEvent)>>);

impl TraceSink for ContextSink {
    fn record(&self, _event: TraceEvent) {}

    fn record_with_context(&self, context: &TraceContext, event: TraceEvent) {
        self.0.lock().unwrap().push((context.clone(), event));
    }
}

#[derive(Debug, Default)]
struct VecAuditSink(Mutex<Vec<AuditEvent>>);

impl AuditSink for VecAuditSink {
    fn record(&self, event: AuditEvent) -> Result<(), AuditError> {
        self.0.lock().unwrap().push(event);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct FailingAuditSink;

impl AuditSink for FailingAuditSink {
    fn record(&self, _event: AuditEvent) -> Result<(), AuditError> {
        Err(AuditError::Unavailable)
    }
}

struct FailingRetriever;

impl Retriever for FailingRetriever {
    fn search(&self, _request: &SearchRequest) -> aginix::Result<Vec<SearchHit>> {
        Err(AginixError::Component("backend secret".into()))
    }
}

#[test]
fn runtime_emits_ordered_lifecycle_events_without_document_content() {
    let sink = Arc::new(VecSink::default());
    let runtime = aginix::AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "secret body"))
            .build(),
    )
    .trace_sink(sink.clone())
    .build()
    .unwrap();

    runtime
        .search(SearchRequest::new("customer-secret@example.com"))
        .unwrap();
    let events = sink.0.lock().unwrap();

    assert!(matches!(events.first(), Some(TraceEvent::Planned { .. })));
    assert!(events
        .iter()
        .any(|event| matches!(event, TraceEvent::Retrieved { .. })));
    assert!(events
        .iter()
        .any(|event| matches!(event, TraceEvent::Ranked { .. })));
    assert!(!format!("{events:?}").contains("secret body"));
    assert!(!format!("{events:?}").contains("customer-secret@example.com"));
}

#[test]
fn runtime_propagates_request_and_trace_context_to_response_and_sink() {
    let sink = Arc::new(ContextSink::default());
    let trace_context = TraceContext::new("request-123", "trace-456").unwrap();
    let runtime = aginix::AgentRuntime::builder(
        MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "safe body"))
            .build(),
    )
    .trace_sink(sink.clone())
    .build()
    .unwrap();

    let response = runtime
        .search(SearchRequest::new("rust").with_trace_context(trace_context))
        .unwrap();

    assert_eq!(response.trace.context.request_id(), "request-123");
    assert_eq!(response.trace.context.trace_id(), "trace-456");
    let events = sink.0.lock().unwrap();
    assert!(!events.is_empty());
    assert!(events.iter().all(|(context, _)| {
        context.request_id() == "request-123" && context.trace_id() == "trace-456"
    }));
}

#[test]
fn tool_authorization_emits_redacted_event() {
    let sink = Arc::new(VecSink::default());
    let registry =
        ToolRegistry::new()
            .with_trace_sink(sink.clone())
            .register(ToolDescriptor::read_only(
                "read_document",
                1,
                vec!["search:read"],
            ));

    registry
        .authorize(
            &PolicyContext::for_local_permissions(vec!["search:read"]),
            &ToolCall::new("read_document", r#"{"id":"secret-doc"}"#),
        )
        .unwrap();
    let events = sink.0.lock().unwrap();

    assert!(events.iter().any(|event| matches!(
        event,
        TraceEvent::ToolAuthorized { tool_name } if tool_name == "read_document"
    )));
    assert!(!format!("{events:?}").contains("secret-doc"));
}

#[test]
fn tool_authorization_writes_correlated_redacted_audit_event() {
    let audit_sink = Arc::new(VecAuditSink::default());
    let registry = ToolRegistry::new()
        .with_trace_context(TraceContext::new("request-1", "trace-1").unwrap())
        .with_audit_sink(audit_sink.clone())
        .register(ToolDescriptor::read_only(
            "read_document",
            1,
            vec!["search:read"],
        ));

    registry
        .authorize(
            &PolicyContext::for_local_permissions(vec!["search:read"]),
            &ToolCall::new("read_document", r#"{"id":"secret-doc"}"#),
        )
        .unwrap();

    let events = audit_sink.0.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].request_id(), "request-1");
    assert_eq!(events[0].trace_id(), "trace-1");
    assert_eq!(events[0].operation(), "read_document");
    assert!(!format!("{events:?}").contains("secret-doc"));
    assert!(!format!("{events:?}").contains("search:read"));
}

#[test]
fn unknown_tool_trace_does_not_copy_untrusted_tool_name() {
    let sink = Arc::new(VecSink::default());
    let registry = ToolRegistry::new().with_trace_sink(sink.clone());

    let _ = registry.authorize(
        &PolicyContext::anonymous(),
        &ToolCall::new("secret/tool\nwith-pii@example.com", "{}"),
    );

    let events = sink.0.lock().unwrap();
    assert!(!format!("{events:?}").contains("secret/tool"));
    assert!(!format!("{events:?}").contains("with-pii@example.com"));
}

#[test]
fn failed_audit_sink_blocks_tool_authorization_by_default() {
    let registry = ToolRegistry::new()
        .with_audit_sink(Arc::new(FailingAuditSink))
        .register(ToolDescriptor::read_only(
            "read_document",
            1,
            vec!["search:read"],
        ));

    let error = registry
        .authorize(
            &PolicyContext::for_local_permissions(vec!["search:read"]),
            &ToolCall::new("read_document", r#"{"id":"doc-1"}"#),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        AginixError::Component(message) if message == "audit sink unavailable"
    ));
}

#[test]
fn runtime_traces_failure_and_elapsed_time_without_error_details() {
    let response = aginix::AgentRuntime::new(FailingRetriever)
        .search(SearchRequest::new("rust"))
        .unwrap();

    assert!(response.trace.events.iter().any(|event| matches!(
        event,
        TraceEvent::Failed { component, reason }
            if component == "retriever" && reason == "component"
    )));
    assert!(response
        .trace
        .events
        .iter()
        .any(|event| matches!(event, TraceEvent::Elapsed { .. })));
    assert!(!format!("{:?}", response.trace).contains("backend secret"));
    assert!(!response
        .trace
        .events
        .iter()
        .any(|event| matches!(event, TraceEvent::Converged { .. })));
}
