#![allow(missing_docs)]

use std::sync::Arc;

use aginix::{
    AsyncAgentRuntime, AuditFailurePolicy, AuthenticatedIdentity, AuthenticationRequest,
    BoundedTelemetryBuffer, BoxFuture, DataGovernancePolicy, DefaultQueryPlanner, DefaultReranker,
    DeliveryServicePolicy, Document, ExecutionContext, HitProvenance, IdentityProvider,
    InMemoryQuota, OperationalMetricsAssembly, PolicyContext, ProductionRetriever, Result,
    RetrievalBackend, RetrievalBackendRequest, RetrievalCapabilities, RetrievalPage, SearchHit,
    TelemetryDropPolicy, TelemetryRecord, TelemetrySink, ToolCall, ToolDescriptor, ToolRegistry,
    TraceContext, TraceEvent,
};

#[derive(Debug)]
struct EmptyBackend;

impl RetrievalBackend for EmptyBackend {
    fn search_page<'a>(
        &'a self,
        request: &'a RetrievalBackendRequest,
        _context: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<RetrievalPage>> {
        let query = request.query.clone();
        Box::pin(async move {
            Ok(RetrievalPage {
                hits: vec![SearchHit {
                    document: Document::new("doc", "Rust", "safe"),
                    score: 1.0,
                    matched_query: query.clone(),
                    provenance: HitProvenance {
                        backend: "test-search".into(),
                        index_version: Some("v1".into()),
                        matched_queries: vec![query],
                    },
                }],
                next_page_token: None,
                backend: "test-search".into(),
                index_version: Some("v1".into()),
                response_bytes: 64,
            })
        })
    }
}

#[derive(Debug)]
struct Identity;

impl IdentityProvider for Identity {
    fn authenticate<'a>(
        &'a self,
        _request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, Result<AuthenticatedIdentity>> {
        Box::pin(async {
            AuthenticatedIdentity::new(
                "subject-1",
                "tenant-a",
                vec!["search:read".into()],
                vec!["documents".into()],
                "test",
                "v1",
            )
        })
    }
}

#[test]
fn assembly_wires_one_metrics_instance_across_service_tools_and_telemetry() {
    let assembly = OperationalMetricsAssembly::default();
    let retriever = ProductionRetriever::new(
        EmptyBackend,
        "test-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 100,
            max_response_bytes: 1024,
        },
    )
    .unwrap();
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .unwrap()
        .require_production_retriever()
        .unwrap();
    let service = assembly
        .delivery(
            runtime,
            Identity,
            InMemoryQuota::default(),
            DeliveryServicePolicy::default(),
        )
        .unwrap();
    assert!(Arc::ptr_eq(
        service.operational_metrics(),
        assembly.metrics()
    ));

    let tools = assembly.tools(
        ToolRegistry::new()
            .with_audit_failure_policy(AuditFailurePolicy::FailOpen)
            .register(ToolDescriptor::read_only("read", 1, vec!["search:read"])),
    );
    tools
        .authorize(
            &PolicyContext::for_local_permissions(vec!["search:read"]),
            &ToolCall::new("read", "{}"),
        )
        .unwrap();

    let telemetry = assembly
        .telemetry(BoundedTelemetryBuffer::new(1, TelemetryDropPolicy::DropNewest).unwrap());
    let context = TraceContext::new("request-1", "trace-1").unwrap();
    assert!(telemetry.try_record(TelemetryRecord {
        context: context.clone(),
        event: TraceEvent::Elapsed { milliseconds: 1 },
    }));
    assert!(!telemetry.try_record(TelemetryRecord {
        context,
        event: TraceEvent::Elapsed { milliseconds: 2 },
    }));

    let snapshot = assembly.metrics().snapshot();
    assert_eq!(snapshot.tools_allowed, 1);
    assert_eq!(snapshot.telemetry_dropped, 1);
}
