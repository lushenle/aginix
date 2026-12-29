#![allow(missing_docs)]

use std::path::Path;

use aginix::{Document, QueryPlan, QueryPlanner, Result, SearchRequest};

struct FixedPlanner;

impl QueryPlanner for FixedPlanner {
    fn plan(&self, request: &SearchRequest) -> Result<Vec<QueryPlan>> {
        Ok(vec![QueryPlan {
            query: request.query.clone(),
            step: 0,
        }])
    }
}

#[test]
fn application_can_embed_runtime_with_custom_planner() {
    let runtime = aginix::AgentRuntime::builder(
        aginix::MemoryRetrieverBuilder::new()
            .document(Document::new("doc", "Rust", "embedded search"))
            .build(),
    )
    .planner(FixedPlanner)
    .build()
    .unwrap();
    let response = runtime.search(SearchRequest::new("embedded")).unwrap();
    assert_eq!(response.hits[0].document.id, "doc");
}

#[test]
fn embedded_example_is_available_as_a_public_api_reference() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/embedded_search.rs");
    assert!(example.is_file());
}
