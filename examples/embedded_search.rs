//! Public-API-only embedded search example.

use aginix::{
    AgentRuntime, Document, MemoryRetrieverBuilder, QueryPlan, QueryPlanner, Result, SearchRequest,
};

struct FixedPlanner;

impl QueryPlanner for FixedPlanner {
    fn plan(&self, request: &SearchRequest) -> Result<Vec<QueryPlan>> {
        Ok(vec![QueryPlan {
            query: request.query.clone(),
            step: 0,
        }])
    }
}

fn main() {
    let retriever = MemoryRetrieverBuilder::new()
        .document(Document::new(
            "rust-runtime",
            "Rust runtime",
            "A bounded runtime can coordinate planning and retrieval.",
        ))
        .document(Document::new(
            "public-api",
            "Public API",
            "Applications inject planners and retrievers through public traits.",
        ))
        .build();
    let runtime = AgentRuntime::builder(retriever)
        .planner(FixedPlanner)
        .build()
        .expect("example runtime configuration is valid");
    let query = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let request = SearchRequest::new(if query.is_empty() {
        "rust"
    } else {
        query.as_str()
    });

    let response = runtime
        .search(request)
        .expect("local search should succeed");
    for (index, hit) in response.hits.iter().enumerate() {
        println!("{}. {} [{}]", index + 1, hit.document.title, hit.score);
    }
}
