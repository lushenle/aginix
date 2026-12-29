//! Small local demonstration binary for the Aginix core.

use aginix::{AgentRuntime, Document, MemoryRetrieverBuilder, SearchRequest};

fn main() {
    let retriever = MemoryRetrieverBuilder::new()
        .document(Document::new(
            "rust-runtime",
            "Rust agent runtime",
            "Aginix uses Rust to coordinate bounded planning and retrieval.",
        ))
        .document(Document::new(
            "retrieval-backends",
            "Pluggable retrieval backends",
            "A Retriever implementation can connect lexical, vector, hybrid, or enterprise indexes.",
        ))
        .document(Document::new(
            "observability",
            "Observable search pipelines",
            "Structured trace events make planning and retrieval behavior inspectable.",
        ))
        .build();
    let runtime = AgentRuntime::builder(retriever)
        .build()
        .expect("default runtime configuration is valid");
    let query = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let request = SearchRequest::new(if query.is_empty() {
        "Rust retrieval runtime"
    } else {
        query.as_str()
    })
    .with_limit(5);

    match runtime.search(request) {
        Ok(response) => {
            for (index, hit) in response.hits.iter().enumerate() {
                println!("{}. {} [{}]", index + 1, hit.document.title, hit.score);
                println!("   {}", hit.document.content);
            }
            println!("iterations: {}", response.iterations);
        }
        Err(error) => {
            eprintln!("search failed: {error}");
            std::process::exit(1);
        }
    }
}
