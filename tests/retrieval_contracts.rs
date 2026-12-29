#![allow(missing_docs)]

use aginix::{Budget, Document, MemoryRetrieverBuilder, Retriever, SearchRequest};

#[test]
fn retriever_returns_backend_and_query_provenance() {
    let retriever = MemoryRetrieverBuilder::new()
        .document(Document::new("doc", "Rust", "rust retrieval"))
        .build();

    let hits = retriever.search(&SearchRequest::new("rust")).unwrap();

    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].provenance.backend, "memory");
    assert_eq!(hits[0].provenance.index_version, None);
    assert_eq!(hits[0].provenance.matched_queries, vec!["rust"]);
}

#[test]
fn retriever_respects_result_limit() {
    let retriever = MemoryRetrieverBuilder::new()
        .document(Document::new("a", "Rust", "rust"))
        .document(Document::new("b", "Rust", "rust"))
        .build();

    let hits = retriever
        .search(&SearchRequest::new("rust").with_limit(1))
        .unwrap();

    assert_eq!(hits.len(), 1);
}

#[test]
fn runtime_merges_duplicate_documents_and_keeps_all_query_provenance() {
    let runtime = aginix::AgentRuntime::new(
        MemoryRetrieverBuilder::new()
            .document(Document::new("same", "Rust", "rust memory"))
            .build(),
    );

    let response = runtime
        .search(SearchRequest::new("rust and memory").with_limit(10))
        .unwrap();

    assert_eq!(response.hits.len(), 1);
    assert_eq!(response.hits[0].document.id, "same");
    assert!(response.hits[0].provenance.matched_queries.len() >= 2);
}

#[test]
fn runtime_keeps_duplicate_provenance_when_candidate_budget_is_full() {
    let runtime = aginix::AgentRuntime::new(
        MemoryRetrieverBuilder::new()
            .document(Document::new("same", "Rust", "rust memory"))
            .build(),
    );

    let response = runtime
        .search(SearchRequest::new("rust and memory").with_budget(Budget {
            max_candidates: 1,
            ..Budget::default()
        }))
        .unwrap();

    assert_eq!(response.hits.len(), 1);
    assert!(response.hits[0].provenance.matched_queries.len() >= 2);
}

#[test]
fn equal_scores_are_sorted_by_document_id() {
    let retriever = MemoryRetrieverBuilder::new()
        .document(Document::new("b", "Guide", "rust"))
        .document(Document::new("a", "Guide", "rust"))
        .build();

    let hits = retriever
        .search(&SearchRequest::new("rust").with_limit(2))
        .unwrap();

    assert_eq!(
        hits.iter()
            .map(|hit| hit.document.id.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
}
