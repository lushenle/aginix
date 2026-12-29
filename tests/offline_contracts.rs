#![allow(missing_docs)]

use std::{fs, path::Path};

#[test]
fn complete_search_contract_runs_without_network_or_credentials() {
    let runtime = aginix::AgentRuntime::new(
        aginix::MemoryRetrieverBuilder::new()
            .document(aginix::Document::new("doc", "Rust", "offline contract"))
            .build(),
    );
    let response = runtime
        .search(aginix::SearchRequest::new("offline"))
        .unwrap();
    assert_eq!(response.hits.len(), 1);
    assert!(response.trace.events.len() >= 3);
}

#[tokio::test]
async fn async_search_contract_runs_without_network_or_credentials() {
    let retriever = aginix::MemoryRetrieverBuilder::new()
        .document(aginix::Document::new(
            "doc",
            "Rust",
            "offline async contract",
        ))
        .build();
    let runtime = aginix::AsyncAgentRuntime::new(
        aginix::DefaultQueryPlanner,
        retriever,
        aginix::DefaultReranker,
    );
    let response = runtime
        .search_with_batch_executor(
            aginix::SearchRequest::new("offline"),
            aginix::CancellationToken::new(),
            aginix::TokioAsyncExecutor,
        )
        .await
        .expect("async offline search succeeds");
    assert_eq!(response.hits.len(), 1);
}

#[test]
fn repository_has_an_offline_ci_gate() {
    let workflow = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/ci.yml");
    assert!(workflow.is_file());
}

#[test]
fn redis_cluster_builder_disables_internal_command_retries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let adapter = fs::read_to_string(root.join("src/redis_quota.rs")).unwrap();
    let builder = adapter
        .split("redis::cluster::ClusterClient::builder(params)")
        .nth(1)
        .expect("Cluster client builder is present")
        .split(".build()")
        .next()
        .expect("Cluster client build is present");

    assert!(builder.contains(".retries(0)"));
}

#[test]
fn repository_prepares_locked_dependencies_before_offline_gates() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workflow = fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let fetch = workflow
        .find("cargo fetch --locked")
        .expect("CI must prepare locked dependencies");
    let offline = workflow
        .find("CARGO_NET_OFFLINE=true")
        .expect("CI must explicitly enable offline mode");
    let metadata = workflow
        .find("cargo metadata --locked --offline")
        .expect("CI must verify locked metadata offline");

    assert!(fetch < offline);
    assert!(offline < metadata);
}

#[test]
fn repository_documents_strict_delivery_runtime_boundary() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let api = fs::read_to_string(root.join("docs/api-v1-contract.md")).unwrap();

    assert!(readme.contains(
        "`DeliveryService::new` rejects runtimes not validated with `require_production_retriever`"
    ));
    assert!(api.contains(
        "`DeliveryService::new` fails closed unless the `AsyncAgentRuntime` was validated with\n`require_production_retriever`"
    ));
}

#[test]
fn release_checklist_documents_locked_dependency_preparation() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let release = fs::read_to_string(root.join("docs/release-readiness-checklist.md")).unwrap();

    assert!(release.contains("cargo fetch --locked"));
    assert!(release.contains("CARGO_NET_OFFLINE=true cargo metadata --locked --offline"));
    assert!(release.contains("only repository CI step allowed to access the Cargo registry"));
}

#[test]
fn repository_has_release_quality_gates_without_deployment_actions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workflow = fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    assert!(workflow.contains("cargo fetch --locked"));
    assert!(workflow.contains("CARGO_NET_OFFLINE=true"));
    assert!(workflow.contains("cargo metadata --locked --offline"));
    assert!(workflow.contains("cargo test --doc"));
    assert!(workflow.contains("cargo build --release"));
    assert!(workflow.contains("search-gateway:"));
    assert!(workflow.contains("web-console-bff:"));
    assert!(workflow.contains("web-console-spa:"));
    assert!(workflow.contains("go vet ./..."));
    assert!(workflow.contains("go test -race ./..."));
    assert!(workflow.contains("npm run lint"));
    assert!(workflow.contains("npm run typecheck"));
    assert!(workflow.contains("npm test"));
    assert!(workflow.contains("npm run build"));
    assert!(workflow.contains("docker compose --env-file deploy/docker/env.example config --quiet"));
    assert!(workflow.contains("kubectl kustomize deploy/k8s/jobs/db-migrate"));
    assert!(!workflow.contains("kubectl apply"));
    assert!(!workflow.contains("traffic switch"));
    assert!(root.join("docs/release-readiness-checklist.md").is_file());
}
