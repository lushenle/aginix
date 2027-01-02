# Release Readiness Checklist

**English** | [简体中文](zh-CN/release-readiness-checklist.md)

This checklist is a review and evidence contract. It does not publish, deploy, rollback, change
traffic, or bypass an approval workflow. A release is not eligible while any required gate is
`fail`, `blocked`, or missing evidence.

## Automated Gates

The GitHub Actions workflow (`.github/workflows/ci.yml`) is the authoritative automated quality
gate and must pass all of the following on the exact revision proposed for review.

| Gate | Required evidence | Current local command |
|---|---|---|
| Locked dependency preparation | Locked packages are fetched before offline gates | `cargo fetch --locked` |
| Offline locked dependency graph | Prepared `Cargo.lock` resolves without network access | `CARGO_NET_OFFLINE=true cargo metadata --locked --offline --format-version 1` |
| Formatting | No formatter drift | `cargo fmt --all -- --check` |
| Unit and integration tests | All targets pass | `CARGO_NET_OFFLINE=true cargo test --all-targets` |
| Documentation tests | Public examples compile | `CARGO_NET_OFFLINE=true cargo test --doc` |
| Static analysis | Clippy has no denied warning | `CARGO_NET_OFFLINE=true cargo clippy --all-targets --all-features -- -D warnings` |
| Release compilation | Optimized artifact compiles from the locked graph | `CARGO_NET_OFFLINE=true cargo build --release` |
| Diff hygiene | No whitespace or patch corruption | `git diff --check` |
| Go Search Gateway `sqlc` drift check | `sqlc@v1.32.0` regeneration produces zero modified, deleted, or untracked files under `internal/store/db` | `cd services/search-gateway && sqlc generate && test -z "$(git status --porcelain internal/store/db)"` |
| Go Search Gateway & deploy checks | Formatting, `go vet`, race tests, build, `--check-config`, and `bash -n deploy/docker/*.sh` pass | `cd services/search-gateway && gofmt -l . && go vet ./... && go test -race ./... && go build ./cmd/search-gateway` |
| Web Console BFF & SPA checks | BFF formatting/vet/race tests/build and SPA unit tests/typecheck/build pass | `cd services/web-console/bff && go vet ./... && go test -race ./...` & `cd services/web-console/web && npm test && npm run build` |
| Kubernetes manifest rendering | Base, overlays, standalone `db-migrate` job, and addons render cleanly | `kubectl kustomize deploy/k8s/{base,overlays/staging,overlays/prod,jobs/db-migrate,addons/*}` |

The locked fetch is the only repository CI step allowed to access the Cargo registry. After that
step, the workflow enables Cargo offline mode and intentionally does not invoke external providers,
databases, queues, secret stores, or deployment APIs. Network-enabled dependency, license, SBOM,
vulnerability, and secret scans must run in an approved security pipeline with pinned tool versions
and retained evidence.

## Security Gates

The reviewer must attach results for each applicable gate. A passing local unit test is not a
substitute for the corresponding production adapter review.

| Gate | Acceptance condition | Evidence |
|---|---|---|
| Authentication | Credential verification and issuer implementation are reviewed; no anonymous high-risk path exists | Provider review and negative tests |
| Tenant isolation | ACL pushdown and cross-tenant denial tests pass | Retrieval adapter contract report |
| Secret handling | No credentials in source, logs, traces, audit records, or public errors | Secret scan and redaction report |
| Egress and SSRF | HTTP/tool destinations are allowlisted and private-network access is denied where required | Adapter security test report |
| Prompt injection | Retrieved content cannot change policy, tool permissions, or system instructions | Adversarial fixture report |
| Tool escalation | Confirmation, risk class, idempotency, and audit requirements cannot be bypassed | Tool security contract report |
| Data governance | Classification, projection, retention, deletion, and residency decisions are approved | Data review record |
| Dependency supply chain | License, vulnerability, provenance, and SBOM review has no unresolved blocker | Security pipeline artifact |

## Reliability Gates

- Slow dependency tests demonstrate deadline, cancellation, bounded response, and cleanup behavior.
- Concurrency and load tests demonstrate no active-request, task lease, connection, or buffer leak.
- Restart and duplicate-request tests demonstrate at-least-once execution without duplicate
  downstream effects.
- Relevance and grounding evaluation meets the approved Recall, MRR/NDCG, citation, and fallback
  thresholds for the target workload.
- Metrics, traces, audit records, readiness, alert routing, and runbooks are available for the
  approved SLOs.

## Manual Approval Gates

These gates require a named human approver and must not be automated by an agent or repository
script:

- Production configuration and approved secret injection path reviewed.
- Data retention, access, deletion, provider residency, and audit access reviewed.
- Staging or other approved non-production validation completes within cost and SLO budgets.
- Staged rollout plan, monitoring window, rollback plan, and incident owner are recorded.
- Release approval is granted through the organization's change process.

## Current Status

The repository prepares the locked dependency graph before enabling offline format, test, Clippy,
metadata, documentation-test, and release-build gates in GitHub Actions (`.github/workflows/ci.yml`),
alongside Go `-race` gates for `search-gateway` / `web-console/bff`, ESLint/Vitest/Vite gates for the SPA, and
Kustomize rendering checks. Offline contract and integration suites cover bounded execution, hybrid
CJK/HNSW retrieval, native document ingest, OIDC/GitHub/API-key authentication, SSE streaming
grounding, model fallback, synthesis-only token budgets, redaction, idempotency, fencing, and
telemetry backpressure.

Live production rollout remains gated on external security/SBOM scanning, load/fuzz testing,
data-governance sign-off, staging end-to-end validation with real PostgreSQL/Redis/IdP/LLM
clusters, and explicit human release approval.
