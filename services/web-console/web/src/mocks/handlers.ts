import { http, HttpResponse } from "msw";
import type {
  AuditEventPage,
  AuthConfig,
  DocumentDetail,
  DocumentPage,
  DocumentStats,
  EffectiveConfigProjection,
  IdentityProjection,
  OpsOverviewResponse,
  PublicSearchResponse,
  QuotaSnapshot,
  TokenUsageSummary,
} from "../lib/types";

export const mockIdentity: IdentityProjection = {
  subject_fingerprint: "h:0123456789abcdef0123456789abcdef",
  tenant_fingerprint: "h:fedcba9876543210fedcba9876543210",
  tenant_id: "tenant-acme",
  permissions: [
    "search:read",
    "search:synthesize",
    "documents:read",
    "documents:write",
    "documents:delete",
    "audit:read",
    "quota:read",
    "ops:read",
    "policy:read",
    "eval:run",
  ],
  data_scopes: ["docs", "wiki"],
  policy_version: "policy-v1",
  authentication_source: "github-oauth",
  expires_at_unix_secs: Math.floor(Date.now() / 1000) + 3600,
};

export const mockAuthConfig: AuthConfig = {
  github_enabled: true,
  github_oauth_enabled: true,
  oidc_providers: [],
  dev_session_login_enabled: true,
  env: "local",
};

export const groundedSearchResponse: PublicSearchResponse = {
  request_id: "req-grounded-001",
  trace_id: "trace-grounded-001",
  hits: [
    {
      id: "h:doc-drain-01",
      title: "Kubernetes Pre-Drain Delay Guide",
      content: "Configure pre_drain_delay_secs so /readyz flips to 503 before stopping accept.",
      metadata: { source: "k8s-runbook", title: "Kubernetes Pre-Drain Delay Guide" },
      score: 0.9421,
    },
    {
      id: "h:doc-pool-02",
      title: "PgBouncer Connection Budget",
      content: "Enable pgbouncer_compat = true for transaction pooling.",
      metadata: { source: "db-runbook" },
      score: 0.7135,
    },
  ],
  answer: "Flip /readyz to 503 first via pre_drain_delay_secs so EndpointSlice finishes draining [1].",
  citations: [
    {
      document_id: "h:doc-drain-01",
      backend: "pgvector-search",
    },
  ],
  grounding: "grounded",
  status: "completed",
  stop_reason: "target_reached",
  error: null,
};

export const mockDocStats: DocumentStats = {
  tenant_id: "tenant-acme",
  total_documents: 12,
  embedded_documents: 9,
  by_data_scope: [
    { data_scope: "docs", total_documents: 8, embedded_documents: 7 },
    { data_scope: "wiki", total_documents: 4, embedded_documents: 2 },
  ],
  by_sensitivity: { internal: 9, public: 3 },
};

export const mockDocPage: DocumentPage = {
  items: [
    {
      id: "doc-runtime-01",
      tenant_id: "tenant-acme",
      data_scope: "docs",
      title: "Async Runtime Guide",
      content_preview: "Tokio + Axum bounded concurrency...",
      sensitivity: "internal",
      metadata: { source: "docs" },
      index_version: "pgvector-v1",
      has_embedding: true,
      embedding_dims: 1536,
      created_at: "2026-12-24T10:00:00Z",
      updated_at: "2026-12-24T12:00:00Z",
    },
  ],
  total: 1,
  next_cursor: null,
};

export const mockDocDetail: DocumentDetail = {
  id: "doc-runtime-01",
  tenant_id: "tenant-acme",
  data_scope: "docs",
  title: "Async Runtime Guide",
  content: "Full content of the Tokio + Axum bounded concurrency guide.",
  sensitivity: "internal",
  metadata: { source: "docs" },
  index_version: "pgvector-v1",
  has_embedding: true,
  embedding_dims: 1536,
  created_at: "2026-12-24T10:00:00Z",
  updated_at: "2026-12-24T12:00:00Z",
};

export const mockAuditPage: AuditEventPage = {
  items: [
    {
      event_id: "evt-001",
      kind: "mutation",
      outcome: "succeeded",
      request_id: "req-kb-101",
      trace_id: "trace-kb-101",
      tenant_fingerprint: "h:fedcba9876543210fedcba9876543210",
      subject_fingerprint: "h:0123456789abcdef0123456789abcdef",
      policy_version: "policy-v1",
      operation: "kb.documents.upsert",
      reason: "documents_upserted",
      related_event_id: null,
      created_at: "2026-12-25T10:00:00Z",
    },
  ],
  total: 1,
  next_cursor: null,
};

export const mockQuotaSnapshot: QuotaSnapshot = {
  tenant_id: "tenant-acme",
  window_secs: 60,
  window_remaining_secs: 38,
  max_requests: 600,
  current_requests: 510,
  max_active: 32,
  active_leases: 4,
};

export const mockQuotaUsage: TokenUsageSummary = {
  tenant_id: "tenant-acme",
  from: "2026-12-01",
  to: "2026-12-28",
  input_tokens: 42000,
  output_tokens: 8000,
  total_tokens: 50000,
  cost_micros: 111000,
  request_count: 14,
  by_date: [
    {
      date: "2026-12-28",
      input_tokens: 12000,
      output_tokens: 2400,
      total_tokens: 14400,
      cost_micros: 32400,
      request_count: 4,
    },
  ],
  by_model: [
    {
      provider_id: "default",
      model: "gpt-4o-mini",
      input_tokens: 42000,
      output_tokens: 8000,
      total_tokens: 50000,
      cost_micros: 111000,
      request_count: 14,
    },
  ],
};

function buildGroundedSseResponse() {
  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(
        encoder.encode(
          `event: meta\ndata: ${JSON.stringify({
            request_id: groundedSearchResponse.request_id,
            trace_id: groundedSearchResponse.trace_id,
          })}\n\n`,
        ),
      );
      controller.enqueue(
        encoder.encode(
          `event: hits\ndata: ${JSON.stringify({ hits: groundedSearchResponse.hits })}\n\n`,
        ),
      );
      if (groundedSearchResponse.answer) {
        controller.enqueue(
          encoder.encode(
            `event: delta\ndata: ${JSON.stringify({ text: groundedSearchResponse.answer })}\n\n`,
          ),
        );
      }
      controller.enqueue(
        encoder.encode(
          `event: done\ndata: ${JSON.stringify({
            status: groundedSearchResponse.status,
            stop_reason: groundedSearchResponse.stop_reason,
            grounding: groundedSearchResponse.grounding,
            citations: groundedSearchResponse.citations,
            synthesis_model: "gpt-4o-mini",
            fallback_used: false,
            resource_usage: { cost_units: 1, input_tokens: 120, output_tokens: 28 },
            budget_degraded: false,
          })}\n\n`,
        ),
      );
      controller.close();
    },
  });
  return new HttpResponse(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-store",
      "X-Accel-Buffering": "no",
      "X-Request-Id": groundedSearchResponse.request_id,
      "X-Trace-Id": groundedSearchResponse.trace_id,
    },
  });
}

export const mockOpsOverview: OpsOverviewResponse = {
  metrics_source: "prometheus",
  collected_at: "2026-12-25T12:00:00Z",
  aginix_health: {
    configured: true,
    live: true,
    ready: true,
    details: {
      ready: true,
      draining: false,
      failures: [],
      checks: {
        lifecycle: true,
        identity: true,
        quota: true,
        runtime: true,
        oauth: true,
        audit: true,
      },
    },
  },
  gateway_health: {
    configured: true,
    live: true,
    ready: true,
  },
  aginix_metrics: {
    requests_started: 320,
    requests_admitted: 318,
    requests_completed: 315,
    active_requests: 2,
    outcomes: { completed: 300, partial: 12, budget_exceeded: 3 },
    dependency_outcomes: { success: 310, failure: 2 },
    audit_failures: 0,
    readiness_losses: 0,
    telemetry_dropped: 0,
    revoke_outbox_dead_letters: 2,
    latency_p50_ms: 28.5,
    latency_p95_ms: 92.4,
    latency_p99_ms: 148.0,
  },
  gateway_metrics: {
    requests_by_status_class: { "2xx": 312, "4xx": 4, "5xx": 1 },
    in_flight_search: 2,
    in_flight_audit: 0,
    embedding_fallbacks: 1,
    search_pool: { total_conns: 8, acquired_conns: 3, idle_conns: 5, max_conns: 16, empty_acquire_total: 0 },
    audit_pool: { total_conns: 2, acquired_conns: 0, idle_conns: 2, max_conns: 4, empty_acquire_total: 0 },
  },
};

export const mockEffectiveConfig: EffectiveConfigProjection = {
  required_permission: "search:read",
  max_iterations: 3,
  target_hits: 10,
  max_tasks: 16,
  max_candidates: 100,
  max_query_bytes: 16384,
  max_limit: 50,
  max_response_bytes: 1048576,
  max_timeout_secs: 20,
  require_grounding: true,
  trusted_proxy_enabled: true,
  allowed_authorities: ["search.example.com"],
  search_backend_name: "pgvector-search",
  search_secret_source: "file:<redacted>",
  redis_topology: "sentinel",
  redis_tls: true,
  quota_window_secs: 60,
  quota_max_requests: 600,
  quota_max_active: 32,
  synthesis_enabled: true,
  synthesis_model: "gpt-4.1-mini",
  synthesis_secret_source: "file:<redacted>",
  audit_backend: "http",
  audit_secret_source: "file:<redacted>",
  revoke_outbox_backend: "redis",
  policy_version: "policy-v1",
  organization_mappings: [
    {
      organization: "acme-org",
      tenant_id: "tenant-acme",
      permissions: ["search:read", "ops:read"],
      data_scopes: ["docs", "wiki"],
    },
  ],
};

export const handlers = [
  http.get("/api/auth/config", () => HttpResponse.json(mockAuthConfig)),
  http.get("/api/auth/me", () => HttpResponse.json(mockIdentity)),
  http.get("/api/auth/tenant-selection", () =>
    HttpResponse.json({
      tenants: [
        {
          tenant_id: "tenant-acme",
          permissions: ["search:read", "documents:read"],
          data_scopes: ["docs", "wiki"],
        },
        {
          tenant_id: "tenant-ops",
          permissions: ["search:read", "ops:read"],
          data_scopes: ["runbooks"],
        },
      ],
      next: "/search",
    }),
  ),
  http.post("/api/auth/select-tenant", async ({ request }) => {
    const body = (await request.json()) as { tenant_id: string };
    return HttpResponse.json({
      identity: {
        ...mockIdentity,
        tenant_id: body.tenant_id,
        available_tenants: ["tenant-acme", "tenant-ops"],
      },
      next: "/search",
    });
  }),
  http.post("/api/auth/switch-tenant", async ({ request }) => {
    const body = (await request.json()) as { tenant_id: string };
    return HttpResponse.json({
      tenant_id: body.tenant_id,
      identity: {
        ...mockIdentity,
        tenant_id: body.tenant_id,
        permissions:
          body.tenant_id === "tenant-ops"
            ? ["ops:read", "policy:read"]
            : mockIdentity.permissions,
        data_scopes: body.tenant_id === "tenant-ops" ? ["runbooks"] : ["docs", "wiki"],
        available_tenants: ["tenant-acme", "tenant-ops"],
      },
    });
  }),
  http.post("/api/auth/logout", () => HttpResponse.json({ status: "logged_out" })),
  http.post("/api/auth/dev-session", () => HttpResponse.json(mockIdentity)),
  http.post("/api/search", () =>
    HttpResponse.json(groundedSearchResponse, {
      status: 200,
      headers: {
        "X-Request-Id": groundedSearchResponse.request_id,
        "X-Trace-Id": groundedSearchResponse.trace_id,
      },
    }),
  ),
  http.post("/api/v1/search/stream", () => buildGroundedSseResponse()),
  http.post("/api/search/stream", () => buildGroundedSseResponse()),
  http.get("/api/kb/stats", () => HttpResponse.json(mockDocStats)),
  http.get("/api/kb/documents", () => HttpResponse.json(mockDocPage)),
  http.get("/api/kb/documents/:id", () => HttpResponse.json(mockDocDetail)),
  http.post("/api/kb/documents", async ({ request }) => {
    const body = (await request.json()) as { documents?: Array<{ id: string }> };
    const docs = body.documents ?? [];
    return HttpResponse.json({
      status: "upserted",
      count: docs.length,
      ids: docs.map((d) => d.id),
    });
  }),
  http.post("/api/kb/upload", () =>
    HttpResponse.json({
      document_id: "doc-upload-01",
      chunk_count: 3,
      skipped: false,
      content_hash: "mock-hash-01",
    }),
  ),
  http.delete("/api/kb/documents/:id", ({ params }) =>
    HttpResponse.json({
      status: "deleted",
      id: String(params.id),
      tenant_id: "tenant-acme",
    }),
  ),
  http.get("/api/audit/events", () => HttpResponse.json(mockAuditPage)),
  http.get("/api/quota/status", () => HttpResponse.json(mockQuotaSnapshot)),
  http.get("/api/v1/quota/usage", () => HttpResponse.json(mockQuotaUsage)),
  http.get("/api/quota/usage", () => HttpResponse.json(mockQuotaUsage)),
  http.get("/api/ops/overview", () => HttpResponse.json(mockOpsOverview)),
  http.get("/api/ops/config", () => HttpResponse.json(mockEffectiveConfig)),
  http.get("/api/traces", () => HttpResponse.json({ items: [], total: 0 })),
  http.get("/api/traces/:traceId", ({ params }) =>
    HttpResponse.json({ error: "trace_not_found", trace_id: params.traceId }, { status: 404 }),
  ),
  http.post("/api/eval/fingerprints", async ({ request }) => {
    const body = (await request.json()) as { ids?: string[] };
    const fingerprints: Record<string, string> = {};
    for (const id of body.ids ?? []) {
      fingerprints[id] = id.startsWith("h:") ? id : `h:${id}`;
    }
    return HttpResponse.json({ fingerprints });
  }),
  http.get("/api/admin/models", () =>
    HttpResponse.json({
      chat_providers: [
        {
          provider_id: "default",
          display_name: "Default OpenAI",
          default_model: "gpt-4o-mini",
          allowed_models: ["gpt-4o-mini", "gpt-4.1-mini"],
          secret_source: "env:<redacted>",
          timeout_secs: 15,
        },
      ],
      active_tenant_model: { provider_id: "default", model: "gpt-4o-mini" },
      synthesis_enabled: true,
      embedding: {
        configured: true,
        enabled: true,
        model: "text-embedding-3-small",
        timeout_secs: 5,
        secret_source: "configured:<redacted>",
      },
      control_plane_enabled: true,
    }),
  ),
  http.post("/api/admin/models/chat/:provider_id/probe", ({ params }) =>
    HttpResponse.json({
      provider_id: String(params.provider_id),
      model: "gpt-4o-mini",
      ok: true,
      latency_ms: 88,
      error_code: null,
    }),
  ),
  http.post("/api/admin/models/embedding/probe", () =>
    HttpResponse.json({
      configured: true,
      enabled: true,
      model: "text-embedding-3-small",
      ok: true,
      dims: 1536,
      latency_ms: 54,
    }),
  ),
  http.get("/api/admin/model-pricing", () =>
    HttpResponse.json({
      items: [
        {
          provider_id: "default",
          model: "gpt-4o-mini",
          input_cost_per_million_micros: 150000,
          output_cost_per_million_micros: 600000,
        },
      ],
    }),
  ),
  http.put("/api/admin/model-pricing", async ({ request }) => {
    const body = (await request.json()) as Record<string, unknown>;
    return HttpResponse.json({
      pricing: body,
      global_revision: 11,
    });
  }),
  http.get("/api/admin/tenants", () =>
    HttpResponse.json({
      items: [
        {
          tenant_id: "tenant-acme",
          display_name: "Acme Corp",
          status: "active",
          revision: 1,
          updated_at: "2026-12-26T10:00:00Z",
        },
      ],
    }),
  ),
  http.post("/api/admin/tenants", async ({ request }) => {
    const body = (await request.json()) as { tenant_id: string; display_name: string };
    return HttpResponse.json({
      tenant: {
        tenant_id: body.tenant_id,
        display_name: body.display_name,
        status: "active",
        revision: 1,
        updated_at: "2026-12-26T10:05:00Z",
      },
      global_revision: 4,
    });
  }),
  http.get("/api/admin/org-mappings", () =>
    HttpResponse.json({
      revision: 1,
      items: [
        {
          organization: "acme-eng",
          tenant_id: "tenant-acme",
          permissions: ["search:read", "policy:read", "policy:write", "tenant:write"],
          data_scopes: ["docs", "wiki"],
          enabled: true,
          revision: 1,
        },
      ],
    }),
  ),
  http.put("/api/admin/org-mappings", async ({ request }) => {
    const body = (await request.json()) as { items?: unknown[] };
    return HttpResponse.json({ items: body.items ?? [], global_revision: 5 });
  }),
  http.get("/api/admin/policies/:tenant_id", ({ params }) =>
    HttpResponse.json({
      tenant_id: String(params.tenant_id),
      policy: {
        tenant_id: String(params.tenant_id),
        quota_window_secs: 60,
        quota_max_requests: 300,
        quota_max_active: 16,
        max_iterations: 3,
        max_tasks: 12,
        max_candidates: 80,
        max_limit: 50,
        default_answer_mode: true,
        require_grounding: true,
        max_sensitivity: "internal",
        allowed_metadata_fields: ["source", "topic"],
        chat_provider_id: "default",
        chat_model: "gpt-4o-mini",
        chat_fallback_models: [],
        prompt_profile_id: "default-grounded",
        daily_token_limit: null,
        monthly_token_limit: null,
        daily_cost_limit_micros: null,
        monthly_cost_limit_micros: null,
        budget_warn_percent: 80,
        budget_exceeded_action: "degrade_to_retrieval",
        revision: 2,
      },
    }),
  ),
  http.put("/api/admin/policies/:tenant_id", async ({ params, request }) => {
    const body = (await request.json()) as Record<string, unknown>;
    return HttpResponse.json({
      policy: { ...body, tenant_id: String(params.tenant_id), revision: 3 },
      global_revision: 6,
    });
  }),
  http.get("/api/admin/revisions", () =>
    HttpResponse.json({
      items: [
        {
          revision: 2,
          kind: "tenant_policy",
          target_id: "tenant-acme",
          payload_json: { quota_max_requests: 300 },
          change_summary: "initial policy",
          actor_subject_fp: "h:subj-1",
          audit_event_id: "audit-r2",
          created_at: "2026-12-26T10:00:00Z",
        },
      ],
    }),
  ),
  http.post("/api/admin/revisions/:rev/rollback", ({ params }) =>
    HttpResponse.json({
      revision: {
        revision: Number(params.rev) + 5,
        kind: "tenant_policy",
        target_id: "tenant-acme",
        payload_json: { quota_max_requests: 300 },
        change_summary: "rollback",
        actor_subject_fp: "h:subj-1",
        audit_event_id: "audit-rb",
        created_at: "2026-12-26T10:10:00Z",
      },
    }),
  ),
  http.get("/api/admin/prompt-profiles", () =>
    HttpResponse.json({
      items: [
        {
          profile_id: "default-grounded",
          name: "Default Grounded",
          system_prompt: "Answer concisely with citations.",
          temperature: 0.1,
          max_context_chars: 12000,
          min_citations: 1,
          revision: 1,
        },
      ],
    }),
  ),
  http.put("/api/admin/prompt-profiles/:id", async ({ params, request }) => {
    const body = (await request.json()) as Record<string, unknown>;
    return HttpResponse.json({
      profile: { ...body, profile_id: String(params.id), revision: 2 },
      global_revision: 7,
    });
  }),
  http.get("/api/admin/embeddings/jobs", () => HttpResponse.json({ items: [] })),
  http.post("/api/admin/embeddings/jobs", () =>
    HttpResponse.json({
      job: {
        job_id: "emb-job-1",
        tenant_id: "tenant-acme",
        mode: "missing_only",
        target_model: "text-embedding-3-small",
        status: "queued",
        total_docs: 3,
        processed_docs: 0,
        failed_docs: 0,
        created_by_fp: "h:subj-1",
        created_at: "2026-12-26T10:00:00Z",
        updated_at: "2026-12-26T10:00:00Z",
      },
    }),
  ),
  http.get("/api/admin/api-keys", () => HttpResponse.json({ items: [] })),
  http.post("/api/admin/api-keys", async ({ request }) => {
    const body = (await request.json()) as {
      tenant_id?: string;
      name?: string;
      permissions?: string[];
      data_scopes?: string[];
    };
    return HttpResponse.json(
      {
        api_key: {
          key_id: "key-mock-1",
          tenant_id: body.tenant_id || "tenant-acme",
          name: body.name || "Mock Key",
          key_prefix: "agx_01020304",
          permissions: body.permissions ?? ["search:read"],
          data_scopes: body.data_scopes ?? ["docs"],
          status: "active",
          created_by_fp: "h:subj-1",
          revision: 1,
          created_at: "2026-12-28T10:00:00Z",
        },
        plaintext_key: "agx_01020304_mocksecret",
        global_revision: 8,
      },
      { status: 201 },
    );
  }),
  http.post("/api/admin/api-keys/:key_id/rotate", ({ params }) =>
    HttpResponse.json({
      revoked_key: {
        key_id: String(params.key_id),
        tenant_id: "tenant-acme",
        name: "Rotated Key",
        key_prefix: "agx_01020304",
        permissions: ["search:read"],
        data_scopes: ["docs"],
        status: "revoked",
        created_by_fp: "h:subj-1",
        revision: 2,
        created_at: "2026-12-28T10:00:00Z",
      },
      api_key: {
        key_id: "key-mock-2",
        tenant_id: "tenant-acme",
        name: "Rotated Key",
        key_prefix: "agx_05060708",
        permissions: ["search:read"],
        data_scopes: ["docs"],
        status: "active",
        created_by_fp: "h:subj-1",
        revision: 1,
        created_at: "2026-12-28T10:05:00Z",
      },
      plaintext_key: "agx_05060708_rotatedmock",
      global_revision: 9,
    }),
  ),
  http.post("/api/admin/api-keys/:key_id/revoke", ({ params }) =>
    HttpResponse.json({
      api_key: {
        key_id: String(params.key_id),
        tenant_id: "tenant-acme",
        name: "Revoked Key",
        key_prefix: "agx_01020304",
        permissions: ["search:read"],
        data_scopes: ["docs"],
        status: "revoked",
        created_by_fp: "h:subj-1",
        revision: 2,
        created_at: "2026-12-28T10:00:00Z",
      },
      global_revision: 10,
    }),
  ),
  http.get("/api/admin/revisions/:revision", ({ params }) =>
    HttpResponse.json({
      revision: {
        revision: Number(params.revision),
        kind: "tenant_policy",
        target_id: "tenant-acme",
        actor_subject_fp: "h:subj-1",
        audit_event_id: "evt-rev-1",
        change_summary: "Update tenant policy",
        created_at: "2026-12-28T09:30:00Z",
        payload_json: {
          max_tasks: Number(params.revision) >= 5 ? 16 : 12,
          chat_model: "gpt-4o-mini",
        },
      },
    }),
  ),
  http.post("/api/admin/control-plane/sync", () =>
    HttpResponse.json({
      enabled: true,
      synced: true,
      changed: true,
      revision: 10,
    }),
  ),
  http.get("/api/kb/documents/:id/chunks", ({ params, request }) => {
    const url = new URL(request.url);
    const limit = Number(url.searchParams.get("limit") ?? "20");
    const offset = Number(url.searchParams.get("offset") ?? "0");
    const docId = String(params.id);
    return HttpResponse.json({
      document_id: docId,
      total: 2,
      embedded_count: 1,
      limit,
      offset,
      chunks: [
        {
          id: `${docId}#0`,
          chunk_index: 0,
          heading_path: "Overview",
          content: "First chunk explaining pre_drain_delay_secs.",
          char_count: 44,
          has_embedding: true,
        },
        {
          id: `${docId}#1`,
          chunk_index: 1,
          heading_path: "Checklist",
          content: "Second chunk pending vector backfill.",
          char_count: 37,
          has_embedding: false,
        },
      ],
    });
  }),
  http.post("/api/admin/reranker/probe", () =>
    HttpResponse.json({
      configured: true,
      reachable: true,
      model: "bge-reranker-v2-m3",
      latency_ms: 19,
      status_code: "200",
    }),
  ),
  http.get("/api/admin/observability", () =>
    HttpResponse.json({
      observability: {
        trace_sample_ratio: 1.0,
        slow_query_threshold_ms: 1000,
        revision: 1,
        updated_at: "2027-01-02T00:00:00Z",
      },
    }),
  ),
  http.put("/api/admin/observability", async ({ request }) => {
    const body = (await request.json()) as {
      trace_sample_ratio: number;
      slow_query_threshold_ms: number;
    };
    return HttpResponse.json({
      observability: {
        trace_sample_ratio: body.trace_sample_ratio,
        slow_query_threshold_ms: body.slow_query_threshold_ms,
        revision: 2,
        updated_at: "2027-01-02T01:00:00Z",
      },
      global_revision: 12,
    });
  }),
  http.get("/api/ops/revoke-dead-letters", () =>
    HttpResponse.json({
      configured: true,
      items: [
        {
          record_id: "0123456789abcdef",
          attempt: 5,
          enqueued_at_unix_ms: 1700000000000,
          dead_lettered_at_unix_ms: 1700000060000,
          replayable: true,
        },
        {
          record_id: "fedcba9876543210",
          attempt: null,
          enqueued_at_unix_ms: null,
          dead_lettered_at_unix_ms: 1699999000000,
          replayable: false,
        },
      ],
    }),
  ),
  http.post("/api/ops/revoke-dead-letters/:record_id/replay", ({ params }) =>
    HttpResponse.json({ replayed: true, record_id: String(params.record_id) }),
  ),
  http.delete("/api/ops/revoke-dead-letters/:record_id", ({ params }) =>
    HttpResponse.json({ purged: true, record_id: String(params.record_id) }),
  ),
  http.get("/api/admin/model-providers", () =>
    HttpResponse.json({
      encryption_configured: true,
      items: [
        {
          provider_id: "deepseek-dyn",
          display_name: "DeepSeek Dynamic",
          endpoint: "https://api.deepseek.com/v1/chat/completions",
          allowed_hosts: ["api.deepseek.com"],
          default_model: "deepseek-chat",
          allowed_models: ["deepseek-chat", "deepseek-reasoner"],
          timeout_secs: 30,
          secret_configured: true,
          enabled: true,
          revision: 1,
          updated_at: "2027-01-02T00:00:00Z",
        },
      ],
    }),
  ),
  http.put("/api/admin/model-providers/:provider_id", async ({ params, request }) => {
    const body = (await request.json()) as Record<string, unknown>;
    return HttpResponse.json({
      provider: {
        provider_id: String(params.provider_id),
        display_name: String(body.display_name ?? params.provider_id),
        endpoint: String(body.endpoint ?? "https://api.example.com/v1/chat/completions"),
        allowed_hosts: Array.isArray(body.allowed_hosts) ? body.allowed_hosts : ["api.example.com"],
        default_model: String(body.default_model ?? "gpt-4o-mini"),
        allowed_models: Array.isArray(body.allowed_models) ? body.allowed_models : ["gpt-4o-mini"],
        timeout_secs: Number(body.timeout_secs ?? 30),
        secret_configured: true,
        enabled: Boolean(body.enabled ?? true),
        revision: Number(body.expected_revision ?? 0) + 1,
        updated_at: "2027-01-02T01:00:00Z",
      },
      global_revision: 15,
    });
  }),
  http.delete("/api/admin/model-providers/:provider_id", ({ params }) =>
    HttpResponse.json({
      deleted: true,
      provider_id: String(params.provider_id),
      global_revision: 16,
    }),
  ),
  http.get("/api/admin/oidc-providers", () =>
    HttpResponse.json({
      encryption_configured: true,
      items: [
        {
          provider_id: "keycloak-dyn",
          display_name: "Keycloak Dynamic SSO",
          issuer: "https://idp.example.com/realms/main",
          client_id: "aginix-console",
          secret_configured: true,
          redirect_uri: "https://console.example.com/auth/oidc/keycloak-dyn/callback",
          allowed_hosts: ["idp.example.com"],
          scopes: ["openid", "profile", "email"],
          groups_claim: "groups",
          enabled: true,
          revision: 1,
          updated_at: "2027-01-02T00:00:00Z",
        },
      ],
    }),
  ),
  http.put("/api/admin/oidc-providers/:provider_id", async ({ params, request }) => {
    const body = (await request.json()) as Record<string, unknown>;
    return HttpResponse.json({
      provider: {
        provider_id: String(params.provider_id),
        display_name: String(body.display_name ?? params.provider_id),
        issuer: String(body.issuer ?? "https://idp.example.com"),
        client_id: String(body.client_id ?? "aginix-client"),
        secret_configured: true,
        redirect_uri: String(
          body.redirect_uri ??
            `https://console.example.com/auth/oidc/${String(params.provider_id)}/callback`,
        ),
        allowed_hosts: Array.isArray(body.allowed_hosts) ? body.allowed_hosts : ["idp.example.com"],
        scopes: Array.isArray(body.scopes) ? body.scopes : ["openid", "profile", "email"],
        groups_claim: String(body.groups_claim ?? "groups"),
        enabled: Boolean(body.enabled ?? true),
        revision: Number(body.expected_revision ?? 0) + 1,
        updated_at: "2027-01-02T01:00:00Z",
      },
      global_revision: 17,
    });
  }),
  http.delete("/api/admin/oidc-providers/:provider_id", ({ params }) =>
    HttpResponse.json({
      deleted: true,
      provider_id: String(params.provider_id),
      global_revision: 18,
    }),
  ),
  http.post("/api/eval/compare", async ({ request }) => {
    const body = (await request.json()) as {
      query?: string;
      answer_mode?: boolean;
      overrides?: { chat_provider_id?: string; chat_model?: string; reranker_enabled?: boolean };
    };
    const modelLabel = body.overrides?.chat_provider_id
      ? `${body.overrides.chat_provider_id}/${body.overrides.chat_model || "default-model"}`
      : "default/gpt-4o-mini";
    const hits = body.overrides?.reranker_enabled === false
      ? [
          {
            document_id: "doc-aginix-security",
            title: "Session Crypto & ACL",
            snippet: "AES-GCM session cookies and tenant ACL pushdown.",
            score: 0.89,
            metadata: { source: "security.md" },
          },
          {
            document_id: "doc-aginix-runtime",
            title: "Aginix Async Runtime",
            snippet: "TokioAsyncExecutor and bounded retrieval.",
            score: 0.82,
            metadata: { source: "runtime.md" },
          },
        ]
      : [
          {
            document_id: "doc-aginix-runtime",
            title: "Aginix Async Runtime",
            snippet: "TokioAsyncExecutor and bounded retrieval.",
            score: 0.96,
            metadata: { source: "runtime.md" },
          },
          {
            document_id: "doc-aginix-security",
            title: "Session Crypto & ACL",
            snippet: "AES-GCM session cookies and tenant ACL pushdown.",
            score: 0.84,
            metadata: { source: "security.md" },
          },
        ];
    return HttpResponse.json({
      request_id: "req-cmp-001",
      trace_id: "0123456789abcdef0123456789abcdef",
      status: "completed",
      stop_reason: "completed",
      grounding: body.answer_mode ? "grounded" : "not_requested",
      answer: body.answer_mode
        ? `[${modelLabel}] Answer for "${body.query ?? ""}" [1].`
        : undefined,
      citations: body.answer_mode
        ? [{ document_id: hits[0].document_id, title: hits[0].title, excerpt: hits[0].snippet }]
        : [],
      hits,
      synthesis_model: modelLabel,
      resource_usage: {
        input_tokens: 180,
        output_tokens: body.answer_mode ? 64 : 0,
        total_tokens: body.answer_mode ? 244 : 180,
      },
    });
  }),
  http.get("/api/eval/datasets", () =>
    HttpResponse.json({
      items: [
        {
          dataset_id: "ds-core-rag",
          tenant_id: "tenant-acme",
          name: "核心 RAG 回归集",
          description: "覆盖运行时与安全架构核心问题",
          cases: [
            { query: "Aginix 异步运行时架构", expected_document_ids: ["doc-aginix-runtime"] },
            { query: "会话加密与租户 ACL 下推", expected_document_ids: ["doc-aginix-security"] },
          ],
          case_count: 2,
          revision: 1,
          updated_at: "2027-01-02T00:00:00Z",
        },
      ],
      total: 1,
      limit: 50,
      offset: 0,
    }),
  ),
  http.put("/api/eval/datasets/:dataset_id", async ({ params, request }) => {
    const body = (await request.json()) as {
      name: string;
      description: string;
      cases: unknown[];
      expected_revision?: number;
    };
    return HttpResponse.json({
      dataset: {
        dataset_id: String(params.dataset_id),
        tenant_id: "tenant-acme",
        name: body.name,
        description: body.description,
        cases: body.cases,
        case_count: body.cases.length,
        revision: (body.expected_revision ?? 0) + 1,
        updated_at: "2027-01-02T01:00:00Z",
      },
    });
  }),
  http.delete("/api/eval/datasets/:dataset_id", ({ params }) =>
    HttpResponse.json({ deleted: true, dataset_id: String(params.dataset_id) }),
  ),
  http.get("/api/eval/runs", () =>
    HttpResponse.json({
      items: [
        {
          run_id: "run-baseline-1",
          dataset_id: "ds-core-rag",
          tenant_id: "tenant-acme",
          label: "Baseline v1 (rerank off)",
          experiment_config: { reranker_enabled: false, answer_mode: true },
          summary: {
            total_cases: 2,
            error_count: 0,
            avg_recall: 0.75,
            hit_rate: 0.8,
            p50_ms: 140,
            p95_ms: 220,
            grounded_rate: 0.8,
          },
          status: "completed",
          created_at: "2027-01-01T10:00:00Z",
        },
        {
          run_id: "run-target-2",
          dataset_id: "ds-core-rag",
          tenant_id: "tenant-acme",
          label: "Experiment v2 (rerank on)",
          experiment_config: { reranker_enabled: true, answer_mode: true },
          summary: {
            total_cases: 2,
            error_count: 0,
            avg_recall: 0.95,
            hit_rate: 1.0,
            p50_ms: 120,
            p95_ms: 185,
            grounded_rate: 1.0,
          },
          status: "completed",
          created_at: "2027-01-02T10:00:00Z",
        },
      ],
      total: 2,
      limit: 50,
      offset: 0,
    }),
  ),
  http.get("/api/eval/runs/:run_id", ({ params }) => {
    const isTarget = String(params.run_id) === "run-target-2";
    return HttpResponse.json({
      run: {
        run_id: String(params.run_id),
        dataset_id: "ds-core-rag",
        tenant_id: "tenant-acme",
        label: isTarget ? "Experiment v2 (rerank on)" : "Baseline v1 (rerank off)",
        summary: isTarget
          ? { total_cases: 2, error_count: 0, avg_recall: 0.95, hit_rate: 1.0, p50_ms: 120, p95_ms: 185, grounded_rate: 1.0 }
          : { total_cases: 2, error_count: 0, avg_recall: 0.75, hit_rate: 0.8, p50_ms: 140, p95_ms: 220, grounded_rate: 0.8 },
        case_outcomes: [
          {
            query_index: 0,
            query: "Aginix 异步运行时架构",
            expected_count: 1,
            matched_count: 1,
            recall: isTarget ? 1.0 : 0.5,
            hit: true,
            status: "completed",
            grounding: "grounded",
            latency_ms: isTarget ? 110 : 140,
            answer_excerpt: isTarget ? "Target grounded answer [1]." : "Baseline answer [1].",
          },
        ],
        status: "completed",
        created_at: "2027-01-02T10:00:00Z",
      },
    });
  }),
  http.post("/api/eval/runs", async ({ request }) => {
    const body = (await request.json()) as Record<string, unknown>;
    return HttpResponse.json({
      run: {
        run_id: "run-saved-99",
        tenant_id: "tenant-acme",
        ...body,
        created_at: "2027-01-02T12:00:00Z",
      },
    });
  }),
  http.delete("/api/eval/runs/:run_id", ({ params }) =>
    HttpResponse.json({ deleted: true, run_id: String(params.run_id) }),
  ),
  http.get("/api/kb/spaces", () =>
    HttpResponse.json({
      items: [
        {
          space_id: "sp_default",
          tenant_id: "tenant-acme",
          data_scope: "docs",
          name: "Default",
          description: "",
          is_default: true,
          default_sensitivity: "internal",
          revision: 1,
          document_count: 2,
          folder_count: 0,
          created_at: "2027-01-02T00:00:00Z",
          updated_at: "2027-01-02T00:00:00Z",
        },
      ],
    }),
  ),
  http.get("/api/kb/spaces/:spaceId/folders", () => HttpResponse.json({ items: [] })),
];
