import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { I18nProvider, type Locale } from "../../i18n";
import { AuthProvider } from "../auth/AuthContext";
import { SearchHistoryProvider } from "../search/SearchHistoryContext";
import { AppRoutes } from "../../app/App";
import type { TenantAPIKeyRecord } from "../../lib/types";
import { mockIdentity } from "../../mocks/handlers";
import { server } from "../../mocks/server";

function renderAt(path: string, locale: Locale = "en-US") {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  server.use(
    http.get("/api/auth/me", () =>
      HttpResponse.json({
        ...mockIdentity,
        permissions: [
          ...mockIdentity.permissions,
          "policy:write",
          "tenant:write",
          "model:read",
          "model:write",
        ],
      }),
    ),
  );
  return render(
    <QueryClientProvider client={queryClient}>
      <I18nProvider initialLocale={locale}>
        <SearchHistoryProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={[path]}>
              <AppRoutes />
            </MemoryRouter>
          </AuthProvider>
        </SearchHistoryProvider>
      </I18nProvider>
    </QueryClientProvider>,
  );
}

describe("Control Plane Admin Modules (/tenants, /policies, /models)", () => {
  it("renders tenant registry and live permission merge simulator on /tenants", async () => {
    const user = userEvent.setup();
    renderAt("/tenants", "en-US");

    expect(await screen.findByText("Acme Corp")).toBeInTheDocument();
    const simInput = screen.getByPlaceholderText(/acme-platform, acme-eng/);
    await user.type(simInput, "acme-eng");
    expect(
      await screen.findByText(/search:read, policy:read, policy:write, tenant:write/),
    ).toBeInTheDocument();

    // Major #7: typing multiple characters into GitHub Org input must not unmount/lose focus.
    await user.click(screen.getByRole("button", { name: "Add Mapping" }));
    const orgInputs = screen.getAllByLabelText("GitHub Org") as HTMLInputElement[];
    const newOrgInput = orgInputs[orgInputs.length - 1];
    await user.click(newOrgInput);
    await user.type(newOrgInput, "brand-new-org");
    expect(newOrgInput).toHaveFocus();
    expect(newOrgInput.value).toBe("brand-new-org");
  });

  it("falls back to static baseline tenants on /tenants when dynamic registry is empty", async () => {
    server.use(
      http.get("/api/admin/tenants", () => HttpResponse.json({ items: [] })),
      http.get("/api/admin/org-mappings", () => HttpResponse.json({ items: [], revision: 0 })),
    );
    renderAt("/tenants", "en-US");

    expect(await screen.findByText("Static Config")).toBeInTheDocument();
    expect(screen.getAllByText("tenant-acme").length).toBeGreaterThanOrEqual(1);
  });

  it("publishes tenant policy changes and supports confirmed rollback on /policies", async () => {
    const user = userEvent.setup();
    let opsConfigFetches = 0;
    server.use(
      http.get("/api/ops/config", () => {
        opsConfigFetches += 1;
        return HttpResponse.json({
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
          trusted_proxy_enabled: false,
          allowed_authorities: [],
          search_backend_name: "pgvector-search",
          search_secret_source: "env:<redacted>",
          redis_topology: "standalone",
          redis_tls: false,
          quota_window_secs: 60,
          quota_max_requests: 600,
          quota_max_active: 32,
          synthesis_enabled: true,
          synthesis_model: "gpt-4o-mini",
          synthesis_secret_source: "env:<redacted>",
          synthesis_providers: [],
          control_plane_enabled: true,
          control_plane_revision: 5,
          control_plane_sync_lag_secs: 1,
          global_hard_ceilings: {
            max_iterations: 4,
            max_tasks: 16,
            max_candidates: 100,
            max_limit: 50,
            quota_window_secs: 60,
            quota_max_requests: 600,
            quota_max_active: 32,
            require_grounding: true,
          },
          audit_backend: "http",
          audit_secret_source: "env:<redacted>",
          revoke_outbox_backend: "redis",
          policy_version: "policy-v1",
          organization_mappings: [
            {
              organization: "ops-org",
              tenant_id: "tenant-ops",
              permissions: ["search:read"],
              data_scopes: ["docs"],
            },
          ],
        });
      }),
    );
    renderAt("/policies", "en-US");

    expect(await screen.findByText("Tenant Policy Center & Rollback")).toBeInTheDocument();
    // Wait for static catalog to hydrate options including tenant-ops.
    await screen.findByRole("option", { name: "tenant-ops" });
    const initialOpsFetches = opsConfigFetches;
    const tenantSelect = screen.getByLabelText("Target Tenant") as HTMLSelectElement;
    await user.selectOptions(tenantSelect, "tenant-ops");
    // Minor #9: switching selected tenant must not re-fetch static catalog (/api/ops/config).
    expect(opsConfigFetches).toBe(initialOpsFetches);

    await user.click(screen.getByRole("button", { name: "Publish & Sync Policy" }));
    expect(await screen.findByText(/global revision r6/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Rollback" }));
    const dialogButtons = await screen.findAllByRole("button", { name: "Rollback" });
    await user.click(dialogButtons[dialogButtons.length - 1]);
    expect(await screen.findByText(/global revision r7/)).toBeInTheDocument();
  });

  it("probes Chat and Embedding models and starts vector backfill jobs on /models", async () => {
    const user = userEvent.setup();
    renderAt("/models", "en-US");

    expect(await screen.findByText("Default OpenAI")).toBeInTheDocument();
    const probeButtons = screen.getAllByRole("button", { name: "Test Connectivity" });
    await user.click(probeButtons[0]);
    expect(await screen.findByText(/Healthy \(88 ms\)/)).toBeInTheDocument();
    await user.click(probeButtons[1]);
    expect(await screen.findByText(/1536 dims/)).toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: "Vector Backfill Jobs" }));
    await user.click(screen.getByRole("button", { name: "Start Vector Job" }));
    expect(await screen.findByText(/emb-job-1/)).toBeInTheDocument();
  });

  it("creates, displays once and clears plaintext API keys on close, rotates, and revokes with confirmation on /tenants", async () => {
    let revokedKeyId = "";
    let rotatedKeyId = "";
    let keysState: TenantAPIKeyRecord[] = [
      {
        key_id: "key-existing",
        tenant_id: "tenant-acme",
        name: "Existing CI Key",
        key_prefix: "agx_11223344",
        permissions: ["search:read"],
        data_scopes: ["docs"],
        status: "active" as const,
        expires_at: null,
        last_used_at: null,
        created_by_fp: "h:admin",
        revision: 1,
        created_at: "2026-12-26T10:00:00Z",
      },
    ];

    server.use(
      http.get("/api/admin/api-keys", () => HttpResponse.json({ items: keysState })),
      http.post("/api/admin/api-keys", async ({ request }) => {
        const body = (await request.json()) as {
          tenant_id: string;
          name: string;
          permissions: string[];
          data_scopes: string[];
        };
        const created = {
          key_id: "key-new-1",
          tenant_id: body.tenant_id || "tenant-acme",
          name: body.name,
          key_prefix: "agx_deadbeef",
          permissions: body.permissions,
          data_scopes: body.data_scopes,
          status: "active" as const,
          expires_at: null,
          last_used_at: null,
          created_by_fp: "h:admin",
          revision: 1,
          created_at: "2026-12-28T10:00:00Z",
        };
        keysState = [created, ...keysState];
        return HttpResponse.json(
          {
            api_key: created,
            plaintext_key: "agx_deadbeef_ONCE_ONLY_SECRET_TOKEN",
            global_revision: 9,
          },
          { status: 201 },
        );
      }),
      http.post("/api/admin/api-keys/:key_id/rotate", ({ params }) => {
        rotatedKeyId = String(params.key_id);
        const prev = keysState.find((k) => k.key_id === rotatedKeyId);
        const rotated: TenantAPIKeyRecord = {
          key_id: "key-rotated-1",
          tenant_id: prev?.tenant_id ?? "tenant-acme",
          name: prev?.name ?? "Ingestion Worker",
          key_prefix: "agx_99887766",
          permissions: prev?.permissions ?? ["search:read"],
          data_scopes: prev?.data_scopes ?? ["docs"],
          status: "active",
          expires_at: null,
          last_used_at: null,
          created_by_fp: "h:admin",
          revision: 1,
          created_at: "2026-12-28T10:05:00Z",
        };
        keysState = [
          rotated,
          ...keysState.map((k) =>
            k.key_id === rotatedKeyId ? { ...k, status: "revoked" as const, revision: k.revision + 1 } : k,
          ),
        ];
        return HttpResponse.json({
          revoked_key: { ...prev, status: "revoked", revision: (prev?.revision ?? 1) + 1 },
          api_key: rotated,
          plaintext_key: "agx_99887766_ROTATED_ONCE_ONLY_SECRET",
          global_revision: 10,
        });
      }),
      http.post("/api/admin/api-keys/:key_id/revoke", ({ params }) => {
        revokedKeyId = String(params.key_id);
        keysState = keysState.map((k) =>
          k.key_id === revokedKeyId ? { ...k, status: "revoked" as const, revision: k.revision + 1 } : k,
        );
        const target = keysState.find((k) => k.key_id === revokedKeyId);
        return HttpResponse.json({ api_key: target, global_revision: 11 });
      }),
    );

    const user = userEvent.setup();
    renderAt("/tenants", "en-US");

    expect(await screen.findByText("Acme Corp")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Tenant API Keys" }));
    expect(await screen.findByText("agx_11223344")).toBeInTheDocument();

    // Create a new API key and verify one-time plaintext reveal.
    await user.type(screen.getByLabelText("Key Name"), "Ingestion Worker");
    await user.click(screen.getByRole("button", { name: "Create API Key" }));

    expect(await screen.findByText("agx_deadbeef_ONCE_ONLY_SECRET_TOKEN")).toBeInTheDocument();

    // Closing the modal MUST immediately clear plaintext from DOM and state.
    await user.click(screen.getByRole("button", { name: "I Have Copied It" }));
    expect(screen.queryByText("agx_deadbeef_ONCE_ONLY_SECRET_TOKEN")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain("agx_deadbeef_ONCE_ONLY_SECRET_TOKEN");

    // Rotate reveals new plaintext key once and clears it immediately on close.
    const rotateButtons = screen.getAllByRole("button", { name: "Rotate" });
    await user.click(rotateButtons[0]);
    expect(rotatedKeyId).toBe("key-new-1");
    expect(await screen.findByText("agx_99887766_ROTATED_ONCE_ONLY_SECRET")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "I Have Copied It" }));
    expect(screen.queryByText("agx_99887766_ROTATED_ONCE_ONLY_SECRET")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain("agx_99887766_ROTATED_ONCE_ONLY_SECRET");

    // Two-step confirmation revoke.
    const revokeButtons = screen.getAllByRole("button", { name: "Revoke" });
    await user.click(revokeButtons[0]);
    expect(await screen.findByText(/immediately invalidate/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Confirm Revoke" }));
    expect(revokedKeyId).toBe("key-rotated-1");
  });

  it("manages ordered fallback model chain and token/cost budget policy validation on /policies", async () => {
    const capturedPutBodies: Record<string, unknown>[] = [];
    server.use(
      http.get("/api/admin/models", () =>
        HttpResponse.json({
          chat_providers: [
            {
              provider_id: "primary",
              display_name: "Primary OpenAI",
              default_model: "gpt-4o-mini",
              allowed_models: ["gpt-4o-mini", "gpt-4.1-mini"],
              secret_source: "env:<redacted>",
              timeout_secs: 15,
            },
            {
              provider_id: "backup",
              display_name: "Backup OpenAI",
              default_model: "gpt-4o",
              allowed_models: ["gpt-4o", "gpt-4o-mini"],
              secret_source: "env:<redacted>",
              timeout_secs: 15,
            },
          ],
          active_tenant_model: { provider_id: "primary", model: "gpt-4o-mini" },
          synthesis_enabled: true,
          embedding: { configured: true, enabled: true, model: "text-embedding-3-small" },
          control_plane_enabled: true,
        }),
      ),
      http.put("/api/admin/policies/:tenant_id", async ({ params, request }) => {
        const body = (await request.json()) as Record<string, unknown>;
        capturedPutBodies.push(body);
        return HttpResponse.json({
          policy: { ...body, tenant_id: String(params.tenant_id), revision: 4 },
          global_revision: 12,
        });
      }),
    );

    const user = userEvent.setup();
    renderAt("/policies", "en-US");

    expect(await screen.findByText("Tenant Policy Center & Rollback")).toBeInTheDocument();

    // Add two fallback models and reorder them.
    await user.click(screen.getByRole("button", { name: "Add Fallback Model" }));
    await user.click(screen.getByRole("button", { name: "Add Fallback Model" }));
    const fbProviderSelects = screen.getAllByLabelText("Fallback Provider");
    const fbModelSelects = screen.getAllByLabelText("Fallback Model");
    await user.selectOptions(fbProviderSelects[0], "primary");
    await user.selectOptions(fbModelSelects[0], "gpt-4.1-mini");
    await user.selectOptions(fbProviderSelects[1], "backup");
    await user.selectOptions(fbModelSelects[1], "gpt-4o");

    // Move second fallback up so backup/gpt-4o comes first.
    const moveUpButtons = screen.getAllByRole("button", { name: "Move Up" });
    await user.click(moveUpButtons[1]);

    // Enter budget limits and reject_429 action.
    const dailyTokInput = screen.getByLabelText("Daily Token Limit");
    await user.clear(dailyTokInput);
    await user.type(dailyTokInput, "50000");
    const dailyCostInput = screen.getByLabelText("Daily Cost Limit (USD)");
    await user.clear(dailyCostInput);
    await user.type(dailyCostInput, "2.5");
    const warnInput = screen.getByLabelText("Warning Threshold (%)");
    await user.clear(warnInput);
    await user.type(warnInput, "100");
    await user.click(screen.getByRole("button", { name: "Publish & Sync Policy" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/between 1 and 99/i);
    expect(capturedPutBodies).toHaveLength(0);

    await user.clear(warnInput);
    await user.type(warnInput, "75");
    await user.selectOptions(screen.getByLabelText("Budget Exceeded Action"), "reject_429");

    await user.click(screen.getByRole("button", { name: "Publish & Sync Policy" }));
    expect(await screen.findByText(/global revision r12/)).toBeInTheDocument();

    expect(capturedPutBodies).toHaveLength(1);
    const capturedPutBody = capturedPutBodies[0];
    expect(capturedPutBody.chat_fallback_models).toEqual([
      { provider_id: "backup", model: "gpt-4o" },
      { provider_id: "primary", model: "gpt-4.1-mini" },
    ]);
    expect(capturedPutBody.daily_token_limit).toBe(50000);
    expect(capturedPutBody.daily_cost_limit_micros).toBe(2500000);
    expect(capturedPutBody.budget_warn_percent).toBe(75);
    expect(capturedPutBody.budget_exceeded_action).toBe("reject_429");
  });

  it("displays and updates model unit pricing on /models", async () => {
    const capturedPricingPuts: Record<string, unknown>[] = [];
    server.use(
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
        capturedPricingPuts.push(body);
        return HttpResponse.json({
          pricing: body,
          global_revision: 15,
        });
      }),
    );

    const user = userEvent.setup();
    renderAt("/models", "en-US");

    expect(await screen.findByText("$0.15 / 1M")).toBeInTheDocument();
    const inputPrice = screen.getByLabelText("Input Price (USD / 1M tokens)");
    const outputPrice = screen.getByLabelText("Output Price (USD / 1M tokens)");
    await user.clear(inputPrice);
    await user.type(inputPrice, "2.5");
    await user.clear(outputPrice);
    await user.type(outputPrice, "10");
    await user.click(screen.getByRole("button", { name: "Save Pricing" }));

    expect(await screen.findByText(/global revision r15/)).toBeInTheDocument();
    expect(capturedPricingPuts).toHaveLength(1);
    expect(capturedPricingPuts[0].input_cost_per_million_micros).toBe(2500000);
    expect(capturedPricingPuts[0].output_cost_per_million_micros).toBe(10000000);
  });

  it("opens revision diff drawer and triggers on-demand control-plane sync on /policies", async () => {
    server.use(
      http.get("/api/admin/revisions", () =>
        HttpResponse.json({
          items: [
            {
              revision: 9,
              kind: "api_key",
              target_id: "key-1",
              change_summary: "Create unrelated key",
              actor_subject_fp: "h:subj-1",
              audit_event_id: "evt-9",
              created_at: "2026-12-28T10:00:00Z",
            },
            {
              revision: 6,
              kind: "tenant_policy",
              target_id: "tenant-acme",
              change_summary: "Raise max_tasks to 16",
              actor_subject_fp: "h:subj-1",
              audit_event_id: "evt-6",
              created_at: "2026-12-28T09:45:00Z",
            },
            {
              revision: 4,
              kind: "tenant_policy",
              target_id: "tenant-acme",
              change_summary: "Initial policy",
              actor_subject_fp: "h:subj-1",
              audit_event_id: "evt-4",
              created_at: "2026-12-28T09:30:00Z",
            },
          ],
        }),
      ),
    );
    const user = userEvent.setup();
    renderAt("/policies", "zh-CN");

    const diffButtons = await screen.findAllByRole("button", { name: "查看 Diff" });
    // Click older tenant_policy revision (#4): must diff against latest same-target (#6), not api_key (#9).
    await user.click(diffButtons[2]);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("修订 #4 变更对比")).toBeInTheDocument();
    expect(within(dialog).getByText("max_tasks")).toBeInTheDocument();
    expect(within(dialog).getByText("12")).toBeInTheDocument();
    expect(within(dialog).getByText("16")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "立即同步到运行时" }));
    expect(await screen.findByText(/控制面已同步至最新快照/)).toBeInTheDocument();

    // When aginix-server returns HTTP 200 with enabled=false/synced=false, UI must show unavailable warning.
    server.use(
      http.post("/api/admin/control-plane/sync", () =>
        HttpResponse.json({ enabled: false, synced: false, revision: 0 }),
      ),
    );
    await user.click(screen.getByRole("button", { name: "立即同步到运行时" }));
    expect(await screen.findByText(/未启用控制面即时同步/)).toBeInTheDocument();
  });

  it("navigates from /tenants to /audit with prefilled kind query parameter", async () => {
    const user = userEvent.setup();
    renderAt("/tenants", "zh-CN");

    const auditLink = await screen.findByRole("link", { name: "查看审计" });
    expect(auditLink).toHaveAttribute("href", "/audit?kind=mutation");
    await user.click(auditLink);
    expect(
      await screen.findByRole("heading", { level: 1, name: "合规审计日志" }),
    ).toBeInTheDocument();
  });

  it("probes reranker on /models and saves tenant reranker & chunking governance on /policies", async () => {
    let capturedPolicyPut: Record<string, unknown> | null = null;
    server.use(
      http.put("/api/admin/policies/:tenant_id", async ({ request }) => {
        capturedPolicyPut = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          policy: {
            tenant_id: "tenant-acme",
            default_answer_mode: false,
            require_grounding: true,
            max_sensitivity: "internal",
            allowed_metadata_fields: ["source", "topic"],
            revision: 2,
            ...capturedPolicyPut,
          },
          global_revision: 13,
        });
      }),
    );
    const user = userEvent.setup();
    renderAt("/models", "zh-CN");

    const probeBtn = await screen.findByRole("button", { name: "探测 Reranker" });
    await user.click(probeBtn);
    expect(await screen.findByText(/探测成功 · 19 ms/)).toBeInTheDocument();

    await user.click(screen.getAllByRole("link", { name: "策略中心" })[0]);
    const modeSelect = await screen.findByLabelText("租户 Reranker 开关");
    await user.selectOptions(modeSelect, "off");
    const topNInput = screen.getByLabelText("Reranker Top-N（1..100）");
    await user.clear(topNInput);
    await user.type(topNInput, "8");
    const maxCharsInput = screen.getByLabelText("默认分块最大字符数（100..4000）");
    const overlapInput = screen.getByLabelText("默认分块重叠字符数（0..1000）");
    await user.clear(maxCharsInput);
    await user.type(maxCharsInput, "600");
    await user.clear(overlapInput);
    await user.type(overlapInput, "600");
    await user.click(screen.getByRole("button", { name: "发布策略并热同步" }));
    expect(await screen.findByText("分块重叠字符数必须小于最大字符数。")).toBeInTheDocument();
    expect(capturedPolicyPut).toBeNull();

    await user.clear(overlapInput);
    await user.type(overlapInput, "90");
    await user.click(screen.getByRole("button", { name: "发布策略并热同步" }));
    expect(await screen.findByText(/已保存并触发集群热同步（全局版本 r13）/)).toBeInTheDocument();
    expect(capturedPolicyPut).not.toBeNull();
    expect(capturedPolicyPut!.reranker_enabled).toBe(false);
    expect(capturedPolicyPut!.reranker_top_n).toBe(8);
    expect(capturedPolicyPut!.chunk_max_chars).toBe(600);
    expect(capturedPolicyPut!.chunk_overlap_chars).toBe(90);
  });

  it("manages dynamic chat model providers on /models with blank-secret preservation and delete confirmation", async () => {
    let capturedPut: Record<string, unknown> | null = null;
    let deletedId = "";
    server.use(
      http.put("/api/admin/model-providers/:provider_id", async ({ params, request }) => {
        capturedPut = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          provider: {
            provider_id: String(params.provider_id),
            display_name: String(capturedPut.display_name ?? ""),
            endpoint: String(capturedPut.endpoint ?? ""),
            allowed_hosts: (capturedPut.allowed_hosts as string[]) ?? [],
            default_model: String(capturedPut.default_model ?? ""),
            allowed_models: (capturedPut.allowed_models as string[]) ?? [],
            timeout_secs: Number(capturedPut.timeout_secs ?? 30),
            secret_configured: true,
            enabled: Boolean(capturedPut.enabled ?? true),
            revision: 2,
          },
          global_revision: 21,
        });
      }),
      http.delete("/api/admin/model-providers/:provider_id", ({ params }) => {
        deletedId = String(params.provider_id);
        return HttpResponse.json({ deleted: true, provider_id: deletedId, global_revision: 22 });
      }),
    );

    const user = userEvent.setup();
    renderAt("/models", "zh-CN");

    expect(await screen.findByText("DeepSeek Dynamic")).toBeInTheDocument();
    // Edit existing dynamic provider leaving API Key blank -> api_key omitted from PUT payload
    await user.click(screen.getByRole("button", { name: "编辑" }));
    const displayNameInput = screen.getByLabelText("显示名称");
    await user.clear(displayNameInput);
    await user.type(displayNameInput, "DeepSeek Dynamic V2");
    await user.click(screen.getByRole("button", { name: "保存" }));
    expect(
      await screen.findByText(/动态 Model 提供方 deepseek-dyn 已保存（全局修订 #21）/),
    ).toBeInTheDocument();
    expect(capturedPut).not.toBeNull();
    expect(capturedPut!.display_name).toBe("DeepSeek Dynamic V2");
    expect("api_key" in capturedPut!).toBe(false);

    // Delete dynamic provider with confirmation dialog
    await user.click(screen.getByRole("button", { name: "删除" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("确认删除动态 Model 提供方 deepseek-dyn");
    await user.click(within(dialog).getByRole("button", { name: "删除" }));
    expect(
      await screen.findByText(/动态 Model 提供方 deepseek-dyn 已删除（全局修订 #22）/),
    ).toBeInTheDocument();
    expect(deletedId).toBe("deepseek-dyn");
  });

  it("manages dynamic OIDC providers on /tenants and displays 503 encryption warning when unconfigured", async () => {
    let capturedOidcPut: Record<string, unknown> | null = null;
    let deletedOidcId = "";
    server.use(
      http.put("/api/admin/oidc-providers/:provider_id", async ({ params, request }) => {
        capturedOidcPut = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          provider: {
            provider_id: String(params.provider_id),
            display_name: String(capturedOidcPut.display_name ?? ""),
            issuer: String(capturedOidcPut.issuer ?? ""),
            client_id: String(capturedOidcPut.client_id ?? ""),
            secret_configured: true,
            redirect_uri: String(capturedOidcPut.redirect_uri ?? ""),
            allowed_hosts: (capturedOidcPut.allowed_hosts as string[]) ?? [],
            scopes: (capturedOidcPut.scopes as string[]) ?? ["openid"],
            groups_claim: String(capturedOidcPut.groups_claim ?? "groups"),
            enabled: Boolean(capturedOidcPut.enabled ?? true),
            revision: 2,
          },
          global_revision: 31,
        });
      }),
      http.delete("/api/admin/oidc-providers/:provider_id", ({ params }) => {
        deletedOidcId = String(params.provider_id);
        return HttpResponse.json({
          deleted: true,
          provider_id: deletedOidcId,
          global_revision: 32,
        });
      }),
    );

    const user = userEvent.setup();
    renderAt("/tenants", "zh-CN");

    const oidcTab = await screen.findByRole("tab", { name: "OIDC SSO 提供方" });
    await user.click(oidcTab);
    expect(await screen.findByText("Keycloak Dynamic SSO")).toBeInTheDocument();

    // Edit OIDC provider leaving Client Secret blank -> client_secret omitted
    await user.click(screen.getByRole("button", { name: "编辑" }));
    const displayInput = screen.getByLabelText("显示名称");
    await user.clear(displayInput);
    await user.type(displayInput, "Keycloak SSO Updated");
    await user.click(screen.getByRole("button", { name: "保存" }));
    expect(
      await screen.findByText(/动态 OIDC 提供方 keycloak-dyn 已保存（全局修订 #31）/),
    ).toBeInTheDocument();
    expect(capturedOidcPut).not.toBeNull();
    expect("client_secret" in capturedOidcPut!).toBe(false);

    // Delete OIDC provider with confirmation
    await user.click(screen.getByRole("button", { name: "删除" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "删除" }));
    expect(
      await screen.findByText(/动态 OIDC 提供方 keycloak-dyn 已删除（全局修订 #32）/),
    ).toBeInTheDocument();
    expect(deletedOidcId).toBe("keycloak-dyn");

    // Verify encryption_configured: false shows 503 protection notice and disables Add button
    server.use(
      http.get("/api/admin/oidc-providers", () =>
        HttpResponse.json({ encryption_configured: false, items: [] }),
      ),
    );
    await user.click(screen.getByRole("button", { name: "刷新看板" }));
    expect(
      await screen.findByText(/服务端未配置 provider_secrets_aes_key_ref/),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "新增 OIDC 提供方" })).toBeDisabled();
  });
});
