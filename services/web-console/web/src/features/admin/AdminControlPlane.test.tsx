import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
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
});
