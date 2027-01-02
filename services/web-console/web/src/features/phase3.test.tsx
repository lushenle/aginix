import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { AppRoutes } from "../app/App";
import { I18nProvider, type Locale } from "../i18n";
import { server } from "../mocks/server";
import { AuthProvider } from "./auth/AuthContext";
import { formatMicrosPerMillion, parseNonNegativeUsdToMicros } from "./admin/ModelsPage";
import { parseOptionalUsdToMicros } from "./admin/PoliciesPage";
import { SearchHistoryProvider, useSearchHistory } from "./search/SearchHistoryContext";

function TestAuthBridge({ children }: { children: ReactNode }) {
  const { clearHistory } = useSearchHistory();
  return <AuthProvider onSignedOut={clearHistory}>{children}</AuthProvider>;
}

function renderAt(path: string, locale: Locale = "zh-CN") {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  document.cookie = "aginix_console_csrf=test-csrf-token; Path=/";
  return render(
    <QueryClientProvider client={queryClient}>
      <I18nProvider initialLocale={locale}>
        <SearchHistoryProvider>
          <TestAuthBridge>
            <MemoryRouter initialEntries={[path]}>
              <AppRoutes />
            </MemoryRouter>
          </TestAuthBridge>
        </SearchHistoryProvider>
      </I18nProvider>
    </QueryClientProvider>,
  );
}

describe("Phase 3 Platform Ops (/ops) and Evaluation Workbench (/eval)", () => {
  it("displays Prometheus source badge, revoke dead-letter alert, and redacted config on /ops", async () => {
    renderAt("/ops", "zh-CN");

    expect(await screen.findByText("数据源：Prometheus 集群聚合")).toBeInTheDocument();
    expect(screen.getByText(/检测到 2 条撤销死信记录/)).toBeInTheDocument();
    expect(screen.getByText("320")).toBeInTheDocument();
    expect(await screen.findByText("file:<redacted>")).toBeInTheDocument();
  });

  it("runs evaluation with default answer_mode=false, rejects >100 cases, and auto-pauses on 429", async () => {
    let seenAnswerModes: boolean[] = [];
    let callCount = 0;
    server.use(
      http.post("/api/search", async ({ request }) => {
        const body = (await request.json()) as { answer_mode?: boolean };
        seenAnswerModes.push(Boolean(body.answer_mode));
        callCount += 1;
        if (callCount === 2) {
          return HttpResponse.json(
            { error: { code: "budget_exceeded", retryable: true } },
            { status: 429 },
          );
        }
        return HttpResponse.json({
          request_id: "req-eval-1",
          trace_id: "trace-eval-1",
          hits: [
            {
              id: "h:doc-aginix-runtime",
              title: "Drain",
              content: "Body",
              metadata: {},
              score: 0.9,
            },
          ],
          answer: null,
          citations: [],
          grounding: "not_requested",
          status: "completed",
          stop_reason: "target_reached",
          error: null,
        });
      }),
    );

    const user = userEvent.setup();
    renderAt("/eval", "en-US");

    expect(await screen.findByRole("heading", { name: "Online Evaluation Workbench" })).toBeInTheDocument();
    // Cost guardrail: answer_mode defaults to off (0 LLM calls).
    expect(screen.getByText(/estimated LLM synthesis calls: 0/)).toBeInTheDocument();

    // Set pacing to 0 for instant unit test and run sample 2 cases; 2nd returns 429 and pauses.
    const pacingInput = screen.getByLabelText("Pacing (ms)");
    await user.clear(pacingInput);
    await user.type(pacingInput, "0");
    await user.click(screen.getByRole("button", { name: "Run Evaluation" }));

    expect(await screen.findByText(/HTTP 429 rate limit encountered/)).toBeInTheDocument();
    expect(seenAnswerModes).toEqual([false, false]);
    // Raw expected_document_ids ("doc-aginix-runtime") must match redacted hit ("h:doc-aginix-runtime") via /api/eval/fingerprints.
    expect(screen.getByText("100% (1/1)")).toBeInTheDocument();

    // Submitting >100 cases must be rejected before calling /api/search.
    const oversized = Array.from({ length: 101 }, (_, i) => ({
      query: `q-${i}`,
      expected_document_ids: ["d1"],
    }));
    seenAnswerModes = [];
    const textarea = screen.getByLabelText(/Evaluation Dataset JSON/);
    await user.clear(textarea);
    await user.paste(JSON.stringify(oversized));
    await user.click(screen.getByRole("button", { name: "Run Evaluation" }));
    expect(await screen.findByText(/Maximum 100 cases per evaluation run/)).toBeInTheDocument();
    expect(seenAnswerModes).toEqual([]);
  });

  it("renders daily/monthly token usage, estimated USD cost, budget progress, and breakdowns on /quota", async () => {
    const today = new Date().toISOString().slice(0, 10);
    server.use(
      http.get("/api/v1/quota/usage", () =>
        HttpResponse.json({
          tenant_id: "tenant-acme",
          from: "2026-12-01",
          to: today,
          input_tokens: 120000,
          output_tokens: 30000,
          total_tokens: 150000,
          cost_micros: 2450000,
          request_count: 42,
          by_date: [
            {
              date: today,
              input_tokens: 20000,
              output_tokens: 5000,
              total_tokens: 25000,
              cost_micros: 450000,
              request_count: 8,
            },
          ],
          by_model: [
            {
              provider_id: "default",
              model: "gpt-4o-mini",
              input_tokens: 120000,
              output_tokens: 30000,
              total_tokens: 150000,
              cost_micros: 2450000,
              request_count: 42,
            },
          ],
        }),
      ),
      http.get("/api/admin/policies/:tenant_id", () =>
        HttpResponse.json({
          tenant_id: "tenant-acme",
          policy: {
            tenant_id: "tenant-acme",
            default_answer_mode: true,
            require_grounding: true,
            max_sensitivity: "internal",
            allowed_metadata_fields: ["source"],
            daily_token_limit: 50000,
            monthly_token_limit: 500000,
            daily_cost_limit_micros: 1000000,
            monthly_cost_limit_micros: 10000000,
            budget_warn_percent: 80,
            budget_exceeded_action: "degrade_to_retrieval",
            revision: 3,
          },
        }),
      ),
    );

    renderAt("/quota", "en-US");

    expect((await screen.findAllByText("$2.4500")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("$0.4500").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("gpt-4o-mini")).toBeInTheDocument();
    expect(screen.getAllByText("150,000").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/50%/)).toBeInTheDocument();
  });

  it("distinguishes control_plane_not_configured from real usage fetch errors on /quota", async () => {
    server.use(
      http.get("/api/v1/quota/usage", () =>
        HttpResponse.json({ error: "control_plane_not_configured" }, { status: 503 }),
      ),
    );

    const first = renderAt("/quota", "en-US");
    expect(
      await screen.findByText("Control-plane usage ledger is not configured."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    first.unmount();

    server.use(
      http.get("/api/v1/quota/usage", () =>
        HttpResponse.json({ error: "gateway_unavailable" }, { status: 503 }),
      ),
    );

    renderAt("/quota", "en-US");
    expect(await screen.findByRole("alert")).toHaveTextContent(/gateway_unavailable/);
    expect(
      screen.queryByText("Control-plane usage ledger is not configured."),
    ).not.toBeInTheDocument();
  });

  it("formats and parses micro-USD values with exact integer math without precision loss", async () => {
    expect(formatMicrosPerMillion(1_000_001)).toBe("1.000001");
    expect(formatMicrosPerMillion(1_000_000)).toBe("1.00");
    expect(formatMicrosPerMillion(150_000)).toBe("0.15");
    expect(formatMicrosPerMillion(1)).toBe("0.000001");
    expect(formatMicrosPerMillion(0)).toBe("0.00");

    expect(parseNonNegativeUsdToMicros("0")).toEqual({ valid: true, value: 0 });
    expect(parseNonNegativeUsdToMicros("1.000001")).toEqual({ valid: true, value: 1_000_001 });
    expect(parseNonNegativeUsdToMicros("19.99")).toEqual({ valid: true, value: 19_990_000 });
    expect(parseNonNegativeUsdToMicros("1.0000001").valid).toBe(false);
    expect(parseNonNegativeUsdToMicros("-1").valid).toBe(false);
    expect(parseNonNegativeUsdToMicros("1e-5").valid).toBe(false);
    expect(parseNonNegativeUsdToMicros("9007199254.740992").valid).toBe(false);

    expect(parseOptionalUsdToMicros("")).toEqual({ valid: true, value: null });
    expect(parseOptionalUsdToMicros("0").valid).toBe(false);
    expect(parseOptionalUsdToMicros("1.000001")).toEqual({ valid: true, value: 1_000_001 });
    expect(parseOptionalUsdToMicros("2.500000")).toEqual({ valid: true, value: 2_500_000 });
    expect(parseOptionalUsdToMicros("0.0000001").valid).toBe(false);

    server.use(
      http.get("/api/admin/model-pricing", () =>
        HttpResponse.json({
          items: [
            {
              provider_id: "default",
              model: "micro-precise-model",
              input_cost_per_million_micros: 1_000_001,
              output_cost_per_million_micros: 2_000_000,
            },
          ],
        }),
      ),
    );

    renderAt("/models", "en-US");
    expect(await screen.findByText("$1.000001 / 1M")).toBeInTheDocument();
    expect(screen.getByText("$2.00 / 1M")).toBeInTheDocument();
  });

  it("renders Grafana link on /ops only when grafana_url is configured", async () => {
    server.use(
      http.get("/api/auth/config", () =>
        HttpResponse.json({
          github_enabled: true,
          github_oauth_enabled: true,
          oidc_providers: [],
          dev_session_login_enabled: true,
          env: "local",
          grafana_url: "/grafana",
        }),
      ),
    );
    renderAt("/ops", "zh-CN");
    const grafanaLink = await screen.findByRole("link", { name: "打开 Grafana 大盘" });
    expect(grafanaLink).toHaveAttribute("href", "/grafana");
    expect(grafanaLink).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("manages OAuth revoke DLQ with confirmation modal and saves dynamic observability settings on /ops", async () => {
    server.use(
      http.get("/api/auth/me", () =>
        HttpResponse.json({
          subject_fingerprint: "h:ops-admin",
          tenant_fingerprint: "h:tenant-acme",
          tenant_id: "tenant-acme",
          permissions: ["ops:read", "policy:read", "policy:write"],
          data_scopes: ["docs"],
          policy_version: "policy-v1",
          authentication_source: "github-oauth",
          expires_at_unix_secs: Math.floor(Date.now() / 1000) + 3600,
        }),
      ),
    );
    const user = userEvent.setup();
    renderAt("/ops", "zh-CN");

    // Redacted DLQ list rendered; legacy entry without retained payload disables Replay button.
    expect(await screen.findByText("0123456789abcdef")).toBeInTheDocument();
    expect(screen.getByText("fedcba9876543210")).toBeInTheDocument();
    const replayButtons = screen.getAllByRole("button", { name: "重新入队" });
    expect(replayButtons[0]).toBeEnabled();
    expect(replayButtons[1]).toBeDisabled();

    // Confirmed replay invokes POST /api/ops/revoke-dead-letters/:id/replay.
    await user.click(replayButtons[0]);
    const dialog = await screen.findByRole("dialog");
    await user.click(
      Array.from(dialog.querySelectorAll("button")).find((b) =>
        b.textContent?.includes("重新入队"),
      )!,
    );
    expect(await screen.findByText(/已将记录 0123456789abcdef 重新入队/)).toBeInTheDocument();

    // Dynamic observability form saves sampling ratio and slow-query threshold without exposing OTLP endpoint.
    const ratioInput = screen.getByLabelText("Trace 采样率（0.0 ~ 1.0）");
    const slowInput = screen.getByLabelText("慢查询阈值（ms，50 ~ 60000）");
    await user.clear(ratioInput);
    await user.type(ratioInput, "0.25");
    await user.clear(slowInput);
    await user.type(slowInput, "500");
    await user.click(screen.getByRole("button", { name: "保存并热同步" }));
    expect(await screen.findByText(/可观测性参数已保存（修订 #12）/)).toBeInTheDocument();
  });

  it("persists eval datasets, saves runs via /api/eval/compare, and displays historical Delta regression on /eval", async () => {
    let compareCalled = 0;
    let savedDatasetName = "";
    server.use(
      http.post("/api/eval/compare", async ({ request }) => {
        compareCalled += 1;
        const body = (await request.json()) as { query: string };
        return HttpResponse.json({
          request_id: "req-eval-cmp",
          trace_id: "0123456789abcdef0123456789abcdef",
          status: "completed",
          stop_reason: "completed",
          grounding: "grounded",
          answer: `Grounded answer for ${body.query}`,
          citations: [],
          hits: [
            {
              id: "h:doc-aginix-runtime",
              title: "Runtime",
              content: "Body",
              metadata: {},
              score: 0.95,
            },
          ],
        });
      }),
      http.put("/api/eval/datasets/:dataset_id", async ({ params, request }) => {
        const body = (await request.json()) as { name: string; description: string; cases: unknown[] };
        savedDatasetName = body.name;
        return HttpResponse.json({
          dataset: {
            dataset_id: String(params.dataset_id),
            tenant_id: "tenant-acme",
            name: body.name,
            description: body.description,
            cases: body.cases,
            case_count: body.cases.length,
            revision: 2,
          },
        });
      }),
    );

    const user = userEvent.setup();
    renderAt("/eval", "zh-CN");

    // Persisted datasets and historical regression delta render from MSW mocks.
    expect(await screen.findByText(/核心 RAG 回归集/)).toBeInTheDocument();
    expect(await screen.findByText("回归指标变化（Target − Baseline）")).toBeInTheDocument();
    expect(await screen.findByText("Target grounded answer [1].")).toBeInTheDocument();

    // Save dataset
    await user.click(screen.getByRole("button", { name: "保存评测集" }));
    expect(await screen.findByText(/已持久化保存/)).toBeInTheDocument();
    expect(savedDatasetName).toBe("Default Eval Suite");

    // Select reranker override -> runs through /api/eval/compare and allows saving run to history.
    const rerankSelect = screen.getByLabelText("Reranker 覆盖");
    await user.selectOptions(rerankSelect, "on");
    await user.click(screen.getByRole("button", { name: /开始评测/ }));
    const saveRunBtn = await screen.findByRole("button", { name: "保存至历史回归" });
    expect(compareCalled).toBeGreaterThan(0);
    await user.click(saveRunBtn);
    expect(await screen.findByText(/评测运行已保存至历史回归（run-saved-99）/)).toBeInTheDocument();
  });
});
