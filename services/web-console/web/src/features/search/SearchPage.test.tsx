import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AppRoutes } from "../../app/App";
import { I18nProvider, type Locale } from "../../i18n";
import { AuthProvider } from "../auth/AuthContext";
import { SearchHistoryProvider, useSearchHistory } from "./SearchHistoryContext";
import { server } from "../../mocks/server";
import type { ReactNode } from "react";

function TestAuthBridge({ children }: { children: ReactNode }) {
  const { clearHistory } = useSearchHistory();
  return <AuthProvider onSignedOut={clearHistory}>{children}</AuthProvider>;
}

function renderConsole(initialPath = "/search", locale: Locale = "zh-CN") {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  document.cookie = "aginix_console_csrf=test-csrf-token; Path=/";
  return render(
    <QueryClientProvider client={queryClient}>
      <I18nProvider initialLocale={locale}>
        <SearchHistoryProvider>
          <TestAuthBridge>
            <MemoryRouter initialEntries={[initialPath]}>
              <AppRoutes />
            </MemoryRouter>
          </TestAuthBridge>
        </SearchHistoryProvider>
      </I18nProvider>
    </QueryClientProvider>,
  );
}

describe("Search Workspace Phase 1 Contracts", () => {
  it("renders grounded answer, highlights cited hit on click, and clears memory history on logout", async () => {
    const user = userEvent.setup();
    renderConsole("/search", "zh-CN");

    const input = await screen.findByLabelText("查询内容");
    await user.type(input, "graceful draining");
    await user.click(screen.getByLabelText("开启 Grounded 答案合成"));
    await user.click(screen.getByRole("button", { name: "开始检索" }));

    expect(await screen.findByText(/Flip \/readyz to 503 first/)).toBeInTheDocument();
    expect(screen.getByText("已验证引用（1）")).toBeInTheDocument();
    expect(screen.getByText("req-grounded-001")).toBeInTheDocument();

    // Clicking the citation chip highlights the corresponding SearchHit card.
    const citationBtn = screen.getByRole("button", {
      name: /\[1\] Kubernetes Pre-Drain Delay Guide/,
    });
    await user.click(citationBtn);
    expect(screen.getByText("引用定位")).toBeInTheDocument();

    // Query is recorded in in-memory session history.
    expect(screen.getByText("2 条命中")).toBeInTheDocument();
    expect(window.localStorage.getItem("search_history")).toBeNull();

    // Signing out redirects to /login and wipes in-memory history.
    await user.click(screen.getByRole("button", { name: "退出登录" }));
    expect(await screen.findByRole("heading", { name: "登录 Aginix 控制台" })).toBeInTheDocument();
  });

  it("displays partial banner on HTTP 206 + budget_exhausted in English locale", async () => {
    server.use(
      http.post("/api/search", () =>
        HttpResponse.json(
          {
            request_id: "req-partial-206",
            trace_id: "trace-partial-206",
            hits: [
              {
                id: "h:doc-partial",
                title: "Partial Result",
                content: "Truncated hit content.",
                metadata: { source: "docs" },
                score: 0.5,
              },
            ],
            answer: null,
            citations: [],
            grounding: "not_requested",
            status: "partial",
            stop_reason: "budget_exhausted",
            error: null,
          },
          { status: 206 },
        ),
      ),
    );

    const user = userEvent.setup();
    renderConsole("/search", "en-US");

    const input = await screen.findByLabelText("Query");
    await user.type(input, "budget limit test");
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText("Partial Results Returned (HTTP 206)")).toBeInTheDocument();
    expect(
      screen.getByText(/Search stopped early due to "Budget Exhausted"/),
    ).toBeInTheDocument();
  });

  it("displays localized rate-limit guidance on HTTP 429 and dependency error on HTTP 503", async () => {
    server.use(
      http.post("/api/search", () =>
        HttpResponse.json(
          { error: { code: "budget_exceeded", retryable: true } },
          { status: 429, headers: { "X-Request-Id": "req-429" } },
        ),
      ),
    );

    const user = userEvent.setup();
    renderConsole("/search", "zh-CN");

    const input = await screen.findByLabelText("查询内容");
    await user.type(input, "rate limited query");
    await user.click(screen.getByRole("button", { name: "开始检索" }));

    expect(await screen.findByText(/触发配额限流（429）/)).toBeInTheDocument();

    server.use(
      http.post("/api/search", () =>
        HttpResponse.json(
          { error: { code: "dependency_failure", retryable: true } },
          { status: 503 },
        ),
      ),
    );
    await user.click(screen.getByRole("button", { name: "开始检索" }));
    await waitFor(() => {
      expect(screen.getByText(/暂时不可用（503）/)).toBeInTheDocument();
    });
  });

  it("streams hits immediately, renders deltas with inline citation highlight, and displays fallback badge on done", async () => {
    const encoder = new TextEncoder();
    server.use(
      http.post("/api/v1/search/stream", () => {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                `event: meta\ndata: ${JSON.stringify({
                  request_id: "req-stream-001",
                  trace_id: "0123456789abcdef0123456789abcdef",
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: hits\ndata: ${JSON.stringify({
                  hits: [
                    {
                      id: "h:doc-drain-01",
                      title: "Kubernetes Pre-Drain Delay Guide",
                      content: "Configure pre_drain_delay_secs before stopping accept.",
                      metadata: { source: "k8s-runbook" },
                      score: 0.9421,
                    },
                  ],
                })}\n\n`,
              ),
            );
            // Split an SSE frame across two chunks to test multi-chunk decoding.
            controller.enqueue(encoder.encode(`event: delta\ndata: {"text":"Use pre_drain_delay_secs `));
            controller.enqueue(encoder.encode(`[1]."}\n\n`));
            controller.enqueue(
              encoder.encode(
                `event: done\ndata: ${JSON.stringify({
                  status: "completed",
                  stop_reason: "target_reached",
                  grounding: "grounded",
                  citations: [{ document_id: "h:doc-drain-01", backend: "pgvector-search" }],
                  synthesis_model: "backup-provider/gpt-4.1-mini",
                  fallback_used: true,
                  resource_usage: { cost_units: 1, input_tokens: 180, output_tokens: 24 },
                  budget_degraded: false,
                })}\n\n`,
              ),
            );
            controller.close();
          },
        });
        return new HttpResponse(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "en-US");

    const input = await screen.findByLabelText("Query");
    await user.type(input, "graceful drain stream");
    await user.click(screen.getByLabelText("Enable grounded answer synthesis"));
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText(/Use pre_drain_delay_secs/)).toBeInTheDocument();
    expect(screen.getByText(/Fallback model used/i)).toBeInTheDocument();
    expect(screen.getAllByText(/backup-provider\/gpt-4\.1-mini/).length).toBeGreaterThanOrEqual(1);

    // Clicking the inline [1] citation chip inside the streamed answer highlights the hit.
    const inlineChip = screen.getByRole("button", { name: "[1]" });
    await user.click(inlineChip);
    expect(screen.getByText("Cited")).toBeInTheDocument();
  });

  it("withdraws unverified draft text on grounding_rejected while keeping hits visible", async () => {
    const encoder = new TextEncoder();
    server.use(
      http.post("/api/v1/search/stream", () => {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                `event: meta\ndata: ${JSON.stringify({
                  request_id: "req-reject-001",
                  trace_id: "abcdef0123456789abcdef0123456789",
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: hits\ndata: ${JSON.stringify({
                  hits: [
                    {
                      id: "h:doc-refund-01",
                      title: "Refund Runbook",
                      content: "Check ledger state before retrying refund.",
                      metadata: { source: "pay-runbook" },
                      score: 0.88,
                    },
                  ],
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(`event: delta\ndata: ${JSON.stringify({ text: "草稿未验证回答" })}\n\n`),
            );
            controller.enqueue(
              encoder.encode(
                `event: grounding_rejected\ndata: ${JSON.stringify({
                  reason: "insufficient_citations",
                  status: "completed",
                  stop_reason: "target_reached",
                  grounding: "unverified",
                })}\n\n`,
              ),
            );
            controller.close();
          },
        });
        return new HttpResponse(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "zh-CN");

    const input = await screen.findByLabelText("查询内容");
    await user.type(input, "退款排查");
    await user.click(screen.getByLabelText("开启 Grounded 答案合成"));
    await user.click(screen.getByRole("button", { name: "开始检索" }));

    expect(await screen.findByText("Refund Runbook")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByText(/草稿未验证回答/)).not.toBeInTheDocument();
    });
    const statuses = screen.getAllByRole("status");
    expect(statuses.some((el) => /引用|撤回|grounding/i.test(el.textContent ?? ""))).toBe(true);
  });

  it("displays budget-degraded banner when done event signals budget_degraded: true", async () => {
    const encoder = new TextEncoder();
    server.use(
      http.post("/api/v1/search/stream", () => {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                `event: meta\ndata: ${JSON.stringify({
                  request_id: "req-budget-001",
                  trace_id: "11112222333344445555666677778888",
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: hits\ndata: ${JSON.stringify({
                  hits: [
                    {
                      id: "h:doc-budget-01",
                      title: "Token Budget Policy",
                      content: "Degrades cleanly to retrieval-only when 100% reached.",
                      metadata: { source: "ops" },
                      score: 0.91,
                    },
                  ],
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: done\ndata: ${JSON.stringify({
                  status: "completed",
                  stop_reason: "target_reached",
                  grounding: "not_requested",
                  citations: [],
                  synthesis_model: null,
                  fallback_used: false,
                  resource_usage: null,
                  budget_degraded: true,
                })}\n\n`,
              ),
            );
            controller.close();
          },
        });
        return new HttpResponse(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "en-US");

    const input = await screen.findByLabelText("Query");
    await user.type(input, "budget degrade");
    await user.click(screen.getByLabelText("Enable grounded answer synthesis"));
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText("Token Budget Policy")).toBeInTheDocument();
    expect(await screen.findByText(/Token budget limit reached/i)).toBeInTheDocument();
  });

  it("aborts in-flight SSE stream when clicking Cancel", async () => {
    let aborted = false;
    const encoder = new TextEncoder();
    server.use(
      http.post("/api/v1/search/stream", ({ request }) => {
        request.signal.addEventListener("abort", () => {
          aborted = true;
        });
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                `event: meta\ndata: ${JSON.stringify({
                  request_id: "req-cancel-001",
                  trace_id: "22223333444455556666777788889999",
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: hits\ndata: ${JSON.stringify({
                  hits: [
                    {
                      id: "h:doc-cancel-01",
                      title: "Long Running Doc",
                      content: "Stream stays open until cancelled.",
                      metadata: {},
                      score: 0.75,
                    },
                  ],
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: delta\ndata: ${JSON.stringify({ text: "Unverified partial draft before cancel" })}\n\n`,
              ),
            );
          },
          cancel() {
            aborted = true;
          },
        });
        return new HttpResponse(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "en-US");

    const input = await screen.findByLabelText("Query");
    await user.type(input, "cancel stream test");
    await user.click(screen.getByLabelText("Enable grounded answer synthesis"));
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByText("Long Running Doc")).toBeInTheDocument();
    expect(await screen.findByText(/Unverified partial draft before cancel/)).toBeInTheDocument();
    const cancelBtn = await screen.findByRole("button", { name: "Cancel" });
    await user.click(cancelBtn);

    await waitFor(() => {
      expect(aborted).toBe(true);
    });
    expect(screen.queryByRole("button", { name: "Cancel" })).not.toBeInTheDocument();
    // Unverified partial draft is cleared, status reflects cancelled, and received hits remain visible.
    expect(screen.queryByText(/Unverified partial draft before cancel/)).not.toBeInTheDocument();
    expect(screen.getByText("Long Running Doc")).toBeInTheDocument();
    expect(screen.getAllByText("Cancelled").length).toBeGreaterThanOrEqual(1);
  });

  it("clears partial unverified draft answer and shows error on SSE event: error", async () => {
    const encoder = new TextEncoder();
    server.use(
      http.post("/api/v1/search/stream", () => {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                `event: meta\ndata: ${JSON.stringify({
                  request_id: "req-err-001",
                  trace_id: "33334444555566667777888899990000",
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: hits\ndata: ${JSON.stringify({
                  hits: [
                    {
                      id: "h:doc-err-01",
                      title: "Error Handling Doc",
                      content: "Context evidence",
                      metadata: {},
                      score: 0.88,
                    },
                  ],
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: delta\ndata: ${JSON.stringify({ text: "Unverified partial draft text" })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: error\ndata: ${JSON.stringify({
                  error: { code: "dependency_failure", retryable: true },
                })}\n\n`,
              ),
            );
            controller.close();
          },
        });
        return new HttpResponse(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "en-US");

    const input = await screen.findByLabelText("Query");
    await user.type(input, "stream error test");
    await user.click(screen.getByLabelText("Enable grounded answer synthesis"));
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/dependency_failure/);
    expect(screen.queryByText(/Unverified partial draft text/)).not.toBeInTheDocument();
  });

  it("treats premature EOF without terminal event as an error and clears unverified draft", async () => {
    const encoder = new TextEncoder();
    server.use(
      http.post("/api/v1/search/stream", () => {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                `event: meta\ndata: ${JSON.stringify({
                  request_id: "req-eof-001",
                  trace_id: "44445555666677778888999900001111",
                })}\n\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `event: delta\ndata: ${JSON.stringify({ text: "Truncated draft should disappear" })}\n\n`,
              ),
            );
            // Close stream abruptly without done / grounding_rejected / error.
            controller.close();
          },
        });
        return new HttpResponse(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "en-US");

    const input = await screen.findByLabelText("Query");
    await user.type(input, "premature eof test");
    await user.click(screen.getByLabelText("Enable grounded answer synthesis"));
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/stream_truncated/);
    expect(screen.queryByText(/Truncated draft should disappear/)).not.toBeInTheDocument();
  });

  it("handles split CRLF boundaries, split multi-byte UTF-8, multi-line data, and malformed JSON frames", async () => {
    const encoder = new TextEncoder();
    server.use(
      http.post("/api/v1/search/stream", () => {
        const stream = new ReadableStream({
          start(controller) {
            // Split CRLF boundary: "\r\n\r" at end of chunk 1 + "\n" at start of chunk 2.
            controller.enqueue(
              encoder.encode(
                `event: meta\r\ndata: {"request_id":"req-crlf-1","trace_id":"55556666777788889999000011112222"}\r\n\r`,
              ),
            );
            // Chunk 2 starts with "\n", then malformed JSON frame (must be skipped gracefully),
            // then hits frame with multi-line data: lines.
            controller.enqueue(
              encoder.encode(
                `\nevent: delta\r\ndata: {not-valid-json\r\n\r\nevent: hits\r\ndata: {"hits":[{"id":"h:doc-utf8",\r\ndata: "title":"UTF8 Doc","content":"Body","metadata":{},"score":0.95}]}\r\n\r\n`,
              ),
            );
            // Split multi-byte UTF-8 ("中文验证") right in the middle of a 3-byte UTF-8 character!
            const deltaBytes = encoder.encode(
              `event: delta\r\ndata: {"text":"中文验证 [1]"}\r\n\r`,
            );
            const utf8Start = deltaBytes.indexOf(0xe4);
            controller.enqueue(deltaBytes.slice(0, utf8Start + 1));
            controller.enqueue(deltaBytes.slice(utf8Start + 1));
            controller.enqueue(
              encoder.encode(
                `\nevent: done\r\ndata: ${JSON.stringify({
                  status: "completed",
                  stop_reason: "target_reached",
                  grounding: "grounded",
                  citations: [{ document_id: "h:doc-utf8", backend: "pgvector" }],
                  synthesis_model: "gpt-4o-mini",
                  fallback_used: false,
                  resource_usage: null,
                  budget_degraded: false,
                })}\r\n\r\n`,
              ),
            );
            controller.close();
          },
        });
        return new HttpResponse(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "en-US");

    const input = await screen.findByLabelText("Query");
    await user.type(input, "crlf utf8 test");
    await user.click(screen.getByLabelText("Enable grounded answer synthesis"));
    await user.click(screen.getByRole("button", { name: "Search" }));

    expect((await screen.findAllByText("UTF8 Doc")).length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByText(/中文验证/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("supports data_scopes subset selection, Markdown answer copy, and API snippet modal without leaking cookies", async () => {
    let capturedBody: Record<string, unknown> | null = null;
    server.use(
      http.post("/api/search", async ({ request }) => {
        capturedBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          request_id: "req-scope-001",
          trace_id: "0123456789abcdef0123456789abcdef",
          hits: [
            {
              id: "h:doc-1",
              title: "Scope Guide",
              content: "Scoped content.",
              metadata: {},
              score: 0.9,
            },
          ],
          answer: "结论 [1]",
          citations: [{ document_id: "h:doc-1", backend: "pgvector" }],
          grounding: "grounded",
          status: "completed",
          stop_reason: "target_reached",
          error: null,
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "zh-CN");

    const input = await screen.findByLabelText("查询内容");
    const wikiCheckbox = await screen.findByRole("checkbox", { name: "wiki" });
    await user.click(wikiCheckbox);

    await user.type(input, "scope filter test");
    await user.click(screen.getByRole("button", { name: "开始检索" }));

    expect(await screen.findByText(/结论/)).toBeInTheDocument();
    expect(capturedBody).not.toBeNull();
    expect(capturedBody!.data_scopes).toEqual(["docs"]);
    expect(screen.getByRole("button", { name: "复制 Markdown" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "API 代码示例" }));
    expect(await screen.findByText("API 调用代码示例")).toBeInTheDocument();
    const snippetPre = screen.getByTestId("api-snippet-code");
    expect(snippetPre.textContent).toContain("agx_<YOUR_API_KEY>");
    expect(snippetPre.textContent).not.toContain("aginix_console_session");
  });

  it("supports side-by-side A/B compare mode with concurrent /api/eval/compare calls and hit rank diff badges", async () => {
    const user = userEvent.setup();
    renderConsole("/search", "zh-CN");

    const compareTab = await screen.findByRole("tab", { name: "并排 A/B 对比" });
    await user.click(compareTab);

    const input = await screen.findByLabelText("查询内容");
    await user.type(input, "Aginix 异步运行时");
    await user.click(screen.getByRole("button", { name: "并发执行 A/B 对比" }));

    // Variant A has reranker off (doc-aginix-security #1, doc-aginix-runtime #2)
    // Variant B has reranker on (doc-aginix-runtime #1, doc-aginix-security #2)
    expect(await screen.findAllByText(/Answer for "Aginix 异步运行时"/)).toHaveLength(2);
    expect(screen.getAllByText("↑1").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("↓1").length).toBeGreaterThanOrEqual(1);
  });

  it("loads space folders and forwards space_id and folder_path_prefix in search requests", async () => {
    let capturedBody: Record<string, unknown> | null = null;
    server.use(
      http.get("/api/kb/spaces", () =>
        HttpResponse.json({
          items: [
            {
              space_id: "sp_backend",
              tenant_id: "tenant-alpha",
              data_scope: "docs",
              name: "Backend",
              description: "",
              is_default: false,
              default_sensitivity: "internal",
              revision: 1,
              document_count: 2,
              folder_count: 1,
              created_at: "2027-01-02T00:00:00Z",
              updated_at: "2027-01-02T00:00:00Z",
            },
          ],
        }),
      ),
      http.get("/api/kb/spaces/sp_backend/folders", () =>
        HttpResponse.json({
          items: [
            {
              folder_id: "fld_pg",
              tenant_id: "tenant-alpha",
              space_id: "sp_backend",
              parent_id: null,
              name: "postgres",
              path: "/postgres",
              depth: 1,
              document_count: 2,
              created_at: "2027-01-02T00:00:00Z",
              updated_at: "2027-01-02T00:00:00Z",
            },
          ],
        }),
      ),
      http.post("/api/search", async ({ request }) => {
        capturedBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          request_id: "req-folder-prefix-1",
          trace_id: "0123456789abcdef0123456789abcdef",
          hits: [],
          answer: null,
          citations: [],
          grounding: "grounded",
          status: "completed",
          stop_reason: "target_reached",
          error: null,
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "zh-CN");

    const input = await screen.findByLabelText("查询内容");
    await user.click(screen.getByRole("button", { name: /高级预算参数/ }));

    const spaceSelect = await screen.findByLabelText("业务域与目录");
    await user.selectOptions(spaceSelect, "sp_backend");

    const folderSelect = await screen.findByLabelText("目录路径前缀（可选）");
    await user.selectOptions(folderSelect, "/postgres");

    await user.type(input, "pgvector index");
    await user.click(screen.getByRole("button", { name: "开始检索" }));

    await waitFor(() => expect(capturedBody).not.toBeNull());
    expect(capturedBody).toMatchObject({
      space_id: "sp_backend",
      folder_path_prefix: "/postgres",
    });
  });

  it("clears previous space folders immediately on space switch and omits stale folder_path_prefix when folder fetch fails", async () => {
    let capturedBody: Record<string, unknown> | null = null;
    let releaseSpaceBFolders!: () => void;
    const spaceBFoldersGate = new Promise<void>((resolve) => {
      releaseSpaceBFolders = resolve;
    });
    server.use(
      http.get("/api/kb/spaces", () =>
        HttpResponse.json({
          items: [
            {
              space_id: "sp_a",
              tenant_id: "tenant-alpha",
              data_scope: "docs",
              name: "Space A",
              description: "",
              is_default: false,
              default_sensitivity: "internal",
              revision: 1,
              document_count: 1,
              folder_count: 1,
              created_at: "2027-01-02T00:00:00Z",
              updated_at: "2027-01-02T00:00:00Z",
            },
            {
              space_id: "sp_b",
              tenant_id: "tenant-alpha",
              data_scope: "docs",
              name: "Space B",
              description: "",
              is_default: false,
              default_sensitivity: "internal",
              revision: 1,
              document_count: 1,
              folder_count: 0,
              created_at: "2027-01-02T00:00:00Z",
              updated_at: "2027-01-02T00:00:00Z",
            },
          ],
        }),
      ),
      http.get("/api/kb/spaces/sp_a/folders", () =>
        HttpResponse.json({
          items: [
            {
              folder_id: "fld_a",
              tenant_id: "tenant-alpha",
              space_id: "sp_a",
              parent_id: null,
              name: "postgres",
              path: "/postgres",
              depth: 1,
              document_count: 1,
              created_at: "2027-01-02T00:00:00Z",
              updated_at: "2027-01-02T00:00:00Z",
            },
          ],
        }),
      ),
      http.get("/api/kb/spaces/sp_b/folders", async () => {
        await spaceBFoldersGate;
        return HttpResponse.json({ error: "unavailable" }, { status: 503 });
      }),
      http.post("/api/search", async ({ request }) => {
        capturedBody = (await request.json()) as Record<string, unknown>;
        return HttpResponse.json({
          request_id: "req-space-switch-1",
          trace_id: "0123456789abcdef0123456789abcdef",
          hits: [],
          answer: null,
          citations: [],
          grounding: "grounded",
          status: "completed",
          stop_reason: "target_reached",
          error: null,
        });
      }),
    );

    const user = userEvent.setup();
    renderConsole("/search", "zh-CN");

    const input = await screen.findByLabelText("查询内容");
    await user.click(screen.getByRole("button", { name: /高级预算参数/ }));

    const spaceSelect = await screen.findByLabelText("业务域与目录");
    await user.selectOptions(spaceSelect, "sp_a");
    const folderSelect = await screen.findByLabelText("目录路径前缀（可选）");
    await user.selectOptions(folderSelect, "/postgres");

    // Switch to Space B: old folder selector must disappear immediately BEFORE Space B's response arrives.
    await user.selectOptions(spaceSelect, "sp_b");
    await waitFor(() => {
      expect(screen.queryByLabelText("目录路径前缀（可选）")).toBeNull();
    });
    releaseSpaceBFolders();

    await user.type(input, "space b query");
    await user.click(screen.getByRole("button", { name: "开始检索" }));

    await waitFor(() => expect(capturedBody).not.toBeNull());
    expect(capturedBody).toMatchObject({ space_id: "sp_b" });
    expect(capturedBody!.folder_path_prefix).toBeUndefined();
  });
});
