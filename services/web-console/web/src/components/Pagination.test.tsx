import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Pagination } from "./Pagination";
import { AppRoutes } from "../app/App";
import { I18nProvider, type Locale } from "../i18n";
import { AuthProvider } from "../features/auth/AuthContext";
import { SearchHistoryProvider } from "../features/search/SearchHistoryContext";
import { mockIdentity } from "../mocks/handlers";
import { server } from "../mocks/server";

function renderAppAt(path: string, locale: Locale = "zh-CN") {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  document.cookie = "aginix_console_csrf=test-csrf-token; Path=/";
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

describe("Pagination component", () => {
  it("supports page buttons, page size selection, and clamped jump-to-page", async () => {
    const onPageChange = vi.fn();
    const onPageSizeChange = vi.fn();
    const user = userEvent.setup();

    render(
      <I18nProvider initialLocale="zh-CN">
        <Pagination
          page={2}
          pageSize={20}
          total={205}
          onPageChange={onPageChange}
          onPageSizeChange={onPageSizeChange}
        />
      </I18nProvider>,
    );

    expect(screen.getByText("共 205 条 · 第 21–40 条")).toBeInTheDocument();

    // Click page 4 directly
    await user.click(screen.getByRole("button", { name: "4" }));
    expect(onPageChange).toHaveBeenLastCalledWith(4);

    // Change page size to 50
    await user.selectOptions(screen.getByLabelText("每页展示条数"), "50");
    expect(onPageSizeChange).toHaveBeenCalledWith(50);

    // Jump to an out-of-range page (99) clamps to totalPages (11)
    const jumpInput = screen.getByLabelText("跳转到指定页码");
    await user.type(jumpInput, "99");
    await user.click(screen.getByRole("button", { name: "跳转" }));
    expect(onPageChange).toHaveBeenLastCalledWith(11);
  });

  it("renders nothing when total is 0 and disables navigation on single-page results", () => {
    const { container, rerender } = render(
      <I18nProvider initialLocale="en-US">
        <Pagination
          page={1}
          pageSize={20}
          total={0}
          onPageChange={vi.fn()}
          onPageSizeChange={vi.fn()}
        />
      </I18nProvider>,
    );
    expect(container).toBeEmptyDOMElement();

    rerender(
      <I18nProvider initialLocale="en-US">
        <Pagination
          page={1}
          pageSize={20}
          total={5}
          onPageChange={vi.fn()}
          onPageSizeChange={vi.fn()}
        />
      </I18nProvider>,
    );
    expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
    expect(screen.getByLabelText("Jump to page number")).toBeDisabled();
  });

  it("caps reachable page and jump target when total exceeds maxOffset", async () => {
    const onPageChange = vi.fn();
    const user = userEvent.setup();

    render(
      <I18nProvider initialLocale="zh-CN">
        <Pagination
          page={1}
          pageSize={20}
          total={150000}
          maxOffset={100000}
          onPageChange={onPageChange}
          onPageSizeChange={vi.fn()}
        />
      </I18nProvider>,
    );

    // Max reachable page for offset <= 100000 at pageSize 20 is floor(100000/20) + 1 = 5001
    expect(screen.getByRole("button", { name: "5001" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "7500" })).not.toBeInTheDocument();
    expect(screen.getByText(/最多可翻至第 5001 页/)).toBeInTheDocument();

    await user.type(screen.getByLabelText("跳转到指定页码"), "9999");
    await user.click(screen.getByRole("button", { name: "跳转" }));
    expect(onPageChange).toHaveBeenLastCalledWith(5001);
  });
});

describe("List pages pagination & sticky navigation integration", () => {
  it("keeps desktop sidebar sticky and paginates /kb with page size change, jump, filter reset, and delete clamp", async () => {
    const allDocs = Array.from({ length: 45 }, (_, idx) => ({
      id: `doc-${String(idx + 1).padStart(2, "0")}`,
      tenant_id: "tenant-acme",
      data_scope: idx < 30 ? "docs" : "wiki",
      title: `Document #${idx + 1}`,
      content_preview: "Preview text",
      sensitivity: "internal" as const,
      metadata: {},
      index_version: "pgvector-v1",
      has_embedding: true,
      embedding_dims: 1536,
      created_at: "2026-12-24T10:00:00Z",
      updated_at: "2026-12-24T12:00:00Z",
    }));
    let docs = [...allDocs];
    const seenQueries: Array<{ limit: string | null; offset: string | null; scope: string | null }> = [];

    server.use(
      http.get("/api/kb/documents", ({ request }) => {
        const url = new URL(request.url);
        const limit = Number(url.searchParams.get("limit") ?? "20");
        const offset = Number(url.searchParams.get("offset") ?? "0");
        const scope = url.searchParams.get("data_scope");
        seenQueries.push({
          limit: url.searchParams.get("limit"),
          offset: url.searchParams.get("offset"),
          scope,
        });
        const filtered = scope ? docs.filter((d) => d.data_scope === scope) : docs;
        return HttpResponse.json({
          items: filtered.slice(offset, offset + limit),
          total: filtered.length,
          next_cursor: null,
        });
      }),
      http.delete("/api/kb/documents/:id", ({ params }) => {
        const id = String(params.id);
        docs = docs.filter((d) => d.id !== id);
        return HttpResponse.json({ status: "deleted", id, tenant_id: "tenant-acme" });
      }),
    );

    const user = userEvent.setup();
    renderAppAt("/kb", "zh-CN");

    // Desktop sidebar nav uses sticky positioning so it remains visible while scrolling.
    const primaryNav = await screen.findByRole("navigation", { name: "Primary" });
    expect(primaryNav.className).toContain("lg:sticky");

    // Default page 1 shows 20 items out of 45
    expect(await screen.findByText("Document #1")).toBeInTheDocument();
    expect(screen.getByText("共 45 条 · 第 1–20 条")).toBeInTheDocument();
    expect(screen.queryByText("Document #21")).not.toBeInTheDocument();

    // Jump to page 3 (items 41–45)
    const jumpInput = screen.getByLabelText("跳转到指定页码");
    await user.type(jumpInput, "3");
    await user.click(screen.getByRole("button", { name: "跳转" }));
    expect(await screen.findByText("Document #41")).toBeInTheDocument();
    expect(screen.getByText("共 45 条 · 第 41–45 条")).toBeInTheDocument();

    // Change page size to 10 -> resets to page 1 (items 1–10)
    await user.selectOptions(screen.getByLabelText("每页展示条数"), "10");
    expect(await screen.findByText("共 45 条 · 第 1–10 条")).toBeInTheDocument();
    expect(screen.queryByText("Document #11")).not.toBeInTheDocument();

    // Jump to page 5 (items 41–45), then apply filter -> resets back to page 1
    await user.type(screen.getByLabelText("跳转到指定页码"), "5");
    await user.click(screen.getByRole("button", { name: "跳转" }));
    expect(await screen.findByText("共 45 条 · 第 41–45 条")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("数据域"), "wiki");
    expect(await screen.findByText("共 15 条 · 第 1–10 条")).toBeInTheDocument();
    expect(seenQueries[seenQueries.length - 1]).toEqual({
      limit: "10",
      offset: "0",
      scope: "wiki",
    });

    // Shrink wiki docs to 11, go to page 2 (1 item: doc-41), delete it -> auto-clamp to page 1
    docs = allDocs.filter((d) => d.data_scope === "wiki").slice(0, 11);
    await user.click(screen.getByRole("button", { name: "刷新" }));
    expect(await screen.findByText("共 11 条 · 第 1–10 条")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "下一页" }));
    expect(await screen.findByText("共 11 条 · 第 11–11 条")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "删除" }));
    await user.click(screen.getByRole("button", { name: "确认删除" }));
    await waitFor(() => {
      expect(screen.getByText("共 10 条 · 第 1–10 条")).toBeInTheDocument();
    });
  });

  it("clears stale page 1 rows if page 2 returns empty items while total still maps to page 2", async () => {
    server.use(
      http.get("/api/kb/documents", ({ request }) => {
        const offset = Number(new URL(request.url).searchParams.get("offset") ?? "0");
        if (offset === 0) {
          return HttpResponse.json({
            items: [
              {
                id: "doc-stale-01",
                tenant_id: "tenant-acme",
                data_scope: "docs",
                title: "Page One Doc",
                content_preview: "Preview",
                sensitivity: "internal",
                metadata: {},
                index_version: "pgvector-v1",
                has_embedding: true,
                embedding_dims: 1536,
                created_at: "2026-12-24T10:00:00Z",
                updated_at: "2026-12-24T12:00:00Z",
              },
            ],
            total: 21,
          });
        }
        // Simulate concurrent deletion between COUNT(*) = 21 and SELECT OFFSET 20 returning []
        return HttpResponse.json({ items: [], total: 21 });
      }),
    );

    const user = userEvent.setup();
    renderAppAt("/kb", "zh-CN");

    expect(await screen.findByText("Page One Doc")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "下一页" }));
    expect(await screen.findByText("当前筛选条件下暂无文档。")).toBeInTheDocument();
    expect(screen.queryByText("Page One Doc")).not.toBeInTheDocument();
  });

  it("paginates /audit and /traces with server-side offset, limit, and page jump", async () => {
    const auditCalls: Array<{ limit: string | null; offset: string | null }> = [];
    const traceCalls: Array<{ limit: string | null; offset: string | null }> = [];
    server.use(
      http.get("/api/audit/events", ({ request }) => {
        const url = new URL(request.url);
        const limit = Number(url.searchParams.get("limit") ?? "20");
        const offset = Number(url.searchParams.get("offset") ?? "0");
        auditCalls.push({ limit: url.searchParams.get("limit"), offset: url.searchParams.get("offset") });
        const total = 35;
        const count = Math.max(0, Math.min(limit, total - offset));
        const items = Array.from({ length: count }, (_, idx) => ({
          event_id: `evt-${offset + idx + 1}`,
          kind: "mutation",
          outcome: "succeeded",
          request_id: `req-${offset + idx + 1}`,
          trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
          operation: `op.${offset + idx + 1}`,
          reason: "ok",
          created_at: "2026-12-25T10:00:00Z",
        }));
        return HttpResponse.json({ items, total, next_cursor: null });
      }),
      http.get("/api/traces", ({ request }) => {
        const url = new URL(request.url);
        const limit = Number(url.searchParams.get("limit") ?? "20");
        const offset = Number(url.searchParams.get("offset") ?? "0");
        traceCalls.push({ limit: url.searchParams.get("limit"), offset: url.searchParams.get("offset") });
        const total = 25;
        const count = Math.max(0, Math.min(limit, total - offset));
        const items = Array.from({ length: count }, (_, idx) => ({
          trace_id: `${String(offset + idx + 1).padStart(32, "a")}`,
          request_id: `req-t-${offset + idx + 1}`,
          root_service: "web-console",
          root_operation: `trace.op.${offset + idx + 1}`,
          tenant_fp: "h:tenant-acme",
          status_code: "ok",
          http_status: 200,
          start_time_us: 1700000000000000,
          duration_us: 50000,
          span_count: 2,
          error_count: 0,
          services: ["web-console"],
        }));
        return HttpResponse.json({ items, total });
      }),
    );

    const user = userEvent.setup();
    const { unmount } = renderAppAt("/audit", "zh-CN");
    expect(await screen.findByText("op.1")).toBeInTheDocument();
    expect(screen.getByText("共 35 条 · 第 1–20 条")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "下一页" }));
    expect(await screen.findByText("op.21")).toBeInTheDocument();
    expect(auditCalls[auditCalls.length - 1]).toEqual({ limit: "20", offset: "20" });
    unmount();

    renderAppAt("/traces", "en-US");
    expect(await screen.findByText("trace.op.1")).toBeInTheDocument();
    expect(screen.getByText("25 total · showing 1–20")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("trace.op.21")).toBeInTheDocument();
    expect(traceCalls[traceCalls.length - 1]).toEqual({ limit: "20", offset: "20" });
  });

  it("paginates client-side lists on /tenants and /policies and jumps to last page on Add Mapping", async () => {
    server.use(
      http.get("/api/auth/me", () =>
        HttpResponse.json({
          ...mockIdentity,
          permissions: [...mockIdentity.permissions, "policy:write", "tenant:write"],
        }),
      ),
      http.get("/api/admin/tenants", () =>
        HttpResponse.json({
          items: Array.from({ length: 12 }, (_, idx) => ({
            tenant_id: `tenant-${String(idx + 1).padStart(2, "0")}`,
            display_name: `Tenant ${idx + 1}`,
            status: "active",
            revision: 1,
            updated_at: "2026-12-26T10:00:00Z",
          })),
        }),
      ),
      http.get("/api/admin/org-mappings", () =>
        HttpResponse.json({
          revision: 1,
          items: Array.from({ length: 10 }, (_, idx) => ({
            organization: `org-${idx + 1}`,
            tenant_id: "tenant-01",
            permissions: ["search:read", "tenant:write"],
            data_scopes: ["docs"],
            enabled: true,
          })),
        }),
      ),
      http.get("/api/admin/revisions", () =>
        HttpResponse.json({
          items: Array.from({ length: 12 }, (_, idx) => ({
            revision: 20 - idx,
            kind: "tenant_policy",
            target_id: "tenant-acme",
            payload_json: {},
            change_summary: `rev summary #${20 - idx}`,
            actor_subject_fp: "h:subj-1",
            audit_event_id: `audit-${20 - idx}`,
            created_at: "2026-12-26T10:00:00Z",
          })),
        }),
      ),
    );

    const user = userEvent.setup();
    const { unmount } = renderAppAt("/tenants", "en-US");

    // Tenant Registry defaults to 10/page -> Tenant 11 is on page 2
    expect(await screen.findByText("Tenant 1")).toBeInTheDocument();
    expect(screen.queryByText("Tenant 11")).not.toBeInTheDocument();
    const paginations = screen.getAllByRole("navigation", { name: "Pagination" });
    await user.click(within(paginations[0]).getByRole("button", { name: "Next" }));
    expect(await screen.findByText("Tenant 11")).toBeInTheDocument();

    // Adding an 11th org mapping jumps automatically to page 2 and renders the blank row
    await user.click(screen.getByRole("button", { name: "Add Mapping" }));
    expect(await screen.findByText("11 total · showing 11–11")).toBeInTheDocument();
    unmount();

    // Policies revision history defaults to 5/page -> jump to page 3 shows remaining 2
    renderAppAt("/policies", "en-US");
    expect(await screen.findByText("rev summary #20")).toBeInTheDocument();
    expect(screen.queryByText("rev summary #10")).not.toBeInTheDocument();
    const jump = screen.getByLabelText("Jump to page number");
    await user.type(jump, "3");
    await user.click(screen.getByRole("button", { name: "Go" }));
    expect(await screen.findByText("rev summary #10")).toBeInTheDocument();
    expect(screen.getByText("3 / 3")).toBeInTheDocument();
  });
});
