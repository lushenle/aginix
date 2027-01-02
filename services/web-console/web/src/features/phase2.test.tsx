import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { AppRoutes } from "../app/App";
import { I18nProvider, type Locale } from "../i18n";
import { mockIdentity } from "../mocks/handlers";
import { server } from "../mocks/server";
import { AuthProvider } from "./auth/AuthContext";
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

describe("Phase 2 Tenant Administration Modules (/kb, /audit, /quota)", () => {
  it("chunks 250 imported documents into 3 batches (100+100+50) and supports confirm delete", async () => {
    const chunkSizes: number[] = [];
    let deletedId = "";
    server.use(
      http.post("/api/kb/documents", async ({ request }) => {
        const body = (await request.json()) as { documents: Array<{ id: string }> };
        chunkSizes.push(body.documents.length);
        return HttpResponse.json({
          status: "upserted",
          count: body.documents.length,
          ids: body.documents.map((d) => d.id),
        });
      }),
      http.delete("/api/kb/documents/:id", ({ params }) => {
        deletedId = String(params.id);
        return HttpResponse.json({ status: "deleted", id: deletedId, tenant_id: "tenant-acme" });
      }),
    );

    const user = userEvent.setup();
    renderAt("/kb", "zh-CN");

    expect(await screen.findByText("Async Runtime Guide")).toBeInTheDocument();
    expect(screen.getByText("9 (75%)")).toBeInTheDocument();

    // Open batch import modal and submit 250 documents.
    await user.click(screen.getByRole("button", { name: "批量导入" }));
    const docs = Array.from({ length: 250 }, (_, idx) => ({
      id: `doc-bulk-${idx}`,
      data_scope: "docs",
      title: `Bulk ${idx}`,
      content: "Body",
    }));
    const textarea = screen.getByPlaceholderText(/粘贴 JSON 数组/);
    await user.click(textarea);
    // Use paste for speed on 250 JSON objects.
    await user.paste(JSON.stringify(docs));
    await user.click(screen.getByRole("button", { name: "开始分片导入" }));

    expect(await screen.findByText("导入完成：成功 250 条，失败 0 批。")).toBeInTheDocument();
    expect(chunkSizes).toEqual([100, 100, 50]);

    // Close import modal and verify two-step confirm delete.
    await user.click(screen.getByRole("button", { name: "取消" }));
    await user.click(screen.getByRole("button", { name: "删除" }));
    expect(screen.getByText(/确认删除文档「doc-runtime-01」/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "确认删除" }));
    await waitFor(() => {
      expect(deletedId).toBe("doc-runtime-01");
    });
  });

  it("loads /audit with prefilled request_id query param and switches to English", async () => {
    let seenRequestId = "";
    server.use(
      http.get("/api/auth/me", () =>
        HttpResponse.json({
          ...mockIdentity,
          permissions: ["search:read", "audit:read"],
        }),
      ),
      http.get("/api/audit/events", ({ request }) => {
        seenRequestId = new URL(request.url).searchParams.get("request_id") ?? "";
        return HttpResponse.json({
          items: [
            {
              event_id: "evt-deep-1",
              kind: "mutation",
              outcome: "succeeded",
              request_id: "req-jump-99",
              trace_id: "trace-jump-99",
              operation: "kb.documents.upsert",
              reason: "documents_upserted",
              created_at: "2026-12-25T10:00:00Z",
            },
          ],
          next_cursor: null,
        });
      }),
    );

    const user = userEvent.setup();
    renderAt("/audit?request_id=req-jump-99", "zh-CN");

    expect(await screen.findByText("kb.documents.upsert")).toBeInTheDocument();
    expect(seenRequestId).toBe("req-jump-99");
    expect(screen.getByText(/已自动锁定当前租户脱敏指纹/)).toBeInTheDocument();

    // Live switch to English updates headings and table copy.
    await user.click(screen.getByRole("button", { name: "EN" }));
    expect(screen.getByRole("heading", { name: "Compliance Audit Logs" })).toBeInTheDocument();
  });

  it("renders /quota utilization and displays high-usage alert above 80%", async () => {
    renderAt("/quota", "en-US");

    expect(await screen.findByRole("heading", { name: "Tenant Quota & Concurrency" })).toBeInTheDocument();
    expect(await screen.findByText("85%")).toBeInTheDocument();
    expect(screen.getByText("510 / 600 requests used")).toBeInTheDocument();
    expect(screen.getByText("4 / 32 active")).toBeInTheDocument();
    expect(screen.getByText(/utilization is above 80%/)).toBeInTheDocument();
  });

  it("renders OIDC SSO buttons and hides GitHub login when github_enabled is false", async () => {
    server.use(
      http.get("/api/auth/me", () => HttpResponse.json({ error: "unauthorized" }, { status: 401 })),
      http.get("/api/auth/config", () =>
        HttpResponse.json({
          github_enabled: false,
          github_oauth_enabled: false,
          oidc_providers: [
            { provider_id: "okta", display_name: "Okta Enterprise SSO" },
            { provider_id: "azure-ad", display_name: "Microsoft Entra ID" },
          ],
          dev_session_login_enabled: false,
          env: "production",
        }),
      ),
    );

    renderAt("/login", "en-US");

    expect(await screen.findByRole("button", { name: /Okta Enterprise SSO/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Microsoft Entra ID/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /GitHub/ })).not.toBeInTheDocument();
  });

  it("supports unstructured file upload, validates extensions, and shows friendly ocr_not_supported guidance", async () => {
    let uploadAttempt = 0;
    server.use(
      http.post("/api/kb/upload", async () => {
        uploadAttempt += 1;
        if (uploadAttempt === 1) {
          return HttpResponse.json({ error: "ocr_not_supported" }, { status: 422 });
        }
        return HttpResponse.json({
          document_id: "doc-pdf-01",
          chunk_count: 6,
          skipped: false,
          content_hash: "hash-pdf-01",
        });
      }),
    );

    const user = userEvent.setup({ applyAccept: false });
    renderAt("/kb", "en-US");

    expect(await screen.findByText("Async Runtime Guide")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Upload File" }));

    const fileInput = screen.getByTestId("kb-upload-file-input") as HTMLInputElement;

    // 1. Disallowed extension is blocked client-side without calling backend.
    const badFile = new File(["MZ"], "malware.exe", { type: "application/octet-stream" });
    await user.upload(fileInput, badFile);
    expect(await screen.findByText(/PDF, DOCX, Markdown, HTML, or TXT/i)).toBeInTheDocument();
    expect(uploadAttempt).toBe(0);

    // 1b. File larger than 10 MiB is blocked client-side without calling backend.
    const oversizedFile = new File(["oversized"], "too-big.md", { type: "text/markdown" });
    Object.defineProperty(oversizedFile, "size", { value: 10 * 1024 * 1024 + 1 });
    await user.upload(fileInput, oversizedFile);
    expect(
      await screen.findByText(/File exceeds the 10 MiB upload size limit/i),
    ).toBeInTheDocument();
    expect(uploadAttempt).toBe(0);

    // 2. Scanned PDF returning 422 ocr_not_supported displays friendly OCR message.
    const scanPdf = new File(["%PDF-1.4\n%%EOF"], "scan.pdf", { type: "application/pdf" });
    await user.upload(fileInput, scanPdf);
    await user.click(screen.getByRole("button", { name: "Upload & Index" }));
    expect(await screen.findByText(/OCR/i)).toBeInTheDocument();
    expect(uploadAttempt).toBe(1);

    // 3. Valid Markdown file succeeds and reports chunk count.
    const mdFile = new File(["# Runbook\nBody text"], "runbook.md", { type: "text/markdown" });
    await user.upload(fileInput, mdFile);
    await user.click(screen.getByRole("button", { name: "Upload & Index" }));
    expect(await screen.findByText(/doc-pdf-01/)).toBeInTheDocument();
    expect(screen.getByText(/6 chunk\(s\)/)).toBeInTheDocument();
  });

  it("opens paginated read-only chunk and vector inspector drawer on /kb", async () => {
    const user = userEvent.setup();
    renderAt("/kb", "zh-CN");

    const chunkBtns = await screen.findAllByRole("button", { name: "分块与向量" });
    await user.click(chunkBtns[0]);

    expect(await screen.findByText("已向量化：1 / 2")).toBeInTheDocument();
    expect(screen.getByText(/First chunk explaining pre_drain_delay_secs/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "前往模型页启动向量回填" })).toHaveAttribute(
      "href",
      "/models",
    );
  });

  it("supports chunking preset selection in /kb upload modal", async () => {
    const user = userEvent.setup();
    renderAt("/kb", "zh-CN");

    await user.click(await screen.findByRole("button", { name: "上传文件" }));
    const presetSelect = await screen.findByLabelText("切分模板");
    await user.selectOptions(presetSelect, "custom");
    expect(await screen.findByLabelText("单块最大字符（100..4000）")).toBeInTheDocument();
    expect(screen.getByLabelText("块间重叠字符（0..1000）")).toBeInTheDocument();
  });
});
