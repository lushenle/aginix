import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { I18nProvider } from "../../i18n";
import { AuthProvider } from "../auth/AuthContext";
import { SearchHistoryProvider } from "../search/SearchHistoryContext";
import { AppRoutes } from "../../app/App";
import { server } from "../../mocks/server";

const SAMPLE_TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";

function renderAt(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <I18nProvider initialLocale="en-US">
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

describe("Distributed Trace Explorer (/traces)", () => {
  it("renders trace list and navigates into multi-service span waterfall with attribute inspector", async () => {
    server.use(
      http.get("/api/traces", () =>
        HttpResponse.json({
          items: [
            {
              trace_id: SAMPLE_TRACE_ID,
              request_id: "req-trace-1",
              root_service: "web-console",
              root_operation: "web-console.http.search",
              tenant_fp: "h:tenant-acme",
              status_code: "ok",
              http_status: 200,
              start_time_us: 1700000000000000,
              duration_us: 165000,
              span_count: 3,
              error_count: 0,
              services: ["aginix", "search-gateway", "web-console"],
            },
          ],
        }),
      ),
      http.get(`/api/traces/${SAMPLE_TRACE_ID}`, () =>
        HttpResponse.json({
          summary: {
            trace_id: SAMPLE_TRACE_ID,
            request_id: "req-trace-1",
            root_service: "web-console",
            root_operation: "web-console.http.search",
            tenant_fp: "h:tenant-acme",
            status_code: "ok",
            http_status: 200,
            start_time_us: 1700000000000000,
            duration_us: 165000,
            span_count: 3,
            error_count: 0,
            services: ["aginix", "search-gateway", "web-console"],
          },
          spans: [
            {
              trace_id: SAMPLE_TRACE_ID,
              span_id: "1111111111111111",
              parent_span_id: "",
              request_id: "req-trace-1",
              service_name: "web-console",
              operation_name: "web-console.http.search",
              span_kind: "server",
              tenant_fp: "h:tenant-acme",
              status_code: "ok",
              http_status: 200,
              start_time_us: 1700000000000000,
              duration_us: 165000,
              attributes: { "http.route": "search" },
            },
            {
              trace_id: SAMPLE_TRACE_ID,
              span_id: "2222222222222222",
              parent_span_id: "1111111111111111",
              request_id: "req-trace-1",
              service_name: "aginix",
              operation_name: "aginix.runtime.search",
              span_kind: "internal",
              tenant_fp: "h:tenant-acme",
              status_code: "ok",
              start_time_us: 1700000000010000,
              duration_us: 140000,
              attributes: { "aginix.hit_count": 5, "aginix.grounding": "grounded" },
            },
            {
              trace_id: SAMPLE_TRACE_ID,
              span_id: "3333333333333333",
              parent_span_id: "2222222222222222",
              request_id: "req-trace-1",
              service_name: "search-gateway",
              operation_name: "search-gateway.pg.query",
              span_kind: "client",
              tenant_fp: "h:tenant-acme",
              status_code: "ok",
              start_time_us: 1700000000020000,
              duration_us: 45000,
              attributes: { "aginix.rows": 5 },
            },
          ],
          audit_events: [],
        }),
      ),
    );

    const user = userEvent.setup();
    renderAt("/traces");

    expect(
      await screen.findByRole("heading", { name: "Distributed Trace Explorer" }),
    ).toBeInTheDocument();
    const rowLink = await screen.findByRole("link", { name: "web-console.http.search" });
    await user.click(rowLink);

    expect(await screen.findByText("Distributed Span Waterfall")).toBeInTheDocument();
    const runtimeSpanBtn = await screen.findByRole("button", { name: /aginix\.runtime\.search/ });
    await user.click(runtimeSpanBtn);

    expect(await screen.findByText("aginix.grounding")).toBeInTheDocument();
    expect(screen.getByText("grounded")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Inspect in Grafana Tempo" })).not.toBeInTheDocument();
  });

  it("renders Grafana Tempo link on /traces when grafana_url is configured", async () => {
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
      http.get("/api/traces", () => HttpResponse.json({ items: [] })),
    );

    renderAt("/traces");
    const link = await screen.findByRole("link", { name: "Inspect in Grafana Tempo" });
    expect(link).toHaveAttribute("href", "/grafana/explore");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });
});
