import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { AppRoutes } from "../../app/App";
import { I18nProvider, type Locale } from "../../i18n";
import { mockIdentity } from "../../mocks/handlers";
import { server } from "../../mocks/server";
import { AuthProvider } from "./AuthContext";
import { SearchHistoryProvider, useSearchHistory } from "../search/SearchHistoryContext";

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

describe("Multi-tenant explicit selection and top-bar tenant switcher", () => {
  it("lets multi-tenant user pick a tenant on /select-tenant and enter the workspace", async () => {
    server.use(http.get("/api/auth/me", () => HttpResponse.json({ error: "unauthorized" }, { status: 401 })));

    const user = userEvent.setup();
    renderAt("/select-tenant", "zh-CN");

    expect(await screen.findByRole("heading", { name: "选择要进入的租户" })).toBeInTheDocument();
    const opsOption = screen.getByRole("radio", { name: /tenant-ops/ });
    await user.click(opsOption);
    expect(opsOption).toHaveAttribute("aria-checked", "true");

    await user.click(screen.getByRole("button", { name: "进入所选租户" }));
    expect(await screen.findByLabelText("切换租户")).toHaveValue("tenant-ops");
  });

  it("switches active tenant from AppShell and clears previous tenant search history", async () => {
    server.use(
      http.get("/api/auth/me", () =>
        HttpResponse.json({
          ...mockIdentity,
          tenant_id: "tenant-acme",
          available_tenants: ["tenant-acme", "tenant-ops"],
        }),
      ),
    );

    const user = userEvent.setup();
    renderAt("/search", "en-US");

    // Perform a search in tenant-acme so in-memory search history is populated.
    const input = await screen.findByPlaceholderText(/Enter keywords or a question/);
    await user.type(input, "old tenant secret query");
    await user.click(screen.getByRole("button", { name: "Search" }));
    expect((await screen.findAllByText("old tenant secret query")).length).toBeGreaterThanOrEqual(2);

    // Switch to tenant-ops via top-bar selector -> updates tenant & wipes old search history.
    const switcher = screen.getByLabelText("Switch tenant");
    await user.selectOptions(switcher, "tenant-ops");

    expect(await screen.findByText(/runbooks/)).toBeInTheDocument();
    expect(switcher).toHaveValue("tenant-ops");
    expect(screen.queryByText("old tenant secret query")).not.toBeInTheDocument();
    // tenant-ops lacks search:read (only ops:read + policy:read), so AppShell lands on /ops instead of 403 /search.
    expect(await screen.findByText("Source: Prometheus Cluster Aggregation")).toBeInTheDocument();
  });

  it("redirects an ops-only tenant from / directly to /ops without hitting 403", async () => {
    server.use(
      http.get("/api/auth/me", () =>
        HttpResponse.json({
          ...mockIdentity,
          tenant_id: "tenant-ops",
          permissions: ["ops:read", "policy:read"],
          data_scopes: ["runbooks"],
          available_tenants: ["tenant-ops"],
        }),
      ),
    );

    renderAt("/", "en-US");
    expect(await screen.findByText("Source: Prometheus Cluster Aggregation")).toBeInTheDocument();
    expect(screen.queryByText(/Access Denied/)).not.toBeInTheDocument();
  });
});
