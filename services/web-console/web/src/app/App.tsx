import { Suspense, lazy, type ReactNode } from "react";
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { I18nProvider, useI18n } from "../i18n";
import { AuthProvider, useAuth } from "../features/auth/AuthContext";
import { LoginPage } from "../features/auth/LoginPage";
import { SelectTenantPage } from "../features/auth/SelectTenantPage";
import {
  SearchHistoryProvider,
  useSearchHistory,
} from "../features/search/SearchHistoryContext";
import { AppShell } from "./AppShell";
import { getDefaultRouteForPermissions } from "./routes";

const SearchPage = lazy(async () => {
  const mod = await import("../features/search/SearchPage");
  return { default: mod.SearchPage };
});
const KnowledgeBasePage = lazy(async () => {
  const mod = await import("../features/kb/KnowledgeBasePage");
  return { default: mod.KnowledgeBasePage };
});
const AuditPage = lazy(async () => {
  const mod = await import("../features/audit/AuditPage");
  return { default: mod.AuditPage };
});
const QuotaPage = lazy(async () => {
  const mod = await import("../features/quota/QuotaPage");
  return { default: mod.QuotaPage };
});
const OpsPage = lazy(async () => {
  const mod = await import("../features/ops/OpsPage");
  return { default: mod.OpsPage };
});
const EvalPage = lazy(async () => {
  const mod = await import("../features/eval/EvalPage");
  return { default: mod.EvalPage };
});
const TenantsPage = lazy(async () => {
  const mod = await import("../features/admin/TenantsPage");
  return { default: mod.TenantsPage };
});
const PoliciesPage = lazy(async () => {
  const mod = await import("../features/admin/PoliciesPage");
  return { default: mod.PoliciesPage };
});
const ModelsPage = lazy(async () => {
  const mod = await import("../features/admin/ModelsPage");
  return { default: mod.ModelsPage };
});
const TracesPage = lazy(async () => {
  const mod = await import("../features/traces/TracesPage");
  return { default: mod.TracesPage };
});

function RequireAuth({
  permission,
  anyPermissions,
  children,
}: {
  permission?: string;
  anyPermissions?: string[];
  children: ReactNode;
}) {
  const { identity, isLoading, hasPermission } = useAuth();
  const { t } = useI18n();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center text-sm text-slate-500">
        {t("app.loading")}
      </div>
    );
  }

  if (!identity) {
    const next = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/login?next=${next}`} replace />;
  }

  const missingPermission =
    (permission && !hasPermission(permission)) ||
    (anyPermissions &&
      anyPermissions.length > 0 &&
      !anyPermissions.some((p) => hasPermission(p)));

  if (missingPermission) {
    const fallbackRoute = getDefaultRouteForPermissions(identity.permissions);
    const canGoToFallback = fallbackRoute != null && fallbackRoute !== location.pathname;
    const requiredLabel = permission ?? anyPermissions?.join(" | ") ?? "";
    return (
      <div className="rounded-2xl border border-amber-200 bg-white p-8 text-center shadow-xs">
        <h1 className="text-lg font-semibold text-slate-900">{t("forbidden.title")}</h1>
        <p className="mt-2 text-sm text-slate-600">
          {t("forbidden.description", { permission: requiredLabel })}
        </p>
        {canGoToFallback ? (
          <Link
            to={fallbackRoute}
            className="mt-4 inline-flex rounded-xl bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            {fallbackRoute === "/search" ? t("forbidden.backToSearch") : t("forbidden.backToAllowed")}
          </Link>
        ) : (
          <p className="mt-3 text-xs text-slate-500">{t("forbidden.noModules")}</p>
        )}
      </div>
    );
  }

  return <>{children}</>;
}

function DefaultLandingRedirect() {
  const { identity, isLoading } = useAuth();
  const { t } = useI18n();

  if (isLoading) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center text-sm text-slate-500">
        {t("app.loading")}
      </div>
    );
  }
  if (!identity) {
    return <Navigate to="/login" replace />;
  }
  const target = getDefaultRouteForPermissions(identity.permissions);
  if (!target) {
    return (
      <div className="rounded-2xl border border-amber-200 bg-white p-8 text-center shadow-xs">
        <h1 className="text-lg font-semibold text-slate-900">{t("forbidden.title")}</h1>
        <p className="mt-2 text-sm text-slate-600">{t("forbidden.noModules")}</p>
      </div>
    );
  }
  return <Navigate to={target} replace />;
}

function AuthWithHistoryReset({ children }: { children: ReactNode }) {
  const { clearHistory } = useSearchHistory();
  return <AuthProvider onSignedOut={clearHistory}>{children}</AuthProvider>;
}

export function AppRoutes() {
  const { t } = useI18n();
  return (
    <Suspense
      fallback={
        <div className="flex min-h-[40vh] items-center justify-center text-sm text-slate-500">
          {t("app.loading")}
        </div>
      }
    >
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/select-tenant" element={<SelectTenantPage />} />
        <Route
          element={
            <RequireAuth>
              <AppShell />
            </RequireAuth>
          }
        >
          <Route path="/" element={<DefaultLandingRedirect />} />
          <Route
            path="/search"
            element={
              <RequireAuth permission="search:read">
                <SearchPage />
              </RequireAuth>
            }
          />
          <Route
            path="/kb"
            element={
              <RequireAuth permission="documents:read">
                <KnowledgeBasePage />
              </RequireAuth>
            }
          />
          <Route
            path="/audit"
            element={
              <RequireAuth permission="audit:read">
                <AuditPage />
              </RequireAuth>
            }
          />
          <Route
            path="/quota"
            element={
              <RequireAuth permission="quota:read">
                <QuotaPage />
              </RequireAuth>
            }
          />
          <Route
            path="/traces"
            element={
              <RequireAuth anyPermissions={["audit:read", "ops:read"]}>
                <TracesPage />
              </RequireAuth>
            }
          />
          <Route
            path="/traces/:traceId"
            element={
              <RequireAuth anyPermissions={["audit:read", "ops:read"]}>
                <TracesPage />
              </RequireAuth>
            }
          />
          <Route
            path="/ops"
            element={
              <RequireAuth permission="ops:read">
                <OpsPage />
              </RequireAuth>
            }
          />
          <Route
            path="/tenants"
            element={
              <RequireAuth anyPermissions={["policy:read", "ops:read"]}>
                <TenantsPage />
              </RequireAuth>
            }
          />
          <Route
            path="/policies"
            element={
              <RequireAuth anyPermissions={["policy:read", "ops:read"]}>
                <PoliciesPage />
              </RequireAuth>
            }
          />
          <Route
            path="/models"
            element={
              <RequireAuth anyPermissions={["model:read", "policy:read", "ops:read"]}>
                <ModelsPage />
              </RequireAuth>
            }
          />
          <Route
            path="/eval"
            element={
              <RequireAuth permission="eval:run">
                <EvalPage />
              </RequireAuth>
            }
          />
        </Route>
        <Route path="*" element={<DefaultLandingRedirect />} />
      </Routes>
    </Suspense>
  );
}

const defaultQueryClient = new QueryClient();

export function App() {
  return (
    <QueryClientProvider client={defaultQueryClient}>
      <I18nProvider>
        <SearchHistoryProvider>
          <AuthWithHistoryReset>
            <BrowserRouter>
              <AppRoutes />
            </BrowserRouter>
          </AuthWithHistoryReset>
        </SearchHistoryProvider>
      </I18nProvider>
    </QueryClientProvider>
  );
}
