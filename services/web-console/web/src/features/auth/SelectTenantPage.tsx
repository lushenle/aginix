import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Building2, Check, Loader2, ShieldCheck } from "lucide-react";
import { LanguageSwitcher, useI18n } from "../../i18n";
import { ApiError, fetchTenantSelection, sanitizeRelativeNextPath } from "../../lib/api";
import { resolveLandingRoute } from "../../app/routes";
import type { TenantCandidate } from "../../lib/types";
import { useAuth } from "./AuthContext";

export function SelectTenantPage() {
  const { t } = useI18n();
  const { completeTenantSelection } = useAuth();
  const navigate = useNavigate();

  const [loading, setLoading] = useState(true);
  const [tenants, setTenants] = useState<TenantCandidate[]>([]);
  const [selectedTenant, setSelectedTenant] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const data = await fetchTenantSelection();
        if (cancelled) return;
        if (data && data.tenants.length > 0) {
          setTenants(data.tenants);
          setSelectedTenant(data.tenants[0].tenant_id);
        }
      } catch (err) {
        if (!cancelled) {
          const code = err instanceof ApiError ? err.code : "network_error";
          setErrorMsg(t("tenantSelect.error", { code }));
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [t]);

  const handleConfirm = async () => {
    if (!selectedTenant || submitting) return;
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const { next, identity } = await completeTenantSelection(selectedTenant);
      const sanitized = sanitizeRelativeNextPath(next);
      const target = identity ? resolveLandingRoute(sanitized, identity.permissions) : sanitized;
      navigate(target, { replace: true });
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("tenantSelect.error", { code }));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-50 px-4 py-12">
      <div className="mb-6 flex w-full max-w-lg items-center justify-between">
        <div className="flex items-center gap-2 text-slate-900">
          <ShieldCheck className="h-6 w-6 text-indigo-600" />
          <span className="text-lg font-semibold tracking-tight">{t("app.brand")}</span>
        </div>
        <LanguageSwitcher />
      </div>

      <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-8 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>{t("app.loading")}</span>
          </div>
        ) : tenants.length === 0 ? (
          <div className="space-y-4 text-center">
            <h1 className="text-lg font-semibold text-slate-900">
              {t("tenantSelect.expiredTitle")}
            </h1>
            <p className="text-sm text-slate-600">{t("tenantSelect.expiredHint")}</p>
            {errorMsg && (
              <p role="alert" className="text-xs font-medium text-rose-600">
                {errorMsg}
              </p>
            )}
            <Link
              to="/login"
              className="inline-flex rounded-xl bg-slate-900 px-4 py-2 text-sm font-medium text-white transition hover:bg-slate-700"
            >
              {t("tenantSelect.backToLogin")}
            </Link>
          </div>
        ) : (
          <>
            <h1 className="text-xl font-semibold text-slate-900">{t("tenantSelect.title")}</h1>
            <p className="mt-2 text-sm leading-6 text-slate-600">{t("tenantSelect.subtitle")}</p>

            <div className="mt-5 space-y-2.5" role="radiogroup" aria-label={t("tenantSelect.title")}>
              {tenants.map((item) => {
                const active = item.tenant_id === selectedTenant;
                return (
                  <button
                    key={item.tenant_id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => setSelectedTenant(item.tenant_id)}
                    className={`flex w-full items-start justify-between gap-3 rounded-xl border p-4 text-left transition ${
                      active
                        ? "border-indigo-500 bg-indigo-50/60 ring-2 ring-indigo-500/20"
                        : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50"
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <Building2
                          className={`h-4 w-4 shrink-0 ${active ? "text-indigo-600" : "text-slate-400"}`}
                        />
                        <span className="truncate text-sm font-semibold text-slate-900">
                          {item.tenant_id}
                        </span>
                      </div>
                      <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs text-slate-600">
                        <span className="rounded bg-slate-100 px-2 py-0.5 font-medium">
                          {t("tenantSelect.permissionsCount", {
                            count: item.permissions.length,
                          })}
                        </span>
                        {item.data_scopes.length > 0 && (
                          <span className="rounded bg-emerald-50 px-2 py-0.5 font-medium text-emerald-700">
                            {t("tenantSelect.scopesLabel")}: {item.data_scopes.join(", ")}
                          </span>
                        )}
                      </div>
                    </div>
                    <span
                      className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border ${
                        active
                          ? "border-indigo-600 bg-indigo-600 text-white"
                          : "border-slate-300 bg-white"
                      }`}
                    >
                      {active && <Check className="h-3 w-3" />}
                    </span>
                  </button>
                );
              })}
            </div>

            {errorMsg && (
              <p role="alert" className="mt-3 text-xs font-medium text-rose-600">
                {errorMsg}
              </p>
            )}

            <div className="mt-6 flex items-center justify-between gap-3">
              <Link
                to="/login"
                className="text-xs font-medium text-slate-500 transition hover:text-slate-800"
              >
                {t("tenantSelect.backToLogin")}
              </Link>
              <button
                type="button"
                disabled={!selectedTenant || submitting}
                onClick={() => void handleConfirm()}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-slate-900 px-5 py-2.5 text-sm font-medium text-white shadow-xs transition hover:bg-slate-700 active:scale-[0.99] disabled:opacity-60"
              >
                {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>
                  {submitting ? t("tenantSelect.confirming") : t("tenantSelect.confirm")}
                </span>
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
