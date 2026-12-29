import { useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { Loader2, LogOut, ShieldCheck } from "lucide-react";
import { LanguageSwitcher, useI18n } from "../i18n";
import { useAuth } from "../features/auth/AuthContext";
import { ApiError } from "../lib/api";
import { canAccessNavItem, getDefaultRouteForPermissions, NAV_GROUPS, NAV_ITEMS } from "./routes";

export function AppShell() {
  const { identity, signOut, isLoggingOut, switchActiveTenant, isSwitchingTenant } =
    useAuth();
  const { locale, t } = useI18n();
  const navigate = useNavigate();
  const location = useLocation();
  const [switchError, setSwitchError] = useState<string | null>(null);

  const currentPermissions = identity?.permissions ?? [];
  const visibleNav = NAV_ITEMS.filter((item) => canAccessNavItem(item, currentPermissions));
  const visibleGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: visibleNav.filter((item) => item.group === group.id),
  })).filter((group) => group.items.length > 0);
  const availableTenants = identity?.available_tenants ?? [];
  const canSwitchTenant = availableTenants.length > 1;

  const handleSignOut = async () => {
    await signOut();
    navigate("/login", { replace: true });
  };

  const handleTenantChange = async (nextTenantId: string) => {
    if (!identity || nextTenantId === identity.tenant_id || isSwitchingTenant) {
      return;
    }
    setSwitchError(null);
    try {
      const nextIdentity = await switchActiveTenant(nextTenantId);
      const nextPerms = nextIdentity?.permissions ?? [];
      const currentNav = NAV_ITEMS.find((item) => item.to === location.pathname);
      const targetRoute =
        currentNav && canAccessNavItem(currentNav, nextPerms)
          ? currentNav.to
          : (getDefaultRouteForPermissions(nextPerms) ?? "/");
      navigate(targetRoute, { replace: true });
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setSwitchError(t("app.switchTenantError", { code }));
    }
  };

  const formattedExpiry =
    identity?.expires_at_unix_secs != null
      ? new Date(identity.expires_at_unix_secs * 1000).toLocaleTimeString(locale, {
          hour: "2-digit",
          minute: "2-digit",
        })
      : null;

  return (
    <div className="flex min-h-screen flex-col bg-slate-50">
      <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-2.5 sm:gap-3 sm:px-6 sm:py-3">
          <div className="flex items-center gap-2.5 sm:gap-3">
            <ShieldCheck className="h-5 w-5 shrink-0 text-indigo-600 sm:h-6 sm:w-6" />
            <div>
              <div className="text-sm font-semibold text-slate-900">{t("app.brand")}</div>
              <div className="hidden text-xs text-slate-500 sm:block">{t("app.tagline")}</div>
            </div>
          </div>

          {identity && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs sm:gap-2">
              {canSwitchTenant ? (
                <label className="inline-flex items-center gap-1.5 rounded-md bg-indigo-50 px-2.5 py-1 font-medium text-indigo-700">
                  <span>{t("app.tenant")}:</span>
                  <select
                    aria-label={t("app.switchTenantLabel")}
                    disabled={isSwitchingTenant}
                    value={identity.tenant_id}
                    onChange={(e) => void handleTenantChange(e.target.value)}
                    className="rounded bg-transparent font-semibold text-indigo-800 focus:outline-none disabled:opacity-60"
                  >
                    {availableTenants.map((tenant) => (
                      <option key={tenant} value={tenant}>
                        {tenant}
                      </option>
                    ))}
                  </select>
                  {isSwitchingTenant && <Loader2 className="h-3 w-3 animate-spin" />}
                </label>
              ) : (
                <span className="rounded-md bg-indigo-50 px-2.5 py-1 font-medium text-indigo-700">
                  {t("app.tenant")}: {identity.tenant_id}
                </span>
              )}
              <span className="hidden rounded-md bg-slate-100 px-2.5 py-1 font-medium text-slate-700 sm:inline-flex">
                {t("app.policy")}: {identity.policy_version}
              </span>
              <span className="hidden rounded-md bg-emerald-50 px-2.5 py-1 font-medium text-emerald-700 md:inline-flex">
                {t("app.scopes")}: {identity.data_scopes.join(", ")}
              </span>
              {formattedExpiry && (
                <span className="hidden text-slate-500 lg:inline">
                  {t("app.sessionExpires", { time: formattedExpiry })}
                </span>
              )}
              <LanguageSwitcher />
              <button
                type="button"
                onClick={handleSignOut}
                disabled={isLoggingOut}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-60"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>{isLoggingOut ? t("app.loggingOut") : t("app.logout")}</span>
              </button>
            </div>
          )}
        </div>
        {switchError && (
          <div
            role="alert"
            className="border-t border-rose-200 bg-rose-50 px-4 py-1.5 text-center text-xs font-medium text-rose-700"
          >
            {switchError}
          </div>
        )}
      </header>

      <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 px-4 py-6 sm:px-6 lg:flex-row lg:items-start">
        <nav
          aria-label="Primary"
          className="relative w-full shrink-0 lg:sticky lg:top-20 lg:max-h-[calc(100vh-5.5rem)] lg:w-56 lg:overflow-y-auto"
        >
          {/* Mobile horizontal scrollable tab strip with right-edge fade scroll cue */}
          <div className="relative lg:hidden">
            <ul className="flex gap-1.5 overflow-x-auto pb-1 pr-8">
              {visibleNav.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.to} className="shrink-0">
                    <NavLink
                      to={item.to}
                      className={({ isActive }) =>
                        `flex items-center gap-2 rounded-xl px-3 py-2 text-sm font-medium transition ${
                          isActive
                            ? "bg-slate-900 text-white shadow-xs"
                            : "text-slate-600 hover:bg-slate-200/70 hover:text-slate-900"
                        }`
                      }
                    >
                      <Icon className="h-4 w-4" />
                      <span>{t(item.labelKey)}</span>
                    </NavLink>
                  </li>
                );
              })}
            </ul>
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-y-0 right-0 w-10 bg-gradient-to-l from-slate-50 via-slate-50/80 to-transparent"
            />
          </div>

          {/* Desktop grouped sidebar distinguishing Workspace / Tenant Admin / Platform Ops */}
          <div className="hidden space-y-5 lg:block">
            {visibleGroups.map((group) => (
              <div key={group.id}>
                <div className="mb-1.5 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  {t(group.labelKey)}
                </div>
                <ul className="space-y-1">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    return (
                      <li key={item.to}>
                        <NavLink
                          to={item.to}
                          className={({ isActive }) =>
                            `flex items-center gap-2 rounded-xl px-3 py-2 text-sm font-medium transition ${
                              isActive
                                ? "bg-slate-900 text-white shadow-xs"
                                : "text-slate-600 hover:bg-slate-200/70 hover:text-slate-900"
                            }`
                          }
                        >
                          <Icon className="h-4 w-4" />
                          <span>{t(item.labelKey)}</span>
                        </NavLink>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </div>
        </nav>

        <main className="min-w-0 flex-1">
          <Outlet key={identity?.tenant_id ?? "anon"} />
        </main>
      </div>
    </div>
  );
}
