import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Coins, DollarSign, Gauge, RefreshCw } from "lucide-react";
import { useI18n } from "../../i18n";
import {
  ApiError,
  fetchAdminTenantPolicy,
  fetchQuotaStatus,
  fetchQuotaUsage,
} from "../../lib/api";
import type {
  QuotaSnapshot,
  TenantPolicyRecord,
  TokenUsageSummary,
} from "../../lib/types";
import { useAuth } from "../auth/AuthContext";

function formatUsdFromMicros(micros: number): string {
  return `$${(micros / 1_000_000).toFixed(4)}`;
}

function computeBudgetPercent(used: number, limit: number | null | undefined): number | null {
  if (limit == null || limit <= 0) return null;
  return Math.min(100, Math.round((used / limit) * 100));
}

export function QuotaPage() {
  const { t, locale } = useI18n();
  const { identity, hasPermission } = useAuth();
  const [snapshot, setSnapshot] = useState<QuotaSnapshot | null>(null);
  const [usage, setUsage] = useState<TokenUsageSummary | null>(null);
  const [usageUnavailable, setUsageUnavailable] = useState(false);
  const [usageErrorMsg, setUsageErrorMsg] = useState<string | null>(null);
  const [tenantPolicy, setTenantPolicy] = useState<TenantPolicyRecord | null>(null);
  const [fetchedAt, setFetchedAt] = useState<Date | null>(null);
  const [remainingSecs, setRemainingSecs] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const autoRefreshedForZeroRef = useRef(false);
  const seqRef = useRef(0);

  const load = useCallback(async () => {
    const seq = ++seqRef.current;
    setLoading(true);
    setErrorMsg(null);
    setUsageErrorMsg(null);
    try {
      const now = new Date();
      const todayUtc = now.toISOString().slice(0, 10);
      const monthStartUtc = `${todayUtc.slice(0, 7)}-01`;

      const [quotaRes, usageRes, policyRes] = await Promise.allSettled([
        fetchQuotaStatus(),
        fetchQuotaUsage({ from: monthStartUtc, to: todayUtc }),
        hasPermission("policy:read") && identity?.tenant_id
          ? fetchAdminTenantPolicy(identity.tenant_id)
          : Promise.resolve(null),
      ]);
      if (seqRef.current !== seq) return;

      if (quotaRes.status === "fulfilled") {
        setSnapshot(quotaRes.value);
        setFetchedAt(new Date());
        setRemainingSecs(quotaRes.value.window_remaining_secs);
        autoRefreshedForZeroRef.current = quotaRes.value.window_remaining_secs <= 0;
      } else {
        const err = quotaRes.reason;
        const code = err instanceof ApiError ? err.code : "network_error";
        setErrorMsg(t("quota.errorGeneric", { code }));
      }

      if (usageRes.status === "fulfilled") {
        setUsage(usageRes.value);
        setUsageUnavailable(false);
        setUsageErrorMsg(null);
      } else {
        const err = usageRes.reason;
        if (err instanceof ApiError && err.code === "control_plane_not_configured") {
          setUsageUnavailable(true);
          setUsageErrorMsg(null);
          setUsage(null);
        } else {
          const code = err instanceof ApiError ? err.code : "network_error";
          setUsageUnavailable(false);
          setUsage(null);
          setUsageErrorMsg(t("quota.errorGeneric", { code }));
        }
      }

      if (policyRes.status === "fulfilled") {
        setTenantPolicy(policyRes.value);
      }
    } catch (err) {
      if (seqRef.current !== seq) return;
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("quota.errorGeneric", { code }));
    } finally {
      if (seqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [hasPermission, identity?.tenant_id, t]);

  useEffect(() => {
    void load();
    return () => {
      seqRef.current += 1;
    };
  }, [load]);

  useEffect(() => {
    if (remainingSecs === null) return;
    if (remainingSecs <= 0) {
      if (!autoRefreshedForZeroRef.current) {
        autoRefreshedForZeroRef.current = true;
        const timer = window.setTimeout(() => {
          void load();
        }, 600);
        return () => window.clearTimeout(timer);
      }
      return;
    }
    const timer = window.setInterval(() => {
      setRemainingSecs((prev) => (prev != null && prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [load, remainingSecs]);

  const reqPct =
    snapshot && snapshot.max_requests > 0
      ? Math.min(100, Math.round((snapshot.current_requests / snapshot.max_requests) * 100))
      : 0;
  const activePct =
    snapshot && snapshot.max_active > 0
      ? Math.min(100, Math.round((snapshot.active_leases / snapshot.max_active) * 100))
      : 0;
  const highUsage = reqPct >= 80 || activePct >= 80;

  const todayUtc = usage?.to || new Date().toISOString().slice(0, 10);
  const todayRow = usage?.by_date.find((d) => d.date === todayUtc) ?? {
    date: todayUtc,
    input_tokens: 0,
    output_tokens: 0,
    total_tokens: 0,
    cost_micros: 0,
    request_count: 0,
  };
  const warnPct = tenantPolicy?.budget_warn_percent ?? 80;
  const dailyTokenPct = computeBudgetPercent(todayRow.total_tokens, tenantPolicy?.daily_token_limit);
  const monthlyTokenPct = computeBudgetPercent(
    usage?.total_tokens ?? 0,
    tenantPolicy?.monthly_token_limit,
  );
  const dailyCostPct = computeBudgetPercent(
    todayRow.cost_micros,
    tenantPolicy?.daily_cost_limit_micros,
  );
  const monthlyCostPct = computeBudgetPercent(
    usage?.cost_micros ?? 0,
    tenantPolicy?.monthly_cost_limit_micros,
  );

  const barColor = (pct: number) => {
    if (pct >= 100) return "bg-rose-500";
    if (pct >= warnPct) return "bg-amber-500";
    return "bg-indigo-600";
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("quota.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("quota.subtitle")}</p>
        </div>
        <div className="flex items-center gap-2.5">
          {hasPermission("policy:read") && (
            <Link
              to="/policies"
              className="rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-2 text-xs font-medium text-indigo-700 hover:bg-indigo-100"
            >
              {t("quota.managePolicyLink")}
            </Link>
          )}
          {fetchedAt && (
            <span className="text-xs text-slate-400">
              {t("quota.lastUpdated", {
                time: fetchedAt.toLocaleTimeString(locale, {
                  hour: "2-digit",
                  minute: "2-digit",
                  second: "2-digit",
                }),
              })}
            </span>
          )}
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>{t("quota.refresh")}</span>
          </button>
        </div>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800"
        >
          {errorMsg}
        </div>
      )}

      {highUsage && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
          <span>{t("quota.highUsageAlert")}</span>
        </div>
      )}

      {loading && !snapshot ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-400">
          {t("app.loading")}
        </div>
      ) : snapshot ? (
        <div className="grid gap-6 md:grid-cols-2">
          <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Gauge className="h-4 w-4 text-indigo-600" />
              <span>{t("quota.windowCard")}</span>
            </div>
            <div className="mt-4 flex items-baseline justify-between">
              <span className="text-2xl font-semibold text-slate-900">{reqPct}%</span>
              <span className="text-xs font-medium text-slate-600">
                {t("quota.windowUsage", {
                  used: snapshot.current_requests,
                  max: snapshot.max_requests,
                })}
              </span>
            </div>
            <div className="mt-3 h-2.5 overflow-hidden rounded-full bg-slate-100">
              <div
                className={`h-full rounded-full transition-all ${
                  reqPct >= 80 ? "bg-amber-500" : "bg-indigo-600"
                }`}
                style={{ width: `${reqPct}%` }}
              />
            </div>
            <p className="mt-3 text-xs text-slate-500">
              {remainingSecs != null && remainingSecs <= 0
                ? t("quota.windowResetting", { window: snapshot.window_secs })
                : t("quota.windowReset", {
                    window: snapshot.window_secs,
                    remaining: remainingSecs ?? snapshot.window_remaining_secs,
                  })}
            </p>
          </section>

          <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Gauge className="h-4 w-4 text-emerald-600" />
              <span>{t("quota.activeCard")}</span>
            </div>
            <div className="mt-4 flex items-baseline justify-between">
              <span className="text-2xl font-semibold text-slate-900">{activePct}%</span>
              <span className="text-xs font-medium text-slate-600">
                {t("quota.activeUsage", {
                  active: snapshot.active_leases,
                  max: snapshot.max_active,
                })}
              </span>
            </div>
            <div className="mt-3 h-2.5 overflow-hidden rounded-full bg-slate-100">
              <div
                className={`h-full rounded-full transition-all ${
                  activePct >= 80 ? "bg-amber-500" : "bg-emerald-600"
                }`}
                style={{ width: `${activePct}%` }}
              />
            </div>
            <p className="mt-3 text-xs text-slate-500">{t("quota.activeHint")}</p>
          </section>
        </div>
      ) : null}

      {/* Token Usage & Estimated Cost Dashboard */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-slate-900">{t("quota.tokenUsageTitle")}</h2>
          {usage && (
            <span className="font-mono text-xs text-slate-500">
              {t("quota.tokenUsageWindow", { from: usage.from, to: usage.to })}
            </span>
          )}
        </div>

        {usageUnavailable ? (
          <div className="rounded-2xl border border-slate-200 bg-white p-5 text-xs text-slate-500">
            {t("quota.usageUnavailable")}
          </div>
        ) : usageErrorMsg ? (
          <div
            role="alert"
            className="rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800"
          >
            {usageErrorMsg}
          </div>
        ) : usage ? (
          <>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-600">
                  <Coins className="h-4 w-4 text-indigo-600" />
                  <span>{t("quota.todayTokensCard")}</span>
                </div>
                <div className="mt-3 font-mono text-2xl font-semibold text-slate-900">
                  {todayRow.total_tokens.toLocaleString(locale)}
                </div>
                <div className="mt-1 text-[11px] text-slate-500">
                  {t("quota.tokenBreakdown", {
                    input: todayRow.input_tokens.toLocaleString(locale),
                    output: todayRow.output_tokens.toLocaleString(locale),
                  })}
                </div>
                {dailyTokenPct != null && tenantPolicy?.daily_token_limit ? (
                  <div className="mt-3">
                    <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                      <div
                        className={`h-full rounded-full ${barColor(dailyTokenPct)}`}
                        style={{ width: `${dailyTokenPct}%` }}
                      />
                    </div>
                    <div className="mt-1.5 text-[11px] text-slate-500">
                      {t("quota.dailyTokenBudget", {
                        used: todayRow.total_tokens.toLocaleString(locale),
                        limit: tenantPolicy.daily_token_limit.toLocaleString(locale),
                        pct: dailyTokenPct,
                      })}
                    </div>
                  </div>
                ) : (
                  <div className="mt-3 text-[11px] text-slate-400">{t("quota.noBudgetLimit")}</div>
                )}
              </div>

              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-600">
                  <DollarSign className="h-4 w-4 text-emerald-600" />
                  <span>{t("quota.todayCostCard")}</span>
                </div>
                <div className="mt-3 font-mono text-2xl font-semibold text-slate-900">
                  {formatUsdFromMicros(todayRow.cost_micros)}
                </div>
                <div className="mt-1 text-[11px] text-slate-500">
                  {t("quota.requestsCount", { count: todayRow.request_count })}
                </div>
                {dailyCostPct != null && tenantPolicy?.daily_cost_limit_micros ? (
                  <div className="mt-3">
                    <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                      <div
                        className={`h-full rounded-full ${barColor(dailyCostPct)}`}
                        style={{ width: `${dailyCostPct}%` }}
                      />
                    </div>
                    <div className="mt-1.5 text-[11px] text-slate-500">
                      {t("quota.dailyCostBudget", {
                        used: formatUsdFromMicros(todayRow.cost_micros),
                        limit: formatUsdFromMicros(tenantPolicy.daily_cost_limit_micros),
                        pct: dailyCostPct,
                      })}
                    </div>
                  </div>
                ) : (
                  <div className="mt-3 text-[11px] text-slate-400">{t("quota.noBudgetLimit")}</div>
                )}
              </div>

              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-600">
                  <Coins className="h-4 w-4 text-indigo-600" />
                  <span>{t("quota.monthlyTokensCard")}</span>
                </div>
                <div className="mt-3 font-mono text-2xl font-semibold text-slate-900">
                  {usage.total_tokens.toLocaleString(locale)}
                </div>
                <div className="mt-1 text-[11px] text-slate-500">
                  {t("quota.tokenBreakdown", {
                    input: usage.input_tokens.toLocaleString(locale),
                    output: usage.output_tokens.toLocaleString(locale),
                  })}
                </div>
                {monthlyTokenPct != null && tenantPolicy?.monthly_token_limit ? (
                  <div className="mt-3">
                    <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                      <div
                        className={`h-full rounded-full ${barColor(monthlyTokenPct)}`}
                        style={{ width: `${monthlyTokenPct}%` }}
                      />
                    </div>
                    <div className="mt-1.5 text-[11px] text-slate-500">
                      {t("quota.monthlyTokenBudget", {
                        used: usage.total_tokens.toLocaleString(locale),
                        limit: tenantPolicy.monthly_token_limit.toLocaleString(locale),
                        pct: monthlyTokenPct,
                      })}
                    </div>
                  </div>
                ) : (
                  <div className="mt-3 text-[11px] text-slate-400">{t("quota.noBudgetLimit")}</div>
                )}
              </div>

              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-600">
                  <DollarSign className="h-4 w-4 text-emerald-600" />
                  <span>{t("quota.monthlyCostCard")}</span>
                </div>
                <div className="mt-3 font-mono text-2xl font-semibold text-slate-900">
                  {formatUsdFromMicros(usage.cost_micros)}
                </div>
                <div className="mt-1 text-[11px] text-slate-500">
                  {t("quota.requestsCount", { count: usage.request_count })}
                </div>
                {monthlyCostPct != null && tenantPolicy?.monthly_cost_limit_micros ? (
                  <div className="mt-3">
                    <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                      <div
                        className={`h-full rounded-full ${barColor(monthlyCostPct)}`}
                        style={{ width: `${monthlyCostPct}%` }}
                      />
                    </div>
                    <div className="mt-1.5 text-[11px] text-slate-500">
                      {t("quota.monthlyCostBudget", {
                        used: formatUsdFromMicros(usage.cost_micros),
                        limit: formatUsdFromMicros(tenantPolicy.monthly_cost_limit_micros),
                        pct: monthlyCostPct,
                      })}
                    </div>
                  </div>
                ) : (
                  <div className="mt-3 text-[11px] text-slate-400">{t("quota.noBudgetLimit")}</div>
                )}
              </div>
            </div>

            <div className="grid gap-6 lg:grid-cols-2">
              <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
                <div className="border-b border-slate-100 px-5 py-3.5 text-sm font-semibold text-slate-900">
                  {t("quota.byModelTitle")}
                </div>
                <div className="overflow-x-auto">
                  <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                    <thead className="bg-slate-50 font-semibold text-slate-600">
                      <tr>
                        <th className="px-4 py-2.5">{t("quota.colModel")}</th>
                        <th className="px-4 py-2.5 text-right">{t("quota.colTotalTokens")}</th>
                        <th className="px-4 py-2.5 text-right">{t("quota.colCostUsd")}</th>
                        <th className="px-4 py-2.5 text-right">{t("quota.colRequests")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {usage.by_model.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="px-4 py-6 text-center text-slate-400">
                            {t("quota.usageEmpty")}
                          </td>
                        </tr>
                      ) : (
                        usage.by_model.map((row) => (
                          <tr key={`${row.provider_id}:${row.model}`}>
                            <td className="px-4 py-2.5 font-mono">
                              <div className="font-medium text-slate-900">{row.model}</div>
                              <div className="text-[11px] text-slate-400">{row.provider_id}</div>
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-slate-800">
                              {row.total_tokens.toLocaleString(locale)}
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-slate-800">
                              {formatUsdFromMicros(row.cost_micros)}
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-slate-600">
                              {row.request_count}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>

              <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
                <div className="border-b border-slate-100 px-5 py-3.5 text-sm font-semibold text-slate-900">
                  {t("quota.byDateTitle")}
                </div>
                <div className="overflow-x-auto">
                  <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                    <thead className="bg-slate-50 font-semibold text-slate-600">
                      <tr>
                        <th className="px-4 py-2.5">{t("quota.colDate")}</th>
                        <th className="px-4 py-2.5 text-right">{t("quota.colInputTokens")}</th>
                        <th className="px-4 py-2.5 text-right">{t("quota.colOutputTokens")}</th>
                        <th className="px-4 py-2.5 text-right">{t("quota.colCostUsd")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {usage.by_date.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="px-4 py-6 text-center text-slate-400">
                            {t("quota.usageEmpty")}
                          </td>
                        </tr>
                      ) : (
                        usage.by_date.map((row) => (
                          <tr key={row.date}>
                            <td className="px-4 py-2.5 font-mono text-slate-800">{row.date}</td>
                            <td className="px-4 py-2.5 text-right font-mono text-slate-700">
                              {row.input_tokens.toLocaleString(locale)}
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-slate-700">
                              {row.output_tokens.toLocaleString(locale)}
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-slate-900">
                              {formatUsdFromMicros(row.cost_micros)}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          </>
        ) : null}
      </section>
    </div>
  );
}
