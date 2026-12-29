import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  GitBranch,
  RefreshCw,
  Server,
  Shield,
  XCircle,
} from "lucide-react";
import { useI18n } from "../../i18n";
import { ApiError, fetchOpsConfig, fetchOpsOverview } from "../../lib/api";
import type { EffectiveConfigProjection, OpsOverviewResponse } from "../../lib/types";
import { useAuth } from "../auth/AuthContext";

function StatusPill({ ok, okLabel, badLabel }: { ok: boolean; okLabel: string; badLabel: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-medium ${
        ok ? "bg-emerald-50 text-emerald-700" : "bg-rose-50 text-rose-700"
      }`}
    >
      {ok ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
      <span>{ok ? okLabel : badLabel}</span>
    </span>
  );
}

export function OpsPage() {
  const { t } = useI18n();
  const { hasPermission } = useAuth();
  const canReadPolicy = hasPermission("policy:read");

  const [overview, setOverview] = useState<OpsOverviewResponse | null>(null);
  const [effectiveConfig, setEffectiveConfig] = useState<EffectiveConfigProjection | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const ov = await fetchOpsOverview();
      setOverview(ov);
      if (canReadPolicy) {
        try {
          const cfg = await fetchOpsConfig();
          setEffectiveConfig(cfg);
        } catch {
          setEffectiveConfig(null);
        }
      }
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("ops.errorGeneric", { code }));
    } finally {
      setLoading(false);
    }
  }, [canReadPolicy, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const errorKeys = overview?.errors ? Object.keys(overview.errors) : [];
  const deadLetters = overview?.aginix_metrics?.revoke_outbox_dead_letters ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("ops.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("ops.subtitle")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {overview && (
            <span className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700">
              {overview.metrics_source === "prometheus"
                ? t("ops.sourcePrometheus")
                : t("ops.sourceDirect")}
            </span>
          )}
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t("ops.refresh")}</span>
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

      {errorKeys.length > 0 && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
          <span>{t("ops.degradedBanner", { keys: errorKeys.join(", ") })}</span>
        </div>
      )}

      {deadLetters > 0 && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
          <span>{t("ops.deadLettersAlert", { count: deadLetters })}</span>
        </div>
      )}

      {loading && !overview ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-400">
          {t("app.loading")}
        </div>
      ) : overview ? (
        <>
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Server className="h-4 w-4 text-indigo-600" />
              <span>{t("ops.healthTitle")}</span>
            </div>
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-slate-200 p-4">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm font-semibold text-slate-900">
                    aginix-server
                  </span>
                  <div className="flex items-center gap-2">
                    <StatusPill
                      ok={overview.aginix_health.live}
                      okLabel={t("ops.live")}
                      badLabel={t("ops.down")}
                    />
                    <StatusPill
                      ok={overview.aginix_health.ready}
                      okLabel={t("ops.ready")}
                      badLabel={t("ops.notReady")}
                    />
                  </div>
                </div>
                {overview.aginix_health.details && (
                  <div className="mt-3 flex flex-wrap gap-1.5 text-xs">
                    {Object.entries(overview.aginix_health.details.checks).map(([key, ok]) => (
                      <span
                        key={key}
                        className={`rounded-md px-2 py-0.5 font-mono ${
                          ok ? "bg-emerald-50 text-emerald-700" : "bg-rose-50 text-rose-700"
                        }`}
                      >
                        {key}: {ok ? "ok" : "fail"}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-200 p-4">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm font-semibold text-slate-900">
                    search-gateway
                  </span>
                  {overview.gateway_health.configured ? (
                    <div className="flex items-center gap-2">
                      <StatusPill
                        ok={overview.gateway_health.live}
                        okLabel={t("ops.live")}
                        badLabel={t("ops.down")}
                      />
                      <StatusPill
                        ok={overview.gateway_health.ready}
                        okLabel={t("ops.ready")}
                        badLabel={t("ops.notReady")}
                      />
                    </div>
                  ) : (
                    <span className="text-xs text-slate-400">{t("ops.notConfigured")}</span>
                  )}
                </div>
                {overview.gateway_metrics && (
                  <div className="mt-3 flex flex-wrap gap-1.5 text-xs">
                    <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-slate-700">
                      {t("ops.gatewaySearchPoolBadge", {
                        used: overview.gateway_metrics.search_pool.acquired_conns,
                        max: overview.gateway_metrics.search_pool.max_conns,
                      })}
                    </span>
                    {overview.gateway_metrics.audit_pool && (
                      <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-slate-700">
                        {t("ops.gatewayAuditPoolBadge", {
                          used: overview.gateway_metrics.audit_pool.acquired_conns,
                          max: overview.gateway_metrics.audit_pool.max_conns,
                        })}
                      </span>
                    )}
                    <span
                      className={`rounded-md px-2 py-0.5 font-mono ${
                        overview.gateway_metrics.embedding_fallbacks > 0
                          ? "bg-amber-50 text-amber-700"
                          : "bg-emerald-50 text-emerald-700"
                      }`}
                    >
                      {t("ops.gatewayFallbackBadge", {
                        count: overview.gateway_metrics.embedding_fallbacks,
                      })}
                    </span>
                  </div>
                )}
              </div>
            </div>
          </section>

          <div className="grid gap-6 md:grid-cols-2">
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Activity className="h-4 w-4 text-indigo-600" />
                <span>{t("ops.panelThroughput")}</span>
              </div>
              {overview.aginix_metrics && (
                <>
                  <div className="mt-4 grid grid-cols-3 gap-3 text-center">
                    <div className="rounded-xl bg-slate-50 p-3">
                      <div className="text-xs text-slate-500">{t("ops.requestsStarted")}</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-slate-900">
                        {overview.aginix_metrics.requests_started}
                      </div>
                    </div>
                    <div className="rounded-xl bg-slate-50 p-3">
                      <div className="text-xs text-slate-500">{t("ops.requestsCompleted")}</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-slate-900">
                        {overview.aginix_metrics.requests_completed}
                      </div>
                    </div>
                    <div className="rounded-xl bg-slate-50 p-3">
                      <div className="text-xs text-slate-500">{t("ops.activeRequests")}</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-indigo-700">
                        {overview.aginix_metrics.active_requests}
                      </div>
                    </div>
                  </div>
                  <div className="mt-3 flex flex-wrap gap-1.5 text-xs">
                    {Object.entries(overview.aginix_metrics.outcomes).map(([k, v]) => (
                      <span
                        key={k}
                        className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-slate-700"
                      >
                        {k}: {v}
                      </span>
                    ))}
                  </div>
                </>
              )}
            </section>

            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Activity className="h-4 w-4 text-emerald-600" />
                <span>{t("ops.panelLatency")}</span>
              </div>
              {overview.aginix_metrics && (
                <div className="mt-4 grid grid-cols-3 gap-3 text-center">
                  {[
                    ["P50", overview.aginix_metrics.latency_p50_ms],
                    ["P95", overview.aginix_metrics.latency_p95_ms],
                    ["P99", overview.aginix_metrics.latency_p99_ms],
                  ].map(([label, val]) => (
                    <div key={String(label)} className="rounded-xl bg-slate-50 p-3">
                      <div className="text-xs text-slate-500">{label}</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-slate-900">
                        {val != null ? `${val} ms` : "—"}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Shield className="h-4 w-4 text-amber-600" />
                <span>{t("ops.panelSecurity")}</span>
              </div>
              {overview.aginix_metrics && (
                <div className="mt-4 grid grid-cols-3 gap-3 text-center">
                  <div className="rounded-xl bg-slate-50 p-3">
                    <div className="text-xs text-slate-500">{t("ops.auditFailures")}</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-slate-900">
                      {overview.aginix_metrics.audit_failures}
                    </div>
                  </div>
                  <div className="rounded-xl bg-slate-50 p-3">
                    <div className="text-xs text-slate-500">{t("ops.readinessLosses")}</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-slate-900">
                      {overview.aginix_metrics.readiness_losses}
                    </div>
                  </div>
                  <div
                    className={`rounded-xl p-3 ${
                      deadLetters > 0 ? "bg-rose-50 text-rose-700" : "bg-slate-50 text-slate-900"
                    }`}
                  >
                    <div className="text-xs">{t("ops.deadLetters")}</div>
                    <div className="mt-1 font-mono text-lg font-semibold">{deadLetters}</div>
                  </div>
                </div>
              )}
            </section>

            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Database className="h-4 w-4 text-slate-600" />
                <span>{t("ops.panelGateway")}</span>
              </div>
              {overview.gateway_metrics ? (
                <dl className="mt-4 space-y-2 text-xs">
                  <div className="flex justify-between">
                    <dt className="text-slate-500">{t("ops.searchPool")}</dt>
                    <dd className="font-mono text-slate-900">
                      {overview.gateway_metrics.search_pool.acquired_conns} /{" "}
                      {overview.gateway_metrics.search_pool.max_conns}
                    </dd>
                  </div>
                  {overview.gateway_metrics.audit_pool && (
                    <div className="flex justify-between">
                      <dt className="text-slate-500">{t("ops.auditPool")}</dt>
                      <dd className="font-mono text-slate-900">
                        {overview.gateway_metrics.audit_pool.acquired_conns} /{" "}
                        {overview.gateway_metrics.audit_pool.max_conns}
                      </dd>
                    </div>
                  )}
                  <div className="flex justify-between">
                    <dt className="text-slate-500">{t("ops.embeddingFallbacks")}</dt>
                    <dd className="font-mono text-slate-900">
                      {overview.gateway_metrics.embedding_fallbacks}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500">{t("ops.slowQueries")}</dt>
                    <dd className="font-mono text-slate-900">
                      {overview.gateway_metrics.slow_queries ?? 0}
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="mt-4 text-xs text-slate-400">{t("ops.notConfigured")}</p>
              )}
            </section>

            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <GitBranch className="h-4 w-4 text-indigo-600" />
                  <span>{t("ops.panelStages")}</span>
                </div>
                <Link
                  to="/traces?status=error"
                  className="text-xs font-medium text-indigo-600 hover:underline"
                >
                  {t("ops.viewErrorTraces")}
                </Link>
              </div>
              {(() => {
                const entries: Array<[string, number]> = [
                  ...Object.entries(overview.aginix_metrics?.stage_p95_ms ?? {}).map(
                    ([k, v]) => [`aginix.${k}`, v] as [string, number],
                  ),
                  ...Object.entries(overview.gateway_metrics?.stage_p95_ms ?? {}).map(
                    ([k, v]) => [`gateway.${k}`, v] as [string, number],
                  ),
                ].sort((a, b) => b[1] - a[1]);
                if (entries.length === 0) {
                  return <p className="mt-3 text-xs text-slate-400">{t("ops.noStageData")}</p>;
                }
                return (
                  <dl className="mt-3 space-y-1.5 text-xs">
                    {entries.map(([stage, ms]) => (
                      <div key={stage} className="flex items-center justify-between">
                        <dt className="font-mono text-slate-600">{stage}</dt>
                        <dd className="font-mono font-medium text-slate-900">{ms} ms</dd>
                      </div>
                    ))}
                  </dl>
                );
              })()}
            </section>

            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Activity className="h-4 w-4 text-indigo-600" />
                <span>{t("ops.panelGroundingTokens")}</span>
              </div>
              <div className="mt-3 grid grid-cols-2 gap-3 text-center">
                <div className="rounded-xl bg-slate-50 p-3">
                  <div className="text-xs text-slate-500">{t("ops.promptTokens")}</div>
                  <div className="mt-1 font-mono text-lg font-semibold text-slate-900">
                    {overview.aginix_metrics?.llm_tokens?.prompt ?? 0}
                  </div>
                </div>
                <div className="rounded-xl bg-slate-50 p-3">
                  <div className="text-xs text-slate-500">{t("ops.completionTokens")}</div>
                  <div className="mt-1 font-mono text-lg font-semibold text-slate-900">
                    {overview.aginix_metrics?.llm_tokens?.completion ?? 0}
                  </div>
                </div>
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5 text-xs">
                {Object.entries(overview.aginix_metrics?.grounding_outcomes ?? {}).map(([k, v]) => (
                  <span
                    key={`g-${k}`}
                    className="rounded-md bg-emerald-50 px-2 py-0.5 font-mono text-emerald-700"
                  >
                    grounding.{k}: {v}
                  </span>
                ))}
                {Object.entries(overview.aginix_metrics?.stop_reasons ?? {}).map(([k, v]) => (
                  <span
                    key={`s-${k}`}
                    className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-slate-700"
                  >
                    stop.{k}: {v}
                  </span>
                ))}
              </div>
            </section>
          </div>

          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <h2 className="text-sm font-semibold text-slate-900">{t("ops.configTitle")}</h2>
            {!canReadPolicy ? (
              <p className="mt-2 text-xs text-slate-500">{t("ops.configNoPermission")}</p>
            ) : effectiveConfig ? (
              <div className="mt-4 space-y-4 text-xs">
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  {[
                    ["policy_version", effectiveConfig.policy_version],
                    ["required_permission", effectiveConfig.required_permission],
                    ["require_grounding", String(effectiveConfig.require_grounding)],
                    ["max_iterations / max_limit", `${effectiveConfig.max_iterations} / ${effectiveConfig.max_limit}`],
                    [
                      "synthesis_model",
                      effectiveConfig.synthesis_enabled
                        ? `${effectiveConfig.synthesis_model ?? "enabled"} (${effectiveConfig.synthesis_secret_source ?? "redacted"})`
                        : "disabled",
                    ],
                    [
                      "control_plane",
                      effectiveConfig.control_plane_enabled
                        ? `enabled (rev=${effectiveConfig.control_plane_revision ?? 0}${
                            effectiveConfig.control_plane_sync_lag_secs != null
                              ? `, lag=${effectiveConfig.control_plane_sync_lag_secs}s`
                              : ""
                          })`
                        : "static_toml",
                    ],
                    ["redis_topology", `${effectiveConfig.redis_topology} (tls=${effectiveConfig.redis_tls})`],
                    ["audit_backend", `${effectiveConfig.audit_backend} (${effectiveConfig.audit_secret_source ?? "none"})`],
                    ["revoke_outbox", effectiveConfig.revoke_outbox_backend],
                    ["search_secret_source", effectiveConfig.search_secret_source],
                  ].map(([k, v]) => (
                    <div key={k} className="rounded-xl bg-slate-50 p-3">
                      <div className="font-mono text-[11px] text-slate-500">{k}</div>
                      <div className="mt-1 font-mono font-medium text-slate-900">{v}</div>
                    </div>
                  ))}
                </div>

                {effectiveConfig.organization_mappings.length > 0 && (
                  <div>
                    <div className="mb-2 font-medium text-slate-700">
                      {t("ops.configOrgMappings")}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {effectiveConfig.organization_mappings.map((m) => (
                        <span
                          key={m.organization}
                          className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-[11px] text-slate-700"
                        >
                          {m.organization} → {m.tenant_id} [{m.data_scopes.join(",")}]
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : null}
          </section>
        </>
      ) : null}
    </div>
  );
}
