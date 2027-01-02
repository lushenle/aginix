import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  ExternalLink,
  GitBranch,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  Shield,
  Trash2,
  XCircle,
} from "lucide-react";
import { useI18n } from "../../i18n";
import {
  ApiError,
  fetchAdminObservability,
  fetchOpsConfig,
  fetchOpsOverview,
  fetchRevokeDeadLetters,
  purgeRevokeDeadLetter,
  replayRevokeDeadLetter,
  triggerControlPlaneSync,
  updateAdminObservability,
} from "../../lib/api";
import type {
  EffectiveConfigProjection,
  OpsOverviewResponse,
  RevokeDeadLetterItem,
  RuntimeObservabilitySettings,
} from "../../lib/types";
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
  const { authConfig, hasPermission } = useAuth();
  const canReadPolicy = hasPermission("policy:read");
  const canWritePolicy = hasPermission("policy:write");

  const [overview, setOverview] = useState<OpsOverviewResponse | null>(null);
  const [effectiveConfig, setEffectiveConfig] = useState<EffectiveConfigProjection | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncBanner, setSyncBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [dlqConfigured, setDlqConfigured] = useState(false);
  const [dlqItems, setDlqItems] = useState<RevokeDeadLetterItem[]>([]);
  const [dlqPending, setDlqPending] = useState<{
    kind: "replay" | "purge";
    item: RevokeDeadLetterItem;
  } | null>(null);
  const [dlqActing, setDlqActing] = useState(false);
  const [obsSettings, setObsSettings] = useState<RuntimeObservabilitySettings | null>(null);
  const [obsSampleRatio, setObsSampleRatio] = useState("1");
  const [obsSlowMs, setObsSlowMs] = useState("1000");
  const [obsSaving, setObsSaving] = useState(false);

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
      try {
        const dlq = await fetchRevokeDeadLetters(50);
        setDlqConfigured(dlq.configured);
        setDlqItems(dlq.items ?? []);
      } catch {
        setDlqConfigured(false);
        setDlqItems([]);
      }
      try {
        const obs = await fetchAdminObservability();
        setObsSettings(obs);
        setObsSampleRatio(String(obs.trace_sample_ratio));
        setObsSlowMs(String(obs.slow_query_threshold_ms));
      } catch {
        setObsSettings(null);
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
  const grafanaUrl = (overview?.grafana_url || authConfig.grafana_url || "").trim();

  const handleSyncNow = async () => {
    setSyncing(true);
    setSyncBanner(null);
    try {
      const res = await triggerControlPlaneSync();
      if (res.enabled === false || res.synced === false) {
        setSyncBanner({ kind: "err", text: t("policies.syncUnavailable") });
        return;
      }
      const rev = res.revision ?? res.global_revision ?? 0;
      setSyncBanner({ kind: "ok", text: t("policies.syncSuccess", { rev }) });
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 503)) {
        setSyncBanner({ kind: "err", text: t("policies.syncUnavailable") });
      } else {
        setSyncBanner({
          kind: "err",
          text: err instanceof ApiError ? `${err.code} (${err.status})` : String(err),
        });
      }
    } finally {
      setSyncing(false);
    }
  };

  const handleConfirmDlqAction = async () => {
    if (!dlqPending) return;
    setDlqActing(true);
    setSyncBanner(null);
    try {
      const { kind, item } = dlqPending;
      if (kind === "replay") {
        await replayRevokeDeadLetter(item.record_id);
        setSyncBanner({ kind: "ok", text: t("ops.dlqReplayedOk", { id: item.record_id }) });
      } else {
        await purgeRevokeDeadLetter(item.record_id);
        setSyncBanner({ kind: "ok", text: t("ops.dlqPurgedOk", { id: item.record_id }) });
      }
      setDlqPending(null);
      const dlq = await fetchRevokeDeadLetters(50);
      setDlqConfigured(dlq.configured);
      setDlqItems(dlq.items ?? []);
    } catch (err) {
      setDlqPending(null);
      const msg = err instanceof ApiError ? `${err.code} (${err.status})` : String(err);
      setSyncBanner({ kind: "err", text: msg });
    } finally {
      setDlqActing(false);
    }
  };

  const handleSaveObservability = async (e: FormEvent) => {
    e.preventDefault();
    const ratio = Number(obsSampleRatio);
    const slowMs = Number.parseInt(obsSlowMs, 10);
    if (
      !Number.isFinite(ratio) ||
      ratio < 0 ||
      ratio > 1 ||
      !Number.isFinite(slowMs) ||
      slowMs < 50 ||
      slowMs > 60000
    ) {
      setSyncBanner({ kind: "err", text: t("ops.obsInvalid") });
      return;
    }
    setObsSaving(true);
    setSyncBanner(null);
    try {
      const res = await updateAdminObservability({
        trace_sample_ratio: ratio,
        slow_query_threshold_ms: slowMs,
        expected_revision: obsSettings?.revision,
        change_summary: `update observability sampling=${ratio} slow_ms=${slowMs}`,
      });
      setObsSettings(res.observability);
      setObsSampleRatio(String(res.observability.trace_sample_ratio));
      setObsSlowMs(String(res.observability.slow_query_threshold_ms));
      setSyncBanner({ kind: "ok", text: t("ops.obsSaved", { rev: res.global_revision }) });
    } catch (err) {
      const msg = err instanceof ApiError ? `${err.code} (${err.status})` : String(err);
      setSyncBanner({ kind: "err", text: msg });
    } finally {
      setObsSaving(false);
    }
  };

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
          {grafanaUrl && (
            <a
              href={grafanaUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>{t("ops.openGrafana")}</span>
            </a>
          )}
          {canWritePolicy && (
            <button
              type="button"
              disabled={syncing}
              onClick={() => void handleSyncNow()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-200 bg-indigo-50 px-3.5 py-2 text-xs font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${syncing ? "animate-spin" : ""}`} />
              <span>{syncing ? t("policies.syncing") : t("policies.syncNow")}</span>
            </button>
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

      {syncBanner && (
        <div
          role="status"
          className={`rounded-2xl border p-3.5 text-xs ${
            syncBanner.kind === "ok"
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-amber-200 bg-amber-50 text-amber-900"
          }`}
        >
          {syncBanner.text}
        </div>
      )}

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

          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">{t("ops.dlqTitle")}</h2>
                <p className="mt-0.5 text-xs text-slate-500">{t("ops.dlqSubtitle")}</p>
              </div>
            </div>
            {!dlqConfigured ? (
              <p className="mt-3 text-xs text-slate-500">{t("ops.dlqNotConfigured")}</p>
            ) : dlqItems.length === 0 ? (
              <p className="mt-3 text-xs text-slate-500">{t("ops.dlqEmpty")}</p>
            ) : (
              <div className="mt-3 overflow-x-auto rounded-xl border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 text-slate-600">
                    <tr>
                      <th className="px-3 py-2 font-semibold">{t("ops.dlqColRecordId")}</th>
                      <th className="px-3 py-2 font-semibold">{t("ops.dlqColAttempt")}</th>
                      <th className="px-3 py-2 font-semibold">{t("ops.dlqColDeadLetteredAt")}</th>
                      {canWritePolicy && (
                        <th className="px-3 py-2 text-right font-semibold">
                          {t("ops.dlqColAction")}
                        </th>
                      )}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 bg-white">
                    {dlqItems.map((item) => (
                      <tr key={item.record_id}>
                        <td className="px-3 py-2 font-mono text-slate-800">{item.record_id}</td>
                        <td className="px-3 py-2 font-mono text-slate-600">
                          {item.attempt != null ? item.attempt : "—"}
                        </td>
                        <td className="px-3 py-2 font-mono text-slate-600">
                          {new Date(item.dead_lettered_at_unix_ms).toISOString()}
                        </td>
                        {canWritePolicy && (
                          <td className="px-3 py-2 text-right">
                            <div className="inline-flex items-center gap-2">
                              <button
                                type="button"
                                disabled={!item.replayable}
                                title={item.replayable ? undefined : t("ops.dlqLegacyNoPayload")}
                                onClick={() => setDlqPending({ kind: "replay", item })}
                                className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-[11px] font-medium text-indigo-700 hover:bg-indigo-100 disabled:cursor-not-allowed disabled:opacity-45"
                              >
                                <RotateCcw className="h-3 w-3" />
                                <span>{t("ops.dlqReplay")}</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => setDlqPending({ kind: "purge", item })}
                                className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                              >
                                <Trash2 className="h-3 w-3" />
                                <span>{t("ops.dlqPurge")}</span>
                              </button>
                            </div>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {obsSettings && (
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <h2 className="text-sm font-semibold text-slate-900">{t("ops.obsTitle")}</h2>
              <p className="mt-0.5 text-xs text-slate-500">{t("ops.obsSubtitle")}</p>
              <form
                onSubmit={(e) => void handleSaveObservability(e)}
                className="mt-3 grid gap-3 sm:grid-cols-3 sm:items-end"
              >
                <label className="text-xs font-medium text-slate-700">
                  {t("ops.obsSampleRatio")}
                  <input
                    type="number"
                    min={0}
                    max={1}
                    step="0.05"
                    disabled={!canWritePolicy}
                    value={obsSampleRatio}
                    onChange={(e) => setObsSampleRatio(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs disabled:bg-slate-100"
                  />
                </label>
                <label className="text-xs font-medium text-slate-700">
                  {t("ops.obsSlowThresholdMs")}
                  <input
                    type="number"
                    min={50}
                    max={60000}
                    step={50}
                    disabled={!canWritePolicy}
                    value={obsSlowMs}
                    onChange={(e) => setObsSlowMs(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs disabled:bg-slate-100"
                  />
                </label>
                {canWritePolicy && (
                  <button
                    type="submit"
                    disabled={obsSaving}
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
                  >
                    <Save className="h-3.5 w-3.5" />
                    <span>{t("ops.obsSave")}</span>
                  </button>
                )}
              </form>
            </section>
          )}
        </>
      ) : null}

      {dlqPending && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-xl">
            <h3 className="text-sm font-semibold text-slate-900">
              {dlqPending.kind === "replay"
                ? t("ops.dlqConfirmReplayTitle")
                : t("ops.dlqConfirmPurgeTitle")}
            </h3>
            <p className="mt-2 text-xs text-slate-600">
              {t("ops.dlqConfirmBody", { id: dlqPending.item.record_id })}
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                disabled={dlqActing}
                onClick={() => setDlqPending(null)}
                className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={dlqActing}
                onClick={() => void handleConfirmDlqAction()}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium text-white disabled:opacity-60 ${
                  dlqPending.kind === "replay"
                    ? "bg-indigo-600 hover:bg-indigo-500"
                    : "bg-rose-600 hover:bg-rose-500"
                }`}
              >
                {dlqPending.kind === "replay" ? t("ops.dlqReplay") : t("ops.dlqPurge")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
