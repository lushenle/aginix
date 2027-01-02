import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  ExternalLink,
  GitBranch,
  RotateCcw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n, type MessageKey } from "../../i18n";
import { ApiError, fetchTraceDetail, fetchTraces, MAX_LIST_OFFSET } from "../../lib/api";
import type { TraceDetailResponse, TraceSpanRecord, TraceSummary } from "../../lib/types";
import { useAuth } from "../auth/AuthContext";

type WindowPreset = "15m" | "1h" | "24h" | "7d";
const DEFAULT_TRACES_PAGE_SIZE = 20;
const TRACES_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];

function windowToFromISO(preset: WindowPreset, anchorMs: number): string {
  const ms =
    preset === "15m"
      ? 15 * 60 * 1000
      : preset === "1h"
        ? 60 * 60 * 1000
        : preset === "24h"
          ? 24 * 60 * 60 * 1000
          : 7 * 24 * 60 * 60 * 1000;
  return new Date(anchorMs - ms).toISOString();
}

function formatDurationMs(us: number): string {
  if (us < 1000) return `${us} µs`;
  const ms = us / 1000;
  if (ms < 100) return `${ms.toFixed(1)} ms`;
  return `${Math.round(ms)} ms`;
}

function serviceBadgeColor(service: string): string {
  switch (service) {
    case "web-console":
      return "bg-sky-50 text-sky-700 border-sky-200";
    case "aginix":
      return "bg-indigo-50 text-indigo-700 border-indigo-200";
    case "search-gateway":
      return "bg-emerald-50 text-emerald-700 border-emerald-200";
    default:
      return "bg-slate-100 text-slate-700 border-slate-200";
  }
}

function serviceBarColor(service: string, isError: boolean): string {
  if (isError) return "bg-rose-500";
  switch (service) {
    case "web-console":
      return "bg-sky-500";
    case "aginix":
      return "bg-indigo-500";
    case "search-gateway":
      return "bg-emerald-500";
    default:
      return "bg-slate-500";
  }
}

interface TreeSpanNode {
  span: TraceSpanRecord;
  depth: number;
}

function buildSpanTree(spans: TraceSpanRecord[]): TreeSpanNode[] {
  const byId = new Map<string, TraceSpanRecord>();
  const children = new Map<string, TraceSpanRecord[]>();
  for (const sp of spans) {
    byId.set(sp.span_id, sp);
  }
  const roots: TraceSpanRecord[] = [];
  for (const sp of spans) {
    if (sp.parent_span_id && byId.has(sp.parent_span_id) && sp.parent_span_id !== sp.span_id) {
      const list = children.get(sp.parent_span_id) ?? [];
      list.push(sp);
      children.set(sp.parent_span_id, list);
    } else {
      roots.push(sp);
    }
  }
  const sortByStart = (a: TraceSpanRecord, b: TraceSpanRecord) =>
    a.start_time_us - b.start_time_us || a.span_id.localeCompare(b.span_id);
  roots.sort(sortByStart);
  for (const list of children.values()) {
    list.sort(sortByStart);
  }
  const out: TreeSpanNode[] = [];
  const visited = new Set<string>();
  const walk = (node: TraceSpanRecord, depth: number) => {
    if (visited.has(node.span_id)) return;
    visited.add(node.span_id);
    out.push({ span: node, depth });
    for (const child of children.get(node.span_id) ?? []) {
      walk(child, Math.min(depth + 1, 8));
    }
  };
  for (const root of roots) {
    walk(root, 0);
  }
  for (const sp of spans) {
    if (!visited.has(sp.span_id)) {
      out.push({ span: sp, depth: 0 });
    }
  }
  return out;
}

function TraceDetailView({ traceId }: { traceId: string }) {
  const { t, locale } = useI18n();
  const { authConfig } = useAuth();
  const grafanaUrl = (authConfig.grafana_url || "").trim().replace(/\/+$/, "");
  const [detail, setDetail] = useState<TraceDetailResponse | null>(null);
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    void fetchTraceDetail(traceId)
      .then((res) => {
        if (cancelled) return;
        setDetail(res);
        setSelectedSpanId(res.spans[0]?.span_id ?? null);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 404) {
          setError(t("traces.notFound"));
        } else {
          const code = err instanceof ApiError ? err.code : "network_error";
          setError(t("traces.errorGeneric", { code }));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [t, traceId]);

  const treeNodes = useMemo(() => buildSpanTree(detail?.spans ?? []), [detail?.spans]);
  const selectedSpan = useMemo(
    () => detail?.spans.find((s) => s.span_id === selectedSpanId) ?? null,
    [detail?.spans, selectedSpanId],
  );

  const timeline = useMemo(() => {
    const spans = detail?.spans ?? [];
    if (spans.length === 0) return { minStart: 0, totalUs: 1 };
    let minStart = spans[0].start_time_us;
    let maxEnd = spans[0].start_time_us + spans[0].duration_us;
    for (const s of spans) {
      if (s.start_time_us < minStart) minStart = s.start_time_us;
      if (s.start_time_us + s.duration_us > maxEnd) maxEnd = s.start_time_us + s.duration_us;
    }
    return { minStart, totalUs: Math.max(1, maxEnd - minStart) };
  }, [detail?.spans]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/traces"
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>{t("traces.backToList")}</span>
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          {grafanaUrl && (
            <a
              href={`${grafanaUrl}/explore`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>{t("traces.openInGrafana")}</span>
            </a>
          )}
          <div className="font-mono text-xs text-slate-500">trace_id={traceId}</div>
        </div>
      </div>

      {loading ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center text-sm text-slate-400">
          {t("app.loading")}
        </div>
      ) : error || !detail ? (
        <div
          role="alert"
          className="rounded-2xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-800"
        >
          {error ?? t("traces.notFound")}
        </div>
      ) : (
        <>
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-medium ${
                      detail.summary.status_code === "ok"
                        ? "bg-emerald-50 text-emerald-700"
                        : "bg-rose-50 text-rose-700"
                    }`}
                  >
                    {detail.summary.status_code === "ok" ? (
                      <CheckCircle2 className="h-3.5 w-3.5" />
                    ) : (
                      <AlertCircle className="h-3.5 w-3.5" />
                    )}
                    {detail.summary.status_code === "ok"
                      ? t("traces.statusOk")
                      : t("traces.statusError")}
                  </span>
                  <h1 className="font-mono text-base font-semibold text-slate-900">
                    {detail.summary.root_operation || detail.summary.trace_id}
                  </h1>
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-3 font-mono text-xs text-slate-500">
                  {detail.summary.request_id && <span>req={detail.summary.request_id}</span>}
                  {detail.summary.tenant_fp && <span>tenant={detail.summary.tenant_fp}</span>}
                  <span>
                    {new Date(Math.floor(detail.summary.start_time_us / 1000)).toLocaleString(locale)}
                  </span>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="inline-flex items-center gap-1 rounded-lg bg-slate-100 px-2.5 py-1 font-mono font-semibold text-slate-800">
                  <Clock className="h-3.5 w-3.5 text-slate-500" />
                  {formatDurationMs(detail.summary.duration_us)}
                </span>
                <span className="rounded-lg bg-slate-100 px-2.5 py-1 font-mono text-slate-700">
                  {detail.summary.span_count} spans
                </span>
                {detail.summary.services.map((svc) => (
                  <span
                    key={svc}
                    className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium ${serviceBadgeColor(svc)}`}
                  >
                    {svc}
                  </span>
                ))}
              </div>
            </div>
          </section>

          <div className="grid gap-5 lg:grid-cols-3">
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs lg:col-span-2">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <GitBranch className="h-4 w-4 text-indigo-600" />
                  <span>{t("traces.waterfallTitle")}</span>
                </h2>
                <span className="font-mono text-[11px] text-slate-400">
                  0 ms — {formatDurationMs(timeline.totalUs)}
                </span>
              </div>

              <div className="divide-y divide-slate-100">
                {treeNodes.map(({ span, depth }) => {
                  const leftPct = Math.max(
                    0,
                    Math.min(98, ((span.start_time_us - timeline.minStart) / timeline.totalUs) * 100),
                  );
                  const widthPct = Math.max(
                    1.5,
                    Math.min(100 - leftPct, (span.duration_us / timeline.totalUs) * 100),
                  );
                  const isSelected = selectedSpanId === span.span_id;
                  const isError = span.status_code !== "ok";
                  return (
                    <button
                      key={span.span_id}
                      type="button"
                      onClick={() => setSelectedSpanId(span.span_id)}
                      className={`grid w-full grid-cols-12 items-center gap-2 px-2 py-2 text-left text-xs transition ${
                        isSelected ? "bg-indigo-50/70" : "hover:bg-slate-50"
                      }`}
                    >
                      <div
                        className="col-span-6 flex items-center gap-1.5 truncate"
                        style={{ paddingLeft: `${depth * 14}px` }}
                      >
                        <span
                          className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${serviceBadgeColor(span.service_name)}`}
                        >
                          {span.service_name}
                        </span>
                        <span
                          className={`truncate font-mono ${
                            isError ? "font-semibold text-rose-700" : "text-slate-800"
                          }`}
                          title={span.operation_name}
                        >
                          {span.operation_name}
                        </span>
                      </div>
                      <div className="col-span-4">
                        <div className="relative h-3.5 w-full rounded bg-slate-100">
                          <div
                            className={`absolute top-0.5 h-2.5 rounded ${serviceBarColor(span.service_name, isError)}`}
                            style={{ left: `${leftPct}%`, width: `${widthPct}%` }}
                          />
                        </div>
                      </div>
                      <div className="col-span-2 text-right font-mono text-[11px] text-slate-600">
                        {formatDurationMs(span.duration_us)}
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>

            <aside className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <h2 className="text-sm font-semibold text-slate-900">{t("traces.inspectorTitle")}</h2>
              {!selectedSpan ? (
                <p className="mt-3 text-xs text-slate-500">{t("traces.inspectorHint")}</p>
              ) : (
                <div className="mt-3 space-y-3 text-xs">
                  <div className="rounded-xl bg-slate-50 p-3 font-mono">
                    <div className="font-semibold text-slate-900">{selectedSpan.operation_name}</div>
                    <div className="mt-1 text-[11px] text-slate-500">
                      service={selectedSpan.service_name} · kind={selectedSpan.span_kind}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      span={selectedSpan.span_id}
                      {selectedSpan.parent_span_id ? ` ← ${selectedSpan.parent_span_id}` : ""}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-700">
                      duration={formatDurationMs(selectedSpan.duration_us)} · status=
                      {selectedSpan.status_code}
                      {selectedSpan.http_status ? ` (HTTP ${selectedSpan.http_status})` : ""}
                    </div>
                  </div>
                  <dl className="divide-y divide-slate-100">
                    {Object.entries(selectedSpan.attributes ?? {}).map(([k, v]) => (
                      <div key={k} className="flex items-start justify-between gap-2 py-1.5">
                        <dt className="font-mono text-[11px] text-slate-500">{k}</dt>
                        <dd className="break-all text-right font-mono text-[11px] font-medium text-slate-900">
                          {String(v)}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}
            </aside>
          </div>

          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <ShieldAlert className="h-4 w-4 text-amber-600" />
              <span>
                {t("traces.correlatedAudit", { count: detail.audit_events?.length ?? 0 })}
              </span>
            </h2>
            {!detail.audit_events || detail.audit_events.length === 0 ? (
              <p className="mt-2 text-xs text-slate-500">{t("traces.noAudit")}</p>
            ) : (
              <div className="mt-3 divide-y divide-slate-100 text-xs">
                {detail.audit_events.map((ev) => (
                  <div key={ev.event_id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <div>
                      <span className="font-mono font-medium text-slate-900">{ev.operation}</span>
                      <span className="ml-2 text-slate-600">{ev.reason}</span>
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[11px] text-slate-500">
                      <span>{t(`auditKind.${ev.kind}` as MessageKey)}</span>
                      <span>{t(`auditOutcome.${ev.outcome}` as MessageKey)}</span>
                      <span>{new Date(ev.created_at).toLocaleString(locale)}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}

export function TracesPage() {
  const { traceId: routeTraceId } = useParams<{ traceId?: string }>();
  if (routeTraceId) {
    return <TraceDetailView traceId={routeTraceId} />;
  }
  return <TraceListView />;
}

function TraceListView() {
  const { t, locale } = useI18n();
  const { authConfig, hasPermission } = useAuth();
  const grafanaUrl = (authConfig.grafana_url || "").trim().replace(/\/+$/, "");
  const [searchParams, setSearchParams] = useSearchParams();
  const isOps = hasPermission("ops:read");

  const [windowPreset, setWindowPreset] = useState<WindowPreset>("24h");
  const [windowAnchorMs, setWindowAnchorMs] = useState(() => Date.now());
  const [service, setService] = useState(() => searchParams.get("service") ?? "");
  const [status, setStatus] = useState(() => searchParams.get("status") ?? "");
  const [traceId, setTraceId] = useState(() => searchParams.get("trace_id") ?? "");
  const [requestId, setRequestId] = useState(() => searchParams.get("request_id") ?? "");
  const [minDurationMs, setMinDurationMs] = useState(() => searchParams.get("min_duration_ms") ?? "");
  const [tenantFp, setTenantFp] = useState("");

  const [items, setItems] = useState<TraceSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_TRACES_PAGE_SIZE);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const loadSeqRef = useRef(0);

  const runQuery = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    const offset = (page - 1) * pageSize;
    setLoading(true);
    setErrorMsg(null);
    try {
      const minMs = Number.parseInt(minDurationMs, 10);
      const pageRes = await fetchTraces({
        from: windowToFromISO(windowPreset, windowAnchorMs),
        to: new Date(windowAnchorMs).toISOString(),
        traceId: traceId.trim() || undefined,
        requestId: requestId.trim() || undefined,
        service: service || undefined,
        status: status || undefined,
        minDurationMs: Number.isFinite(minMs) && minMs > 0 ? minMs : undefined,
        tenantFP: isOps && tenantFp.trim() ? tenantFp.trim() : undefined,
        limit: pageSize,
        offset,
      });
      if (seq !== loadSeqRef.current) return;
      const resolvedTotal =
        pageRes.total ?? offset + pageRes.items.length + (pageRes.next_offset != null ? 1 : 0);
      const maxPage = Math.min(
        Math.max(1, Math.ceil(resolvedTotal / pageSize)),
        Math.floor(MAX_LIST_OFFSET / pageSize) + 1,
      );
      if (pageRes.items.length === 0 && resolvedTotal > 0 && page > maxPage) {
        setPage(maxPage);
        return;
      }
      setItems(pageRes.items);
      setTotal(resolvedTotal);
    } catch (err: unknown) {
      if (seq !== loadSeqRef.current) return;
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("traces.errorGeneric", { code }));
    } finally {
      if (seq === loadSeqRef.current) {
        setLoading(false);
      }
    }
  }, [
    isOps,
    minDurationMs,
    page,
    pageSize,
    requestId,
    service,
    status,
    t,
    tenantFp,
    traceId,
    windowAnchorMs,
    windowPreset,
  ]);

  useEffect(() => {
    void runQuery();
  }, [runQuery]);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setWindowAnchorMs((prev) => Math.max(Date.now(), prev + 1));
    setPage(1);
  };

  const handleReset = () => {
    setWindowPreset("24h");
    setWindowAnchorMs((prev) => Math.max(Date.now(), prev + 1));
    setService("");
    setStatus("");
    setTraceId("");
    setRequestId("");
    setMinDurationMs("");
    setTenantFp("");
    setPage(1);
    if (searchParams.toString()) {
      setSearchParams({}, { replace: true });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("traces.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("traces.subtitle")}</p>
        </div>
        {grafanaUrl && (
          <a
            href={`${grafanaUrl}/explore`}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            <span>{t("traces.openInGrafana")}</span>
          </a>
        )}
      </div>

      <form
        onSubmit={handleSubmit}
        className="grid gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs sm:grid-cols-2 lg:grid-cols-4"
      >
        <label className="text-xs font-medium text-slate-700">
          {t("traces.filterWindow")}
          <select
            value={windowPreset}
            onChange={(e) => {
              setWindowPreset(e.target.value as WindowPreset);
              setWindowAnchorMs(Date.now());
              setPage(1);
            }}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="15m">{t("traces.window15m")}</option>
            <option value="1h">{t("traces.window1h")}</option>
            <option value="24h">{t("traces.window24h")}</option>
            <option value="7d">{t("traces.window7d")}</option>
          </select>
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("traces.filterService")}
          <select
            value={service}
            onChange={(e) => {
              setService(e.target.value);
              setPage(1);
            }}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="">{t("traces.statusAll")}</option>
            <option value="web-console">web-console</option>
            <option value="aginix">aginix</option>
            <option value="search-gateway">search-gateway</option>
          </select>
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("traces.filterStatus")}
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="">{t("traces.statusAll")}</option>
            <option value="ok">{t("traces.statusOk")}</option>
            <option value="error">{t("traces.statusError")}</option>
          </select>
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("traces.filterMinMs")}
          <input
            type="number"
            min={0}
            value={minDurationMs}
            onChange={(e) => {
              setMinDurationMs(e.target.value);
              setPage(1);
            }}
            placeholder="0"
            className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm"
          />
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("traces.filterTraceId")}
          <input
            type="text"
            value={traceId}
            onChange={(e) => {
              setTraceId(e.target.value);
              setPage(1);
            }}
            placeholder="32-hex trace_id"
            className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
          />
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("traces.filterRequestId")}
          <input
            type="text"
            value={requestId}
            onChange={(e) => {
              setRequestId(e.target.value);
              setPage(1);
            }}
            placeholder="req-..."
            className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
          />
        </label>

        {isOps && (
          <label className="text-xs font-medium text-slate-700">
            {t("traces.filterTenantFp")}
            <input
              type="text"
              value={tenantFp}
              onChange={(e) => {
                setTenantFp(e.target.value);
                setPage(1);
              }}
              placeholder="h:..."
              className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
            />
          </label>
        )}

        <div className="flex items-end gap-2">
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500"
          >
            <Search className="h-3.5 w-3.5" />
            <span>{t("traces.search")}</span>
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{t("traces.reset")}</span>
          </button>
        </div>
      </form>

      {errorMsg && (
        <div role="alert" className="rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800">
          {errorMsg}
        </div>
      )}

      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
          <thead className="bg-slate-50 font-semibold text-slate-600">
            <tr>
              <th className="px-4 py-3">{t("traces.colTime")}</th>
              <th className="px-4 py-3">{t("traces.colRoot")}</th>
              <th className="px-4 py-3">{t("traces.colServices")}</th>
              <th className="px-4 py-3">{t("traces.colSpans")}</th>
              <th className="px-4 py-3">{t("traces.colDuration")}</th>
              <th className="px-4 py-3">{t("traces.colStatus")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                  {t("app.loading")}
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  {t("traces.empty")}
                </td>
              </tr>
            ) : (
              items.map((item) => (
                <tr key={item.trace_id} className="hover:bg-slate-50/70">
                  <td className="whitespace-nowrap px-4 py-3 text-slate-500">
                    {new Date(Math.floor(item.start_time_us / 1000)).toLocaleString(locale)}
                  </td>
                  <td className="px-4 py-3">
                    <Link
                      to={`/traces/${encodeURIComponent(item.trace_id)}`}
                      className="font-mono font-medium text-indigo-700 hover:underline"
                    >
                      {item.root_operation || item.trace_id}
                    </Link>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                      {item.trace_id}
                      {item.request_id ? ` · ${item.request_id}` : ""}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {item.services.map((svc) => (
                        <span
                          key={svc}
                          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${serviceBadgeColor(svc)}`}
                        >
                          {svc}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-700">{item.span_count}</td>
                  <td className="px-4 py-3 font-mono font-medium text-slate-900">
                    {formatDurationMs(item.duration_us)}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${
                        item.status_code === "ok"
                          ? "bg-emerald-50 text-emerald-700"
                          : "bg-rose-50 text-rose-700"
                      }`}
                    >
                      {item.status_code === "ok" ? t("traces.statusOk") : t("traces.statusError")}
                      {item.http_status ? ` · ${item.http_status}` : ""}
                    </span>
                  </td>
                </tr>
              ))
            )}
            </tbody>
          </table>
        </div>
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          maxOffset={MAX_LIST_OFFSET}
          pageSizeOptions={TRACES_PAGE_SIZE_OPTIONS}
          loading={loading}
          onPageChange={setPage}
          onPageSizeChange={(nextSize) => {
            setPageSize(nextSize);
            setPage(1);
          }}
        />
      </div>
    </div>
  );
}
