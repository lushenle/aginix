import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { RotateCcw, Search, ShieldAlert } from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n, type MessageKey } from "../../i18n";
import { ApiError, fetchAuditEvents, MAX_LIST_OFFSET } from "../../lib/api";
import type { AuditEventItem, AuditKind, AuditOutcome } from "../../lib/types";
import { useAuth } from "../auth/AuthContext";

const AUDIT_KINDS: AuditKind[] = [
  "authorization",
  "denial",
  "confirmation",
  "mutation",
  "release",
];
const AUDIT_OUTCOMES: AuditOutcome[] = ["allowed", "denied", "succeeded", "failed"];
const DEFAULT_AUDIT_PAGE_SIZE = 20;
const AUDIT_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];

type WindowPreset = "24h" | "7d" | "30d";

function presetToFromISO(preset: WindowPreset, anchorMs: number): string {
  const hours = preset === "24h" ? 24 : preset === "7d" ? 24 * 7 : 24 * 30;
  return new Date(anchorMs - hours * 3600 * 1000).toISOString();
}

export function AuditPage() {
  const { t, locale } = useI18n();
  const { identity, hasPermission } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();

  const isOps = hasPermission("ops:read");

  const [windowPreset, setWindowPreset] = useState<WindowPreset>("7d");
  const [windowAnchorMs, setWindowAnchorMs] = useState(() => Date.now());
  const [kind, setKind] = useState(() => {
    const raw = searchParams.get("kind") ?? "";
    return AUDIT_KINDS.includes(raw as AuditKind) ? raw : "";
  });
  const [outcome, setOutcome] = useState(() => {
    const raw = searchParams.get("outcome") ?? "";
    return AUDIT_OUTCOMES.includes(raw as AuditOutcome) ? raw : "";
  });
  const [requestId, setRequestId] = useState(() => searchParams.get("request_id") ?? "");
  const [traceId, setTraceId] = useState(() => searchParams.get("trace_id") ?? "");
  const [tenantFp, setTenantFp] = useState(() => searchParams.get("tenant_fp") ?? "");

  const [items, setItems] = useState<AuditEventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_AUDIT_PAGE_SIZE);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [highlightedEventId, setHighlightedEventId] = useState<string | null>(null);
  const loadSeqRef = useRef(0);

  const runQuery = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    const offset = (page - 1) * pageSize;
    setLoading(true);
    setErrorMsg(null);
    try {
      const pageRes = await fetchAuditEvents({
        from: presetToFromISO(windowPreset, windowAnchorMs),
        to: new Date(windowAnchorMs).toISOString(),
        kind: kind || undefined,
        outcome: outcome || undefined,
        requestId: requestId.trim() || undefined,
        traceId: traceId.trim() || undefined,
        tenantFingerprint: isOps && tenantFp.trim() ? tenantFp.trim() : undefined,
        offset,
        limit: pageSize,
      });
      if (seq !== loadSeqRef.current) return;
      const resolvedTotal =
        pageRes.total ?? offset + pageRes.items.length + (pageRes.next_cursor ? 1 : 0);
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
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("audit.errorGeneric", { code }));
    } finally {
      if (seq === loadSeqRef.current) {
        setLoading(false);
      }
    }
  }, [isOps, kind, outcome, page, pageSize, requestId, t, tenantFp, traceId, windowAnchorMs, windowPreset]);

  useEffect(() => {
    void runQuery();
  }, [runQuery]);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setWindowAnchorMs((prev) => Math.max(Date.now(), prev + 1));
    setPage(1);
  };

  const hasActiveFilter = Boolean(
    kind || outcome || requestId.trim() || traceId.trim() || tenantFp.trim(),
  );

  const handleResetFilters = () => {
    setWindowPreset("7d");
    setWindowAnchorMs((prev) => Math.max(Date.now(), prev + 1));
    setKind("");
    setOutcome("");
    setRequestId("");
    setTraceId("");
    setTenantFp("");
    setPage(1);
    if (searchParams.toString()) {
      setSearchParams({}, { replace: true });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">{t("audit.title")}</h1>
        <p className="mt-1 text-sm text-slate-600">{t("audit.subtitle")}</p>
        {!isOps && identity?.tenant_fingerprint && (
          <p className="mt-1.5 font-mono text-xs text-slate-500">
            {t("audit.tenantLockedHint", { fp: identity.tenant_fingerprint })}
          </p>
        )}
      </div>

      <form
        onSubmit={handleSubmit}
        className="grid gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs sm:grid-cols-2 lg:grid-cols-4"
      >
        <label className="text-xs font-medium text-slate-700">
          {t("audit.tableTime")}
          <select
            value={windowPreset}
            onChange={(e) => {
              setWindowPreset(e.target.value as WindowPreset);
              setWindowAnchorMs(Date.now());
              setPage(1);
            }}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="24h">{t("audit.window24h")}</option>
            <option value="7d">{t("audit.window7d")}</option>
            <option value="30d">{t("audit.window30d")}</option>
          </select>
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("audit.filterKind")}
          <select
            value={kind}
            onChange={(e) => {
              setKind(e.target.value);
              setPage(1);
            }}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="">{t("kb.filterAll")}</option>
            {AUDIT_KINDS.map((k) => (
              <option key={k} value={k}>
                {t(`auditKind.${k}` as MessageKey)}
              </option>
            ))}
          </select>
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("audit.filterOutcome")}
          <select
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value);
              setPage(1);
            }}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm"
          >
            <option value="">{t("kb.filterAll")}</option>
            {AUDIT_OUTCOMES.map((o) => (
              <option key={o} value={o}>
                {t(`auditOutcome.${o}` as MessageKey)}
              </option>
            ))}
          </select>
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("audit.filterRequestId")}
          <input
            type="text"
            value={requestId}
            onChange={(e) => {
              setRequestId(e.target.value);
              setPage(1);
            }}
            placeholder="req-…"
            className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
          />
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("audit.filterTraceId")}
          <input
            type="text"
            value={traceId}
            onChange={(e) => {
              setTraceId(e.target.value);
              setPage(1);
            }}
            placeholder="trace-…"
            className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
          />
        </label>

        {isOps && (
          <label className="text-xs font-medium text-slate-700">
            {t("audit.filterTenantFp")}
            <input
              type="text"
              value={tenantFp}
              onChange={(e) => {
                setTenantFp(e.target.value);
                setPage(1);
              }}
              placeholder="h:…"
              className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
            />
          </label>
        )}

        <div className="flex items-end gap-2">
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800"
          >
            <Search className="h-3.5 w-3.5" />
            <span>{t("audit.search")}</span>
          </button>
          {hasActiveFilter && (
            <button
              type="button"
              onClick={handleResetFilters}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>{t("audit.reset")}</span>
            </button>
          )}
        </div>
      </form>

      {errorMsg && (
        <div
          role="alert"
          className="rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800"
        >
          {errorMsg}
        </div>
      )}

      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
          <thead className="bg-slate-50 text-xs font-semibold text-slate-600">
            <tr>
              <th className="px-4 py-3">{t("audit.tableTime")}</th>
              <th className="px-4 py-3">{t("audit.tableKind")}</th>
              <th className="px-4 py-3">{t("audit.tableOperation")}</th>
              <th className="px-4 py-3">{t("audit.tableCorrelation")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-400">
                  {t("app.loading")}
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                  <ShieldAlert className="mx-auto mb-2 h-6 w-6 text-slate-300" />
                  {hasActiveFilter ? (
                    <div className="mx-auto max-w-lg space-y-2">
                      <p className="text-sm font-medium text-slate-700">
                        {t("audit.emptyFilteredTitle")}
                      </p>
                      {(requestId.trim() || traceId.trim()) && (
                        <p className="text-xs leading-5 text-slate-500">
                          {t("audit.emptyFilteredHint")}
                        </p>
                      )}
                      <button
                        type="button"
                        onClick={handleResetFilters}
                        className="mt-2 inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        <span>{t("audit.clearFiltersAction")}</span>
                      </button>
                    </div>
                  ) : (
                    t("audit.empty")
                  )}
                </td>
              </tr>
            ) : (
              items.map((ev) => {
                const highlighted = highlightedEventId === ev.event_id;
                return (
                  <tr
                    key={ev.event_id}
                    className={highlighted ? "bg-indigo-50/70" : "hover:bg-slate-50/70"}
                  >
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500">
                      <div>{new Date(ev.created_at).toLocaleString(locale)}</div>
                      <div className="font-mono text-[11px] text-slate-400">{ev.event_id}</div>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <div className="font-medium text-slate-900">
                        {t(`auditKind.${ev.kind}` as MessageKey)}
                      </div>
                      <span
                        className={`mt-1 inline-block rounded px-1.5 py-0.5 text-[11px] font-medium ${
                          ev.outcome === "denied" || ev.outcome === "failed"
                            ? "bg-rose-50 text-rose-700"
                            : "bg-emerald-50 text-emerald-700"
                        }`}
                      >
                        {t(`auditOutcome.${ev.outcome}` as MessageKey)}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <div className="font-mono font-medium text-slate-800">{ev.operation}</div>
                      <div className="mt-0.5 text-slate-600">{ev.reason}</div>
                      {ev.related_event_id && (
                        <button
                          type="button"
                          onClick={() => setHighlightedEventId(ev.related_event_id ?? null)}
                          className="mt-1 font-mono text-[11px] text-indigo-600 hover:underline"
                        >
                          {t("audit.relatedEvent", { id: ev.related_event_id })}
                        </button>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-600">
                      <div>req={ev.request_id}</div>
                      <div>
                        trace=
                        {/^[0-9a-f]{32}$/i.test(ev.trace_id) ? (
                          <Link
                            to={`/traces/${encodeURIComponent(ev.trace_id)}`}
                            className="text-indigo-600 hover:underline"
                          >
                            {ev.trace_id}
                          </Link>
                        ) : (
                          ev.trace_id
                        )}
                      </div>
                      {ev.subject_fingerprint && <div>sub={ev.subject_fingerprint}</div>}
                    </td>
                  </tr>
                );
              })
            )}
            </tbody>
          </table>
        </div>
        <Pagination
          page={page}
          pageSize={pageSize}
          total={total}
          maxOffset={MAX_LIST_OFFSET}
          pageSizeOptions={AUDIT_PAGE_SIZE_OPTIONS}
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
