import { useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Download, FlaskConical, Play, Square } from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n, type MessageKey } from "../../i18n";
import { ApiError, executeSearch, fingerprintEvalIDs } from "../../lib/api";
import type { EvaluationCaseInput, GroundingStatus, SearchStatus } from "../../lib/types";

const MAX_EVAL_CASES = 100;
const DEFAULT_EVAL_PAGE_SIZE = 10;
const EVAL_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];

interface EvalCaseOutcome {
  query: string;
  expectedCount: number;
  matchedCount: number;
  recall: number;
  hit: boolean;
  status: SearchStatus | "error";
  grounding: GroundingStatus | "none";
  latencyMs: number;
  requestId: string;
  traceId: string;
  errorCode?: string;
}

function parseDataset(raw: string): { cases: EvaluationCaseInput[]; error: "parse" | "too_many" | null } {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed) || parsed.length === 0) {
      return { cases: [], error: "parse" };
    }
    if (parsed.length > MAX_EVAL_CASES) {
      return { cases: parsed as EvaluationCaseInput[], error: "too_many" };
    }
    const cases: EvaluationCaseInput[] = [];
    for (const item of parsed) {
      if (
        !item ||
        typeof item !== "object" ||
        typeof (item as EvaluationCaseInput).query !== "string" ||
        !(item as EvaluationCaseInput).query.trim() ||
        !Array.isArray((item as EvaluationCaseInput).expected_document_ids)
      ) {
        return { cases: [], error: "parse" };
      }
      cases.push({
        query: (item as EvaluationCaseInput).query.trim(),
        expected_document_ids: (item as EvaluationCaseInput).expected_document_ids.map(String),
        answer_mode: (item as EvaluationCaseInput).answer_mode,
      });
    }
    return { cases, error: null };
  } catch {
    return { cases: [], error: "parse" };
  }
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
  return sorted[idx];
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = window.setTimeout(resolve, ms);
    signal.addEventListener(
      "abort",
      () => {
        window.clearTimeout(timer);
        resolve();
      },
      { once: true },
    );
  });
}

const SAMPLE_DATASET = JSON.stringify(
  [
    { query: "Aginix 异步运行时架构", expected_document_ids: ["doc-aginix-runtime"] },
    { query: "会话加密与租户 ACL 下推", expected_document_ids: ["doc-aginix-security"] },
  ],
  null,
  2,
);

export function EvalPage() {
  const { t } = useI18n();

  const [datasetText, setDatasetText] = useState(SAMPLE_DATASET);
  const [enableAnswerMode, setEnableAnswerMode] = useState(false);
  const [concurrency, setConcurrency] = useState(1);
  const [pacingMs, setPacingMs] = useState(150);

  const [running, setRunning] = useState(false);
  const [doneCount, setDoneCount] = useState(0);
  const [totalCount, setTotalCount] = useState(0);
  const [paused429, setPaused429] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [outcomes, setOutcomes] = useState<EvalCaseOutcome[]>([]);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_EVAL_PAGE_SIZE);

  const abortRef = useRef<AbortController | null>(null);

  const parsedPreview = useMemo(() => parseDataset(datasetText), [datasetText]);
  const estimatedRequests = parsedPreview.error ? 0 : parsedPreview.cases.length;
  const estimatedLLMCalls = parsedPreview.error
    ? 0
    : parsedPreview.cases.filter((c) => c.answer_mode ?? enableAnswerMode).length;

  const handleRun = async () => {
    setErrorMsg(null);
    setPaused429(false);
    const parsed = parseDataset(datasetText);
    if (parsed.error === "too_many") {
      setErrorMsg(t("eval.errorTooMany", { count: parsed.cases.length }));
      return;
    }
    if (parsed.error === "parse") {
      setErrorMsg(t("eval.errorParse"));
      return;
    }

    const cases = parsed.cases;
    const controller = new AbortController();
    abortRef.current = controller;
    setRunning(true);
    setOutcomes([]);
    setPage(1);
    setDoneCount(0);
    setTotalCount(cases.length);

    // Pre-compute HMAC-SHA256 fingerprints so raw expected_document_ids match production-redacted hits (`h:<32-hex>`).
    const uniqueExpectedIds = Array.from(
      new Set(
        cases.flatMap((c) => c.expected_document_ids.map((id) => id.trim()).filter(Boolean)),
      ),
    );
    let fingerprints: Record<string, string> = {};
    if (uniqueExpectedIds.length > 0) {
      try {
        fingerprints = await fingerprintEvalIDs(uniqueExpectedIds, controller.signal);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          const code = err instanceof ApiError ? err.code : "network_error";
          setErrorMsg(t("eval.errorFingerprint", { code }));
        }
        if (abortRef.current === controller) {
          abortRef.current = null;
        }
        setRunning(false);
        return;
      }
    }

    const workerCount = Math.min(2, Math.max(1, concurrency));
    let nextIndex = 0;
    let hit429 = false;
    const results: EvalCaseOutcome[] = [];

    const worker = async () => {
      while (!controller.signal.aborted && !hit429) {
        const idx = nextIndex;
        nextIndex += 1;
        if (idx >= cases.length) break;

        const c = cases[idx];
        const useSynthesis = c.answer_mode ?? enableAnswerMode;
        try {
          const res = await executeSearch(
            { query: c.query, limit: 10, answer_mode: useSynthesis },
            controller.signal,
          );
          const hitIds = new Set(res.data.hits.map((h) => h.id));
          const matched = c.expected_document_ids.filter((id) => {
            const trimmed = id.trim();
            const fp = fingerprints[trimmed];
            return hitIds.has(trimmed) || (fp !== undefined && hitIds.has(fp));
          }).length;
          const recall =
            c.expected_document_ids.length > 0 ? matched / c.expected_document_ids.length : 1;
          results.push({
            query: c.query,
            expectedCount: c.expected_document_ids.length,
            matchedCount: matched,
            recall,
            hit: matched > 0,
            status: res.data.status,
            grounding: res.data.grounding,
            latencyMs: res.latencyMs,
            requestId: res.data.request_id,
            traceId: res.data.trace_id,
          });
        } catch (err) {
          if (err instanceof DOMException && err.name === "AbortError") {
            break;
          }
          if (err instanceof ApiError && err.status === 429) {
            hit429 = true;
            setPaused429(true);
            controller.abort();
          }
          results.push({
            query: c.query,
            expectedCount: c.expected_document_ids.length,
            matchedCount: 0,
            recall: 0,
            hit: false,
            status: "error",
            grounding: "none",
            latencyMs: 0,
            requestId: err instanceof ApiError ? (err.requestId ?? "") : "",
            traceId: err instanceof ApiError ? (err.traceId ?? "") : "",
            errorCode: err instanceof ApiError ? err.code : "network_error",
          });
        }
        setDoneCount(results.length);
        setOutcomes([...results]);
        if (pacingMs > 0 && !controller.signal.aborted && !hit429) {
          await sleep(pacingMs, controller.signal);
        }
      }
    };

    await Promise.all(Array.from({ length: workerCount }, () => worker()));
    if (abortRef.current === controller) {
      abortRef.current = null;
    }
    setRunning(false);
  };

  const handleCancel = () => {
    abortRef.current?.abort();
    setRunning(false);
  };

  const summary = useMemo(() => {
    if (outcomes.length === 0) return null;
    const hitRate = outcomes.filter((o) => o.hit).length / outcomes.length;
    const meanRecall = outcomes.reduce((acc, o) => acc + o.recall, 0) / outcomes.length;
    const groundingRequestedCount = outcomes.filter(
      (o) => o.grounding !== "not_requested" && o.grounding !== "none",
    ).length;
    const groundedCount = outcomes.filter((o) => o.grounding === "grounded").length;
    const groundingPct =
      groundingRequestedCount > 0
        ? Math.round((groundedCount / groundingRequestedCount) * 100)
        : null;
    const latencies = outcomes.map((o) => o.latencyMs).sort((a, b) => a - b);
    return {
      hitRatePct: Math.round(hitRate * 100),
      meanRecallPct: Math.round(meanRecall * 100),
      groundingPct,
      p50Ms: percentile(latencies, 0.5),
      p95Ms: percentile(latencies, 0.95),
    };
  }, [outcomes]);

  const totalOutcomePages = Math.max(1, Math.ceil(outcomes.length / pageSize));
  const safeOutcomePage = Math.min(page, totalOutcomePages);
  const pagedOutcomes = useMemo(
    () => outcomes.slice((safeOutcomePage - 1) * pageSize, safeOutcomePage * pageSize),
    [outcomes, pageSize, safeOutcomePage],
  );

  const formatRowStatus = (status: EvalCaseOutcome["status"]): string => {
    if (status === "error") return t("eval.statusError");
    return t(`status.${status}` as MessageKey);
  };

  const formatRowGrounding = (grounding: EvalCaseOutcome["grounding"]): string => {
    if (grounding === "none") return t("eval.groundingNone");
    if (grounding === "grounded") {
      return t("grounding.grounded", { count: 1 }).replace(/[（(]1[)）]/, "");
    }
    return t(`grounding.${grounding}` as MessageKey);
  };

  const handleExport = () => {
    const payload = {
      generated_at: new Date().toISOString(),
      summary,
      cases: outcomes,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "aginix-eval-report.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900">{t("eval.title")}</h1>
        <p className="mt-1 text-sm text-slate-600">{t("eval.subtitle")}</p>
      </div>

      <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <label className="block text-xs font-medium text-slate-700">
          {t("eval.datasetLabel")}
          <textarea
            rows={6}
            value={datasetText}
            onChange={(e) => setDatasetText(e.target.value)}
            placeholder={t("eval.datasetPlaceholder")}
            className="mt-1.5 block w-full rounded-xl border border-slate-300 p-3 font-mono text-xs"
          />
        </label>

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700">
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              checked={enableAnswerMode}
              onChange={(e) => setEnableAnswerMode(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-indigo-600"
            />
            <span>{t("eval.answerModeToggle")}</span>
          </label>

          <label className="inline-flex items-center gap-2">
            <span>{t("eval.concurrencyLabel")}</span>
            <input
              type="number"
              min={1}
              max={2}
              value={concurrency}
              onChange={(e) => setConcurrency(Math.min(2, Math.max(1, Number(e.target.value) || 1)))}
              className="w-16 rounded-lg border border-slate-300 px-2 py-1 text-xs"
            />
          </label>

          <label className="inline-flex items-center gap-2">
            <span>{t("eval.pacingLabel")}</span>
            <input
              type="number"
              min={0}
              max={5000}
              value={pacingMs}
              onChange={(e) => setPacingMs(Math.max(0, Number(e.target.value) || 0))}
              className="w-20 rounded-lg border border-slate-300 px-2 py-1 text-xs"
            />
          </label>
        </div>

        <p className="rounded-xl bg-slate-50 px-3.5 py-2 text-xs text-slate-600">
          {t("eval.costNotice", { requests: estimatedRequests, llm: estimatedLLMCalls })}
        </p>

        {errorMsg && (
          <p role="alert" className="text-xs font-medium text-rose-600">
            {errorMsg}
          </p>
        )}

        {paused429 && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
            <span>{t("eval.paused429")}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          {running ? (
            <button
              type="button"
              onClick={handleCancel}
              className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-medium text-white hover:bg-rose-500"
            >
              <Square className="h-3.5 w-3.5" />
              <span>{t("eval.cancel")}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void handleRun()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{t("eval.start")}</span>
            </button>
          )}
          {running && (
            <span className="text-xs text-slate-500">
              {t("eval.running", { done: doneCount, total: totalCount })}
            </span>
          )}
          {outcomes.length > 0 && !running && (
            <button
              type="button"
              onClick={handleExport}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{t("eval.exportReport")}</span>
            </button>
          )}
        </div>
      </div>

      {summary && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="text-xs text-slate-500">{t("eval.metricHitRate")}</div>
            <div className="mt-1 font-mono text-2xl font-semibold text-slate-900">
              {summary.hitRatePct}%
            </div>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="text-xs text-slate-500">{t("eval.metricRecall")}</div>
            <div className="mt-1 font-mono text-2xl font-semibold text-emerald-700">
              {summary.meanRecallPct}%
            </div>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="text-xs text-slate-500">{t("eval.metricGrounding")}</div>
            {summary.groundingPct != null ? (
              <div className="mt-1 font-mono text-2xl font-semibold text-indigo-700">
                {summary.groundingPct}%
              </div>
            ) : (
              <div className="mt-1 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-semibold text-slate-400">—</span>
                <span className="text-xs font-medium text-slate-400">
                  {t("eval.groundingNotEnabled")}
                </span>
              </div>
            )}
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="text-xs text-slate-500">{t("eval.metricLatency")}</div>
            <div className="mt-1 font-mono text-2xl font-semibold text-slate-900">
              {summary.p50Ms} / {summary.p95Ms} ms
            </div>
          </div>
        </div>
      )}

      {outcomes.length > 0 && (
        <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 font-semibold text-slate-600">
                <tr>
                  <th className="px-4 py-3">{t("eval.tableQuery")}</th>
                  <th className="px-4 py-3">{t("eval.tableRecall")}</th>
                  <th className="px-4 py-3">{t("eval.tableStatus")}</th>
                  <th className="px-4 py-3">{t("eval.tableLatency")}</th>
                  <th className="px-4 py-3">{t("eval.tableTrace")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {pagedOutcomes.map((row, idx) => (
                  <tr key={`${row.query}-${(safeOutcomePage - 1) * pageSize + idx}`}>
                    <td className="px-4 py-3 font-medium text-slate-900">{row.query}</td>
                    <td className="px-4 py-3 font-mono">
                      {Math.round(row.recall * 100)}% ({row.matchedCount}/{row.expectedCount})
                    </td>
                    <td className="px-4 py-3">
                      {formatRowStatus(row.status)} · {formatRowGrounding(row.grounding)}
                      {row.errorCode ? ` (${row.errorCode})` : ""}
                    </td>
                    <td className="px-4 py-3 font-mono">{row.latencyMs} ms</td>
                    <td className="px-4 py-3">
                      {/^[0-9a-f]{32}$/i.test(row.traceId) ? (
                        <Link
                          to={`/traces/${encodeURIComponent(row.traceId)}`}
                          className="font-mono text-indigo-600 hover:underline"
                        >
                          {t("eval.viewTrace")}
                        </Link>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination
            page={safeOutcomePage}
            pageSize={pageSize}
            total={outcomes.length}
            pageSizeOptions={EVAL_PAGE_SIZE_OPTIONS}
            onPageChange={setPage}
            onPageSizeChange={(nextSize) => {
              setPageSize(nextSize);
              setPage(1);
            }}
          />
        </div>
      )}

      {outcomes.length === 0 && !running && (
        <div className="flex items-center justify-center gap-2 rounded-2xl border border-dashed border-slate-200 bg-white p-6 text-xs text-slate-400">
          <FlaskConical className="h-4 w-4" />
          <span>{t("eval.emptyHint")}</span>
        </div>
      )}
    </div>
  );
}
