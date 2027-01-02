import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Download, FlaskConical, Play, Save, Square, Trash2 } from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n, type MessageKey } from "../../i18n";
import {
  ApiError,
  createEvalRun,
  deleteEvalDataset,
  deleteEvalRun,
  executeEvalCompare,
  executeSearch,
  fetchAdminModels,
  fetchEvalDatasets,
  fetchEvalRunDetail,
  fetchEvalRuns,
  fetchPromptProfiles,
  fingerprintEvalIDs,
  upsertEvalDataset,
} from "../../lib/api";
import type {
  EvalCompareOverrides,
  EvalDatasetRecord,
  EvalRunRecord,
  EvaluationCaseInput,
  GroundingStatus,
  ModelsOverviewResponse,
  PromptProfileRecord,
  SearchStatus,
} from "../../lib/types";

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
  answerExcerpt?: string;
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

  // Phase C: Persisted datasets, experiment overrides, and historical run regression
  const [datasets, setDatasets] = useState<EvalDatasetRecord[]>([]);
  const [selectedDatasetId, setSelectedDatasetId] = useState("");
  const [datasetIdInput, setDatasetIdInput] = useState("ds-default");
  const [datasetNameInput, setDatasetNameInput] = useState("Default Eval Suite");
  const [datasetDescInput, setDatasetDescInput] = useState("");
  const [datasetRev, setDatasetRev] = useState(0);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const [modelsOverview, setModelsOverview] = useState<ModelsOverviewResponse | null>(null);
  const [promptProfiles, setPromptProfiles] = useState<PromptProfileRecord[]>([]);
  const [expProviderId, setExpProviderId] = useState("");
  const [expModel, setExpModel] = useState("");
  const [expPromptId, setExpPromptId] = useState("");
  const [expReranker, setExpReranker] = useState<"inherit" | "on" | "off">("inherit");
  const [runLabel, setRunLabel] = useState("");
  const [savingPersist, setSavingPersist] = useState(false);

  const [runs, setRuns] = useState<EvalRunRecord[]>([]);
  const [baselineRunId, setBaselineRunId] = useState("");
  const [targetRunId, setTargetRunId] = useState("");
  const [baselineDetail, setBaselineDetail] = useState<EvalRunRecord | null>(null);
  const [targetDetail, setTargetDetail] = useState<EvalRunRecord | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const loadPersistence = useCallback(async () => {
    const [dsRes, runsRes, modRes, profRes] = await Promise.allSettled([
      fetchEvalDatasets(),
      fetchEvalRuns(),
      fetchAdminModels(),
      fetchPromptProfiles(),
    ]);
    if (dsRes.status === "fulfilled") {
      setDatasets(dsRes.value.items);
    }
    if (runsRes.status === "fulfilled") {
      setRuns(runsRes.value.items);
      if (runsRes.value.items.length >= 2) {
        setTargetRunId((prev) => prev || runsRes.value.items[0].run_id);
        setBaselineRunId((prev) => prev || runsRes.value.items[1].run_id);
      } else if (runsRes.value.items.length === 1) {
        setTargetRunId((prev) => prev || runsRes.value.items[0].run_id);
      }
    }
    if (modRes.status === "fulfilled") {
      setModelsOverview(modRes.value);
    }
    if (profRes.status === "fulfilled") {
      setPromptProfiles(profRes.value);
    }
  }, []);

  useEffect(() => {
    void loadPersistence();
  }, [loadPersistence]);

  useEffect(() => {
    let cancelled = false;
    if (!baselineRunId) {
      setBaselineDetail(null);
      return;
    }
    void fetchEvalRunDetail(baselineRunId)
      .then((detail) => {
        if (!cancelled) setBaselineDetail(detail);
      })
      .catch(() => {
        if (!cancelled) setBaselineDetail(null);
      });
    return () => {
      cancelled = true;
    };
  }, [baselineRunId]);

  useEffect(() => {
    let cancelled = false;
    if (!targetRunId) {
      setTargetDetail(null);
      return;
    }
    void fetchEvalRunDetail(targetRunId)
      .then((detail) => {
        if (!cancelled) setTargetDetail(detail);
      })
      .catch(() => {
        if (!cancelled) setTargetDetail(null);
      });
    return () => {
      cancelled = true;
    };
  }, [targetRunId]);

  const activeOverrides = useMemo<EvalCompareOverrides>(() => {
    const ov: EvalCompareOverrides = {};
    if (expProviderId) ov.chat_provider_id = expProviderId;
    if (expModel) ov.chat_model = expModel;
    if (expPromptId) ov.prompt_profile_id = expPromptId;
    if (expReranker === "on") ov.reranker_enabled = true;
    if (expReranker === "off") ov.reranker_enabled = false;
    return ov;
  }, [expProviderId, expModel, expPromptId, expReranker]);

  const hasOverrides = Object.keys(activeOverrides).length > 0;

  const selectedProviderModels = useMemo(() => {
    const found = modelsOverview?.chat_providers.find((p) => p.provider_id === expProviderId);
    return found?.allowed_models ?? [];
  }, [modelsOverview, expProviderId]);

  const handleSelectDataset = (ds: EvalDatasetRecord) => {
    setSelectedDatasetId(ds.dataset_id);
    setDatasetIdInput(ds.dataset_id);
    setDatasetNameInput(ds.name);
    setDatasetDescInput(ds.description);
    setDatasetRev(ds.revision);
    setDatasetText(JSON.stringify(ds.cases, null, 2));
    setStatusBanner(null);
  };

  const handleSaveDataset = async () => {
    setErrorMsg(null);
    setStatusBanner(null);
    const parsed = parseDataset(datasetText);
    if (parsed.error === "too_many") {
      setErrorMsg(t("eval.errorTooMany", { count: parsed.cases.length }));
      return;
    }
    if (parsed.error === "parse") {
      setErrorMsg(t("eval.errorParse"));
      return;
    }
    const id = datasetIdInput.trim();
    if (!id) return;
    setSavingPersist(true);
    try {
      const res = await upsertEvalDataset(id, {
        name: datasetNameInput.trim() || id,
        description: datasetDescInput.trim(),
        cases: parsed.cases,
        expected_revision: selectedDatasetId === id ? datasetRev : 0,
      });
      setSelectedDatasetId(res.dataset.dataset_id);
      setDatasetRev(res.dataset.revision);
      setStatusBanner(
        t("eval.datasetSaved", { name: res.dataset.name, rev: res.dataset.revision }),
      );
      await loadPersistence();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("cp.errorGeneric", { code }));
    } finally {
      setSavingPersist(false);
    }
  };

  const handleDeleteDataset = async (id: string) => {
    setSavingPersist(true);
    setErrorMsg(null);
    try {
      await deleteEvalDataset(id);
      if (selectedDatasetId === id) {
        setSelectedDatasetId("");
        setDatasetRev(0);
      }
      setStatusBanner(t("eval.datasetDeleted", { id }));
      await loadPersistence();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("cp.errorGeneric", { code }));
    } finally {
      setSavingPersist(false);
    }
  };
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
          let data;
          let latencyMs = 0;
          if (hasOverrides) {
            const started = performance.now();
            data = await executeEvalCompare(
              {
                query: c.query,
                limit: 10,
                answer_mode: useSynthesis,
                overrides: activeOverrides,
              },
              controller.signal,
            );
            latencyMs = Math.max(0, Math.round(performance.now() - started));
          } else {
            const res = await executeSearch(
              { query: c.query, limit: 10, answer_mode: useSynthesis },
              controller.signal,
            );
            data = res.data;
            latencyMs = res.latencyMs;
          }
          const hitIds = new Set(
            data.hits.map((h) => h.id ?? (h as unknown as { document_id?: string }).document_id ?? ""),
          );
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
            status: data.status,
            grounding: data.grounding,
            latencyMs,
            requestId: data.request_id,
            traceId: data.trace_id,
            answerExcerpt: data.answer ? data.answer.slice(0, 4096) : undefined,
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

  const handleSaveRun = async () => {
    if (outcomes.length === 0) return;
    setSavingPersist(true);
    setErrorMsg(null);
    setStatusBanner(null);
    try {
      const latencies = outcomes.map((o) => o.latencyMs).sort((a, b) => a - b);
      const avgRecall = outcomes.reduce((acc, o) => acc + o.recall, 0) / outcomes.length;
      const hitRate = outcomes.filter((o) => o.hit).length / outcomes.length;
      const groundedCount = outcomes.filter((o) => o.grounding === "grounded").length;
      const errorCount = outcomes.filter((o) => o.status === "error").length;
      const res = await createEvalRun({
        dataset_id: selectedDatasetId || undefined,
        label: runLabel.trim() || `${datasetNameInput || "ad-hoc"} (${new Date().toISOString().slice(0, 16)})`,
        experiment_config: { ...activeOverrides, answer_mode: enableAnswerMode },
        summary: {
          total_cases: outcomes.length,
          error_count: errorCount,
          avg_recall: avgRecall,
          hit_rate: hitRate,
          p50_ms: percentile(latencies, 0.5),
          p95_ms: percentile(latencies, 0.95),
          grounded_rate: groundedCount / outcomes.length,
        },
        case_outcomes: outcomes.map((o, idx) => ({
          query_index: idx,
          query: o.query,
          expected_count: o.expectedCount,
          matched_count: o.matchedCount,
          recall: o.recall,
          hit: o.hit,
          status: o.status,
          grounding: o.grounding,
          latency_ms: o.latencyMs,
          request_id: o.requestId,
          trace_id: o.traceId,
          error_code: o.errorCode,
          answer_excerpt: o.answerExcerpt,
        })),
        status: errorCount === 0 ? "completed" : errorCount === outcomes.length ? "failed" : "partial",
      });
      setStatusBanner(t("eval.runSaved", { id: res.run.run_id }));
      setTargetRunId(res.run.run_id);
      await loadPersistence();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("cp.errorGeneric", { code }));
    } finally {
      setSavingPersist(false);
    }
  };

  const handleDeleteRun = async (runId: string) => {
    setSavingPersist(true);
    try {
      await deleteEvalRun(runId);
      if (baselineRunId === runId) setBaselineRunId("");
      if (targetRunId === runId) setTargetRunId("");
      await loadPersistence();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("cp.errorGeneric", { code }));
    } finally {
      setSavingPersist(false);
    }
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

      {statusBanner && (
        <div
          role="status"
          className="rounded-2xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs font-medium text-emerald-800"
        >
          {statusBanner}
        </div>
      )}

      {/* Persisted Datasets & Experiment Overrides */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900">{t("eval.datasetsTitle")}</h2>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={savingPersist}
              onClick={() => void handleSaveDataset()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              <span>{t("eval.saveDataset")}</span>
            </button>
            {selectedDatasetId && (
              <button
                type="button"
                disabled={savingPersist}
                onClick={() => void handleDeleteDataset(selectedDatasetId)}
                className="inline-flex items-center gap-1 rounded-xl border border-rose-200 px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>{t("eval.deleteDataset")}</span>
              </button>
            )}
          </div>
        </div>
        {datasets.length === 0 ? (
          <p className="text-xs text-slate-500">{t("eval.datasetsEmpty")}</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {datasets.map((ds) => (
              <button
                key={ds.dataset_id}
                type="button"
                onClick={() => handleSelectDataset(ds)}
                className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition ${
                  selectedDatasetId === ds.dataset_id
                    ? "border-indigo-400 bg-indigo-50 text-indigo-800"
                    : "border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
                }`}
              >
                {ds.name} ({ds.case_count}) · r{ds.revision}
              </button>
            ))}
          </div>
        )}
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="block text-xs text-slate-700">
            <span>{t("eval.datasetIdLabel")}</span>
            <input
              type="text"
              value={datasetIdInput}
              onChange={(e) => setDatasetIdInput(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
            />
          </label>
          <label className="block text-xs text-slate-700">
            <span>{t("eval.datasetNameLabel")}</span>
            <input
              type="text"
              value={datasetNameInput}
              onChange={(e) => setDatasetNameInput(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </label>
          <label className="block text-xs text-slate-700">
            <span>{t("eval.datasetDescLabel")}</span>
            <input
              type="text"
              value={datasetDescInput}
              onChange={(e) => setDatasetDescInput(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
            />
          </label>
        </div>

        <div className="border-t border-slate-100 pt-3">
          <div className="mb-2 text-xs font-semibold text-slate-800">{t("eval.expConfigTitle")}</div>
          <div className="grid gap-3 sm:grid-cols-4">
            <label className="block text-xs text-slate-700">
              <span>{t("eval.expProviderLabel")}</span>
              <select
                value={expProviderId}
                onChange={(e) => {
                  setExpProviderId(e.target.value);
                  setExpModel("");
                }}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">{t("eval.expDefaultOption")}</option>
                {(modelsOverview?.chat_providers ?? []).map((p) => (
                  <option key={p.provider_id} value={p.provider_id}>
                    {p.display_name} ({p.provider_id})
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("eval.expModelLabel")}</span>
              <select
                value={expModel}
                onChange={(e) => setExpModel(e.target.value)}
                disabled={!expProviderId}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
              >
                <option value="">{t("eval.expDefaultOption")}</option>
                {selectedProviderModels.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("eval.expPromptLabel")}</span>
              <select
                value={expPromptId}
                onChange={(e) => setExpPromptId(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">{t("eval.expDefaultOption")}</option>
                {promptProfiles.map((p) => (
                  <option key={p.profile_id} value={p.profile_id}>
                    {p.name} ({p.profile_id})
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("eval.expRerankerLabel")}</span>
              <select
                value={expReranker}
                onChange={(e) => setExpReranker(e.target.value as "inherit" | "on" | "off")}
                className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="inherit">{t("eval.expDefaultOption")}</option>
                <option value="on">{t("policies.rerankerForceOn")}</option>
                <option value="off">{t("policies.rerankerForceOff")}</option>
              </select>
            </label>
          </div>
          {outcomes.length > 0 && !running && (
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={runLabel}
                onChange={(e) => setRunLabel(e.target.value)}
                placeholder={t("eval.runLabelPlaceholder")}
                className="min-w-[240px] flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
              />
              <button
                type="button"
                disabled={savingPersist}
                onClick={() => void handleSaveRun()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("eval.saveRunButton")}</span>
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Historical Runs & Delta Regression Comparison */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
        <h2 className="text-sm font-semibold text-slate-900">{t("eval.historyTitle")}</h2>
        {runs.length === 0 ? (
          <p className="text-xs text-slate-500">{t("eval.historyEmpty")}</p>
        ) : (
          <>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs text-slate-700">
                <span>{t("eval.compareBaseline")}</span>
                <select
                  value={baselineRunId}
                  onChange={(e) => setBaselineRunId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="">—</option>
                  {runs.map((r) => (
                    <option key={r.run_id} value={r.run_id}>
                      {r.label || r.run_id} · Recall {Math.round(r.summary.avg_recall * 100)}%
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-xs text-slate-700">
                <span>{t("eval.compareTarget")}</span>
                <select
                  value={targetRunId}
                  onChange={(e) => setTargetRunId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="">—</option>
                  {runs.map((r) => (
                    <option key={r.run_id} value={r.run_id}>
                      {r.label || r.run_id} · Recall {Math.round(r.summary.avg_recall * 100)}%
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {baselineDetail && targetDetail && (
              <div className="space-y-3 rounded-xl border border-indigo-100 bg-indigo-50/40 p-4">
                <div className="text-xs font-semibold text-indigo-900">{t("eval.deltaTitle")}</div>
                <div className="grid gap-3 sm:grid-cols-4">
                  {(
                    [
                      [
                        "Avg Recall",
                        (targetDetail.summary.avg_recall - baselineDetail.summary.avg_recall) * 100,
                        "%",
                        true,
                      ],
                      [
                        "Hit Rate",
                        (targetDetail.summary.hit_rate - baselineDetail.summary.hit_rate) * 100,
                        "%",
                        true,
                      ],
                      [
                        "P95 Latency",
                        targetDetail.summary.p95_ms - baselineDetail.summary.p95_ms,
                        " ms",
                        false,
                      ],
                      [
                        "Grounded Rate",
                        (targetDetail.summary.grounded_rate - baselineDetail.summary.grounded_rate) * 100,
                        "%",
                        true,
                      ],
                    ] as const
                  ).map(([label, delta, unit, higherIsBetter]) => {
                    const rounded = Math.round(delta * 10) / 10;
                    const good = higherIsBetter ? rounded >= 0 : rounded <= 0;
                    return (
                      <div key={label} className="rounded-lg bg-white p-3 shadow-2xs">
                        <div className="text-[11px] text-slate-500">{label}</div>
                        <div
                          className={`mt-1 font-mono text-sm font-semibold ${
                            rounded === 0
                              ? "text-slate-700"
                              : good
                                ? "text-emerald-700"
                                : "text-rose-700"
                          }`}
                        >
                          {rounded > 0 ? `+${rounded}` : rounded}
                          {unit}
                        </div>
                      </div>
                    );
                  })}
                </div>
                {(targetDetail.case_outcomes?.length ?? 0) > 0 && (
                  <div className="space-y-2 pt-1">
                    <div className="text-xs font-semibold text-slate-800">
                      {t("eval.answerRegressionTitle")}
                    </div>
                    {targetDetail.case_outcomes!.map((tCase, i) => {
                      const bCase = baselineDetail.case_outcomes?.[i];
                      return (
                        <div
                          key={`${tCase.query}-${i}`}
                          className="rounded-lg border border-slate-200 bg-white p-3 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 font-medium text-slate-900">
                            <span>{tCase.query}</span>
                            <span className="font-mono text-[11px] text-indigo-700">
                              Recall: {bCase ? `${Math.round(bCase.recall * 100)}% → ` : ""}
                              {Math.round(tCase.recall * 100)}%
                            </span>
                          </div>
                          {(bCase?.answer_excerpt || tCase.answer_excerpt) && (
                            <div className="mt-2 grid gap-2 sm:grid-cols-2">
                              <div className="rounded bg-slate-50 p-2 text-[11px] text-slate-600">
                                <div className="font-semibold text-slate-700">Baseline</div>
                                <p className="mt-1 whitespace-pre-wrap">
                                  {bCase?.answer_excerpt || "—"}
                                </p>
                              </div>
                              <div className="rounded bg-indigo-50/50 p-2 text-[11px] text-slate-700">
                                <div className="font-semibold text-indigo-800">Target</div>
                                <p className="mt-1 whitespace-pre-wrap">
                                  {tCase.answer_excerpt || "—"}
                                </p>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            <div className="space-y-1.5">
              {runs.map((r) => (
                <div
                  key={r.run_id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-semibold text-slate-900">{r.label || r.run_id}</span>
                    <span className="ml-2 font-mono text-[11px] text-slate-500">
                      Recall {Math.round(r.summary.avg_recall * 100)}% · P95 {r.summary.p95_ms} ms
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDeleteRun(r.run_id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-50"
                  >
                    <Trash2 className="h-3 w-3" />
                    <span>{t("eval.deleteRun")}</span>
                  </button>
                </div>
              ))}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
