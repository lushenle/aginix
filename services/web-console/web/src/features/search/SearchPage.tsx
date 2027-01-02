import { useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Code2,
  Copy,
  FileText,
  History,
  Info,
  Loader2,
  Search,
  Sparkles,
  Terminal,
  XCircle,
} from "lucide-react";
import { useI18n, type MessageKey } from "../../i18n";
import {
  ApiError,
  executeSearch,
  fetchAdminModels,
  fetchKBFolders,
  fetchKBSpaces,
  streamSearch,
} from "../../lib/api";
import type {
  GroundingStatus,
  KnowledgeFolderRecord,
  KnowledgeSpaceRecord,
  PublicSearchHit,
  SearchBudgetOverride,
  SearchExecutionResult,
  SearchStatus,
  StopReason,
} from "../../lib/types";
import {
  buildApiSnippet,
  formatAnswerAsMarkdown,
  type ApiSnippetLang,
} from "../../lib/workbench";
import { MarkdownAnswer } from "../../components/MarkdownAnswer";
import { useAuth } from "../auth/AuthContext";
import { useSearchHistory } from "./SearchHistoryContext";
import { SearchABComparePanel } from "./SearchABComparePanel";

const MAX_QUERY_BYTES = 16_384;
const utf8Encoder = new TextEncoder();

function groundingLabelKey(status: GroundingStatus): MessageKey {
  return `grounding.${status}` as MessageKey;
}

function statusLabelKey(status: SearchStatus): MessageKey {
  return `status.${status}` as MessageKey;
}

function stopReasonLabelKey(reason: StopReason): MessageKey {
  return `stopReason.${reason}` as MessageKey;
}

function groundingBadgeClass(status: GroundingStatus): string {
  switch (status) {
    case "grounded":
      return "bg-emerald-50 text-emerald-700 border-emerald-200";
    case "low_coverage":
      return "bg-amber-50 text-amber-800 border-amber-200";
    case "unverified":
    case "no_evidence":
      return "bg-rose-50 text-rose-700 border-rose-200";
    default:
      return "bg-slate-100 text-slate-600 border-slate-200";
  }
}

export function SearchPage() {
  const { t } = useI18n();
  const { identity, refreshIdentity, hasPermission } = useAuth();
  const { entries: historyEntries, addEntry, clearHistory } = useSearchHistory();
  const canCompare = hasPermission("eval:run");
  const [viewMode, setViewMode] = useState<"single" | "compare">("single");

  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(10);
  const [answerMode, setAnswerMode] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [maxIterations, setMaxIterations] = useState("");
  const [maxTasks, setMaxTasks] = useState("");
  const [maxCandidates, setMaxCandidates] = useState("");
  const [selectedScopes, setSelectedScopes] = useState<string[] | null>(null);
  const [spaces, setSpaces] = useState<KnowledgeSpaceRecord[]>([]);
  const [selectedSpaceId, setSelectedSpaceId] = useState("");
  const [spaceFolders, setSpaceFolders] = useState<KnowledgeFolderRecord[]>([]);
  const [selectedFolderPrefix, setSelectedFolderPrefix] = useState("");
  const [showSnippetModal, setShowSnippetModal] = useState(false);
  const [snippetLang, setSnippetLang] = useState<ApiSnippetLang>("curl");

  const [isSearching, setIsSearching] = useState(false);
  const [isStreaming, setIsStreaming] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<ApiError | null>(null);
  const [result, setResult] = useState<SearchExecutionResult | null>(null);
  const [groundingRejectedReason, setGroundingRejectedReason] = useState<string | null>(null);
  const [highlightedDocId, setHighlightedDocId] = useState<string | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [activeModel, setActiveModel] = useState<string | null>(null);
  const [synthesisAvailable, setSynthesisAvailable] = useState<boolean | null>(null);

  useEffect(() => {
    let cancelled = false;
    void fetchAdminModels()
      .then((res) => {
        if (cancelled) return;
        setActiveModel(res.active_tenant_model?.model ?? null);
        setSynthesisAvailable(
          res.synthesis_enabled ?? (res.active_tenant_model != null || res.chat_providers.length > 0),
        );
      })
      .catch(() => {
        // Optional enhancement; keep checkbox functional if model overview is unavailable.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const abortRef = useRef<AbortController | null>(null);
  const streamTerminalRef = useRef(false);
  const hitRefs = useRef<Record<string, HTMLElement | null>>({});

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, []);

  const queryBytes = useMemo(() => utf8Encoder.encode(query).length, [query]);
  useEffect(() => {
    void fetchKBSpaces()
      .then(setSpaces)
      .catch(() => setSpaces([]));
  }, []);

  useEffect(() => {
    setSelectedFolderPrefix("");
    if (!selectedSpaceId) {
      setSpaceFolders([]);
      return;
    }
    let cancelled = false;
    void fetchKBFolders(selectedSpaceId)
      .then((folders) => {
        if (!cancelled) setSpaceFolders(folders);
      })
      .catch(() => {
        if (!cancelled) setSpaceFolders([]);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedSpaceId]);

  const availableScopes = useMemo(() => identity?.data_scopes ?? [], [identity?.data_scopes]);
  const effectiveScopes = useMemo(() => {
    if (selectedScopes === null) return availableScopes;
    const allowed = new Set(availableScopes);
    const filtered = selectedScopes.filter((s) => allowed.has(s));
    return filtered.length > 0 ? filtered : availableScopes;
  }, [availableScopes, selectedScopes]);
  const narrowedScopes = useMemo(
    () =>
      availableScopes.length > 1 && effectiveScopes.length < availableScopes.length
        ? effectiveScopes
        : undefined,
    [availableScopes.length, effectiveScopes],
  );

  const toggleScope = (scope: string) => {
    const current = new Set(effectiveScopes);
    if (current.has(scope)) {
      if (current.size <= 1) return;
      current.delete(scope);
    } else {
      current.add(scope);
    }
    const next = availableScopes.filter((s) => current.has(s));
    setSelectedScopes(next.length === availableScopes.length ? null : next);
  };

  const buildBudgetOverride = (): SearchBudgetOverride | undefined => {
    const budget: SearchBudgetOverride = {};
    const iter = Number.parseInt(maxIterations, 10);
    const tasks = Number.parseInt(maxTasks, 10);
    const cands = Number.parseInt(maxCandidates, 10);
    if (Number.isFinite(iter) && iter > 0) budget.max_iterations = iter;
    if (Number.isFinite(tasks) && tasks > 0) budget.max_tasks = tasks;
    if (Number.isFinite(cands) && cands > 0) budget.max_candidates = cands;
    return Object.keys(budget).length > 0 ? budget : undefined;
  };

  const runSearch = async (overrideQuery?: string) => {
    const activeQuery = (overrideQuery ?? query).trim();
    if (!activeQuery) {
      setValidationError(t("search.queryEmpty"));
      return;
    }
    if (utf8Encoder.encode(activeQuery).length > MAX_QUERY_BYTES) {
      setValidationError(t("search.queryTooLong"));
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    streamTerminalRef.current = false;

    setValidationError(null);
    setApiError(null);
    setHighlightedDocId(null);
    setGroundingRejectedReason(null);
    setIsSearching(true);
    setIsStreaming(false);

    try {
      const boundedLimit = Math.min(100, Math.max(1, Number.isFinite(limit) ? limit : 10));
      const payload = {
        query: activeQuery,
        limit: boundedLimit,
        answer_mode: answerMode,
        data_scopes: narrowedScopes,
        space_id: selectedSpaceId || undefined,
        folder_path_prefix: selectedFolderPrefix.trim() || undefined,
        budget: buildBudgetOverride(),
      };

      if (!answerMode) {
        const execution = await executeSearch(payload, controller.signal);
        if (abortRef.current !== controller) return;
        streamTerminalRef.current = true;
        setResult(execution);
        addEntry({
          query: activeQuery,
          hitCount: execution.data.hits.length,
          status: execution.data.status,
          latencyMs: execution.latencyMs,
          requestId: execution.data.request_id,
          answerMode,
        });
        return;
      }

      setIsStreaming(true);
      let currentRequestId = "";
      let currentTraceId = "";
      let currentHits: PublicSearchHit[] = [];
      let terminalStatus: SearchStatus = "completed";
      let streamFailed = false;
      let sawTerminalEvent = false;
      const started = performance.now();

      const ensureBaseResult = (prev: SearchExecutionResult | null): SearchExecutionResult =>
        prev ?? {
          httpStatus: 200,
          latencyMs: 0,
          data: {
            request_id: currentRequestId,
            trace_id: currentTraceId,
            hits: currentHits,
            answer: null,
            citations: [],
            grounding: "unverified",
            status: "completed",
            stop_reason: "target_reached",
            error: null,
            synthesis_model: null,
            fallback_used: false,
            resource_usage: null,
            budget_degraded: false,
          },
        };

      setResult(null);

      const streamMeta = await streamSearch(
        payload,
        {
          onMeta: (ev) => {
            if (abortRef.current !== controller) return;
            currentRequestId = ev.request_id;
            currentTraceId = ev.trace_id;
            setResult((prev) => {
              const base = ensureBaseResult(prev);
              return {
                ...base,
                data: {
                  ...base.data,
                  request_id: ev.request_id,
                  trace_id: ev.trace_id,
                },
              };
            });
          },
          onHits: (ev) => {
            if (abortRef.current !== controller) return;
            currentHits = ev.hits ?? [];
            setResult((prev) => {
              const base = ensureBaseResult(prev);
              return {
                ...base,
                latencyMs: Math.max(0, Math.round(performance.now() - started)),
                data: {
                  ...base.data,
                  hits: currentHits,
                },
              };
            });
          },
          onDelta: (ev) => {
            if (abortRef.current !== controller) return;
            if (!ev.text) return;
            setResult((prev) => {
              const base = ensureBaseResult(prev);
              return {
                ...base,
                latencyMs: Math.max(0, Math.round(performance.now() - started)),
                data: {
                  ...base.data,
                  answer: (base.data.answer ?? "") + ev.text,
                },
              };
            });
          },
          onGroundingRejected: (ev) => {
            if (abortRef.current !== controller) return;
            sawTerminalEvent = true;
            streamTerminalRef.current = true;
            terminalStatus = ev.status ?? "completed";
            setGroundingRejectedReason(ev.reason || "insufficient_citations");
            setResult((prev) => {
              const base = ensureBaseResult(prev);
              return {
                ...base,
                latencyMs: Math.max(0, Math.round(performance.now() - started)),
                data: {
                  ...base.data,
                  answer: null,
                  citations: [],
                  grounding: ev.grounding ?? "unverified",
                  status: ev.status ?? base.data.status,
                  stop_reason: ev.stop_reason ?? base.data.stop_reason,
                  synthesis_model: ev.synthesis_model ?? base.data.synthesis_model,
                  resource_usage: ev.resource_usage ?? base.data.resource_usage,
                },
              };
            });
          },
          onDone: (ev) => {
            if (abortRef.current !== controller) return;
            sawTerminalEvent = true;
            streamTerminalRef.current = true;
            terminalStatus = ev.status;
            setResult((prev) => {
              const base = ensureBaseResult(prev);
              return {
                ...base,
                latencyMs: Math.max(0, Math.round(performance.now() - started)),
                data: {
                  ...base.data,
                  status: ev.status,
                  stop_reason: ev.stop_reason,
                  grounding: ev.grounding,
                  citations: ev.citations ?? [],
                  synthesis_model: ev.synthesis_model ?? null,
                  fallback_used: Boolean(ev.fallback_used),
                  resource_usage: ev.resource_usage ?? null,
                  budget_degraded: Boolean(ev.budget_degraded),
                },
              };
            });
          },
          onError: (ev) => {
            if (abortRef.current !== controller) return;
            streamFailed = true;
            sawTerminalEvent = true;
            streamTerminalRef.current = true;
            setResult((prev) =>
              prev
                ? {
                    ...prev,
                    data: {
                      ...prev.data,
                      answer: null,
                      citations: [],
                      grounding: "unverified",
                      status: "failed",
                    },
                  }
                : prev,
            );
            setApiError(
              new ApiError({
                status: 500,
                code: ev.code,
                retryable: ev.retryable,
                requestId: currentRequestId || null,
                traceId: currentTraceId || null,
              }),
            );
          },
        },
        controller.signal,
      );

      if (abortRef.current !== controller) return;

      const finalReqId = currentRequestId || streamMeta.requestId || "";
      const finalTraceId = currentTraceId || streamMeta.traceId || "";
      if (!sawTerminalEvent) {
        streamFailed = true;
        setResult((prev) =>
          prev
            ? {
                ...prev,
                latencyMs: streamMeta.latencyMs,
                data: {
                  ...prev.data,
                  request_id: prev.data.request_id || finalReqId,
                  trace_id: prev.data.trace_id || finalTraceId,
                  answer: null,
                  citations: [],
                  grounding: "unverified",
                  status: "failed",
                },
              }
            : prev,
        );
        setApiError(
          new ApiError({
            status: 502,
            code: "stream_truncated",
            retryable: true,
            requestId: finalReqId || null,
            traceId: finalTraceId || null,
          }),
        );
      } else if (!streamFailed) {
        setResult((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            latencyMs: streamMeta.latencyMs,
            data: {
              ...prev.data,
              request_id: prev.data.request_id || finalReqId,
              trace_id: prev.data.trace_id || finalTraceId,
            },
          };
        });
        addEntry({
          query: activeQuery,
          hitCount: currentHits.length,
          status: terminalStatus,
          latencyMs: streamMeta.latencyMs,
          requestId: finalReqId,
          answerMode,
        });
      }
    } catch (err) {
      if (abortRef.current !== controller) {
        return;
      }
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      setResult((prev) =>
        prev
          ? {
              ...prev,
              data: {
                ...prev.data,
                answer: null,
                citations: [],
                grounding: "unverified",
                status: "failed",
              },
            }
          : prev,
      );
      if (err instanceof ApiError) {
        setApiError(err);
        if (err.status === 401) {
          void refreshIdentity();
        }
      } else {
        setApiError(new ApiError({ status: 0, code: "network_error", retryable: true }));
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setIsSearching(false);
        setIsStreaming(false);
      }
    }
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void runSearch();
  };

  const handleQueryKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter" && !isSearching) {
      event.preventDefault();
      void runSearch();
    }
  };

  const handleCancel = () => {
    const current = abortRef.current;
    const wasStreaming = isStreaming;
    abortRef.current = null;
    current?.abort();
    setIsSearching(false);
    setIsStreaming(false);
    if (wasStreaming && !streamTerminalRef.current) {
      setResult((prev) =>
        prev
          ? {
              ...prev,
              data: {
                ...prev.data,
                answer: null,
                citations: [],
                grounding: "unverified",
                status: "cancelled",
                stop_reason: "cancelled",
              },
            }
          : prev,
      );
    }
  };

  const handleCitationClick = (documentId: string) => {
    setHighlightedDocId(documentId);
    const node = hitRefs.current[documentId];
    if (node && typeof node.scrollIntoView === "function") {
      node.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  };

  const handleCopy = async (field: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // Clipboard API unavailable in restricted contexts.
    }
  };

  const errorGuidance = (error: ApiError): string => {
    if (error.status === 429 || error.code === "budget_exceeded") {
      return t("search.errorRateLimited");
    }
    if (error.status === 503 || error.code === "dependency_failure") {
      return t("search.errorServiceUnavailable");
    }
    if (error.status === 504 || error.code === "timeout") {
      return t("search.errorTimeout");
    }
    return error.retryable ? t("search.errorRetryable") : t("search.errorNonRetryable");
  };

  const showPartialBanner =
    result != null &&
    (result.httpStatus === 206 ||
      result.data.status === "partial" ||
      result.data.stop_reason === "budget_exhausted" ||
      result.data.stop_reason === "timeout" ||
      result.data.stop_reason === "cleanup_pending");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("search.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("search.subtitle")}</p>
        </div>
        {canCompare && (
          <div
            role="tablist"
            className="inline-flex rounded-xl border border-slate-200 bg-white p-1 shadow-2xs"
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === "single"}
              onClick={() => setViewMode("single")}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                viewMode === "single"
                  ? "bg-slate-900 text-white shadow-xs"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              {t("search.modeSingle")}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === "compare"}
              onClick={() => setViewMode("compare")}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                viewMode === "compare"
                  ? "bg-slate-900 text-white shadow-xs"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              {t("search.modeCompare")}
            </button>
          </div>
        )}
      </div>

      {viewMode === "compare" && canCompare ? (
        <SearchABComparePanel availableScopes={identity?.data_scopes ?? []} />
      ) : (
        <>
      <form
        onSubmit={handleSubmit}
        className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs"
        noValidate
      >
        <div className="flex items-center justify-between">
          <label htmlFor="search-query" className="text-sm font-medium text-slate-800">
            {t("search.queryLabel")}
          </label>
          <span
            className={`text-xs ${
              queryBytes > MAX_QUERY_BYTES ? "font-semibold text-rose-600" : "text-slate-400"
            }`}
          >
            {t("search.queryBytes", { used: queryBytes, max: MAX_QUERY_BYTES })}
          </span>
        </div>

        <textarea
          id="search-query"
          rows={3}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={handleQueryKeyDown}
          placeholder={t("search.queryPlaceholder")}
          className="mt-2 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
        />

        {validationError && (
          <p role="alert" className="mt-2 text-xs font-medium text-rose-600">
            {validationError}
          </p>
        )}

        {availableScopes.length > 1 && (
          <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-700">
            <span className="font-medium text-slate-600">{t("search.dataScopesLabel")}:</span>
            {availableScopes.map((scope) => (
              <label key={scope} className="inline-flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={effectiveScopes.includes(scope)}
                  onChange={() => toggleScope(scope)}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <span className="font-mono">{scope}</span>
              </label>
            ))}
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-4">
            <label className="inline-flex items-center gap-2 text-sm text-slate-700">
              <span>{t("search.limitLabel")}</span>
              <input
                type="number"
                min={1}
                max={100}
                value={limit}
                onChange={(e) => setLimit(Number.parseInt(e.target.value, 10) || 10)}
                className="w-20 rounded-lg border border-slate-300 px-2.5 py-1 text-sm text-slate-900"
              />
            </label>

            <div className="inline-flex flex-wrap items-center gap-2">
              <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={answerMode}
                  onChange={(e) => setAnswerMode(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <span>{t("search.answerModeLabel")}</span>
              </label>
              {activeModel && (
                <span className="rounded-md bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-medium text-indigo-700">
                  {t("search.activeModelBadge", { model: activeModel })}
                </span>
              )}
              {synthesisAvailable === false && (
                <span className="rounded-md bg-slate-100 px-2 py-0.5 text-[11px] text-slate-500">
                  {t("search.synthesisNotConfigured")}
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
            >
              <span>{t("search.advancedToggle")}</span>
              {showAdvanced ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden text-[11px] text-slate-400 sm:inline">
              {t("search.shortcutHint")}
            </span>
            <button
              type="button"
              onClick={() => setShowSnippetModal(true)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Code2 className="h-3.5 w-3.5" />
              <span>{t("search.apiSnippetButton")}</span>
            </button>
            {isSearching && (
              <button
                type="button"
                onClick={handleCancel}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              >
                {t("search.cancel")}
              </button>
            )}
            <button
              type="submit"
              disabled={isSearching || queryBytes > MAX_QUERY_BYTES}
              className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2 text-sm font-medium text-white shadow-xs transition hover:bg-indigo-500 disabled:opacity-60"
            >
              <Search className="h-4 w-4" />
              <span>{isSearching ? t("search.searching") : t("search.submit")}</span>
            </button>
          </div>
        </div>

        {showAdvanced && (
          <div className="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-4">
            {spaces.length > 0 && (
              <div className="mb-3 flex flex-wrap gap-3">
                <label className="text-xs font-medium text-slate-700">
                  {t("kb.spacesTitle")}
                  <select
                    aria-label={t("kb.spacesTitle")}
                    value={selectedSpaceId}
                    onChange={(e) => setSelectedSpaceId(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900 sm:w-64"
                  >
                    <option value="">{t("search.spaceFilterAll")}</option>
                    {spaces.map((sp) => (
                      <option key={sp.space_id} value={sp.space_id}>
                        {sp.name} ({sp.data_scope})
                      </option>
                    ))}
                  </select>
                </label>
                {selectedSpaceId && spaceFolders.length > 0 && (
                  <label className="text-xs font-medium text-slate-700">
                    {t("search.folderPrefixLabel")}
                    <select
                      aria-label={t("search.folderPrefixLabel")}
                      value={selectedFolderPrefix}
                      onChange={(e) => setSelectedFolderPrefix(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-sm text-slate-900 sm:w-64"
                    >
                      <option value="">{t("search.folderPrefixAll")}</option>
                      {spaceFolders.map((fld) => (
                        <option key={fld.folder_id} value={fld.path}>
                          {fld.path}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              </div>
            )}
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="text-xs font-medium text-slate-700">
                {t("search.maxIterations")}
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={maxIterations}
                  onChange={(e) => setMaxIterations(e.target.value)}
                  placeholder="3"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
                />
              </label>
              <label className="text-xs font-medium text-slate-700">
                {t("search.maxTasks")}
                <input
                  type="number"
                  min={1}
                  max={128}
                  value={maxTasks}
                  onChange={(e) => setMaxTasks(e.target.value)}
                  placeholder="16"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
                />
              </label>
              <label className="text-xs font-medium text-slate-700">
                {t("search.maxCandidates")}
                <input
                  type="number"
                  min={1}
                  max={500}
                  value={maxCandidates}
                  onChange={(e) => setMaxCandidates(e.target.value)}
                  placeholder="100"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
                />
              </label>
            </div>
            <p className="mt-2 text-xs text-slate-500">{t("search.budgetHint")}</p>
          </div>
        )}
      </form>

      {apiError && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-2xl border border-rose-200 bg-rose-50 p-4 text-rose-900"
        >
          <XCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
          <div className="space-y-1 text-sm">
            <div className="font-semibold">
              {t("search.errorBannerTitle", {
                status: apiError.status,
                code: apiError.code,
              })}
            </div>
            <p className="text-rose-800">{errorGuidance(apiError)}</p>
            {(apiError.requestId || apiError.traceId) && (
              <div className="pt-1 font-mono text-xs text-rose-700">
                {apiError.requestId && <span>req={apiError.requestId} </span>}
                {apiError.traceId && <span>trace={apiError.traceId}</span>}
              </div>
            )}
          </div>
        </div>
      )}

      {showPartialBanner && result && (
        <div
          role="status"
          className="flex items-start gap-3 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-amber-950"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
          <div className="space-y-1 text-sm">
            <div className="font-semibold">
              {t("search.partialBannerTitle", { status: result.httpStatus })}
            </div>
            <p className="text-amber-900">
              {t("search.partialBannerBody", {
                reason: t(stopReasonLabelKey(result.data.stop_reason)),
              })}
            </p>
          </div>
        </div>
      )}

      {groundingRejectedReason && (
        <div
          role="status"
          className="flex items-start gap-3 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-amber-950"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
          <div className="space-y-1 text-sm">
            <div className="font-semibold">{t("search.groundingRejectedTitle")}</div>
            <p className="text-amber-900">
              {t("search.groundingRejectedBody", { reason: groundingRejectedReason })}
            </p>
          </div>
        </div>
      )}

      {result?.data.budget_degraded && (
        <div
          role="status"
          className="flex items-start gap-3 rounded-2xl border border-sky-200 bg-sky-50 p-4 text-sky-950"
        >
          <Info className="mt-0.5 h-5 w-5 shrink-0 text-sky-600" />
          <div className="space-y-1 text-sm">
            <div className="font-semibold">{t("search.budgetDegradedTitle")}</div>
            <p className="text-sky-900">{t("search.budgetDegradedBody")}</p>
          </div>
        </div>
      )}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="space-y-6">
          {!result && !apiError && !isSearching && (
            <section className="rounded-2xl border border-dashed border-slate-300 bg-white p-6 shadow-2xs">
              <div className="flex items-start gap-3">
                <div className="rounded-xl bg-indigo-50 p-2 text-indigo-600">
                  <Search className="h-5 w-5" />
                </div>
                <div className="min-w-0 flex-1">
                  <h2 className="text-sm font-semibold text-slate-900">
                    {t("search.emptyStateTitle")}
                  </h2>
                  <p className="mt-1 text-xs leading-5 text-slate-600">
                    {t("search.emptyStateDesc")}
                  </p>
                  <div className="mt-4">
                    <div className="text-[11px] font-medium text-slate-500">
                      {t("search.emptyStateSuggestions")}
                    </div>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {(
                        [
                          "search.sampleQuery1",
                          "search.sampleQuery2",
                          "search.sampleQuery3",
                        ] as const
                      ).map((key) => {
                        const sample = t(key);
                        return (
                          <button
                            key={key}
                            type="button"
                            onClick={() => {
                              setQuery(sample);
                              void runSearch(sample);
                            }}
                            className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:border-indigo-300 hover:bg-indigo-50 hover:text-indigo-700"
                          >
                            {sample}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </div>
            </section>
          )}
          {result && (
            <>
              {!groundingRejectedReason &&
                !result.data.budget_degraded &&
                (result.data.answer != null ||
                  isStreaming ||
                  result.data.grounding !== "not_requested") && (
                <section
                  aria-label={t("search.answerTitle")}
                  className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                      <Sparkles className="h-4 w-4 text-indigo-600" />
                      <span>{t("search.answerTitle")}</span>
                      {isStreaming && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-700">
                          <Loader2 className="h-3 w-3 animate-spin" />
                          <span>{t("search.streamingBadge")}</span>
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {result.data.answer && (
                        <button
                          type="button"
                          onClick={() =>
                            void handleCopy(
                              "answer_markdown",
                              formatAnswerAsMarkdown(
                                result.data.answer ?? "",
                                result.data.citations,
                                result.data.hits,
                              ),
                            )
                          }
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          {copiedField === "answer_markdown" ? (
                            <Check className="h-3.5 w-3.5 text-emerald-600" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          <span>
                            {copiedField === "answer_markdown"
                              ? t("search.copiedMarkdown")
                              : t("search.copyMarkdown")}
                          </span>
                        </button>
                      )}
                      {result.data.fallback_used && result.data.synthesis_model && (
                        <span className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 font-mono text-[11px] font-medium text-amber-800">
                          {t("search.fallbackUsedBadge", {
                            model: result.data.synthesis_model,
                          })}
                        </span>
                      )}
                      {!result.data.fallback_used && result.data.synthesis_model && (
                        <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 font-mono text-[11px] font-medium text-slate-600">
                          {result.data.synthesis_model}
                        </span>
                      )}
                      <span
                        className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${groundingBadgeClass(
                          result.data.grounding,
                        )}`}
                      >
                        {t(groundingLabelKey(result.data.grounding), {
                          count: result.data.citations.length,
                        })}
                      </span>
                    </div>
                  </div>

                  {result.data.answer ? (
                    <MarkdownAnswer
                      content={result.data.answer}
                      hits={result.data.hits}
                      citations={result.data.citations}
                      highlightedDocId={highlightedDocId}
                      citationTooltip={t("search.citationTooltip")}
                      onCitationClick={handleCitationClick}
                    />
                  ) : (
                    <p className="mt-3 text-sm text-slate-500">
                      {isStreaming
                        ? t("search.streamingBadge")
                        : t("search.noAnswerNotice", {
                            grounding: t(groundingLabelKey(result.data.grounding), {
                              count: result.data.citations.length,
                            }),
                          })}
                    </p>
                  )}

                  {result.data.citations.length > 0 && (
                    <div className="mt-4 border-t border-slate-100 pt-3">
                      <div className="text-xs font-medium text-slate-500">
                        {t("search.citationsLabel")}
                      </div>
                      <div className="mt-2 flex flex-wrap gap-2">
                        {result.data.citations.map((citation, idx) => {
                          const matchedHit = result.data.hits.find(
                            (h) => h.id === citation.document_id,
                          );
                          const displayTitle = matchedHit?.title?.trim() || citation.document_id;
                          return (
                            <button
                              key={`${citation.document_id}-${idx}`}
                              type="button"
                              title={`${t("search.citationTooltip")} (${citation.document_id} · ${citation.backend})`}
                              onClick={() => handleCitationClick(citation.document_id)}
                              className={`inline-flex max-w-full items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                                highlightedDocId === citation.document_id
                                  ? "border-indigo-500 bg-indigo-50 text-indigo-700"
                                  : "border-slate-200 bg-slate-50 text-slate-700 hover:border-indigo-300 hover:bg-indigo-50/50"
                              }`}
                            >
                              <span className="font-mono">[{idx + 1}]</span>
                              <span className="max-w-[240px] truncate">{displayTitle}</span>
                              {!matchedHit?.title && (
                                <span className="text-slate-400">· {citation.backend}</span>
                              )}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </section>
              )}

              <section aria-label={t("search.hitsTitle", { count: result.data.hits.length })}>
                <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-800">
                  <FileText className="h-4 w-4 text-slate-500" />
                  <span>{t("search.hitsTitle", { count: result.data.hits.length })}</span>
                </h2>

                {result.data.hits.length === 0 ? (
                  <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500">
                    {t("search.hitsEmpty")}
                  </div>
                ) : (
                  <div className="space-y-3">
                    {result.data.hits.map((hit) => {
                      const isHighlighted = highlightedDocId === hit.id;
                      const metaEntries = Object.entries(hit.metadata ?? {});
                      return (
                        <article
                          key={hit.id}
                          ref={(el) => {
                            hitRefs.current[hit.id] = el;
                          }}
                          data-highlighted={isHighlighted ? "true" : "false"}
                          className={`rounded-2xl border bg-white p-4 transition ${
                            isHighlighted
                              ? "border-indigo-500 ring-2 ring-indigo-500/25 shadow-sm"
                              : "border-slate-200 shadow-xs"
                          }`}
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <h3 className="text-sm font-semibold text-slate-900">
                                  {hit.title || hit.id}
                                </h3>
                                {hit.source_url && hit.source_url.startsWith("https://") && (
                                  <a
                                    href={hit.source_url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-700 hover:bg-indigo-100"
                                  >
                                    {t("search.openSource")}
                                  </a>
                                )}
                                {isHighlighted && (
                                  <span className="rounded-full bg-indigo-100 px-2 py-0.5 text-[11px] font-medium text-indigo-700">
                                    {t("search.highlightedBadge")}
                                  </span>
                                )}
                              </div>
                              <div className="mt-0.5 font-mono text-xs text-slate-400">
                                {t("search.docIdLabel")}: {hit.id}
                              </div>
                            </div>
                            <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs font-medium text-slate-700">
                              {t("search.scoreLabel")}: {hit.score.toFixed(4)}
                            </span>
                          </div>

                          <p className="mt-2.5 whitespace-pre-wrap text-sm leading-6 text-slate-700">
                            {hit.content}
                          </p>

                          {metaEntries.length > 0 && (
                            <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-2.5 text-xs">
                              <span className="text-slate-400">{t("search.metadataLabel")}:</span>
                              {metaEntries.map(([k, v]) => (
                                <span
                                  key={k}
                                  className="rounded bg-slate-100 px-2 py-0.5 font-mono text-slate-700"
                                >
                                  {k}={v}
                                </span>
                              ))}
                            </div>
                          )}
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>
            </>
          )}
        </div>

        <aside className="space-y-4">
          {result && (
            <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                <Terminal className="h-4 w-4 text-slate-500" />
                <span>{t("search.diagnosticsTitle")}</span>
              </div>
              <dl className="mt-3 space-y-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-slate-500">{t("search.requestId")}</dt>
                  <dd className="flex items-center gap-1 font-mono text-slate-800">
                    <span className="max-w-[140px] truncate">{result.data.request_id}</span>
                    <button
                      type="button"
                      onClick={() => void handleCopy("request_id", result.data.request_id)}
                      aria-label={t("search.copy")}
                      className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                    >
                      {copiedField === "request_id" ? (
                        <Check className="h-3.5 w-3.5 text-emerald-600" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-slate-500">{t("search.traceId")}</dt>
                  <dd className="flex items-center gap-1 font-mono text-slate-800">
                    <span className="max-w-[140px] truncate">{result.data.trace_id}</span>
                    <button
                      type="button"
                      onClick={() => void handleCopy("trace_id", result.data.trace_id)}
                      aria-label={t("search.copy")}
                      className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                    >
                      {copiedField === "trace_id" ? (
                        <Check className="h-3.5 w-3.5 text-emerald-600" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">{t("search.httpStatus")}</dt>
                  <dd className="font-mono font-medium text-slate-900">{result.httpStatus}</dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">{t("search.latency")}</dt>
                  <dd className="inline-flex items-center gap-1 font-mono text-slate-900">
                    <Clock className="h-3 w-3 text-slate-400" />
                    <span>{result.latencyMs} ms</span>
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">{t("search.terminalStatus")}</dt>
                  <dd className="font-medium text-slate-900">
                    {t(statusLabelKey(result.data.status))}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">{t("search.stopReason")}</dt>
                  <dd className="font-medium text-slate-900">
                    {t(stopReasonLabelKey(result.data.stop_reason))}
                  </dd>
                </div>
                {result.data.synthesis_model && (
                  <div className="flex items-center justify-between">
                    <dt className="text-slate-500">{t("search.modelUsed")}</dt>
                    <dd className="font-mono font-medium text-indigo-700">
                      {result.data.synthesis_model}
                    </dd>
                  </div>
                )}
                {result.data.resource_usage && (
                  <div className="flex items-center justify-between">
                    <dt className="text-slate-500">{t("search.tokenUsage")}</dt>
                    <dd className="font-mono text-slate-800">
                      in {result.data.resource_usage.input_tokens} / out{" "}
                      {result.data.resource_usage.output_tokens}
                    </dd>
                  </div>
                )}
              </dl>
              {(hasPermission("audit:read") || hasPermission("ops:read")) &&
                /^[0-9a-f]{32}$/i.test(result.data.trace_id) && (
                  <Link
                    to={`/traces/${encodeURIComponent(result.data.trace_id)}`}
                    className="mt-3 block rounded-lg bg-indigo-600 px-3 py-1.5 text-center text-xs font-medium text-white hover:bg-indigo-500"
                  >
                    {t("search.viewTrace")}
                  </Link>
                )}
              {hasPermission("audit:read") && (
                <Link
                  to={`/audit?request_id=${encodeURIComponent(result.data.request_id)}`}
                  className="mt-2 block rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-1.5 text-center text-xs font-medium text-indigo-700 hover:bg-indigo-100"
                >
                  {t("search.viewInAudit")}
                </Link>
              )}
            </section>
          )}

          <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                <History className="h-4 w-4 text-slate-500" />
                <span>{t("search.historyTitle")}</span>
              </div>
              {historyEntries.length > 0 && (
                <button
                  type="button"
                  onClick={clearHistory}
                  className="text-[11px] font-medium text-slate-400 transition hover:text-slate-700"
                >
                  {t("search.historyClear")}
                </button>
              )}
            </div>
            <p className="mt-1 text-[11px] leading-4 text-slate-400">
              {t("search.historyPrivacyHint")}
            </p>

            {historyEntries.length === 0 ? (
              <p className="mt-3 text-xs text-slate-400">{t("search.historyEmpty")}</p>
            ) : (
              <ul className="mt-3 max-h-96 space-y-2 overflow-y-auto pr-0.5">
                {historyEntries.map((item) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setQuery(item.query);
                      }}
                      className="w-full rounded-xl border border-slate-100 bg-slate-50 px-3 py-2 text-left transition hover:border-indigo-200 hover:bg-indigo-50/40"
                    >
                      <div className="truncate text-xs font-medium text-slate-800">
                        {item.query}
                      </div>
                      <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                        <span className="inline-flex items-center gap-1.5">
                          <span>{t("search.historyHits", { count: item.hitCount })}</span>
                          {item.answerMode && (
                            <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700">
                              {t("search.historyGroundedBadge")}
                            </span>
                          )}
                        </span>
                        <span className="font-mono">{item.latencyMs} ms</span>
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </aside>
      </div>

      {showSnippetModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={t("search.apiSnippetTitle")}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-2xl rounded-2xl border border-slate-200 bg-white p-5 shadow-xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  {t("search.apiSnippetTitle")}
                </h2>
                <p className="mt-1 text-xs text-slate-600">{t("search.apiSnippetNote")}</p>
              </div>
              <button
                type="button"
                onClick={() => setShowSnippetModal(false)}
                className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50"
              >
                {t("kb.cancel")}
              </button>
            </div>

            <div className="mt-4 flex items-center justify-between gap-2">
              <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5">
                {(["curl", "python", "typescript"] as const).map((lang) => (
                  <button
                    key={lang}
                    type="button"
                    onClick={() => setSnippetLang(lang)}
                    className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                      snippetLang === lang
                        ? "bg-white text-slate-900 shadow-2xs"
                        : "text-slate-600 hover:text-slate-900"
                    }`}
                  >
                    {lang}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() =>
                  void handleCopy(
                    "api_snippet",
                    buildApiSnippet({
                      lang: snippetLang,
                      origin: typeof window !== "undefined" ? window.location.origin : "",
                      query: query.trim(),
                      limit,
                      answerMode,
                      dataScopes: narrowedScopes,
                    }),
                  )
                }
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                {copiedField === "api_snippet" ? (
                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                <span>{t("search.copy")}</span>
              </button>
            </div>

            <pre
              data-testid="api-snippet-code"
              className="mt-3 max-h-96 overflow-auto rounded-xl border border-slate-200 bg-slate-950 p-3.5 font-mono text-xs leading-5 text-slate-100"
            >
              {buildApiSnippet({
                lang: snippetLang,
                origin: typeof window !== "undefined" ? window.location.origin : "",
                query: query.trim(),
                limit,
                answerMode,
                dataScopes: narrowedScopes,
              })}
            </pre>
          </div>
        </div>
      )}
        </>
      )}
    </div>
  );
}
