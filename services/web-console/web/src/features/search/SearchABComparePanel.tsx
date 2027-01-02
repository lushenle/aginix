import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { AlertTriangle, Loader2, Play } from "lucide-react";
import { MarkdownAnswer } from "../../components/MarkdownAnswer";
import { useI18n } from "../../i18n";
import {
  ApiError,
  executeEvalCompare,
  fetchAdminModels,
  fetchPromptProfiles,
} from "../../lib/api";
import type {
  EvalCompareOverrides,
  ModelsOverviewResponse,
  PromptProfileRecord,
  PublicSearchResponse,
} from "../../lib/types";

interface VariantConfig {
  providerId: string;
  model: string;
  promptProfileId: string;
  reranker: "inherit" | "on" | "off";
  limit: number;
  answerMode: boolean;
  scopes: string[];
}

interface VariantResult {
  response?: PublicSearchResponse;
  latencyMs: number;
  errorCode?: string;
}

function hitId(hit: PublicSearchResponse["hits"][number]): string {
  return hit.id ?? (hit as unknown as { document_id?: string }).document_id ?? "";
}

function buildOverrides(cfg: VariantConfig): EvalCompareOverrides {
  const ov: EvalCompareOverrides = {};
  if (cfg.providerId) ov.chat_provider_id = cfg.providerId;
  if (cfg.model) ov.chat_model = cfg.model;
  if (cfg.promptProfileId) ov.prompt_profile_id = cfg.promptProfileId;
  if (cfg.reranker === "on") ov.reranker_enabled = true;
  if (cfg.reranker === "off") ov.reranker_enabled = false;
  return ov;
}

export function SearchABComparePanel({ availableScopes }: { availableScopes: string[] }) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [modelsOverview, setModelsOverview] = useState<ModelsOverviewResponse | null>(null);
  const [promptProfiles, setPromptProfiles] = useState<PromptProfileRecord[]>([]);

  const [variantA, setVariantA] = useState<VariantConfig>({
    providerId: "",
    model: "",
    promptProfileId: "",
    reranker: "off",
    limit: 10,
    answerMode: true,
    scopes: availableScopes,
  });
  const [variantB, setVariantB] = useState<VariantConfig>({
    providerId: "",
    model: "",
    promptProfileId: "",
    reranker: "on",
    limit: 10,
    answerMode: true,
    scopes: availableScopes,
  });

  const [running, setRunning] = useState(false);
  const [resultA, setResultA] = useState<VariantResult | null>(null);
  const [resultB, setResultB] = useState<VariantResult | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setVariantA((prev) => (prev.scopes.length === 0 ? { ...prev, scopes: availableScopes } : prev));
    setVariantB((prev) => (prev.scopes.length === 0 ? { ...prev, scopes: availableScopes } : prev));
  }, [availableScopes]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    void Promise.allSettled([fetchAdminModels(), fetchPromptProfiles()]).then(([mRes, pRes]) => {
      if (cancelled) return;
      if (mRes.status === "fulfilled") setModelsOverview(mRes.value);
      if (pRes.status === "fulfilled") setPromptProfiles(pRes.value);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const runVariant = async (
    cfg: VariantConfig,
    q: string,
    signal: AbortSignal,
  ): Promise<VariantResult> => {
    const started = performance.now();
    try {
      const scopes =
        cfg.scopes.length > 0 && cfg.scopes.length < availableScopes.length ? cfg.scopes : undefined;
      const response = await executeEvalCompare(
        {
          query: q,
          limit: cfg.limit,
          answer_mode: cfg.answerMode,
          data_scopes: scopes,
          overrides: buildOverrides(cfg),
        },
        signal,
      );
      return { response, latencyMs: Math.max(1, Math.round(performance.now() - started)) };
    } catch (err) {
      return {
        latencyMs: Math.max(0, Math.round(performance.now() - started)),
        errorCode: err instanceof ApiError ? err.code : "network_error",
      };
    }
  };

  const handleCompare = async (e: FormEvent) => {
    e.preventDefault();
    const q = query.trim();
    if (!q) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setRunning(true);
    const [resA, resB] = await Promise.all([
      runVariant(variantA, q, controller.signal),
      runVariant(variantB, q, controller.signal),
    ]);
    if (!controller.signal.aborted) {
      setResultA(resA);
      setResultB(resB);
      setRunning(false);
    }
  };

  const rankMapA = useMemo(() => {
    const map = new Map<string, number>();
    (resultA?.response?.hits ?? []).forEach((h, i) => map.set(hitId(h), i));
    return map;
  }, [resultA]);

  const rankMapB = useMemo(() => {
    const map = new Map<string, number>();
    (resultB?.response?.hits ?? []).forEach((h, i) => map.set(hitId(h), i));
    return map;
  }, [resultB]);

  const renderVariantForm = (
    title: string,
    prefix: "a" | "b",
    cfg: VariantConfig,
    setCfg: React.Dispatch<React.SetStateAction<VariantConfig>>,
  ) => {
    const models =
      modelsOverview?.chat_providers.find((p) => p.provider_id === cfg.providerId)
        ?.allowed_models ?? [];
    return (
      <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs space-y-3">
        <div className="text-xs font-semibold text-slate-900">{title}</div>
        <div className="grid gap-2.5 sm:grid-cols-2">
          <label className="block text-[11px] text-slate-600">
            <span>{t("eval.expProviderLabel")}</span>
            <select
              aria-label={`${title} ${t("eval.expProviderLabel")}`}
              value={cfg.providerId}
              onChange={(e) =>
                setCfg((prev) => ({ ...prev, providerId: e.target.value, model: "" }))
              }
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs"
            >
              <option value="">{t("eval.expDefaultOption")}</option>
              {(modelsOverview?.chat_providers ?? []).map((p) => (
                <option key={p.provider_id} value={p.provider_id}>
                  {p.display_name} ({p.provider_id})
                </option>
              ))}
            </select>
          </label>
          <label className="block text-[11px] text-slate-600">
            <span>{t("eval.expModelLabel")}</span>
            <select
              aria-label={`${title} ${t("eval.expModelLabel")}`}
              value={cfg.model}
              disabled={!cfg.providerId}
              onChange={(e) => setCfg((prev) => ({ ...prev, model: e.target.value }))}
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs disabled:bg-slate-100"
            >
              <option value="">{t("eval.expDefaultOption")}</option>
              {models.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </label>
          <label className="block text-[11px] text-slate-600">
            <span>{t("eval.expPromptLabel")}</span>
            <select
              aria-label={`${title} ${t("eval.expPromptLabel")}`}
              value={cfg.promptProfileId}
              onChange={(e) => setCfg((prev) => ({ ...prev, promptProfileId: e.target.value }))}
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs"
            >
              <option value="">{t("eval.expDefaultOption")}</option>
              {promptProfiles.map((p) => (
                <option key={p.profile_id} value={p.profile_id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label className="block text-[11px] text-slate-600">
            <span>{t("eval.expRerankerLabel")}</span>
            <select
              aria-label={`${title} ${t("eval.expRerankerLabel")}`}
              value={cfg.reranker}
              onChange={(e) =>
                setCfg((prev) => ({
                  ...prev,
                  reranker: e.target.value as "inherit" | "on" | "off",
                }))
              }
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs"
            >
              <option value="inherit">{t("eval.expDefaultOption")}</option>
              <option value="on">{t("policies.rerankerForceOn")}</option>
              <option value="off">{t("policies.rerankerForceOff")}</option>
            </select>
          </label>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700">
          <label className="inline-flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={cfg.answerMode}
              onChange={(e) => setCfg((prev) => ({ ...prev, answerMode: e.target.checked }))}
            />
            <span>answer_mode</span>
          </label>
          <label className="inline-flex items-center gap-1.5">
            <span>limit</span>
            <input
              type="number"
              min={1}
              max={50}
              value={cfg.limit}
              onChange={(e) =>
                setCfg((prev) => ({
                  ...prev,
                  limit: Math.max(1, Math.min(50, Number.parseInt(e.target.value, 10) || 10)),
                }))
              }
              className="w-16 rounded border border-slate-300 px-1.5 py-0.5 font-mono text-xs"
            />
          </label>
          {availableScopes.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {availableScopes.map((s) => (
                <label key={`${prefix}-${s}`} className="inline-flex items-center gap-1 text-[11px]">
                  <input
                    type="checkbox"
                    checked={cfg.scopes.includes(s)}
                    onChange={(e) =>
                      setCfg((prev) => ({
                        ...prev,
                        scopes: e.target.checked
                          ? [...prev.scopes, s]
                          : prev.scopes.filter((item) => item !== s),
                      }))
                    }
                  />
                  <span>{s}</span>
                </label>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  };

  const renderResultPane = (
    title: string,
    res: VariantResult | null,
    otherRankMap: Map<string, number>,
  ) => (
    <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
        <span className="text-xs font-semibold text-slate-900">{title}</span>
        {res && !res.errorCode && res.response && (
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-600">
            <span>{res.latencyMs} ms</span>
            <span>· {res.response.hits.length} hits</span>
            {res.response.synthesis_model && <span>· {res.response.synthesis_model}</span>}
          </div>
        )}
      </div>
      {!res ? (
        <p className="text-xs text-slate-400">—</p>
      ) : res.errorCode ? (
        <div className="flex items-center gap-1.5 rounded-lg bg-rose-50 px-3 py-2 text-xs text-rose-700">
          <AlertTriangle className="h-3.5 w-3.5" />
          <span>{res.errorCode}</span>
        </div>
      ) : res.response ? (
        <>
          <div>
            <div className="mb-1 text-[11px] font-semibold text-slate-600">
              {t("search.abAnswerTitle")}
            </div>
            {res.response.answer ? (
              <div className="rounded-xl bg-slate-50 p-3 text-xs text-slate-800">
                <MarkdownAnswer
                  content={res.response.answer}
                  hits={res.response.hits}
                  citations={res.response.citations ?? []}
                  highlightedDocId={null}
                  citationTooltip=""
                  onCitationClick={() => {}}
                />
              </div>
            ) : (
              <p className="text-xs text-slate-400">{t("search.abNoAnswer")}</p>
            )}
          </div>
          <div>
            <div className="mb-1.5 text-[11px] font-semibold text-slate-600">
              {t("search.abHitsTitle")}
            </div>
            <div className="space-y-1.5">
              {res.response.hits.map((h, idx) => {
                const id = hitId(h);
                const otherIdx = otherRankMap.get(id);
                let badgeText = t("search.abDiffNew");
                let badgeCls = "bg-indigo-50 text-indigo-700";
                if (otherIdx !== undefined) {
                  const delta = otherIdx - idx;
                  if (delta > 0) {
                    badgeText = t("search.abDiffUp", { n: delta });
                    badgeCls = "bg-emerald-50 text-emerald-700";
                  } else if (delta < 0) {
                    badgeText = t("search.abDiffDown", { n: Math.abs(delta) });
                    badgeCls = "bg-rose-50 text-rose-700";
                  } else {
                    badgeText = t("search.abDiffSame");
                    badgeCls = "bg-slate-100 text-slate-600";
                  }
                }
                return (
                  <div
                    key={`${id}-${idx}`}
                    className="flex items-center justify-between gap-2 rounded-lg border border-slate-100 px-2.5 py-1.5 text-xs"
                  >
                    <div className="min-w-0 truncate">
                      <span className="mr-1.5 font-mono text-slate-400">#{idx + 1}</span>
                      <span className="font-medium text-slate-800">{h.title || id}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className="font-mono text-[11px] text-slate-500">
                        {h.score.toFixed(2)}
                      </span>
                      <span className={`rounded-full px-1.5 py-0.5 text-[10px] font-medium ${badgeCls}`}>
                        {badgeText}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </>
      ) : null}
    </div>
  );

  return (
    <div className="space-y-4">
      <form
        onSubmit={handleCompare}
        className="flex flex-wrap items-center gap-2 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs"
      >
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t("search.queryPlaceholder")}
          aria-label={t("search.queryLabel")}
          className="min-w-[240px] flex-1 rounded-xl border border-slate-300 px-3 py-2 text-sm"
        />
        <button
          type="submit"
          disabled={running || !query.trim()}
          className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
        >
          {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
          <span>{running ? t("search.abRunning") : t("search.abRunButton")}</span>
        </button>
      </form>

      <div className="grid gap-4 lg:grid-cols-2">
        {renderVariantForm(t("search.abPaneA"), "a", variantA, setVariantA)}
        {renderVariantForm(t("search.abPaneB"), "b", variantB, setVariantB)}
      </div>

      {(resultA || resultB) && (
        <div className="grid gap-4 lg:grid-cols-2">
          {renderResultPane(t("search.abPaneA"), resultA, rankMapB)}
          {renderResultPane(t("search.abPaneB"), resultB, rankMapA)}
        </div>
      )}
    </div>
  );
}
