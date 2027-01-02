import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  History,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Shield,
  Trash2,
} from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n } from "../../i18n";
import {
  ApiError,
  fetchAdminModels,
  fetchAdminRevisionDetail,
  fetchAdminRevisions,
  fetchAdminTenantPolicy,
  fetchAdminTenants,
  fetchOpsConfig,
  fetchPromptProfiles,
  rollbackAdminRevision,
  triggerControlPlaneSync,
  upsertAdminTenantPolicy,
} from "../../lib/api";
import { computeJsonDiff, type JsonDiffRow } from "../../lib/workbench";
import type {
  BudgetExceededAction,
  ControlPlaneRevision,
  EffectiveConfigProjection,
  ModelRouteTarget,
  ModelsOverviewResponse,
  PromptProfileRecord,
  RevisionDetailRecord,
  TenantPolicyRecord,
  TenantRecord,
} from "../../lib/types";
import { useAuth } from "../auth/AuthContext";

const DEFAULT_REVISIONS_PAGE_SIZE = 5;
const REVISIONS_PAGE_SIZE_OPTIONS = [5, 10, 20, 50];
const MAX_REVISIONS_FETCH = 100;
const MAX_FALLBACK_MODELS = 4;

function optNum(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const n = Number.parseInt(trimmed, 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function parseOptionalPositiveInt(raw: string): { valid: boolean; value: number | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, value: null };
  if (!/^\d+$/.test(trimmed)) return { valid: false, value: null };
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(n) || n <= 0) return { valid: false, value: null };
  return { valid: true, value: n };
}

export function parseOptionalUsdToMicros(raw: string): { valid: boolean; value: number | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, value: null };
  const match = /^(\d+)(?:\.(\d{1,6}))?$/.exec(trimmed);
  if (!match) return { valid: false, value: null };
  const whole = Number(match[1]);
  const frac = Number((match[2] ?? "").padEnd(6, "0"));
  if (!Number.isSafeInteger(whole) || !Number.isSafeInteger(frac)) {
    return { valid: false, value: null };
  }
  if (whole > Math.floor((Number.MAX_SAFE_INTEGER - frac) / 1_000_000)) {
    return { valid: false, value: null };
  }
  const micros = whole * 1_000_000 + frac;
  if (!Number.isSafeInteger(micros) || micros <= 0) {
    return { valid: false, value: null };
  }
  return { valid: true, value: micros };
}

function formatMicrosAsUsdInput(micros: number | null | undefined): string {
  if (micros == null || !Number.isSafeInteger(micros) || micros <= 0) return "";
  const whole = Math.floor(micros / 1_000_000);
  const rem = micros % 1_000_000;
  if (rem === 0) return String(whole);
  const frac = String(rem).padStart(6, "0").replace(/0+$/, "");
  return `${whole}.${frac}`;
}

export function PoliciesPage() {
  const { t, locale } = useI18n();
  const { identity, hasPermission } = useAuth();
  const canWrite = hasPermission("policy:write");

  const [effectiveCfg, setEffectiveCfg] = useState<EffectiveConfigProjection | null>(null);
  const [models, setModels] = useState<ModelsOverviewResponse | null>(null);
  const [profiles, setProfiles] = useState<PromptProfileRecord[]>([]);
  const [tenants, setTenants] = useState<TenantRecord[]>([]);
  const [selectedTenant, setSelectedTenant] = useState(identity?.tenant_id ?? "tenant-local");
  const [revisions, setRevisions] = useState<ControlPlaneRevision[]>([]);
  const [revPage, setRevPage] = useState(1);
  const [revPageSize, setRevPageSize] = useState(DEFAULT_REVISIONS_PAGE_SIZE);
  const [cpUnavailable, setCpUnavailable] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [diffRevision, setDiffRevision] = useState<RevisionDetailRecord | null>(null);
  const [diffRows, setDiffRows] = useState<JsonDiffRow[]>([]);
  const [diffLoading, setDiffLoading] = useState(false);

  // Form state
  const [policyRev, setPolicyRev] = useState(0);
  const [quotaWindow, setQuotaWindow] = useState("");
  const [quotaMaxReq, setQuotaMaxReq] = useState("");
  const [quotaMaxActive, setQuotaMaxActive] = useState("");
  const [maxIter, setMaxIter] = useState("");
  const [maxTasks, setMaxTasks] = useState("");
  const [maxCandidates, setMaxCandidates] = useState("");
  const [maxLimit, setMaxLimit] = useState("");
  const [defaultAnswer, setDefaultAnswer] = useState(false);
  const [requireGrounding, setRequireGrounding] = useState(true);
  const [maxSensitivity, setMaxSensitivity] = useState<"public" | "internal" | "confidential">(
    "internal",
  );
  const [allowedMetadata, setAllowedMetadata] = useState("source, topic");
  const [chatProvider, setChatProvider] = useState("");
  const [chatModel, setChatModel] = useState("");
  const [fallbackModels, setFallbackModels] = useState<ModelRouteTarget[]>([]);
  const [promptProfile, setPromptProfile] = useState("");
  const [dailyTokenLimit, setDailyTokenLimit] = useState("");
  const [monthlyTokenLimit, setMonthlyTokenLimit] = useState("");
  const [dailyCostLimitUsd, setDailyCostLimitUsd] = useState("");
  const [monthlyCostLimitUsd, setMonthlyCostLimitUsd] = useState("");
  const [budgetWarnPercent, setBudgetWarnPercent] = useState("80");
  const [budgetExceededAction, setBudgetExceededAction] =
    useState<BudgetExceededAction>("degrade_to_retrieval");
  const [rerankerMode, setRerankerMode] = useState<"inherit" | "on" | "off">("inherit");
  const [rerankerTopN, setRerankerTopN] = useState("");
  const [chunkMaxChars, setChunkMaxChars] = useState("");
  const [chunkOverlapChars, setChunkOverlapChars] = useState("");
  const [changeSummary, setChangeSummary] = useState("");
  const [pendingRollback, setPendingRollback] = useState<ControlPlaneRevision | null>(null);

  const hydrateForm = (rec: TenantPolicyRecord | null) => {
    setPolicyRev(rec?.revision ?? 0);
    setQuotaWindow(rec?.quota_window_secs != null ? String(rec.quota_window_secs) : "");
    setQuotaMaxReq(rec?.quota_max_requests != null ? String(rec.quota_max_requests) : "");
    setQuotaMaxActive(rec?.quota_max_active != null ? String(rec.quota_max_active) : "");
    setMaxIter(rec?.max_iterations != null ? String(rec.max_iterations) : "");
    setMaxTasks(rec?.max_tasks != null ? String(rec.max_tasks) : "");
    setMaxCandidates(rec?.max_candidates != null ? String(rec.max_candidates) : "");
    setMaxLimit(rec?.max_limit != null ? String(rec.max_limit) : "");
    setDefaultAnswer(rec?.default_answer_mode ?? false);
    setRequireGrounding(rec?.require_grounding ?? true);
    setMaxSensitivity(rec?.max_sensitivity ?? "internal");
    setAllowedMetadata((rec?.allowed_metadata_fields ?? ["source", "topic"]).join(", "));
    setChatProvider(rec?.chat_provider_id ?? "");
    setChatModel(rec?.chat_model ?? "");
    setFallbackModels(rec?.chat_fallback_models ? [...rec.chat_fallback_models] : []);
    setPromptProfile(rec?.prompt_profile_id ?? "");
    setDailyTokenLimit(rec?.daily_token_limit != null ? String(rec.daily_token_limit) : "");
    setMonthlyTokenLimit(rec?.monthly_token_limit != null ? String(rec.monthly_token_limit) : "");
    setDailyCostLimitUsd(formatMicrosAsUsdInput(rec?.daily_cost_limit_micros));
    setMonthlyCostLimitUsd(formatMicrosAsUsdInput(rec?.monthly_cost_limit_micros));
    setBudgetWarnPercent(String(rec?.budget_warn_percent ?? 80));
    setBudgetExceededAction(rec?.budget_exceeded_action ?? "degrade_to_retrieval");
    setRerankerMode(
      rec?.reranker_enabled === true ? "on" : rec?.reranker_enabled === false ? "off" : "inherit",
    );
    setRerankerTopN(rec?.reranker_top_n != null ? String(rec.reranker_top_n) : "");
    setChunkMaxChars(rec?.chunk_max_chars != null ? String(rec.chunk_max_chars) : "");
    setChunkOverlapChars(rec?.chunk_overlap_chars != null ? String(rec.chunk_overlap_chars) : "");
  };

  const loadTenantDetails = useCallback(async (tid: string) => {
    if (!tid) return;
    setLoading(true);
    try {
      const [pol, revs] = await Promise.all([
        fetchAdminTenantPolicy(tid),
        fetchAdminRevisions({ target_id: tid, limit: MAX_REVISIONS_FETCH }),
      ]);
      hydrateForm(pol);
      setRevisions(revs);
      setCpUnavailable(false);
    } catch (err) {
      if (err instanceof ApiError && err.code === "control_plane_not_configured") {
        setCpUnavailable(true);
        hydrateForm(null);
        setRevisions([]);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  const loadStaticCatalog = useCallback(async () => {
    setLoading(true);
    setBanner(null);
    try {
      const [cfg, mdl] = await Promise.all([
        fetchOpsConfig().catch(() => null),
        fetchAdminModels().catch(() => null),
      ]);
      setEffectiveCfg(cfg);
      setModels(mdl);
      const [tList, pList] = await Promise.all([
        fetchAdminTenants().catch(() => []),
        fetchPromptProfiles().catch(() => []),
      ]);
      setTenants(tList);
      setProfiles(pList);
      setSelectedTenant((prev) => prev || tList[0]?.tenant_id || identity?.tenant_id || "tenant-local");
    } finally {
      setLoading(false);
    }
  }, [identity?.tenant_id]);

  useEffect(() => {
    void loadStaticCatalog();
  }, [loadStaticCatalog]);

  useEffect(() => {
    void loadTenantDetails(selectedTenant);
  }, [loadTenantDetails, selectedTenant]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canWrite || cpUnavailable) return;

    const dailyTok = parseOptionalPositiveInt(dailyTokenLimit);
    const monthlyTok = parseOptionalPositiveInt(monthlyTokenLimit);
    const dailyCost = parseOptionalUsdToMicros(dailyCostLimitUsd);
    const monthlyCost = parseOptionalUsdToMicros(monthlyCostLimitUsd);
    if (!dailyTok.valid || !monthlyTok.valid || !dailyCost.valid || !monthlyCost.valid) {
      setBanner({ kind: "err", text: t("policies.validationPositiveBudget") });
      return;
    }
    const warnVal = Number.parseInt(budgetWarnPercent.trim(), 10);
    if (!/^\d+$/.test(budgetWarnPercent.trim()) || !Number.isFinite(warnVal) || warnVal < 1 || warnVal > 99) {
      setBanner({ kind: "err", text: t("policies.validationWarnPercent") });
      return;
    }

    const seenFallbacks = new Set<string>();
    const cleanedFallbacks: ModelRouteTarget[] = [];
    for (const entry of fallbackModels) {
      const pid = entry.provider_id.trim();
      const mdl = entry.model.trim();
      if (!pid || !mdl) {
        setBanner({ kind: "err", text: t("policies.validationFallbackIncomplete") });
        return;
      }
      const key = `${pid}\0${mdl}`;
      if (seenFallbacks.has(key)) {
        setBanner({ kind: "err", text: t("policies.validationFallbackDuplicate") });
        return;
      }
      seenFallbacks.add(key);
      cleanedFallbacks.push({ provider_id: pid, model: mdl });
    }

    setSaving(true);
    setBanner(null);
    const parsedRerankerTopN = optNum(rerankerTopN);
    const parsedChunkMax = optNum(chunkMaxChars);
    const parsedChunkOverlap = chunkOverlapChars.trim() === "" ? null : Number(chunkOverlapChars);
    if (
      parsedChunkMax != null &&
      parsedChunkOverlap != null &&
      Number.isFinite(parsedChunkOverlap) &&
      parsedChunkOverlap >= parsedChunkMax
    ) {
      setSaving(false);
      setBanner({ kind: "err", text: t("policies.chunkOverlapInvalid") });
      return;
    }
    try {
      const res = await upsertAdminTenantPolicy(selectedTenant, {
        quota_window_secs: optNum(quotaWindow),
        quota_max_requests: optNum(quotaMaxReq),
        quota_max_active: optNum(quotaMaxActive),
        max_iterations: optNum(maxIter),
        max_tasks: optNum(maxTasks),
        max_candidates: optNum(maxCandidates),
        max_limit: optNum(maxLimit),
        default_answer_mode: defaultAnswer,
        require_grounding: requireGrounding,
        max_sensitivity: maxSensitivity,
        allowed_metadata_fields: allowedMetadata
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        chat_provider_id: chatProvider || null,
        chat_model: chatModel || null,
        chat_fallback_models: cleanedFallbacks,
        prompt_profile_id: promptProfile || null,
        daily_token_limit: dailyTok.value,
        monthly_token_limit: monthlyTok.value,
        daily_cost_limit_micros: dailyCost.value,
        monthly_cost_limit_micros: monthlyCost.value,
        budget_warn_percent: warnVal,
        budget_exceeded_action: budgetExceededAction,
        reranker_enabled: rerankerMode === "inherit" ? null : rerankerMode === "on",
        reranker_top_n: parsedRerankerTopN,
        chunk_max_chars: parsedChunkMax,
        chunk_overlap_chars:
          parsedChunkOverlap != null && Number.isFinite(parsedChunkOverlap)
            ? Math.trunc(parsedChunkOverlap)
            : null,
        expected_revision: policyRev,
        change_summary: changeSummary.trim() || `update policy for ${selectedTenant}`,
      });
      setChangeSummary("");
      setBanner({ kind: "ok", text: t("cp.saveSuccess", { rev: res.global_revision }) });
      await loadTenantDetails(selectedTenant);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({
        kind: "err",
        text:
          err instanceof ApiError && (err.status === 409 || err.code === "revision_conflict")
            ? t("cp.errorConflict")
            : t("cp.errorGeneric", { code }),
      });
    } finally {
      setSaving(false);
    }
  };

  const handleRollback = async (rev: ControlPlaneRevision) => {
    setSaving(true);
    setBanner(null);
    try {
      const res = await rollbackAdminRevision(rev.revision);
      setPendingRollback(null);
      setBanner({ kind: "ok", text: t("cp.saveSuccess", { rev: res.revision.revision }) });
      await loadTenantDetails(selectedTenant);
    } catch (err) {
      setPendingRollback(null);
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      setSaving(false);
    }
  };

  const ceilings = effectiveCfg?.global_hard_ceilings;
  const activeProviderObj = models?.chat_providers.find((p) => p.provider_id === chatProvider);
  const providersList = models?.chat_providers ?? [];

  const handleAddFallback = () => {
    if (fallbackModels.length >= MAX_FALLBACK_MODELS) return;
    const firstProvider = providersList[0];
    const defaultProviderId = firstProvider?.provider_id ?? "";
    const defaultModel = firstProvider?.allowed_models[0] ?? firstProvider?.default_model ?? "";
    setFallbackModels((prev) => [
      ...prev,
      { provider_id: defaultProviderId, model: defaultModel },
    ]);
  };

  const handleMoveFallback = (idx: number, delta: -1 | 1) => {
    const target = idx + delta;
    if (target < 0 || target >= fallbackModels.length) return;
    setFallbackModels((prev) => {
      const next = [...prev];
      const [item] = next.splice(idx, 1);
      next.splice(target, 0, item);
      return next;
    });
  };

  const handleRemoveFallback = (idx: number) => {
    setFallbackModels((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleUpdateFallback = (idx: number, next: ModelRouteTarget) => {
    setFallbackModels((prev) => prev.map((item, i) => (i === idx ? next : item)));
  };
  const tenantOptions = Array.from(
    new Set([
      selectedTenant,
      ...(identity?.available_tenants ?? []),
      ...tenants.map((x) => x.tenant_id),
      ...(effectiveCfg?.organization_mappings.map((m) => m.tenant_id) ?? []),
    ]),
  ).filter(Boolean);

  const totalRevPages = Math.max(1, Math.ceil(revisions.length / revPageSize));
  const safeRevPage = Math.min(revPage, totalRevPages);
  const pagedRevisions = useMemo(
    () => revisions.slice((safeRevPage - 1) * revPageSize, safeRevPage * revPageSize),
    [revPageSize, revisions, safeRevPage],
  );

  const handleOpenDiff = async (rev: ControlPlaneRevision) => {
    setDiffLoading(true);
    setBanner(null);
    try {
      const latestSameTarget = revisions.find(
        (item) => item.kind === rev.kind && item.target_id === rev.target_id,
      );
      const latestRevNum = latestSameTarget?.revision;
      const [targetDetail, latestDetail] = await Promise.all([
        fetchAdminRevisionDetail(rev.revision),
        latestRevNum && latestRevNum !== rev.revision
          ? fetchAdminRevisionDetail(latestRevNum)
          : Promise.resolve(null),
      ]);
      const rows = computeJsonDiff(
        targetDetail.payload_json,
        latestDetail ? latestDetail.payload_json : targetDetail.payload_json,
      );
      setDiffRevision(targetDetail);
      setDiffRows(rows);
    } catch (err) {
      const msg = err instanceof ApiError ? `${err.code} (${err.status})` : String(err);
      setBanner({ kind: "err", text: msg });
    } finally {
      setDiffLoading(false);
    }
  };

  const handleSyncNow = async () => {
    setSyncing(true);
    setBanner(null);
    try {
      const res = await triggerControlPlaneSync();
      if (res.enabled === false || res.synced === false) {
        setBanner({ kind: "err", text: t("policies.syncUnavailable") });
        return;
      }
      const rev = res.revision ?? res.global_revision ?? policyRev;
      setBanner({ kind: "ok", text: t("policies.syncSuccess", { rev }) });
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 503)) {
        setBanner({ kind: "err", text: t("policies.syncUnavailable") });
      } else {
        const msg = err instanceof ApiError ? `${err.code} (${err.status})` : String(err);
        setBanner({ kind: "err", text: msg });
      }
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("policies.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("policies.subtitle")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {canWrite && !cpUnavailable && (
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
            onClick={() => {
              void loadStaticCatalog();
              void loadTenantDetails(selectedTenant);
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>{t("ops.refresh")}</span>
          </button>
        </div>
      </div>

      {cpUnavailable && (
        <div className="flex items-start gap-2.5 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
          <span>{t("cp.notConfiguredBanner")}</span>
        </div>
      )}

      {banner && (
        <div
          role={banner.kind === "err" ? "alert" : "status"}
          className={`flex items-center gap-2 rounded-2xl border px-4 py-3 text-xs font-medium ${
            banner.kind === "ok"
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-rose-200 bg-rose-50 text-rose-800"
          }`}
        >
          {banner.kind === "ok" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0" />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      {ceilings && (
        <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-700">
            <Shield className="h-4 w-4 text-indigo-600" />
            <span>{t("policies.ceilingsTitle")}</span>
          </div>
          <div className="mt-3 flex flex-wrap gap-2 font-mono text-[11px] text-slate-700">
            <span className="rounded-md bg-slate-100 px-2.5 py-1">
              quota: {ceilings.quota_max_requests} req / {ceilings.quota_window_secs}s · active ≤{" "}
              {ceilings.quota_max_active}
            </span>
            <span className="rounded-md bg-slate-100 px-2.5 py-1">
              iterations ≤ {ceilings.max_iterations} · tasks ≤ {ceilings.max_tasks} · candidates ≤{" "}
              {ceilings.max_candidates} · limit ≤ {ceilings.max_limit}
            </span>
            <span className="rounded-md bg-emerald-50 px-2.5 py-1 text-emerald-800">
              require_grounding={String(ceilings.require_grounding)}
            </span>
          </div>
        </section>
      )}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="space-y-5 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-4">
            <label className="text-xs font-medium text-slate-700">
              {t("policies.selectTenant")}
              <select
                value={selectedTenant}
                onChange={(e) => {
                  setSelectedTenant(e.target.value);
                  setRevPage(1);
                }}
                className="ml-2 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
              >
                {tenantOptions.map((tid) => (
                  <option key={tid} value={tid}>
                    {tid}
                  </option>
                ))}
              </select>
            </label>
            <span className="font-mono text-xs text-slate-400">rev={policyRev}</span>
          </div>

          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              {t("policies.quotaSection")}
            </h2>
            <div className="mt-2.5 grid gap-3 sm:grid-cols-3">
              <label className="text-xs text-slate-700">
                window_secs
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={quotaWindow}
                  onChange={(e) => setQuotaWindow(e.target.value)}
                  placeholder={String(ceilings?.quota_window_secs ?? 60)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                max_requests
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={quotaMaxReq}
                  onChange={(e) => setQuotaMaxReq(e.target.value)}
                  placeholder={String(ceilings?.quota_max_requests ?? 600)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                max_active
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={quotaMaxActive}
                  onChange={(e) => setQuotaMaxActive(e.target.value)}
                  placeholder={String(ceilings?.quota_max_active ?? 32)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
            </div>
          </div>

          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              {t("policies.budgetSection")}
            </h2>
            <div className="mt-2.5 grid gap-3 sm:grid-cols-4">
              <label className="text-xs text-slate-700">
                max_iterations
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={maxIter}
                  onChange={(e) => setMaxIter(e.target.value)}
                  placeholder={String(ceilings?.max_iterations ?? 3)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                max_tasks
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={maxTasks}
                  onChange={(e) => setMaxTasks(e.target.value)}
                  placeholder={String(ceilings?.max_tasks ?? 16)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                max_candidates
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={maxCandidates}
                  onChange={(e) => setMaxCandidates(e.target.value)}
                  placeholder={String(ceilings?.max_candidates ?? 100)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                max_limit
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={maxLimit}
                  onChange={(e) => setMaxLimit(e.target.value)}
                  placeholder={String(ceilings?.max_limit ?? 100)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
            </div>
          </div>

          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              {t("policies.governanceSection")}
            </h2>
            <div className="mt-2.5 grid gap-3 sm:grid-cols-2">
              <label className="text-xs text-slate-700">
                {t("policies.maxSensitivity")}
                <select
                  disabled={!canWrite || cpUnavailable}
                  value={maxSensitivity}
                  onChange={(e) =>
                    setMaxSensitivity(e.target.value as "public" | "internal" | "confidential")
                  }
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                >
                  <option value="public">{t("sensitivity.public")}</option>
                  <option value="internal">{t("sensitivity.internal")}</option>
                  <option value="confidential">{t("sensitivity.confidential")}</option>
                </select>
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.allowedMetadata")}
                <input
                  type="text"
                  disabled={!canWrite || cpUnavailable}
                  value={allowedMetadata}
                  onChange={(e) => setAllowedMetadata(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.chatProvider")}
                <select
                  disabled={!canWrite || cpUnavailable}
                  value={chatProvider}
                  onChange={(e) => {
                    setChatProvider(e.target.value);
                    setChatModel("");
                  }}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                >
                  <option value="">{t("policies.inheritDefault")}</option>
                  {(models?.chat_providers ?? []).map((p) => (
                    <option key={p.provider_id} value={p.provider_id}>
                      {p.display_name} ({p.provider_id})
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.chatModel")}
                <select
                  disabled={!canWrite || cpUnavailable || !activeProviderObj}
                  value={chatModel}
                  onChange={(e) => setChatModel(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                >
                  <option value="">{t("policies.inheritDefault")}</option>
                  {(activeProviderObj?.allowed_models ?? []).map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </label>
              <label className="text-xs text-slate-700 sm:col-span-2">
                {t("policies.promptProfile")}
                <select
                  disabled={!canWrite || cpUnavailable}
                  value={promptProfile}
                  onChange={(e) => setPromptProfile(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                >
                  <option value="">{t("policies.inheritDefault")}</option>
                  {profiles.map((p) => (
                    <option key={p.profile_id} value={p.profile_id}>
                      {p.name} ({p.profile_id})
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <div className="mt-3 flex flex-wrap gap-5 text-xs text-slate-700">
              <label className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  disabled={!canWrite || cpUnavailable}
                  checked={defaultAnswer}
                  onChange={(e) => setDefaultAnswer(e.target.checked)}
                />
                <span>{t("policies.defaultAnswerMode")}</span>
              </label>
              <label className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  disabled={!canWrite || cpUnavailable || ceilings?.require_grounding}
                  checked={ceilings?.require_grounding ? true : requireGrounding}
                  onChange={(e) => setRequireGrounding(e.target.checked)}
                />
                <span>{t("policies.requireGrounding")}</span>
              </label>
            </div>
          </div>

          {/* Ordered Fallback Chain */}
          <div className="border-t border-slate-100 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                  {t("policies.fallbackSection")}
                </h2>
                <p className="mt-0.5 text-[11px] text-slate-400">{t("policies.fallbackHint")}</p>
              </div>
              {canWrite && !cpUnavailable && (
                <button
                  type="button"
                  disabled={fallbackModels.length >= MAX_FALLBACK_MODELS || providersList.length === 0}
                  onClick={handleAddFallback}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t("policies.fallbackAdd")}</span>
                </button>
              )}
            </div>
            {fallbackModels.length === 0 ? (
              <p className="mt-2.5 text-xs text-slate-400">{t("policies.fallbackEmpty")}</p>
            ) : (
              <ul className="mt-3 space-y-2">
                {fallbackModels.map((entry, idx) => {
                  const prov = providersList.find((p) => p.provider_id === entry.provider_id);
                  const allowedModels = prov?.allowed_models ?? [];
                  return (
                    <li
                      key={idx}
                      className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-200 bg-slate-50 p-2.5"
                    >
                      <span className="w-6 text-center font-mono text-xs font-semibold text-slate-500">
                        #{idx + 1}
                      </span>
                      <select
                        aria-label={t("policies.fallbackProvider")}
                        disabled={!canWrite || cpUnavailable}
                        value={entry.provider_id}
                        onChange={(e) => {
                          const nextPid = e.target.value;
                          const nextProv = providersList.find((p) => p.provider_id === nextPid);
                          const nextModel =
                            nextProv?.allowed_models[0] ?? nextProv?.default_model ?? "";
                          handleUpdateFallback(idx, { provider_id: nextPid, model: nextModel });
                        }}
                        className="min-w-[140px] flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                      >
                        {providersList.map((p) => (
                          <option key={p.provider_id} value={p.provider_id}>
                            {p.display_name} ({p.provider_id})
                          </option>
                        ))}
                      </select>
                      <select
                        aria-label={t("policies.fallbackModel")}
                        disabled={!canWrite || cpUnavailable || !prov}
                        value={entry.model}
                        onChange={(e) =>
                          handleUpdateFallback(idx, {
                            provider_id: entry.provider_id,
                            model: e.target.value,
                          })
                        }
                        className="min-w-[140px] flex-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                      >
                        {allowedModels.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                      </select>
                      {canWrite && !cpUnavailable && (
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            aria-label={t("policies.fallbackMoveUp")}
                            disabled={idx === 0}
                            onClick={() => handleMoveFallback(idx, -1)}
                            className="rounded-lg border border-slate-200 bg-white p-1.5 text-slate-600 hover:bg-slate-100 disabled:opacity-40"
                          >
                            <ArrowUp className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            aria-label={t("policies.fallbackMoveDown")}
                            disabled={idx === fallbackModels.length - 1}
                            onClick={() => handleMoveFallback(idx, 1)}
                            className="rounded-lg border border-slate-200 bg-white p-1.5 text-slate-600 hover:bg-slate-100 disabled:opacity-40"
                          >
                            <ArrowDown className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            aria-label={t("policies.fallbackRemove")}
                            onClick={() => handleRemoveFallback(idx)}
                            className="rounded-lg border border-rose-200 bg-white p-1.5 text-rose-600 hover:bg-rose-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {/* Token & Cost Budget Controls */}
          <div className="border-t border-slate-100 pt-4">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              {t("policies.tokenBudgetSection")}
            </h2>
            <div className="mt-2.5 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <label className="text-xs text-slate-700">
                {t("policies.dailyTokenLimit")}
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={dailyTokenLimit}
                  onChange={(e) => setDailyTokenLimit(e.target.value)}
                  placeholder="50000"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.monthlyTokenLimit")}
                <input
                  type="number"
                  min={1}
                  disabled={!canWrite || cpUnavailable}
                  value={monthlyTokenLimit}
                  onChange={(e) => setMonthlyTokenLimit(e.target.value)}
                  placeholder="1000000"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.dailyCostLimitUsd")}
                <input
                  type="number"
                  min="0"
                  step="any"
                  disabled={!canWrite || cpUnavailable}
                  value={dailyCostLimitUsd}
                  onChange={(e) => setDailyCostLimitUsd(e.target.value)}
                  placeholder="5.00"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.monthlyCostLimitUsd")}
                <input
                  type="number"
                  min="0"
                  step="any"
                  disabled={!canWrite || cpUnavailable}
                  value={monthlyCostLimitUsd}
                  onChange={(e) => setMonthlyCostLimitUsd(e.target.value)}
                  placeholder="100.00"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.budgetWarnPercent")}
                <input
                  type="number"
                  step="1"
                  disabled={!canWrite || cpUnavailable}
                  value={budgetWarnPercent}
                  onChange={(e) => setBudgetWarnPercent(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.budgetExceededAction")}
                <select
                  disabled={!canWrite || cpUnavailable}
                  value={budgetExceededAction}
                  onChange={(e) =>
                    setBudgetExceededAction(e.target.value as BudgetExceededAction)
                  }
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                >
                  <option value="degrade_to_retrieval">{t("policies.budgetActionDegrade")}</option>
                  <option value="reject_429">{t("policies.budgetActionReject")}</option>
                </select>
              </label>
            </div>
          </div>

          <div className="border-t border-slate-100 pt-4">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              {t("policies.rerankerSection")}
            </h2>
            <div className="mt-2.5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <label className="text-xs text-slate-700">
                {t("policies.rerankerModeLabel")}
                <select
                  disabled={!canWrite || cpUnavailable}
                  value={rerankerMode}
                  onChange={(e) => setRerankerMode(e.target.value as "inherit" | "on" | "off")}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                >
                  <option value="inherit">{t("policies.rerankerInherit")}</option>
                  <option value="on">{t("policies.rerankerForceOn")}</option>
                  <option value="off">{t("policies.rerankerForceOff")}</option>
                </select>
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.rerankerTopN")}
                <input
                  type="number"
                  min={1}
                  max={100}
                  disabled={!canWrite || cpUnavailable}
                  value={rerankerTopN}
                  onChange={(e) => setRerankerTopN(e.target.value)}
                  placeholder="10"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.chunkMaxChars")}
                <input
                  type="number"
                  min={100}
                  max={4000}
                  disabled={!canWrite || cpUnavailable}
                  value={chunkMaxChars}
                  onChange={(e) => setChunkMaxChars(e.target.value)}
                  placeholder="1000"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs text-slate-700">
                {t("policies.chunkOverlapChars")}
                <input
                  type="number"
                  min={0}
                  max={1000}
                  disabled={!canWrite || cpUnavailable}
                  value={chunkOverlapChars}
                  onChange={(e) => setChunkOverlapChars(e.target.value)}
                  placeholder="150"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
            </div>
          </div>

          {canWrite && !cpUnavailable && (
            <div className="flex flex-wrap items-end gap-3 border-t border-slate-100 pt-4">
              <label className="min-w-[220px] flex-1 text-xs font-medium text-slate-700">
                {t("policies.changeSummary")}
                <input
                  type="text"
                  value={changeSummary}
                  onChange={(e) => setChangeSummary(e.target.value)}
                  placeholder={t("policies.changeSummaryPlaceholder")}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                />
              </label>
              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("policies.savePolicy")}</span>
              </button>
            </div>
          )}
        </form>

        {/* Revision History & Rollback */}
        <aside className="flex flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
          <div className="p-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
            <History className="h-4 w-4 text-slate-500" />
            <span>{t("policies.revisionsTitle")}</span>
          </div>
          {revisions.length === 0 ? (
            <p className="mt-3 text-xs text-slate-400">{t("policies.revisionsEmpty")}</p>
          ) : (
            <ul className="mt-3 space-y-2.5">
              {pagedRevisions.map((rev) => (
                <li
                  key={rev.revision}
                  className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-indigo-700">
                      r{rev.revision} · {rev.kind}
                    </span>
                    <span className="text-[11px] text-slate-400">
                      {new Date(rev.created_at).toLocaleString(locale)}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-700">{rev.change_summary}</p>
                  <div className="mt-1 font-mono text-[10px] text-slate-400">
                    audit={rev.audit_event_id}
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={diffLoading}
                      onClick={() => void handleOpenDiff(rev)}
                      className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-white px-2.5 py-1 text-[11px] font-medium text-indigo-700 hover:bg-indigo-50 disabled:opacity-60"
                    >
                      <span>{t("policies.viewDiff")}</span>
                    </button>
                    {canWrite && !cpUnavailable && (
                      <button
                        type="button"
                        onClick={() => setPendingRollback(rev)}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                      >
                        <RotateCcw className="h-3 w-3" />
                        <span>{t("policies.rollbackButton")}</span>
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
          </div>
          <Pagination
            compact
            page={safeRevPage}
            pageSize={revPageSize}
            total={revisions.length}
            pageSizeOptions={REVISIONS_PAGE_SIZE_OPTIONS}
            loading={loading}
            onPageChange={setRevPage}
            onPageSizeChange={(nextSize) => {
              setRevPageSize(nextSize);
              setRevPage(1);
            }}
          />
        </aside>
      </div>

      {pendingRollback && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-xl">
            <p className="text-sm font-medium text-slate-900">
              {t("policies.confirmRollback", {
                rev: pendingRollback.revision,
                kind: pendingRollback.kind,
                target: pendingRollback.target_id,
              })}
            </p>
            <pre className="mt-3 max-h-48 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
              {JSON.stringify(pendingRollback.payload_json, null, 2)}
            </pre>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingRollback(null)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleRollback(pendingRollback)}
                className="rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                {t("policies.rollbackButton")}
              </button>
            </div>
          </div>
        </div>
      )}

      {diffRevision && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="max-h-[80vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-xl">
            <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
              <h2 className="text-sm font-semibold text-slate-900">
                {t("policies.diffDrawerTitle", { rev: diffRevision.revision })}
              </h2>
              <button
                type="button"
                onClick={() => setDiffRevision(null)}
                className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50"
              >
                {t("kb.cancel")}
              </button>
            </div>
            {diffRevision.change_summary && (
              <p className="mt-2 text-xs text-slate-600">{diffRevision.change_summary}</p>
            )}
            {diffRows.length === 0 ? (
              <p className="mt-4 text-xs text-slate-500">{t("policies.diffNoChanges")}</p>
            ) : (
              <div className="mt-4 overflow-x-auto rounded-xl border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50">
                    <tr>
                      <th className="px-3 py-2 font-semibold text-slate-700">
                        {t("policies.diffPath")}
                      </th>
                      <th className="px-3 py-2 font-semibold text-slate-700">
                        {t("policies.diffBefore")}
                      </th>
                      <th className="px-3 py-2 font-semibold text-slate-700">
                        {t("policies.diffAfter")}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 bg-white font-mono">
                    {diffRows.map((row) => (
                      <tr key={row.path}>
                        <td className="px-3 py-2 text-slate-800">{row.path}</td>
                        <td className="px-3 py-2 text-rose-700">{row.before ?? "—"}</td>
                        <td className="px-3 py-2 text-emerald-700">{row.after ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
