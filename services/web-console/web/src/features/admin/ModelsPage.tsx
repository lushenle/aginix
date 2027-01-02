import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  DollarSign,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  Save,
  Sparkles,
  Trash2,
  XCircle,
} from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n } from "../../i18n";
import {
  ApiError,
  cancelEmbeddingJob,
  createEmbeddingJob,
  deleteDynamicModelProvider,
  deletePromptProfile,
  fetchAdminModels,
  fetchDynamicModelProviders,
  fetchEmbeddingJobs,
  fetchModelPricing,
  fetchPromptProfiles,
  probeChatModel,
  probeEmbeddingModel,
  probeReranker,
  upsertDynamicModelProvider,
  upsertModelPricing,
  upsertPromptProfile,
} from "../../lib/api";
import type {
  ChatModelProbeResult,
  DynamicModelProviderRecord,
  EmbeddingJobRecord,
  EmbeddingProbeResult,
  ModelPricingRecord,
  ModelsOverviewResponse,
  PromptProfileRecord,
  RerankerProbeResult,
} from "../../lib/types";
import { useAuth } from "../auth/AuthContext";

type TabKey = "catalog" | "prompts" | "embeddings";
const DEFAULT_PROFILES_PAGE_SIZE = 10;
const PROFILES_PAGE_SIZE_OPTIONS = [10, 20, 50];
const DEFAULT_JOBS_PAGE_SIZE = 10;
const JOBS_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];
const MAX_EMBEDDING_JOBS_FETCH = 100;

export function parseNonNegativeUsdToMicros(raw: string): { valid: boolean; value: number } {
  const trimmed = raw.trim();
  const match = /^(\d+)(?:\.(\d{1,6}))?$/.exec(trimmed);
  if (!match) return { valid: false, value: 0 };
  const whole = Number(match[1]);
  const frac = Number((match[2] ?? "").padEnd(6, "0"));
  if (!Number.isSafeInteger(whole) || !Number.isSafeInteger(frac)) {
    return { valid: false, value: 0 };
  }
  if (whole > Math.floor((Number.MAX_SAFE_INTEGER - frac) / 1_000_000)) {
    return { valid: false, value: 0 };
  }
  const micros = whole * 1_000_000 + frac;
  if (!Number.isSafeInteger(micros) || micros < 0) {
    return { valid: false, value: 0 };
  }
  return { valid: true, value: micros };
}

export function formatMicrosPerMillion(micros: number): string {
  if (!Number.isSafeInteger(micros) || micros < 0) {
    return "0.00";
  }
  const whole = Math.floor(micros / 1_000_000);
  const rem = micros % 1_000_000;
  if (rem === 0) {
    return `${whole}.00`;
  }
  const frac = String(rem).padStart(6, "0").replace(/0+$/, "");
  const padded = frac.length < 2 ? frac.padEnd(2, "0") : frac;
  return `${whole}.${padded}`;
}

function formatMicrosAsPricingInput(micros: number): string {
  if (!Number.isSafeInteger(micros) || micros <= 0) return "0";
  const whole = Math.floor(micros / 1_000_000);
  const rem = micros % 1_000_000;
  if (rem === 0) return String(whole);
  const frac = String(rem).padStart(6, "0").replace(/0+$/, "");
  return `${whole}.${frac}`;
}

export function ModelsPage() {
  const { t, locale } = useI18n();
  const { identity, hasPermission } = useAuth();
  const canProbe = hasPermission("model:write") || hasPermission("policy:write");
  const canWritePrompts = hasPermission("policy:write") || hasPermission("model:write");
  const canWritePricing = hasPermission("policy:write") || hasPermission("model:write");
  const canRunEmbeddingJobs = hasPermission("model:write") || hasPermission("documents:write");
  const seqRef = useRef(0);

  const [activeTab, setActiveTab] = useState<TabKey>("catalog");
  const [overview, setOverview] = useState<ModelsOverviewResponse | null>(null);
  const [profiles, setProfiles] = useState<PromptProfileRecord[]>([]);
  const [jobs, setJobs] = useState<EmbeddingJobRecord[]>([]);
  const [pricingList, setPricingList] = useState<ModelPricingRecord[]>([]);
  const [dynamicProviders, setDynamicProviders] = useState<DynamicModelProviderRecord[]>([]);
  const [dynEncryptionConfigured, setDynEncryptionConfigured] = useState(true);
  const [dynModalOpen, setDynModalOpen] = useState(false);
  const [dynEditing, setDynEditing] = useState<DynamicModelProviderRecord | null>(null);
  const [dynProviderId, setDynProviderId] = useState("");
  const [dynDisplayName, setDynDisplayName] = useState("");
  const [dynEndpoint, setDynEndpoint] = useState("");
  const [dynAllowedHosts, setDynAllowedHosts] = useState("");
  const [dynDefaultModel, setDynDefaultModel] = useState("");
  const [dynAllowedModels, setDynAllowedModels] = useState("");
  const [dynTimeoutSecs, setDynTimeoutSecs] = useState("30");
  const [dynApiKey, setDynApiKey] = useState("");
  const [dynEnabled, setDynEnabled] = useState(true);
  const [savingDynProvider, setSavingDynProvider] = useState(false);
  const [pendingDeleteDynProvider, setPendingDeleteDynProvider] =
    useState<DynamicModelProviderRecord | null>(null);
  const [profilePage, setProfilePage] = useState(1);
  const [profilePageSize, setProfilePageSize] = useState(DEFAULT_PROFILES_PAGE_SIZE);
  const [jobPage, setJobPage] = useState(1);
  const [jobPageSize, setJobPageSize] = useState(DEFAULT_JOBS_PAGE_SIZE);
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // Probe results
  const [probingProvider, setProbingProvider] = useState<string | null>(null);
  const [chatProbes, setChatProbes] = useState<Record<string, ChatModelProbeResult>>({});
  const [probingEmb, setProbingEmb] = useState(false);
  const [embProbe, setEmbProbe] = useState<EmbeddingProbeResult | null>(null);
  const [probingReranker, setProbingReranker] = useState(false);
  const [rerankerProbe, setRerankerProbe] = useState<RerankerProbeResult | null>(null);

  // Prompt Profile editor state
  const [editingProfileId, setEditingProfileId] = useState("");
  const [profileName, setProfileName] = useState("");
  const [systemPrompt, setSystemPrompt] = useState("");
  const [temperature, setTemperature] = useState("0.1");
  const [maxContextChars, setMaxContextChars] = useState("12000");
  const [minCitations, setMinCitations] = useState("1");
  const [profileRev, setProfileRev] = useState<number | undefined>(undefined);
  const [savingProfile, setSavingProfile] = useState(false);

  // Embedding Job form state
  const [jobTenant, setJobTenant] = useState(identity?.tenant_id ?? "tenant-local");
  const [jobScope, setJobScope] = useState("");
  const [jobMode, setJobMode] = useState<"missing_only" | "reindex_all">("missing_only");
  const [startingJob, setStartingJob] = useState(false);

  // Model Pricing editor state
  const [pricingProvider, setPricingProvider] = useState("");
  const [pricingModel, setPricingModel] = useState("");
  const [pricingInputUsd, setPricingInputUsd] = useState("0");
  const [pricingOutputUsd, setPricingOutputUsd] = useState("0");
  const [savingPricing, setSavingPricing] = useState(false);

  const loadAll = useCallback(async () => {
    const seq = ++seqRef.current;
    setLoading(true);
    try {
      const ov = await fetchAdminModels();
      if (seqRef.current !== seq) return;
      setOverview(ov);
      const firstProvider = ov.chat_providers[0];
      if (firstProvider) {
        setPricingProvider((prev) => prev || firstProvider.provider_id);
        setPricingModel((prev) => prev || firstProvider.default_model || firstProvider.allowed_models[0] || "");
      }
      if (ov.control_plane_enabled) {
        const [pRes, jRes, mpRes, dpRes] = await Promise.allSettled([
          fetchPromptProfiles(),
          fetchEmbeddingJobs(undefined, MAX_EMBEDDING_JOBS_FETCH),
          fetchModelPricing(),
          fetchDynamicModelProviders(),
        ]);
        if (seqRef.current !== seq) return;
        if (pRes.status === "fulfilled") {
          setProfiles(pRes.value);
        }
        if (jRes.status === "fulfilled") {
          setJobs(jRes.value);
        }
        if (mpRes.status === "fulfilled") {
          setPricingList(mpRes.value);
        } else {
          const err = mpRes.reason;
          if (!(err instanceof ApiError && err.code === "control_plane_not_configured")) {
            const code = err instanceof ApiError ? err.code : "network_error";
            setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
          }
        }
        if (dpRes.status === "fulfilled") {
          setDynEncryptionConfigured(dpRes.value.encryption_configured);
          setDynamicProviders(dpRes.value.items);
        }
      }
    } catch (err) {
      if (seqRef.current !== seq) return;
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      if (seqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [t]);

  useEffect(() => {
    void loadAll();
    return () => {
      seqRef.current += 1;
    };
  }, [loadAll]);

  // Poll active embedding jobs every 3s while on the embeddings tab
  useEffect(() => {
    if (activeTab !== "embeddings") return;
    const hasActive = jobs.some((j) => j.status === "queued" || j.status === "running");
    if (!hasActive) return;
    const timer = window.setInterval(() => {
      void fetchEmbeddingJobs(undefined, MAX_EMBEDDING_JOBS_FETCH)
        .then(setJobs)
        .catch(() => {});
    }, 3000);
    return () => window.clearInterval(timer);
  }, [activeTab, jobs]);

  const handleProbeChat = async (providerId: string, model?: string) => {
    setProbingProvider(providerId);
    try {
      const res = await probeChatModel(providerId, model);
      setChatProbes((prev) => ({ ...prev, [providerId]: res }));
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setChatProbes((prev) => ({
        ...prev,
        [providerId]: {
          provider_id: providerId,
          model: model ?? "",
          ok: false,
          latency_ms: 0,
          error_code: code,
        },
      }));
    } finally {
      setProbingProvider(null);
    }
  };

  const handleProbeEmbedding = async () => {
    setProbingEmb(true);
    try {
      const res = await probeEmbeddingModel();
      setEmbProbe(res);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setEmbProbe({ configured: false, enabled: false, ok: false, latency_ms: 0, error_code: code });
    } finally {
      setProbingEmb(false);
    }
  };

  const handleProbeReranker = async () => {
    setProbingReranker(true);
    try {
      const res = await probeReranker();
      setRerankerProbe(res);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setRerankerProbe({ configured: false, reachable: false, latency_ms: 0, status_code: code });
    } finally {
      setProbingReranker(false);
    }
  };

  const selectProfileForEdit = (p: PromptProfileRecord) => {
    setEditingProfileId(p.profile_id);
    setProfileName(p.name);
    setSystemPrompt(p.system_prompt);
    setTemperature(String(p.temperature));
    setMaxContextChars(String(p.max_context_chars));
    setMinCitations(String(p.min_citations));
    setProfileRev(p.revision);
  };

  const resetProfileForm = () => {
    setEditingProfileId("");
    setProfileName("");
    setSystemPrompt("");
    setTemperature("0.1");
    setMaxContextChars("12000");
    setMinCitations("1");
    setProfileRev(0);
  };

  const handleSaveProfile = async (e: FormEvent) => {
    e.preventDefault();
    if (!canWritePrompts || !editingProfileId.trim()) return;
    setSavingProfile(true);
    setBanner(null);
    try {
      const res = await upsertPromptProfile(editingProfileId.trim(), {
        name: profileName.trim() || editingProfileId.trim(),
        system_prompt: systemPrompt.trim(),
        temperature: Number.parseFloat(temperature) || 0.1,
        max_context_chars: Number.parseInt(maxContextChars, 10) || 12000,
        min_citations: Number.parseInt(minCitations, 10) || 1,
        expected_revision: profileRev,
      });
      setBanner({ kind: "ok", text: t("cp.saveSuccess", { rev: res.global_revision }) });
      await loadAll();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleDeleteProfile = async (profileId: string) => {
    setBanner(null);
    try {
      await deletePromptProfile(profileId);
      await loadAll();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    }
  };

  const handleStartJob = async (e: FormEvent) => {
    e.preventDefault();
    if (!canRunEmbeddingJobs) return;
    setStartingJob(true);
    setBanner(null);
    try {
      const res = await createEmbeddingJob({
        tenant_id: jobTenant.trim() || undefined,
        data_scope: jobScope.trim() || undefined,
        mode: jobMode,
      });
      setBanner({ kind: "ok", text: t("kb.backfillStarted", { jobId: res.job.job_id }) });
      const updated = await fetchEmbeddingJobs(undefined, MAX_EMBEDDING_JOBS_FETCH);
      setJobs(updated);
      setJobPage(1);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("kb.backfillUnavailable", { code }) });
    } finally {
      setStartingJob(false);
    }
  };

  const handleCancelJob = async (jobId: string) => {
    try {
      await cancelEmbeddingJob(jobId);
      setJobs(await fetchEmbeddingJobs(undefined, MAX_EMBEDDING_JOBS_FETCH));
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    }
  };

  const openCreateDynamicProvider = () => {
    setDynEditing(null);
    setDynProviderId("");
    setDynDisplayName("");
    setDynEndpoint("https://");
    setDynAllowedHosts("");
    setDynDefaultModel("");
    setDynAllowedModels("");
    setDynTimeoutSecs("30");
    setDynApiKey("");
    setDynEnabled(true);
    setDynModalOpen(true);
  };

  const openEditDynamicProvider = (rec: DynamicModelProviderRecord) => {
    setDynEditing(rec);
    setDynProviderId(rec.provider_id);
    setDynDisplayName(rec.display_name);
    setDynEndpoint(rec.endpoint);
    setDynAllowedHosts(rec.allowed_hosts.join(", "));
    setDynDefaultModel(rec.default_model);
    setDynAllowedModels(rec.allowed_models.join(", "));
    setDynTimeoutSecs(String(rec.timeout_secs));
    setDynApiKey("");
    setDynEnabled(rec.enabled);
    setDynModalOpen(true);
  };

  const handleSaveDynamicProvider = async (e: FormEvent) => {
    e.preventDefault();
    if (!canProbe || !dynProviderId.trim()) return;
    setSavingDynProvider(true);
    setBanner(null);
    try {
      const hosts = dynAllowedHosts
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const models = dynAllowedModels
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const payload: Parameters<typeof upsertDynamicModelProvider>[1] = {
        display_name: dynDisplayName.trim() || dynProviderId.trim(),
        endpoint: dynEndpoint.trim(),
        allowed_hosts: hosts,
        default_model: dynDefaultModel.trim(),
        allowed_models: models.length > 0 ? models : [dynDefaultModel.trim()].filter(Boolean),
        timeout_secs: Number.parseInt(dynTimeoutSecs, 10) || 30,
        enabled: dynEnabled,
        expected_revision: dynEditing ? dynEditing.revision : 0,
      };
      if (dynApiKey.trim()) {
        payload.api_key = dynApiKey.trim();
      }
      const res = await upsertDynamicModelProvider(dynProviderId.trim(), payload);
      setDynModalOpen(false);
      setBanner({
        kind: "ok",
        text: t("models.dynamicSaved", {
          id: res.provider.provider_id,
          rev: res.global_revision,
        }),
      });
      await loadAll();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      setSavingDynProvider(false);
    }
  };

  const handleConfirmDeleteDynamicProvider = async () => {
    if (!pendingDeleteDynProvider) return;
    setSavingDynProvider(true);
    setBanner(null);
    try {
      const targetId = pendingDeleteDynProvider.provider_id;
      const res = await deleteDynamicModelProvider(targetId);
      setPendingDeleteDynProvider(null);
      setBanner({
        kind: "ok",
        text: t("models.dynamicDeleted", { id: targetId, rev: res.global_revision }),
      });
      await loadAll();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      setSavingDynProvider(false);
    }
  };

  const handleSelectPricingRow = (rec: ModelPricingRecord) => {
    if (!canWritePricing) return;
    setPricingProvider(rec.provider_id);
    setPricingModel(rec.model);
    setPricingInputUsd(formatMicrosAsPricingInput(rec.input_cost_per_million_micros));
    setPricingOutputUsd(formatMicrosAsPricingInput(rec.output_cost_per_million_micros));
  };

  const handleSavePricing = async (e: FormEvent) => {
    e.preventDefault();
    if (!canWritePricing || !overview?.control_plane_enabled) return;
    const pid = pricingProvider.trim();
    const mdl = pricingModel.trim();
    const inMicros = parseNonNegativeUsdToMicros(pricingInputUsd);
    const outMicros = parseNonNegativeUsdToMicros(pricingOutputUsd);
    if (!pid || !mdl || !inMicros.valid || !outMicros.valid) {
      setBanner({ kind: "err", text: t("models.pricingValidation") });
      return;
    }
    setSavingPricing(true);
    setBanner(null);
    try {
      const res = await upsertModelPricing({
        provider_id: pid,
        model: mdl,
        input_cost_per_million_micros: inMicros.value,
        output_cost_per_million_micros: outMicros.value,
        change_summary: `update model pricing for ${pid}/${mdl}`,
      });
      setBanner({ kind: "ok", text: t("cp.saveSuccess", { rev: res.global_revision }) });
      try {
        setPricingList(await fetchModelPricing());
      } catch (refreshErr) {
        if (!(refreshErr instanceof ApiError && refreshErr.code === "control_plane_not_configured")) {
          const code = refreshErr instanceof ApiError ? refreshErr.code : "network_error";
          setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
        }
      }
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setBanner({ kind: "err", text: t("cp.errorGeneric", { code }) });
    } finally {
      setSavingPricing(false);
    }
  };

  const totalProfilePages = Math.max(1, Math.ceil(profiles.length / profilePageSize));
  const safeProfilePage = Math.min(profilePage, totalProfilePages);
  const pagedProfiles = useMemo(
    () =>
      profiles.slice(
        (safeProfilePage - 1) * profilePageSize,
        safeProfilePage * profilePageSize,
      ),
    [profilePageSize, profiles, safeProfilePage],
  );

  const totalJobPages = Math.max(1, Math.ceil(jobs.length / jobPageSize));
  const safeJobPage = Math.min(jobPage, totalJobPages);
  const pagedJobs = useMemo(
    () => jobs.slice((safeJobPage - 1) * jobPageSize, safeJobPage * jobPageSize),
    [jobPageSize, jobs, safeJobPage],
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("models.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("models.subtitle")}</p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          <span>{t("ops.refresh")}</span>
        </button>
      </div>

      {overview && !overview.control_plane_enabled && (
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

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2" role="tablist">
        {(
          [
            ["catalog", "models.tabCatalog"],
            ["prompts", "models.tabPrompts"],
            ["embeddings", "models.tabEmbeddings"],
          ] as const
        ).map(([key, labelKey]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={activeTab === key}
            onClick={() => setActiveTab(key)}
            className={`rounded-xl px-3.5 py-2 text-xs font-medium transition ${
              activeTab === key
                ? "bg-slate-900 text-white shadow-xs"
                : "text-slate-600 hover:bg-slate-200/70 hover:text-slate-900"
            }`}
          >
            {t(labelKey)}
          </button>
        ))}
      </div>

      {activeTab === "catalog" && (
        <div className="space-y-6">
          {/* Chat LLM Providers */}
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Cpu className="h-4 w-4 text-indigo-600" />
              <span>{t("models.chatCatalogTitle")}</span>
            </div>
            {!overview || overview.chat_providers.length === 0 ? (
              <p className="mt-3 text-xs text-slate-500">{t("models.chatCatalogEmpty")}</p>
            ) : (
              <div className="mt-4 grid gap-4 md:grid-cols-2">
                {overview.chat_providers.map((p) => {
                  const isActive = overview.active_tenant_model?.provider_id === p.provider_id;
                  const probe = chatProbes[p.provider_id];
                  return (
                    <div
                      key={p.provider_id}
                      className={`rounded-xl border p-4 ${
                        isActive ? "border-indigo-300 bg-indigo-50/30" : "border-slate-200"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-sm font-semibold text-slate-900">
                              {p.display_name}
                            </span>
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
                              {p.provider_id}
                            </span>
                            {p.secret_source !== "control_plane:<encrypted>" && (
                              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600">
                                {t("models.staticBaselineBadge")}
                              </span>
                            )}
                            {isActive && (
                              <span className="rounded-full bg-indigo-100 px-2 py-0.5 text-[10px] font-medium text-indigo-700">
                                {t("models.activeModelTag")}
                              </span>
                            )}
                          </div>
                          <div className="mt-1 font-mono text-xs text-slate-600">
                            default: {p.default_model} · timeout: {p.timeout_secs}s ·{" "}
                            {p.secret_source}
                          </div>
                        </div>
                        {canProbe && (
                          <button
                            type="button"
                            disabled={probingProvider === p.provider_id}
                            onClick={() => void handleProbeChat(p.provider_id)}
                            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                          >
                            {probingProvider === p.provider_id ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Play className="h-3.5 w-3.5" />
                            )}
                            <span>
                              {probingProvider === p.provider_id
                                ? t("models.probing")
                                : t("models.probeButton")}
                            </span>
                          </button>
                        )}
                      </div>
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {p.allowed_models.map((m) => (
                          <span
                            key={m}
                            className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700"
                          >
                            {m}
                          </span>
                        ))}
                      </div>
                      {probe && (
                        <div
                          className={`mt-3 flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium ${
                            probe.ok
                              ? "bg-emerald-50 text-emerald-700"
                              : "bg-rose-50 text-rose-700"
                          }`}
                        >
                          {probe.ok ? (
                            <CheckCircle2 className="h-3.5 w-3.5" />
                          ) : (
                            <XCircle className="h-3.5 w-3.5" />
                          )}
                          <span>
                            {probe.ok
                              ? t("models.probeOk", { ms: probe.latency_ms })
                              : t("models.probeFail", {
                                  code: probe.error_code ?? "error",
                                  ms: probe.latency_ms,
                                })}
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Dynamic Chat Model Providers (AES-256-GCM Managed) */}
          {overview?.control_plane_enabled && (
            <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                    <Cpu className="h-4 w-4 text-emerald-600" />
                    <span>{t("models.dynamicSectionTitle")}</span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    {t("models.dynamicSectionSubtitle")}
                  </p>
                </div>
                {canProbe && (
                  <button
                    type="button"
                    disabled={!dynEncryptionConfigured}
                    onClick={openCreateDynamicProvider}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    <span>{t("models.dynamicAdd")}</span>
                  </button>
                )}
              </div>
              {!dynEncryptionConfigured && (
                <div className="mt-3 flex items-start gap-2 rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600" />
                  <span>{t("models.dynamicEncryptionMissing")}</span>
                </div>
              )}
              {dynamicProviders.length === 0 ? (
                <p className="mt-3 text-xs text-slate-500">{t("models.dynamicEmpty")}</p>
              ) : (
                <div className="mt-4 space-y-2.5">
                  {dynamicProviders.map((dp) => (
                    <div
                      key={dp.provider_id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 p-3.5"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-slate-900">
                            {dp.display_name}
                          </span>
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600">
                            {dp.provider_id}
                          </span>
                          {dp.secret_configured && (
                            <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-medium text-emerald-700">
                              {t("models.dynamicSecretConfigured")}
                            </span>
                          )}
                          <span
                            className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                              dp.enabled
                                ? "bg-indigo-50 text-indigo-700"
                                : "bg-slate-100 text-slate-500"
                            }`}
                          >
                            {dp.enabled ? t("models.rerankerEnabled") : t("models.rerankerDisabled")}
                          </span>
                        </div>
                        <div className="mt-1 truncate font-mono text-xs text-slate-600">
                          {dp.endpoint} · default: {dp.default_model} · {dp.timeout_secs}s · r
                          {dp.revision}
                        </div>
                      </div>
                      {canProbe && (
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => openEditDynamicProvider(dp)}
                            className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            {t("models.dynamicEdit")}
                          </button>
                          <button
                            type="button"
                            onClick={() => setPendingDeleteDynProvider(dp)}
                            className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2.5 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50"
                          >
                            <Trash2 className="h-3 w-3" />
                            <span>{t("models.dynamicDelete")}</span>
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* Reranker Card */}
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Sparkles className="h-4 w-4 text-indigo-600" />
                <span>{t("models.rerankerTitle")}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                    overview?.reranker?.enabled
                      ? "bg-emerald-50 text-emerald-700"
                      : "bg-slate-100 text-slate-600"
                  }`}
                >
                  {overview?.reranker?.enabled
                    ? t("models.rerankerEnabled")
                    : t("models.rerankerDisabled")}
                </span>
              </div>
              {canProbe && (
                <button
                  type="button"
                  disabled={probingReranker}
                  onClick={() => void handleProbeReranker()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                >
                  {probingReranker ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  <span>
                    {probingReranker ? t("models.rerankerProbing") : t("models.rerankerProbe")}
                  </span>
                </button>
              )}
            </div>
            {overview?.reranker?.model && (
              <div className="mt-2 font-mono text-xs text-slate-600">
                model: {overview.reranker.model}
                {overview.reranker.secret_source ? ` · ${overview.reranker.secret_source}` : ""}
              </div>
            )}
            {rerankerProbe && (
              <div
                role="status"
                className={`mt-3 flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium ${
                  rerankerProbe.reachable
                    ? "bg-emerald-50 text-emerald-700"
                    : "bg-rose-50 text-rose-700"
                }`}
              >
                {rerankerProbe.reachable ? (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                ) : (
                  <XCircle className="h-3.5 w-3.5" />
                )}
                <span>
                  {rerankerProbe.reachable
                    ? t("models.rerankerProbeOk", { latency: rerankerProbe.latency_ms })
                    : t("models.rerankerProbeFail", {
                        code: rerankerProbe.status_code || "unreachable",
                      })}
                </span>
              </div>
            )}
          </section>

          {/* Embedding Provider Card */}
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Database className="h-4 w-4 text-emerald-600" />
                <span>{t("models.embeddingCardTitle")}</span>
              </div>
              {canProbe && overview?.control_plane_enabled && (
                <button
                  type="button"
                  disabled={probingEmb}
                  onClick={() => void handleProbeEmbedding()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60"
                >
                  {probingEmb ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  <span>{probingEmb ? t("models.probing") : t("models.probeButton")}</span>
                </button>
              )}
            </div>
            <div className="mt-3 text-xs text-slate-600">
              {overview?.embedding.enabled ? (
                <span className="font-mono">
                  model={overview.embedding.model} · timeout={overview.embedding.timeout_secs}s ·{" "}
                  {overview.embedding.secret_source}
                </span>
              ) : (
                <span className="text-slate-400">{t("ops.notConfigured")}</span>
              )}
            </div>
            {embProbe && (
              <div
                className={`mt-3 flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium ${
                  embProbe.ok ? "bg-emerald-50 text-emerald-700" : "bg-rose-50 text-rose-700"
                }`}
              >
                {embProbe.ok ? (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                ) : (
                  <XCircle className="h-3.5 w-3.5" />
                )}
                <span>
                  {embProbe.ok
                    ? t("models.probeOkDims", { dims: embProbe.dims ?? 0, ms: embProbe.latency_ms })
                    : t("models.probeFail", {
                        code: embProbe.error_code ?? "error",
                        ms: embProbe.latency_ms,
                      })}
                </span>
              </div>
            )}
          </section>

          {/* Model Token Pricing */}
          {overview?.control_plane_enabled && (
            <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
              <div>
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <DollarSign className="h-4 w-4 text-emerald-600" />
                  <span>{t("models.pricingTitle")}</span>
                </div>
                <p className="mt-1 text-xs text-slate-500">{t("models.pricingSubtitle")}</p>
              </div>

              {canWritePricing && (
                <form
                  onSubmit={(e) => void handleSavePricing(e)}
                  className="grid gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 sm:grid-cols-5"
                >
                  <label className="text-xs font-medium text-slate-700">
                    {t("models.pricingProvider")}
                    <input
                      type="text"
                      required
                      value={pricingProvider}
                      onChange={(e) => setPricingProvider(e.target.value)}
                      placeholder="default"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <label className="text-xs font-medium text-slate-700">
                    {t("models.pricingModel")}
                    <input
                      type="text"
                      required
                      value={pricingModel}
                      onChange={(e) => setPricingModel(e.target.value)}
                      placeholder="gpt-4o-mini"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <label className="text-xs font-medium text-slate-700">
                    {t("models.pricingInputUsd")}
                    <input
                      type="number"
                      min="0"
                      step="any"
                      required
                      value={pricingInputUsd}
                      onChange={(e) => setPricingInputUsd(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <label className="text-xs font-medium text-slate-700">
                    {t("models.pricingOutputUsd")}
                    <input
                      type="number"
                      min="0"
                      step="any"
                      required
                      value={pricingOutputUsd}
                      onChange={(e) => setPricingOutputUsd(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <div className="flex items-end">
                    <button
                      type="submit"
                      disabled={savingPricing}
                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
                    >
                      <Save className="h-3.5 w-3.5" />
                      <span>{t("models.pricingSave")}</span>
                    </button>
                  </div>
                </form>
              )}

              <div className="overflow-x-auto rounded-xl border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                  <thead className="bg-slate-50 font-semibold text-slate-600">
                    <tr>
                      <th className="px-4 py-2.5">{t("models.pricingProvider")}</th>
                      <th className="px-4 py-2.5">{t("models.pricingModel")}</th>
                      <th className="px-4 py-2.5 text-right">{t("models.pricingInputUsd")}</th>
                      <th className="px-4 py-2.5 text-right">{t("models.pricingOutputUsd")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {pricingList.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="px-4 py-6 text-center text-slate-400">
                          {t("models.pricingEmpty")}
                        </td>
                      </tr>
                    ) : (
                      pricingList.map((rec) => (
                        <tr
                          key={`${rec.provider_id}:${rec.model}`}
                          onClick={() => handleSelectPricingRow(rec)}
                          className="cursor-pointer hover:bg-slate-50"
                        >
                          <td className="px-4 py-2.5 font-mono text-slate-700">
                            {rec.provider_id}
                          </td>
                          <td className="px-4 py-2.5 font-mono font-medium text-slate-900">
                            {rec.model}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-slate-800">
                            {t("models.pricingUnitDisplay", {
                              usd: formatMicrosPerMillion(rec.input_cost_per_million_micros),
                            })}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono text-slate-800">
                            {t("models.pricingUnitDisplay", {
                              usd: formatMicrosPerMillion(rec.output_cost_per_million_micros),
                            })}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
      )}

      {activeTab === "prompts" && (
        <div className="grid gap-6 lg:grid-cols-12">
          <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs lg:col-span-5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Sparkles className="h-4 w-4 text-indigo-600" />
                <span>{t("models.promptsTitle")}</span>
              </div>
              {canWritePrompts && overview?.control_plane_enabled && (
                <button
                  type="button"
                  onClick={resetProfileForm}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t("models.newProfile")}</span>
                </button>
              )}
            </div>
            <p className="rounded-xl bg-slate-50 p-3 text-[11px] leading-4 text-slate-600">
              {t("models.promptsSecurityNote")}
            </p>
            <ul className="space-y-2">
              {pagedProfiles.map((p) => (
                <li
                  key={p.profile_id}
                  className="flex items-start justify-between gap-2 rounded-xl border border-slate-200 p-3 text-xs hover:bg-slate-50"
                >
                  <button
                    type="button"
                    onClick={() => selectProfileForEdit(p)}
                    className="min-w-0 flex-1 text-left"
                  >
                    <div className="font-semibold text-slate-900">{p.name}</div>
                    <div className="font-mono text-[11px] text-slate-500">
                      {p.profile_id} · T={p.temperature} · ctx={p.max_context_chars}
                    </div>
                  </button>
                  {canWritePrompts && p.profile_id !== "default-grounded" && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteProfile(p.profile_id)}
                      className="rounded p-1 text-rose-600 hover:bg-rose-50"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </li>
              ))}
            </ul>
            {profiles.length > 0 && (
              <div className="-mx-5 -mb-5 overflow-hidden rounded-b-2xl pt-2">
                <Pagination
                  compact
                  page={safeProfilePage}
                  pageSize={profilePageSize}
                  total={profiles.length}
                  pageSizeOptions={PROFILES_PAGE_SIZE_OPTIONS}
                  loading={loading}
                  onPageChange={setProfilePage}
                  onPageSizeChange={(nextSize) => {
                    setProfilePageSize(nextSize);
                    setProfilePage(1);
                  }}
                />
              </div>
            )}
          </section>

          <form
            onSubmit={(e) => void handleSaveProfile(e)}
            className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs lg:col-span-7"
          >
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="text-xs font-medium text-slate-700">
                {t("models.profileId")}
                <input
                  type="text"
                  required
                  disabled={!canWritePrompts || !overview?.control_plane_enabled}
                  value={editingProfileId}
                  onChange={(e) => setEditingProfileId(e.target.value)}
                  placeholder="concise-zh"
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs font-medium text-slate-700">
                {t("models.profileName")}
                <input
                  type="text"
                  required
                  disabled={!canWritePrompts || !overview?.control_plane_enabled}
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
            </div>
            <label className="block text-xs font-medium text-slate-700">
              {t("models.systemPrompt")}
              <textarea
                rows={5}
                required
                disabled={!canWritePrompts || !overview?.control_plane_enabled}
                value={systemPrompt}
                onChange={(e) => setSystemPrompt(e.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 p-3 text-xs disabled:bg-slate-100"
              />
            </label>
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="text-xs font-medium text-slate-700">
                {t("models.temperature")}
                <input
                  type="number"
                  step="0.05"
                  min="0"
                  max="1"
                  disabled={!canWritePrompts || !overview?.control_plane_enabled}
                  value={temperature}
                  onChange={(e) => setTemperature(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs font-medium text-slate-700">
                {t("models.maxContextChars")}
                <input
                  type="number"
                  min="500"
                  max="200000"
                  disabled={!canWritePrompts || !overview?.control_plane_enabled}
                  value={maxContextChars}
                  onChange={(e) => setMaxContextChars(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
              <label className="text-xs font-medium text-slate-700">
                {t("models.minCitations")}
                <input
                  type="number"
                  min="1"
                  max="10"
                  disabled={!canWritePrompts || !overview?.control_plane_enabled}
                  value={minCitations}
                  onChange={(e) => setMinCitations(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs disabled:bg-slate-100"
                />
              </label>
            </div>
            {canWritePrompts && overview?.control_plane_enabled && (
              <div className="flex justify-end pt-2">
                <button
                  type="submit"
                  disabled={savingProfile || !editingProfileId.trim()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
                >
                  <Save className="h-3.5 w-3.5" />
                  <span>{t("models.saveProfile")}</span>
                </button>
              </div>
            )}
          </form>
        </div>
      )}

      {activeTab === "embeddings" && (
        <div className="space-y-5">
          {canRunEmbeddingJobs && overview?.control_plane_enabled && (
            <form
              onSubmit={(e) => void handleStartJob(e)}
              className="grid gap-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-xs sm:grid-cols-4"
            >
              <label className="text-xs font-medium text-slate-700">
                {t("tenants.tenantId")}
                <input
                  type="text"
                  value={jobTenant}
                  onChange={(e) => setJobTenant(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                />
              </label>
              <label className="text-xs font-medium text-slate-700">
                {t("kb.filterScope")}
                <input
                  type="text"
                  value={jobScope}
                  onChange={(e) => setJobScope(e.target.value)}
                  placeholder={t("models.jobScopePlaceholder")}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
                />
              </label>
              <label className="text-xs font-medium text-slate-700">
                Mode
                <select
                  value={jobMode}
                  onChange={(e) => setJobMode(e.target.value as "missing_only" | "reindex_all")}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="missing_only">{t("models.jobModeMissing")}</option>
                  <option value="reindex_all">{t("models.jobModeReindex")}</option>
                </select>
              </label>
              <div className="flex items-end">
                <button
                  type="submit"
                  disabled={startingJob}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{t("models.startJob")}</span>
                </button>
              </div>
            </form>
          )}

          <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 font-semibold text-slate-600">
                  <tr>
                    <th className="px-4 py-3">Job ID</th>
                    <th className="px-4 py-3">{t("tenants.tenantId")}</th>
                    <th className="px-4 py-3">Mode / Model</th>
                    <th className="px-4 py-3">{t("tenants.status")}</th>
                    <th className="px-4 py-3">Progress</th>
                    <th className="px-4 py-3 text-right">{t("kb.tableActions")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {jobs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                        {t("models.jobsEmpty")}
                      </td>
                    </tr>
                  ) : (
                    pagedJobs.map((job) => {
                    const pct =
                      job.total_docs > 0
                        ? Math.min(100, Math.round(((job.processed_docs + job.failed_docs) / job.total_docs) * 100))
                        : job.status === "completed"
                          ? 100
                          : 0;
                    return (
                      <tr key={job.job_id}>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-700">
                          <div>{job.job_id}</div>
                          <div className="text-slate-400">
                            {new Date(job.created_at).toLocaleString(locale)}
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-800">
                          {job.tenant_id}
                          {job.data_scope ? ` (${job.data_scope})` : ""}
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-600">
                          {job.mode} · {job.target_model}
                        </td>
                        <td className="px-4 py-3">
                          <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px]">
                            {job.status}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono">
                          {job.processed_docs}/{job.total_docs} ({pct}%)
                          {job.failed_docs > 0 && (
                            <span className="ml-1 text-rose-600">err={job.failed_docs}</span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-right">
                          {(job.status === "queued" || job.status === "running") && (
                            <button
                              type="button"
                              onClick={() => void handleCancelJob(job.job_id)}
                              className="rounded-lg border border-rose-200 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                            >
                              {t("models.cancelJob")}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
                </tbody>
              </table>
            </div>
            <Pagination
              page={safeJobPage}
              pageSize={jobPageSize}
              total={jobs.length}
              pageSizeOptions={JOBS_PAGE_SIZE_OPTIONS}
              loading={loading}
              onPageChange={setJobPage}
              onPageSizeChange={(nextSize) => {
                setJobPageSize(nextSize);
                setJobPage(1);
              }}
            />
          </section>
        </div>
      )}

      {dynModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <form
            onSubmit={handleSaveDynamicProvider}
            className="w-full max-w-lg space-y-3 rounded-2xl bg-white p-6 shadow-lg"
          >
            <h3 className="text-sm font-semibold text-slate-900">
              {dynEditing
                ? t("models.dynamicModalEditTitle", { id: dynEditing.provider_id })
                : t("models.dynamicModalCreateTitle")}
            </h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs text-slate-700">
                <span>{t("models.dynamicProviderId")}</span>
                <input
                  type="text"
                  required
                  disabled={Boolean(dynEditing)}
                  value={dynProviderId}
                  onChange={(e) => setDynProviderId(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono disabled:bg-slate-100"
                />
              </label>
              <label className="block text-xs text-slate-700">
                <span>{t("models.dynamicDisplayName")}</span>
                <input
                  type="text"
                  required
                  value={dynDisplayName}
                  onChange={(e) => setDynDisplayName(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                />
              </label>
            </div>
            <label className="block text-xs text-slate-700">
              <span>{t("models.dynamicEndpoint")}</span>
              <input
                type="url"
                required
                value={dynEndpoint}
                onChange={(e) => setDynEndpoint(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("models.dynamicAllowedHosts")}</span>
              <input
                type="text"
                required
                value={dynAllowedHosts}
                onChange={(e) => setDynAllowedHosts(e.target.value)}
                placeholder="api.deepseek.com"
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </label>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block text-xs text-slate-700">
                <span>{t("models.dynamicDefaultModel")}</span>
                <input
                  type="text"
                  required
                  value={dynDefaultModel}
                  onChange={(e) => setDynDefaultModel(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              </label>
              <label className="block text-xs text-slate-700">
                <span>{t("models.dynamicTimeoutSecs")}</span>
                <input
                  type="number"
                  min={1}
                  max={120}
                  required
                  value={dynTimeoutSecs}
                  onChange={(e) => setDynTimeoutSecs(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              </label>
            </div>
            <label className="block text-xs text-slate-700">
              <span>{t("models.dynamicAllowedModels")}</span>
              <input
                type="text"
                value={dynAllowedModels}
                onChange={(e) => setDynAllowedModels(e.target.value)}
                placeholder="deepseek-chat, deepseek-reasoner"
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </label>
            <label className="block text-xs text-slate-700">
              <span>{t("models.dynamicApiKey")}</span>
              <input
                type="password"
                required={!dynEditing}
                value={dynApiKey}
                onChange={(e) => setDynApiKey(e.target.value)}
                autoComplete="new-password"
                className="mt-1 w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
              {dynEditing && (
                <span className="mt-1 block text-[11px] text-slate-500">
                  {t("models.dynamicApiKeyEditHint")}
                </span>
              )}
            </label>
            <label className="inline-flex items-center gap-2 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={dynEnabled}
                onChange={(e) => setDynEnabled(e.target.checked)}
              />
              <span>{t("models.dynamicEnabled")}</span>
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setDynModalOpen(false)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="submit"
                disabled={savingDynProvider}
                className="rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                {t("models.dynamicSave")}
              </button>
            </div>
          </form>
        </div>
      )}

      {pendingDeleteDynProvider && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-lg">
            <p className="text-sm text-slate-800">
              {t("models.dynamicConfirmDelete", { id: pendingDeleteDynProvider.provider_id })}
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingDeleteDynProvider(null)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={savingDynProvider}
                onClick={() => void handleConfirmDeleteDynamicProvider()}
                className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-60"
              >
                {t("models.dynamicDelete")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
