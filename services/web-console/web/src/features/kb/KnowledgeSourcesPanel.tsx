import { useCallback, useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FileArchive,
  Globe,
  GitBranch,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  XCircle,
} from "lucide-react";
import { useI18n } from "../../i18n";
import {
  ApiError,
  cancelKBSyncJob,
  createKBSource,
  deleteKBSource,
  fetchKBSources,
  fetchKBSyncJobs,
  probeKBSource,
  triggerKBSourceSync,
  updateKBSource,
  uploadKBBatchFiles,
} from "../../lib/api";
import type {
  BatchUploadResponse,
  IngestDeletePolicy,
  IngestExtractionMode,
  IngestSourceKind,
  IngestSourceRecord,
  IngestSyncJobRecord,
  KnowledgeSpaceRecord,
} from "../../lib/types";

interface KnowledgeSourcesPanelProps {
  spaces: KnowledgeSpaceRecord[];
  scopes: string[];
  selectedSpaceId: string;
  selectedFolderId: string;
  canWrite: boolean;
  onSynced?: () => void;
}

export function KnowledgeSourcesPanel({
  spaces,
  scopes,
  selectedSpaceId,
  selectedFolderId,
  canWrite,
  onSynced,
}: KnowledgeSourcesPanelProps) {
  const { t } = useI18n();

  const [sources, setSources] = useState<IngestSourceRecord[]>([]);
  const [jobs, setJobs] = useState<IngestSyncJobRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [notConfigured, setNotConfigured] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);
  const [probeMessages, setProbeMessages] = useState<
    Record<string, { ok: boolean; message: string }>
  >({});

  const [createOpen, setCreateOpen] = useState(false);
  const [editingSourceId, setEditingSourceId] = useState<string | null>(null);
  const [editingOriginalSpaceId, setEditingOriginalSpaceId] = useState<string | null>(null);
  const [editingOriginalDataScope, setEditingOriginalDataScope] = useState<string | null>(null);
  const formSessionRef = useRef(0);
  const [kind, setKind] = useState<IngestSourceKind>("web_url");
  const [name, setName] = useState("");
  const [targetSpaceId, setTargetSpaceId] = useState(selectedSpaceId || spaces[0]?.space_id || "");
  const [webMode, setWebMode] = useState<"single" | "sitemap">("single");
  const [webUrl, setWebUrl] = useState("");
  const [webUrlPrefix, setWebUrlPrefix] = useState("");
  const [webMaxPages, setWebMaxPages] = useState<number>(50);
  const [ghRepo, setGhRepo] = useState("");
  const [ghBranch, setGhBranch] = useState("main");
  const [ghPath, setGhPath] = useState("");
  const [ghExtensions, setGhExtensions] = useState("");
  const [ghToken, setGhToken] = useState("");
  const [scheduleSecs, setScheduleSecs] = useState<number>(0);
  const [extractionMode, setExtractionMode] = useState<IngestExtractionMode>("deterministic");
  const [llmEndpoint, setLlmEndpoint] = useState("");
  const [llmModel, setLlmModel] = useState("");
  const [llmApiKey, setLlmApiKey] = useState("");
  const [deletePolicy, setDeletePolicy] = useState<IngestDeletePolicy>("keep");
  const [sourceEnabled, setSourceEnabled] = useState(true);
  const [creating, setCreating] = useState(false);

  const [batchFiles, setBatchFiles] = useState<File[]>([]);
  const [batchSpaceId, setBatchSpaceId] = useState(selectedSpaceId || spaces[0]?.space_id || "");
  const [batchUploading, setBatchUploading] = useState(false);
  const [batchResult, setBatchResult] = useState<BatchUploadResponse | null>(null);

  useEffect(() => {
    const fallback = selectedSpaceId || spaces[0]?.space_id || "";
    if (!targetSpaceId && fallback) setTargetSpaceId(fallback);
    if (!batchSpaceId && fallback) setBatchSpaceId(fallback);
  }, [selectedSpaceId, spaces, targetSpaceId, batchSpaceId]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [srcList, jobList] = await Promise.all([fetchKBSources(), fetchKBSyncJobs(undefined, 25)]);
      setNotConfigured(false);
      setSources(srcList);
      setJobs(jobList);
    } catch (err) {
      if (err instanceof ApiError && (err.code === "ingest_agent_not_configured" || err.status === 503)) {
        setNotConfigured(true);
      } else {
        const code = err instanceof ApiError ? err.code : "network_error";
        setErrorMsg(t("kb.errorGeneric", { code }));
      }
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const resolveScopeForSpace = (spaceId: string): string => {
    const match = spaces.find((s) => s.space_id === spaceId);
    return match?.data_scope ?? scopes[0] ?? "docs";
  };

  const resetSourceForm = () => {
    setEditingSourceId(null);
    setEditingOriginalSpaceId(null);
    setEditingOriginalDataScope(null);
    setKind("web_url");
    setName("");
    setTargetSpaceId(selectedSpaceId || spaces[0]?.space_id || "");
    setWebMode("single");
    setWebUrl("");
    setWebUrlPrefix("");
    setWebMaxPages(50);
    setGhRepo("");
    setGhBranch("main");
    setGhPath("");
    setGhExtensions("");
    setGhToken("");
    setScheduleSecs(0);
    setExtractionMode("deterministic");
    setLlmEndpoint("");
    setLlmModel("");
    setLlmApiKey("");
    setDeletePolicy("keep");
    setSourceEnabled(true);
  };

  const openCreateSource = () => {
    if (creating) return;
    formSessionRef.current += 1;
    if (createOpen && !editingSourceId) {
      setCreateOpen(false);
      return;
    }
    resetSourceForm();
    setCreateOpen(true);
  };

  const openEditSource = (src: IngestSourceRecord) => {
    if (creating) return;
    formSessionRef.current += 1;
    const cfg = src.config ?? {};
    setEditingSourceId(src.source_id);
    setEditingOriginalSpaceId(src.space_id);
    setEditingOriginalDataScope(src.data_scope);
    setKind(src.kind);
    setName(src.name);
    setTargetSpaceId(src.space_id);
    setWebMode(cfg.mode === "sitemap" ? "sitemap" : "single");
    setWebUrl(typeof cfg.url === "string" ? cfg.url : "");
    setWebUrlPrefix(typeof cfg.url_prefix === "string" ? cfg.url_prefix : "");
    const rawMaxPages =
      typeof cfg.max_pages === "number"
        ? cfg.max_pages
        : typeof cfg.max_pages === "string" && cfg.max_pages.trim() !== ""
          ? Number(cfg.max_pages)
          : NaN;
    setWebMaxPages(
      Number.isFinite(rawMaxPages) && rawMaxPages > 0
        ? Math.min(200, Math.max(1, Math.trunc(rawMaxPages)))
        : 50,
    );
    const owner = typeof cfg.owner === "string" ? cfg.owner.trim() : "";
    const repo = typeof cfg.repo === "string" ? cfg.repo.trim() : "";
    setGhRepo(owner && repo ? `${owner}/${repo}` : repo);
    setGhBranch(typeof cfg.branch === "string" && cfg.branch.trim() ? cfg.branch : "main");
    setGhPath(typeof cfg.path_prefix === "string" ? cfg.path_prefix : "");
    setGhExtensions(Array.isArray(cfg.extensions) ? cfg.extensions.map(String).join(", ") : "");
    setGhToken("");
    setScheduleSecs(src.sync_interval_secs);
    setExtractionMode(src.extraction_mode);
    setLlmEndpoint(src.llm_endpoint ?? "");
    setLlmModel(src.llm_model ?? "");
    setLlmApiKey("");
    setDeletePolicy(src.delete_policy);
    setSourceEnabled(src.enabled);
    setCreateOpen(true);
  };

  const handleSubmitSource = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !targetSpaceId) return;
    const sessionAtSubmit = formSessionRef.current;
    setCreating(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      let config: Record<string, unknown>;
      if (kind === "web_url") {
        const webCfg: Record<string, unknown> = { mode: webMode, url: webUrl.trim() };
        if (webMode === "sitemap") {
          if (webUrlPrefix.trim()) {
            webCfg.url_prefix = webUrlPrefix.trim();
          }
          const clampedMax = Math.min(200, Math.max(1, Math.trunc(Number.isFinite(webMaxPages) ? webMaxPages : 50)));
          webCfg.max_pages = clampedMax;
        }
        config = webCfg;
      } else {
        const repoParts = ghRepo
          .trim()
          .replace(/^\/+|\/+$/g, "")
          .split("/")
          .map((p) => p.trim())
          .filter(Boolean);
        if (repoParts.length !== 2) {
          setErrorMsg(t("kb.errorGeneric", { code: "invalid_github_repo" }));
          setCreating(false);
          return;
        }
        const ghCfg: Record<string, unknown> = {
          owner: repoParts[0],
          repo: repoParts[1],
          branch: ghBranch.trim() || "main",
          path_prefix: ghPath.trim(),
        };
        const parsedExts = ghExtensions
          .split(",")
          .map((ext) => ext.trim())
          .filter(Boolean);
        if (parsedExts.length > 0) {
          ghCfg.extensions = parsedExts;
        }
        config = ghCfg;
      }
      if (editingSourceId) {
        const spaceChanged = targetSpaceId !== editingOriginalSpaceId;
        let resolvedScope: string | undefined;
        if (spaceChanged) {
          const matchedSpace = spaces.find((s) => s.space_id === targetSpaceId);
          if (!matchedSpace) {
            setErrorMsg(t("kb.errorGeneric", { code: "space_not_found" }));
            return;
          }
          if (editingOriginalDataScope && matchedSpace.data_scope !== editingOriginalDataScope) {
            setErrorMsg(t("kb.errorGeneric", { code: "data_scope_change_forbidden" }));
            return;
          }
          resolvedScope = matchedSpace.data_scope;
        } else {
          resolvedScope = editingOriginalDataScope ?? undefined;
        }
        await updateKBSource(editingSourceId, {
          space_id: targetSpaceId,
          data_scope: resolvedScope,
          target_folder_id: spaceChanged ? "" : undefined,
          name: name.trim(),
          config,
          credentials: kind === "github" && ghToken.trim() ? ghToken.trim() : undefined,
          extraction_mode: extractionMode,
          llm_endpoint: extractionMode === "llm" ? llmEndpoint.trim() : undefined,
          llm_model: extractionMode === "llm" ? llmModel.trim() : undefined,
          llm_api_key: extractionMode === "llm" && llmApiKey.trim() ? llmApiKey.trim() : undefined,
          sync_interval_secs: scheduleSecs,
          delete_policy: deletePolicy,
          enabled: sourceEnabled,
        });
      } else {
        await createKBSource({
          space_id: targetSpaceId,
          data_scope: resolveScopeForSpace(targetSpaceId),
          target_folder_id:
            targetSpaceId === selectedSpaceId && selectedFolderId ? selectedFolderId : null,
          kind,
          name: name.trim(),
          config,
          credentials: kind === "github" && ghToken.trim() ? ghToken.trim() : undefined,
          extraction_mode: extractionMode,
          llm_endpoint: extractionMode === "llm" && llmEndpoint.trim() ? llmEndpoint.trim() : null,
          llm_model: extractionMode === "llm" && llmModel.trim() ? llmModel.trim() : null,
          llm_api_key: extractionMode === "llm" && llmApiKey.trim() ? llmApiKey.trim() : undefined,
          sync_interval_secs: scheduleSecs,
          delete_policy: deletePolicy,
          enabled: sourceEnabled,
        });
      }
      if (formSessionRef.current === sessionAtSubmit) {
        setCreateOpen(false);
        resetSourceForm();
      }
      await loadAll();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("kb.errorGeneric", { code }));
    } finally {
      setCreating(false);
    }
  };

  const handleProbe = async (sourceId: string) => {
    setErrorMsg(null);
    try {
      const res = await probeKBSource(sourceId);
      setProbeMessages((prev) => ({ ...prev, [sourceId]: res }));
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setProbeMessages((prev) => ({ ...prev, [sourceId]: { ok: false, message: code } }));
    }
  };

  const handleTriggerSync = async (sourceId: string) => {
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const job = await triggerKBSourceSync(sourceId);
      setNoticeMsg(t("kb.sourcesSyncQueued", { jobId: job.job_id }));
      await loadAll();
      onSynced?.();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("kb.errorGeneric", { code }));
    }
  };

  const handleDeleteSource = async (sourceId: string) => {
    setErrorMsg(null);
    try {
      await deleteKBSource(sourceId);
      await loadAll();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("kb.errorGeneric", { code }));
    }
  };

  const handleCancelJob = async (jobId: string) => {
    setErrorMsg(null);
    try {
      await cancelKBSyncJob(jobId);
      await loadAll();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("kb.errorGeneric", { code }));
    }
  };

  const handleBatchFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const list = event.target.files ? Array.from(event.target.files) : [];
    setBatchFiles(list);
    setBatchResult(null);
  };

  const handleBatchUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (batchFiles.length === 0 || !batchSpaceId) return;
    setBatchUploading(true);
    setErrorMsg(null);
    setBatchResult(null);
    try {
      const res = await uploadKBBatchFiles({
        files: batchFiles,
        dataScope: resolveScopeForSpace(batchSpaceId),
        spaceId: batchSpaceId,
        folderId:
          batchSpaceId === selectedSpaceId && selectedFolderId ? selectedFolderId : undefined,
      });
      setBatchResult(res);
      setBatchFiles([]);
      onSynced?.();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorMsg(t("kb.errorGeneric", { code }));
    } finally {
      setBatchUploading(false);
    }
  };

  if (notConfigured) {
    return (
      <div
        role="status"
        className="flex items-start gap-2.5 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900"
      >
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
        <span>{t("kb.sourcesNotConfigured")}</span>
      </div>
    );
  }

  const uploadedCount = batchResult?.results.filter((r) => r.status === "uploaded").length ?? 0;
  const skippedCount = batchResult?.results.filter((r) => r.status === "skipped").length ?? 0;
  const failedCount = batchResult?.results.filter((r) => r.status === "failed").length ?? 0;

  return (
    <div className="space-y-6">
      {errorMsg && (
        <div
          role="alert"
          className="rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          {errorMsg}
        </div>
      )}
      {noticeMsg && (
        <div
          role="status"
          className="rounded-2xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800"
        >
          {noticeMsg}
        </div>
      )}

      {canWrite && (
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
          <div className="flex items-center gap-2">
            <FileArchive className="h-4 w-4 text-indigo-600" />
            <h2 className="text-sm font-semibold text-slate-900">{t("kb.batchUploadTitle")}</h2>
          </div>
          <p className="mt-1 text-xs text-slate-600">{t("kb.batchUploadHint")}</p>
          <form onSubmit={(e) => void handleBatchUpload(e)} className="mt-3 flex flex-wrap items-center gap-3">
            <select
              aria-label={t("kb.sourcesSpace")}
              value={batchSpaceId}
              onChange={(e) => setBatchSpaceId(e.target.value)}
              className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-800"
            >
              {spaces.map((s) => (
                <option key={s.space_id} value={s.space_id}>
                  {s.name} ({s.data_scope})
                </option>
              ))}
            </select>
            <input
              type="file"
              multiple
              accept=".pdf,.docx,.md,.markdown,.html,.htm,.txt,.zip"
              aria-label={t("kb.batchUploadTitle")}
              onChange={handleBatchFileChange}
              className="text-xs text-slate-700"
            />
            <button
              type="submit"
              disabled={batchUploading || batchFiles.length === 0 || !batchSpaceId}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {t("kb.batchUploadSubmit")}
            </button>
          </form>
          {batchResult && (
            <div className="mt-3 space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
              <p className="font-medium text-slate-800">
                {t("kb.batchUploadSummary", {
                  total: batchResult.total,
                  uploaded: uploadedCount,
                  skipped: skippedCount,
                  failed: failedCount,
                })}
              </p>
              <ul className="max-h-36 space-y-1 overflow-y-auto">
                {batchResult.results.map((item, idx) => (
                  <li key={`${item.file}-${idx}`} className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-slate-700">{item.file}</span>
                    <span
                      className={
                        item.status === "uploaded"
                          ? "text-emerald-700"
                          : item.status === "skipped"
                            ? "text-slate-500"
                            : "text-rose-700"
                      }
                    >
                      {item.status}
                      {item.error ? ` (${item.error})` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">{t("kb.sourcesTitle")}</h2>
            <p className="mt-1 text-xs text-slate-600">{t("kb.sourcesSubtitle")}</p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadAll()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t("kb.refresh")}</span>
            </button>
            {canWrite && (
              <button
                type="button"
                disabled={creating}
                onClick={openCreateSource}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("kb.sourcesNew")}</span>
              </button>
            )}
          </div>
        </div>

        {createOpen && canWrite && (
          <form
            onSubmit={(e) => void handleSubmitSource(e)}
            className="mt-4 grid gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 md:grid-cols-2"
          >
            <label className="space-y-1 text-xs">
              <span className="font-medium text-slate-700">{t("kb.sourcesName")}</span>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("kb.sourcesNamePlaceholder")}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-slate-700">{t("kb.sourcesSpace")}</span>
              <select
                value={targetSpaceId}
                onChange={(e) => setTargetSpaceId(e.target.value)}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                {editingOriginalSpaceId &&
                  !spaces.some((s) => s.space_id === editingOriginalSpaceId) && (
                    <option value={editingOriginalSpaceId}>
                      {editingOriginalSpaceId} ({editingOriginalDataScope ?? ""})
                    </option>
                  )}
                {spaces
                  .filter((s) => !editingSourceId || !editingOriginalDataScope || s.data_scope === editingOriginalDataScope)
                  .map((s) => (
                    <option key={s.space_id} value={s.space_id}>
                      {s.name} ({s.data_scope})
                    </option>
                  ))}
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-slate-700">{t("kb.sourcesKind")}</span>
              <select
                value={kind}
                disabled={Boolean(editingSourceId)}
                onChange={(e) => setKind(e.target.value as IngestSourceKind)}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-100"
              >
                <option value="web_url">{t("kb.sourcesKindWeb")}</option>
                <option value="github">{t("kb.sourcesKindGithub")}</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-slate-700">{t("kb.sourcesSchedule")}</span>
              <select
                value={scheduleSecs}
                onChange={(e) => setScheduleSecs(Number(e.target.value))}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value={0}>{t("kb.sourcesScheduleManual")}</option>
                <option value={3600}>{t("kb.sourcesSchedule1h")}</option>
                <option value={21600}>{t("kb.sourcesSchedule6h")}</option>
                <option value={43200}>{t("kb.sourcesSchedule12h")}</option>
                <option value={86400}>{t("kb.sourcesSchedule24h")}</option>
              </select>
            </label>

            {kind === "web_url" ? (
              <>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesWebMode")}</span>
                  <select
                    value={webMode}
                    onChange={(e) => setWebMode(e.target.value as "single" | "sitemap")}
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="single">{t("kb.sourcesWebModeSingle")}</option>
                    <option value="sitemap">{t("kb.sourcesWebModeSitemap")}</option>
                  </select>
                </label>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesUrl")}</span>
                  <input
                    type="url"
                    required
                    value={webUrl}
                    onChange={(e) => setWebUrl(e.target.value)}
                    placeholder="https://docs.example.com/sitemap.xml"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
                {webMode === "sitemap" && (
                  <>
                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-slate-700">{t("kb.sourcesWebUrlPrefix")}</span>
                      <input
                        type="url"
                        value={webUrlPrefix}
                        onChange={(e) => setWebUrlPrefix(e.target.value)}
                        placeholder="https://docs.example.com/guide/"
                        className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                      />
                    </label>
                    <label className="space-y-1 text-xs">
                      <span className="font-medium text-slate-700">{t("kb.sourcesWebMaxPages")}</span>
                      <input
                        type="number"
                        min={1}
                        max={200}
                        value={webMaxPages}
                        onChange={(e) => setWebMaxPages(Number(e.target.value))}
                        className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                      />
                    </label>
                  </>
                )}
              </>
            ) : (
              <>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesGithubRepo")}</span>
                  <input
                    type="text"
                    required
                    value={ghRepo}
                    onChange={(e) => setGhRepo(e.target.value)}
                    placeholder="owner/repo"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesGithubBranch")}</span>
                  <input
                    type="text"
                    value={ghBranch}
                    onChange={(e) => setGhBranch(e.target.value)}
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesGithubPath")}</span>
                  <input
                    type="text"
                    value={ghPath}
                    onChange={(e) => setGhPath(e.target.value)}
                    placeholder="docs/"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesGithubToken")}</span>
                  <input
                    type="password"
                    value={ghToken}
                    onChange={(e) => setGhToken(e.target.value)}
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 text-xs md:col-span-2">
                  <span className="font-medium text-slate-700">{t("kb.sourcesGithubExtensions")}</span>
                  <input
                    type="text"
                    value={ghExtensions}
                    onChange={(e) => setGhExtensions(e.target.value)}
                    placeholder=".md, .txt, .rst"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
              </>
            )}

            <label className="space-y-1 text-xs">
              <span className="font-medium text-slate-700">{t("kb.sourcesExtraction")}</span>
              <select
                value={extractionMode}
                onChange={(e) => setExtractionMode(e.target.value as IngestExtractionMode)}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="deterministic">{t("kb.sourcesExtractionDet")}</option>
                <option value="llm">{t("kb.sourcesExtractionLlm")}</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium text-slate-700">{t("kb.sourcesDeletePolicy")}</span>
              <select
                value={deletePolicy}
                onChange={(e) => setDeletePolicy(e.target.value as IngestDeletePolicy)}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="keep">{t("kb.sourcesDeleteKeep")}</option>
                <option value="delete">{t("kb.sourcesDeleteRemove")}</option>
              </select>
            </label>

            {extractionMode === "llm" && (
              <>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesLlmEndpoint")}</span>
                  <input
                    type="url"
                    value={llmEndpoint}
                    onChange={(e) => setLlmEndpoint(e.target.value)}
                    placeholder="https://api.openai.com/v1/chat/completions"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 text-xs">
                  <span className="font-medium text-slate-700">{t("kb.sourcesLlmModel")}</span>
                  <input
                    type="text"
                    value={llmModel}
                    onChange={(e) => setLlmModel(e.target.value)}
                    placeholder="deepseek-chat"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 text-xs md:col-span-2">
                  <span className="font-medium text-slate-700">{t("kb.sourcesLlmApiKey")}</span>
                  <input
                    type="password"
                    value={llmApiKey}
                    onChange={(e) => setLlmApiKey(e.target.value)}
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                  />
                </label>
              </>
            )}

            <div className="flex justify-end gap-2 md:col-span-2">
              <label className="mr-auto inline-flex items-center gap-2 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={sourceEnabled}
                  onChange={(e) => setSourceEnabled(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-indigo-600"
                />
                <span>{t("kb.sourcesEnabled")}</span>
              </label>
              <button
                type="button"
                disabled={creating}
                onClick={() => {
                  formSessionRef.current += 1;
                  setCreateOpen(false);
                  resetSourceForm();
                }}
                className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                {t("kb.sourcesJobCancel")}
              </button>
              <button
                type="submit"
                disabled={creating || !name.trim() || !targetSpaceId}
                className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                {editingSourceId ? t("kb.sourcesSaveEdit") : t("kb.sourcesCreateSubmit")}
              </button>
            </div>
          </form>
        )}

        <div className="mt-4 space-y-3">
          {loading ? (
            <p className="text-xs text-slate-500">Loading...</p>
          ) : sources.length === 0 ? (
            <p className="text-xs text-slate-500">{t("kb.sourcesEmpty")}</p>
          ) : (
            sources.map((src) => {
              const probe = probeMessages[src.source_id];
              return (
                <div
                  key={src.source_id}
                  className="rounded-xl border border-slate-200 p-3.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {src.kind === "github" ? (
                        <GitBranch className="h-4 w-4 text-slate-600" />
                      ) : (
                        <Globe className="h-4 w-4 text-indigo-600" />
                      )}
                      <span className="font-semibold text-slate-900">{src.name}</span>
                      <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] text-slate-600">
                        {src.kind}
                      </span>
                      <span className="rounded-full bg-indigo-50 px-2 py-0.5 text-[11px] text-indigo-700">
                        {src.extraction_mode}
                      </span>
                      {src.secret_configured && (
                        <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] text-emerald-700">
                          {t("kb.sourcesSecretSaved")}
                        </span>
                      )}
                    </div>
                    {canWrite && (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={creating}
                          onClick={() => openEditSource(src)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                        >
                          <Pencil className="h-3 w-3" />
                          <span>{t("kb.sourcesEdit")}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleProbe(src.source_id)}
                          className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          {t("kb.sourcesProbe")}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleTriggerSync(src.source_id)}
                          className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-indigo-500"
                        >
                          <Play className="h-3 w-3" />
                          <span>{t("kb.sourcesSyncNow")}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteSource(src.source_id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2 py-1 text-xs text-rose-700 hover:bg-rose-50"
                          aria-label={t("kb.sourcesDelete")}
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    )}
                  </div>
                  <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-slate-500">
                    <span>space: {src.space_id}</span>
                    <span>scope: {src.data_scope}</span>
                    <span>interval: {src.sync_interval_secs}s</span>
                    <span>delete: {src.delete_policy}</span>
                    {src.last_sync_status && <span>last: {src.last_sync_status}</span>}
                  </div>
                  {probe && (
                    <div
                      className={`mt-2 flex items-center gap-1.5 text-xs ${
                        probe.ok ? "text-emerald-700" : "text-rose-700"
                      }`}
                    >
                      {probe.ok ? (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5" />
                      )}
                      <span>
                        {probe.ok
                          ? t("kb.sourcesProbeOk", { message: probe.message })
                          : t("kb.sourcesProbeFail", { message: probe.message })}
                      </span>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
        <h2 className="text-sm font-semibold text-slate-900">{t("kb.sourcesJobsTitle")}</h2>
        {jobs.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">{t("kb.sourcesJobsEmpty")}</p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-[11px] text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Job ID</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Trigger</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">+ / ~ / = / - / !</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {jobs.map((job) => (
                  <tr key={job.job_id}>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-700">{job.job_id}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-600">{job.source_id}</td>
                    <td className="py-2 pr-3">{job.trigger}</td>
                    <td className="py-2 pr-3 font-medium">{job.status}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-600">
                      {job.added_docs}/{job.updated_docs}/{job.skipped_docs}/{job.deleted_docs}/
                      {job.failed_docs}
                    </td>
                    <td className="py-2 text-right">
                      {canWrite && (job.status === "queued" || job.status === "running") && (
                        <button
                          type="button"
                          onClick={() => void handleCancelJob(job.job_id)}
                          className="rounded-lg border border-slate-200 px-2 py-0.5 text-[11px] text-slate-700 hover:bg-slate-50"
                        >
                          {t("kb.sourcesJobCancel")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
