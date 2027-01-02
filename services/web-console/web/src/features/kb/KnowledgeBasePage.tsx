import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
} from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  BookOpen,
  FileUp,
  Pencil,
  Plus,
  RefreshCw,
  Sparkles,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { Pagination } from "../../components/Pagination";
import { useI18n, type MessageKey } from "../../i18n";
import {
  ApiError,
  createEmbeddingJob,
  createKBFolder,
  createKBSpace,
  deleteKBDocument,
  deleteKBFolder,
  deleteKBSpace,
  fetchEmbeddingJobs,
  fetchKBDocumentChunks,
  fetchKBDocumentDetail,
  fetchKBDocuments,
  fetchKBFolders,
  fetchKBSpaces,
  fetchKBStats,
  MAX_LIST_OFFSET,
  moveKBDocumentLocation,
  renameKBFolder,
  updateKBSpace,
  uploadKBDocument,
  upsertKBDocuments,
} from "../../lib/api";
import type {
  DataSensitivity,
  DocumentChunksResponse,
  DocumentStats,
  DocumentSummary,
  DocumentUpsertInput,
  EmbeddingJobRecord,
  KnowledgeFolderRecord,
  KnowledgeSpaceRecord,
} from "../../lib/types";
import { useAuth } from "../auth/AuthContext";
import { KnowledgeSpacesSidebar } from "./KnowledgeSpacesSidebar";
import { KnowledgeSourcesPanel } from "./KnowledgeSourcesPanel";

const BATCH_CHUNK_SIZE = 100;
const DEFAULT_KB_PAGE_SIZE = 20;
const KB_PAGE_SIZE_OPTIONS = [10, 20, 50, 100];
const SENSITIVITIES: DataSensitivity[] = ["public", "internal", "confidential", "restricted"];
const MAX_UPLOAD_FILE_BYTES = 10 * 1024 * 1024;
const ALLOWED_UPLOAD_EXTENSIONS = [".pdf", ".docx", ".md", ".markdown", ".html", ".htm", ".txt"];

function isAllowedUploadFile(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  return ALLOWED_UPLOAD_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function parseBatchText(raw: string): DocumentUpsertInput[] | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    if (trimmed.startsWith("[")) {
      const parsed = JSON.parse(trimmed) as unknown;
      return Array.isArray(parsed) ? (parsed as DocumentUpsertInput[]) : null;
    }
    if (trimmed.startsWith("{")) {
      // Try single JSON object with { documents: [...] } first, otherwise JSONL.
      try {
        const parsed = JSON.parse(trimmed) as { documents?: unknown } | DocumentUpsertInput;
        if (
          parsed &&
          typeof parsed === "object" &&
          "documents" in parsed &&
          Array.isArray(parsed.documents)
        ) {
          return parsed.documents as DocumentUpsertInput[];
        }
        return [parsed as DocumentUpsertInput];
      } catch {
        const lines = trimmed
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean);
        const items: DocumentUpsertInput[] = [];
        for (const line of lines) {
          items.push(JSON.parse(line) as DocumentUpsertInput);
        }
        return items.length > 0 ? items : null;
      }
    }
  } catch {
    return null;
  }
  return null;
}

export function KnowledgeBasePage() {
  const { t, locale } = useI18n();
  const { identity, hasPermission } = useAuth();

  const canWrite = hasPermission("documents:write");
  const canDelete = hasPermission("documents:delete");
  const scopes = identity?.data_scopes ?? [];

  const [stats, setStats] = useState<DocumentStats | null>(null);
  const [items, setItems] = useState<DocumentSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(DEFAULT_KB_PAGE_SIZE);
  const [loading, setLoading] = useState(true);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [auditWarning, setAuditWarning] = useState(false);
  const [backfillMsg, setBackfillMsg] = useState<string | null>(null);
  const [backfilling, setBackfilling] = useState(false);
  const [recentJobs, setRecentJobs] = useState<EmbeddingJobRecord[]>([]);
  const loadSeqRef = useRef(0);

  // Filters
  const [filterScope, setFilterScope] = useState("");
  const [spaces, setSpaces] = useState<KnowledgeSpaceRecord[]>([]);
  const [folders, setFolders] = useState<KnowledgeFolderRecord[]>([]);
  const [selectedSpaceId, setSelectedSpaceId] = useState("");
  const [selectedFolderId, setSelectedFolderId] = useState("");
  const [kbTab, setKbTab] = useState<"documents" | "sources">("documents");
  const [filterSensitivity, setFilterSensitivity] = useState("");
  const [filterKeyword, setFilterKeyword] = useState("");

  // Move document modal state
  const [movingDoc, setMovingDoc] = useState<DocumentSummary | null>(null);
  const [moveTargetSpaceId, setMoveTargetSpaceId] = useState("");
  const [moveTargetFolderId, setMoveTargetFolderId] = useState("");
  const [moveFolders, setMoveFolders] = useState<KnowledgeFolderRecord[]>([]);
  const [moving, setMoving] = useState(false);

  // Editor modal state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingExisting, setEditingExisting] = useState(false);
  const [docId, setDocId] = useState("");
  const [docScope, setDocScope] = useState(scopes[0] ?? "docs");
  const [docOriginalScope, setDocOriginalScope] = useState("");
  const [docSpaceId, setDocSpaceId] = useState<string | undefined>(undefined);
  const [docFolderId, setDocFolderId] = useState<string | undefined>(undefined);
  const [docSensitivity, setDocSensitivity] = useState<DataSensitivity>("internal");
  const [docTitle, setDocTitle] = useState("");
  const [docContent, setDocContent] = useState("");
  const [docMetadata, setDocMetadata] = useState("{}");
  const [saving, setSaving] = useState(false);
  const [editorError, setEditorError] = useState<string | null>(null);

  // Batch import modal state
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importing, setImporting] = useState(false);
  const [importProgress, setImportProgress] = useState<{ current: number; total: number } | null>(
    null,
  );
  const [importSummary, setImportSummary] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importFailures, setImportFailures] = useState<Array<{ batch: number; code: string }>>([]);

  // Unstructured file upload modal state
  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadScope, setUploadScope] = useState(scopes[0] ?? "docs");
  const [uploadSensitivity, setUploadSensitivity] = useState<DataSensitivity>("internal");
  const [uploadDocId, setUploadDocId] = useState("");
  const [uploadTitle, setUploadTitle] = useState("");
  const [uploadDragging, setUploadDragging] = useState(false);
  const [uploadChunkPreset, setUploadChunkPreset] = useState<
    "default" | "compact" | "standard" | "long" | "custom"
  >("default");
  const [uploadChunkMax, setUploadChunkMax] = useState("1000");
  const [uploadChunkOverlap, setUploadChunkOverlap] = useState("150");
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadResultMsg, setUploadResultMsg] = useState<string | null>(null);
  const [chunksDoc, setChunksDoc] = useState<DocumentSummary | null>(null);
  const [chunksData, setChunksData] = useState<DocumentChunksResponse | null>(null);
  const [chunksPage, setChunksPage] = useState(1);
  const [chunksLoading, setChunksLoading] = useState(false);
  const [chunksError, setChunksError] = useState<string | null>(null);
  const uploadFileInputRef = useRef<HTMLInputElement | null>(null);

  // Delete confirmation state
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const importFileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!pendingDeleteId && !editorOpen && !importOpen && !uploadOpen) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (pendingDeleteId && !deleting) {
        setPendingDeleteId(null);
      } else if (editorOpen && !saving) {
        setEditorOpen(false);
      } else if (importOpen && !importing) {
        setImportOpen(false);
      } else if (uploadOpen && !uploading) {
        setUploadOpen(false);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [deleting, editorOpen, importOpen, importing, pendingDeleteId, saving, uploadOpen, uploading]);

  const handleInsertImportSample = () => {
    const defaultScope = scopes[0] ?? "docs";
    const sample: DocumentUpsertInput[] = [
      {
        id: "doc-sample-01",
        data_scope: defaultScope,
        title: "Sample Runbook",
        content: "Step-by-step operational procedure for graceful service drain and health checks.",
        sensitivity: "internal",
        metadata: { source: "runbook" },
      },
      {
        id: "doc-sample-02",
        data_scope: defaultScope,
        title: "Sample FAQ",
        content: "Frequently asked questions covering tenant ACL isolation and quota limits.",
        sensitivity: "public",
        metadata: { source: "faq" },
      },
    ];
    setImportText(JSON.stringify(sample, null, 2));
    setImportError(null);
  };

  const handleImportFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      setImportText(text);
      setImportError(null);
    } catch {
      setImportError(t("kb.importFileReadError"));
    }
  };

  const loadSpacesAndFolders = useCallback(async () => {
    try {
      const list = await fetchKBSpaces(filterScope || undefined);
      setSpaces(list);
      if (selectedSpaceId && !list.some((s) => s.space_id === selectedSpaceId)) {
        setSelectedSpaceId("");
        setSelectedFolderId("");
        setFolders([]);
      } else if (selectedSpaceId) {
        const flds = await fetchKBFolders(selectedSpaceId);
        setFolders(flds);
      } else {
        setFolders([]);
      }
    } catch {
      setSpaces([]);
      setFolders([]);
    }
  }, [filterScope, selectedSpaceId]);

  useEffect(() => {
    void loadSpacesAndFolders();
  }, [loadSpacesAndFolders]);

  useEffect(() => {
    if (!movingDoc || !moveTargetSpaceId) {
      setMoveFolders([]);
      return;
    }
    void fetchKBFolders(moveTargetSpaceId)
      .then(setMoveFolders)
      .catch(() => setMoveFolders([]));
  }, [moveTargetSpaceId, movingDoc]);

  const loadData = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    const offset = (page - 1) * pageSize;
    setLoading(true);
    setErrorBanner(null);
    try {
      const [statsRes, pageRes] = await Promise.all([
        fetchKBStats(),
        fetchKBDocuments({
          dataScope: filterScope || undefined,
          spaceId: selectedSpaceId || undefined,
          folderId: selectedFolderId || undefined,
          includeSubfolders: Boolean(selectedFolderId),
          sensitivity: filterSensitivity || undefined,
          q: filterKeyword.trim() || undefined,
          offset,
          limit: pageSize,
        }),
      ]);
      if (seq !== loadSeqRef.current) return;
      setStats(statsRes);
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
      try {
        const jobs = await fetchEmbeddingJobs(identity?.tenant_id, 5);
        if (seq === loadSeqRef.current) {
          setRecentJobs(jobs);
        }
      } catch {
        if (seq === loadSeqRef.current) {
          setRecentJobs([]);
        }
      }
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorBanner(t("kb.errorGeneric", { code }));
    } finally {
      if (seq === loadSeqRef.current) {
        setLoading(false);
      }
    }
  }, [
    filterKeyword,
    filterScope,
    filterSensitivity,
    identity?.tenant_id,
    page,
    pageSize,
    selectedFolderId,
    selectedSpaceId,
    t,
  ]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const openCreateModal = () => {
    setEditingExisting(false);
    setDocId("");
    setDocScope(scopes[0] ?? "docs");
    setDocOriginalScope("");
    setDocSpaceId(selectedSpaceId || undefined);
    setDocFolderId(selectedFolderId || undefined);
    setDocSensitivity("internal");
    setDocTitle("");
    setDocContent("");
    setDocMetadata("{}");
    setEditorError(null);
    setEditorOpen(true);
  };

  const loadDocChunks = useCallback(async (doc: DocumentSummary, pageNum: number) => {
    setChunksDoc(doc);
    setChunksPage(pageNum);
    setChunksLoading(true);
    setChunksError(null);
    try {
      const res = await fetchKBDocumentChunks(doc.id, {
        limit: 20,
        offset: (pageNum - 1) * 20,
      });
      setChunksData(res);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setChunksError(t("kb.errorGeneric", { code }));
    } finally {
      setChunksLoading(false);
    }
  }, [t]);

  const openEditModal = async (summary: DocumentSummary) => {
    setEditorError(null);
    try {
      const detail = await fetchKBDocumentDetail(summary.id);
      setEditingExisting(true);
      setDocId(detail.id);
      setDocScope(detail.data_scope);
      setDocOriginalScope(detail.data_scope);
      setDocSpaceId(detail.space_id || summary.space_id || undefined);
      setDocFolderId(detail.folder_id ?? undefined);
      setDocSensitivity(detail.sensitivity);
      setDocTitle(detail.title);
      setDocContent(detail.content);
      setDocMetadata(JSON.stringify(detail.metadata ?? {}, null, 2));
      setEditorOpen(true);
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorBanner(t("kb.errorGeneric", { code }));
    }
  };

  const handleSaveDoc = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setEditorError(null);
    const metadata: Record<string, string> = {};
    if (docMetadata.trim()) {
      try {
        const parsed = JSON.parse(docMetadata) as Record<string, unknown>;
        for (const [k, v] of Object.entries(parsed)) {
          metadata[k] = String(v);
        }
      } catch {
        setEditorError(t("kb.importParseError"));
        return;
      }
    }
    setSaving(true);
    try {
      const res = await upsertKBDocuments([
        {
          id: docId.trim(),
          data_scope: docScope,
          space_id: editingExisting
            ? docScope === docOriginalScope
              ? docSpaceId
              : undefined
            : selectedSpaceId || undefined,
          folder_id: editingExisting
            ? docScope === docOriginalScope
              ? docFolderId
              : undefined
            : selectedFolderId || undefined,
          sensitivity: docSensitivity,
          title: docTitle.trim(),
          content: docContent,
          metadata,
        },
      ]);
      if (res.audit_warning) {
        setAuditWarning(true);
      }
      setEditorOpen(false);
      await loadData();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setEditorError(t("kb.conflictError"));
      } else {
        const code = err instanceof ApiError ? err.code : "network_error";
        setEditorError(t("kb.errorGeneric", { code }));
      }
    } finally {
      setSaving(false);
    }
  };

  const handleChunkedImport = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setImportError(null);
    setImportSummary(null);
    setImportFailures([]);
    const docs = parseBatchText(importText);
    if (!docs || docs.length === 0) {
      setImportError(t("kb.importParseError"));
      return;
    }
    const totalChunks = Math.ceil(docs.length / BATCH_CHUNK_SIZE);
    setImporting(true);
    let succeeded = 0;
    const failures: Array<{ batch: number; code: string }> = [];
    let sawAuditWarn = false;
    for (let idx = 0; idx < totalChunks; idx++) {
      setImportProgress({ current: idx + 1, total: totalChunks });
      const chunk = docs.slice(idx * BATCH_CHUNK_SIZE, (idx + 1) * BATCH_CHUNK_SIZE);
      try {
        const res = await upsertKBDocuments(chunk);
        succeeded += res.count ?? chunk.length;
        if (res.audit_warning) {
          sawAuditWarn = true;
        }
      } catch (err) {
        const code = err instanceof ApiError ? err.code : "network_error";
        failures.push({ batch: idx + 1, code });
      }
    }
    if (sawAuditWarn) {
      setAuditWarning(true);
    }
    setImporting(false);
    setImportProgress(null);
    setImportFailures(failures);
    setImportSummary(t("kb.importSummary", { succeeded, failed: failures.length }));
    await loadData();
  };

  const handleConfirmDelete = async () => {
    if (!pendingDeleteId) return;
    setDeleting(true);
    try {
      const res = await deleteKBDocument(pendingDeleteId);
      if (res.audit_warning) {
        setAuditWarning(true);
      }
      setPendingDeleteId(null);
      await loadData();
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorBanner(t("kb.errorGeneric", { code }));
    } finally {
      setDeleting(false);
    }
  };

  const handleBackfillMissing = async () => {
    setBackfilling(true);
    setBackfillMsg(null);
    try {
      const res = await createEmbeddingJob({
        tenant_id: identity?.tenant_id,
        data_scope: filterScope || undefined,
        mode: "missing_only",
      });
      setBackfillMsg(t("kb.backfillStarted", { jobId: res.job.job_id }));
      setRecentJobs((prev) => [res.job, ...prev.filter((j) => j.job_id !== res.job.job_id)].slice(0, 5));
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "network_error";
      setErrorBanner(t("kb.backfillUnavailable", { code }));
    } finally {
      setBackfilling(false);
    }
  };

  const selectCandidateUploadFile = (file: File | null | undefined) => {
    setUploadResultMsg(null);
    if (!file) return;
    if (!isAllowedUploadFile(file.name)) {
      setUploadFile(null);
      setUploadError(t("kb.uploadUnsupportedExt"));
      return;
    }
    if (file.size > MAX_UPLOAD_FILE_BYTES) {
      setUploadFile(null);
      setUploadError(t("kb.uploadTooLarge"));
      return;
    }
    setUploadError(null);
    setUploadFile(file);
  };

  const handleUploadFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    selectCandidateUploadFile(file);
  };

  const handleUploadDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setUploadDragging(false);
    selectCandidateUploadFile(event.dataTransfer.files?.[0]);
  };

  const handleUploadSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setUploadError(null);
    setUploadResultMsg(null);
    if (!uploadFile) {
      setUploadError(t("kb.uploadNoFile"));
      return;
    }
    let chunkMaxChars: number | undefined;
    let chunkOverlapChars: number | undefined;
    if (uploadChunkPreset === "compact") {
      chunkMaxChars = 500;
      chunkOverlapChars = 80;
    } else if (uploadChunkPreset === "standard") {
      chunkMaxChars = 1000;
      chunkOverlapChars = 150;
    } else if (uploadChunkPreset === "long") {
      chunkMaxChars = 2000;
      chunkOverlapChars = 250;
    } else if (uploadChunkPreset === "custom") {
      const parsedMax = Number.parseInt(uploadChunkMax, 10);
      const parsedOverlap = Number.parseInt(uploadChunkOverlap, 10);
      if (
        !Number.isFinite(parsedMax) ||
        parsedMax < 100 ||
        parsedMax > 4000 ||
        !Number.isFinite(parsedOverlap) ||
        parsedOverlap < 0 ||
        parsedOverlap > 1000 ||
        parsedOverlap >= parsedMax
      ) {
        setUploadError(t("kb.chunkInvalid"));
        return;
      }
      chunkMaxChars = parsedMax;
      chunkOverlapChars = parsedOverlap;
    }
    setUploading(true);
    try {
      const res = await uploadKBDocument({
        file: uploadFile,
        dataScope: uploadScope || scopes[0] || "docs",
        spaceId: selectedSpaceId || undefined,
        folderId: selectedFolderId || undefined,
        sensitivity: uploadSensitivity,
        id: uploadDocId.trim() || undefined,
        title: uploadTitle.trim() || undefined,
        chunkMaxChars,
        chunkOverlapChars,
      });
      if (res.audit_warning) {
        setAuditWarning(true);
      }
      setUploadResultMsg(
        res.skipped
          ? t("kb.uploadSkipped", { id: res.document_id, chunks: res.chunk_count })
          : t("kb.uploadSuccess", { id: res.document_id, chunks: res.chunk_count }),
      );
      setUploadFile(null);
      setUploadDocId("");
      setUploadTitle("");
      await loadData();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === "ocr_not_supported") {
          setUploadError(t("kb.uploadOcrNotSupported"));
        } else if (err.code === "file_too_large" || err.status === 413) {
          setUploadError(t("kb.uploadTooLarge"));
        } else if (err.code === "unsupported_format") {
          setUploadError(t("kb.uploadUnsupportedExt"));
        } else if (err.status === 409) {
          setUploadError(t("kb.conflictError"));
        } else {
          setUploadError(t("kb.errorGeneric", { code: err.code }));
        }
      } else {
        setUploadError(t("kb.errorGeneric", { code: "network_error" }));
      }
    } finally {
      setUploading(false);
    }
  };

  const embedPct =
    stats && stats.total_documents > 0
      ? Math.round((stats.embedded_documents / stats.total_documents) * 100)
      : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t("kb.title")}</h1>
          <p className="mt-1 text-sm text-slate-600">{t("kb.subtitle")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadData()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t("kb.refresh")}</span>
          </button>
          {canWrite && (
            <>
              <button
                type="button"
                onClick={() => {
                  setUploadFile(null);
                  setUploadScope(scopes[0] ?? "docs");
                  setUploadSensitivity("internal");
                  setUploadDocId("");
                  setUploadTitle("");
                  setUploadError(null);
                  setUploadResultMsg(null);
                  setUploadOpen(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-200 bg-indigo-50 px-3 py-2 text-xs font-medium text-indigo-700 hover:bg-indigo-100"
              >
                <FileUp className="h-3.5 w-3.5" />
                <span>{t("kb.uploadFile")}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setImportError(null);
                  setImportSummary(null);
                  setImportFailures([]);
                  setImportOpen(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
              >
                <Upload className="h-3.5 w-3.5" />
                <span>{t("kb.batchImport")}</span>
              </button>
              <button
                type="button"
                onClick={openCreateModal}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("kb.newDoc")}</span>
              </button>
            </>
          )}
        </div>
      </div>

      <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100/80 p-1 text-xs font-medium">
        <button
          type="button"
          onClick={() => setKbTab("documents")}
          className={`rounded-lg px-3 py-1.5 transition-colors ${
            kbTab === "documents"
              ? "bg-white text-slate-900 shadow-xs"
              : "text-slate-600 hover:text-slate-900"
          }`}
        >
          {t("kb.tabDocuments")}
        </button>
        <button
          type="button"
          onClick={() => setKbTab("sources")}
          className={`rounded-lg px-3 py-1.5 transition-colors ${
            kbTab === "sources"
              ? "bg-white text-slate-900 shadow-xs"
              : "text-slate-600 hover:text-slate-900"
          }`}
        >
          {t("kb.tabSources")}
        </button>
      </div>

      {kbTab === "sources" ? (
        <KnowledgeSourcesPanel
          spaces={spaces}
          scopes={scopes}
          selectedSpaceId={selectedSpaceId}
          selectedFolderId={selectedFolderId}
          canWrite={canWrite}
          onSynced={() => {
            void loadData();
            void loadSpacesAndFolders();
          }}
        />
      ) : (
        <>

      {auditWarning && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
          <span>{t("kb.auditWarning")}</span>
        </div>
      )}

      {errorBanner && (
        <div
          role="alert"
          className="rounded-2xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800"
        >
          {errorBanner}
        </div>
      )}

      {backfillMsg && (
        <div
          role="status"
          className="rounded-2xl border border-emerald-200 bg-emerald-50 p-4 text-xs font-medium text-emerald-800"
        >
          {backfillMsg}
        </div>
      )}

      {recentJobs.length > 0 && (
        <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
          <div className="text-xs font-semibold text-slate-700">{t("kb.jobsTitle")}</div>
          <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {recentJobs.map((job) => (
              <div
                key={job.job_id}
                className="rounded-xl border border-slate-100 bg-slate-50 px-3 py-2 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono font-medium text-slate-800">{job.job_id}</span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                      job.status === "completed"
                        ? "bg-emerald-50 text-emerald-700"
                        : job.status === "failed"
                          ? "bg-rose-50 text-rose-700"
                          : "bg-indigo-50 text-indigo-700"
                    }`}
                  >
                    {job.status}
                  </span>
                </div>
                <div className="mt-1 text-[11px] text-slate-500">
                  {t("kb.jobsProgress", {
                    processed: job.processed_docs,
                    total: job.total_docs,
                    failed: job.failed_docs,
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {stats && (
        <div className="grid gap-4 sm:grid-cols-3">
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-slate-500">{t("kb.statsTotal")}</div>
            <div className="mt-1 text-2xl font-semibold text-slate-900">{stats.total_documents}</div>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-medium text-slate-500">{t("kb.statsEmbedded")}</div>
              {canWrite && stats.embedded_documents < stats.total_documents && (
                <button
                  type="button"
                  disabled={backfilling}
                  onClick={() => void handleBackfillMissing()}
                  className="rounded-lg border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-60"
                >
                  {t("kb.backfillButton")}
                </button>
              )}
            </div>
            <div className="mt-1 text-2xl font-semibold text-emerald-700">
              {stats.embedded_documents} ({embedPct}%)
            </div>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <div className="text-xs font-medium text-slate-500">{t("kb.statsScopes")}</div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {stats.by_data_scope.map((sc) => (
                <span
                  key={sc.data_scope}
                  className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700"
                >
                  {sc.data_scope}: {sc.total_documents}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-end gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
        <label className="text-xs font-medium text-slate-700">
          {t("kb.filterScope")}
          <select
            value={filterScope}
            onChange={(e) => {
              setFilterScope(e.target.value);
              setPage(1);
            }}
            className="mt-1 block rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
          >
            <option value="">{t("kb.filterAll")}</option>
            {scopes.map((sc) => (
              <option key={sc} value={sc}>
                {sc}
              </option>
            ))}
          </select>
        </label>

        <label className="text-xs font-medium text-slate-700">
          {t("kb.filterSensitivity")}
          <select
            value={filterSensitivity}
            onChange={(e) => {
              setFilterSensitivity(e.target.value);
              setPage(1);
            }}
            className="mt-1 block rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm text-slate-900"
          >
            <option value="">{t("kb.filterAll")}</option>
            {SENSITIVITIES.map((s) => (
              <option key={s} value={s}>
                {t(`sensitivity.${s}` as MessageKey)}
              </option>
            ))}
          </select>
        </label>

        <label className="min-w-[200px] flex-1 text-xs font-medium text-slate-700">
          {t("kb.filterKeyword")}
          <input
            type="text"
            value={filterKeyword}
            onChange={(e) => {
              setFilterKeyword(e.target.value);
              setPage(1);
            }}
            placeholder={t("kb.filterKeywordPlaceholder")}
            className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-900"
          />
        </label>
      </div>

      <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs">
        <div className="flex flex-col gap-4 p-4 lg:flex-row lg:items-start">
          <KnowledgeSpacesSidebar
            scopes={scopes}
            spaces={spaces}
            folders={folders}
            selectedSpaceId={selectedSpaceId}
            selectedFolderId={selectedFolderId}
            canWrite={canWrite}
            onSelectSpace={(sid) => {
              setSelectedSpaceId(sid);
              setPage(1);
            }}
            onSelectFolder={(fid) => {
              setSelectedFolderId(fid);
              setPage(1);
            }}
            onCreateSpace={async (payload) => {
              try {
                await createKBSpace(payload);
                await loadSpacesAndFolders();
              } catch (err) {
                const code = err instanceof ApiError ? err.code : "network_error";
                setErrorBanner(t("kb.errorGeneric", { code }));
              }
            }}
            onUpdateSpace={async (spaceId, payload) => {
              setErrorBanner(null);
              try {
                await updateKBSpace(spaceId, payload);
                await loadSpacesAndFolders();
              } catch (err) {
                const code = err instanceof ApiError ? err.code : "network_error";
                setErrorBanner(t("kb.errorGeneric", { code }));
                throw err;
              }
            }}
            onDeleteSpace={async (spaceId) => {
              try {
                await deleteKBSpace(spaceId);
                if (selectedSpaceId === spaceId) {
                  setSelectedSpaceId("");
                  setSelectedFolderId("");
                }
                await loadSpacesAndFolders();
              } catch (err) {
                const code = err instanceof ApiError ? err.code : "network_error";
                setErrorBanner(t("kb.errorGeneric", { code }));
              }
            }}
            onCreateFolder={async (spaceId, name, parentId) => {
              try {
                await createKBFolder(spaceId, { name, parent_id: parentId });
                await loadSpacesAndFolders();
              } catch (err) {
                const code = err instanceof ApiError ? err.code : "network_error";
                setErrorBanner(t("kb.errorGeneric", { code }));
              }
            }}
            onRenameFolder={async (spaceId, folderId, newName) => {
              try {
                await renameKBFolder(spaceId, folderId, newName);
                await loadSpacesAndFolders();
              } catch (err) {
                const code = err instanceof ApiError ? err.code : "network_error";
                setErrorBanner(t("kb.errorGeneric", { code }));
              }
            }}
            onDeleteFolder={async (spaceId, folderId) => {
              try {
                await deleteKBFolder(spaceId, folderId);
                if (selectedFolderId === folderId) {
                  setSelectedFolderId("");
                }
                await loadSpacesAndFolders();
              } catch (err) {
                const code = err instanceof ApiError ? err.code : "network_error";
                setErrorBanner(t("kb.errorGeneric", { code }));
              }
            }}
          />
          <div className="min-w-0 flex-1">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
          <thead className="bg-slate-50 text-xs font-semibold text-slate-600">
            <tr>
              <th className="px-4 py-3">{t("kb.tableId")}</th>
              <th className="px-4 py-3">{t("kb.tableTitle")}</th>
              <th className="px-4 py-3">{t("kb.tableScope")}</th>
              <th className="px-4 py-3">{t("kb.tableSensitivity")}</th>
              <th className="px-4 py-3">{t("kb.tableEmbedding")}</th>
              <th className="px-4 py-3">{t("kb.tableUpdatedAt")}</th>
              <th className="px-4 py-3 text-right">{t("kb.tableActions")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                  {t("app.loading")}
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  <BookOpen className="mx-auto mb-2 h-6 w-6 text-slate-300" />
                  {t("kb.empty")}
                </td>
              </tr>
            ) : (
              items.map((doc) => (
                <tr key={doc.id} className="hover:bg-slate-50/70">
                  <td className="px-4 py-3 font-mono text-xs text-slate-700">{doc.id}</td>
                  <td className="max-w-xs truncate px-4 py-3 font-medium text-slate-900">
                    {doc.title}
                  </td>
                  <td className="px-4 py-3">
                    <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
                      {doc.data_scope}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {t(`sensitivity.${doc.sensitivity}` as MessageKey)}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">
                    {doc.has_embedding ? (
                      <span className="text-emerald-700">
                        {t("kb.embeddedYes", { dims: doc.embedding_dims })}
                      </span>
                    ) : (
                      <span className="text-slate-400">{t("kb.embeddedNo")}</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500">
                    {new Date(doc.updated_at).toLocaleString(locale)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void loadDocChunks(doc, 1)}
                        className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50 px-2.5 py-1 text-xs font-medium text-indigo-700 hover:bg-indigo-100"
                      >
                        <span>{t("kb.tabChunks")}</span>
                      </button>
                      {canWrite && spaces.length > 0 && (
                        <button
                          type="button"
                          onClick={() => {
                            setMovingDoc(doc);
                            setMoveTargetSpaceId(doc.space_id || spaces[0]?.space_id || "");
                            setMoveTargetFolderId(doc.folder_id || "");
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <span>{t("kb.moveDocument")}</span>
                        </button>
                      )}
                      {canWrite && (
                        <button
                          type="button"
                          onClick={() => void openEditModal(doc)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
                        >
                          <Pencil className="h-3 w-3" />
                          <span>{t("kb.edit")}</span>
                        </button>
                      )}
                      {canDelete && (
                        <button
                          type="button"
                          onClick={() => setPendingDeleteId(doc.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>{t("kb.delete")}</span>
                        </button>
                      )}
                    </div>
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
          pageSizeOptions={KB_PAGE_SIZE_OPTIONS}
          loading={loading}
          onPageChange={setPage}
          onPageSizeChange={(nextSize) => {
            setPageSize(nextSize);
            setPage(1);
          }}
        />
          </div>
        </div>
      </div>

      {movingDoc && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget && !moving) {
              setMovingDoc(null);
            }
          }}
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-lg">
            <h3 className="text-base font-semibold text-slate-900">{t("kb.moveTitle")}</h3>
            <div className="mt-4 space-y-3">
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.moveTargetSpace")}
                <select
                  aria-label={t("kb.moveTargetSpace")}
                  value={moveTargetSpaceId}
                  onChange={(e) => {
                    setMoveTargetSpaceId(e.target.value);
                    setMoveTargetFolderId("");
                  }}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-900"
                >
                  {spaces.map((sp) => (
                    <option key={sp.space_id} value={sp.space_id}>
                      {sp.name} ({sp.data_scope})
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.moveTargetFolder")}
                <select
                  aria-label={t("kb.moveTargetFolder")}
                  value={moveTargetFolderId}
                  onChange={(e) => setMoveTargetFolderId(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-900"
                >
                  <option value="">{t("kb.rootFolder")}</option>
                  {moveFolders.map((fld) => (
                    <option key={fld.folder_id} value={fld.folder_id}>
                      {fld.path}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                disabled={moving}
                onClick={() => setMovingDoc(null)}
                className="rounded-lg border border-slate-300 px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={moving || !moveTargetSpaceId}
                onClick={async () => {
                  setMoving(true);
                  try {
                    await moveKBDocumentLocation(movingDoc.id, {
                      space_id: moveTargetSpaceId,
                      folder_id: moveTargetFolderId || null,
                    });
                    setMovingDoc(null);
                    await Promise.all([loadData(), loadSpacesAndFolders()]);
                  } catch (err) {
                    const code = err instanceof ApiError ? err.code : "network_error";
                    setErrorBanner(t("kb.errorGeneric", { code }));
                  } finally {
                    setMoving(false);
                  }
                }}
                className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                {t("kb.moveConfirm")}
              </button>
            </div>
          </div>
        </div>
      )}
      </>
      )}

      {pendingDeleteId && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget && !deleting) {
              setPendingDeleteId(null);
            }
          }}
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-lg">
            <p className="text-sm text-slate-800">
              {t("kb.confirmDeletePrompt", { id: pendingDeleteId })}
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setPendingDeleteId(null)}
                className="rounded-xl border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmDelete()}
                className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-60"
              >
                {t("kb.confirmDeleteButton")}
              </button>
            </div>
          </div>
        </div>
      )}

      {editorOpen && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget && !saving) {
              setEditorOpen(false);
            }
          }}
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <form
            onSubmit={handleSaveDoc}
            className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl bg-white p-6 shadow-xl"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">
                {editingExisting
                  ? t("kb.editorEditTitle", { id: docId })
                  : t("kb.editorCreateTitle")}
              </h2>
              <button
                type="button"
                onClick={() => setEditorOpen(false)}
                className="rounded p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-3">
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.fieldId")}
                <input
                  type="text"
                  required
                  disabled={editingExisting}
                  value={docId}
                  onChange={(e) => setDocId(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-100"
                />
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs font-medium text-slate-700">
                  {t("kb.fieldScope")}
                  <select
                    value={docScope}
                    onChange={(e) => setDocScope(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    {scopes.map((sc) => (
                      <option key={sc} value={sc}>
                        {sc}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs font-medium text-slate-700">
                  {t("kb.fieldSensitivity")}
                  <select
                    value={docSensitivity}
                    onChange={(e) => setDocSensitivity(e.target.value as DataSensitivity)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    {SENSITIVITIES.map((s) => (
                      <option key={s} value={s}>
                        {t(`sensitivity.${s}` as MessageKey)}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              {docSensitivity === "restricted" && (
                <p className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
                  {t("kb.restrictedNotice")}
                </p>
              )}

              <label className="block text-xs font-medium text-slate-700">
                {t("kb.fieldTitle")}
                <input
                  type="text"
                  required
                  value={docTitle}
                  onChange={(e) => setDocTitle(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>

              <label className="block text-xs font-medium text-slate-700">
                {t("kb.fieldContent")}
                <textarea
                  rows={5}
                  required
                  value={docContent}
                  onChange={(e) => setDocContent(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                />
              </label>

              <label className="block text-xs font-medium text-slate-700">
                {t("kb.fieldMetadata")}
                <textarea
                  rows={5}
                  value={docMetadata}
                  onChange={(e) => setDocMetadata(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs"
                />
              </label>

              {editorError && (
                <p role="alert" className="text-xs font-medium text-rose-600">
                  {editorError}
                </p>
              )}
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setEditorOpen(false)}
                className="rounded-xl border border-slate-300 px-4 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="submit"
                disabled={saving}
                className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                {saving ? t("kb.saving") : t("kb.save")}
              </button>
            </div>
          </form>
        </div>
      )}

      {importOpen && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget && !importing) {
              setImportOpen(false);
            }
          }}
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <form
            onSubmit={handleChunkedImport}
            className="w-full max-w-xl rounded-2xl bg-white p-6 shadow-xl"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">{t("kb.importTitle")}</h2>
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                className="rounded p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-1 text-xs text-slate-500">{t("kb.importHint")}</p>
            <p className="mt-1 font-mono text-[11px] text-slate-400">
              {t("kb.importSchemaHint")}
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleInsertImportSample}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
              >
                <Sparkles className="h-3.5 w-3.5 text-indigo-600" />
                <span>{t("kb.importInsertSample")}</span>
              </button>
              <button
                type="button"
                onClick={() => importFileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <FileUp className="h-3.5 w-3.5 text-slate-500" />
                <span>{t("kb.importUploadFile")}</span>
              </button>
              <input
                ref={importFileInputRef}
                type="file"
                accept=".json,.jsonl,application/json,text/plain"
                onChange={(e) => void handleImportFileChange(e)}
                className="hidden"
              />
            </div>
            <textarea
              rows={8}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder={t("kb.importPlaceholder")}
              className="mt-3 block w-full rounded-xl border border-slate-300 p-3 font-mono text-xs"
            />
            {importError && (
              <p role="alert" className="mt-2 text-xs font-medium text-rose-600">
                {importError}
              </p>
            )}
            {importSummary && (
              <p
                role="status"
                className={`mt-2 text-xs font-medium ${
                  importFailures.length > 0 ? "text-amber-700" : "text-emerald-700"
                }`}
              >
                {importSummary}
              </p>
            )}
            {importFailures.length > 0 && (
              <ul
                role="alert"
                className="mt-2 max-h-28 space-y-1 overflow-y-auto rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
              >
                {importFailures.map((item) => (
                  <li key={`${item.batch}-${item.code}`} className="font-mono">
                    {t("kb.importBatchError", { batch: item.batch, code: item.code })}
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                className="rounded-xl border border-slate-300 px-4 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="submit"
                disabled={importing}
                className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                {importing && importProgress
                  ? t("kb.importing", importProgress)
                  : t("kb.importStart")}
              </button>
            </div>
          </form>
        </div>
      )}

      {uploadOpen && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget && !uploading) {
              setUploadOpen(false);
            }
          }}
          className="fixed inset-0 z-30 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <form
            onSubmit={handleUploadSubmit}
            className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl bg-white p-6 shadow-xl"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">{t("kb.uploadTitle")}</h2>
              <button
                type="button"
                onClick={() => {
                  if (!uploading) setUploadOpen(false);
                }}
                className="rounded p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-1 text-xs text-slate-500">{t("kb.uploadHint")}</p>

            <div
              onDragOver={(e) => {
                e.preventDefault();
                setUploadDragging(true);
              }}
              onDragLeave={() => setUploadDragging(false)}
              onDrop={handleUploadDrop}
              onClick={() => uploadFileInputRef.current?.click()}
              className={`mt-4 flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed p-6 text-center transition ${
                uploadDragging
                  ? "border-indigo-500 bg-indigo-50/70"
                  : "border-slate-300 bg-slate-50/70 hover:border-indigo-400 hover:bg-indigo-50/30"
              }`}
            >
              <FileUp className="h-7 w-7 text-indigo-500" />
              <p className="mt-2 text-xs font-medium text-slate-700">{t("kb.uploadDropPrompt")}</p>
              <p className="mt-1 text-[11px] text-slate-500">{t("kb.uploadSupportedFormats")}</p>
              {uploadFile && (
                <p className="mt-2 rounded-lg bg-indigo-100 px-2.5 py-1 font-mono text-xs font-medium text-indigo-900">
                  {t("kb.uploadSelectedFile", {
                    name: uploadFile.name,
                    size: formatByteSize(uploadFile.size),
                  })}
                </p>
              )}
              <input
                ref={uploadFileInputRef}
                data-testid="kb-upload-file-input"
                type="file"
                accept=".pdf,.docx,.md,.markdown,.html,.htm,.txt"
                onChange={handleUploadFileChange}
                className="hidden"
              />
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.fieldScope")}
                <select
                  value={uploadScope}
                  onChange={(e) => setUploadScope(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  {scopes.map((sc) => (
                    <option key={sc} value={sc}>
                      {sc}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.fieldSensitivity")}
                <select
                  value={uploadSensitivity}
                  onChange={(e) => setUploadSensitivity(e.target.value as DataSensitivity)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  {SENSITIVITIES.map((s) => (
                    <option key={s} value={s}>
                      {t(`sensitivity.${s}` as MessageKey)}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.uploadFieldIdOptional")}
                <input
                  type="text"
                  value={uploadDocId}
                  onChange={(e) => setUploadDocId(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.uploadFieldTitleOptional")}
                <input
                  type="text"
                  value={uploadTitle}
                  onChange={(e) => setUploadTitle(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
                />
              </label>
            </div>

            <div className="mt-3 space-y-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3">
              <label className="block text-xs font-medium text-slate-700">
                {t("kb.chunkPresetLabel")}
                <select
                  value={uploadChunkPreset}
                  onChange={(e) =>
                    setUploadChunkPreset(
                      e.target.value as "default" | "compact" | "standard" | "long" | "custom",
                    )
                  }
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="default">{t("kb.chunkPresetDefault")}</option>
                  <option value="compact">{t("kb.chunkPresetCompact")}</option>
                  <option value="standard">{t("kb.chunkPresetStandard")}</option>
                  <option value="long">{t("kb.chunkPresetLong")}</option>
                  <option value="custom">{t("kb.chunkPresetCustom")}</option>
                </select>
              </label>
              {uploadChunkPreset === "custom" && (
                <div className="grid gap-2 sm:grid-cols-2">
                  <label className="block text-xs text-slate-700">
                    {t("kb.chunkMaxLabel")}
                    <input
                      type="number"
                      min={100}
                      max={4000}
                      value={uploadChunkMax}
                      onChange={(e) => setUploadChunkMax(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs text-slate-700">
                    {t("kb.chunkOverlapLabel")}
                    <input
                      type="number"
                      min={0}
                      max={1000}
                      value={uploadChunkOverlap}
                      onChange={(e) => setUploadChunkOverlap(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </label>
                </div>
              )}
            </div>

            {uploadError && (
              <div
                role="alert"
                className="mt-3 flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs font-medium text-rose-800"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                <span>{uploadError}</span>
              </div>
            )}

            {uploadResultMsg && (
              <div
                role="status"
                className="mt-3 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs font-medium text-emerald-800"
              >
                {uploadResultMsg}
              </div>
            )}

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                disabled={uploading}
                onClick={() => setUploadOpen(false)}
                className="rounded-xl border border-slate-300 px-4 py-2 text-xs font-medium text-slate-700"
              >
                {t("kb.cancel")}
              </button>
              <button
                type="submit"
                disabled={uploading || !uploadFile}
                className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
              >
                {uploading ? t("kb.uploading") : t("kb.uploadSubmit")}
              </button>
            </div>
          </form>
        </div>
      )}

      {chunksDoc && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="flex max-h-[85vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xl">
            <div className="flex items-center justify-between gap-2 border-b border-slate-100 px-5 py-4">
              <div className="min-w-0">
                <h2 className="truncate text-sm font-semibold text-slate-900">
                  {chunksDoc.title || chunksDoc.id} · {t("kb.tabChunks")}
                </h2>
                {chunksData && (
                  <div className="mt-1 flex flex-wrap items-center gap-3 text-xs text-slate-600">
                    <span>
                      {t("kb.chunksCoverage", {
                        embedded: chunksData.embedded_count,
                        total: chunksData.total,
                      })}
                    </span>
                    <Link
                      to="/models"
                      className="font-medium text-indigo-600 underline decoration-indigo-300 underline-offset-2 hover:text-indigo-500"
                    >
                      {t("kb.chunksGoModels")}
                    </Link>
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  setChunksDoc(null);
                  setChunksData(null);
                }}
                className="rounded-lg border border-slate-200 p-1.5 text-slate-500 hover:bg-slate-50"
                aria-label={t("kb.cancel")}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5">
              {chunksLoading ? (
                <p className="text-center text-xs text-slate-400">{t("app.loading")}</p>
              ) : chunksError ? (
                <div
                  role="alert"
                  className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800"
                >
                  {chunksError}
                </div>
              ) : !chunksData || chunksData.chunks.length === 0 ? (
                <p className="text-center text-xs text-slate-500">{t("kb.chunksEmpty")}</p>
              ) : (
                <ul className="space-y-3">
                  {chunksData.chunks.map((ch) => (
                    <li
                      key={ch.id}
                      className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-700">
                            #{ch.chunk_index}
                          </span>
                          {ch.heading_path && (
                            <span className="font-medium text-slate-800">{ch.heading_path}</span>
                          )}
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-[11px] text-slate-500">
                            {t("kb.chunksChars", { count: ch.char_count })}
                          </span>
                          <span
                            className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                              ch.has_embedding
                                ? "bg-emerald-50 text-emerald-700"
                                : "bg-amber-50 text-amber-800"
                            }`}
                          >
                            {ch.has_embedding ? t("kb.chunksEmbedded") : t("kb.chunksPending")}
                          </span>
                        </div>
                      </div>
                      <p className="mt-2 whitespace-pre-wrap leading-5 text-slate-700">
                        {ch.content}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {chunksData && chunksData.total > 20 && (
              <div className="border-t border-slate-100">
                <Pagination
                  compact
                  page={chunksPage}
                  pageSize={20}
                  total={chunksData.total}
                  pageSizeOptions={[20]}
                  loading={chunksLoading}
                  onPageChange={(next) => void loadDocChunks(chunksDoc, next)}
                  onPageSizeChange={() => {}}
                />
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
