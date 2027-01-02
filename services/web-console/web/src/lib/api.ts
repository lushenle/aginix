import type {
  APIKeySecretResponse,
  AuditEventPage,
  AuthConfig,
  BatchUploadResponse,
  ChatModelProbeResult,
  ControlPlaneRevision,
  ControlPlaneSyncResult,
  DeleteDocumentResult,
  DocumentChunksResponse,
  DocumentDetail,
  DocumentPage,
  DocumentStats,
  DocumentUploadResult,
  DocumentUpsertInput,
  KnowledgeFolderRecord,
  KnowledgeSpaceRecord,
  DynamicModelProviderRecord,
  DynamicModelProvidersResponse,
  DynamicOidcProviderRecord,
  DynamicOidcProvidersResponse,
  EffectiveConfigProjection,
  EmbeddingJobRecord,
  EmbeddingProbeResult,
  EvalCompareOverrides,
  EvalDatasetRecord,
  EvalRunCaseOutcome,
  EvalRunRecord,
  EvalRunSummary,
  EvaluationCaseInput,
  IdentityProjection,
  IngestProbeResult,
  IngestSourceCreateInput,
  IngestSourceRecord,
  IngestSourceUpdateInput,
  IngestSyncJobRecord,
  ModelPricingRecord,
  ModelsOverviewResponse,
  OpsOverviewResponse,
  OrgTenantMappingRecord,
  PromptProfileRecord,
  PublicError,
  PublicSearchResponse,
  QuotaSnapshot,
  RerankerProbeResult,
  RevokeDeadLettersResponse,
  RevisionDetailRecord,
  RuntimeObservabilitySettings,
  SearchExecutionResult,
  SearchRequestPayload,
  SearchStreamDeltaEvent,
  SearchStreamDoneEvent,
  SearchStreamErrorEvent,
  SearchStreamGroundingRejectedEvent,
  SearchStreamHitsEvent,
  SearchStreamMetaEvent,
  TenantAPIKeyRecord,
  TenantPolicyRecord,
  TenantRecord,
  TenantSelectionResponse,
  TokenUsageSummary,
  TraceDetailResponse,
  TraceListPage,
  UpsertBatchResult,
} from "./types";

const CSRF_COOKIE_NAME = "aginix_console_csrf";
export const MAX_LIST_OFFSET = 100_000;

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly requestId: string | null;
  readonly traceId: string | null;

  constructor(params: {
    status: number;
    code: string;
    retryable?: boolean;
    requestId?: string | null;
    traceId?: string | null;
  }) {
    super(params.code);
    this.name = "ApiError";
    this.status = params.status;
    this.code = params.code;
    this.retryable = Boolean(params.retryable);
    this.requestId = params.requestId ?? null;
    this.traceId = params.traceId ?? null;
  }
}

export function readCookie(name: string): string | null {
  if (typeof document === "undefined") {
    return null;
  }
  const parts = document.cookie.split(";").map((item) => item.trim());
  const prefix = `${name}=`;
  for (const part of parts) {
    if (part.startsWith(prefix)) {
      return decodeURIComponent(part.slice(prefix.length));
    }
  }
  return null;
}

export function sanitizeRelativeNextPath(raw: string | null | undefined): string {
  const trimmed = (raw ?? "").trim();
  if (
    !trimmed ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\") ||
    trimmed.startsWith("/api/") ||
    trimmed.startsWith("/auth/")
  ) {
    return "/search";
  }
  return trimmed;
}

async function parseError(response: Response): Promise<ApiError> {
  const requestId = response.headers.get("X-Request-Id");
  const traceId = response.headers.get("X-Trace-Id");
  let code = `http_${response.status}`;
  let retryable = response.status === 429 || response.status === 503 || response.status === 504;
  try {
    const body = (await response.json()) as {
      error?: string | PublicError;
      code?: string;
      retryable?: boolean;
    };
    if (typeof body.error === "string") {
      code = body.error;
    } else if (body.error && typeof body.error === "object" && typeof body.error.code === "string") {
      code = body.error.code;
      retryable = Boolean(body.error.retryable);
    } else if (typeof body.code === "string") {
      code = body.code;
      if (typeof body.retryable === "boolean") {
        retryable = body.retryable;
      }
    }
  } catch {
    // Keep status-derived fallback code when body is not JSON.
  }
  return new ApiError({
    status: response.status,
    code,
    retryable,
    requestId,
    traceId,
  });
}

function buildWriteHeaders(): HeadersInit {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  const csrf = readCookie(CSRF_COOKIE_NAME);
  if (csrf) {
    headers["X-CSRF-Token"] = csrf;
  }
  return headers;
}

function buildMultipartHeaders(): HeadersInit {
  const headers: Record<string, string> = {};
  const csrf = readCookie(CSRF_COOKIE_NAME);
  if (csrf) {
    headers["X-CSRF-Token"] = csrf;
  }
  return headers;
}

export async function fetchAuthConfig(): Promise<AuthConfig> {
  const resp = await fetch("/api/auth/config", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as AuthConfig;
}

export async function fetchAuthMe(): Promise<IdentityProjection | null> {
  const resp = await fetch("/api/auth/me", {
    method: "GET",
    credentials: "same-origin",
  });
  if (resp.status === 401) {
    return null;
  }
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as IdentityProjection;
}

export async function loginWithDevSession(sessionToken: string): Promise<IdentityProjection> {
  const resp = await fetch("/api/auth/dev-session", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify({ session_token: sessionToken }),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as IdentityProjection;
}

export async function logoutSession(): Promise<void> {
  const resp = await fetch("/api/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok && resp.status !== 401) {
    throw await parseError(resp);
  }
}

export async function fetchTenantSelection(): Promise<TenantSelectionResponse | null> {
  const resp = await fetch("/api/auth/tenant-selection", {
    method: "GET",
    credentials: "same-origin",
  });
  if (resp.status === 404) {
    return null;
  }
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as TenantSelectionResponse;
}

export async function selectTenant(
  tenantId: string,
): Promise<{ identity?: IdentityProjection; tenant_id?: string; next: string }> {
  const resp = await fetch("/api/auth/select-tenant", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify({ tenant_id: tenantId }),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as {
    identity?: IdentityProjection;
    tenant_id?: string;
    next: string;
  };
}

export async function switchTenant(
  tenantId: string,
): Promise<{ identity?: IdentityProjection; tenant_id?: string }> {
  const resp = await fetch("/api/auth/switch-tenant", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify({ tenant_id: tenantId }),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as { identity?: IdentityProjection; tenant_id?: string };
}

export async function executeSearch(
  payload: SearchRequestPayload,
  signal?: AbortSignal,
): Promise<SearchExecutionResult> {
  const started = performance.now();
  const resp = await fetch("/api/search", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
    signal,
  });
  const latencyMs = Math.max(0, Math.round(performance.now() - started));
  if (resp.status !== 200 && resp.status !== 206) {
    throw await parseError(resp);
  }
  const data = (await resp.json()) as PublicSearchResponse;
  return {
    httpStatus: resp.status,
    latencyMs,
    data,
  };
}

export interface SearchStreamHandlers {
  onMeta?: (event: SearchStreamMetaEvent) => void;
  onHits?: (event: SearchStreamHitsEvent) => void;
  onDelta?: (event: SearchStreamDeltaEvent) => void;
  onDone?: (event: SearchStreamDoneEvent) => void;
  onGroundingRejected?: (event: SearchStreamGroundingRejectedEvent) => void;
  onError?: (event: SearchStreamErrorEvent) => void;
}

function dispatchSseFrame(rawFrame: string, handlers: SearchStreamHandlers): void {
  const trimmed = rawFrame.trim();
  if (!trimmed) {
    return;
  }
  let eventType = "message";
  const dataLines: string[] = [];
  for (const line of trimmed.split("\n")) {
    if (line.startsWith(":")) {
      continue;
    }
    if (line.startsWith("event:")) {
      eventType = line.slice(6).trim();
    } else if (line.startsWith("data:")) {
      const val = line.slice(5);
      dataLines.push(val.startsWith(" ") ? val.slice(1) : val);
    }
  }
  if (dataLines.length === 0) {
    return;
  }
  const dataStr = dataLines.join("\n");
  let parsed: unknown;
  try {
    parsed = JSON.parse(dataStr);
  } catch {
    return;
  }
  switch (eventType) {
    case "meta":
      handlers.onMeta?.(parsed as SearchStreamMetaEvent);
      break;
    case "hits":
      handlers.onHits?.(parsed as SearchStreamHitsEvent);
      break;
    case "delta":
      handlers.onDelta?.(parsed as SearchStreamDeltaEvent);
      break;
    case "done":
      handlers.onDone?.(parsed as SearchStreamDoneEvent);
      break;
    case "grounding_rejected":
      handlers.onGroundingRejected?.(parsed as SearchStreamGroundingRejectedEvent);
      break;
    case "error": {
      const obj = parsed as { error?: SearchStreamErrorEvent } & Partial<SearchStreamErrorEvent>;
      const errPayload: SearchStreamErrorEvent = obj.error
        ? obj.error
        : { code: obj.code ?? "stream_error", retryable: Boolean(obj.retryable) };
      handlers.onError?.(errPayload);
      break;
    }
    default:
      break;
  }
}

export async function streamSearch(
  payload: SearchRequestPayload,
  handlers: SearchStreamHandlers,
  signal?: AbortSignal,
): Promise<{ latencyMs: number; requestId: string | null; traceId: string | null }> {
  const started = performance.now();
  const writeHeaders = buildWriteHeaders() as Record<string, string>;
  const resp = await fetch("/api/v1/search/stream", {
    method: "POST",
    credentials: "same-origin",
    headers: {
      ...writeHeaders,
      Accept: "text/event-stream",
    },
    body: JSON.stringify(payload),
    signal,
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  const requestId = resp.headers.get("X-Request-Id");
  const traceId = resp.headers.get("X-Trace-Id");
  if (!resp.body) {
    return {
      latencyMs: Math.max(0, Math.round(performance.now() - started)),
      requestId,
      traceId,
    };
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let pendingCR = false;
  let streamDone = false;

  const appendText = (text: string) => {
    if (!text) return;
    let chunk = text;
    if (pendingCR) {
      if (chunk.startsWith("\n")) {
        chunk = chunk.slice(1);
      }
      buffer += "\n";
      pendingCR = false;
    }
    if (chunk.endsWith("\r")) {
      pendingCR = true;
      chunk = chunk.slice(0, -1);
    }
    if (chunk.length > 0) {
      buffer += chunk.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    }
  };

  const drainFrames = () => {
    let sepIdx = buffer.indexOf("\n\n");
    while (sepIdx !== -1) {
      const frame = buffer.slice(0, sepIdx);
      buffer = buffer.slice(sepIdx + 2);
      dispatchSseFrame(frame, handlers);
      sepIdx = buffer.indexOf("\n\n");
    }
  };

  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    if (signal?.aborted) {
      throw new DOMException("Aborted", "AbortError");
    }
    for (;;) {
      if (signal?.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      const { done, value } = await reader.read();
      if (done) {
        streamDone = true;
        if (signal?.aborted) {
          throw new DOMException("Aborted", "AbortError");
        }
        break;
      }
      if (signal?.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      appendText(decoder.decode(value, { stream: true }));
      drainFrames();
    }
    appendText(decoder.decode());
    if (pendingCR) {
      buffer += "\n";
      pendingCR = false;
    }
    for (const frame of buffer.split("\n\n")) {
      dispatchSseFrame(frame, handlers);
    }
  } finally {
    signal?.removeEventListener("abort", onAbort);
    if (!streamDone) {
      await reader.cancel().catch(() => {});
    }
    reader.releaseLock();
  }

  return {
    latencyMs: Math.max(0, Math.round(performance.now() - started)),
    requestId,
    traceId,
  };
}

export async function fetchKBStats(): Promise<DocumentStats> {
  const resp = await fetch("/api/kb/stats", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as DocumentStats;
}

export async function fetchKBDocuments(params: {
  dataScope?: string;
  spaceId?: string;
  folderId?: string;
  includeSubfolders?: boolean;
  sourceId?: string;
  sensitivity?: string;
  q?: string;
  cursor?: string;
  offset?: number;
  limit?: number;
}): Promise<DocumentPage> {
  const query = new URLSearchParams();
  if (params.dataScope) query.set("data_scope", params.dataScope);
  if (params.spaceId) query.set("space_id", params.spaceId);
  if (params.folderId) query.set("folder_id", params.folderId);
  if (params.includeSubfolders) query.set("include_subfolders", "true");
  if (params.sourceId) query.set("source_id", params.sourceId);
  if (params.sensitivity) query.set("sensitivity", params.sensitivity);
  if (params.q) query.set("q", params.q);
  if (params.cursor) query.set("cursor", params.cursor);
  if (params.offset != null) query.set("offset", String(params.offset));
  if (params.limit) query.set("limit", String(params.limit));
  const suffix = query.toString() ? `?${query.toString()}` : "";
  const resp = await fetch(`/api/kb/documents${suffix}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as DocumentPage;
}

export async function fetchKBDocumentDetail(docId: string): Promise<DocumentDetail> {
  const resp = await fetch(`/api/kb/documents/${encodeURIComponent(docId)}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as DocumentDetail;
}

export async function upsertKBDocuments(
  documents: DocumentUpsertInput[],
): Promise<UpsertBatchResult> {
  const resp = await fetch("/api/kb/documents", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify({ documents }),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as UpsertBatchResult;
}

export async function uploadKBDocument(params: {
  file: File;
  dataScope: string;
  spaceId?: string;
  folderId?: string;
  sourceUrl?: string;
  sensitivity?: string;
  id?: string;
  title?: string;
  chunkMaxChars?: number;
  chunkOverlapChars?: number;
}): Promise<DocumentUploadResult> {
  const form = new FormData();
  form.append("file", params.file);
  form.append("data_scope", params.dataScope);
  if (params.spaceId?.trim()) form.append("space_id", params.spaceId.trim());
  if (params.folderId?.trim()) form.append("folder_id", params.folderId.trim());
  if (params.sourceUrl?.trim()) form.append("source_url", params.sourceUrl.trim());
  if (params.sensitivity) form.append("sensitivity", params.sensitivity);
  if (params.id?.trim()) form.append("id", params.id.trim());
  if (params.title?.trim()) form.append("title", params.title.trim());
  if (params.chunkMaxChars != null) {
    form.append("chunk_max_chars", String(params.chunkMaxChars));
  }
  if (params.chunkOverlapChars != null) {
    form.append("chunk_overlap_chars", String(params.chunkOverlapChars));
  }
  const resp = await fetch("/api/kb/upload", {
    method: "POST",
    credentials: "same-origin",
    headers: buildMultipartHeaders(),
    body: form,
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as DocumentUploadResult;
}

export async function fetchKBSpaces(dataScope?: string): Promise<KnowledgeSpaceRecord[]> {
  const query = new URLSearchParams();
  if (dataScope) query.set("data_scope", dataScope);
  const suffix = query.toString() ? `?${query.toString()}` : "";
  const resp = await fetch(`/api/kb/spaces${suffix}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  const data = (await resp.json()) as { items?: KnowledgeSpaceRecord[] };
  return data.items ?? [];
}

export async function createKBSpace(payload: {
  data_scope: string;
  name: string;
  description?: string;
  default_sensitivity?: string;
}): Promise<KnowledgeSpaceRecord> {
  const resp = await fetch("/api/kb/spaces", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as KnowledgeSpaceRecord;
}

export async function updateKBSpace(
  spaceId: string,
  payload: {
    name: string;
    description?: string;
    default_sensitivity?: string;
    default_chunk_max_chars?: number | null;
    default_chunk_overlap_chars?: number | null;
  },
): Promise<KnowledgeSpaceRecord> {
  const resp = await fetch(`/api/kb/spaces/${encodeURIComponent(spaceId)}`, {
    method: "PATCH",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as KnowledgeSpaceRecord;
}

export async function deleteKBSpace(spaceId: string): Promise<void> {
  const resp = await fetch(`/api/kb/spaces/${encodeURIComponent(spaceId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
}

export async function fetchKBFolders(spaceId: string): Promise<KnowledgeFolderRecord[]> {
  const resp = await fetch(`/api/kb/spaces/${encodeURIComponent(spaceId)}/folders`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  const data = (await resp.json()) as { items?: KnowledgeFolderRecord[] };
  return data.items ?? [];
}

export async function createKBFolder(
  spaceId: string,
  payload: { name: string; parent_id?: string | null },
): Promise<KnowledgeFolderRecord> {
  const resp = await fetch(`/api/kb/spaces/${encodeURIComponent(spaceId)}/folders`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as KnowledgeFolderRecord;
}

export async function renameKBFolder(
  spaceId: string,
  folderId: string,
  name: string,
): Promise<KnowledgeFolderRecord> {
  const resp = await fetch(
    `/api/kb/spaces/${encodeURIComponent(spaceId)}/folders/${encodeURIComponent(folderId)}`,
    {
      method: "PATCH",
      credentials: "same-origin",
      headers: buildWriteHeaders(),
      body: JSON.stringify({ name }),
    },
  );
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as KnowledgeFolderRecord;
}

export async function deleteKBFolder(spaceId: string, folderId: string): Promise<void> {
  const resp = await fetch(
    `/api/kb/spaces/${encodeURIComponent(spaceId)}/folders/${encodeURIComponent(folderId)}`,
    {
      method: "DELETE",
      credentials: "same-origin",
      headers: buildWriteHeaders(),
    },
  );
  if (!resp.ok) {
    throw await parseError(resp);
  }
}

export async function moveKBDocumentLocation(
  docId: string,
  payload: { space_id: string; folder_id?: string | null },
): Promise<void> {
  const resp = await fetch(`/api/kb/documents/${encodeURIComponent(docId)}/location`, {
    method: "PATCH",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
}

export async function deleteKBDocument(docId: string): Promise<DeleteDocumentResult> {
  const resp = await fetch(`/api/kb/documents/${encodeURIComponent(docId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as DeleteDocumentResult;
}

export async function fetchAuditEvents(params: {
  from?: string;
  to?: string;
  requestId?: string;
  traceId?: string;
  kind?: string;
  outcome?: string;
  tenantFingerprint?: string;
  cursor?: string;
  offset?: number;
  limit?: number;
}): Promise<AuditEventPage> {
  const query = new URLSearchParams();
  if (params.from) query.set("from", params.from);
  if (params.to) query.set("to", params.to);
  if (params.requestId) query.set("request_id", params.requestId);
  if (params.traceId) query.set("trace_id", params.traceId);
  if (params.kind) query.set("kind", params.kind);
  if (params.outcome) query.set("outcome", params.outcome);
  if (params.tenantFingerprint) query.set("tenant_fingerprint", params.tenantFingerprint);
  if (params.cursor) query.set("cursor", params.cursor);
  if (params.offset != null) query.set("offset", String(params.offset));
  if (params.limit) query.set("limit", String(params.limit));
  const suffix = query.toString() ? `?${query.toString()}` : "";
  const resp = await fetch(`/api/audit/events${suffix}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as AuditEventPage;
}

export async function fetchQuotaStatus(): Promise<QuotaSnapshot> {
  const resp = await fetch("/api/quota/status", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as QuotaSnapshot;
}

export async function fetchQuotaUsage(params?: {
  from?: string;
  to?: string;
}): Promise<TokenUsageSummary> {
  const qs = new URLSearchParams();
  if (params?.from) qs.set("from", params.from);
  if (params?.to) qs.set("to", params.to);
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const resp = await fetch(`/api/v1/quota/usage${suffix}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as TokenUsageSummary;
}

export async function fetchOpsOverview(): Promise<OpsOverviewResponse> {
  const resp = await fetch("/api/ops/overview", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as OpsOverviewResponse;
}

export async function fetchOpsConfig(): Promise<EffectiveConfigProjection> {
  const resp = await fetch("/api/ops/config", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) {
    throw await parseError(resp);
  }
  return (await resp.json()) as EffectiveConfigProjection;
}

export async function fingerprintEvalIDs(
  ids: string[],
  signal?: AbortSignal,
): Promise<Record<string, string>> {
  const result: Record<string, string> = {};
  const CHUNK_SIZE = 500;
  for (let i = 0; i < ids.length; i += CHUNK_SIZE) {
    const chunk = ids.slice(i, i + CHUNK_SIZE);
    const resp = await fetch("/api/eval/fingerprints", {
      method: "POST",
      credentials: "same-origin",
      headers: buildWriteHeaders(),
      body: JSON.stringify({ ids: chunk }),
      signal,
    });
    if (!resp.ok) {
      throw await parseError(resp);
    }
    const data = (await resp.json()) as { fingerprints?: Record<string, string> };
    if (data.fingerprints) {
      Object.assign(result, data.fingerprints);
    }
  }
  return result;
}

export async function fetchAdminTenants(): Promise<TenantRecord[]> {
  const resp = await fetch("/api/admin/tenants", { method: "GET", credentials: "same-origin" });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: TenantRecord[] };
  return data.items ?? [];
}

export async function upsertAdminTenant(payload: {
  tenant_id: string;
  display_name: string;
  status: "active" | "suspended";
  expected_revision?: number;
  change_summary?: string;
  isUpdate?: boolean;
}): Promise<{ tenant: TenantRecord; global_revision: number }> {
  const method = payload.isUpdate ? "PATCH" : "POST";
  const url = payload.isUpdate
    ? `/api/admin/tenants/${encodeURIComponent(payload.tenant_id)}`
    : "/api/admin/tenants";
  const { isUpdate: _ignore, ...body } = payload;
  void _ignore;
  const resp = await fetch(url, {
    method,
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(body),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { tenant: TenantRecord; global_revision: number };
}

export async function fetchAdminOrgMappings(): Promise<{
  items: OrgTenantMappingRecord[];
  revision: number;
}> {
  const resp = await fetch("/api/admin/org-mappings", { method: "GET", credentials: "same-origin" });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: OrgTenantMappingRecord[]; revision?: number };
  return { items: data.items ?? [], revision: data.revision ?? 0 };
}

export async function replaceAdminOrgMappings(payload: {
  items: OrgTenantMappingRecord[];
  expected_revision?: number;
  change_summary?: string;
}): Promise<{ items: OrgTenantMappingRecord[]; global_revision: number }> {
  const resp = await fetch("/api/admin/org-mappings", {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { items: OrgTenantMappingRecord[]; global_revision: number };
}

export async function fetchAdminTenantPolicy(
  tenantId: string,
): Promise<TenantPolicyRecord | null> {
  const resp = await fetch(`/api/admin/policies/${encodeURIComponent(tenantId)}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { policy?: TenantPolicyRecord | null };
  return data.policy ?? null;
}

export async function upsertAdminTenantPolicy(
  tenantId: string,
  payload: Partial<TenantPolicyRecord> & {
    expected_revision?: number;
    change_summary?: string;
  },
): Promise<{ policy: TenantPolicyRecord; global_revision: number }> {
  const resp = await fetch(`/api/admin/policies/${encodeURIComponent(tenantId)}`, {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { policy: TenantPolicyRecord; global_revision: number };
}

export async function fetchAdminRevisions(params?: {
  kind?: string;
  target_id?: string;
  limit?: number;
}): Promise<ControlPlaneRevision[]> {
  const qs = new URLSearchParams();
  if (params?.kind) qs.set("kind", params.kind);
  if (params?.target_id) qs.set("target_id", params.target_id);
  if (params?.limit) qs.set("limit", String(params.limit));
  const resp = await fetch(`/api/admin/revisions?${qs.toString()}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: ControlPlaneRevision[] };
  return data.items ?? [];
}

export async function rollbackAdminRevision(
  revision: number,
  changeSummary?: string,
): Promise<{ revision: ControlPlaneRevision }> {
  const resp = await fetch(`/api/admin/revisions/${revision}/rollback`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify({ confirm: true, change_summary: changeSummary ?? "" }),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { revision: ControlPlaneRevision };
}

export async function fetchAdminModels(): Promise<ModelsOverviewResponse> {
  const resp = await fetch("/api/admin/models", { method: "GET", credentials: "same-origin" });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as ModelsOverviewResponse;
}

export async function fetchModelPricing(): Promise<ModelPricingRecord[]> {
  const resp = await fetch("/api/admin/model-pricing", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: ModelPricingRecord[] };
  return data.items ?? [];
}

export async function upsertModelPricing(payload: {
  provider_id: string;
  model: string;
  input_cost_per_million_micros: number;
  output_cost_per_million_micros: number;
  change_summary?: string;
}): Promise<{ pricing: ModelPricingRecord; global_revision: number }> {
  const resp = await fetch("/api/admin/model-pricing", {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { pricing: ModelPricingRecord; global_revision: number };
}

export async function probeChatModel(
  providerId: string,
  model?: string,
): Promise<ChatModelProbeResult> {
  const resp = await fetch(`/api/admin/models/chat/${encodeURIComponent(providerId)}/probe`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(model ? { model } : {}),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as ChatModelProbeResult;
}

export async function probeEmbeddingModel(): Promise<EmbeddingProbeResult> {
  const resp = await fetch("/api/admin/models/embedding/probe", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: "{}",
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as EmbeddingProbeResult;
}

export async function fetchPromptProfiles(): Promise<PromptProfileRecord[]> {
  const resp = await fetch("/api/admin/prompt-profiles", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: PromptProfileRecord[] };
  return data.items ?? [];
}

export async function upsertPromptProfile(
  profileId: string,
  payload: Omit<PromptProfileRecord, "profile_id" | "revision" | "updated_at"> & {
    expected_revision?: number;
    change_summary?: string;
  },
): Promise<{ profile: PromptProfileRecord; global_revision: number }> {
  const resp = await fetch(`/api/admin/prompt-profiles/${encodeURIComponent(profileId)}`, {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { profile: PromptProfileRecord; global_revision: number };
}

export async function deletePromptProfile(profileId: string): Promise<void> {
  const resp = await fetch(`/api/admin/prompt-profiles/${encodeURIComponent(profileId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
}

export async function fetchEmbeddingJobs(
  tenantId?: string,
  limit?: number,
): Promise<EmbeddingJobRecord[]> {
  const qs = new URLSearchParams();
  if (tenantId) qs.set("tenant_id", tenantId);
  if (limit) qs.set("limit", String(limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const resp = await fetch(`/api/admin/embeddings/jobs${suffix}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: EmbeddingJobRecord[] };
  return data.items ?? [];
}

export async function createEmbeddingJob(payload: {
  tenant_id?: string;
  data_scope?: string;
  mode: "missing_only" | "reindex_all";
}): Promise<{ job: EmbeddingJobRecord }> {
  const resp = await fetch("/api/admin/embeddings/jobs", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { job: EmbeddingJobRecord };
}

export async function cancelEmbeddingJob(jobId: string): Promise<void> {
  const resp = await fetch(`/api/admin/embeddings/jobs/${encodeURIComponent(jobId)}/cancel`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: "{}",
  });
  if (!resp.ok) throw await parseError(resp);
}

export async function fetchTraces(params: {
  from?: string;
  to?: string;
  traceId?: string;
  requestId?: string;
  service?: string;
  status?: string;
  minDurationMs?: number;
  tenantFP?: string;
  limit?: number;
  offset?: number;
}): Promise<TraceListPage> {
  const qs = new URLSearchParams();
  if (params.from) qs.set("from", params.from);
  if (params.to) qs.set("to", params.to);
  if (params.traceId) qs.set("trace_id", params.traceId);
  if (params.requestId) qs.set("request_id", params.requestId);
  if (params.service) qs.set("service", params.service);
  if (params.status) qs.set("status", params.status);
  if (params.minDurationMs != null && params.minDurationMs > 0) {
    qs.set("min_duration_ms", String(params.minDurationMs));
  }
  if (params.tenantFP) qs.set("tenant_fp", params.tenantFP);
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset != null && params.offset > 0) qs.set("offset", String(params.offset));

  const resp = await fetch(`/api/traces?${qs.toString()}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as TraceListPage;
}

export async function fetchTraceDetail(traceId: string): Promise<TraceDetailResponse> {
  const resp = await fetch(`/api/traces/${encodeURIComponent(traceId)}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as TraceDetailResponse;
}

export async function fetchAdminAPIKeys(tenantId?: string): Promise<TenantAPIKeyRecord[]> {
  const qs = new URLSearchParams();
  if (tenantId) qs.set("tenant_id", tenantId);
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const resp = await fetch(`/api/admin/api-keys${suffix}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: TenantAPIKeyRecord[] };
  return data.items ?? [];
}

export async function createAdminAPIKey(payload: {
  tenant_id: string;
  name: string;
  permissions: string[];
  data_scopes: string[];
  expires_at?: string | null;
  change_summary?: string;
}): Promise<APIKeySecretResponse> {
  const resp = await fetch("/api/admin/api-keys", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as APIKeySecretResponse;
}

export async function rotateAdminAPIKey(
  keyId: string,
  payload: {
    tenant_id?: string;
    name?: string;
    permissions?: string[];
    data_scopes?: string[];
    expires_at?: string | null;
    expected_revision?: number;
    change_summary?: string;
  },
): Promise<APIKeySecretResponse> {
  const resp = await fetch(`/api/admin/api-keys/${encodeURIComponent(keyId)}/rotate`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as APIKeySecretResponse;
}

export async function revokeAdminAPIKey(
  keyId: string,
  payload: {
    tenant_id?: string;
    expected_revision?: number;
    change_summary?: string;
  },
): Promise<{ api_key: TenantAPIKeyRecord; global_revision: number }> {
  const resp = await fetch(`/api/admin/api-keys/${encodeURIComponent(keyId)}/revoke`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { api_key: TenantAPIKeyRecord; global_revision: number };
}

export async function fetchKBDocumentChunks(
  docId: string,
  params: { limit?: number; offset?: number } = {},
): Promise<DocumentChunksResponse> {
  const qs = new URLSearchParams();
  if (params.limit != null) qs.set("limit", String(params.limit));
  if (params.offset != null) qs.set("offset", String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const resp = await fetch(`/api/kb/documents/${encodeURIComponent(docId)}/chunks${suffix}`, {
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as DocumentChunksResponse;
}

export async function fetchAdminRevisionDetail(revision: number): Promise<RevisionDetailRecord> {
  const resp = await fetch(`/api/admin/revisions/${encodeURIComponent(String(revision))}`, {
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { revision?: RevisionDetailRecord };
  if (!data.revision || typeof data.revision !== "object") {
    throw new ApiError({ status: resp.status, code: "invalid_revision_response", retryable: false });
  }
  return data.revision;
}

export async function triggerControlPlaneSync(): Promise<ControlPlaneSyncResult> {
  const resp = await fetch("/api/admin/control-plane/sync", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as ControlPlaneSyncResult;
}

export async function probeReranker(): Promise<RerankerProbeResult> {
  const resp = await fetch("/api/admin/reranker/probe", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as RerankerProbeResult;
}

export async function fetchAdminObservability(): Promise<RuntimeObservabilitySettings> {
  const resp = await fetch("/api/admin/observability", {
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { observability: RuntimeObservabilitySettings };
  return data.observability;
}

export async function updateAdminObservability(payload: {
  trace_sample_ratio: number;
  slow_query_threshold_ms: number;
  expected_revision?: number;
  change_summary?: string;
}): Promise<{ observability: RuntimeObservabilitySettings; global_revision: number }> {
  const resp = await fetch("/api/admin/observability", {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as {
    observability: RuntimeObservabilitySettings;
    global_revision: number;
  };
}

export async function fetchRevokeDeadLetters(limit = 50): Promise<RevokeDeadLettersResponse> {
  const resp = await fetch(
    `/api/ops/revoke-dead-letters?limit=${encodeURIComponent(String(limit))}`,
    {
      credentials: "same-origin",
    },
  );
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as RevokeDeadLettersResponse;
}

export async function replayRevokeDeadLetter(
  recordId: string,
): Promise<{ replayed: boolean; record_id: string }> {
  const resp = await fetch(
    `/api/ops/revoke-dead-letters/${encodeURIComponent(recordId)}/replay`,
    {
      method: "POST",
      credentials: "same-origin",
      headers: buildWriteHeaders(),
    },
  );
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { replayed: boolean; record_id: string };
}

export async function purgeRevokeDeadLetter(
  recordId: string,
): Promise<{ purged: boolean; record_id: string }> {
  const resp = await fetch(`/api/ops/revoke-dead-letters/${encodeURIComponent(recordId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { purged: boolean; record_id: string };
}

export async function fetchDynamicModelProviders(): Promise<DynamicModelProvidersResponse> {
  const resp = await fetch("/api/admin/model-providers", {
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as DynamicModelProvidersResponse;
}

export async function upsertDynamicModelProvider(
  providerId: string,
  payload: {
    display_name: string;
    endpoint: string;
    allowed_hosts: string[];
    default_model: string;
    allowed_models: string[];
    timeout_secs: number;
    api_key?: string;
    enabled: boolean;
    expected_revision?: number;
    change_summary?: string;
  },
): Promise<{ provider: DynamicModelProviderRecord; global_revision: number }> {
  const resp = await fetch(`/api/admin/model-providers/${encodeURIComponent(providerId)}`, {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as {
    provider: DynamicModelProviderRecord;
    global_revision: number;
  };
}

export async function deleteDynamicModelProvider(
  providerId: string,
): Promise<{ deleted: boolean; provider_id: string; global_revision: number }> {
  const resp = await fetch(`/api/admin/model-providers/${encodeURIComponent(providerId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as {
    deleted: boolean;
    provider_id: string;
    global_revision: number;
  };
}

export async function fetchDynamicOidcProviders(): Promise<DynamicOidcProvidersResponse> {
  const resp = await fetch("/api/admin/oidc-providers", {
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as DynamicOidcProvidersResponse;
}

export async function upsertDynamicOidcProvider(
  providerId: string,
  payload: {
    display_name: string;
    issuer: string;
    client_id: string;
    client_secret?: string;
    redirect_uri: string;
    allowed_hosts: string[];
    scopes: string[];
    groups_claim: string;
    enabled: boolean;
    expected_revision?: number;
    change_summary?: string;
  },
): Promise<{ provider: DynamicOidcProviderRecord; global_revision: number }> {
  const resp = await fetch(`/api/admin/oidc-providers/${encodeURIComponent(providerId)}`, {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as {
    provider: DynamicOidcProviderRecord;
    global_revision: number;
  };
}

export async function deleteDynamicOidcProvider(
  providerId: string,
): Promise<{ deleted: boolean; provider_id: string; global_revision: number }> {
  const resp = await fetch(`/api/admin/oidc-providers/${encodeURIComponent(providerId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as {
    deleted: boolean;
    provider_id: string;
    global_revision: number;
  };
}

export async function executeEvalCompare(
  payload: {
    query: string;
    limit?: number;
    answer_mode?: boolean;
    data_scopes?: string[];
    budget?: { max_iterations?: number; max_tasks?: number; max_candidates?: number };
    overrides?: EvalCompareOverrides;
  },
  signal?: AbortSignal,
): Promise<PublicSearchResponse> {
  const resp = await fetch("/api/eval/compare", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
    signal,
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as PublicSearchResponse;
}

export async function fetchEvalDatasets(
  limit = 50,
  offset = 0,
): Promise<{ items: EvalDatasetRecord[]; total: number }> {
  const resp = await fetch(
    `/api/eval/datasets?limit=${encodeURIComponent(String(limit))}&offset=${encodeURIComponent(String(offset))}`,
    { credentials: "same-origin" },
  );
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { items: EvalDatasetRecord[]; total: number };
}

export async function upsertEvalDataset(
  datasetId: string,
  payload: {
    name: string;
    description: string;
    cases: EvaluationCaseInput[];
    expected_revision?: number;
  },
): Promise<{ dataset: EvalDatasetRecord }> {
  const resp = await fetch(`/api/eval/datasets/${encodeURIComponent(datasetId)}`, {
    method: "PUT",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { dataset: EvalDatasetRecord };
}

export async function deleteEvalDataset(
  datasetId: string,
): Promise<{ deleted: boolean; dataset_id: string }> {
  const resp = await fetch(`/api/eval/datasets/${encodeURIComponent(datasetId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { deleted: boolean; dataset_id: string };
}

export async function fetchEvalRuns(
  datasetId?: string,
  limit = 50,
  offset = 0,
): Promise<{ items: EvalRunRecord[]; total: number }> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (datasetId) params.set("dataset_id", datasetId);
  const resp = await fetch(`/api/eval/runs?${params.toString()}`, {
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { items: EvalRunRecord[]; total: number };
}

export async function fetchEvalRunDetail(runId: string): Promise<EvalRunRecord> {
  const resp = await fetch(`/api/eval/runs/${encodeURIComponent(runId)}`, {
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { run: EvalRunRecord };
  return data.run;
}

export async function createEvalRun(payload: {
  dataset_id?: string;
  label: string;
  experiment_config?: EvalCompareOverrides & { answer_mode?: boolean };
  summary: EvalRunSummary;
  case_outcomes: EvalRunCaseOutcome[];
  status: "completed" | "partial" | "failed";
}): Promise<{ run: EvalRunRecord }> {
  const resp = await fetch("/api/eval/runs", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { run: EvalRunRecord };
}

export async function deleteEvalRun(
  runId: string,
): Promise<{ deleted: boolean; run_id: string }> {
  const resp = await fetch(`/api/eval/runs/${encodeURIComponent(runId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { deleted: boolean; run_id: string };
}

export async function fetchKBSources(): Promise<IngestSourceRecord[]> {
  const resp = await fetch("/api/kb/sources", {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: IngestSourceRecord[] };
  return data.items ?? [];
}

export async function createKBSource(
  payload: IngestSourceCreateInput,
): Promise<IngestSourceRecord> {
  const resp = await fetch("/api/kb/sources", {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as IngestSourceRecord;
}

export async function updateKBSource(
  sourceId: string,
  payload: IngestSourceUpdateInput,
): Promise<IngestSourceRecord> {
  const resp = await fetch(`/api/kb/sources/${encodeURIComponent(sourceId)}`, {
    method: "PATCH",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as IngestSourceRecord;
}

export async function deleteKBSource(
  sourceId: string,
): Promise<{ status: string; source_id: string }> {
  const resp = await fetch(`/api/kb/sources/${encodeURIComponent(sourceId)}`, {
    method: "DELETE",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { status: string; source_id: string };
}

export async function probeKBSource(sourceId: string): Promise<IngestProbeResult> {
  const resp = await fetch(`/api/kb/sources/${encodeURIComponent(sourceId)}/probe`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as IngestProbeResult;
}

export async function triggerKBSourceSync(sourceId: string): Promise<IngestSyncJobRecord> {
  const resp = await fetch(`/api/kb/sources/${encodeURIComponent(sourceId)}/sync`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as IngestSyncJobRecord;
}

export async function fetchKBSyncJobs(
  sourceId?: string,
  limit = 20,
): Promise<IngestSyncJobRecord[]> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (sourceId) params.set("source_id", sourceId);
  const resp = await fetch(`/api/kb/sync-jobs?${params.toString()}`, {
    method: "GET",
    credentials: "same-origin",
  });
  if (!resp.ok) throw await parseError(resp);
  const data = (await resp.json()) as { items?: IngestSyncJobRecord[] };
  return data.items ?? [];
}

export async function cancelKBSyncJob(
  jobId: string,
): Promise<{ status: string; job_id: string }> {
  const resp = await fetch(`/api/kb/sync-jobs/${encodeURIComponent(jobId)}/cancel`, {
    method: "POST",
    credentials: "same-origin",
    headers: buildWriteHeaders(),
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as { status: string; job_id: string };
}

export async function uploadKBBatchFiles(params: {
  files: File[];
  dataScope: string;
  spaceId: string;
  folderId?: string;
}): Promise<BatchUploadResponse> {
  const form = new FormData();
  for (const file of params.files) {
    form.append("files", file);
  }
  form.append("data_scope", params.dataScope);
  form.append("space_id", params.spaceId);
  if (params.folderId?.trim()) {
    form.append("folder_id", params.folderId.trim());
  }
  const resp = await fetch("/api/kb/upload-batch", {
    method: "POST",
    credentials: "same-origin",
    headers: buildMultipartHeaders(),
    body: form,
  });
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as BatchUploadResponse;
}
