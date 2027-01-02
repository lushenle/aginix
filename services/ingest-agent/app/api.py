from __future__ import annotations

import hmac
import re
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.config import AgentConfig
from app.connectors import ALLOWED_UPLOAD_EXTENSIONS
from app.connectors.zip_batch import MAX_BATCH_FILES, MAX_SINGLE_FILE_BYTES, UnsafeArchiveError, unpack_zip_safely

MAX_BATCH_TOTAL_BYTES = 50 * 1024 * 1024
_SAFE_SPACE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _validate_space_id(raw: str) -> str:
    cleaned = raw.strip()
    if not _SAFE_SPACE_ID_RE.match(cleaned) or cleaned in {".", ".."} or ".." in cleaned:
        raise HTTPException(status_code=400, detail="invalid_space_id")
    return cleaned
from app.crypto import SecretBox, build_credential_aad
from app.metrics import IngestMetrics
from app.models import (
    ALLOWED_DELETE_POLICIES,
    ALLOWED_EXTRACTION_MODES,
    ALLOWED_SOURCE_KINDS,
    ALLOWED_SYNC_INTERVALS,
    IngestSourceRecord,
)
from app.safe_http import ResponseTooLargeError, SafeHTTPClient, UnsafeURLError
from app.sink import SearchGatewaySink
from app.store import IngestStore, InMemoryIngestStore, PostgresIngestStore
from app.worker import SyncWorker


class SourceCreatePayload(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    space_id: str = Field(min_length=1, max_length=128)
    data_scope: str = Field(min_length=1, max_length=128)
    target_folder_id: str | None = None
    kind: str
    name: str = Field(min_length=1, max_length=100)
    config: dict[str, Any] = Field(default_factory=dict)
    credentials: str = ""
    extraction_mode: str = "deterministic"
    llm_endpoint: str | None = None
    llm_model: str | None = None
    llm_api_key: str = ""
    sync_interval_secs: int = 0
    delete_policy: str = "keep"
    enabled: bool = True


class SourceUpdatePayload(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    space_id: str | None = None
    data_scope: str | None = None
    target_folder_id: str | None = None
    name: str | None = None
    config: dict[str, Any] | None = None
    credentials: str | None = None
    extraction_mode: str | None = None
    llm_endpoint: str | None = None
    llm_model: str | None = None
    llm_api_key: str | None = None
    sync_interval_secs: int | None = None
    delete_policy: str | None = None
    enabled: bool | None = None


def _parse_allowed_scopes(raw: str | None) -> list[str] | None:
    if raw is None or not raw.strip():
        return None
    scopes = [s.strip() for s in raw.split(",") if s.strip()]
    return scopes or None


def create_app(
    *,
    cfg: AgentConfig | None = None,
    store: IngestStore | None = None,
    sink: SearchGatewaySink | None = None,
    http: SafeHTTPClient | None = None,
    start_worker: bool = True,
) -> FastAPI:
    config = cfg or AgentConfig.from_env()
    secret_box = SecretBox(config.secret_aes_key) if len(config.secret_aes_key) == 32 else None
    if store is None:
        store = PostgresIngestStore(config.database_url) if config.database_url else InMemoryIngestStore()
    if http is None:
        http = SafeHTTPClient()
    if sink is None:
        sink = SearchGatewaySink(
            config.search_gateway_url or "https://search-gateway:8443",
            config.search_gateway_api_key,
            ca_cert_path=config.search_gateway_ca_cert,
        )
    metrics = IngestMetrics()
    worker = SyncWorker(
        store=store,
        sink=sink,
        http=http,
        secret_box=secret_box,
        lease_ttl_secs=config.lease_ttl_secs,
        poll_secs=config.worker_poll_secs,
        scheduler_poll_secs=config.scheduler_poll_secs,
        metrics=metrics,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if start_worker:
            worker.start(concurrency=config.max_concurrent_jobs)
        try:
            yield
        finally:
            if start_worker:
                worker.stop()
            close_fn = getattr(store, "close", None)
            if callable(close_fn):
                close_fn()

    app = FastAPI(title="Aginix Ingest Agent", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def _metrics_middleware(request: Request, call_next):
        try:
            resp = await call_next(request)
        except Exception:
            if request.url.path != "/metrics":
                metrics.record_http_request(request.method, 500)
            raise
        if request.url.path != "/metrics":
            metrics.record_http_request(request.method, resp.status_code)
        return resp

    def require_auth(authorization: str | None = Header(default=None)) -> None:
        if not config.api_key:
            raise HTTPException(status_code=503, detail="ingest_api_key_not_configured")
        expected = f"Bearer {config.api_key}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(status_code=401, detail="unauthorized")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        if not store.ping():
            raise HTTPException(status_code=503, detail="store_unavailable")
        return {"status": "ready"}

    @app.get("/metrics")
    def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            content=metrics.render_prometheus_text(),
            media_type=metrics.content_type,
        )

    @app.get("/v1/sources", dependencies=[Depends(require_auth)])
    def list_sources(
        tenant_id: str = Query(min_length=1),
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, Any]:
        allowed = _parse_allowed_scopes(data_scopes)
        items = [s.to_public_dict() for s in store.list_sources(tenant_id.strip(), allowed)]
        return {"items": items}

    @app.post("/v1/sources", status_code=201, dependencies=[Depends(require_auth)])
    def create_source(
        payload: SourceCreatePayload,
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, Any]:
        allowed = _parse_allowed_scopes(data_scopes)
        if allowed is not None and payload.data_scope not in allowed:
            raise HTTPException(status_code=403, detail="data_scope_forbidden")
        if payload.kind not in ALLOWED_SOURCE_KINDS:
            raise HTTPException(status_code=400, detail="invalid_source_kind")
        if payload.extraction_mode not in ALLOWED_EXTRACTION_MODES:
            raise HTTPException(status_code=400, detail="invalid_extraction_mode")
        if payload.delete_policy not in ALLOWED_DELETE_POLICIES:
            raise HTTPException(status_code=400, detail="invalid_delete_policy")
        if payload.sync_interval_secs not in ALLOWED_SYNC_INTERVALS:
            raise HTTPException(status_code=400, detail="invalid_sync_interval")
        clean_space_id = _validate_space_id(payload.space_id)
        if (payload.credentials.strip() or payload.llm_api_key.strip()) and secret_box is None:
            raise HTTPException(status_code=503, detail="secret_key_not_configured")

        now = datetime.now(UTC)
        source_id = f"src_{secrets.token_hex(8)}"
        cred_ct = (
            secret_box.encrypt(payload.credentials, build_credential_aad(payload.tenant_id, source_id, "credentials"))
            if secret_box and payload.credentials.strip()
            else ""
        )
        llm_ct = (
            secret_box.encrypt(payload.llm_api_key, build_credential_aad(payload.tenant_id, source_id, "llm_api_key"))
            if secret_box and payload.llm_api_key.strip()
            else ""
        )
        next_sync = (
            now + timedelta(seconds=payload.sync_interval_secs)
            if payload.enabled and payload.sync_interval_secs > 0
            else None
        )
        rec = IngestSourceRecord(
            source_id=source_id,
            tenant_id=payload.tenant_id.strip(),
            space_id=clean_space_id,
            data_scope=payload.data_scope.strip(),
            target_folder_id=payload.target_folder_id,
            kind=payload.kind,  # type: ignore[arg-type]
            name=payload.name.strip(),
            config=payload.config,
            credentials_ciphertext=cred_ct,
            llm_api_key_ciphertext=llm_ct,
            extraction_mode=payload.extraction_mode,  # type: ignore[arg-type]
            llm_endpoint=payload.llm_endpoint,
            llm_model=payload.llm_model,
            sync_interval_secs=payload.sync_interval_secs,
            delete_policy=payload.delete_policy,  # type: ignore[arg-type]
            enabled=payload.enabled,
            next_sync_at=next_sync,
            last_synced_at=None,
            last_sync_status=None,
            last_sync_error=None,
            revision=1,
            created_at=now,
            updated_at=now,
        )
        return store.create_source(rec).to_public_dict()

    @app.patch("/v1/sources/{source_id}", dependencies=[Depends(require_auth)])
    def update_source(
        source_id: str,
        payload: SourceUpdatePayload,
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, Any]:
        allowed = _parse_allowed_scopes(data_scopes)
        existing = store.get_source(payload.tenant_id.strip(), source_id, allowed)
        if existing is None:
            raise HTTPException(status_code=404, detail="source_not_found")
        validated_space_id = _validate_space_id(payload.space_id) if payload.space_id is not None else None
        if payload.data_scope is not None:
            requested_scope = payload.data_scope.strip()
            if allowed is not None and requested_scope not in allowed:
                raise HTTPException(status_code=403, detail="data_scope_forbidden")
            if requested_scope and requested_scope != existing.data_scope:
                raise HTTPException(status_code=400, detail="data_scope_change_forbidden")
        if validated_space_id is not None:
            if validated_space_id != existing.space_id and payload.target_folder_id is None:
                existing.target_folder_id = None
            existing.space_id = validated_space_id
        if payload.target_folder_id is not None:
            existing.target_folder_id = payload.target_folder_id or None
        if payload.name is not None and payload.name.strip():
            existing.name = payload.name.strip()
        if payload.config is not None:
            existing.config = payload.config
        if payload.extraction_mode is not None:
            if payload.extraction_mode not in ALLOWED_EXTRACTION_MODES:
                raise HTTPException(status_code=400, detail="invalid_extraction_mode")
            existing.extraction_mode = payload.extraction_mode  # type: ignore[assignment]
        if payload.llm_endpoint is not None:
            existing.llm_endpoint = payload.llm_endpoint or None
        if payload.llm_model is not None:
            existing.llm_model = payload.llm_model or None
        if payload.delete_policy is not None:
            if payload.delete_policy not in ALLOWED_DELETE_POLICIES:
                raise HTTPException(status_code=400, detail="invalid_delete_policy")
            existing.delete_policy = payload.delete_policy  # type: ignore[assignment]
        if payload.sync_interval_secs is not None:
            if payload.sync_interval_secs not in ALLOWED_SYNC_INTERVALS:
                raise HTTPException(status_code=400, detail="invalid_sync_interval")
            existing.sync_interval_secs = payload.sync_interval_secs
        if payload.enabled is not None:
            existing.enabled = payload.enabled
        # Blank credential preserves existing ciphertext.
        if payload.credentials and payload.credentials.strip():
            if secret_box is None:
                raise HTTPException(status_code=503, detail="secret_key_not_configured")
            existing.credentials_ciphertext = secret_box.encrypt(
                payload.credentials,
                build_credential_aad(existing.tenant_id, existing.source_id, "credentials"),
            )
        if payload.llm_api_key and payload.llm_api_key.strip():
            if secret_box is None:
                raise HTTPException(status_code=503, detail="secret_key_not_configured")
            existing.llm_api_key_ciphertext = secret_box.encrypt(
                payload.llm_api_key,
                build_credential_aad(existing.tenant_id, existing.source_id, "llm_api_key"),
            )
        existing.next_sync_at = (
            datetime.now(UTC) + timedelta(seconds=existing.sync_interval_secs)
            if existing.enabled and existing.sync_interval_secs > 0
            else None
        )
        saved = store.update_source(existing)
        if saved is None:
            raise HTTPException(status_code=404, detail="source_not_found")
        return saved.to_public_dict()

    @app.delete("/v1/sources/{source_id}", dependencies=[Depends(require_auth)])
    def delete_source(
        source_id: str,
        tenant_id: str = Query(min_length=1),
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, str]:
        allowed = _parse_allowed_scopes(data_scopes)
        if not store.delete_source(tenant_id.strip(), source_id, allowed):
            raise HTTPException(status_code=404, detail="source_not_found")
        return {"status": "deleted", "source_id": source_id}

    @app.post("/v1/sources/{source_id}/probe", dependencies=[Depends(require_auth)])
    def probe_source(
        source_id: str,
        tenant_id: str = Query(min_length=1),
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, Any]:
        allowed = _parse_allowed_scopes(data_scopes)
        src = store.get_source(tenant_id.strip(), source_id, allowed)
        if src is None:
            raise HTTPException(status_code=404, detail="source_not_found")
        try:
            ok, message = worker.probe_source(src)
            return {"ok": ok, "message": message}
        except (UnsafeURLError, ResponseTooLargeError, ValueError) as exc:
            return {"ok": False, "message": str(exc)}
        except Exception:
            return {"ok": False, "message": "probe_failed"}

    @app.post("/v1/sources/{source_id}/sync", status_code=202, dependencies=[Depends(require_auth)])
    def trigger_sync(
        source_id: str,
        tenant_id: str = Query(min_length=1),
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, Any]:
        allowed = _parse_allowed_scopes(data_scopes)
        src = store.get_source(tenant_id.strip(), source_id, allowed)
        if src is None:
            raise HTTPException(status_code=404, detail="source_not_found")
        job = store.enqueue_sync_job(src.tenant_id, src.source_id, "manual")
        if job is None:
            raise HTTPException(status_code=409, detail="sync_already_active")
        return job.to_public_dict()

    @app.get("/v1/sync-jobs", dependencies=[Depends(require_auth)])
    def list_sync_jobs(
        tenant_id: str = Query(min_length=1),
        source_id: str | None = Query(default=None),
        limit: int = Query(default=30, ge=1, le=100),
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, Any]:
        allowed = _parse_allowed_scopes(data_scopes)
        items = [j.to_public_dict() for j in store.list_sync_jobs(tenant_id.strip(), source_id, limit, allowed)]
        return {"items": items}

    @app.post("/v1/sync-jobs/{job_id}/cancel", dependencies=[Depends(require_auth)])
    def cancel_sync_job(
        job_id: str,
        tenant_id: str = Query(min_length=1),
        data_scopes: str | None = Query(default=None),
    ) -> dict[str, str]:
        allowed = _parse_allowed_scopes(data_scopes)
        if not store.cancel_sync_job(tenant_id.strip(), job_id, allowed):
            raise HTTPException(status_code=404, detail="sync_job_not_cancellable")
        metrics.record_job_finished("cancelled")
        return {"status": "cancelled", "job_id": job_id}

    @app.post("/v1/upload-batch", dependencies=[Depends(require_auth)])
    async def upload_batch(
        files: list[UploadFile] = File(...),
        tenant_id: str = Form(...),
        data_scope: str = Form(...),
        space_id: str = Form(...),
        folder_id: str | None = Form(default=None),
        allowed_data_scopes: str | None = Form(default=None),
    ) -> dict[str, Any]:
        allowed = _parse_allowed_scopes(allowed_data_scopes)
        if allowed is not None and data_scope not in allowed:
            raise HTTPException(status_code=403, detail="data_scope_forbidden")
        if not files or len(files) > MAX_BATCH_FILES:
            raise HTTPException(status_code=400, detail="invalid_batch_file_count")
        clean_space_id = _validate_space_id(space_id)

        uploaded_blobs: list[tuple[str, bytes]] = []
        total_read_bytes = 0
        for uf in files:
            fname = (uf.filename or "").strip()
            raw = await uf.read(MAX_SINGLE_FILE_BYTES + 1)
            total_read_bytes += len(raw)
            if total_read_bytes > MAX_BATCH_TOTAL_BYTES:
                raise HTTPException(status_code=413, detail="batch_payload_too_large")
            uploaded_blobs.append((fname, raw))

        def _process_batch() -> list[dict[str, Any]]:
            results: list[dict[str, Any]] = []
            folder_cache: dict[str, str] = {}

            def resolve_folder(rel_folder: str) -> str | None:
                if not rel_folder:
                    return folder_id or None
                if rel_folder not in folder_cache:
                    folder_cache[rel_folder] = sink.ensure_folder_path(
                        tenant_id=tenant_id,
                        space_id=clean_space_id,
                        path=rel_folder,
                        allowed_scopes=allowed or [data_scope],
                    )
                return folder_cache[rel_folder]

            for fname, raw in uploaded_blobs:
                if len(raw) > MAX_SINGLE_FILE_BYTES:
                    results.append({"file": fname, "status": "failed", "error": "file_too_large"})
                    continue
                if fname.lower().endswith(".zip"):
                    unpacked = unpack_zip_safely(raw)
                    for item in unpacked:
                        try:
                            target_fld = resolve_folder(item.folder_path)
                            res = sink.upload_file(
                                tenant_id=tenant_id,
                                data_scope=data_scope,
                                space_id=clean_space_id,
                                folder_id=target_fld,
                                filename=item.filename,
                                data=item.data,
                                allowed_scopes=allowed or [data_scope],
                            )
                            results.append(
                                {
                                    "file": item.relative_path,
                                    "status": "skipped" if res.get("skipped") else "uploaded",
                                    "document_id": res.get("document_id"),
                                }
                            )
                        except Exception:
                            results.append({"file": item.relative_path, "status": "failed", "error": "upload_failed"})
                else:
                    ext = "." + fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
                    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
                        results.append({"file": fname, "status": "failed", "error": "unsupported_format"})
                        continue
                    try:
                        res = sink.upload_file(
                            tenant_id=tenant_id,
                            data_scope=data_scope,
                            space_id=clean_space_id,
                            folder_id=folder_id or None,
                            filename=fname,
                            data=raw,
                            allowed_scopes=allowed or [data_scope],
                        )
                        results.append(
                            {
                                "file": fname,
                                "status": "skipped" if res.get("skipped") else "uploaded",
                                "document_id": res.get("document_id"),
                            }
                        )
                    except Exception:
                        results.append({"file": fname, "status": "failed", "error": "upload_failed"})
            return results

        try:
            results = await anyio.to_thread.run_sync(_process_batch)
        except UnsafeArchiveError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"results": results, "total": len(results)}

    return app
