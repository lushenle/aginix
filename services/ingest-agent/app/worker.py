from __future__ import annotations

import hashlib
import json
import socket
import threading
import time

from app.connectors.github import GitHubConnector
from app.connectors.web_url import WebURLConnector
from app.crypto import SecretBox, build_credential_aad
from app.extractors.base import DocumentExtractor
from app.extractors.deterministic import DeterministicExtractor
from app.extractors.llm import OpenAILLMExtractor
from app.metrics import IngestMetrics
from app.models import IngestSourceRecord, SyncJobRecord, SyncStatus
from app.safe_http import SafeHTTPClient
from app.sink import SearchGatewaySink
from app.store import IngestStore


def _source_sync_fingerprint(source: IngestSourceRecord) -> str:
    """Compute a stable fingerprint of source fields that affect extracted documents or target location."""
    payload = {
        "space_id": source.space_id,
        "target_folder_id": source.target_folder_id or "",
        "path_prefix": str((source.config or {}).get("path_prefix", "")).strip().strip("/"),
        "extraction_mode": source.extraction_mode,
        "llm_endpoint": source.llm_endpoint or "",
        "llm_model": source.llm_model or "",
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]


class SyncWorker:
    """Executes queued sync jobs through Connector -> Extractor -> Sink and runs periodic scheduling."""

    def __init__(
        self,
        *,
        store: IngestStore,
        sink: SearchGatewaySink,
        http: SafeHTTPClient,
        secret_box: SecretBox | None,
        worker_id: str | None = None,
        lease_ttl_secs: int = 60,
        poll_secs: float = 2.0,
        scheduler_poll_secs: float = 30.0,
        metrics: IngestMetrics | None = None,
    ) -> None:
        self._store = store
        self._sink = sink
        self._http = http
        self._secret_box = secret_box
        self._metrics = metrics
        self._worker_id = worker_id or f"ingest-{socket.gethostname()}"
        self._lease_ttl_secs = lease_ttl_secs
        self._poll_secs = poll_secs
        self._scheduler_poll_secs = scheduler_poll_secs
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self, concurrency: int = 2) -> None:
        sched = threading.Thread(target=self._scheduler_loop, daemon=True)
        sched.start()
        self._threads.append(sched)
        for idx in range(max(1, concurrency)):
            t = threading.Thread(target=self._worker_loop, args=(f"{self._worker_id}-{idx}",), daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=3.0)

    def _scheduler_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._store.enqueue_due_scheduled_sources()
            except Exception:
                pass
            self._stop.wait(self._scheduler_poll_secs)

    def _worker_loop(self, wid: str) -> None:
        while not self._stop.is_set():
            try:
                job = self._store.claim_next_job(
                    wid,
                    self._lease_ttl_secs,
                    on_exhausted=self._record_exhausted_failures,
                )
                if job is not None:
                    self.execute_job(job)
                    continue
            except Exception:
                pass
            self._stop.wait(self._poll_secs)

    def _record_exhausted_failures(self, count: int) -> None:
        if self._metrics is not None:
            for _ in range(count):
                self._metrics.record_job_finished("failed")

    def _decrypt(self, ciphertext: str, source: IngestSourceRecord, field: str) -> str:
        if not ciphertext or self._secret_box is None:
            return ""
        return self._secret_box.decrypt(ciphertext, build_credential_aad(source.tenant_id, source.source_id, field))

    def _build_extractor(self, source: IngestSourceRecord) -> DocumentExtractor:
        if source.extraction_mode == "llm" and source.llm_endpoint and source.llm_model:
            api_key = self._decrypt(source.llm_api_key_ciphertext, source, "llm_api_key")
            return OpenAILLMExtractor(
                self._http,
                endpoint=source.llm_endpoint,
                model=source.llm_model,
                api_key=api_key,
            )
        return DeterministicExtractor()

    def probe_source(self, source: IngestSourceRecord) -> tuple[bool, str]:
        if source.kind == "web_url":
            return WebURLConnector(self._http).probe(source.config)
        if source.kind == "github":
            token = self._decrypt(source.credentials_ciphertext, source, "credentials")
            return GitHubConnector(self._http).probe(source.config, token=token)
        return False, f"unsupported kind: {source.kind}"

    def execute_job(self, job: SyncJobRecord) -> None:
        if self._metrics is not None:
            self._metrics.inc_active_jobs()
        stop_hb = threading.Event()
        lease_lost = threading.Event()
        hb_thread: threading.Thread | None = None
        hb_started = False
        added = updated = skipped = deleted = failed = llm_degraded = 0
        try:
            if job.lease_owner:
                interval = max(1.0, self._lease_ttl_secs / 3.0)

                def _heartbeat() -> None:
                    while not stop_hb.wait(interval):
                        try:
                            if not self._store.renew_job_lease(
                                job.job_id, job.lease_owner or "", self._lease_ttl_secs
                            ):
                                lease_lost.set()
                                break
                        except Exception:
                            pass

                hb_thread = threading.Thread(target=_heartbeat, daemon=True)
                hb_thread.start()
                hb_started = True

            source = self._store.get_source(job.tenant_id, job.source_id, None)
            if source is None:
                accepted = self._store.finish_job(
                    job.job_id,
                    "failed",
                    added=0,
                    updated=0,
                    skipped=0,
                    deleted=0,
                    failed=0,
                    llm_degraded=0,
                    error_code="source_not_found",
                    lease_owner=job.lease_owner,
                )
                if accepted and self._metrics is not None:
                    self._metrics.record_job_finished("failed")
                return

            existing_docs = self._sink.list_source_documents(
                tenant_id=source.tenant_id,
                source_id=source.source_id,
                allowed_scopes=[source.data_scope],
            )
            sync_fp = _source_sync_fingerprint(source)
            existing_by_ext: dict[str, str] = {}
            known_shas: dict[str, str] = {}
            for d in existing_docs:
                ext_id = d.get("external_id")
                if ext_id:
                    existing_by_ext[str(ext_id)] = str(d["id"])
                    if str(d.get("space_id") or "") == source.space_id:
                        meta = d.get("metadata") or {}
                        if (
                            isinstance(meta, dict)
                            and meta.get("github_sha")
                            and meta.get("sync_config_fingerprint") == sync_fp
                        ):
                            known_shas[str(ext_id)] = str(meta["github_sha"])

            if source.kind == "web_url":
                batch = WebURLConnector(self._http).fetch(source.config)
            elif source.kind == "github":
                token = self._decrypt(source.credentials_ciphertext, source, "credentials")
                batch = GitHubConnector(self._http).fetch(source.config, token=token, known_shas=known_shas)
            else:
                raise ValueError(f"unsupported source kind: {source.kind}")

            failed += len(batch.errors)
            extractor = self._build_extractor(source)
            folder_cache: dict[str, str] = {}
            seen_external_ids: set[str] = set()

            for item in batch.items:
                if lease_lost.is_set() or self._stop.is_set():
                    return
                seen_external_ids.add(item.external_id)
                if item.content_type == "unchanged":
                    skipped += 1
                    continue
                try:
                    extracted = extractor.extract(item)
                    extracted.metadata["sync_config_fingerprint"] = sync_fp
                    if extracted.llm_degraded:
                        llm_degraded += 1
                    target_folder = source.target_folder_id
                    if extracted.folder_path:
                        if extracted.folder_path not in folder_cache:
                            folder_cache[extracted.folder_path] = self._sink.ensure_folder_path(
                                tenant_id=source.tenant_id,
                                space_id=source.space_id,
                                path=extracted.folder_path,
                                allowed_scopes=[source.data_scope],
                            )
                        target_folder = folder_cache[extracted.folder_path]
                    existed = item.external_id in existing_by_ext
                    self._sink.upsert_document(
                        tenant_id=source.tenant_id,
                        data_scope=source.data_scope,
                        space_id=source.space_id,
                        folder_id=target_folder,
                        source_id=source.source_id,
                        doc=extracted,
                        allowed_scopes=[source.data_scope],
                    )
                    if existed:
                        updated += 1
                    else:
                        added += 1
                except Exception:
                    failed += 1

            # Only reconcile deletions when enumeration was complete (not truncated) and zero failures occurred.
            if source.delete_policy == "delete" and not batch.truncated and failed == 0:
                for ext_id, doc_id in existing_by_ext.items():
                    if lease_lost.is_set() or self._stop.is_set():
                        return
                    if ext_id not in seen_external_ids:
                        try:
                            self._sink.delete_document(
                                tenant_id=source.tenant_id,
                                doc_id=doc_id,
                                allowed_scopes=[source.data_scope],
                            )
                            deleted += 1
                        except Exception:
                            failed += 1

            status: SyncStatus = "completed"
            err_code: str | None = None
            if failed > 0:
                status = "failed" if (added + updated + skipped) == 0 else "partial"
                err_code = "partial_sync_errors"
            if lease_lost.is_set():
                return
            accepted = self._store.finish_job(
                job.job_id,
                status,
                added=added,
                updated=updated,
                skipped=skipped,
                deleted=deleted,
                failed=failed,
                llm_degraded=llm_degraded,
                error_code=err_code,
                lease_owner=job.lease_owner,
            )
            if accepted and self._metrics is not None:
                self._metrics.record_job_finished(
                    status,
                    added=added,
                    updated=updated,
                    skipped=skipped,
                    deleted=deleted,
                    failed=failed,
                )
        except Exception:
            if lease_lost.is_set():
                return
            accepted = self._store.finish_job(
                job.job_id,
                "failed",
                added=added,
                updated=updated,
                skipped=skipped,
                deleted=deleted,
                failed=failed + 1,
                llm_degraded=llm_degraded,
                error_code="sync_execution_failed",
                lease_owner=job.lease_owner,
            )
            if accepted and self._metrics is not None:
                self._metrics.record_job_finished(
                    "failed",
                    added=added,
                    updated=updated,
                    skipped=skipped,
                    deleted=deleted,
                    failed=failed + 1,
                )
        finally:
            try:
                stop_hb.set()
                if hb_started and hb_thread is not None:
                    hb_thread.join(timeout=1.0)
            finally:
                if self._metrics is not None:
                    self._metrics.dec_active_jobs()
