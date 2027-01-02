from __future__ import annotations

import json
import queue
import secrets
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Iterator, Protocol

from app.models import IngestSourceRecord, SyncJobRecord, SyncStatus, SyncTrigger

INGEST_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS ingest_sources (
    source_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    space_id TEXT NOT NULL,
    data_scope TEXT NOT NULL,
    target_folder_id TEXT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('web_url', 'github')),
    name TEXT NOT NULL,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    credentials_ciphertext TEXT NOT NULL DEFAULT '',
    llm_api_key_ciphertext TEXT NOT NULL DEFAULT '',
    extraction_mode TEXT NOT NULL DEFAULT 'deterministic' CHECK (extraction_mode IN ('deterministic', 'llm')),
    llm_endpoint TEXT NULL,
    llm_model TEXT NULL,
    sync_interval_secs INT NOT NULL DEFAULT 0 CHECK (sync_interval_secs >= 0),
    delete_policy TEXT NOT NULL DEFAULT 'keep' CHECK (delete_policy IN ('keep', 'delete')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    next_sync_at TIMESTAMPTZ NULL,
    last_synced_at TIMESTAMPTZ NULL,
    last_sync_status TEXT NULL,
    last_sync_error TEXT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ingest_sources_tenant_scope
    ON ingest_sources (tenant_id, data_scope);

CREATE INDEX IF NOT EXISTS idx_ingest_sources_schedule
    ON ingest_sources (next_sync_at)
    WHERE enabled = TRUE AND sync_interval_secs > 0;

CREATE TABLE IF NOT EXISTS ingest_sync_jobs (
    job_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES ingest_sources(source_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    trigger TEXT NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
    added_docs INT NOT NULL DEFAULT 0,
    updated_docs INT NOT NULL DEFAULT 0,
    skipped_docs INT NOT NULL DEFAULT 0,
    deleted_docs INT NOT NULL DEFAULT 0,
    failed_docs INT NOT NULL DEFAULT 0,
    llm_degraded_docs INT NOT NULL DEFAULT 0,
    last_error_code TEXT NULL,
    lease_owner TEXT NULL,
    lease_expires_at TIMESTAMPTZ NULL,
    attempt INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_ingest_sync_jobs_sched
    ON ingest_sync_jobs (status, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_ingest_sync_jobs_source_created
    ON ingest_sync_jobs (source_id, created_at DESC);
"""


def _now() -> datetime:
    return datetime.now(UTC)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


class IngestStore(Protocol):
    def ping(self) -> bool: ...
    def list_sources(self, tenant_id: str, allowed_scopes: list[str] | None) -> list[IngestSourceRecord]: ...
    def get_source(self, tenant_id: str, source_id: str, allowed_scopes: list[str] | None) -> IngestSourceRecord | None: ...
    def create_source(self, rec: IngestSourceRecord) -> IngestSourceRecord: ...
    def update_source(self, rec: IngestSourceRecord) -> IngestSourceRecord | None: ...
    def delete_source(self, tenant_id: str, source_id: str, allowed_scopes: list[str] | None) -> bool: ...
    def enqueue_sync_job(self, tenant_id: str, source_id: str, trigger: SyncTrigger) -> SyncJobRecord | None: ...
    def list_sync_jobs(
        self,
        tenant_id: str,
        source_id: str | None,
        limit: int = 30,
        allowed_scopes: list[str] | None = None,
    ) -> list[SyncJobRecord]: ...
    def cancel_sync_job(
        self,
        tenant_id: str,
        job_id: str,
        allowed_scopes: list[str] | None = None,
    ) -> bool: ...
    def enqueue_due_scheduled_sources(self, now: datetime | None = None) -> int: ...
    def claim_next_job(
        self,
        worker_id: str,
        lease_ttl_secs: int,
        *,
        on_exhausted: Callable[[int], None] | None = None,
    ) -> SyncJobRecord | None: ...
    def renew_job_lease(self, job_id: str, worker_id: str, lease_ttl_secs: int) -> bool: ...
    def finish_job(
        self,
        job_id: str,
        status: SyncStatus,
        *,
        added: int,
        updated: int,
        skipped: int,
        deleted: int,
        failed: int,
        llm_degraded: int,
        error_code: str | None,
        lease_owner: str | None = None,
    ) -> bool: ...


class InMemoryIngestStore:
    """Thread-safe in-memory store for offline unit & API tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sources: dict[str, IngestSourceRecord] = {}
        self._jobs: dict[str, SyncJobRecord] = {}

    def ping(self) -> bool:
        return True

    def list_sources(self, tenant_id: str, allowed_scopes: list[str] | None) -> list[IngestSourceRecord]:
        with self._lock:
            out = [
                s
                for s in self._sources.values()
                if s.tenant_id == tenant_id
                and (allowed_scopes is None or s.data_scope in allowed_scopes)
            ]
            out.sort(key=lambda s: s.created_at, reverse=True)
            return out

    def get_source(self, tenant_id: str, source_id: str, allowed_scopes: list[str] | None) -> IngestSourceRecord | None:
        with self._lock:
            s = self._sources.get(source_id)
            if s is None or s.tenant_id != tenant_id:
                return None
            if allowed_scopes is not None and s.data_scope not in allowed_scopes:
                return None
            return s

    def create_source(self, rec: IngestSourceRecord) -> IngestSourceRecord:
        with self._lock:
            self._sources[rec.source_id] = rec
            return rec

    def update_source(self, rec: IngestSourceRecord) -> IngestSourceRecord | None:
        with self._lock:
            if rec.source_id not in self._sources:
                return None
            self._sources[rec.source_id] = rec
            return rec

    def delete_source(self, tenant_id: str, source_id: str, allowed_scopes: list[str] | None) -> bool:
        with self._lock:
            s = self._sources.get(source_id)
            if s is None or s.tenant_id != tenant_id:
                return False
            if allowed_scopes is not None and s.data_scope not in allowed_scopes:
                return False
            del self._sources[source_id]
            return True

    def enqueue_sync_job(self, tenant_id: str, source_id: str, trigger: SyncTrigger) -> SyncJobRecord | None:
        with self._lock:
            s = self._sources.get(source_id)
            if s is None or s.tenant_id != tenant_id:
                return None
            for j in self._jobs.values():
                if j.source_id == source_id and j.status in {"queued", "running"}:
                    return None
            now = _now()
            job = SyncJobRecord(
                job_id=_new_id("sjob"),
                source_id=source_id,
                tenant_id=tenant_id,
                trigger=trigger,
                status="queued",
                created_at=now,
                updated_at=now,
            )
            self._jobs[job.job_id] = job
            return job

    def list_sync_jobs(
        self,
        tenant_id: str,
        source_id: str | None,
        limit: int = 30,
        allowed_scopes: list[str] | None = None,
    ) -> list[SyncJobRecord]:
        with self._lock:
            out: list[SyncJobRecord] = []
            for j in self._jobs.values():
                if j.tenant_id != tenant_id or (source_id and j.source_id != source_id):
                    continue
                if allowed_scopes is not None:
                    src = self._sources.get(j.source_id)
                    if src is None or src.data_scope not in allowed_scopes:
                        continue
                out.append(j)
            out.sort(key=lambda j: j.created_at or _now(), reverse=True)
            return out[: max(1, min(limit, 100))]

    def cancel_sync_job(
        self,
        tenant_id: str,
        job_id: str,
        allowed_scopes: list[str] | None = None,
    ) -> bool:
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None or j.tenant_id != tenant_id or j.status not in {"queued", "running"}:
                return False
            if allowed_scopes is not None:
                src = self._sources.get(j.source_id)
                if src is None or src.data_scope not in allowed_scopes:
                    return False
            j.status = "cancelled"
            j.finished_at = _now()
            j.updated_at = j.finished_at
            return True

    def enqueue_due_scheduled_sources(self, now: datetime | None = None) -> int:
        cur = now or _now()
        enqueued = 0
        with self._lock:
            for s in self._sources.values():
                if not s.enabled or s.sync_interval_secs <= 0 or s.next_sync_at is None or s.next_sync_at > cur:
                    continue
                has_active = any(
                    j.source_id == s.source_id and j.status in {"queued", "running"}
                    for j in self._jobs.values()
                )
                s.next_sync_at = cur + timedelta(seconds=s.sync_interval_secs)
                if has_active:
                    continue
                job = SyncJobRecord(
                    job_id=_new_id("sjob"),
                    source_id=s.source_id,
                    tenant_id=s.tenant_id,
                    trigger="scheduled",
                    status="queued",
                    created_at=cur,
                    updated_at=cur,
                )
                self._jobs[job.job_id] = job
                enqueued += 1
        return enqueued

    def claim_next_job(
        self,
        worker_id: str,
        lease_ttl_secs: int,
        *,
        on_exhausted: Callable[[int], None] | None = None,
    ) -> SyncJobRecord | None:
        now = _now()
        exhausted = 0
        claimed_job: SyncJobRecord | None = None
        with self._lock:
            for j in self._jobs.values():
                if (
                    j.status == "running"
                    and (j.lease_expires_at is None or j.lease_expires_at < now)
                    and j.attempt >= j.max_attempts
                ):
                    j.status = "failed"
                    j.last_error_code = "lease_exhausted"
                    j.lease_owner = None
                    j.lease_expires_at = None
                    j.updated_at = now
                    j.finished_at = now
                    exhausted += 1
            candidates = [
                j
                for j in self._jobs.values()
                if (
                    j.status == "queued"
                    or (j.status == "running" and (j.lease_expires_at is None or j.lease_expires_at < now))
                )
                and j.attempt < j.max_attempts
            ]
            if candidates:
                candidates.sort(key=lambda j: j.created_at or now)
                j = candidates[0]
                j.status = "running"
                j.lease_owner = worker_id
                j.lease_expires_at = now + timedelta(seconds=lease_ttl_secs)
                j.attempt += 1
                j.updated_at = now
                claimed_job = j
        if exhausted > 0 and on_exhausted is not None:
            on_exhausted(exhausted)
        return claimed_job

    def renew_job_lease(self, job_id: str, worker_id: str, lease_ttl_secs: int) -> bool:
        now = _now()
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None or j.status != "running" or j.lease_owner != worker_id:
                return False
            j.lease_expires_at = now + timedelta(seconds=lease_ttl_secs)
            j.updated_at = now
            return True

    def finish_job(
        self,
        job_id: str,
        status: SyncStatus,
        *,
        added: int,
        updated: int,
        skipped: int,
        deleted: int,
        failed: int,
        llm_degraded: int,
        error_code: str | None,
        lease_owner: str | None = None,
    ) -> bool:
        now = _now()
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None:
                return False
            if lease_owner is not None and (j.status != "running" or j.lease_owner != lease_owner):
                return False
            accepted = j.status != "cancelled"
            if j.status != "cancelled":
                j.status = status
            j.added_docs = added
            j.updated_docs = updated
            j.skipped_docs = skipped
            j.deleted_docs = deleted
            j.failed_docs = failed
            j.llm_degraded_docs = llm_degraded
            j.last_error_code = error_code
            j.lease_owner = None
            j.lease_expires_at = None
            j.updated_at = now
            j.finished_at = now
            s = self._sources.get(j.source_id)
            if s is not None:
                s.last_synced_at = now
                s.last_sync_status = j.status
                s.last_sync_error = error_code
                s.updated_at = now
            return accepted


class PostgresIngestStore:
    """PostgreSQL store using independent tables and FOR UPDATE SKIP LOCKED job claims."""

    def __init__(
        self,
        database_url: str,
        *,
        max_pool_size: int = 6,
        acquire_timeout_secs: float = 10.0,
    ) -> None:
        import psycopg

        self._dsn = database_url
        self._psycopg = psycopg
        pool_limit = max(1, max_pool_size)
        self._acquire_timeout_secs = max(0.1, acquire_timeout_secs)
        self._pool: queue.LifoQueue[Any] = queue.LifoQueue(maxsize=pool_limit)
        self._sem = threading.BoundedSemaphore(pool_limit)
        with self._connect() as conn:
            conn.execute(INGEST_SCHEMA_DDL)
            conn.commit()

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        if not self._sem.acquire(timeout=self._acquire_timeout_secs):
            raise TimeoutError("postgres connection pool exhausted")
        conn = None
        broken = False
        try:
            while True:
                try:
                    candidate = self._pool.get_nowait()
                except queue.Empty:
                    break
                if getattr(candidate, "closed", False):
                    continue
                try:
                    candidate.execute("SELECT 1")
                    candidate.rollback()
                    conn = candidate
                    break
                except Exception:
                    try:
                        candidate.close()
                    except Exception:
                        pass
            try:
                if conn is None:
                    conn = self._psycopg.connect(self._dsn)
                yield conn
            except Exception:
                broken = True
                if conn is not None:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                raise
        finally:
            if conn is not None:
                if not broken and not getattr(conn, "closed", False):
                    try:
                        # Ensure read-only SELECTs never return a connection in `idle in transaction` state.
                        conn.rollback()
                    except Exception:
                        broken = True
                if broken or getattr(conn, "closed", False):
                    try:
                        conn.close()
                    except Exception:
                        pass
                else:
                    try:
                        self._pool.put_nowait(conn)
                    except queue.Full:
                        try:
                            conn.close()
                        except Exception:
                            pass
            self._sem.release()

    def close(self) -> None:
        while True:
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                break
            try:
                conn.close()
            except Exception:
                pass

    def ping(self) -> bool:
        try:
            with self._connect() as conn:
                conn.execute("SELECT 1")
            return True
        except Exception:
            return False

    @staticmethod
    def _row_to_source(r: tuple[Any, ...]) -> IngestSourceRecord:
        cfg = r[7] if isinstance(r[7], dict) else json.loads(r[7] or "{}")
        return IngestSourceRecord(
            source_id=r[0],
            tenant_id=r[1],
            space_id=r[2],
            data_scope=r[3],
            target_folder_id=r[4],
            kind=r[5],
            name=r[6],
            config=cfg,
            credentials_ciphertext=r[8],
            llm_api_key_ciphertext=r[9],
            extraction_mode=r[10],
            llm_endpoint=r[11],
            llm_model=r[12],
            sync_interval_secs=int(r[13]),
            delete_policy=r[14],
            enabled=bool(r[15]),
            next_sync_at=r[16],
            last_synced_at=r[17],
            last_sync_status=r[18],
            last_sync_error=r[19],
            revision=int(r[20]),
            created_at=r[21],
            updated_at=r[22],
        )

    @staticmethod
    def _row_to_job(r: tuple[Any, ...]) -> SyncJobRecord:
        return SyncJobRecord(
            job_id=r[0],
            source_id=r[1],
            tenant_id=r[2],
            trigger=r[3],
            status=r[4],
            added_docs=int(r[5]),
            updated_docs=int(r[6]),
            skipped_docs=int(r[7]),
            deleted_docs=int(r[8]),
            failed_docs=int(r[9]),
            llm_degraded_docs=int(r[10]),
            last_error_code=r[11],
            lease_owner=r[12],
            lease_expires_at=r[13],
            attempt=int(r[14]),
            max_attempts=int(r[15]),
            created_at=r[16],
            updated_at=r[17],
            finished_at=r[18],
        )

    def list_sources(self, tenant_id: str, allowed_scopes: list[str] | None) -> list[IngestSourceRecord]:
        with self._connect() as conn:
            cur = conn.execute(
                """
                SELECT source_id, tenant_id, space_id, data_scope, target_folder_id, kind, name,
                       config_json, credentials_ciphertext, llm_api_key_ciphertext, extraction_mode,
                       llm_endpoint, llm_model, sync_interval_secs, delete_policy, enabled,
                       next_sync_at, last_synced_at, last_sync_status, last_sync_error,
                       revision, created_at, updated_at
                FROM ingest_sources
                WHERE tenant_id = %s
                  AND (%s::text[] IS NULL OR data_scope = ANY(%s::text[]))
                ORDER BY created_at DESC
                """,
                (tenant_id, allowed_scopes, allowed_scopes),
            )
            return [self._row_to_source(r) for r in cur.fetchall()]

    def get_source(self, tenant_id: str, source_id: str, allowed_scopes: list[str] | None) -> IngestSourceRecord | None:
        with self._connect() as conn:
            cur = conn.execute(
                """
                SELECT source_id, tenant_id, space_id, data_scope, target_folder_id, kind, name,
                       config_json, credentials_ciphertext, llm_api_key_ciphertext, extraction_mode,
                       llm_endpoint, llm_model, sync_interval_secs, delete_policy, enabled,
                       next_sync_at, last_synced_at, last_sync_status, last_sync_error,
                       revision, created_at, updated_at
                FROM ingest_sources
                WHERE source_id = %s AND tenant_id = %s
                  AND (%s::text[] IS NULL OR data_scope = ANY(%s::text[]))
                """,
                (source_id, tenant_id, allowed_scopes, allowed_scopes),
            )
            row = cur.fetchone()
            return self._row_to_source(row) if row else None

    def create_source(self, rec: IngestSourceRecord) -> IngestSourceRecord:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ingest_sources (
                    source_id, tenant_id, space_id, data_scope, target_folder_id, kind, name,
                    config_json, credentials_ciphertext, llm_api_key_ciphertext, extraction_mode,
                    llm_endpoint, llm_model, sync_interval_secs, delete_policy, enabled,
                    next_sync_at, revision, created_at, updated_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s,%s,%s,1,%s,%s)
                """,
                (
                    rec.source_id, rec.tenant_id, rec.space_id, rec.data_scope, rec.target_folder_id,
                    rec.kind, rec.name, json.dumps(rec.config), rec.credentials_ciphertext,
                    rec.llm_api_key_ciphertext, rec.extraction_mode, rec.llm_endpoint, rec.llm_model,
                    rec.sync_interval_secs, rec.delete_policy, rec.enabled, rec.next_sync_at,
                    rec.created_at, rec.updated_at,
                ),
            )
            conn.commit()
            return rec

    def update_source(self, rec: IngestSourceRecord) -> IngestSourceRecord | None:
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE ingest_sources
                SET space_id=%s, data_scope=%s, target_folder_id=%s, name=%s, config_json=%s::jsonb,
                    credentials_ciphertext=%s, llm_api_key_ciphertext=%s, extraction_mode=%s,
                    llm_endpoint=%s, llm_model=%s, sync_interval_secs=%s, delete_policy=%s,
                    enabled=%s, next_sync_at=%s, revision=revision+1, updated_at=NOW()
                WHERE source_id=%s AND tenant_id=%s
                RETURNING revision, updated_at
                """,
                (
                    rec.space_id, rec.data_scope, rec.target_folder_id, rec.name, json.dumps(rec.config),
                    rec.credentials_ciphertext, rec.llm_api_key_ciphertext, rec.extraction_mode,
                    rec.llm_endpoint, rec.llm_model, rec.sync_interval_secs, rec.delete_policy,
                    rec.enabled, rec.next_sync_at, rec.source_id, rec.tenant_id,
                ),
            )
            row = cur.fetchone()
            conn.commit()
            if not row:
                return None
            rec.revision = int(row[0])
            rec.updated_at = row[1]
            return rec

    def delete_source(self, tenant_id: str, source_id: str, allowed_scopes: list[str] | None) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                """
                DELETE FROM ingest_sources
                WHERE source_id=%s AND tenant_id=%s
                  AND (%s::text[] IS NULL OR data_scope = ANY(%s::text[]))
                """,
                (source_id, tenant_id, allowed_scopes, allowed_scopes),
            )
            conn.commit()
            return cur.rowcount > 0

    def enqueue_sync_job(self, tenant_id: str, source_id: str, trigger: SyncTrigger) -> SyncJobRecord | None:
        with self._connect() as conn:
            cur = conn.execute(
                "SELECT source_id FROM ingest_sources WHERE source_id=%s AND tenant_id=%s FOR UPDATE",
                (source_id, tenant_id),
            )
            if cur.fetchone() is None:
                return None
            active = conn.execute(
                "SELECT 1 FROM ingest_sync_jobs WHERE source_id=%s AND status IN ('queued','running') LIMIT 1",
                (source_id,),
            ).fetchone()
            if active is not None:
                return None
            now = _now()
            job_id = _new_id("sjob")
            conn.execute(
                """
                INSERT INTO ingest_sync_jobs (job_id, source_id, tenant_id, trigger, status, created_at, updated_at)
                VALUES (%s,%s,%s,%s,'queued',%s,%s)
                """,
                (job_id, source_id, tenant_id, trigger, now, now),
            )
            conn.commit()
            return SyncJobRecord(job_id=job_id, source_id=source_id, tenant_id=tenant_id, trigger=trigger, status="queued", created_at=now, updated_at=now)

    def list_sync_jobs(
        self,
        tenant_id: str,
        source_id: str | None,
        limit: int = 30,
        allowed_scopes: list[str] | None = None,
    ) -> list[SyncJobRecord]:
        with self._connect() as conn:
            if allowed_scopes is not None:
                cur = conn.execute(
                    """
                    SELECT j.job_id, j.source_id, j.tenant_id, j.trigger, j.status, j.added_docs, j.updated_docs,
                           j.skipped_docs, j.deleted_docs, j.failed_docs, j.llm_degraded_docs, j.last_error_code,
                           j.lease_owner, j.lease_expires_at, j.attempt, j.max_attempts, j.created_at, j.updated_at, j.finished_at
                    FROM ingest_sync_jobs j
                    JOIN ingest_sources s ON s.source_id = j.source_id AND s.tenant_id = j.tenant_id
                    WHERE j.tenant_id=%s AND (%s::text IS NULL OR j.source_id=%s::text)
                      AND s.data_scope = ANY(%s)
                    ORDER BY j.created_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, source_id, source_id, allowed_scopes, max(1, min(limit, 100))),
                )
            else:
                cur = conn.execute(
                    """
                    SELECT job_id, source_id, tenant_id, trigger, status, added_docs, updated_docs,
                           skipped_docs, deleted_docs, failed_docs, llm_degraded_docs, last_error_code,
                           lease_owner, lease_expires_at, attempt, max_attempts, created_at, updated_at, finished_at
                    FROM ingest_sync_jobs
                    WHERE tenant_id=%s AND (%s::text IS NULL OR source_id=%s::text)
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, source_id, source_id, max(1, min(limit, 100))),
                )
            return [self._row_to_job(r) for r in cur.fetchall()]

    def cancel_sync_job(
        self,
        tenant_id: str,
        job_id: str,
        allowed_scopes: list[str] | None = None,
    ) -> bool:
        with self._connect() as conn:
            if allowed_scopes is not None:
                cur = conn.execute(
                    """
                    UPDATE ingest_sync_jobs j
                    SET status='cancelled', lease_owner=NULL, lease_expires_at=NULL, updated_at=NOW(), finished_at=NOW()
                    FROM ingest_sources s
                    WHERE j.job_id=%s AND j.tenant_id=%s AND j.status IN ('queued','running')
                      AND s.source_id = j.source_id AND s.tenant_id = j.tenant_id
                      AND s.data_scope = ANY(%s)
                    """,
                    (job_id, tenant_id, allowed_scopes),
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE ingest_sync_jobs
                    SET status='cancelled', lease_owner=NULL, lease_expires_at=NULL, updated_at=NOW(), finished_at=NOW()
                    WHERE job_id=%s AND tenant_id=%s AND status IN ('queued','running')
                    """,
                    (job_id, tenant_id),
                )
            conn.commit()
            return cur.rowcount > 0

    def enqueue_due_scheduled_sources(self, now: datetime | None = None) -> int:
        cur_time = now or _now()
        enqueued = 0
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT source_id, tenant_id, sync_interval_secs
                FROM ingest_sources
                WHERE enabled = TRUE AND sync_interval_secs > 0 AND next_sync_at <= %s
                FOR UPDATE SKIP LOCKED
                """,
                (cur_time,),
            ).fetchall()
            for sid, tid, interval in rows:
                conn.execute(
                    "UPDATE ingest_sources SET next_sync_at = %s WHERE source_id = %s",
                    (cur_time + timedelta(seconds=int(interval)), sid),
                )
                active = conn.execute(
                    "SELECT 1 FROM ingest_sync_jobs WHERE source_id=%s AND status IN ('queued','running') LIMIT 1",
                    (sid,),
                ).fetchone()
                if active is None:
                    conn.execute(
                        """
                        INSERT INTO ingest_sync_jobs (job_id, source_id, tenant_id, trigger, status, created_at, updated_at)
                        VALUES (%s,%s,%s,'scheduled','queued',%s,%s)
                        """,
                        (_new_id("sjob"), sid, tid, cur_time, cur_time),
                    )
                    enqueued += 1
            conn.commit()
        return enqueued

    def claim_next_job(
        self,
        worker_id: str,
        lease_ttl_secs: int,
        *,
        on_exhausted: Callable[[int], None] | None = None,
    ) -> SyncJobRecord | None:
        exhausted = 0
        result: SyncJobRecord | None = None
        with self._connect() as conn:
            ex_cur = conn.execute(
                """
                UPDATE ingest_sync_jobs
                SET status='failed', last_error_code='lease_exhausted',
                    lease_owner=NULL, lease_expires_at=NULL, updated_at=NOW(), finished_at=NOW()
                WHERE status='running' AND (lease_expires_at IS NULL OR lease_expires_at < NOW())
                  AND attempt >= max_attempts
                """
            )
            exhausted = max(0, ex_cur.rowcount or 0)
            row = conn.execute(
                """
                SELECT job_id FROM ingest_sync_jobs
                WHERE (status='queued' OR (status='running' AND (lease_expires_at IS NULL OR lease_expires_at < NOW())))
                  AND attempt < max_attempts
                ORDER BY created_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
                """
            ).fetchone()
            if row:
                job_id = row[0]
                claimed = conn.execute(
                    """
                    UPDATE ingest_sync_jobs
                    SET status='running', lease_owner=%s, lease_expires_at=NOW() + (%s * INTERVAL '1 second'),
                        attempt=attempt+1, updated_at=NOW()
                    WHERE job_id=%s
                    RETURNING job_id, source_id, tenant_id, trigger, status, added_docs, updated_docs,
                              skipped_docs, deleted_docs, failed_docs, llm_degraded_docs, last_error_code,
                              lease_owner, lease_expires_at, attempt, max_attempts, created_at, updated_at, finished_at
                    """,
                    (worker_id, lease_ttl_secs, job_id),
                ).fetchone()
                result = self._row_to_job(claimed) if claimed else None
            conn.commit()
        if exhausted > 0 and on_exhausted is not None:
            on_exhausted(exhausted)
        return result

    def renew_job_lease(self, job_id: str, worker_id: str, lease_ttl_secs: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE ingest_sync_jobs
                SET lease_expires_at = NOW() + (%s * INTERVAL '1 second'), updated_at = NOW()
                WHERE job_id=%s AND status='running' AND lease_owner=%s
                """,
                (lease_ttl_secs, job_id, worker_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def finish_job(
        self,
        job_id: str,
        status: SyncStatus,
        *,
        added: int,
        updated: int,
        skipped: int,
        deleted: int,
        failed: int,
        llm_degraded: int,
        error_code: str | None,
        lease_owner: str | None = None,
    ) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                """
                UPDATE ingest_sync_jobs
                SET status = CASE WHEN status='cancelled' THEN 'cancelled' ELSE %s END,
                    added_docs=%s, updated_docs=%s, skipped_docs=%s, deleted_docs=%s,
                    failed_docs=%s, llm_degraded_docs=%s, last_error_code=%s,
                    lease_owner=NULL, lease_expires_at=NULL, updated_at=NOW(), finished_at=NOW()
                WHERE job_id=%s AND (%s::text IS NULL OR (status='running' AND lease_owner=%s::text))
                RETURNING source_id, status
                """,
                (
                    status,
                    added,
                    updated,
                    skipped,
                    deleted,
                    failed,
                    llm_degraded,
                    error_code,
                    job_id,
                    lease_owner,
                    lease_owner,
                ),
            ).fetchone()
            if row:
                conn.execute(
                    """
                    UPDATE ingest_sources
                    SET last_synced_at=NOW(), last_sync_status=%s, last_sync_error=%s, updated_at=NOW()
                    WHERE source_id=%s
                    """,
                    (row[1], error_code, row[0]),
                )
            conn.commit()
            return bool(row) and str(row[1]) == status
