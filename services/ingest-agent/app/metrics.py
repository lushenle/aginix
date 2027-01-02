from __future__ import annotations

import threading

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    GCCollector,
    Gauge,
    PlatformCollector,
    ProcessCollector,
    generate_latest,
)

_ALLOWED_METHODS = frozenset({"GET", "POST", "PATCH", "PUT", "DELETE"})
_SYNC_STATUSES = ("completed", "partial", "failed", "cancelled")
_DOC_OUTCOMES = ("added", "updated", "skipped", "deleted", "failed")


class IngestMetrics:
    """Prometheus metrics registry for ingest-agent powered by official prometheus_client."""

    content_type = CONTENT_TYPE_LATEST

    def __init__(self) -> None:
        self._registry = CollectorRegistry(auto_describe=True)
        ProcessCollector(registry=self._registry)
        GCCollector(registry=self._registry)
        PlatformCollector(registry=self._registry)

        self._python_threads = Gauge(
            "python_threads_active",
            "Number of active Python threads in ingest-agent.",
            registry=self._registry,
        )
        self._active_jobs = Gauge(
            "ingest_agent_active_jobs",
            "Currently executing sync jobs.",
            registry=self._registry,
        )
        self._http_requests = Counter(
            "ingest_agent_http_requests_total",
            "Total HTTP requests handled by ingest-agent.",
            ["method", "status_class"],
            registry=self._registry,
        )
        self._sync_jobs = Counter(
            "ingest_agent_sync_jobs_total",
            "Total finished sync jobs by terminal status.",
            ["status"],
            registry=self._registry,
        )
        for status in _SYNC_STATUSES:
            self._sync_jobs.labels(status=status)

        self._docs_processed = Counter(
            "ingest_agent_docs_processed_total",
            "Total documents processed by sync jobs.",
            ["outcome"],
            registry=self._registry,
        )
        for outcome in _DOC_OUTCOMES:
            self._docs_processed.labels(outcome=outcome)

    def record_http_request(self, method: str, status_code: int) -> None:
        cls = f"{status_code // 100}xx" if 100 <= status_code < 600 else "other"
        clean_method = method.upper() if method.upper() in _ALLOWED_METHODS else "OTHER"
        self._http_requests.labels(method=clean_method, status_class=cls).inc()

    def inc_active_jobs(self) -> None:
        self._active_jobs.inc()

    def dec_active_jobs(self) -> None:
        self._active_jobs.dec()

    def record_job_finished(
        self,
        status: str,
        *,
        added: int = 0,
        updated: int = 0,
        skipped: int = 0,
        deleted: int = 0,
        failed: int = 0,
    ) -> None:
        safe_status = status if status in _SYNC_STATUSES else "failed"
        self._sync_jobs.labels(status=safe_status).inc()
        if added > 0:
            self._docs_processed.labels(outcome="added").inc(added)
        if updated > 0:
            self._docs_processed.labels(outcome="updated").inc(updated)
        if skipped > 0:
            self._docs_processed.labels(outcome="skipped").inc(skipped)
        if deleted > 0:
            self._docs_processed.labels(outcome="deleted").inc(deleted)
        if failed > 0:
            self._docs_processed.labels(outcome="failed").inc(failed)

    def render_prometheus_text(self) -> str:
        self._python_threads.set(threading.active_count())
        return generate_latest(self._registry).decode("utf-8")
