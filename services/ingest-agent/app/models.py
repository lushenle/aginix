from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

SourceKind = Literal["web_url", "github"]
ExtractionMode = Literal["deterministic", "llm"]
DeletePolicy = Literal["keep", "delete"]
SyncTrigger = Literal["manual", "scheduled"]
SyncStatus = Literal["queued", "running", "completed", "partial", "failed", "cancelled"]

ALLOWED_SOURCE_KINDS = frozenset({"web_url", "github"})
ALLOWED_EXTRACTION_MODES = frozenset({"deterministic", "llm"})
ALLOWED_DELETE_POLICIES = frozenset({"keep", "delete"})
ALLOWED_SYNC_INTERVALS = frozenset({0, 3600, 21600, 43200, 86400})


@dataclass
class RawFetchedItem:
    external_id: str
    source_url: str
    title: str
    content: str
    content_type: str  # "html" | "md" | "txt"
    folder_path: str = ""
    sha_or_etag: str = ""
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass
class FetchBatchResult:
    items: list[RawFetchedItem]
    truncated: bool = False
    errors: list[str] = field(default_factory=list)


@dataclass
class ExtractedDocument:
    external_id: str
    source_url: str
    title: str
    content: str
    folder_path: str
    metadata: dict[str, str]
    llm_degraded: bool = False


@dataclass
class IngestSourceRecord:
    source_id: str
    tenant_id: str
    space_id: str
    data_scope: str
    target_folder_id: str | None
    kind: SourceKind
    name: str
    config: dict[str, Any]
    credentials_ciphertext: str
    llm_api_key_ciphertext: str
    extraction_mode: ExtractionMode
    llm_endpoint: str | None
    llm_model: str | None
    sync_interval_secs: int
    delete_policy: DeletePolicy
    enabled: bool
    next_sync_at: datetime | None
    last_synced_at: datetime | None
    last_sync_status: str | None
    last_sync_error: str | None
    revision: int
    created_at: datetime
    updated_at: datetime

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "tenant_id": self.tenant_id,
            "space_id": self.space_id,
            "data_scope": self.data_scope,
            "target_folder_id": self.target_folder_id,
            "kind": self.kind,
            "name": self.name,
            "config": self.config,
            "secret_configured": bool(self.credentials_ciphertext),
            "llm_secret_configured": bool(self.llm_api_key_ciphertext),
            "extraction_mode": self.extraction_mode,
            "llm_endpoint": self.llm_endpoint,
            "llm_model": self.llm_model,
            "sync_interval_secs": self.sync_interval_secs,
            "delete_policy": self.delete_policy,
            "enabled": self.enabled,
            "next_sync_at": self.next_sync_at.isoformat() if self.next_sync_at else None,
            "last_synced_at": self.last_synced_at.isoformat() if self.last_synced_at else None,
            "last_sync_status": self.last_sync_status,
            "last_sync_error": self.last_sync_error,
            "revision": self.revision,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


@dataclass
class SyncJobRecord:
    job_id: str
    source_id: str
    tenant_id: str
    trigger: SyncTrigger
    status: SyncStatus
    added_docs: int = 0
    updated_docs: int = 0
    skipped_docs: int = 0
    deleted_docs: int = 0
    failed_docs: int = 0
    llm_degraded_docs: int = 0
    last_error_code: str | None = None
    lease_owner: str | None = None
    lease_expires_at: datetime | None = None
    attempt: int = 0
    max_attempts: int = 3
    created_at: datetime | None = None
    updated_at: datetime | None = None
    finished_at: datetime | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "source_id": self.source_id,
            "tenant_id": self.tenant_id,
            "trigger": self.trigger,
            "status": self.status,
            "added_docs": self.added_docs,
            "updated_docs": self.updated_docs,
            "skipped_docs": self.skipped_docs,
            "deleted_docs": self.deleted_docs,
            "failed_docs": self.failed_docs,
            "llm_degraded_docs": self.llm_degraded_docs,
            "last_error_code": self.last_error_code,
            "attempt": self.attempt,
            "max_attempts": self.max_attempts,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }
