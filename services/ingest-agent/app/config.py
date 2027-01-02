from __future__ import annotations

import base64
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AgentConfig:
    bind_host: str
    bind_port: int
    api_key: str
    database_url: str
    search_gateway_url: str
    search_gateway_api_key: str
    secret_aes_key: bytes
    max_concurrent_jobs: int = 2
    scheduler_poll_secs: float = 30.0
    worker_poll_secs: float = 2.0
    lease_ttl_secs: int = 60
    search_gateway_ca_cert: str | None = None

    def __repr__(self) -> str:
        return (
            f"AgentConfig(bind_host={self.bind_host!r}, bind_port={self.bind_port}, "
            f"search_gateway_url={self.search_gateway_url!r}, "
            f"max_concurrent_jobs={self.max_concurrent_jobs}, api_key='<redacted>', "
            f"secret_aes_key='<redacted>')"
        )

    @classmethod
    def from_env(cls) -> AgentConfig:
        raw_key = os.environ.get("INGEST_AGENT_SECRET_AES_KEY", "").strip()
        aes_key = decode_aes_key(raw_key) if raw_key else b""
        return cls(
            bind_host=os.environ.get("INGEST_AGENT_HOST", "0.0.0.0").strip() or "0.0.0.0",
            bind_port=int(os.environ.get("INGEST_AGENT_PORT", "8090")),
            api_key=os.environ.get("INGEST_AGENT_API_KEY", "").strip(),
            database_url=os.environ.get("DATABASE_URL", "").strip(),
            search_gateway_url=os.environ.get("SEARCH_GATEWAY_URL", "").strip().rstrip("/"),
            search_gateway_api_key=os.environ.get("AGINIX_SEARCH_API_KEY", "").strip(),
            secret_aes_key=aes_key,
            max_concurrent_jobs=max(1, int(os.environ.get("INGEST_MAX_CONCURRENT_JOBS", "2"))),
            scheduler_poll_secs=max(5.0, float(os.environ.get("INGEST_SCHEDULER_POLL_SECS", "30"))),
            worker_poll_secs=max(0.5, float(os.environ.get("INGEST_WORKER_POLL_SECS", "2"))),
            lease_ttl_secs=max(15, int(os.environ.get("INGEST_LEASE_TTL_SECS", "60"))),
            search_gateway_ca_cert=os.environ.get("SEARCH_GATEWAY_CA_CERT", "").strip() or None,
        )


def decode_aes_key(raw: str) -> bytes:
    cleaned = raw.strip()
    if len(cleaned) == 64:
        try:
            decoded_hex = bytes.fromhex(cleaned)
            if len(decoded_hex) == 32:
                return decoded_hex
        except ValueError:
            pass
    decoded = base64.b64decode(cleaned, validate=True)
    if len(decoded) != 32:
        raise ValueError("INGEST_AGENT_SECRET_AES_KEY must decode to exactly 32 bytes")
    return decoded
