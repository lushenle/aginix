from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

from app.models import ExtractedDocument

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _validate_path_id(value: str, label: str) -> str:
    cleaned = value.strip()
    if not _SAFE_ID_RE.match(cleaned) or cleaned in {".", ".."} or ".." in cleaned:
        raise ValueError(f"invalid {label}")
    return quote(cleaned, safe="")


class SearchGatewaySink:
    """Writes extracted documents and maps folder trees via search-gateway's standard HTTP API."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        ca_cert_path: str | None = None,
        timeout_secs: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._verify: bool | str = ca_cert_path if ca_cert_path else True
        self._timeout = timeout_secs
        self._transport = transport

    def _client(self) -> httpx.Client:
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(self._timeout),
            "verify": self._verify,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_key}"}

    def ensure_folder_path(
        self,
        *,
        tenant_id: str,
        space_id: str,
        path: str,
        allowed_scopes: list[str] | None = None,
    ) -> str:
        params: dict[str, str] = {}
        if allowed_scopes:
            params["data_scopes"] = ",".join(allowed_scopes)
        safe_space = _validate_path_id(space_id, "space_id")
        with self._client() as client:
            resp = client.post(
                f"{self._base_url}/v1/spaces/{safe_space}/folders/ensure-path",
                params=params,
                headers=self._headers(),
                json={"tenant_id": tenant_id, "path": path},
            )
            resp.raise_for_status()
            return str(resp.json()["folder_id"])

    def list_source_documents(
        self,
        *,
        tenant_id: str,
        source_id: str,
        allowed_scopes: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        offset = 0
        limit = 100
        with self._client() as client:
            while True:
                params: dict[str, Any] = {
                    "tenant_id": tenant_id,
                    "source_id": source_id,
                    "limit": limit,
                    "offset": offset,
                }
                if allowed_scopes:
                    params["data_scopes"] = ",".join(allowed_scopes)
                resp = client.get(
                    f"{self._base_url}/v1/documents",
                    params=params,
                    headers=self._headers(),
                )
                resp.raise_for_status()
                items = resp.json().get("items") or []
                out.extend(items)
                if len(items) < limit:
                    break
                offset += limit
        return out

    def upsert_document(
        self,
        *,
        tenant_id: str,
        data_scope: str,
        space_id: str,
        folder_id: str | None,
        source_id: str,
        doc: ExtractedDocument,
        allowed_scopes: list[str] | None = None,
    ) -> str:
        params: dict[str, str] = {}
        if allowed_scopes:
            params["data_scopes"] = ",".join(allowed_scopes)
        payload = {
            "documents": [
                {
                    "tenant_id": tenant_id,
                    "data_scope": data_scope,
                    "space_id": space_id,
                    "folder_id": folder_id,
                    "source_id": source_id,
                    "external_id": doc.external_id,
                    "source_url": doc.source_url,
                    "title": doc.title,
                    "content": doc.content,
                    "metadata": doc.metadata,
                }
            ]
        }
        with self._client() as client:
            resp = client.post(
                f"{self._base_url}/v1/documents",
                params=params,
                headers=self._headers(),
                json=payload,
            )
            resp.raise_for_status()
            ids = resp.json().get("ids") or []
            return str(ids[0]) if ids else ""

    def upload_file(
        self,
        *,
        tenant_id: str,
        data_scope: str,
        space_id: str,
        folder_id: str | None,
        filename: str,
        data: bytes,
        allowed_scopes: list[str] | None = None,
    ) -> dict[str, Any]:
        params: dict[str, str] = {}
        if allowed_scopes:
            params["data_scopes"] = ",".join(allowed_scopes)
        form: dict[str, str] = {
            "tenant_id": tenant_id,
            "data_scope": data_scope,
            "space_id": space_id,
        }
        if folder_id:
            form["folder_id"] = folder_id
        if allowed_scopes:
            form["allowed_data_scopes"] = ",".join(allowed_scopes)
        with self._client() as client:
            resp = client.post(
                f"{self._base_url}/v1/documents/upload",
                params=params,
                headers=self._headers(),
                data=form,
                files={"file": (filename, data)},
            )
            resp.raise_for_status()
            return dict(resp.json())

    def delete_document(
        self,
        *,
        tenant_id: str,
        doc_id: str,
        allowed_scopes: list[str] | None = None,
    ) -> None:
        params: dict[str, str] = {"tenant_id": tenant_id}
        if allowed_scopes:
            params["data_scopes"] = ",".join(allowed_scopes)
        safe_doc = _validate_path_id(doc_id, "doc_id")
        with self._client() as client:
            resp = client.delete(
                f"{self._base_url}/v1/documents/{safe_doc}",
                params=params,
                headers=self._headers(),
            )
            if resp.status_code != 404:
                resp.raise_for_status()
