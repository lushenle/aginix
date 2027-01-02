from __future__ import annotations

import base64
import json
import re
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

from app.connectors import ALLOWED_TEXT_EXTENSIONS, folder_path_for_file
from app.models import FetchBatchResult, RawFetchedItem
from app.safe_http import SafeHTTPClient

MAX_GITHUB_FILES = 500
_OWNER_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_BLOB_SHA_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class GitHubConnector:
    """Fetches repository documentation files via GitHub REST Git Trees & Blobs APIs."""

    def __init__(self, http: SafeHTTPClient, api_base: str = "https://api.github.com") -> None:
        self._http = http
        self._api_base = api_base.rstrip("/")

    def _headers(self, token: str) -> dict[str, str]:
        hdrs = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "aginix-ingest-agent/0.1",
        }
        if token.strip():
            hdrs["Authorization"] = f"Bearer {token.strip()}"
        return hdrs

    @staticmethod
    def _resolve_owner_repo(config: dict[str, Any]) -> tuple[str, str]:
        owner = str(config.get("owner", "")).strip()
        repo = str(config.get("repo", "")).strip().strip("/")
        if not owner and "/" in repo:
            parts = [p.strip() for p in repo.split("/")]
            if len(parts) == 2 and parts[0] and parts[1]:
                owner, repo = parts[0], parts[1]
            else:
                return "", ""
        if (
            not _OWNER_REPO_SEGMENT_RE.match(owner)
            or not _OWNER_REPO_SEGMENT_RE.match(repo)
            or owner in {".", ".."}
            or repo in {".", ".."}
        ):
            return "", ""
        return owner, repo

    @staticmethod
    def _validate_branch(raw_branch: Any) -> str:
        branch = str(raw_branch or "main").strip() or "main"
        if (
            not _BRANCH_RE.match(branch)
            or branch.startswith("/")
            or branch.endswith("/")
            or "//" in branch
            or ".." in branch
        ):
            raise ValueError("invalid github branch name")
        return branch

    def probe(self, config: dict[str, Any], token: str = "") -> tuple[bool, str]:
        owner, repo = self._resolve_owner_repo(config)
        if not owner or not repo:
            return False, "owner and repo are required"
        try:
            branch = self._validate_branch(config.get("branch", "main"))
        except ValueError as exc:
            return False, str(exc)
        url = (
            f"{self._api_base}/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
            f"/branches/{quote(branch, safe='')}"
        )
        resp = self._http.get(url, headers=self._headers(token))
        if 200 <= resp.status_code < 300:
            return True, f"branch {owner}/{repo}@{branch} reachable"
        return False, f"GitHub API HTTP {resp.status_code}"

    def fetch(
        self,
        config: dict[str, Any],
        token: str = "",
        known_shas: dict[str, str] | None = None,
    ) -> FetchBatchResult:
        owner, repo = self._resolve_owner_repo(config)
        branch = self._validate_branch(config.get("branch", "main"))
        path_prefix = str(config.get("path_prefix", "")).strip().strip("/")
        raw_exts = config.get("extensions") or list(ALLOWED_TEXT_EXTENSIONS)
        allowed_exts = {
            (e if str(e).startswith(".") else f".{e}").lower() for e in raw_exts if str(e).strip()
        }
        if not owner or not repo:
            raise ValueError("github config requires owner and repo")

        hdrs = self._headers(token)
        tree_url = (
            f"{self._api_base}/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
            f"/git/trees/{quote(branch, safe='')}?recursive=1"
        )
        tree_resp = self._http.get(tree_url, headers=hdrs)
        if tree_resp.status_code < 200 or tree_resp.status_code >= 300:
            raise ValueError(f"GitHub tree fetch failed: HTTP {tree_resp.status_code}")
        tree_data = json.loads(tree_resp.text)
        truncated = bool(tree_data.get("truncated", False))
        entries = tree_data.get("tree") or []

        known = known_shas or {}
        items: list[RawFetchedItem] = []
        errors: list[str] = []
        matched_count = 0

        for entry in entries:
            if entry.get("type") != "blob":
                continue
            rel_path = str(entry.get("path", "")).lstrip("/")
            if not rel_path:
                continue
            if path_prefix and not (rel_path == path_prefix or rel_path.startswith(path_prefix + "/")):
                continue
            ext = PurePosixPath(rel_path).suffix.lower()
            if ext not in allowed_exts:
                continue
            matched_count += 1
            if matched_count > MAX_GITHUB_FILES:
                truncated = True
                break

            sha = str(entry.get("sha", "")).strip()
            source_url = f"https://github.com/{owner}/{repo}/blob/{branch}/{rel_path}"
            rel_for_folder = rel_path
            if path_prefix and rel_path.startswith(path_prefix + "/"):
                rel_for_folder = rel_path[len(path_prefix) + 1 :]
            folder_path = folder_path_for_file(rel_for_folder)

            if sha and known.get(rel_path) == sha:
                # Unchanged file: carry lightweight marker so worker counts it as skipped & retains on delete reconciliation.
                items.append(
                    RawFetchedItem(
                        external_id=rel_path,
                        source_url=source_url,
                        title=PurePosixPath(rel_path).stem,
                        content="",
                        content_type="unchanged",
                        folder_path=folder_path,
                        sha_or_etag=sha,
                        metadata={"source": "github", "github_sha": sha},
                    )
                )
                continue

            if not _BLOB_SHA_RE.match(sha) or sha in {".", ".."} or ".." in sha:
                errors.append(f"{rel_path}: invalid blob sha")
                continue
            blob_url = (
                f"{self._api_base}/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
                f"/git/blobs/{quote(sha, safe='')}"
            )
            try:
                blob_resp = self._http.get(blob_url, headers=hdrs)
                if blob_resp.status_code < 200 or blob_resp.status_code >= 300:
                    errors.append(f"{rel_path}: HTTP {blob_resp.status_code}")
                    continue
                blob_json = json.loads(blob_resp.text)
                raw_b64 = str(blob_json.get("content", ""))
                decoded = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
                ctype = "html" if ext in {".html", ".htm"} else ("md" if ext in {".md", ".markdown"} else "txt")
                items.append(
                    RawFetchedItem(
                        external_id=rel_path,
                        source_url=source_url,
                        title=PurePosixPath(rel_path).stem,
                        content=decoded,
                        content_type=ctype,
                        folder_path=folder_path,
                        sha_or_etag=sha,
                        metadata={"source": "github", "github_sha": sha, "repo": f"{owner}/{repo}"},
                    )
                )
            except Exception as exc:
                errors.append(f"{rel_path}: {exc}")

        return FetchBatchResult(items=items, truncated=truncated, errors=errors)
