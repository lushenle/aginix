from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlsplit

from app.models import FetchBatchResult, RawFetchedItem
from app.safe_http import SafeHTTPClient

MAX_SITEMAP_PAGES = 200
MAX_SITEMAP_INDEX_CHILDREN = 10


class WebURLConnector:
    """Fetches a single HTTPS page or bounded pages from an HTTPS sitemap.xml."""

    def __init__(self, http: SafeHTTPClient) -> None:
        self._http = http

    def probe(self, config: dict[str, Any]) -> tuple[bool, str]:
        url = str(config.get("url", "")).strip()
        if not url:
            return False, "url is required"
        resp = self._http.get(url)
        if 200 <= resp.status_code < 300:
            return True, f"reachable (HTTP {resp.status_code})"
        return False, f"unexpected HTTP status {resp.status_code}"

    def fetch(self, config: dict[str, Any]) -> FetchBatchResult:
        mode = str(config.get("mode", "single")).strip().lower() or "single"
        root_url = str(config.get("url", "")).strip()
        if not root_url:
            raise ValueError("web_url config requires url")
        if mode == "single":
            return self._fetch_urls([root_url])
        if mode == "sitemap":
            url_prefix = str(config.get("url_prefix", "")).strip()
            max_pages = int(config.get("max_pages", 50) or 50)
            max_pages = max(1, min(max_pages, MAX_SITEMAP_PAGES))
            urls, truncated = self._discover_sitemap_urls(root_url, url_prefix, max_pages)
            batch = self._fetch_urls(urls)
            batch.truncated = batch.truncated or truncated
            return batch
        raise ValueError(f"unsupported web_url mode: {mode}")

    def _discover_sitemap_urls(
        self,
        sitemap_url: str,
        url_prefix: str,
        max_pages: int,
    ) -> tuple[list[str], bool]:
        resp = self._http.get(sitemap_url)
        if resp.status_code < 200 or resp.status_code >= 300:
            raise ValueError(f"sitemap fetch failed: HTTP {resp.status_code}")
        root = ET.fromstring(resp.content)
        tag_name = root.tag.rsplit("}", 1)[-1].lower()
        if tag_name not in {"urlset", "sitemapindex"}:
            raise ValueError(f"invalid sitemap root element: {tag_name}")
        discovered: list[str] = []
        truncated = False

        def add_loc(loc: str) -> None:
            nonlocal truncated
            clean = loc.strip()
            if not clean:
                return
            if url_prefix and not clean.startswith(url_prefix):
                return
            if len(discovered) >= max_pages:
                truncated = True
                return
            if clean not in discovered:
                discovered.append(clean)

        if tag_name == "sitemapindex":
            all_child_locs = [
                (el.text or "").strip()
                for el in root.iter()
                if el.tag.rsplit("}", 1)[-1].lower() == "loc"
            ]
            all_child_locs = [loc for loc in all_child_locs if loc]
            if len(all_child_locs) > MAX_SITEMAP_INDEX_CHILDREN:
                truncated = True
            child_locs = all_child_locs[:MAX_SITEMAP_INDEX_CHILDREN]
            for child_url in child_locs:
                if not child_url:
                    continue
                if len(discovered) >= max_pages:
                    truncated = True
                    break
                try:
                    child_resp = self._http.get(child_url)
                    if 200 <= child_resp.status_code < 300:
                        child_root = ET.fromstring(child_resp.content)
                        child_tag = child_root.tag.rsplit("}", 1)[-1].lower()
                        if child_tag != "urlset":
                            truncated = True
                            continue
                        for el in child_root.iter():
                            if el.tag.rsplit("}", 1)[-1].lower() == "loc":
                                add_loc(el.text or "")
                    else:
                        truncated = True
                except Exception:
                    truncated = True
        else:
            for el in root.iter():
                if el.tag.rsplit("}", 1)[-1].lower() == "loc":
                    add_loc(el.text or "")
        return discovered, truncated

    def _fetch_urls(self, urls: list[str]) -> FetchBatchResult:
        items: list[RawFetchedItem] = []
        errors: list[str] = []
        for target in urls:
            try:
                resp = self._http.get(target)
                if resp.status_code < 200 or resp.status_code >= 300:
                    errors.append(f"{target}: HTTP {resp.status_code}")
                    continue
                ctype = resp.headers.get("content-type", "").lower()
                kind = "html"
                if "markdown" in ctype or target.lower().endswith((".md", ".markdown")):
                    kind = "md"
                elif "text/plain" in ctype or target.lower().endswith(".txt"):
                    kind = "txt"
                content = resp.text
                digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
                fallback_title = urlsplit(resp.url).path.strip("/") or urlsplit(resp.url).hostname or resp.url
                items.append(
                    RawFetchedItem(
                        external_id=resp.url,
                        source_url=resp.url,
                        title=fallback_title,
                        content=content,
                        content_type=kind,
                        sha_or_etag=digest,
                        metadata={"source": "web_url"},
                    )
                )
            except Exception as exc:
                errors.append(f"{target}: {exc}")
        return FetchBatchResult(items=items, truncated=False, errors=errors)
