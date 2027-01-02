from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_MAX_REDIRECTS = 3
_DEFAULT_MAX_BYTES = 5 * 1024 * 1024
_DEFAULT_TIMEOUT_SECS = 15.0


class UnsafeURLError(ValueError):
    """Raised when an outbound URL violates HTTPS-only or SSRF IP policies."""


class ResponseTooLargeError(ValueError):
    """Raised when an outbound HTTP response exceeds the configured byte cap."""


@dataclass(frozen=True)
class SafeHTTPResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    content: bytes

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


def is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return False


def default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    return ips


def validate_public_https_url(
    raw_url: str,
    resolver: Callable[[str, int], list[str]] = default_resolver,
) -> tuple[str, list[str]]:
    clean = raw_url.strip()
    if not clean or len(clean) > 2048 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in clean):
        raise UnsafeURLError("invalid URL format")
    parts = urlsplit(clean)
    if parts.scheme.lower() != "https":
        raise UnsafeURLError("only https:// URLs are permitted")
    if not parts.hostname:
        raise UnsafeURLError("URL host is required")
    if parts.username or parts.password:
        raise UnsafeURLError("URL credentials are not permitted")
    host = parts.hostname.lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise UnsafeURLError(f"blocked host: {host}")
    port = parts.port or 443
    if port <= 0 or port > 65535:
        raise UnsafeURLError("invalid port")
    try:
        ips = resolver(host, port)
    except OSError as exc:
        raise UnsafeURLError(f"DNS resolution failed for {host}") from exc
    if not ips:
        raise UnsafeURLError(f"DNS returned no addresses for {host}")
    for ip_str in ips:
        if is_blocked_ip(ip_str):
            raise UnsafeURLError(f"blocked destination IP for host {host}")
    return clean, ips


class SafeHTTPClient:
    """SSRF-hardened outbound HTTP client used by all connectors and LLM extractors."""

    def __init__(
        self,
        *,
        timeout_secs: float = _DEFAULT_TIMEOUT_SECS,
        max_bytes: int = _DEFAULT_MAX_BYTES,
        max_redirects: int = _MAX_REDIRECTS,
        resolver: Callable[[str, int], list[str]] = default_resolver,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.timeout_secs = timeout_secs
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self._resolver = resolver
        self._transport = transport

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        max_bytes: int | None = None,
    ) -> SafeHTTPResponse:
        limit = max_bytes if max_bytes is not None else self.max_bytes
        current_url, _ = validate_public_https_url(url, resolver=self._resolver)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(self.timeout_secs),
            "follow_redirects": False,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        with httpx.Client(**client_kwargs) as client:
            cur_headers = dict(headers) if headers else None
            for hop in range(self.max_redirects + 1):
                with client.stream(
                    method,
                    current_url,
                    headers=cur_headers,
                    json=json_body if hop == 0 else None,
                ) as resp:
                    if resp.status_code in {301, 302, 303, 307, 308}:
                        loc = resp.headers.get("location", "").strip()
                        if not loc:
                            raise UnsafeURLError("redirect missing Location header")
                        if hop >= self.max_redirects:
                            raise UnsafeURLError("too many redirects")
                        prev_parts = urlsplit(current_url)
                        next_url = urljoin(current_url, loc)
                        current_url, _ = validate_public_https_url(next_url, resolver=self._resolver)
                        next_parts = urlsplit(current_url)
                        if cur_headers and (
                            prev_parts.scheme.lower() != next_parts.scheme.lower()
                            or (prev_parts.hostname or "").lower() != (next_parts.hostname or "").lower()
                            or (prev_parts.port or 443) != (next_parts.port or 443)
                        ):
                            cur_headers = {
                                k: v
                                for k, v in cur_headers.items()
                                if k.lower() not in {"authorization", "cookie", "proxy-authorization"}
                            }
                        if resp.status_code == 303:
                            method = "GET"
                        continue

                    buf = bytearray()
                    for chunk in resp.iter_bytes():
                        buf.extend(chunk)
                        if len(buf) > limit:
                            raise ResponseTooLargeError(f"response exceeded {limit} bytes")
                    return SafeHTTPResponse(
                        url=current_url,
                        status_code=resp.status_code,
                        headers={k.lower(): v for k, v in resp.headers.items()},
                        content=bytes(buf),
                    )
        raise UnsafeURLError("redirect loop exceeded")

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> SafeHTTPResponse:
        return self.request("GET", url, headers=headers, max_bytes=max_bytes)

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> SafeHTTPResponse:
        return self.request("POST", url, headers=headers, json_body=payload, max_bytes=max_bytes)
