#!/usr/bin/env python3
"""Comprehensive end-to-end smoke test suite for the Aginix service stack.

Zero third-party dependencies (Python 3.9+ standard library only).
Covers:
  - aginix        : probes, Prometheus/OpenMetrics, auth & negative input checks,
                    W3C traceparent propagation, REST/RPC retrieval, tenant isolation,
                    redacted admin config, optional SSE streaming QA (--with-stream)
  - gateway       : HTTPS + CA verification, auth rejection, ephemeral document
                    upsert -> query -> delete lifecycle, multipart Markdown upload
  - console       : BFF probes, SPA index + JS asset serving, security headers,
                    auth config/me contracts, CSRF rejection
  - observability : Prometheus readiness & targets, Tempo readiness, Grafana health
                    & anonymous-access lockout check
  - edge          : Public HTTPS certificate validation, Zstd/Gzip compression,
                    immutable static asset caching, /grafana/ subpath health
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import re
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
DEFAULT_ENV_FILE = SCRIPT_DIR / ".env"
DEFAULT_CA_CERT = SCRIPT_DIR / "certs" / "ca.pem"

W3C_TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ASSET_JS_RE = re.compile(r'(/assets/index-[^"\s>]+\.js)')
VALID_SUITES = {"default", "all", "aginix", "gateway", "console", "observability", "edge"}


@dataclasses.dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str]
    body: bytes
    latency_ms: float

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


@dataclasses.dataclass
class CaseResult:
    suite: str
    name: str
    status: str  # "PASS", "FAIL", "SKIP"
    duration_ms: float
    detail: str = ""


class SkipCheck(Exception):
    """Raised when an optional check cannot run in the current deployment mode."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def load_env_file(path: pathlib.Path) -> Dict[str, str]:
    env: Dict[str, str] = {}
    if not path.is_file():
        return env
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        env[key.strip()] = value.strip().strip('"').strip("'")
    return env


def build_ssl_context(ca_cert: Optional[pathlib.Path] = None, verify: bool = True) -> ssl.SSLContext:
    if not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_cert is not None and ca_cert.is_file():
        return ssl.create_default_context(cafile=str(ca_cert))
    return ssl.create_default_context()


def http_request(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 15.0,
    ssl_context: Optional[ssl.SSLContext] = None,
    follow_redirects: bool = False,
) -> HttpResponse:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    handlers: List[Any] = []
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    if url.startswith("https://") and ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    opener = urllib.request.build_opener(*handlers)

    started = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResponse(status=resp.status, headers=hdrs, body=raw, latency_ms=elapsed_ms)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return HttpResponse(status=exc.code, headers=hdrs, body=raw, latency_ms=elapsed_ms)


def encode_multipart_form_data(
    fields: Dict[str, str],
    file_field: str,
    filename: str,
    content: bytes,
    content_type: str = "text/markdown",
) -> Tuple[bytes, str]:
    boundary = f"----AginixSmoke{secrets.token_hex(12)}"
    parts: List[bytes] = []
    for key, value in fields.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{key}"\r\n\r\n'
            f"{value}\r\n".encode("utf-8")
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
        + content
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def parse_sse_frames(chunks: Iterable[bytes]) -> List[Tuple[str, str]]:
    """Incrementally parse SSE frames across arbitrary byte chunk boundaries."""
    buf = ""
    frames: List[Tuple[str, str]] = []
    decoder_pending = b""

    for chunk in chunks:
        if not chunk:
            continue
        raw = decoder_pending + chunk
        text = ""
        decoder_pending = b""
        for trim in range(0, min(4, len(raw))):
            try:
                text = raw[: len(raw) - trim].decode("utf-8")
                decoder_pending = raw[len(raw) - trim :] if trim else b""
                break
            except UnicodeDecodeError:
                continue
        else:
            text = raw.decode("utf-8", errors="replace")
            decoder_pending = b""
        buf += text.replace("\r\n", "\n")
        while "\n\n" in buf:
            raw_frame, buf = buf.split("\n\n", 1)
            event_name = "message"
            data_lines: List[str] = []
            for line in raw_frame.split("\n"):
                if not line or line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    event_name = line[len("event:") :].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[len("data:") :].lstrip())
            if data_lines:
                frames.append((event_name, "\n".join(data_lines)))

    return frames


def assert_no_secret_leak(payload_text: str, secrets_to_check: Dict[str, str]) -> None:
    for name, val in secrets_to_check.items():
        if val and len(val) >= 8 and val in payload_text:
            raise AssertionError(f"secret {name} leaked in HTTP response payload")


def is_valid_w3c_trace_id(trace_id: str) -> bool:
    return bool(W3C_TRACE_ID_RE.match(trace_id)) and trace_id != "0" * 32


class SmokeRunner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.env_file = pathlib.Path(args.env_file)
        self.env = load_env_file(self.env_file)
        self.ca_cert = pathlib.Path(args.ca_cert)
        self.internal_ssl = build_ssl_context(self.ca_cert, verify=True)
        self.public_ssl = build_ssl_context(None, verify=True)
        self.timeout = float(args.timeout)

        aginix_port = self.env.get("AGINIX_PORT", "8080")
        gateway_port = self.env.get("SEARCH_GATEWAY_PORT", "8443")
        console_port = self.env.get("WEB_CONSOLE_PORT", "8090")

        self.aginix_url = (args.aginix_url or os.environ.get("AGINIX_BASE_URL") or f"http://127.0.0.1:{aginix_port}").rstrip("/")
        self.gateway_url = (args.gateway_url or os.environ.get("SEARCH_GATEWAY_URL") or f"https://127.0.0.1:{gateway_port}").rstrip("/")
        self.console_url = (args.console_url or os.environ.get("WEB_CONSOLE_URL") or f"http://127.0.0.1:{console_port}").rstrip("/")
        self.public_url = (args.public_url or "").rstrip("/")

        self.search_api_key = os.environ.get("AGINIX_SEARCH_API_KEY") or self.env.get("AGINIX_SEARCH_API_KEY", "")
        self.session_token: Optional[str] = args.session_token or os.environ.get("AGINIX_SESSION_TOKEN") or None
        self.results: List[CaseResult] = []

    def run_case(self, suite: str, name: str, fn: Callable[[], str]) -> None:
        started = time.perf_counter()
        try:
            detail = fn() or ""
            elapsed = (time.perf_counter() - started) * 1000.0
            res = CaseResult(suite=suite, name=name, status="PASS", duration_ms=elapsed, detail=detail)
        except SkipCheck as exc:
            elapsed = (time.perf_counter() - started) * 1000.0
            res = CaseResult(suite=suite, name=name, status="SKIP", duration_ms=elapsed, detail=str(exc))
        except Exception as exc:  # noqa: BLE001
            elapsed = (time.perf_counter() - started) * 1000.0
            res = CaseResult(suite=suite, name=name, status="FAIL", duration_ms=elapsed, detail=str(exc))

        self.results.append(res)
        if not self.args.json:
            badge = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP"}[res.status]
            suffix = f" — {res.detail}" if res.detail else ""
            print(f"[{badge}] {suite}.{name} ({res.duration_ms:.0f}ms){suffix}")

    def _mint_session_token(self) -> str:
        if self.session_token:
            return self.session_token

        container = self.args.aginix_container
        cmd = [
            "docker",
            "exec",
            container,
            "/usr/local/bin/mint_local_session",
            "--config",
            "/etc/aginix/server.toml",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.returncode != 0 or not proc.stdout.strip():
            compose_cmd = ["docker", "compose"]
            if self.env_file.is_file():
                compose_cmd.extend(["--env-file", str(self.env_file)])
            compose_cmd.extend([
                "exec",
                "-T",
                "aginix",
                "/usr/local/bin/mint_local_session",
                "--config",
                "/etc/aginix/server.toml",
            ])
            proc = subprocess.run(compose_cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15)
            if proc.returncode != 0 or not proc.stdout.strip():
                raise RuntimeError(
                    f"failed to mint local session token: {proc.stderr.strip() or proc.stdout.strip()}"
                )
        self.session_token = proc.stdout.strip().splitlines()[-1].strip()
        return self.session_token

    def _secret_inventory(self) -> Dict[str, str]:
        keys = [
            "AGINIX_OPENAI_API_KEY",
            "EMBEDDING_API_KEY",
            "AGINIX_SEARCH_API_KEY",
            "AGINIX_AUDIT_API_KEY",
            "AGINIX_CONTROL_PLANE_API_KEY",
            "AGINIX_GITHUB_CLIENT_SECRET",
            "AGINIX_REDIS_PASSWORD",
            "POSTGRES_PASSWORD",
        ]
        return {k: self.env.get(k, "") for k in keys if self.env.get(k, "")}

    # ---------------- Suite 1: aginix-server ----------------

    def run_aginix_suite(self) -> None:
        def check_healthz() -> str:
            resp = http_request("GET", f"{self.aginix_url}/healthz", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}: {resp.text[:200]}"
            data = resp.json()
            assert data.get("status") == "ok", f"unexpected payload: {data}"
            return "status=ok"

        def check_readyz() -> str:
            resp = http_request("GET", f"{self.aginix_url}/readyz", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}: {resp.text[:200]}"
            data = resp.json()
            assert data.get("status") == "ready", f"unexpected payload: {data}"
            return "status=ready"

        def check_metrics_prom() -> str:
            resp = http_request("GET", f"{self.aginix_url}/metrics", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            assert "aginix_requests_started_total" in resp.text, "missing aginix_requests_started_total"
            return f"bytes={len(resp.body)}"

        def check_metrics_openmetrics() -> str:
            resp = http_request(
                "GET",
                f"{self.aginix_url}/metrics",
                headers={"Accept": "application/openmetrics-text; version=1.0.0; charset=utf-8"},
                timeout=self.timeout,
            )
            assert resp.status == 200, f"expected 200, got {resp.status}"
            assert "# EOF" in resp.text, "OpenMetrics response missing # EOF trailer"
            return f"content-type={resp.header('content-type')}"

        def check_unauth_rejected() -> str:
            resp = http_request(
                "POST",
                f"{self.aginix_url}/v1/search",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"query": "Rust async runtime"}).encode("utf-8"),
                timeout=self.timeout,
            )
            assert resp.status == 403, f"expected 403 without token, got {resp.status}"
            return "403 enforced"

        def check_invalid_token_rejected() -> str:
            resp = http_request(
                "POST",
                f"{self.aginix_url}/v1/search",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer invalid-smoke-token-0000",
                },
                body=json.dumps({"query": "Rust async runtime"}).encode("utf-8"),
                timeout=self.timeout,
            )
            assert resp.status in (401, 403), f"expected 401/403 for invalid token, got {resp.status}"
            return f"{resp.status} enforced"

        def check_mint_session() -> str:
            token = self._mint_session_token()
            assert len(token) >= 20, "minted session token looks unexpectedly short"
            return "v2 session ready"

        def check_rest_search_and_trace() -> str:
            token = self._mint_session_token()
            custom_trace = secrets.token_hex(16)
            custom_span = secrets.token_hex(8)
            traceparent = f"00-{custom_trace}-{custom_span}-01"
            resp = http_request(
                "POST",
                f"{self.aginix_url}/v1/search",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                    "traceparent": traceparent,
                },
                body=json.dumps({"query": "Kubernetes graceful draining", "limit": 5}).encode("utf-8"),
                timeout=self.timeout,
            )
            assert resp.status == 200, f"expected 200, got {resp.status}: {resp.text[:300]}"
            data = resp.json()
            assert data.get("status") == "completed", f"unexpected status: {data.get('status')}"
            req_id = data.get("request_id", "")
            trace_id = data.get("trace_id", "")
            assert req_id.startswith("req-"), f"invalid request_id: {req_id}"
            assert is_valid_w3c_trace_id(trace_id), f"invalid trace_id: {trace_id}"
            assert trace_id == custom_trace, f"traceparent not propagated: want {custom_trace}, got {trace_id}"
            hits = data.get("hits") or []
            assert len(hits) >= 1, f"expected >=1 hits, got {data}"
            hit_ids = [h.get("id") for h in hits]
            assert "doc-other-tenant-secret" not in hit_ids, f"tenant isolation breached: {hit_ids}"
            return f"hits={len(hits)} trace_propagated=ok req={req_id}"

        def check_negative_inputs() -> str:
            token = self._mint_session_token()
            hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
            r_empty = http_request(
                "POST",
                f"{self.aginix_url}/v1/search",
                headers=hdrs,
                body=b'{"query":"   "}',
                timeout=self.timeout,
            )
            assert r_empty.status == 400, f"expected 400 for empty query, got {r_empty.status}"
            r_dup = http_request(
                "POST",
                f"{self.aginix_url}/v1/search",
                headers=hdrs,
                body=b'{"query":"first","query":"second"}',
                timeout=self.timeout,
            )
            assert r_dup.status == 400, f"expected 400 for duplicate JSON key, got {r_dup.status}"
            return "empty_query=400 dup_json_key=400"

        def check_rpc_cjk() -> str:
            token = self._mint_session_token()
            resp = http_request(
                "POST",
                f"{self.aginix_url}/rpc",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                },
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "smoke-cjk-1",
                        "method": "aginix.v1.Search",
                        "params": {"query": "优雅下线 混合检索", "limit": 5},
                    }
                ).encode("utf-8"),
                timeout=self.timeout,
            )
            assert resp.status == 200, f"expected 200, got {resp.status}: {resp.text[:200]}"
            data = resp.json()
            assert data.get("jsonrpc") == "2.0" and data.get("id") == "smoke-cjk-1", f"bad envelope: {data}"
            result = data.get("result") or {}
            assert result.get("status") == "completed", f"unexpected rpc status: {result}"
            hits = result.get("hits") or []
            assert len(hits) >= 1, f"expected CJK hits, got {result}"
            return f"hits={len(hits)}"

        def check_rpc_invalid_method() -> str:
            token = self._mint_session_token()
            resp = http_request(
                "POST",
                f"{self.aginix_url}/rpc",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                },
                body=json.dumps(
                    {"jsonrpc": "2.0", "id": "smoke-bad-method", "method": "aginix.v1.Unknown", "params": {}}
                ).encode("utf-8"),
                timeout=self.timeout,
            )
            data = resp.json()
            err = data.get("error") or {}
            assert err.get("code") == -32601, f"expected JSON-RPC -32601, got {data}"
            return "error.code=-32601"

        def check_admin_config_redacted() -> str:
            token = self._mint_session_token()
            resp = http_request(
                "GET",
                f"{self.aginix_url}/v1/admin/config",
                headers={"Authorization": f"Bearer {token}"},
                timeout=self.timeout,
            )
            if resp.status == 403:
                return "403 (session lacks ops:read, ACL enforced)"
            assert resp.status == 200, f"expected 200/403, got {resp.status}: {resp.text[:200]}"
            assert_no_secret_leak(resp.text, self._secret_inventory())
            return "200 redacted (0 secrets leaked)"

        def check_stream_sse() -> str:
            if not self.args.with_stream:
                raise SkipCheck("pass --with-stream to run live LLM SSE streaming QA")
            token = self._mint_session_token()
            req = urllib.request.Request(
                f"{self.aginix_url}/v1/search/stream",
                data=json.dumps(
                    {
                        "query": "Kubernetes 优雅下线 pre_drain_delay_secs 有什么作用？",
                        "limit": 3,
                        "answer_mode": True,
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                    "Accept": "text/event-stream",
                },
                method="POST",
            )
            chunks: List[bytes] = []
            ssl_ctx = self.internal_ssl if self.aginix_url.startswith("https://") else None
            with urllib.request.urlopen(req, timeout=max(self.timeout, 45.0), context=ssl_ctx) as resp:
                assert resp.status == 200, f"expected 200 SSE stream, got {resp.status}"
                ctype = (resp.headers.get("Content-Type") or "").lower()
                assert "text/event-stream" in ctype, f"unexpected content-type: {ctype}"
                while True:
                    part = resp.read(1024)
                    if not part:
                        break
                    chunks.append(part)
            frames = parse_sse_frames(chunks)
            events = [ev for ev, _ in frames]
            assert "meta" in events, f"missing meta frame: {events}"
            assert "hits" in events, f"missing hits frame: {events}"
            terminal = [e for e in events if e in ("done", "grounding_rejected", "error")]
            assert terminal, f"missing terminal SSE frame: {events}"
            assert terminal[-1] != "error", f"SSE returned error frame: {frames[-1]}"
            deltas = sum(1 for e in events if e == "delta")
            return f"events={len(frames)} deltas={deltas} terminal={terminal[-1]}"

        self.run_case("aginix", "healthz", check_healthz)
        self.run_case("aginix", "readyz", check_readyz)
        self.run_case("aginix", "metrics_prometheus", check_metrics_prom)
        self.run_case("aginix", "metrics_openmetrics", check_metrics_openmetrics)
        self.run_case("aginix", "auth_missing_token", check_unauth_rejected)
        self.run_case("aginix", "auth_invalid_token", check_invalid_token_rejected)
        self.run_case("aginix", "session_mint", check_mint_session)
        self.run_case("aginix", "rest_search_and_trace_propagation", check_rest_search_and_trace)
        self.run_case("aginix", "negative_inputs", check_negative_inputs)
        self.run_case("aginix", "rpc_cjk_search", check_rpc_cjk)
        self.run_case("aginix", "rpc_invalid_method", check_rpc_invalid_method)
        self.run_case("aginix", "admin_config_redacted", check_admin_config_redacted)
        self.run_case("aginix", "search_stream_sse", check_stream_sse)

    # ---------------- Suite 2: search-gateway ----------------

    def run_gateway_suite(self) -> None:
        def check_gw_healthz() -> str:
            resp = http_request("GET", f"{self.gateway_url}/healthz", timeout=self.timeout, ssl_context=self.internal_ssl)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            return "https ok"

        def check_gw_readyz() -> str:
            resp = http_request("GET", f"{self.gateway_url}/readyz", timeout=self.timeout, ssl_context=self.internal_ssl)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            return "pg ready"

        def check_gw_metrics() -> str:
            resp = http_request("GET", f"{self.gateway_url}/metrics", timeout=self.timeout, ssl_context=self.internal_ssl)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            assert "search_gateway_" in resp.text, "missing search_gateway_ Prometheus metrics"
            return f"bytes={len(resp.body)}"

        def check_gw_unauth() -> str:
            resp = http_request(
                "POST",
                f"{self.gateway_url}/v1/query",
                headers={"Content-Type": "application/json"},
                body=b'{"query":"test","tenant_id":"tenant-local","data_scopes":["docs"],"limit":3}',
                timeout=self.timeout,
                ssl_context=self.internal_ssl,
            )
            assert resp.status in (401, 403), f"expected 401/403, got {resp.status}"
            return f"{resp.status} enforced"

        def check_gw_doc_crud() -> str:
            if not self.search_api_key:
                raise SkipCheck("AGINIX_SEARCH_API_KEY not found in env/.env")
            doc_id = f"smoke-ephemeral-{secrets.token_hex(6)}"
            marker = f"smoke_unique_marker_{secrets.token_hex(4)}"
            hdrs = {
                "Authorization": f"Bearer {self.search_api_key}",
                "Content-Type": "application/json",
            }
            cleaned = False
            try:
                up = http_request(
                    "POST",
                    f"{self.gateway_url}/v1/documents",
                    headers=hdrs,
                    body=json.dumps(
                        {
                            "documents": [
                                {
                                    "id": doc_id,
                                    "tenant_id": "tenant-local",
                                    "data_scope": "docs",
                                    "title": f"Smoke Test Document {marker}",
                                    "content": f"Ephemeral smoke verification content with {marker}.",
                                    "metadata": {"source": "smoke-test"},
                                }
                            ]
                        }
                    ).encode("utf-8"),
                    timeout=max(self.timeout, 30.0),
                    ssl_context=self.internal_ssl,
                )
                assert up.status in (200, 201), f"upsert failed: {up.status} {up.text[:250]}"

                q = http_request(
                    "POST",
                    f"{self.gateway_url}/v1/query",
                    headers=hdrs,
                    body=json.dumps(
                        {
                            "query": marker,
                            "tenant_id": "tenant-local",
                            "data_scopes": ["docs"],
                            "limit": 5,
                        }
                    ).encode("utf-8"),
                    timeout=self.timeout,
                    ssl_context=self.internal_ssl,
                )
                assert q.status == 200, f"query failed: {q.status} {q.text[:200]}"
                q_data = q.json()
                hits = q_data.get("hits") or []
                hit_ids = [
                    (h.get("document") or {}).get("id") or h.get("id")
                    for h in hits
                ]
                assert doc_id in hit_ids, f"upserted doc {doc_id} not found in {hit_ids}"
                del_resp = http_request(
                    "DELETE",
                    f"{self.gateway_url}/v1/documents/{urllib.parse.quote(doc_id, safe='')}?tenant_id=tenant-local",
                    headers={"Authorization": f"Bearer {self.search_api_key}"},
                    timeout=self.timeout,
                    ssl_context=self.internal_ssl,
                )
                assert del_resp.status in (200, 204), f"cleanup delete failed: {del_resp.status}"
                cleaned = True
                return f"upsert->query->delete ok ({doc_id})"
            finally:
                if not cleaned:
                    http_request(
                        "DELETE",
                        f"{self.gateway_url}/v1/documents/{urllib.parse.quote(doc_id, safe='')}?tenant_id=tenant-local",
                        headers={"Authorization": f"Bearer {self.search_api_key}"},
                        timeout=self.timeout,
                        ssl_context=self.internal_ssl,
                    )

        def check_gw_upload_md() -> str:
            if not self.search_api_key:
                raise SkipCheck("AGINIX_SEARCH_API_KEY not found in env/.env")
            marker = f"smoke_upload_{secrets.token_hex(4)}"
            md_bytes = f"# Smoke Upload {marker}\n\nThis markdown verifies native upload chunking.\n".encode("utf-8")
            body, content_type = encode_multipart_form_data(
                fields={"tenant_id": "tenant-local", "data_scope": "docs"},
                file_field="file",
                filename=f"{marker}.md",
                content=md_bytes,
                content_type="text/markdown",
            )
            uploaded_id: Optional[str] = None
            cleaned = False
            try:
                resp = http_request(
                    "POST",
                    f"{self.gateway_url}/v1/documents/upload",
                    headers={
                        "Authorization": f"Bearer {self.search_api_key}",
                        "Content-Type": content_type,
                    },
                    body=body,
                    timeout=max(self.timeout, 30.0),
                    ssl_context=self.internal_ssl,
                )
                assert resp.status in (200, 201), f"upload failed: {resp.status} {resp.text[:250]}"
                data = resp.json()
                uploaded_id = data.get("document_id") or data.get("id")
                assert uploaded_id, f"upload response missing document_id: {data}"
                del_resp = http_request(
                    "DELETE",
                    f"{self.gateway_url}/v1/documents/{urllib.parse.quote(uploaded_id, safe='')}?tenant_id=tenant-local",
                    headers={"Authorization": f"Bearer {self.search_api_key}"},
                    timeout=self.timeout,
                    ssl_context=self.internal_ssl,
                )
                assert del_resp.status in (200, 204), f"upload cleanup delete failed: {del_resp.status}"
                cleaned = True
                return f"uploaded & cleaned ({uploaded_id})"
            finally:
                if uploaded_id and not cleaned:
                    http_request(
                        "DELETE",
                        f"{self.gateway_url}/v1/documents/{urllib.parse.quote(uploaded_id, safe='')}?tenant_id=tenant-local",
                        headers={"Authorization": f"Bearer {self.search_api_key}"},
                        timeout=self.timeout,
                        ssl_context=self.internal_ssl,
                    )

        self.run_case("gateway", "healthz", check_gw_healthz)
        self.run_case("gateway", "readyz", check_gw_readyz)
        self.run_case("gateway", "metrics", check_gw_metrics)
        self.run_case("gateway", "auth_rejected", check_gw_unauth)
        self.run_case("gateway", "doc_crud_lifecycle", check_gw_doc_crud)
        self.run_case("gateway", "doc_upload_markdown", check_gw_upload_md)

    # ---------------- Suite 3: web-console ----------------

    def run_console_suite(self) -> None:
        discovered_asset: List[str] = []

        def check_console_healthz() -> str:
            resp = http_request("GET", f"{self.console_url}/healthz", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            return "ok"

        def check_console_readyz() -> str:
            resp = http_request("GET", f"{self.console_url}/readyz", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            return "ready"

        def check_console_metrics() -> str:
            resp = http_request("GET", f"{self.console_url}/metrics", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            assert "aginix_web_console_" in resp.text, "missing aginix_web_console_ Prometheus metrics"
            return f"bytes={len(resp.body)}"

        def check_spa_and_headers() -> str:
            resp = http_request("GET", f"{self.console_url}/", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            assert "text/html" in resp.header("content-type"), f"unexpected content-type: {resp.header('content-type')}"
            assert resp.header("x-content-type-options") == "nosniff", "missing X-Content-Type-Options: nosniff"
            assert resp.header("x-frame-options") == "DENY", "missing X-Frame-Options: DENY"
            assert resp.header("referrer-policy") == "no-referrer", "missing Referrer-Policy: no-referrer"
            assert "default-src" in resp.header("content-security-policy"), "missing Content-Security-Policy"
            match = ASSET_JS_RE.search(resp.text)
            assert match, "index.html missing /assets/index-*.js script reference"
            discovered_asset.append(match.group(1))
            return f"headers=ok asset={match.group(1)}"

        def check_spa_asset() -> str:
            if not discovered_asset:
                raise SkipCheck("no JS asset discovered from index.html")
            resp = http_request("GET", f"{self.console_url}{discovered_asset[0]}", timeout=self.timeout)
            assert resp.status == 200, f"expected 200 for {discovered_asset[0]}, got {resp.status}"
            assert len(resp.body) > 10_000, f"JS asset unexpectedly small: {len(resp.body)} bytes"
            return f"bytes={len(resp.body)}"

        def check_auth_me_unauth() -> str:
            resp = http_request("GET", f"{self.console_url}/api/auth/me", timeout=self.timeout)
            assert resp.status == 401, f"expected 401 for unauthenticated /api/auth/me, got {resp.status}"
            return "401 enforced"

        def check_auth_config() -> str:
            resp = http_request("GET", f"{self.console_url}/api/auth/config", timeout=self.timeout)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            data = resp.json()
            assert isinstance(data, dict), f"unexpected auth config payload: {data}"
            assert_no_secret_leak(resp.text, self._secret_inventory())
            return f"keys={','.join(sorted(data.keys()))}"

        def check_csrf_rejected() -> str:
            resp = http_request(
                "POST",
                f"{self.console_url}/api/search",
                headers={"Content-Type": "application/json"},
                body=b'{"query":"csrf test"}',
                timeout=self.timeout,
            )
            assert resp.status in (401, 403), f"expected 401/403 without session/CSRF, got {resp.status}"
            return f"{resp.status} enforced"

        self.run_case("console", "healthz", check_console_healthz)
        self.run_case("console", "readyz", check_console_readyz)
        self.run_case("console", "metrics", check_console_metrics)
        self.run_case("console", "spa_and_security_headers", check_spa_and_headers)
        self.run_case("console", "spa_js_asset", check_spa_asset)
        self.run_case("console", "auth_me_unauthenticated", check_auth_me_unauth)
        self.run_case("console", "auth_config", check_auth_config)
        self.run_case("console", "csrf_protection", check_csrf_rejected)

    # ---------------- Suite 4: observability ----------------

    def run_observability_suite(self) -> None:
        def check_prom() -> str:
            r = http_request("GET", "http://127.0.0.1:9090/-/ready", timeout=self.timeout)
            assert r.status == 200, f"Prometheus /-/ready returned {r.status}"
            t = http_request("GET", "http://127.0.0.1:9090/api/v1/targets", timeout=self.timeout)
            assert t.status == 200, f"Prometheus targets returned {t.status}"
            active = (t.json().get("data") or {}).get("activeTargets") or []
            up_count = sum(1 for item in active if item.get("health") == "up")
            assert up_count >= 1, f"expected >=1 up Prometheus target, got {len(active)} total"
            return f"targets_up={up_count}/{len(active)}"

        def check_tempo() -> str:
            r = http_request("GET", "http://127.0.0.1:3200/ready", timeout=self.timeout)
            assert r.status == 200, f"Tempo /ready returned {r.status}: {r.text[:100]}"
            return "ready"

        def check_grafana_health() -> str:
            r = http_request("GET", "http://127.0.0.1:3000/api/health", timeout=self.timeout)
            assert r.status == 200, f"Grafana /api/health returned {r.status}"
            data = r.json()
            assert data.get("database") == "ok", f"unexpected Grafana health: {data}"
            return f"version={data.get('version')}"

        def check_grafana_no_anonymous() -> str:
            r = http_request("GET", "http://127.0.0.1:3000/api/org", timeout=self.timeout)
            assert r.status == 401, f"expected Grafana /api/org 401 (anonymous disabled), got {r.status}"
            return "anonymous_disabled=ok (401)"

        self.run_case("observability", "prometheus_ready_and_targets", check_prom)
        self.run_case("observability", "tempo_ready", check_tempo)
        self.run_case("observability", "grafana_health", check_grafana_health)
        self.run_case("observability", "grafana_auth_enforced", check_grafana_no_anonymous)

    # ---------------- Suite 5: public edge (Caddy / HTTPS) ----------------

    def run_edge_suite(self) -> None:
        if not self.public_url:
            return

        def check_edge_readyz() -> str:
            resp = http_request("GET", f"{self.public_url}/readyz", timeout=self.timeout, ssl_context=self.public_ssl)
            assert resp.status == 200, f"expected 200, got {resp.status}"
            return f"tls=valid latency={resp.latency_ms:.0f}ms"

        def check_edge_compression_and_cache() -> str:
            idx = http_request("GET", f"{self.public_url}/", timeout=self.timeout, ssl_context=self.public_ssl)
            assert idx.status == 200, f"expected 200 on /, got {idx.status}"
            match = ASSET_JS_RE.search(idx.text)
            assert match, "public index.html missing /assets/index-*.js"
            asset = http_request(
                "GET",
                f"{self.public_url}{match.group(1)}",
                headers={"Accept-Encoding": "gzip"},
                timeout=self.timeout,
                ssl_context=self.public_ssl,
            )
            assert asset.status == 200, f"expected 200 on asset, got {asset.status}"
            enc = asset.header("content-encoding")
            cc = asset.header("cache-control")
            assert "gzip" in enc or "zstd" in enc or "br" in enc, f"missing compression header: {enc!r}"
            assert "immutable" in cc, f"missing immutable cache-control: {cc!r}"
            return f"encoding={enc} cache={cc}"

        def check_edge_grafana() -> str:
            resp = http_request(
                "GET",
                f"{self.public_url}/grafana/api/health",
                timeout=self.timeout,
                ssl_context=self.public_ssl,
            )
            assert resp.status == 200, f"expected 200, got {resp.status}"
            assert resp.json().get("database") == "ok", f"unexpected grafana payload: {resp.text[:120]}"
            return "subpath /grafana/ ok"

        self.run_case("edge", "https_readyz", check_edge_readyz)
        self.run_case("edge", "compression_and_cache", check_edge_compression_and_cache)
        self.run_case("edge", "grafana_subpath_health", check_edge_grafana)

    def run(self) -> int:
        selected = {item.strip() for item in self.args.suite.split(",") if item.strip()}
        unknown = selected - VALID_SUITES
        if not selected or unknown:
            raise ValueError(
                f"unknown --suite value(s): {sorted(unknown)}; valid choices: {sorted(VALID_SUITES)}"
            )
        if "all" in selected:
            selected = {"aginix", "gateway", "console", "observability", "edge"}
        elif "default" in selected:
            selected = {"aginix", "gateway", "console"}
            if self.args.with_observability:
                selected.add("observability")
            if self.public_url:
                selected.add("edge")

        started = time.perf_counter()
        if "aginix" in selected:
            self.run_aginix_suite()
        if "gateway" in selected:
            self.run_gateway_suite()
        if "console" in selected:
            self.run_console_suite()
        if "observability" in selected:
            self.run_observability_suite()
        if "edge" in selected and self.public_url:
            self.run_edge_suite()
        total_ms = (time.perf_counter() - started) * 1000.0

        passed = sum(1 for r in self.results if r.status == "PASS")
        failed = sum(1 for r in self.results if r.status == "FAIL")
        skipped = sum(1 for r in self.results if r.status == "SKIP")

        if self.args.json:
            report = {
                "summary": {
                    "passed": passed,
                    "failed": failed,
                    "skipped": skipped,
                    "total": len(self.results),
                    "duration_ms": round(total_ms, 1),
                },
                "results": [dataclasses.asdict(r) for r in self.results],
            }
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(
                f"\nSummary: {passed} passed, {failed} failed, {skipped} skipped "
                f"({len(self.results)} total in {total_ms / 1000.0:.2f}s)"
            )
        return 0 if failed == 0 else 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Comprehensive end-to-end smoke test suite for Aginix."
    )
    parser.add_argument(
        "--suite",
        default="default",
        help="Comma-separated suites: default, all, aginix, gateway, console, observability, edge",
    )
    parser.add_argument("--env-file", default=str(DEFAULT_ENV_FILE), help="Path to deploy/docker/.env")
    parser.add_argument("--ca-cert", default=str(DEFAULT_CA_CERT), help="Path to internal CA PEM")
    parser.add_argument("--aginix-url", default="", help="Override aginix-server base URL")
    parser.add_argument("--gateway-url", default="", help="Override search-gateway HTTPS base URL")
    parser.add_argument("--console-url", default="", help="Override web-console BFF base URL")
    parser.add_argument("--public-url", default="", help="Public HTTPS URL for edge checks (e.g. https://aginix.shingaku.org)")
    parser.add_argument("--aginix-container", default="aginix-aginix-1", help="Docker container name for mint_local_session")
    parser.add_argument("--session-token", default="", help="Pre-minted Bearer v2 session token")
    parser.add_argument("--with-stream", action="store_true", help="Include live LLM SSE /v1/search/stream test")
    parser.add_argument("--with-observability", action="store_true", help="Include Prometheus/Tempo/Grafana checks")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-request HTTP timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        runner = SmokeRunner(args)
        return runner.run()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
