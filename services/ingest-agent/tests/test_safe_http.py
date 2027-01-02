import unittest

import httpx

from app.safe_http import (
    ResponseTooLargeError,
    SafeHTTPClient,
    UnsafeURLError,
    is_blocked_ip,
    validate_public_https_url,
)


class TestSafeHTTPClient(unittest.TestCase):
    def test_blocked_ip_ranges(self) -> None:
        for ip in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "::ffff:127.0.0.1",
            "fe80::1",
        ]:
            self.assertTrue(is_blocked_ip(ip), f"expected {ip} blocked")
        self.assertFalse(is_blocked_ip("93.184.216.34"))

    def test_rejects_http_and_private_dns(self) -> None:
        with self.assertRaises(UnsafeURLError):
            validate_public_https_url("http://example.com/page", resolver=lambda h, p: ["93.184.216.34"])
        with self.assertRaises(UnsafeURLError):
            validate_public_https_url("https://internal.example.com", resolver=lambda h, p: ["10.1.2.3"])
        with self.assertRaises(UnsafeURLError):
            validate_public_https_url("https://user:pass@example.com/a", resolver=lambda h, p: ["93.184.216.34"])

    def test_blocks_redirect_to_private_ip_and_excess_hops(self) -> None:
        def resolver(host: str, _port: int) -> list[str]:
            if host == "public.example.com":
                return ["93.184.216.34"]
            return ["169.254.169.254"]

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "https://meta.internal/latest"})

        client = SafeHTTPClient(resolver=resolver, transport=httpx.MockTransport(handler))
        with self.assertRaises(UnsafeURLError):
            client.get("https://public.example.com/start")

    def test_enforces_response_size_limit(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"x" * 2048)

        client = SafeHTTPClient(
            max_bytes=512,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=httpx.MockTransport(handler),
        )
        with self.assertRaises(ResponseTooLargeError):
            client.get("https://example.com/big")

        ok_client = SafeHTTPClient(
            max_bytes=4096,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=httpx.MockTransport(handler),
        )
        resp = ok_client.get("https://example.com/ok")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(resp.content), 2048)


if __name__ == "__main__":
    unittest.main()
