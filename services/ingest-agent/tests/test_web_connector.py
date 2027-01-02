import unittest

import httpx

from app.connectors.web_url import WebURLConnector
from app.safe_http import SafeHTTPClient


class TestWebURLConnector(unittest.TestCase):
    def test_single_and_sitemap_with_prefix_and_cap(self) -> None:
        pages = {
            "https://docs.example.com/sitemap.xml": (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<urlset>"
                "<url><loc>https://docs.example.com/guide/a</loc></url>"
                "<url><loc>https://docs.example.com/guide/b</loc></url>"
                "<url><loc>https://docs.example.com/blog/skip</loc></url>"
                "</urlset>"
            ),
            "https://docs.example.com/guide/a": "<html><title>A</title><body><h1>Guide A</h1><p>Body A</p></body></html>",
            "https://docs.example.com/guide/b": "<html><title>B</title><body><h1>Guide B</h1><p>Body B</p></body></html>",
        }

        def handler(req: httpx.Request) -> httpx.Response:
            body = pages.get(str(req.url))
            if body is None:
                return httpx.Response(404)
            return httpx.Response(200, text=body, headers={"Content-Type": "text/html"})

        http = SafeHTTPClient(
            resolver=lambda h, p: ["93.184.216.34"],
            transport=httpx.MockTransport(handler),
        )
        conn = WebURLConnector(http)

        single = conn.fetch({"mode": "single", "url": "https://docs.example.com/guide/a"})
        self.assertEqual(len(single.items), 1)
        self.assertEqual(single.items[0].source_url, "https://docs.example.com/guide/a")

        sm = conn.fetch(
            {
                "mode": "sitemap",
                "url": "https://docs.example.com/sitemap.xml",
                "url_prefix": "https://docs.example.com/guide/",
                "max_pages": 1,
            }
        )
        self.assertEqual(len(sm.items), 1)
        self.assertTrue(sm.truncated)
        self.assertEqual(sm.items[0].external_id, "https://docs.example.com/guide/a")

    def test_sitemap_index_over_child_limit_marks_truncated(self) -> None:
        children = "".join(
            f"<sitemap><loc>https://docs.example.com/sm-{i}.xml</loc></sitemap>"
            for i in range(12)
        )
        index_xml = f"<sitemapindex>{children}</sitemapindex>"
        child_xml = "<urlset><url><loc>https://docs.example.com/p1</loc></url></urlset>"

        def handler(req: httpx.Request) -> httpx.Response:
            u = str(req.url)
            if u.endswith("/sitemap-index.xml"):
                return httpx.Response(200, text=index_xml)
            if "/sm-" in u:
                return httpx.Response(200, text=child_xml)
            return httpx.Response(200, text="<html><body>Hello</body></html>")

        http = SafeHTTPClient(
            resolver=lambda h, p: ["93.184.216.34"],
            transport=httpx.MockTransport(handler),
        )
        res = WebURLConnector(http).fetch(
            {"mode": "sitemap", "url": "https://docs.example.com/sitemap-index.xml", "max_pages": 50}
        )
        self.assertTrue(res.truncated)


if __name__ == "__main__":
    unittest.main()
