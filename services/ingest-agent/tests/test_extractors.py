import json
import unittest

import httpx

from app.extractors.deterministic import DeterministicExtractor
from app.extractors.llm import OpenAILLMExtractor
from app.models import RawFetchedItem
from app.safe_http import SafeHTTPClient


class TestExtractors(unittest.TestCase):
    def test_deterministic_strips_html_noise(self) -> None:
        item = RawFetchedItem(
            external_id="https://docs.example.com/a",
            source_url="https://docs.example.com/a",
            title="fallback",
            content="<html><head><title>Page T</title><style>.x{}</style></head><body><nav>Menu</nav><h1>Real Title</h1><p>Useful body</p><script>alert(1)</script><footer>Foot</footer></body></html>",
            content_type="html",
        )
        doc = DeterministicExtractor().extract(item)
        self.assertEqual(doc.title, "Real Title")
        self.assertIn("Useful body", doc.content)
        self.assertNotIn("alert(1)", doc.content)
        self.assertNotIn("Menu", doc.content)
        self.assertFalse(doc.llm_degraded)

    def test_llm_extractor_success_and_fallback_on_error(self) -> None:
        item = RawFetchedItem(
            external_id="doc.md",
            source_url="https://github.com/a/b/blob/main/doc.md",
            title="Doc",
            content="# Doc\nRaw content",
            content_type="md",
        )

        ok_resp = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "title": "Clean Doc",
                                "content": "Refined content",
                                "summary": "Short summary",
                                "tags": ["rust", "pg"],
                            }
                        )
                    }
                }
            ]
        }
        ok_http = SafeHTTPClient(
            resolver=lambda h, p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda req: httpx.Response(200, text=json.dumps(ok_resp))),
        )
        ok_ext = OpenAILLMExtractor(
            ok_http,
            endpoint="https://api.openai.com/v1/chat/completions",
            model="gpt-4o-mini",
            api_key="sk-test",
        )
        doc = ok_ext.extract(item)
        self.assertFalse(doc.llm_degraded)
        self.assertEqual(doc.title, "Clean Doc")
        self.assertEqual(doc.metadata.get("tags"), "rust,pg")

        # Upstream 503 degrades cleanly to deterministic output without failing ingestion.
        fail_http = SafeHTTPClient(
            resolver=lambda h, p: ["93.184.216.34"],
            transport=httpx.MockTransport(lambda req: httpx.Response(503, text="busy")),
        )
        fail_ext = OpenAILLMExtractor(
            fail_http,
            endpoint="https://api.openai.com/v1/chat/completions",
            model="gpt-4o-mini",
            api_key="sk-test",
        )
        degraded = fail_ext.extract(item)
        self.assertTrue(degraded.llm_degraded)
        self.assertIn("Raw content", degraded.content)


if __name__ == "__main__":
    unittest.main()
