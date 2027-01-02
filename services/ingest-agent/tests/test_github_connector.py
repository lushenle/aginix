import base64
import json
import unittest

import httpx

from app.connectors.github import GitHubConnector
from app.safe_http import SafeHTTPClient


class TestGitHubConnector(unittest.TestCase):
    def test_tree_fetch_depth_clamp_sha_skip_and_truncated(self) -> None:
        deep_path = "a/b/c/d/e/f/guide.md"
        unchanged_path = "README.md"
        tree_payload = {
            "truncated": True,
            "tree": [
                {"type": "blob", "path": deep_path, "sha": "sha_new"},
                {"type": "blob", "path": unchanged_path, "sha": "sha_same"},
                {"type": "blob", "path": "binary.png", "sha": "sha_bin"},
            ],
        }
        blob_payload = {"content": base64.b64encode(b"# Deep Guide\nHello world").decode("ascii")}

        def handler(req: httpx.Request) -> httpx.Response:
            u = str(req.url)
            if "/git/trees/" in u:
                return httpx.Response(200, text=json.dumps(tree_payload))
            if "/git/blobs/sha_new" in u:
                return httpx.Response(200, text=json.dumps(blob_payload))
            return httpx.Response(404)

        http = SafeHTTPClient(
            resolver=lambda h, p: ["140.82.121.6"],
            transport=httpx.MockTransport(handler),
        )
        conn = GitHubConnector(http)
        res = conn.fetch(
            {"owner": "lushenle", "repo": "aginix", "branch": "master"},
            known_shas={unchanged_path: "sha_same"},
        )
        self.assertTrue(res.truncated)
        self.assertEqual(len(res.items), 2)
        deep = [it for it in res.items if it.external_id == deep_path][0]
        self.assertEqual(deep.folder_path, "/a/b/c/d/e")
        self.assertEqual(
            deep.source_url,
            "https://github.com/lushenle/aginix/blob/master/a/b/c/d/e/f/guide.md",
        )
        same = [it for it in res.items if it.external_id == unchanged_path][0]
        self.assertEqual(same.content_type, "unchanged")

    def test_resolves_combined_owner_repo_and_rejects_malformed(self) -> None:
        http = SafeHTTPClient(
            resolver=lambda h, p: ["140.82.121.6"],
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"name": "main"})),
        )
        conn = GitHubConnector(http)
        ok, msg = conn.probe({"repo": "lushenle/aginix", "branch": "main"})
        self.assertTrue(ok)
        self.assertIn("lushenle/aginix@main", msg)

        ok_bad, _ = conn.probe({"repo": "a/b/c", "branch": "main"})
        self.assertFalse(ok_bad)


if __name__ == "__main__":
    unittest.main()
