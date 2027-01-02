import base64
import json
import unittest
from datetime import UTC, datetime, timedelta

import httpx

from app.crypto import SecretBox
from app.models import IngestSourceRecord
from app.safe_http import SafeHTTPClient
from app.sink import SearchGatewaySink
from app.store import InMemoryIngestStore
from app.worker import SyncWorker, _source_sync_fingerprint


class TestSinkAndWorker(unittest.TestCase):
    def test_sync_executes_pipeline_and_respects_safe_deletion_policy(self) -> None:
        store = InMemoryIngestStore()
        now = datetime.now(UTC)
        src = IngestSourceRecord(
            source_id="src_1",
            tenant_id="t1",
            space_id="sp_1",
            data_scope="docs",
            target_folder_id=None,
            kind="github",
            name="Docs Repo",
            config={"owner": "lushenle", "repo": "aginix", "branch": "master"},
            credentials_ciphertext="",
            llm_api_key_ciphertext="",
            extraction_mode="deterministic",
            llm_endpoint=None,
            llm_model=None,
            sync_interval_secs=3600,
            delete_policy="delete",
            enabled=True,
            next_sync_at=now - timedelta(seconds=10),
            last_synced_at=None,
            last_sync_status=None,
            last_sync_error=None,
            revision=1,
            created_at=now,
            updated_at=now,
        )
        store.create_source(src)
        current_fp = _source_sync_fingerprint(src)

        # Scheduler enqueues once and deduplicates active jobs.
        self.assertEqual(store.enqueue_due_scheduled_sources(now=now), 1)
        src.next_sync_at = now - timedelta(seconds=1)
        self.assertEqual(store.enqueue_due_scheduled_sources(now=now), 0)

        upserted: list[dict] = []
        deleted_ids: list[str] = []
        ensured_paths: list[str] = []

        def gw_handler(req: httpx.Request) -> httpx.Response:
            if req.method == "GET" and req.url.path == "/v1/documents":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {"id": "doc_old", "space_id": "sp_1", "external_id": "removed.md", "metadata": {}},
                            {
                                "id": "doc_keep",
                                "space_id": "sp_1",
                                "external_id": "guide/intro.md",
                                "metadata": {"github_sha": "sha_1", "sync_config_fingerprint": current_fp},
                            },
                            {
                                "id": "doc_moved",
                                "space_id": "sp_1",
                                "external_id": "guide/moved.md",
                                "metadata": {"github_sha": "sha_3", "sync_config_fingerprint": "stale_fp"},
                            },
                        ]
                    },
                )
            if req.method == "POST" and req.url.path.endswith("/ensure-path"):
                body = json.loads(req.content)
                ensured_paths.append(body["path"])
                return httpx.Response(200, json={"folder_id": "fld_guide"})
            if req.method == "POST" and req.url.path == "/v1/documents":
                upserted.append(json.loads(req.content))
                return httpx.Response(200, json={"ids": ["doc_new"]})
            if req.method == "DELETE" and req.url.path.startswith("/v1/documents/"):
                deleted_ids.append(req.url.path.rsplit("/", 1)[-1])
                return httpx.Response(200, json={"status": "deleted"})
            return httpx.Response(404)

        def gh_handler(req: httpx.Request) -> httpx.Response:
            u = str(req.url)
            if "/git/trees/" in u:
                return httpx.Response(
                    200,
                    json={
                        "truncated": False,
                        "tree": [
                            {"type": "blob", "path": "guide/intro.md", "sha": "sha_1"},
                            {"type": "blob", "path": "guide/new.md", "sha": "sha_2"},
                            {"type": "blob", "path": "guide/moved.md", "sha": "sha_3"},
                        ],
                    },
                )
            if "/git/blobs/sha_2" in u:
                return httpx.Response(200, json={"content": base64.b64encode(b"# New\nContent").decode()})
            if "/git/blobs/sha_3" in u:
                return httpx.Response(200, json={"content": base64.b64encode(b"# Moved\nContent").decode()})
            return httpx.Response(404)

        sink = SearchGatewaySink("https://gw.local", "gw-key", transport=httpx.MockTransport(gw_handler))
        http = SafeHTTPClient(resolver=lambda h, p: ["140.82.121.6"], transport=httpx.MockTransport(gh_handler))
        worker = SyncWorker(store=store, sink=sink, http=http, secret_box=SecretBox(b"a" * 32))

        job = store.claim_next_job("w1", 60)
        assert job is not None
        worker.execute_job(job)

        jobs = store.list_sync_jobs("t1", "src_1")
        self.assertEqual(jobs[0].status, "completed")
        self.assertEqual(jobs[0].added_docs, 1)
        self.assertEqual(jobs[0].updated_docs, 1)
        self.assertEqual(jobs[0].skipped_docs, 1)
        self.assertEqual(jobs[0].deleted_docs, 1)
        self.assertEqual(ensured_paths, ["/guide"])
        self.assertEqual(deleted_ids, ["doc_old"])
        self.assertEqual(len(upserted), 2)
        for batch_payload in upserted:
            for doc_payload in batch_payload["documents"]:
                self.assertEqual(doc_payload["metadata"]["sync_config_fingerprint"], current_fp)

    def test_lease_renewal_and_finish_job_fencing(self) -> None:
        store = InMemoryIngestStore()
        now = datetime.now(UTC)
        store.create_source(
            IngestSourceRecord(
                source_id="src_lease",
                tenant_id="t1",
                space_id="sp_1",
                data_scope="docs",
                target_folder_id=None,
                kind="web_url",
                name="Web",
                config={"mode": "single", "url": "https://docs.example.com"},
                credentials_ciphertext="",
                llm_api_key_ciphertext="",
                extraction_mode="deterministic",
                llm_endpoint=None,
                llm_model=None,
                sync_interval_secs=0,
                delete_policy="keep",
                enabled=True,
                next_sync_at=None,
                last_synced_at=None,
                last_sync_status=None,
                last_sync_error=None,
                revision=1,
                created_at=now,
                updated_at=now,
            )
        )
        store.enqueue_sync_job("t1", "src_lease", "manual")
        job = store.claim_next_job("w1", 60)
        assert job is not None
        self.assertTrue(store.renew_job_lease(job.job_id, "w1", 60))
        self.assertFalse(store.renew_job_lease(job.job_id, "w2", 60))

        # Stale worker w2 must not overwrite w1's running job.
        store.finish_job(
            job.job_id,
            "failed",
            added=0,
            updated=0,
            skipped=0,
            deleted=0,
            failed=9,
            llm_degraded=0,
            error_code="stale",
            lease_owner="w2",
        )
        self.assertEqual(store.list_sync_jobs("t1", "src_lease")[0].status, "running")

        # Current lease owner w1 succeeds.
        store.finish_job(
            job.job_id,
            "completed",
            added=2,
            updated=0,
            skipped=0,
            deleted=0,
            failed=0,
            llm_degraded=0,
            error_code=None,
            lease_owner="w1",
        )
        self.assertEqual(store.list_sync_jobs("t1", "src_lease")[0].status, "completed")

        # After job completion (lease_owner is now None), stale worker must NOT overwrite counts or status.
        store.finish_job(
            job.job_id,
            "failed",
            added=99,
            updated=0,
            skipped=0,
            deleted=0,
            failed=99,
            llm_degraded=0,
            error_code="zombie_overwrite",
            lease_owner="w2",
        )
        final_job = store.list_sync_jobs("t1", "src_lease")[0]
        self.assertEqual(final_job.status, "completed")
        self.assertEqual(final_job.added_docs, 2)

        # Sink rejects traversal space_id and doc_id before issuing any HTTP call.
        sink = SearchGatewaySink("https://gw.local", "gw-key", transport=httpx.MockTransport(lambda req: httpx.Response(200)))
        with self.assertRaises(ValueError):
            sink.ensure_folder_path(tenant_id="t1", space_id="../admin", path="/a")
        with self.assertRaises(ValueError):
            sink.delete_document(tenant_id="t1", doc_id="../other?x=1")


if __name__ == "__main__":
    unittest.main()
