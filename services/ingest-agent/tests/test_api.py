import unittest

from fastapi.testclient import TestClient

from app.api import create_app
from app.config import AgentConfig
from app.store import InMemoryIngestStore


class TestIngestAgentAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryIngestStore()
        self.cfg = AgentConfig(
            bind_host="127.0.0.1",
            bind_port=8090,
            api_key="ingest-secret-key",
            database_url="",
            search_gateway_url="https://gw.local",
            search_gateway_api_key="gw-key",
            secret_aes_key=b"k" * 32,
        )
        self.client = TestClient(create_app(cfg=self.cfg, store=self.store, start_worker=False))

    def test_auth_and_health(self) -> None:
        self.assertEqual(self.client.get("/healthz").status_code, 200)
        self.assertEqual(self.client.get("/readyz").status_code, 200)
        m = self.client.get("/metrics")
        self.assertEqual(m.status_code, 200)
        self.assertIn("python_gc_collections_total", m.text)
        self.assertIn("python_info", m.text)
        self.assertIn("python_threads_active", m.text)
        self.assertIn("ingest_agent_sync_jobs_total", m.text)
        self.assertEqual(self.client.get("/v1/sources?tenant_id=t1").status_code, 401)
        self.assertEqual(
            self.client.get("/v1/sources?tenant_id=t1", headers={"Authorization": "Bearer wrong"}).status_code,
            401,
        )

    def test_source_crud_secret_redaction_and_scope_guard(self) -> None:
        hdrs = {"Authorization": "Bearer ingest-secret-key"}
        # Disallowed scope rejected with 403.
        r_forbid = self.client.post(
            "/v1/sources?data_scopes=docs",
            headers=hdrs,
            json={
                "tenant_id": "t1",
                "space_id": "sp_1",
                "data_scope": "finance",
                "kind": "web_url",
                "name": "Fin",
                "config": {"mode": "single", "url": "https://example.com"},
            },
        )
        self.assertEqual(r_forbid.status_code, 403)

        # Create with secret returns secret_configured=True and never leaks plaintext.
        r_create = self.client.post(
            "/v1/sources?data_scopes=docs",
            headers=hdrs,
            json={
                "tenant_id": "t1",
                "space_id": "sp_1",
                "data_scope": "docs",
                "kind": "github",
                "name": "Repo",
                "config": {"owner": "lushenle", "repo": "aginix", "branch": "master"},
                "credentials": "ghp_secret_123",
                "sync_interval_secs": 3600,
            },
        )
        self.assertEqual(r_create.status_code, 201)
        body = r_create.json()
        self.assertTrue(body["secret_configured"])
        self.assertNotIn("ghp_secret_123", r_create.text)
        sid = body["source_id"]

        # Blank credential on update preserves existing secret.
        r_upd = self.client.patch(
            f"/v1/sources/{sid}?data_scopes=docs",
            headers=hdrs,
            json={"tenant_id": "t1", "name": "Repo Renamed", "credentials": ""},
        )
        self.assertEqual(r_upd.status_code, 200)
        self.assertTrue(r_upd.json()["secret_configured"])

        # Traversal space_id is rejected with 400.
        r_bad_space = self.client.post(
            "/v1/sources?data_scopes=docs",
            headers=hdrs,
            json={
                "tenant_id": "t1",
                "space_id": "../admin",
                "data_scope": "docs",
                "kind": "web_url",
                "name": "BadSpace",
                "config": {"mode": "single", "url": "https://docs.example.com"},
            },
        )
        self.assertEqual(r_bad_space.status_code, 400)

    def test_sync_jobs_enforce_data_scope_isolation_and_lifespan_starts_worker(self) -> None:
        hdrs = {"Authorization": "Bearer ingest-secret-key"}
        # Create two sources in different data_scopes under the same tenant.
        r_docs = self.client.post(
            "/v1/sources?data_scopes=docs,finance",
            headers=hdrs,
            json={
                "tenant_id": "t1",
                "space_id": "sp_docs",
                "data_scope": "docs",
                "kind": "web_url",
                "name": "Docs",
                "config": {"mode": "single", "url": "https://docs.example.com"},
            },
        )
        r_fin = self.client.post(
            "/v1/sources?data_scopes=docs,finance",
            headers=hdrs,
            json={
                "tenant_id": "t1",
                "space_id": "sp_fin",
                "data_scope": "finance",
                "kind": "web_url",
                "name": "Finance",
                "config": {"mode": "single", "url": "https://fin.example.com"},
            },
        )
        sid_docs = r_docs.json()["source_id"]
        sid_fin = r_fin.json()["source_id"]

        j_docs = self.client.post(f"/v1/sources/{sid_docs}/sync?tenant_id=t1&data_scopes=docs", headers=hdrs).json()["job_id"]
        j_fin = self.client.post(f"/v1/sources/{sid_fin}/sync?tenant_id=t1&data_scopes=finance", headers=hdrs).json()["job_id"]

        # A docs-only caller must only see docs jobs and cannot cancel finance jobs.
        r_list = self.client.get("/v1/sync-jobs?tenant_id=t1&data_scopes=docs", headers=hdrs)
        self.assertEqual(r_list.status_code, 200)
        job_ids = [j["job_id"] for j in r_list.json()["items"]]
        self.assertEqual(job_ids, [j_docs])

        r_cancel_forbid = self.client.post(f"/v1/sync-jobs/{j_fin}/cancel?tenant_id=t1&data_scopes=docs", headers=hdrs)
        self.assertEqual(r_cancel_forbid.status_code, 404)

        r_cancel_ok = self.client.post(f"/v1/sync-jobs/{j_fin}/cancel?tenant_id=t1&data_scopes=finance", headers=hdrs)
        self.assertEqual(r_cancel_ok.status_code, 200)

    def test_lifespan_starts_worker_by_default(self) -> None:
        import time
        from fastapi.testclient import TestClient
        from app.api import create_app
        from app.config import AgentConfig
        from app.store import InMemoryIngestStore

        cfg = AgentConfig(
            bind_host="127.0.0.1",
            bind_port=8090,
            api_key="test-api-key",
            database_url="",
            search_gateway_url="https://gw.local",
            search_gateway_api_key="gw-key",
            secret_aes_key=b"k" * 32,
            worker_poll_secs=0.05,
            scheduler_poll_secs=60.0,
        )
        store = InMemoryIngestStore()
        app = create_app(cfg=cfg, store=store, start_worker=True)
        hdrs = {"Authorization": "Bearer test-api-key"}
        with TestClient(app) as client:
            r_src = client.post(
                "/v1/sources?data_scopes=docs",
                headers=hdrs,
                json={
                    "tenant_id": "t1",
                    "space_id": "sp_1",
                    "data_scope": "docs",
                    "kind": "web_url",
                    "name": "AutoRun",
                    "config": {"mode": "single", "url": "http://invalid-scheme.local"},
                },
            )
            sid = r_src.json()["source_id"]
            client.post(f"/v1/sources/{sid}/sync?tenant_id=t1&data_scopes=docs", headers=hdrs)
            deadline = time.time() + 2.0
            status = "queued"
            while time.time() < deadline:
                jobs = store.list_sync_jobs("t1", sid)
                if jobs and jobs[0].status != "queued":
                    status = jobs[0].status
                    break
                time.sleep(0.05)
            self.assertNotEqual(status, "queued")

    def test_cancel_records_cancelled_metric_once_and_finish_job_rejects_stale_transition(self) -> None:
        hdrs = {"Authorization": "Bearer ingest-secret-key"}
        r_src = self.client.post(
            "/v1/sources?data_scopes=docs",
            headers=hdrs,
            json={
                "tenant_id": "t1",
                "space_id": "sp_1",
                "data_scope": "docs",
                "kind": "web_url",
                "name": "CancelMetricTest",
                "config": {"mode": "single", "url": "https://docs.example.com/a"},
            },
        )
        self.assertEqual(r_src.status_code, 201)
        sid = r_src.json()["source_id"]

        r_sync = self.client.post(f"/v1/sources/{sid}/sync?tenant_id=t1&data_scopes=docs", headers=hdrs)
        self.assertIn(r_sync.status_code, (200, 202))
        jid = r_sync.json()["job_id"]

        # Cancel succeeds -> cancelled counter increments by 1.
        r_cancel = self.client.post(f"/v1/sync-jobs/{jid}/cancel?tenant_id=t1&data_scopes=docs", headers=hdrs)
        self.assertEqual(r_cancel.status_code, 200)
        # Duplicate cancel fails with 404 -> must not increment again.
        r_dup = self.client.post(f"/v1/sync-jobs/{jid}/cancel?tenant_id=t1&data_scopes=docs", headers=hdrs)
        self.assertEqual(r_dup.status_code, 404)

        m_text = self.client.get("/metrics").text
        self.assertIn('ingest_agent_sync_jobs_total{status="cancelled"} 1.0', m_text)

        # Direct store.finish_job on an already cancelled or wrong-lease job must return False.
        self.assertFalse(
            self.store.finish_job(
                jid,
                "completed",
                added=0,
                updated=0,
                skipped=0,
                deleted=0,
                failed=0,
                llm_degraded=0,
                error_code=None,
                lease_owner="worker-1",
            )
        )

    def test_update_source_rejects_data_scope_change_and_clears_folder_on_space_move(self) -> None:
        hdrs = {"Authorization": "Bearer ingest-secret-key"}
        r_src = self.client.post(
            "/v1/sources?data_scopes=docs,ops",
            headers=hdrs,
            json={
                "tenant_id": "t1",
                "space_id": "sp_docs_1",
                "data_scope": "docs",
                "target_folder_id": "fld_1",
                "kind": "web_url",
                "name": "Docs Site",
                "config": {"mode": "single", "url": "https://docs.example.com/a"},
            },
        )
        self.assertEqual(r_src.status_code, 201)
        sid = r_src.json()["source_id"]

        # Cross-scope update must be rejected with 400.
        r_cross = self.client.patch(
            f"/v1/sources/{sid}?data_scopes=docs,ops",
            headers=hdrs,
            json={"tenant_id": "t1", "space_id": "sp_ops_1", "data_scope": "ops"},
        )
        self.assertEqual(r_cross.status_code, 400)
        self.assertEqual(r_cross.json()["detail"], "data_scope_change_forbidden")

        # Same-scope space move without target_folder_id automatically clears stale folder.
        r_move = self.client.patch(
            f"/v1/sources/{sid}?data_scopes=docs,ops",
            headers=hdrs,
            json={"tenant_id": "t1", "space_id": "sp_docs_2"},
        )
        self.assertEqual(r_move.status_code, 200)
        self.assertEqual(r_move.json()["space_id"], "sp_docs_2")
        self.assertIsNone(r_move.json()["target_folder_id"])

if __name__ == "__main__":
    unittest.main()
