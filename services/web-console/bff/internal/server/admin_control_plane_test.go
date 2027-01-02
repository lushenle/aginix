package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"aginix/web-console/internal/auth"
	"aginix/web-console/internal/config"
	"aginix/web-console/internal/proxy"
	"aginix/web-console/internal/server"
)

func TestControlPlaneAdminRBACAntiLockoutModelsAndSync(t *testing.T) {
	var (
		mu          sync.Mutex
		syncCalls   int
		lastCPPath  string
		lastCPQuery string
		activePerms = []string{"policy:read", "policy:write", "tenant:write", "model:read", "model:write", "ops:read"}
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/me":
			mu.Lock()
			perms := append([]string(nil), activePerms...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-ops",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          perms,
				DataScopes:           []string{"docs"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "github-oauth",
			})
		case "/v1/admin/models":
			_, _ = w.Write([]byte(`{"providers":[{"provider_id":"default","display_name":"Default","default_model":"gpt-4o-mini","allowed_models":["gpt-4o-mini"],"secret_source":"env:<redacted>","timeout_secs":15}],"active_tenant_model":{"provider_id":"default","model":"gpt-4o-mini"},"synthesis_enabled":true}`))
		case "/v1/admin/models/default/probe":
			_, _ = w.Write([]byte(`{"provider_id":"default","model":"gpt-4o-mini","ok":true,"latency_ms":42,"error_code":null}`))
		case "/v1/admin/control-plane/sync":
			mu.Lock()
			syncCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"changed":true,"revision":5}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cp-secret-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		lastCPPath = r.Method + " " + r.URL.Path
		lastCPQuery = r.URL.RawQuery
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/v1/embedding/status":
			_, _ = w.Write([]byte(`{"configured":true,"enabled":true,"model":"text-embedding-3-small","timeout_secs":5,"secret_source":"configured:<redacted>"}`))
		case "/internal/v1/control-plane/tenants":
			_, _ = w.Write([]byte(`{"tenant":{"tenant_id":"tenant-b","display_name":"Tenant B","status":"active","revision":1},"global_revision":5}`))
		case "/internal/v1/control-plane/org-mappings":
			_, _ = w.Write([]byte(`{"items":[],"global_revision":6}`))
		case "/internal/v1/control-plane/revisions/10":
			_, _ = w.Write([]byte(`{"revision":{"revision":10,"kind":"tenant","target_id":"tenant-ops","payload_json":{"tenant_id":"tenant-ops","status":"suspended"}}}`))
		case "/internal/v1/control-plane/revisions/11":
			_, _ = w.Write([]byte(`{"revision":{"revision":11,"kind":"org_mapping","target_id":"global","payload_json":[{"organization":"org-a","tenant_id":"tenant-ops","permissions":["search:read"],"data_scopes":["docs"],"enabled":true}]}}`))
		case "/internal/v1/control-plane/revisions/12":
			_, _ = w.Write([]byte(`{"revision":{"revision":12,"kind":"tenant_policy","target_id":"tenant-ops","payload_json":{"tenant_id":"tenant-ops","max_sensitivity":"internal"}}}`))
		case "/internal/v1/control-plane/revisions/12/rollback":
			_, _ = w.Write([]byte(`{"revision":{"revision":13,"kind":"tenant_policy","target_id":"tenant-ops"}}`))
		case "/internal/v1/embedding/jobs":
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`{"items":[]}`))
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"job":{"job_id":"emb-1","tenant_id":"tenant-ops","status":"queued"}}`))
		case "/internal/v1/embedding/jobs/emb-other/cancel":
			if r.URL.Query().Get("tenant_id") == "tenant-ops" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not_found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"cancelled":true}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg

	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("aginix client: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	protector, err := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		t.Fatalf("protector: %v", err)
	}
	cookieVal, err := protector.Seal("sess-token", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	makeReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-1")
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal})
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-1"})
		rec := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /api/admin/models aggregates both chat providers and embedding status.
	rec := makeReq(http.MethodGet, "/api/admin/models", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "gpt-4o-mini") || !strings.Contains(rec.Body.String(), "text-embedding-3-small") {
		t.Fatalf("unexpected models response: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Anti-lockout guard prevents suspending own active tenant.
	rec = makeReq(http.MethodPatch, "/api/admin/tenants/tenant-ops", `{"display_name":"Ops","status":"suspended"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "self_lockout_forbidden") {
		t.Fatalf("expected 400 self_lockout_forbidden, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Anti-lockout guard prevents dropping all admin write permissions for active tenant.
	rec = makeReq(http.MethodPut, "/api/admin/org-mappings", `{"items":[{"organization":"org-a","tenant_id":"tenant-ops","permissions":["search:read"],"data_scopes":["docs"],"enabled":true}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "self_lockout_forbidden") {
		t.Fatalf("expected 400 self_lockout_forbidden on org mappings, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Creating another tenant succeeds and triggers immediate sync on aginix-server.
	rec = makeReq(http.MethodPost, "/api/admin/tenants", `{"tenant_id":"tenant-b","display_name":"Tenant B","status":"active"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create tenant failed: %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotSync := syncCalls
	gotPath := lastCPPath
	mu.Unlock()
	if gotSync != 1 || gotPath != "POST /internal/v1/control-plane/tenants" {
		t.Fatalf("expected 1 sync call and POST tenants, got sync=%d path=%q", gotSync, gotPath)
	}

	// 5. Chat model probe succeeds with model:write and is blocked without write permissions.
	rec = makeReq(http.MethodPost, "/api/admin/models/chat/default/probe", `{}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("probe failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5b. A tenant:write-only admin cannot escalate via org-mappings or create/suspend other tenants.
	mu.Lock()
	activePerms = []string{"tenant:write", "policy:read"}
	mu.Unlock()
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/api/admin/org-mappings", `{"items":[{"organization":"org-a","tenant_id":"tenant-ops","permissions":["policy:write"],"data_scopes":["docs"],"enabled":true}]}`},
		{http.MethodPost, "/api/admin/tenants", `{"tenant_id":"tenant-c","display_name":"Tenant C","status":"active"}`},
		{http.MethodPatch, "/api/admin/tenants/tenant-b", `{"display_name":"Tenant B","status":"suspended"}`},
	} {
		rec = makeReq(tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for tenant:write-only on %s %s, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	mu.Lock()
	activePerms = []string{"policy:read", "policy:write", "tenant:write", "model:read", "model:write", "ops:read"}
	mu.Unlock()

	// 6. Major #6: Rollback anti-lockout blocks suspending active tenant or removing admin org mappings.
	rec = makeReq(http.MethodPost, "/api/admin/revisions/10/rollback", `{"confirm":true}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "self_lockout_forbidden") {
		t.Fatalf("expected 400 self_lockout_forbidden on tenant rollback, got %d %s", rec.Code, rec.Body.String())
	}
	rec = makeReq(http.MethodPost, "/api/admin/revisions/11/rollback", `{"confirm":true}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "self_lockout_forbidden") {
		t.Fatalf("expected 400 self_lockout_forbidden on org_mapping rollback, got %d %s", rec.Code, rec.Body.String())
	}
	rec = makeReq(http.MethodPost, "/api/admin/revisions/12/rollback", `{"confirm":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on safe tenant_policy rollback, got %d %s", rec.Code, rec.Body.String())
	}

	// 7. Major #4: ops:read-only caller gets 403 on probes and embedding job mutations.
	mu.Lock()
	activePerms = []string{"ops:read"}
	mu.Unlock()
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/admin/models/chat/default/probe", `{}`},
		{http.MethodPost, "/api/admin/models/embedding/probe", `{}`},
		{http.MethodPost, "/api/admin/embeddings/jobs", `{"mode":"missing_only"}`},
		{http.MethodPost, "/api/admin/embeddings/jobs/emb-other/cancel", `{}`},
	} {
		rec = makeReq(tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for ops:read on %s %s, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 8. Blocker #2: documents:write caller cannot target unauthorized data_scope or cancel other tenant's job.
	mu.Lock()
	activePerms = []string{"documents:write"}
	mu.Unlock()
	rec = makeReq(http.MethodPost, "/api/admin/embeddings/jobs", `{"tenant_id":"tenant-other","data_scope":"secret-scope","mode":"missing_only"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "data_scope_forbidden") {
		t.Fatalf("expected 403 data_scope_forbidden, got %d %s", rec.Code, rec.Body.String())
	}
	rec = makeReq(http.MethodPost, "/api/admin/embeddings/jobs/emb-other/cancel", `{}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when non-model:write cancels cross-tenant job, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotQuery := lastCPQuery
	mu.Unlock()
	if gotQuery != "tenant_id=tenant-ops" {
		t.Fatalf("expected tenant_id=tenant-ops query on scoped cancel, got %q", gotQuery)
	}

	// 9. Major #5: search:read-only viewer receives empty chat_providers but retains active_tenant_model & synthesis_enabled.
	mu.Lock()
	activePerms = []string{"search:read"}
	mu.Unlock()
	rec = makeReq(http.MethodGet, "/api/admin/models", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"chat_providers":[]`) || !strings.Contains(rec.Body.String(), `"synthesis_enabled":true`) || strings.Contains(rec.Body.String(), "text-embedding-3-small") {
		t.Fatalf("viewer /api/admin/models should minimize catalog details: %d %s", rec.Code, rec.Body.String())
	}
	rec = makeReq(http.MethodPost, "/api/admin/models/chat/default/probe", `{}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer on probe, got %d", rec.Code)
	}

	// 10. Embedding jobs list forwards limit while still locking tenant_id for non-ops/model:read callers.
	mu.Lock()
	activePerms = []string{"documents:read"}
	mu.Unlock()
	rec = makeReq(http.MethodGet, "/api/admin/embeddings/jobs?tenant_id=tenant-other&limit=100", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/admin/embeddings/jobs, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotJobsQ := lastCPQuery
	mu.Unlock()
	if !strings.Contains(gotJobsQ, "limit=100") || !strings.Contains(gotJobsQ, "tenant_id=tenant-ops") || strings.Contains(gotJobsQ, "tenant-other") {
		t.Fatalf("expected scoped tenant_id and forwarded limit=100 on embedding jobs, got %q", gotJobsQ)
	}
}

func TestAdminAPIKeysRBACInstantRevocationAndNoStore(t *testing.T) {
	var (
		mu                sync.Mutex
		activePerms       = []string{"policy:read", "policy:write", "tenant:write"}
		syncCalls         int
		instantRevokedIDs []string
		instantRevokeBody = map[string]string{}
		lastCPQuery       string
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/me":
			mu.Lock()
			perms := append([]string(nil), activePerms...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-admin",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          perms,
				DataScopes:           []string{"docs"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "oidc:okta",
			})
		case r.URL.Path == "/v1/admin/control-plane/sync":
			mu.Lock()
			syncCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"changed":true,"revision":10}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/admin/api-keys/") && strings.HasSuffix(r.URL.Path, "/revoke"):
			trimmed := strings.TrimPrefix(r.URL.Path, "/v1/admin/api-keys/")
			keyID := strings.TrimSuffix(trimmed, "/revoke")
			bodyBytes, _ := io.ReadAll(r.Body)
			mu.Lock()
			instantRevokedIDs = append(instantRevokedIDs, keyID)
			instantRevokeBody[keyID] = string(bodyBytes)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"revoked":true,"key_id":"` + keyID + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cp-secret-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		lastCPQuery = r.URL.RawQuery
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/control-plane/api-keys":
			_, _ = w.Write([]byte(`{"items":[{"key_id":"key-1","tenant_id":"tenant-ops","name":"CI Key","key_prefix":"agx_11223344","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},{"key_id":"key-2","tenant_id":"tenant-ops","name":"New Key","key_prefix":"agx_aabbccdd","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"api_key":{"key_id":"key-2","tenant_id":"tenant-ops","name":"New Key","key_prefix":"agx_aabbccdd","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},"plaintext_key":"agx_aabbccdd_secretplaintext","global_revision":11}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys/key-2/rotate":
			_, _ = w.Write([]byte(`{"revoked_key":{"key_id":"key-2","tenant_id":"tenant-ops","status":"revoked","expires_at":"2027-01-01T00:00:00Z","revision":2},"api_key":{"key_id":"key-3","tenant_id":"tenant-ops","name":"New Key","key_prefix":"agx_eeff0011","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},"plaintext_key":"agx_eeff0011_rotatedsecret","global_revision":12}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys/key-3/revoke":
			_, _ = w.Write([]byte(`{"api_key":{"key_id":"key-3","tenant_id":"tenant-ops","status":"revoked","expires_at":"2027-01-01T00:00:00Z","revision":2},"global_revision":13}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	cookieVal, _ := protector.Seal("sess-token", time.Now().Add(time.Hour))
	makeReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-1")
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal})
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-1"})
		rec := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /api/admin/api-keys and /api/v1/admin/api-keys list keys.
	for _, path := range []string{"/api/admin/api-keys", "/api/v1/admin/api-keys"} {
		rec := makeReq(http.MethodGet, path, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "agx_11223344") {
			t.Fatalf("%s expected 200 list, got %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// 2. POST create returns 201 with Cache-Control: no-store and triggers sync.
	rec := makeReq(http.MethodPost, "/api/v1/admin/api-keys", `{"tenant_id":"tenant-ops","name":"New Key","permissions":["search:read"],"data_scopes":["docs"]}`)
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), "agx_aabbccdd_secretplaintext") {
		t.Fatalf("unexpected create response: %d cc=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	// 3. POST rotate returns 200 with Cache-Control: no-store AND calls aginix-server instant revoke for old key-2.
	rec = makeReq(http.MethodPost, "/api/admin/api-keys/key-2/rotate", `{"tenant_id":"tenant-ops"}`)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), "agx_eeff0011_rotatedsecret") {
		t.Fatalf("unexpected rotate response: %d cc=%q body=%s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}

	// 4. POST revoke calls aginix-server instant revoke for key-3.
	rec = makeReq(http.MethodPost, "/api/v1/admin/api-keys/key-3/revoke", `{"tenant_id":"tenant-ops"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected revoke response: %d %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	gotRevoked := append([]string(nil), instantRevokedIDs...)
	gotSync := syncCalls
	gotRevokeKey2Body := instantRevokeBody["key-2"]
	gotRevokeKey3Body := instantRevokeBody["key-3"]
	mu.Unlock()
	if len(gotRevoked) != 2 || gotRevoked[0] != "key-2" || gotRevoked[1] != "key-3" {
		t.Fatalf("expected instant revocation for key-2 and key-3, got %v", gotRevoked)
	}
	if gotSync != 3 {
		t.Fatalf("expected 3 sync calls (create/rotate/revoke), got %d", gotSync)
	}
	if gotRevokeKey2Body != `{"expires_at":"2027-01-01T00:00:00Z"}` {
		t.Fatalf("expected rotated key-2 instant revoke payload to include expires_at, got %q", gotRevokeKey2Body)
	}
	if gotRevokeKey3Body != `{"expires_at":"2027-01-01T00:00:00Z"}` {
		t.Fatalf("expected revoked key-3 instant revoke payload to include expires_at, got %q", gotRevokeKey3Body)
	}

	// 5. tenant:read-only caller can list own tenant only and gets 403 on write operations.
	mu.Lock()
	activePerms = []string{"tenant:read"}
	mu.Unlock()
	rec = makeReq(http.MethodGet, "/api/admin/api-keys?tenant_id=tenant-other", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for tenant:read list, got %d", rec.Code)
	}
	mu.Lock()
	q := lastCPQuery
	mu.Unlock()
	if q != "tenant_id=tenant-ops" {
		t.Fatalf("expected tenant:read caller locked to tenant-ops, got %q", q)
	}
	for _, tc := range []struct{ path, body string }{
		{"/api/admin/api-keys", `{"name":"x"}`},
		{"/api/admin/api-keys/key-1/rotate", `{}`},
		{"/api/admin/api-keys/key-1/revoke", `{}`},
	} {
		rec = makeReq(http.MethodPost, tc.path, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for tenant:read on POST %s, got %d", tc.path, rec.Code)
		}
	}

	// 6. search:read-only caller gets 403 on GET /api/admin/api-keys.
	mu.Lock()
	activePerms = []string{"search:read"}
	mu.Unlock()
	rec = makeReq(http.MethodGet, "/api/admin/api-keys", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for search:read on GET api-keys, got %d", rec.Code)
	}
}

func TestAdminAPIKeysTenantIsolationAndKeyIDValidation(t *testing.T) {
	var (
		mu              sync.Mutex
		activePerms     = []string{"tenant:write", "search:read"}
		gatewayCalls    int
		lastGatewayQ    string
		lastGatewayBody string
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/me":
			mu.Lock()
			perms := append([]string(nil), activePerms...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-tenant-admin",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          perms,
				DataScopes:           []string{"docs"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "oidc:okta",
			})
		case r.URL.Path == "/v1/admin/control-plane/sync":
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"changed":true,"revision":15}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/admin/api-keys/") && strings.HasSuffix(r.URL.Path, "/revoke"):
			_, _ = w.Write([]byte(`{"revoked":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		mu.Lock()
		gatewayCalls++
		lastGatewayQ = r.URL.RawQuery
		lastGatewayBody = string(bodyBytes)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/control-plane/api-keys":
			_, _ = w.Write([]byte(`{"items":[{"key_id":"key-scoped","tenant_id":"tenant-ops","name":"Scoped","key_prefix":"agx_12345678","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"api_key":{"key_id":"key-scoped","tenant_id":"tenant-ops","name":"Scoped","key_prefix":"agx_12345678","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},"plaintext_key":"agx_12345678_secret","global_revision":16}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys/key-scoped/rotate":
			_, _ = w.Write([]byte(`{"revoked_key":{"key_id":"key-scoped","tenant_id":"tenant-ops","status":"revoked","revision":2},"api_key":{"key_id":"key-scoped-2","tenant_id":"tenant-ops","name":"Scoped","key_prefix":"agx_87654321","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},"plaintext_key":"agx_87654321_secret","global_revision":17}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys/key-scoped-2/revoke":
			_, _ = w.Write([]byte(`{"api_key":{"key_id":"key-scoped-2","tenant_id":"tenant-ops","status":"revoked","revision":2},"global_revision":18}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	cookieVal, _ := protector.Seal("sess-token", time.Now().Add(time.Hour))
	makeReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-1")
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal})
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-1"})
		rec := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. tenant:write-only caller cannot create/rotate/revoke keys for another tenant via body or query.
	for _, tc := range []struct {
		name   string
		target string
		body   string
	}{
		{"create_body_other", "/api/admin/api-keys", `{"tenant_id":"tenant-other","name":"Cross","permissions":["search:read"],"data_scopes":["docs"]}`},
		{"create_query_other", "/api/admin/api-keys?tenant_id=tenant-other", `{"name":"Cross","permissions":["search:read"],"data_scopes":["docs"]}`},
		{"rotate_body_other", "/api/admin/api-keys/key-scoped/rotate", `{"tenant_id":"tenant-other"}`},
		{"rotate_query_other", "/api/admin/api-keys/key-scoped/rotate?tenant_id=tenant-other", `{}`},
		{"revoke_body_other", "/api/admin/api-keys/key-scoped/revoke", `{"tenant_id":"tenant-other"}`},
		{"revoke_query_other", "/api/admin/api-keys/key-scoped/revoke?tenant_id=tenant-other", `{}`},
	} {
		rec := makeReq(http.MethodPost, tc.target, tc.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "tenant_forbidden") {
			t.Fatalf("%s: expected 403 tenant_forbidden, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 2. Non-string tenant_id is rejected with 400 on create, rotate, and revoke.
	for _, tc := range []struct {
		target string
		body   string
	}{
		{"/api/admin/api-keys", `{"tenant_id":123,"name":"Bad","permissions":["search:read"],"data_scopes":["docs"]}`},
		{"/api/admin/api-keys/key-scoped/rotate", `{"tenant_id":true}`},
		{"/api/admin/api-keys/key-scoped/revoke", `{"tenant_id":["tenant-ops"]}`},
	} {
		rec := makeReq(http.MethodPost, tc.target, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400 for non-string tenant_id, got %d %s", tc.target, rec.Code, rec.Body.String())
		}
	}
	mu.Lock()
	if gatewayCalls != 0 {
		t.Fatalf("expected 0 upstream gateway calls for rejected requests, got %d", gatewayCalls)
	}
	mu.Unlock()

	// 3. When tenant:write-only caller omits tenant_id, BFF injects proj.TenantID in forwarded query and body.
	rec := makeReq(http.MethodPost, "/api/admin/api-keys", `{"name":"Scoped","permissions":["search:read"],"data_scopes":["docs"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for scoped create, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if !strings.Contains(lastGatewayBody, `"tenant_id":"tenant-ops"`) {
		t.Fatalf("expected injected tenant_id in create body, got %q", lastGatewayBody)
	}
	mu.Unlock()

	rec = makeReq(http.MethodPost, "/api/admin/api-keys/key-scoped/rotate", ``)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for scoped rotate with empty body, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if lastGatewayQ != "tenant_id=tenant-ops" || !strings.Contains(lastGatewayBody, `"tenant_id":"tenant-ops"`) {
		t.Fatalf("expected injected tenant_id in rotate query and body, got q=%q body=%q", lastGatewayQ, lastGatewayBody)
	}
	mu.Unlock()

	rec = makeReq(http.MethodPost, "/api/admin/api-keys/key-scoped-2/revoke", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for scoped revoke, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if lastGatewayQ != "tenant_id=tenant-ops" || !strings.Contains(lastGatewayBody, `"tenant_id":"tenant-ops"`) {
		t.Fatalf("expected injected tenant_id in revoke query and body, got q=%q body=%q", lastGatewayQ, lastGatewayBody)
	}
	callsBeforeBadIDs := gatewayCalls
	mu.Unlock()

	// 4. Path-traversal and malformed :key_id values are rejected with 400 (even for policy:write callers).
	mu.Lock()
	activePerms = []string{"policy:write", "tenant:write"}
	mu.Unlock()
	for _, badPath := range []string{
		"/api/admin/api-keys/../rotate",
		"/api/admin/api-keys/%2e%2e/rotate",
		"/api/admin/api-keys/%252e%252e/rotate",
		"/api/admin/api-keys/./rotate",
		"/api/admin/api-keys/.hidden/rotate",
		"/api/admin/api-keys/trailing./rotate",
		"/api/admin/api-keys/../revoke",
		"/api/admin/api-keys/%2e%2e/revoke",
		"/api/v1/admin/api-keys/%2e%2e/revoke",
	} {
		rec := makeReq(http.MethodPost, badPath, `{}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400 for invalid key_id, got %d %s", badPath, rec.Code, rec.Body.String())
		}
	}
	mu.Lock()
	if gatewayCalls != callsBeforeBadIDs {
		t.Fatalf("invalid key_id requests must never reach search-gateway (calls %d -> %d)", callsBeforeBadIDs, gatewayCalls)
	}
	mu.Unlock()

	// 5. Proxy clients also reject invalid key_id before building upstream URLs.
	for _, badID := range []string{"", ".", "..", ".a", "a.", "a/b", "a%20b", "a b", "a\nb", strings.Repeat("a", 129)} {
		if _, err := gwClient.RotateAPIKey(context.Background(), badID, "", nil, nil, "req", "trace"); err == nil {
			t.Fatalf("gateway RotateAPIKey must reject invalid key_id %q", badID)
		}
		if _, err := gwClient.RevokeAPIKey(context.Background(), badID, "", nil, nil, "req", "trace"); err == nil {
			t.Fatalf("gateway RevokeAPIKey must reject invalid key_id %q", badID)
		}
		if _, err := aginixClient.RevokeAPIKeyInstant(context.Background(), "tok", badID, nil, "req", "trace"); err == nil {
			t.Fatalf("aginix RevokeAPIKeyInstant must reject invalid key_id %q", badID)
		}
	}
}

func TestAdminAPIKeysDelegationBoundsAndEscalationPrevention(t *testing.T) {
	var (
		mu               sync.Mutex
		activePerms      = []string{"tenant:write", "search:read"}
		activeDataScopes = []string{"docs", "eng"}
		createCalls      int
		rotateCalls      int
		lastCreateBody   string
		lastRotateBody   string
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/me":
			mu.Lock()
			perms := append([]string(nil), activePerms...)
			scopes := append([]string(nil), activeDataScopes...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-delegation",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          perms,
				DataScopes:           scopes,
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "oidc:okta",
			})
		case r.URL.Path == "/v1/admin/control-plane/sync":
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"changed":true,"revision":20}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/admin/api-keys/") && strings.HasSuffix(r.URL.Path, "/revoke"):
			_, _ = w.Write([]byte(`{"revoked":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/control-plane/api-keys":
			_, _ = w.Write([]byte(`{"items":[
				{"key_id":"key-narrow","tenant_id":"tenant-ops","name":"Narrow","key_prefix":"agx_11111111","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},
				{"key_id":"key-broad-perm","tenant_id":"tenant-ops","name":"BroadPerm","key_prefix":"agx_22222222","permissions":["search:read","documents:write"],"data_scopes":["docs"],"status":"active","revision":1},
				{"key_id":"key-broad-scope","tenant_id":"tenant-ops","name":"BroadScope","key_prefix":"agx_33333333","permissions":["search:read"],"data_scopes":["docs","finance"],"status":"active","revision":1}
			]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys":
			mu.Lock()
			createCalls++
			lastCreateBody = string(bodyBytes)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"api_key":{"key_id":"key-created","tenant_id":"tenant-ops","name":"Created","key_prefix":"agx_aaaa1111","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},"plaintext_key":"agx_aaaa1111_secret","global_revision":21}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/internal/v1/control-plane/api-keys/") && strings.HasSuffix(r.URL.Path, "/rotate"):
			mu.Lock()
			rotateCalls++
			lastRotateBody = string(bodyBytes)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"revoked_key":{"key_id":"key-narrow","tenant_id":"tenant-ops","status":"revoked","expires_at":"2028-01-01T00:00:00Z","revision":2},"api_key":{"key_id":"key-rotated","tenant_id":"tenant-ops","name":"Narrow","key_prefix":"agx_bbbb2222","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},"plaintext_key":"agx_bbbb2222_secret","global_revision":22}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	cookieVal, _ := protector.Seal("sess-token", time.Now().Add(time.Hour))
	makeReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-1")
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal})
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-1"})
		rec := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. tenant:write-only admin cannot create keys with platform-admin scopes, permissions outside own, or data_scopes outside own.
	for _, tc := range []struct {
		name       string
		body       string
		wantStatus int
		wantErr    string
	}{
		{"create_policy_write", `{"name":"K","permissions":["policy:write"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"create_ops_read", `{"name":"K","permissions":["ops:read"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"create_model_write", `{"name":"K","permissions":["model:write"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"create_unheld_perm", `{"name":"K","permissions":["search:read","documents:write"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"create_unheld_scope", `{"name":"K","permissions":["search:read"],"data_scopes":["docs","finance"]}`, http.StatusForbidden, "data_scope_forbidden"},
		{"create_non_array_perms", `{"name":"K","permissions":"search:read","data_scopes":["docs"]}`, http.StatusBadRequest, "invalid_permissions"},
		{"create_non_string_perm_elem", `{"name":"K","permissions":[123],"data_scopes":["docs"]}`, http.StatusBadRequest, "invalid_permissions"},
		{"create_non_array_scopes", `{"name":"K","permissions":["search:read"],"data_scopes":"docs"}`, http.StatusBadRequest, "invalid_data_scopes"},
	} {
		rec := makeReq(http.MethodPost, "/api/admin/api-keys", tc.body)
		if rec.Code != tc.wantStatus || !strings.Contains(rec.Body.String(), tc.wantErr) {
			t.Fatalf("%s: expected %d (%s), got %d %s", tc.name, tc.wantStatus, tc.wantErr, rec.Code, rec.Body.String())
		}
	}

	// 2. tenant:write-only admin cannot rotate keys with escalated explicit scopes OR by inheriting a broader existing key.
	for _, tc := range []struct {
		name       string
		path       string
		body       string
		wantStatus int
		wantErr    string
	}{
		{"rotate_explicit_policy", "/api/admin/api-keys/key-narrow/rotate", `{"permissions":["policy:read"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"rotate_explicit_ops", "/api/admin/api-keys/key-narrow/rotate", `{"permissions":["ops:read"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"rotate_explicit_model", "/api/admin/api-keys/key-narrow/rotate", `{"permissions":["model:write"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"rotate_explicit_unheld_perm", "/api/admin/api-keys/key-narrow/rotate", `{"permissions":["documents:write"],"data_scopes":["docs"]}`, http.StatusForbidden, "permission_forbidden"},
		{"rotate_explicit_unheld_scope", "/api/admin/api-keys/key-narrow/rotate", `{"permissions":["search:read"],"data_scopes":["finance"]}`, http.StatusForbidden, "data_scope_forbidden"},
		{"rotate_non_array_perms", "/api/admin/api-keys/key-narrow/rotate", `{"permissions":"search:read"}`, http.StatusBadRequest, "invalid_permissions"},
		{"rotate_non_string_scope_elem", "/api/admin/api-keys/key-narrow/rotate", `{"data_scopes":[true]}`, http.StatusBadRequest, "invalid_data_scopes"},
		{"rotate_inherit_broader_perm", "/api/admin/api-keys/key-broad-perm/rotate", `{}`, http.StatusForbidden, "permission_forbidden"},
		{"rotate_inherit_broader_scope", "/api/admin/api-keys/key-broad-scope/rotate", `{}`, http.StatusForbidden, "data_scope_forbidden"},
	} {
		rec := makeReq(http.MethodPost, tc.path, tc.body)
		if rec.Code != tc.wantStatus || !strings.Contains(rec.Body.String(), tc.wantErr) {
			t.Fatalf("%s: expected %d (%s), got %d %s", tc.name, tc.wantStatus, tc.wantErr, rec.Code, rec.Body.String())
		}
	}

	mu.Lock()
	if createCalls != 0 || rotateCalls != 0 {
		t.Fatalf("expected 0 upstream create/rotate calls for rejected requests, got create=%d rotate=%d", createCalls, rotateCalls)
	}
	mu.Unlock()

	// 3. tenant:write-only admin succeeds when creating and rotating within own permissions & data_scopes subset.
	rec := makeReq(http.MethodPost, "/api/admin/api-keys", `{"name":"Valid","permissions":["search:read"],"data_scopes":["docs"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid tenant-admin create, got %d %s", rec.Code, rec.Body.String())
	}
	rec = makeReq(http.MethodPost, "/api/admin/api-keys/key-narrow/rotate", `{"permissions":["search:read"],"data_scopes":["eng"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid explicit-subset rotate, got %d %s", rec.Code, rec.Body.String())
	}
	rec = makeReq(http.MethodPost, "/api/admin/api-keys/key-narrow/rotate", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid inherited-subset rotate, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if createCalls != 1 || rotateCalls != 2 || !strings.Contains(lastRotateBody, `"permissions":["search:read"]`) {
		t.Fatalf("unexpected upstream counts/body: create=%d rotate=%d lastRotate=%q", createCalls, rotateCalls, lastRotateBody)
	}
	mu.Unlock()

	// 4. policy:write platform admin can create a key for another tenant with valid tenant scopes,
	//    but is STILL blocked from issuing platform-admin scopes (policy:*, ops:*, model:*).
	mu.Lock()
	activePerms = []string{"policy:write", "tenant:write"}
	activeDataScopes = []string{"docs"}
	mu.Unlock()

	rec = makeReq(http.MethodPost, "/api/admin/api-keys", `{"tenant_id":"tenant-other","name":"CrossTenant","permissions":["search:read","documents:write"],"data_scopes":["finance"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for platform admin cross-tenant create, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if !strings.Contains(lastCreateBody, `"tenant_id":"tenant-other"`) {
		t.Fatalf("expected tenant-other in platform admin create body, got %q", lastCreateBody)
	}
	mu.Unlock()

	for _, forbiddenPerm := range []string{"policy:write", "policy:read", "ops:read", "model:write"} {
		rec = makeReq(http.MethodPost, "/api/admin/api-keys", `{"tenant_id":"tenant-other","name":"Bad","permissions":["`+forbiddenPerm+`"],"data_scopes":["finance"]}`)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "permission_forbidden") {
			t.Fatalf("platform admin create with %s: expected 403 permission_forbidden, got %d %s", forbiddenPerm, rec.Code, rec.Body.String())
		}
		rec = makeReq(http.MethodPost, "/api/admin/api-keys/key-narrow/rotate", `{"permissions":["`+forbiddenPerm+`"]}`)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "permission_forbidden") {
			t.Fatalf("platform admin rotate with %s: expected 403 permission_forbidden, got %d %s", forbiddenPerm, rec.Code, rec.Body.String())
		}
	}
}

func TestAdminUpsertTenantPolicyValidatesChatAndFallbackModelAllowlist(t *testing.T) {
	var (
		mu           sync.Mutex
		gatewayCalls int
		syncCalls    int
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/me":
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-policy",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          []string{"policy:read", "policy:write"},
				DataScopes:           []string{"docs"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "github-oauth",
			})
		case "/v1/admin/models":
			_, _ = w.Write([]byte(`{
				"providers":[
					{"provider_id":"primary","display_name":"Primary","default_model":"gpt-a","allowed_models":["gpt-a","gpt-a-mini"],"secret_source":"env:<redacted>","timeout_secs":15},
					{"provider_id":"secondary","display_name":"Secondary","default_model":"gpt-b","allowed_models":["gpt-b"],"secret_source":"env:<redacted>","timeout_secs":15}
				],
				"active_tenant_model":{"provider_id":"primary","model":"gpt-a"},
				"synthesis_enabled":true
			}`))
		case "/v1/admin/control-plane/sync":
			mu.Lock()
			syncCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"changed":true,"revision":2}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gatewayCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"policy":{"tenant_id":"tenant-ops"},"global_revision":2}`))
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg

	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("aginix client: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	protector, err := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		t.Fatalf("protector: %v", err)
	}
	cookieVal, err := protector.Seal("sess-token", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	putPolicy := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/admin/policies/tenant-ops", strings.NewReader(body))
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-1")
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal})
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-1"})
		rec := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unregistered fallback provider_id is rejected with 400 BEFORE reaching search-gateway.
	rec := putPolicy(`{
		"max_sensitivity":"internal",
		"chat_provider_id":"primary",
		"chat_model":"gpt-a",
		"chat_fallback_models":[{"provider_id":"rogue","model":"gpt-x"}]
	}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_fallback_model") {
		t.Fatalf("expected 400 invalid_fallback_model for unregistered provider, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Unallowlisted fallback model on a registered provider is rejected with 400 BEFORE reaching search-gateway.
	rec = putPolicy(`{
		"max_sensitivity":"internal",
		"chat_provider_id":"primary",
		"chat_model":"gpt-a",
		"chat_fallback_models":[
			{"provider_id":"secondary","model":"gpt-b"},
			{"provider_id":"secondary","model":"gpt-unlisted"}
		]
	}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_fallback_model") {
		t.Fatalf("expected 400 invalid_fallback_model for unallowlisted model, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Unregistered primary chat_provider_id and unallowlisted chat_model are rejected with 400 BEFORE reaching search-gateway.
	rec = putPolicy(`{"max_sensitivity":"internal","chat_provider_id":"rogue","chat_model":"gpt-a"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_chat_model") {
		t.Fatalf("expected 400 invalid_chat_model for unregistered primary provider, got %d %s", rec.Code, rec.Body.String())
	}
	rec = putPolicy(`{"max_sensitivity":"internal","chat_provider_id":"primary","chat_model":"gpt-unlisted"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_chat_model") {
		t.Fatalf("expected 400 invalid_chat_model for unallowlisted primary model, got %d %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	if gatewayCalls != 0 || syncCalls != 0 {
		mu.Unlock()
		t.Fatalf("rejected policy writes must never hit search-gateway or sync (gateway=%d sync=%d)", gatewayCalls, syncCalls)
	}
	mu.Unlock()

	// 4. Registered primary and allowlisted fallback models succeed and trigger sync.
	rec = putPolicy(`{
		"max_sensitivity":"internal",
		"chat_provider_id":"primary",
		"chat_model":"gpt-a-mini",
		"chat_fallback_models":[{"provider_id":"secondary","model":"gpt-b"}]
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted primary + fallback models, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotGW, gotSync := gatewayCalls, syncCalls
	mu.Unlock()
	if gotGW != 1 || gotSync != 1 {
		t.Fatalf("expected 1 gateway write and 1 sync call, got gateway=%d sync=%d", gotGW, gotSync)
	}
}

func TestAdminModelPricingRBACAndSync(t *testing.T) {
	var (
		mu          sync.Mutex
		syncCalls   int
		putCount    int
		activePerms = []string{"model:read"}
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/me":
			mu.Lock()
			perms := append([]string(nil), activePerms...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-pricing",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          perms,
				DataScopes:           []string{"docs"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "github-oauth",
			})
		case "/v1/admin/control-plane/sync":
			mu.Lock()
			syncCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"changed":true,"revision":11}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cp-pricing-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/internal/v1/control-plane/model-pricing" {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`{"items":[{"provider_id":"default","model":"gpt-4o-mini","input_cost_per_million_micros":150000,"output_cost_per_million_micros":600000}]}`))
				return
			}
			if r.Method == http.MethodPut {
				mu.Lock()
				putCount++
				mu.Unlock()
				_, _ = w.Write([]byte(`{"pricing":{"provider_id":"default","model":"gpt-4o-mini","input_cost_per_million_micros":200000,"output_cost_per_million_micros":800000},"global_revision":11}`))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		ControlPlaneAPIKey: "cp-pricing-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg

	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("aginix client: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}
	sessionCk := mustSealTestSession(t, cfg, "pricing-sess")
	makeReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-p1")
		req.AddCookie(sessionCk)
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-p1"})
		rec := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. model:read can GET /api/admin/model-pricing and /api/v1/admin/model-pricing, but cannot PUT.
	for _, target := range []string{"/api/admin/model-pricing", "/api/v1/admin/model-pricing"} {
		rec := makeReq(http.MethodGet, target, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "gpt-4o-mini") {
			t.Fatalf("GET %s: expected 200 with gpt-4o-mini, got %d %s", target, rec.Code, rec.Body.String())
		}
	}
	rec := makeReq(http.MethodPut, "/api/admin/model-pricing", `{"provider_id":"default","model":"gpt-4o-mini","input_cost_per_million_micros":200000,"output_cost_per_million_micros":800000}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 PUT with only model:read, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. model:write can PUT and triggers control-plane sync.
	mu.Lock()
	activePerms = []string{"model:read", "model:write"}
	mu.Unlock()
	rec = makeReq(http.MethodPut, "/api/v1/admin/model-pricing", `{"provider_id":"default","model":"gpt-4o-mini","input_cost_per_million_micros":200000,"output_cost_per_million_micros":800000}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 PUT with model:write, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotPut, gotSync := putCount, syncCalls
	mu.Unlock()
	if gotPut != 1 || gotSync != 1 {
		t.Fatalf("expected 1 gateway put and 1 sync call, got put=%d sync=%d", gotPut, gotSync)
	}
}

func TestAdminAPIKeysStrictCanonicalJSONAndRotateFailClosed(t *testing.T) {
	var (
		mu            sync.Mutex
		activePerms   = []string{"tenant:write", "search:read"}
		activeScopes  = []string{"docs"}
		listMode      = "normal" // normal | non200 | invalid_json | missing | cross_tenant | close_conn
		mutationCalls int
		lastBody      string
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/me":
			mu.Lock()
			perms := append([]string(nil), activePerms...)
			scopes := append([]string(nil), activeScopes...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-strict",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          perms,
				DataScopes:           scopes,
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "oidc:okta",
			})
		case r.URL.Path == "/v1/admin/control-plane/sync":
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"changed":true,"revision":30}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/admin/api-keys/") && strings.HasSuffix(r.URL.Path, "/revoke"):
			_, _ = w.Write([]byte(`{"revoked":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/internal/v1/control-plane/api-keys" {
			mu.Lock()
			mode := listMode
			mu.Unlock()
			switch mode {
			case "non200":
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"db_down"}`))
			case "invalid_json":
				_, _ = w.Write([]byte(`{not-valid-json`))
			case "missing":
				_, _ = w.Write([]byte(`{"items":[{"key_id":"key-other","tenant_id":"tenant-ops","permissions":["search:read"],"data_scopes":["docs"]}]}`))
			case "cross_tenant":
				_, _ = w.Write([]byte(`{"items":[{"key_id":"key-target","tenant_id":"tenant-other","permissions":["search:read"],"data_scopes":["docs"]}]}`))
			case "close_conn":
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusInternalServerError)
			default:
				_, _ = w.Write([]byte(`{"items":[
					{"key_id":"key-target","tenant_id":"tenant-ops","permissions":["search:read"],"data_scopes":["docs"],"status":"active","revision":1},
					{"key_id":"key-legacy-policy","tenant_id":"tenant-ops","permissions":["search:read","policy:write"],"data_scopes":["docs"],"status":"active","revision":1},
					{"key_id":"key-legacy-ops","tenant_id":"tenant-ops","permissions":["ops:read"],"data_scopes":["docs"],"status":"active","revision":1},
					{"key_id":"key-legacy-model","tenant_id":"tenant-ops","permissions":["model:write"],"data_scopes":["docs"],"status":"active","revision":1}
				]}`))
			}
			return
		}
		mu.Lock()
		mutationCalls++
		lastBody = string(bodyBytes)
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/control-plane/api-keys":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"api_key":{"key_id":"key-new","tenant_id":"tenant-ops","status":"active","revision":1},"plaintext_key":"agx_new_secret","global_revision":31}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rotate"):
			_, _ = w.Write([]byte(`{"revoked_key":{"key_id":"key-target","tenant_id":"tenant-ops","status":"revoked","revision":2},"api_key":{"key_id":"key-rot","tenant_id":"tenant-ops","status":"active","revision":1},"plaintext_key":"agx_rot_secret","global_revision":32}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revoke"):
			_, _ = w.Write([]byte(`{"api_key":{"key_id":"key-target","tenant_id":"tenant-ops","status":"revoked","revision":2},"global_revision":33}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	cookieVal, _ := protector.Seal("sess-token", time.Now().Add(time.Hour))
	makeReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-1")
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal})
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-1"})
		rec := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(rec, req)
		return rec
	}

	// 1. Mixed-case ASCII keys, Unicode case-folded keys, duplicate keys, unknown keys,
	//    and trailing non-whitespace tokens are all rejected with 400 and never forwarded.
	strictCases := []struct {
		name string
		path string
		body string
	}{
		// Create
		{"create_mixed_case_permissions", "/api/admin/api-keys", `{"name":"K","Permissions":["policy:write"],"data_scopes":["docs"]}`},
		{"create_mixed_case_tenant_id", "/api/admin/api-keys", `{"Tenant_ID":"tenant-other","name":"K","permissions":["search:read"],"data_scopes":["docs"]}`},
		{"create_unicode_long_s_permissions_after", "/api/admin/api-keys", `{"name":"K","permissions":["search:read"],"permission\u017f":["policy:write"],"data_scopes":["docs"]}`},
		{"create_unicode_long_s_permissions_before", "/api/admin/api-keys", `{"name":"K","permission\u017f":["policy:write"],"permissions":["search:read"],"data_scopes":["docs"]}`},
		{"create_unicode_long_s_data_scopes_after", "/api/admin/api-keys", `{"name":"K","permissions":["search:read"],"data_scopes":["docs"],"data_\u017fcopes":["finance"]}`},
		{"create_unicode_long_s_data_scopes_before", "/api/admin/api-keys", `{"name":"K","permissions":["search:read"],"data_\u017fcopes":["finance"],"data_scopes":["docs"]}`},
		{"create_duplicate_permissions", "/api/admin/api-keys", `{"name":"K","permissions":["search:read"],"permissions":["policy:write"],"data_scopes":["docs"]}`},
		{"create_unknown_field", "/api/admin/api-keys", `{"name":"K","permissions":["search:read"],"data_scopes":["docs"],"extra":"bad"}`},
		{"create_trailing_token", "/api/admin/api-keys", `{"name":"K","permissions":["search:read"],"data_scopes":["docs"]} {"extra":1}`},
		// Rotate
		{"rotate_mixed_case_permissions", "/api/admin/api-keys/key-target/rotate", `{"Permissions":["policy:write"]}`},
		{"rotate_mixed_case_tenant_id", "/api/admin/api-keys/key-target/rotate", `{"Tenant_ID":"tenant-other"}`},
		{"rotate_unicode_long_s_permissions", "/api/admin/api-keys/key-target/rotate", `{"permissions":["search:read"],"permission\u017f":["policy:write"]}`},
		{"rotate_unicode_long_s_data_scopes", "/api/admin/api-keys/key-target/rotate", `{"data_scopes":["docs"],"data_\u017fcopes":["finance"]}`},
		{"rotate_duplicate_permissions", "/api/admin/api-keys/key-target/rotate", `{"permissions":["search:read"],"permissions":["policy:write"]}`},
		{"rotate_unknown_field", "/api/admin/api-keys/key-target/rotate", `{"unknown":true}`},
		{"rotate_trailing_token", "/api/admin/api-keys/key-target/rotate", `{} trailing`},
		// Revoke
		{"revoke_mixed_case_tenant_id", "/api/admin/api-keys/key-target/revoke", `{"Tenant_ID":"tenant-other"}`},
		{"revoke_unicode_long_s_summary", "/api/admin/api-keys/key-target/revoke", `{"change_\u017fummary":"hi"}`},
		{"revoke_duplicate_tenant_id", "/api/admin/api-keys/key-target/revoke", `{"tenant_id":"tenant-ops","tenant_id":"tenant-other"}`},
		{"revoke_unknown_field", "/api/admin/api-keys/key-target/revoke", `{"permissions":["policy:write"]}`},
		{"revoke_trailing_token", "/api/admin/api-keys/key-target/revoke", `{} 123`},
	}
	for _, tc := range strictCases {
		rec := makeReq(http.MethodPost, tc.path, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 2. Explicit empty, whitespace-only, or null arrays on rotate are rejected with 400
	//    instead of silently falling back to inheritance.
	emptyArrayCases := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"rotate_empty_permissions", `{"permissions":[]}`, "invalid_permissions"},
		{"rotate_whitespace_permissions", `{"permissions":["  "]}`, "invalid_permissions"},
		{"rotate_null_permissions", `{"permissions":null}`, "invalid_permissions"},
		{"rotate_null_elem_permissions", `{"permissions":["search:read",null]}`, "invalid_permissions"},
		{"rotate_empty_data_scopes", `{"data_scopes":[]}`, "invalid_data_scopes"},
		{"rotate_whitespace_data_scopes", `{"data_scopes":["  "]}`, "invalid_data_scopes"},
		{"rotate_null_data_scopes", `{"data_scopes":null}`, "invalid_data_scopes"},
	}
	for _, tc := range emptyArrayCases {
		rec := makeReq(http.MethodPost, "/api/admin/api-keys/key-target/rotate", tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.wantErr) {
			t.Fatalf("%s: expected 400 (%s), got %d %s", tc.name, tc.wantErr, rec.Code, rec.Body.String())
		}
	}

	// 3. handleAdminRotateAPIKey ListAPIKeys fail-closed branches for non-platform-admin.
	failClosedCases := []struct {
		mode       string
		wantStatus int
		wantErr    string
	}{
		{"close_conn", http.StatusServiceUnavailable, "upstream_unavailable"},
		{"non200", http.StatusServiceUnavailable, "upstream_unavailable"},
		{"invalid_json", http.StatusServiceUnavailable, "upstream_unavailable"},
		{"missing", http.StatusNotFound, "not_found"},
		{"cross_tenant", http.StatusForbidden, "tenant_forbidden"},
	}
	for _, tc := range failClosedCases {
		mu.Lock()
		listMode = tc.mode
		mu.Unlock()
		rec := makeReq(http.MethodPost, "/api/admin/api-keys/key-target/rotate", `{}`)
		if rec.Code != tc.wantStatus || !strings.Contains(rec.Body.String(), tc.wantErr) {
			t.Fatalf("listMode=%s: expected %d (%s), got %d %s", tc.mode, tc.wantStatus, tc.wantErr, rec.Code, rec.Body.String())
		}
	}

	// 4. policy:write platform admin rotating an existing key with omitted permissions
	//    must still reject inherited forbidden scopes (policy:*, ops:*, model:*) with 403
	//    and fail closed on ListAPIKeys error/missing key.
	mu.Lock()
	activePerms = []string{"policy:write", "tenant:write"}
	listMode = "normal"
	mu.Unlock()
	for _, keyID := range []string{"key-legacy-policy", "key-legacy-ops", "key-legacy-model"} {
		rec := makeReq(http.MethodPost, "/api/admin/api-keys/"+keyID+"/rotate", `{}`)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "permission_forbidden") {
			t.Fatalf("platform admin inherit rotate %s: expected 403 permission_forbidden, got %d %s", keyID, rec.Code, rec.Body.String())
		}
	}
	for _, tc := range []struct {
		mode       string
		wantStatus int
	}{
		{"close_conn", http.StatusServiceUnavailable},
		{"non200", http.StatusServiceUnavailable},
		{"invalid_json", http.StatusServiceUnavailable},
		{"missing", http.StatusNotFound},
	} {
		mu.Lock()
		listMode = tc.mode
		mu.Unlock()
		rec := makeReq(http.MethodPost, "/api/admin/api-keys/key-target/rotate", `{}`)
		if rec.Code != tc.wantStatus {
			t.Fatalf("platform admin listMode=%s: expected %d, got %d %s", tc.mode, tc.wantStatus, rec.Code, rec.Body.String())
		}
	}

	mu.Lock()
	if mutationCalls != 0 {
		t.Fatalf("expected 0 upstream create/rotate/revoke calls for rejected requests, got %d", mutationCalls)
	}
	listMode = "normal"
	mu.Unlock()

	// 5. Valid canonical optional fields (expires_at, expected_revision, change_summary, name)
	//    are preserved in the canonical marshaled payload forwarded to search-gateway.
	rec := makeReq(http.MethodPost, "/api/admin/api-keys/key-target/rotate", `{"tenant_id":"tenant-ops","name":"Rotated","expected_revision":1,"expires_at":"2028-01-01T00:00:00Z","change_summary":"quarterly"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid canonical rotate, got %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	gotBody := lastBody
	mu.Unlock()
	for _, wantSubstr := range []string{
		`"tenant_id":"tenant-ops"`,
		`"name":"Rotated"`,
		`"permissions":["search:read"]`,
		`"expected_revision":1`,
		`"expires_at":"2028-01-01T00:00:00Z"`,
		`"change_summary":"quarterly"`,
	} {
		if !strings.Contains(gotBody, wantSubstr) {
			t.Fatalf("expected canonical forwarded rotate body to contain %s, got %q", wantSubstr, gotBody)
		}
	}
}

func TestAdminRevisionDetailSyncAndKBChunks(t *testing.T) {
	var mu sync.Mutex
	var perms []string
	var syncCalls int
	var lastChunksQuery string

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/me":
			mu.Lock()
			p := append([]string(nil), perms...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject_id":  "user-1",
				"tenant_id":   "tenant-ops",
				"permissions": p,
				"data_scopes": []string{"docs", "wiki"},
			})
		case "/v1/auth/providers":
			_, _ = w.Write([]byte(`{"github_enabled":true,"oidc_providers":[]}`))
		case "/v1/admin/control-plane/sync":
			mu.Lock()
			syncCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"synced":true,"revision":7}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/control-plane/revisions/7":
			_, _ = w.Write([]byte(`{"revision":7,"change_summary":"update policy","snapshot":{"tenants":[]}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/documents/doc-1/chunks":
			mu.Lock()
			lastChunksQuery = r.URL.RawQuery
			mu.Unlock()
			_, _ = w.Write([]byte(`{"document_id":"doc-1","total":2,"embedded_count":2,"limit":10,"offset":0,"chunks":[{"id":"doc-1#0","chunk_index":0,"heading_path":"Intro","content":"hi","char_count":2,"has_embedding":true}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	cfg.Observability.GrafanaURL = "/grafana"
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("aginix client: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	protector, err := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		t.Fatalf("protector: %v", err)
	}
	cookieVal, err := protector.Seal("tok-ops", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sessionCk := &http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal}
	csrfToken := "csrf-sync-token-123"

	// 1. /api/auth/config exposes configured grafana_url.
	cfgReq := httptest.NewRequest(http.MethodGet, "/api/auth/config", nil)
	cfgW := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(cfgW, cfgReq)
	if cfgW.Code != http.StatusOK || !strings.Contains(cfgW.Body.String(), `"grafana_url":"/grafana"`) {
		t.Fatalf("expected grafana_url in /api/auth/config, got %d %s", cfgW.Code, cfgW.Body.String())
	}

	// 2. Revision detail requires policy:read or ops:read.
	mu.Lock()
	perms = []string{"search:read"}
	mu.Unlock()
	revDenied := httptest.NewRequest(http.MethodGet, "/api/admin/revisions/7", nil)
	revDenied.AddCookie(sessionCk)
	revDeniedW := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(revDeniedW, revDenied)
	if revDeniedW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for revision detail without policy:read, got %d", revDeniedW.Code)
	}

	mu.Lock()
	perms = []string{"policy:read", "policy:write", "documents:read"}
	mu.Unlock()
	revReq := httptest.NewRequest(http.MethodGet, "/api/admin/revisions/7", nil)
	revReq.AddCookie(sessionCk)
	revW := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(revW, revReq)
	if revW.Code != http.StatusOK || !strings.Contains(revW.Body.String(), `"revision":7`) {
		t.Fatalf("expected 200 revision detail, got %d %s", revW.Code, revW.Body.String())
	}

	// 3. Control-plane sync requires CSRF + policy:write.
	syncNoCSRF := httptest.NewRequest(http.MethodPost, "/api/admin/control-plane/sync", nil)
	syncNoCSRF.AddCookie(sessionCk)
	syncNoCSRF.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	syncNoCSRFW := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(syncNoCSRFW, syncNoCSRF)
	if syncNoCSRFW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for sync without CSRF, got %d", syncNoCSRFW.Code)
	}

	syncReq := httptest.NewRequest(http.MethodPost, "/api/admin/control-plane/sync", nil)
	syncReq.AddCookie(sessionCk)
	syncReq.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: csrfToken})
	syncReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	syncReq.Header.Set("X-CSRF-Token", csrfToken)
	syncW := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(syncW, syncReq)
	if syncW.Code != http.StatusOK || !strings.Contains(syncW.Body.String(), `"revision":7`) {
		t.Fatalf("expected 200 for control-plane sync, got %d %s", syncW.Code, syncW.Body.String())
	}
	mu.Lock()
	gotSync := syncCalls
	mu.Unlock()
	if gotSync != 1 {
		t.Fatalf("expected 1 sync call, got %d", gotSync)
	}

	// 4. KB document chunks injects authoritative tenant_id + data_scopes.
	chunkReq := httptest.NewRequest(http.MethodGet, "/api/kb/documents/doc-1/chunks?tenant_id=evil&limit=10&offset=0", nil)
	chunkReq.AddCookie(sessionCk)
	chunkW := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(chunkW, chunkReq)
	if chunkW.Code != http.StatusOK || !strings.Contains(chunkW.Body.String(), `"embedded_count":2`) {
		t.Fatalf("expected 200 for kb chunks, got %d %s", chunkW.Code, chunkW.Body.String())
	}
	mu.Lock()
	gotChunksQ := lastChunksQuery
	mu.Unlock()
	if !strings.Contains(gotChunksQ, "tenant_id=tenant-ops") || !strings.Contains(gotChunksQ, "data_scopes=docs%2Cwiki") {
		t.Fatalf("expected BFF to inject tenant_id and data_scopes, got %q", gotChunksQ)
	}
}

func TestPhaseB1GovernanceRoutes(t *testing.T) {
	var (
		mu          sync.Mutex
		syncCalls   int
		obsPutCalls int
	)
	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/auth/me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject_fingerprint":   "h:ops",
				"tenant_fingerprint":    "h:tenant-ops",
				"tenant_id":             "tenant-ops",
				"permissions":           []string{"ops:read", "model:read", "policy:read", "policy:write"},
				"data_scopes":           []string{"docs"},
				"policy_version":        "v1",
				"authentication_source": "github-oauth",
			})
		case r.URL.Path == "/v1/admin/reranker/probe" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"configured":true,"reachable":true,"model":"bge-reranker-v2-m3","latency_ms":12,"status_code":"200"}`))
		case r.URL.Path == "/v1/admin/control-plane/sync" && r.Method == http.MethodPost:
			mu.Lock()
			syncCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"enabled":true,"synced":true,"revision":11}`))
		case r.URL.Path == "/v1/admin/revoke-outbox/dead-letters" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"configured":true,"items":[{"record_id":"0123456789abcdef","attempt":5,"dead_lettered_at_unix_ms":1700000000000,"replayable":true}]}`))
		case r.URL.Path == "/v1/admin/revoke-outbox/dead-letters/0123456789abcdef/replay" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"replayed":true,"record_id":"0123456789abcdef"}`))
		case r.URL.Path == "/v1/admin/revoke-outbox/dead-letters/0123456789abcdef" && r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{"purged":true,"record_id":"0123456789abcdef"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/internal/v1/control-plane/observability" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"observability":{"trace_sample_ratio":1.0,"slow_query_threshold_ms":1000,"revision":1}}`))
		case r.URL.Path == "/internal/v1/control-plane/observability" && r.Method == http.MethodPut:
			mu.Lock()
			obsPutCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"observability":{"trace_sample_ratio":0.25,"slow_query_threshold_ms":500,"revision":2},"global_revision":12}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("aginix client: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	protector, err := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		t.Fatalf("protector: %v", err)
	}
	cookieVal, err := protector.Seal("tok-ops", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sessionCk := &http.Cookie{Name: cfg.Auth.CookieName, Value: cookieVal}
	csrfToken := "csrf-b1-token-123"

	doReq := func(method, path, body string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(sessionCk)
		if withCSRF {
			req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
			req.Header.Set("X-CSRF-Token", csrfToken)
			req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: csrfToken})
		}
		w := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(w, req)
		return w
	}

	if w := doReq(http.MethodPost, "/api/admin/reranker/probe", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on reranker probe, got %d", w.Code)
	}
	if w := doReq(http.MethodPost, "/api/admin/reranker/probe", "", true); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"reachable":true`) {
		t.Fatalf("expected 200 on reranker probe, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodGet, "/api/admin/observability", "", false); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"slow_query_threshold_ms":1000`) {
		t.Fatalf("expected 200 on GET observability, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPut, "/api/admin/observability", `{"trace_sample_ratio":0.25,"slow_query_threshold_ms":500,"expected_revision":1}`, true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT observability, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodGet, "/api/ops/revoke-dead-letters", "", false); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "0123456789abcdef") {
		t.Fatalf("expected 200 on GET revoke DLQ, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/ops/revoke-dead-letters/0123456789abcdef/replay", "", true); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"replayed":true`) {
		t.Fatalf("expected 200 on replay DLQ, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/api/ops/revoke-dead-letters/0123456789abcdef", "", true); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"purged":true`) {
		t.Fatalf("expected 200 on purge DLQ, got %d %s", w.Code, w.Body.String())
	}

	mu.Lock()
	gotObsPut, gotSync := obsPutCalls, syncCalls
	mu.Unlock()
	if gotObsPut != 1 || gotSync != 1 {
		t.Fatalf("expected obsPut=1 sync=1, got obsPut=%d sync=%d", gotObsPut, gotSync)
	}
}

func TestPhaseB2DynamicProviderRoutes(t *testing.T) {
	var mu sync.Mutex
	syncCalls := 0
	modelPutCalls := 0
	modelDelCalls := 0
	oidcPutCalls := 0
	oidcDelCalls := 0

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/me":
			authHeader := r.Header.Get("Authorization")
			if authHeader == "Bearer tok-apikey" {
				_, _ = w.Write([]byte(`{"subject_fingerprint":"sub_k","tenant_fingerprint":"ten_k","tenant_id":"tenant-ops","permissions":["model:read","model:write","policy:read","policy:write","ops:read"],"data_scopes":["docs"],"policy_version":"v1","authentication_source":"api_key"}`))
				return
			}
			if authHeader == "Bearer tok-ro" {
				_, _ = w.Write([]byte(`{"subject_fingerprint":"sub_ro","tenant_fingerprint":"ten_ro","tenant_id":"tenant-ops","permissions":["model:read","policy:read"],"data_scopes":["docs"],"policy_version":"v1","authentication_source":"github_oauth"}`))
				return
			}
			_, _ = w.Write([]byte(`{"subject_fingerprint":"sub_admin","tenant_fingerprint":"ten_admin","tenant_id":"tenant-ops","permissions":["model:read","model:write","policy:read","policy:write","ops:read"],"data_scopes":["docs"],"policy_version":"v1","authentication_source":"github_oauth"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/admin/control-plane/sync":
			mu.Lock()
			syncCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"synced":true,"revision":10}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/control-plane/model-providers":
			_, _ = w.Write([]byte(`{"encryption_configured":true,"items":[{"provider_id":"deepseek-dyn","display_name":"DeepSeek Dyn","endpoint":"https://api.deepseek.com/v1/chat/completions","allowed_hosts":["api.deepseek.com"],"default_model":"deepseek-chat","allowed_models":["deepseek-chat"],"timeout_secs":30,"secret_configured":true,"enabled":true,"revision":1}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/internal/v1/control-plane/model-providers/deepseek-dyn":
			mu.Lock()
			modelPutCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"provider":{"provider_id":"deepseek-dyn","display_name":"DeepSeek Dyn","endpoint":"https://api.deepseek.com/v1/chat/completions","allowed_hosts":["api.deepseek.com"],"default_model":"deepseek-chat","allowed_models":["deepseek-chat"],"timeout_secs":30,"secret_configured":true,"enabled":true,"revision":2},"global_revision":11}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/internal/v1/control-plane/model-providers/deepseek-dyn":
			mu.Lock()
			modelDelCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"deleted":true,"provider_id":"deepseek-dyn","global_revision":12}`))
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/control-plane/oidc-providers":
			_, _ = w.Write([]byte(`{"encryption_configured":true,"items":[{"provider_id":"keycloak-dyn","display_name":"Keycloak Dyn","issuer":"https://idp.example.com","client_id":"cid","secret_configured":true,"redirect_uri":"https://console.example.com/auth/oidc/keycloak-dyn/callback","allowed_hosts":["idp.example.com"],"scopes":["openid"],"groups_claim":"groups","enabled":true,"revision":1}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/internal/v1/control-plane/oidc-providers/keycloak-dyn":
			mu.Lock()
			oidcPutCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"provider":{"provider_id":"keycloak-dyn","display_name":"Keycloak Dyn","issuer":"https://idp.example.com","client_id":"cid","secret_configured":true,"redirect_uri":"https://console.example.com/auth/oidc/keycloak-dyn/callback","allowed_hosts":["idp.example.com"],"scopes":["openid"],"groups_claim":"groups","enabled":true,"revision":2},"global_revision":13}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/internal/v1/control-plane/oidc-providers/keycloak-dyn":
			mu.Lock()
			oidcDelCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"deleted":true,"provider_id":"keycloak-dyn","global_revision":14}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:            gwSrv.URL,
		AllowedHosts:       []string{gwURL.Hostname()},
		SearchAPIKey:       "search-key",
		AuditAPIKey:        "audit-key",
		ControlPlaneAPIKey: "cp-secret-key",
		Timeout:            5 * time.Second,
		MaxKBBodyBytes:     1024 * 1024,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("aginix client: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	protector, err := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		t.Fatalf("protector: %v", err)
	}
	sealCookie := func(tok string) *http.Cookie {
		val, err := protector.Seal(tok, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatalf("seal %s: %v", tok, err)
		}
		return &http.Cookie{Name: cfg.Auth.CookieName, Value: val}
	}
	adminCk := sealCookie("tok-admin")
	apiKeyCk := sealCookie("tok-apikey")
	roCk := sealCookie("tok-ro")
	csrfToken := "csrf-b2-token-456"

	doReq := func(ck *http.Cookie, method, path, body string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(ck)
		if withCSRF {
			req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
			req.Header.Set("X-CSRF-Token", csrfToken)
			req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: csrfToken})
		}
		w := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(w, req)
		return w
	}

	// 1. CSRF missing on writes -> 403.
	if w := doReq(adminCk, http.MethodPut, "/api/admin/model-providers/deepseek-dyn", `{}`, false); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on PUT model-provider, got %d", w.Code)
	}
	if w := doReq(adminCk, http.MethodDelete, "/api/admin/oidc-providers/keycloak-dyn", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on DELETE oidc-provider, got %d", w.Code)
	}

	// 2. api_key authentication must be rejected on all dynamic provider writes -> 403.
	if w := doReq(apiKeyCk, http.MethodPut, "/api/admin/model-providers/deepseek-dyn", `{}`, true); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for api_key PUT model-provider, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(apiKeyCk, http.MethodPut, "/api/admin/oidc-providers/keycloak-dyn", `{}`, true); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for api_key PUT oidc-provider, got %d %s", w.Code, w.Body.String())
	}

	// 3. Read-only user can GET but cannot PUT/DELETE -> 403.
	if w := doReq(roCk, http.MethodGet, "/api/admin/model-providers", "", false); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "ciphertext") {
		t.Fatalf("expected 200 without ciphertext on GET model-providers, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(roCk, http.MethodGet, "/api/admin/oidc-providers", "", false); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "ciphertext") {
		t.Fatalf("expected 200 without ciphertext on GET oidc-providers, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(roCk, http.MethodPut, "/api/admin/model-providers/deepseek-dyn", `{}`, true); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for ro PUT model-provider, got %d", w.Code)
	}
	if w := doReq(roCk, http.MethodPut, "/api/admin/oidc-providers/keycloak-dyn", `{}`, true); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for ro PUT oidc-provider, got %d", w.Code)
	}

	// 4. Reserved "github" OIDC provider_id rejected with 400.
	if w := doReq(adminCk, http.MethodPut, "/api/admin/oidc-providers/github", `{}`, true); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for github oidc provider_id, got %d", w.Code)
	}

	// 5. Full CRUD for admin session triggers control-plane sync on all 4 writes.
	if w := doReq(adminCk, http.MethodPut, "/api/admin/model-providers/deepseek-dyn", `{"display_name":"DeepSeek Dyn"}`, true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT model-provider, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(adminCk, http.MethodDelete, "/api/admin/model-providers/deepseek-dyn", "", true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE model-provider, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(adminCk, http.MethodPut, "/api/admin/oidc-providers/keycloak-dyn", `{"display_name":"Keycloak Dyn"}`, true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT oidc-provider, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(adminCk, http.MethodDelete, "/api/admin/oidc-providers/keycloak-dyn", "", true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE oidc-provider, got %d %s", w.Code, w.Body.String())
	}

	mu.Lock()
	gotModelPut, gotModelDel, gotOidcPut, gotOidcDel, gotSync := modelPutCalls, modelDelCalls, oidcPutCalls, oidcDelCalls, syncCalls
	mu.Unlock()
	if gotModelPut != 1 || gotModelDel != 1 || gotOidcPut != 1 || gotOidcDel != 1 || gotSync != 4 {
		t.Fatalf("expected modelPut=1 modelDel=1 oidcPut=1 oidcDel=1 sync=4, got %d/%d/%d/%d/%d", gotModelPut, gotModelDel, gotOidcPut, gotOidcDel, gotSync)
	}
}
