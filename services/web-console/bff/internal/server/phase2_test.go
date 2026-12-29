package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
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

func TestPhase2KBAuditAndQuotaBoundaries(t *testing.T) {
	var (
		mu                sync.Mutex
		gatewayReady      = true
		auditInsertStatus = http.StatusOK
		upsertStatus      = http.StatusOK
		lastAuditQuery    string
		lastListQuery     string
		lastStatsQuery    string
		lastDeleteQuery   string
		recordedAudits    []proxy.AuditEventPayload
		upsertedBodies    []string
	)

	activeIdentity := proxy.IdentityProjection{
		SubjectFingerprint:   "h:subj-admin",
		TenantFingerprint:    "h:tenant-alpha",
		TenantID:             "tenant-alpha",
		Permissions:          []string{"search:read", "documents:read", "documents:write", "documents:delete", "audit:read", "quota:read"},
		DataScopes:           []string{"docs", "wiki"},
		PolicyVersion:        "policy-v1",
		AuthenticationSource: "github-oauth",
	}

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/me":
			mu.Lock()
			id := activeIdentity
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(id)
		case "/v1/admin/quota":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"tenant-alpha","window_secs":60,"window_remaining_secs":41,"max_requests":600,"current_requests":120,"max_active":32,"active_leases":2}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gatewaySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ready := gatewayReady
		insStatus := auditInsertStatus
		upStatus := upsertStatus
		mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			if !ready {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/documents":
			if r.Header.Get("Authorization") != "Bearer gw-search-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			lastListQuery = r.URL.RawQuery
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[{"id":"doc-1","tenant_id":"` + r.URL.Query().Get("tenant_id") + `","data_scope":"docs","title":"Doc 1","content_preview":"Body","sensitivity":"internal","metadata":{},"index_version":"pgvector-v1","has_embedding":true,"embedding_dims":1536}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/documents":
			var raw map[string]any
			_ = json.NewDecoder(r.Body).Decode(&raw)
			b, _ := json.Marshal(raw)
			mu.Lock()
			upsertedBodies = append(upsertedBodies, string(b))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(upStatus)
			if upStatus == http.StatusConflict {
				_, _ = w.Write([]byte(`{"error":"document_id_conflict"}`))
			} else {
				_, _ = w.Write([]byte(`{"status":"upserted","count":1,"ids":["doc-1"]}`))
			}
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/documents/"):
			mu.Lock()
			lastDeleteQuery = r.URL.RawQuery
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"deleted","id":"doc-1","tenant_id":"` + r.URL.Query().Get("tenant_id") + `"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/document-stats":
			mu.Lock()
			lastStatsQuery = r.URL.RawQuery
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"` + r.URL.Query().Get("tenant_id") + `","total_documents":5,"embedded_documents":4,"by_data_scope":[],"by_sensitivity":{"internal":5}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/audit/events":
			if r.Header.Get("Authorization") != "Bearer gw-audit-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			lastAuditQuery = r.URL.RawQuery
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/audit":
			if r.Header.Get("Authorization") != "Bearer gw-audit-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var ev proxy.AuditEventPayload
			_ = json.NewDecoder(r.Body).Decode(&ev)
			mu.Lock()
			recordedAudits = append(recordedAudits, ev)
			mu.Unlock()
			w.WriteHeader(insStatus)
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gatewaySrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "production", false)
	gwURL, _ := url.Parse(gatewaySrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:        gatewaySrv.URL,
		AllowedHosts:   []string{gwURL.Hostname()},
		SearchAPIKey:   "gw-search-key",
		AuditAPIKey:    "gw-audit-key",
		Timeout:        5 * time.Second,
		MaxKBBodyBytes: 4 * 1024 * 1024,
	}
	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gatewaySrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterControllerWithGateway: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	sealed, _ := protector.Seal("admin-sess-tok", time.Now().Add(time.Hour))
	sessCk := &http.Cookie{Name: cfg.Auth.CookieName, Value: sealed}
	csrfCk := &http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-phase2"}

	attachAuth := func(req *http.Request, write bool) {
		req.AddCookie(sessCk)
		req.AddCookie(csrfCk)
		if write {
			req.Header.Set("Origin", "https://search.example.com")
			req.Header.Set("X-CSRF-Token", csrfCk.Value)
		}
	}

	// 1. Cross-tenant spoofing in POST /api/kb/documents is rejected with 403.
	wSpoof := httptest.NewRecorder()
	reqSpoof := httptest.NewRequest(http.MethodPost, "/api/kb/documents", strings.NewReader(`{"id":"d1","tenant_id":"tenant-beta","data_scope":"docs","title":"T","content":"C"}`))
	attachAuth(reqSpoof, true)
	ctrl.Engine.ServeHTTP(wSpoof, reqSpoof)
	if wSpoof.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant spoof, got %d: %s", wSpoof.Code, wSpoof.Body.String())
	}

	// 2. Disallowed data_scope is rejected with 403.
	wScope := httptest.NewRecorder()
	reqScope := httptest.NewRequest(http.MethodPost, "/api/kb/documents", strings.NewReader(`{"id":"d1","data_scope":"secret-scope","title":"T","content":"C"}`))
	attachAuth(reqScope, true)
	ctrl.Engine.ServeHTTP(wScope, reqScope)
	if wScope.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on disallowed data_scope, got %d", wScope.Code)
	}

	// 3. Pre-flight audit readiness failure blocks mutation before calling POST /v1/documents.
	mu.Lock()
	gatewayReady = false
	mu.Unlock()
	wUnready := httptest.NewRecorder()
	reqUnready := httptest.NewRequest(http.MethodPost, "/api/kb/documents", strings.NewReader(`{"id":"d1","data_scope":"docs","title":"T","content":"C"}`))
	attachAuth(reqUnready, true)
	ctrl.Engine.ServeHTTP(wUnready, reqUnready)
	if wUnready.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when pre-flight audit readyz fails, got %d", wUnready.Code)
	}
	mu.Lock()
	if len(upsertedBodies) != 0 {
		t.Fatalf("gateway upsert must not be called when pre-flight fails")
	}
	gatewayReady = true
	mu.Unlock()

	// 4. Valid upsert forces tenant_id=tenant-alpha and emits mutation audit using /v1/auth/me fingerprints.
	wUp := httptest.NewRecorder()
	reqUp := httptest.NewRequest(http.MethodPost, "/api/kb/documents", strings.NewReader(`{"id":"doc-1","data_scope":"docs","title":"T","content":"C"}`))
	attachAuth(reqUp, true)
	ctrl.Engine.ServeHTTP(wUp, reqUp)
	if wUp.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid upsert, got %d: %s", wUp.Code, wUp.Body.String())
	}
	mu.Lock()
	if len(recordedAudits) != 1 || recordedAudits[0].Kind != "mutation" || *recordedAudits[0].TenantFingerprint != "h:tenant-alpha" {
		t.Fatalf("unexpected mutation audit: %+v", recordedAudits)
	}
	// 5. Post-commit audit failure surfaces explicit audit_warning=true instead of faking rollback.
	auditInsertStatus = http.StatusServiceUnavailable
	mu.Unlock()
	wWarn := httptest.NewRecorder()
	reqWarn := httptest.NewRequest(http.MethodDelete, "/api/kb/documents/doc-1", nil)
	attachAuth(reqWarn, true)
	ctrl.Engine.ServeHTTP(wWarn, reqWarn)
	if wWarn.Code != http.StatusOK || !strings.Contains(wWarn.Body.String(), `"audit_warning":true`) {
		t.Fatalf("expected 200 with audit_warning=true on post-commit audit failure, got %d: %s", wWarn.Code, wWarn.Body.String())
	}

	// 6. 409 document_id_conflict emits denial audit event.
	mu.Lock()
	auditInsertStatus = http.StatusOK
	upsertStatus = http.StatusConflict
	mu.Unlock()
	wConf := httptest.NewRecorder()
	reqConf := httptest.NewRequest(http.MethodPost, "/api/kb/documents", strings.NewReader(`{"id":"doc-conflict","data_scope":"docs","title":"T","content":"C"}`))
	attachAuth(reqConf, true)
	ctrl.Engine.ServeHTTP(wConf, reqConf)
	if wConf.Code != http.StatusConflict {
		t.Fatalf("expected 409 on conflict, got %d", wConf.Code)
	}
	mu.Lock()
	last := recordedAudits[len(recordedAudits)-1]
	if last.Kind != "denial" || last.Reason != "document_id_conflict" {
		t.Fatalf("expected denial audit on 409, got %+v", last)
	}
	mu.Unlock()

	// 7. Tenant admin without ops:read cannot override tenant_fingerprint on /api/audit/events.
	wAudit := httptest.NewRecorder()
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/audit/events?tenant_fingerprint=h:evil-other-tenant&kind=mutation&limit=10&offset=20", nil)
	attachAuth(reqAudit, false)
	ctrl.Engine.ServeHTTP(wAudit, reqAudit)
	if wAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 on audit events, got %d", wAudit.Code)
	}
	mu.Lock()
	gotAuditQ := lastAuditQuery
	mu.Unlock()
	if !strings.Contains(gotAuditQ, "tenant_fingerprint=h%3Atenant-alpha") || strings.Contains(gotAuditQ, "evil-other-tenant") {
		t.Fatalf("tenant admin audit query must be locked to h:tenant-alpha, got %q", gotAuditQ)
	}
	if !strings.Contains(gotAuditQ, "offset=20") || !strings.Contains(gotAuditQ, "limit=10") {
		t.Fatalf("expected BFF to forward offset and limit on audit events, got %q", gotAuditQ)
	}

	// 8. GET /api/quota/status proxies tenant quota snapshot cleanly.
	wQuota := httptest.NewRecorder()
	reqQuota := httptest.NewRequest(http.MethodGet, "/api/quota/status", nil)
	attachAuth(reqQuota, false)
	ctrl.Engine.ServeHTTP(wQuota, reqQuota)
	if wQuota.Code != http.StatusOK || !strings.Contains(wQuota.Body.String(), `"current_requests":120`) {
		t.Fatalf("unexpected quota response: %d %s", wQuota.Code, wQuota.Body.String())
	}

	// 9. Session without documents:read/audit:read/quota:read gets 403.
	// First verify BFF always pushed authoritative data_scopes down to search-gateway on KB calls.
	wList := httptest.NewRecorder()
	reqList := httptest.NewRequest(http.MethodGet, "/api/kb/documents?limit=10&offset=20", nil)
	attachAuth(reqList, false)
	ctrl.Engine.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/kb/documents, got %d %s", wList.Code, wList.Body.String())
	}
	wStats := httptest.NewRecorder()
	reqStats := httptest.NewRequest(http.MethodGet, "/api/kb/stats", nil)
	attachAuth(reqStats, false)
	ctrl.Engine.ServeHTTP(wStats, reqStats)
	if wStats.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/kb/stats, got %d %s", wStats.Code, wStats.Body.String())
	}
	mu.Lock()
	gotListQ := lastListQuery
	gotStatsQ := lastStatsQuery
	gotDelQ := lastDeleteQuery
	gotUpserts := append([]string(nil), upsertedBodies...)
	mu.Unlock()
	if !strings.Contains(gotListQ, "data_scopes=docs%2Cwiki") {
		t.Fatalf("expected BFF to push data_scopes on list, got %q", gotListQ)
	}
	if !strings.Contains(gotListQ, "offset=20") {
		t.Fatalf("expected BFF to forward offset on list, got %q", gotListQ)
	}
	if !strings.Contains(gotStatsQ, "data_scopes=docs%2Cwiki") {
		t.Fatalf("expected BFF to push data_scopes on stats, got %q", gotStatsQ)
	}
	if !strings.Contains(gotDelQ, "data_scopes=docs%2Cwiki") {
		t.Fatalf("expected BFF to push data_scopes on delete, got %q", gotDelQ)
	}
	if len(gotUpserts) == 0 || !strings.Contains(gotUpserts[0], `"allowed_data_scopes":["docs","wiki"]`) {
		t.Fatalf("expected BFF to push allowed_data_scopes on upsert, got %v", gotUpserts)
	}

	// Session with empty DataScopes fails closed with 403 on KB endpoints.
	mu.Lock()
	activeIdentity.DataScopes = nil
	mu.Unlock()
	for _, path := range []string{"/api/kb/documents", "/api/kb/stats"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		attachAuth(req, false)
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s with empty data_scopes: expected 403, got %d", path, w.Code)
		}
	}

	mu.Lock()
	activeIdentity.DataScopes = []string{"docs", "wiki"}
	activeIdentity.Permissions = []string{"search:read"}
	mu.Unlock()
	for _, path := range []string{"/api/kb/documents", "/api/kb/stats", "/api/audit/events", "/api/quota/status"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		attachAuth(req, false)
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s without permission: expected 403, got %d", path, w.Code)
		}
	}
}

func buildTestUploadRequest(t *testing.T, path, filename string, fileBytes []byte, fields map[string]string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if filename != "" {
		fw, err := w.CreateFormFile("file", filename)
		if err != nil {
			t.Fatalf("CreateFormFile: %v", err)
		}
		if _, err := fw.Write(fileBytes); err != nil {
			t.Fatalf("Write file: %v", err)
		}
	}
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			t.Fatalf("WriteField %s: %v", k, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

func TestKBUploadSecurityAuditAndErrorPassthrough(t *testing.T) {
	var (
		mu                sync.Mutex
		auditInsertStatus = http.StatusOK
		uploadStatus      = http.StatusOK
		uploadRespBody    = `{"document_id":"doc-up-1","chunk_count":4,"skipped":false,"content_hash":"abc123"}`
		uploadCalls       int
		lastTenantID      string
		lastDataScope     string
		lastAllowedScopes string
		lastQueryScopes   string
		recordedAudits    []proxy.AuditEventPayload
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/me" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-up",
				TenantFingerprint:    "h:ten-up",
				TenantID:             "tenant-alpha",
				Permissions:          []string{"documents:read", "documents:write"},
				DataScopes:           []string{"docs", "wiki"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "oidc:okta",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		insStatus := auditInsertStatus
		upStatus := uploadStatus
		upBody := uploadRespBody
		mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/audit":
			var ev proxy.AuditEventPayload
			_ = json.NewDecoder(r.Body).Decode(&ev)
			mu.Lock()
			recordedAudits = append(recordedAudits, ev)
			mu.Unlock()
			w.WriteHeader(insStatus)
			_, _ = w.Write([]byte(`{"status":"recorded"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/documents/upload":
			if r.Header.Get("Authorization") != "Bearer gw-search-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mr, err := r.MultipartReader()
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var tid, ds, allowed string
			for {
				part, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				b, _ := io.ReadAll(part)
				_ = part.Close()
				switch part.FormName() {
				case "tenant_id":
					tid = string(b)
				case "data_scope":
					ds = string(b)
				case "allowed_data_scopes":
					allowed = string(b)
				}
			}
			mu.Lock()
			uploadCalls++
			lastTenantID = tid
			lastDataScope = ds
			lastAllowedScopes = allowed
			lastQueryScopes = r.URL.Query().Get("data_scopes")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(upStatus)
			_, _ = w.Write([]byte(upBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "local", false)
	gwURL, _ := url.Parse(gwSrv.URL)
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:          gwSrv.URL,
		AllowedHosts:     []string{gwURL.Hostname()},
		SearchAPIKey:     "gw-search-key",
		AuditAPIKey:      "gw-audit-key",
		Timeout:          5 * time.Second,
		MaxKBBodyBytes:   1024 * 1024,
		MaxKBUploadBytes: 4096,
	}
	cfg.Upstream.SearchGateway = &gwCfg
	aginixClient, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterControllerWithGateway: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	sealed, _ := protector.Seal("sess-upload", time.Now().Add(time.Hour))
	attachAuth := func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: sealed})
		req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-up"})
		req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
		req.Header.Set("X-CSRF-Token", "csrf-up")
	}

	// 1. Cross-tenant spoofing rejected with 403 before reaching gateway.
	reqSpoof := buildTestUploadRequest(t, "/api/kb/upload", "doc.md", []byte("# Hello"), map[string]string{
		"tenant_id":  "tenant-evil",
		"data_scope": "docs",
	})
	attachAuth(reqSpoof)
	wSpoof := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wSpoof, reqSpoof)
	if wSpoof.Code != http.StatusForbidden || uploadCalls != 0 {
		t.Fatalf("expected 403 on tenant spoof without gateway call, got %d calls=%d", wSpoof.Code, uploadCalls)
	}

	// 2. Out-of-scope data_scope rejected with 403.
	reqScope := buildTestUploadRequest(t, "/api/v1/kb/upload", "doc.md", []byte("# Hello"), map[string]string{
		"data_scope": "secret-scope",
	})
	attachAuth(reqScope)
	wScope := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wScope, reqScope)
	if wScope.Code != http.StatusForbidden || uploadCalls != 0 {
		t.Fatalf("expected 403 on out-of-scope upload, got %d calls=%d", wScope.Code, uploadCalls)
	}

	// 3. Oversized upload rejected with 413 file_too_large.
	reqBig := buildTestUploadRequest(t, "/api/kb/upload", "big.txt", bytes.Repeat([]byte("a"), 5000), map[string]string{
		"data_scope": "docs",
	})
	attachAuth(reqBig)
	wBig := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wBig, reqBig)
	if wBig.Code != http.StatusRequestEntityTooLarge || !strings.Contains(wBig.Body.String(), "file_too_large") {
		t.Fatalf("expected 413 file_too_large, got %d %s", wBig.Code, wBig.Body.String())
	}

	// 4. Pre-write audit failure fails closed with 503 without calling gateway upload.
	mu.Lock()
	auditInsertStatus = http.StatusServiceUnavailable
	mu.Unlock()
	reqAuditFail := buildTestUploadRequest(t, "/api/kb/upload", "doc.md", []byte("# Hello"), map[string]string{
		"data_scope": "docs",
	})
	attachAuth(reqAuditFail)
	wAuditFail := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wAuditFail, reqAuditFail)
	if wAuditFail.Code != http.StatusServiceUnavailable || uploadCalls != 0 {
		t.Fatalf("expected 503 fail-closed on pre-write audit failure, got %d calls=%d", wAuditFail.Code, uploadCalls)
	}

	// 5. Upstream 422 ocr_not_supported is preserved verbatim.
	mu.Lock()
	auditInsertStatus = http.StatusOK
	uploadStatus = http.StatusUnprocessableEntity
	uploadRespBody = `{"error":"ocr_not_supported"}`
	mu.Unlock()
	reqOCR := buildTestUploadRequest(t, "/api/v1/kb/upload", "scan.pdf", []byte("%PDF-1.4\n%%EOF"), map[string]string{
		"data_scope": "docs",
	})
	attachAuth(reqOCR)
	wOCR := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wOCR, reqOCR)
	if wOCR.Code != http.StatusUnprocessableEntity || !strings.Contains(wOCR.Body.String(), "ocr_not_supported") {
		t.Fatalf("expected 422 ocr_not_supported, got %d %s", wOCR.Code, wOCR.Body.String())
	}

	// 6. Happy path injects authoritative tenant_id and allowed_data_scopes and emits pre+post audits.
	mu.Lock()
	uploadStatus = http.StatusOK
	uploadRespBody = `{"document_id":"doc-up-1","chunk_count":4,"skipped":false,"content_hash":"abc123"}`
	recordedAudits = nil
	mu.Unlock()
	reqOK := buildTestUploadRequest(t, "/api/kb/upload", "guide.md", []byte("# Guide\nHello world"), map[string]string{
		"data_scope":          "docs",
		"allowed_data_scopes": "evil-scope",
	})
	attachAuth(reqOK)
	wOK := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wOK, reqOK)
	if wOK.Code != http.StatusOK || !strings.Contains(wOK.Body.String(), `"chunk_count":4`) {
		t.Fatalf("expected 200 upload response, got %d %s", wOK.Code, wOK.Body.String())
	}
	mu.Lock()
	tid, ds, allowed, qScopes, audits := lastTenantID, lastDataScope, lastAllowedScopes, lastQueryScopes, append([]proxy.AuditEventPayload(nil), recordedAudits...)
	mu.Unlock()
	if tid != "tenant-alpha" || ds != "docs" || allowed != "docs,wiki" || qScopes != "docs,wiki" {
		t.Fatalf("unexpected injected upload metadata: tid=%q ds=%q allowed=%q q=%q", tid, ds, allowed, qScopes)
	}
	if len(audits) < 2 || audits[0].Operation != "kb.documents.upload" {
		t.Fatalf("expected pre-write and post-write audit events, got %+v", audits)
	}
}

func TestQuotaUsageLocksTenantIDToSessionIdentity(t *testing.T) {
	var (
		mu             sync.Mutex
		lastUsageQuery string
		usageCalls     int
		activePerms    = []string{"quota:read"}
		activeTenantID = "tenant-alpha"
	)

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/me" {
			mu.Lock()
			perms := append([]string(nil), activePerms...)
			tenantID := activeTenantID
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj-u1",
				TenantFingerprint:    "h:tenant-alpha",
				TenantID:             tenantID,
				Permissions:          perms,
				DataScopes:           []string{"docs"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "github-oauth",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/usage/summary" {
			if r.Header.Get("Authorization") != "Bearer cp-usage-key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			lastUsageQuery = r.URL.RawQuery
			usageCalls++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"tenant-alpha","from":"2026-12-01","to":"2026-12-28","input_tokens":1000,"output_tokens":250,"total_tokens":1250,"cost_micros":3500,"request_count":5,"by_date":[],"by_model":[]}`))
			return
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
		ControlPlaneAPIKey: "cp-usage-key",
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
	sessionCk := mustSealTestSession(t, cfg, "quota-sess")

	// 1. Attempt to spoof tenant_id=tenant-evil on /api/v1/quota/usage -> BFF MUST force tenant_id=tenant-alpha.
	for _, path := range []string{
		"/api/v1/quota/usage?tenant_id=tenant-evil&from=2026-12-01&to=2026-12-28",
		"/api/quota/usage?tenant_id=tenant-evil&from=2026-12-01&to=2026-12-28",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(sessionCk)
		w := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d %s", path, w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: expected Cache-Control: no-store, got %q", path, w.Header().Get("Cache-Control"))
		}
		mu.Lock()
		gotQ, _ := url.ParseQuery(lastUsageQuery)
		mu.Unlock()
		if gotQ.Get("tenant_id") != "tenant-alpha" {
			t.Fatalf("%s: expected forced tenant_id=tenant-alpha, got %q", path, gotQ.Get("tenant_id"))
		}
		if gotQ.Get("from") != "2026-12-01" || gotQ.Get("to") != "2026-12-28" {
			t.Fatalf("%s: expected forwarded from/to, got %v", path, gotQ)
		}
	}

	// 2. Caller without quota:read permission gets 403 Forbidden.
	mu.Lock()
	activePerms = []string{"search:read"}
	mu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/quota/usage", nil)
	req.AddCookie(sessionCk)
	w := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without quota:read, got %d %s", w.Code, w.Body.String())
	}

	// 3. Empty or whitespace-only identity.TenantID fails closed with 403 tenant_required without calling gateway.
	mu.Lock()
	activePerms = []string{"quota:read"}
	usageCallsBefore := usageCalls
	mu.Unlock()
	for _, blankTenant := range []string{"", "   "} {
		mu.Lock()
		activeTenantID = blankTenant
		mu.Unlock()
		blankReq := httptest.NewRequest(http.MethodGet, "/api/v1/quota/usage?tenant_id=tenant-evil", nil)
		blankReq.AddCookie(sessionCk)
		blankW := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(blankW, blankReq)
		if blankW.Code != http.StatusForbidden || !strings.Contains(blankW.Body.String(), `"tenant_required"`) {
			t.Fatalf("tenant=%q: expected 403 tenant_required, got %d %s", blankTenant, blankW.Code, blankW.Body.String())
		}
	}

	// 4. HTTPGatewayClient.UsageSummary itself rejects blank tenantID so all-tenant aggregate can never be queried.
	if _, err := gwClient.UsageSummary(context.Background(), "   ", "2026-12-01", "2026-12-28", "req-blank", "0123456789abcdef0123456789abcdef"); err == nil {
		t.Fatalf("expected HTTPGatewayClient.UsageSummary to reject blank tenantID")
	}
	mu.Lock()
	if usageCalls != usageCallsBefore {
		t.Fatalf("expected gateway UsageSummary not to be called for blank tenantID, got %d extra calls", usageCalls-usageCallsBefore)
	}
	mu.Unlock()
}
