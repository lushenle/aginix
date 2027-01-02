package server_test

import (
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

func TestKBSpacesFoldersAndLocationProxyContracts(t *testing.T) {
	var (
		mu          sync.Mutex
		lastMethod  string
		lastPath    string
		lastQuery   string
		lastBody    string
		lastAuthHdr string
	)
	gatewaySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastMethod = r.Method
		lastPath = r.URL.Path
		lastQuery = r.URL.RawQuery
		lastBody = string(raw)
		lastAuthHdr = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer gatewaySrv.Close()

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/me" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"tenant-alpha","subject":"alice","permissions":["documents:read","documents:write","search:read"],"data_scopes":["docs","ops"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer aginixSrv.Close()

	gwURL, _ := url.Parse(gatewaySrv.URL)
	agURL, _ := url.Parse(aginixSrv.URL)

	cfg := testBFFConfig(aginixSrv.URL, "production", false)
	cfg.Upstream.Aginix.AllowedHosts = []string{agURL.Hostname()}
	gwCfg := config.SearchGatewayUpstreamConfig{
		BaseURL:        gatewaySrv.URL,
		AllowedHosts:   []string{gwURL.Hostname()},
		SearchAPIKey:   "gw-search-key",
		Timeout:        5 * time.Second,
		MaxKBBodyBytes: 4 * 1024 * 1024,
	}
	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(gwCfg, gatewaySrv.Client().Transport)
	ctrl, err := server.NewRouterController(cfg, aginixClient, nil, nil, server.WithGateway(gwClient))
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	sealed, _ := protector.Seal("sess-spaces", time.Now().Add(time.Hour))
	sessCk := &http.Cookie{Name: cfg.Auth.CookieName, Value: sealed}
	csrfCk := &http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-spaces"}
	attachAuth := func(req *http.Request, write bool) {
		req.AddCookie(sessCk)
		req.AddCookie(csrfCk)
		if write {
			req.Header.Set("Origin", "https://search.example.com")
			req.Header.Set("X-CSRF-Token", csrfCk.Value)
		}
	}

	// 1. Create space enforces allowed data_scopes and overrides spoofed tenant_id.
	reqForbidden := httptest.NewRequest(http.MethodPost, "/api/kb/spaces", strings.NewReader(`{"tenant_id":"evil","data_scope":"finance","name":"Secrets"}`))
	attachAuth(reqForbidden, true)
	wForbidden := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wForbidden, reqForbidden)
	if wForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed data_scope, got %d", wForbidden.Code)
	}

	reqCreate := httptest.NewRequest(http.MethodPost, "/api/kb/spaces", strings.NewReader(`{"tenant_id":"evil","data_scope":"docs","name":"Backend"}`))
	attachAuth(reqCreate, true)
	wCreate := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wCreate, reqCreate)
	if wCreate.Code != http.StatusOK {
		t.Fatalf("expected 200 create space, got %d: %s", wCreate.Code, wCreate.Body.String())
	}
	mu.Lock()
	var forwarded map[string]any
	_ = json.Unmarshal([]byte(lastBody), &forwarded)
	if lastMethod != http.MethodPost || lastPath != "/v1/spaces" || lastAuthHdr != "Bearer gw-search-key" || forwarded["tenant_id"] != "tenant-alpha" {
		t.Fatalf("unexpected forwarded create space: method=%s path=%s body=%s", lastMethod, lastPath, lastBody)
	}
	mu.Unlock()

	// 2. List documents forwards space_id, folder_id, include_subfolders, source_id.
	reqList := httptest.NewRequest(http.MethodGet, "/api/kb/documents?space_id=sp_1&folder_id=fld_1&include_subfolders=true&source_id=src_1", nil)
	attachAuth(reqList, false)
	wList := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 list docs, got %d", wList.Code)
	}
	mu.Lock()
	parsedQ, _ := url.ParseQuery(lastQuery)
	if parsedQ.Get("space_id") != "sp_1" || parsedQ.Get("folder_id") != "fld_1" || parsedQ.Get("include_subfolders") != "true" || parsedQ.Get("source_id") != "src_1" {
		t.Fatalf("unexpected forwarded list query: %s", lastQuery)
	}
	mu.Unlock()

	// 3. Move document location forwards PATCH /v1/documents/:id/location.
	reqMove := httptest.NewRequest(http.MethodPatch, "/api/kb/documents/doc-1/location", strings.NewReader(`{"space_id":"sp_2","folder_id":"fld_9"}`))
	attachAuth(reqMove, true)
	wMove := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wMove, reqMove)
	if wMove.Code != http.StatusOK {
		t.Fatalf("expected 200 move location, got %d: %s", wMove.Code, wMove.Body.String())
	}
	mu.Lock()
	if lastMethod != http.MethodPatch || lastPath != "/v1/documents/doc-1/location" {
		t.Fatalf("unexpected move forward: %s %s", lastMethod, lastPath)
	}
	mu.Unlock()

	// 4. POST /api/kb/documents preserves space_id, folder_id, source_id, external_id, and source_url.
	reqUpsert := httptest.NewRequest(
		http.MethodPost,
		"/api/kb/documents",
		strings.NewReader(`{"documents":[{"id":"doc-9","data_scope":"docs","space_id":"sp_2","folder_id":"fld_9","source_id":"src_gh","external_id":"README.md","source_url":"https://github.com/lushenle/aginix/blob/master/README.md","title":"T","content":"C"}]}`),
	)
	attachAuth(reqUpsert, true)
	wUpsert := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wUpsert, reqUpsert)
	if wUpsert.Code != http.StatusOK {
		t.Fatalf("expected 200 upsert, got %d: %s", wUpsert.Code, wUpsert.Body.String())
	}
	mu.Lock()
	if !strings.Contains(lastBody, `"space_id":"sp_2"`) ||
		!strings.Contains(lastBody, `"folder_id":"fld_9"`) ||
		!strings.Contains(lastBody, `"source_url":"https://github.com/lushenle/aginix/blob/master/README.md"`) {
		t.Fatalf("expected space/folder/source_url preserved in forwarded upsert body, got: %s", lastBody)
	}
	mu.Unlock()
}
