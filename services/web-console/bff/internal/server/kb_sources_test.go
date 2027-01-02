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

func TestKBSourcesProxyContracts(t *testing.T) {
	var (
		mu         sync.Mutex
		lastMethod string
		lastPath   string
		lastAuth   string
		lastBody   string
	)
	ingestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastMethod = r.Method
		lastPath = r.URL.Path
		lastAuth = r.Header.Get("Authorization")
		lastBody = string(raw)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ingestSrv.Close()

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/me" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenant_id":"tenant-alpha","subject":"alice","permissions":["documents:read","documents:write"],"data_scopes":["docs"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer aginixSrv.Close()

	agURL, _ := url.Parse(aginixSrv.URL)
	iaURL, _ := url.Parse(ingestSrv.URL)
	cfg := testBFFConfig(aginixSrv.URL, "production", false)
	cfg.Upstream.Aginix.AllowedHosts = []string{agURL.Hostname()}

	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	ingestClient, err := proxy.NewHTTPIngestAgentClient(config.IngestAgentUpstreamConfig{
		BaseURL:      ingestSrv.URL,
		AllowedHosts: []string{iaURL.Hostname()},
		APIKey:       "ingest-internal-key",
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPIngestAgentClient: %v", err)
	}
	ctrl, err := server.NewRouterController(cfg, aginixClient, nil, nil, server.WithIngestAgent(ingestClient))
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	sealed, _ := protector.Seal("sess-src", time.Now().Add(time.Hour))
	sessCk := &http.Cookie{Name: cfg.Auth.CookieName, Value: sealed}
	csrfCk := &http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-src"}
	attach := func(req *http.Request, write bool) {
		req.AddCookie(sessCk)
		req.AddCookie(csrfCk)
		if write {
			req.Header.Set("Origin", "https://search.example.com")
			req.Header.Set("X-CSRF-Token", csrfCk.Value)
		}
	}

	// Disallowed data_scope blocked with 403.
	reqForbid := httptest.NewRequest(http.MethodPost, "/api/kb/sources", strings.NewReader(`{"data_scope":"finance","space_id":"sp_1","kind":"web_url","name":"Fin"}`))
	attach(reqForbid, true)
	wForbid := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wForbid, reqForbid)
	if wForbid.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", wForbid.Code)
	}

	// Valid source create binds session tenant_id and forwards Bearer key.
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/kb/sources", strings.NewReader(`{"tenant_id":"spoof","data_scope":"docs","space_id":"sp_1","kind":"web_url","name":"Docs"}`))
	attach(reqCreate, true)
	wCreate := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wCreate, reqCreate)
	if wCreate.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", wCreate.Code, wCreate.Body.String())
	}
	mu.Lock()
	var body map[string]any
	_ = json.Unmarshal([]byte(lastBody), &body)
	if lastMethod != http.MethodPost || lastPath != "/v1/sources" || lastAuth != "Bearer ingest-internal-key" || body["tenant_id"] != "tenant-alpha" {
		t.Fatalf("unexpected forward: %s %s %s %s", lastMethod, lastPath, lastAuth, lastBody)
	}
	mu.Unlock()
}
