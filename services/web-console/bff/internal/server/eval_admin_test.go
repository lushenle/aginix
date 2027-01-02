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

func TestPhaseCEvalCompareAndPersistenceRoutes(t *testing.T) {
	var mu sync.Mutex
	capturedDatasetTenant := ""
	capturedRunTenant := ""
	compareCalls := 0

	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/me":
			if r.Header.Get("Authorization") == "Bearer tok-no-eval" {
				_, _ = w.Write([]byte(`{"subject_fingerprint":"sub_ne","tenant_fingerprint":"ten_a","tenant_id":"tenant-a","permissions":["search:read"],"data_scopes":["docs"],"policy_version":"v1","authentication_source":"github_oauth"}`))
				return
			}
			_, _ = w.Write([]byte(`{"subject_fingerprint":"sub_ev","tenant_fingerprint":"ten_a","tenant_id":"tenant-a","permissions":["search:read","eval:run"],"data_scopes":["docs"],"policy_version":"v1","authentication_source":"github_oauth"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/eval/compare":
			mu.Lock()
			compareCalls++
			mu.Unlock()
			_, _ = w.Write([]byte(`{"request_id":"req-1","trace_id":"tr-1","status":"completed","hits":[],"synthesis_model":"deepseek/deepseek-chat"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/eval/datasets":
			if r.URL.Query().Get("tenant_id") != "tenant-a" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"items":[],"total":0,"limit":50,"offset":0}`))
		case r.Method == http.MethodPut && r.URL.Path == "/internal/v1/eval/datasets/ds-1":
			raw, _ := io.ReadAll(r.Body)
			var obj map[string]any
			_ = json.Unmarshal(raw, &obj)
			mu.Lock()
			capturedDatasetTenant, _ = obj["tenant_id"].(string)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"dataset":{"dataset_id":"ds-1","tenant_id":"tenant-a","name":"Core","cases":[],"case_count":1,"revision":1}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/internal/v1/eval/datasets/ds-1":
			_, _ = w.Write([]byte(`{"deleted":true,"dataset_id":"ds-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/eval/runs":
			_, _ = w.Write([]byte(`{"items":[],"total":0,"limit":50,"offset":0}`))
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/eval/runs/run-1":
			_, _ = w.Write([]byte(`{"run":{"run_id":"run-1","tenant_id":"tenant-a","label":"base","status":"completed"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/v1/eval/runs":
			raw, _ := io.ReadAll(r.Body)
			var obj map[string]any
			_ = json.Unmarshal(raw, &obj)
			mu.Lock()
			capturedRunTenant, _ = obj["tenant_id"].(string)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"run":{"run_id":"run-1","tenant_id":"tenant-a","label":"base","status":"completed"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/internal/v1/eval/runs/run-1":
			_, _ = w.Write([]byte(`{"deleted":true,"run_id":"run-1"}`))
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
	seal := func(tok string) *http.Cookie {
		v, _ := protector.Seal(tok, time.Now().Add(time.Hour))
		return &http.Cookie{Name: cfg.Auth.CookieName, Value: v}
	}
	evalCk := seal("tok-eval")
	noEvalCk := seal("tok-no-eval")
	csrf := "csrf-phase-c-789"

	doReq := func(ck *http.Cookie, method, path, body string, withCSRF bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.AddCookie(ck)
		if withCSRF {
			req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
			req.Header.Set("X-CSRF-Token", csrf)
			req.AddCookie(&http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: csrf})
		}
		w := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(w, req)
		return w
	}

	// 1. User without eval:run -> 403 on compare & datasets.
	if w := doReq(noEvalCk, http.MethodPost, "/api/eval/compare", `{"query":"q"}`, true); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without eval:run on compare, got %d", w.Code)
	}
	if w := doReq(noEvalCk, http.MethodGet, "/api/eval/datasets", "", false); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without eval:run on datasets, got %d", w.Code)
	}

	// 2. Missing CSRF on writes -> 403.
	if w := doReq(evalCk, http.MethodPost, "/api/eval/compare", `{"query":"q"}`, false); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on compare, got %d", w.Code)
	}

	// 3. Compare succeeds with eval:run + search:read + CSRF.
	if w := doReq(evalCk, http.MethodPost, "/api/eval/compare", `{"query":"q","overrides":{"chat_provider_id":"deepseek"}}`, true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on compare, got %d %s", w.Code, w.Body.String())
	}

	// 4. Spoofed tenant_id in query/body is forcibly overwritten with session tenant-a.
	if w := doReq(evalCk, http.MethodGet, "/api/eval/datasets?tenant_id=tenant-evil", "", false); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on list datasets, got %d", w.Code)
	}
	if w := doReq(evalCk, http.MethodPut, "/api/eval/datasets/ds-1", `{"tenant_id":"tenant-evil","name":"Core","cases":[]}`, true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on upsert dataset, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(evalCk, http.MethodPost, "/api/eval/runs", `{"tenant_id":"tenant-evil","label":"base","case_outcomes":[]}`, true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on create run, got %d %s", w.Code, w.Body.String())
	}
	if w := doReq(evalCk, http.MethodGet, "/api/eval/runs", "", false); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on list runs, got %d", w.Code)
	}
	if w := doReq(evalCk, http.MethodGet, "/api/eval/runs/run-1", "", false); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on get run, got %d", w.Code)
	}
	if w := doReq(evalCk, http.MethodDelete, "/api/eval/runs/run-1", "", true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete run, got %d", w.Code)
	}
	if w := doReq(evalCk, http.MethodDelete, "/api/eval/datasets/ds-1", "", true); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete dataset, got %d", w.Code)
	}

	mu.Lock()
	gotDsTenant, gotRunTenant, gotCompare := capturedDatasetTenant, capturedRunTenant, compareCalls
	mu.Unlock()
	if gotDsTenant != "tenant-a" || gotRunTenant != "tenant-a" || gotCompare != 1 {
		t.Fatalf("expected tenant-a/tenant-a/1, got %q/%q/%d", gotDsTenant, gotRunTenant, gotCompare)
	}
}
