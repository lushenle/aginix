package server_test

import (
	"bytes"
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

func testBFFConfig(baseURL string, env string, devLogin bool) config.Config {
	parsed, _ := url.Parse(baseURL)
	var key [32]byte
	for i := range key {
		key[i] = byte(0x20 + i)
	}
	origin := "https://search.example.com"
	cookieSecure := true
	if env == "local" {
		origin = "http://localhost:5173"
		cookieSecure = false
	}
	return config.Config{
		Env: env,
		Server: config.ServerConfig{
			BindAddr:       "127.0.0.1:0",
			MaxBodyBytes:   256 * 1024,
			ReadTimeout:    5 * time.Second,
			WriteTimeout:   5 * time.Second,
			DrainTimeout:   5 * time.Second,
			MaxConnections: 8,
		},
		Upstream: config.UpstreamConfig{
			Aginix: config.AginixUpstreamConfig{
				BaseURL:       baseURL,
				AllowedHosts:  []string{parsed.Hostname()},
				ForwardedHost: "search.example.com",
				Timeout:       5 * time.Second,
			},
		},
		Auth: config.AuthConfig{
			CookieName:      "aginix_console_session",
			CSRFCookieName:  "aginix_console_csrf",
			CookieSecure:    cookieSecure,
			CookieAESKey:    key,
			AllowedOrigins:  []string{origin},
			DevSessionLogin: devLogin,
		},
	}
}

func findCookie(resp *http.Response, name string) *http.Cookie {
	for _, ck := range resp.Cookies() {
		if ck.Name == name {
			return ck
		}
	}
	return nil
}

func mustSealTestSession(t *testing.T, cfg config.Config, token string) *http.Cookie {
	t.Helper()
	protector, err := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	if err != nil {
		t.Fatalf("NewSessionCookieProtector: %v", err)
	}
	sealed, err := protector.Seal(token, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return &http.Cookie{Name: cfg.Auth.CookieName, Value: sealed}
}

func TestOAuthSharedDomainFlowProxyHeadersAndCSRFEnforcement(t *testing.T) {
	var sawForwardedProto, sawForwardedHost, sawCallbackCookie, sawLogoutAuth, sawSearchAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/auth/github/start":
			sawForwardedProto = r.Header.Get("X-Forwarded-Proto")
			sawForwardedHost = r.Header.Get("X-Forwarded-Host")
			w.Header().Set("Set-Cookie", "aginix_oauth_binding=bind-123; HttpOnly; Secure; SameSite=Lax; Path=/auth/github/callback; Max-Age=300")
			w.Header().Set("Location", "https://github.com/login/oauth/authorize?state=st-1")
			w.WriteHeader(http.StatusFound)
		case r.Method == http.MethodGet && r.URL.Path == "/auth/github/callback":
			sawCallbackCookie = r.Header.Get("Cookie")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_token":"raw-secret-session-token-999","expires_in_secs":3600}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/me":
			if r.Header.Get("Authorization") != "Bearer raw-secret-session-token-999" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"subject_fingerprint":"h:subj","tenant_fingerprint":"h:ten","tenant_id":"tenant-1","permissions":["search:read"],"data_scopes":["docs"],"policy_version":"policy-v1","authentication_source":"github-oauth","expires_at_unix_secs":1893456000}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/search":
			sawSearchAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", r.Header.Get("X-Request-Id"))
			w.Header().Set("X-Trace-Id", r.Header.Get("X-Trace-Id"))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte(`{"request_id":"req-1","trace_id":"trace-1","hits":[],"citations":[],"grounding":"not_requested","status":"partial","stop_reason":"timeout"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/github/logout":
			sawLogoutAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	cfg := testBFFConfig(upstream.URL, "production", false)
	client, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	ctrl, err := server.NewRouterController(cfg, client, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	// 1. Open redirect attempt on /auth/github/start must fail closed with 400.
	for _, badNext := range []string{"https://evil.test", "//evil.test/x"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/github/start?next="+url.QueryEscape(badNext), nil)
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for open redirect %q, got %d", badNext, w.Code)
		}
	}

	// 2. Valid OAuth start injects single-hop trusted proxy headers and preserves binding cookie Path.
	wStart := httptest.NewRecorder()
	reqStart := httptest.NewRequest(http.MethodGet, "/auth/github/start?next=%2Fsearch", nil)
	ctrl.Engine.ServeHTTP(wStart, reqStart)
	if wStart.Code != http.StatusFound {
		t.Fatalf("expected 302 from start, got %d", wStart.Code)
	}
	if sawForwardedProto != "https" || sawForwardedHost != "search.example.com" {
		t.Fatalf("expected trusted proxy headers, got proto=%q host=%q", sawForwardedProto, sawForwardedHost)
	}
	startResp := wStart.Result()
	bindingCk := findCookie(startResp, "aginix_oauth_binding")
	nextCk := findCookie(startResp, "aginix_console_next")
	if bindingCk == nil || bindingCk.Path != "/auth/github/callback" {
		t.Fatalf("expected binding cookie preserving /auth/github/callback path, got %+v", bindingCk)
	}
	if nextCk == nil || nextCk.Value != "/search" {
		t.Fatalf("expected next cookie /search, got %+v", nextCk)
	}

	// 3. Callback forwards ONLY aginix_oauth_binding, seals session cookie (never plaintext), sets CSRF, and 302 redirects.
	wCb := httptest.NewRecorder()
	reqCb := httptest.NewRequest(http.MethodGet, "/auth/github/callback?code=c1&state=st-1", nil)
	reqCb.AddCookie(bindingCk)
	reqCb.AddCookie(nextCk)
	reqCb.AddCookie(&http.Cookie{Name: "unrelated_cookie", Value: "must-not-forward"})
	ctrl.Engine.ServeHTTP(wCb, reqCb)
	if wCb.Code != http.StatusFound || wCb.Header().Get("Location") != "/search" {
		t.Fatalf("expected 302 to /search, got %d location=%q body=%s", wCb.Code, wCb.Header().Get("Location"), wCb.Body.String())
	}
	if sawCallbackCookie != "aginix_oauth_binding=bind-123" {
		t.Fatalf("callback must forward ONLY aginix_oauth_binding, got %q", sawCallbackCookie)
	}
	cbResp := wCb.Result()
	sessionCk := findCookie(cbResp, "aginix_console_session")
	csrfCk := findCookie(cbResp, "aginix_console_csrf")
	if sessionCk == nil || !sessionCk.HttpOnly || !sessionCk.Secure {
		t.Fatalf("expected HttpOnly Secure session cookie, got %+v", sessionCk)
	}
	if strings.Contains(sessionCk.Value, "raw-secret-session-token-999") {
		t.Fatal("session cookie must be AES-GCM sealed, not plaintext")
	}
	if csrfCk == nil || csrfCk.Value == "" || csrfCk.HttpOnly {
		t.Fatalf("expected JS-readable CSRF cookie, got %+v", csrfCk)
	}

	// 4. GET /api/auth/me returns identity projection with fingerprints and security headers.
	wMe := httptest.NewRecorder()
	reqMe := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	reqMe.AddCookie(sessionCk)
	ctrl.Engine.ServeHTTP(wMe, reqMe)
	if wMe.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/me, got %d: %s", wMe.Code, wMe.Body.String())
	}
	if wMe.Header().Get("X-Frame-Options") != "DENY" || wMe.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing security headers on response")
	}
	var meResp proxy.IdentityProjection
	if err := json.Unmarshal(wMe.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode me response: %v", err)
	}
	if meResp.TenantID != "tenant-1" || meResp.TenantFingerprint != "h:ten" {
		t.Fatalf("unexpected me projection: %+v", meResp)
	}

	// 5. CSRF enforcement: POST /api/search rejected without Origin, with wrong Origin, or without X-CSRF-Token.
	for _, tc := range []struct {
		name   string
		origin string
		csrf   string
		sfs    string
	}{
		{"missing_origin", "", csrfCk.Value, "same-origin"},
		{"evil_origin", "https://evil.test", csrfCk.Value, "same-origin"},
		{"cross_site_fetch", "https://search.example.com", csrfCk.Value, "cross-site"},
		{"missing_csrf_header", "https://search.example.com", "", "same-origin"},
		{"wrong_csrf_header", "https://search.example.com", "wrong-token", "same-origin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/search", strings.NewReader(`{"query":"rust"}`))
			req.AddCookie(sessionCk)
			req.AddCookie(csrfCk)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.csrf != "" {
				req.Header.Set("X-CSRF-Token", tc.csrf)
			}
			if tc.sfs != "" {
				req.Header.Set("Sec-Fetch-Site", tc.sfs)
			}
			ctrl.Engine.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s: expected 403, got %d: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}

	// 6. Valid POST /api/search passes CSRF, injects Bearer token, and returns 206 verbatim.
	wSearch := httptest.NewRecorder()
	reqSearch := httptest.NewRequest(http.MethodPost, "/api/search", strings.NewReader(`{"query":"rust"}`))
	reqSearch.AddCookie(sessionCk)
	reqSearch.AddCookie(csrfCk)
	reqSearch.Header.Set("Origin", "https://search.example.com")
	reqSearch.Header.Set("Sec-Fetch-Site", "same-origin")
	reqSearch.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wSearch, reqSearch)
	if wSearch.Code != http.StatusPartialContent {
		t.Fatalf("expected 206 from search proxy, got %d: %s", wSearch.Code, wSearch.Body.String())
	}
	if sawSearchAuth != "Bearer raw-secret-session-token-999" {
		t.Fatalf("unexpected upstream search auth: %q", sawSearchAuth)
	}

	// 7. Production mode must return 404 for /api/auth/dev-session.
	wDev := httptest.NewRecorder()
	reqDev := httptest.NewRequest(http.MethodPost, "/api/auth/dev-session", strings.NewReader(`{"session_token":"x"}`))
	reqDev.AddCookie(csrfCk)
	reqDev.Header.Set("Origin", "https://search.example.com")
	reqDev.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wDev, reqDev)
	if wDev.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for dev-session in production, got %d", wDev.Code)
	}

	// 8. Logout calls upstream revoke and clears cookies.
	wLogout := httptest.NewRecorder()
	reqLogout := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	reqLogout.AddCookie(sessionCk)
	reqLogout.AddCookie(csrfCk)
	reqLogout.Header.Set("Origin", "https://search.example.com")
	reqLogout.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wLogout, reqLogout)
	if wLogout.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", wLogout.Code)
	}
	if sawLogoutAuth != "Bearer raw-secret-session-token-999" {
		t.Fatalf("expected upstream logout Bearer call, got %q", sawLogoutAuth)
	}
	cleared := findCookie(wLogout.Result(), "aginix_console_session")
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected cleared session cookie, got %+v", cleared)
	}

	// 9. Probes & draining transition.
	wReady := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wReady.Code != http.StatusOK {
		t.Fatalf("expected 200 on /readyz, got %d", wReady.Code)
	}
	ctrl.SetDraining(true)
	wDrain := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wDrain, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wDrain.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on draining /readyz, got %d", wDrain.Code)
	}
	wHealth := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if wHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz during drain, got %d", wHealth.Code)
	}
	wMetrics := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if wMetrics.Code != http.StatusOK || !strings.Contains(wMetrics.Body.String(), "aginix_web_console_requests_total") {
		t.Fatalf("unexpected /metrics output: %d %s", wMetrics.Code, wMetrics.Body.String())
	}
}

func TestLocalDevSessionLoginFlow(t *testing.T) {
	expUnix := time.Now().Add(2 * time.Hour).Unix()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/me" && r.Header.Get("Authorization") == "Bearer local-minted-sess" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:local-sub",
				TenantFingerprint:    "h:local-ten",
				TenantID:             "tenant-local",
				Permissions:          []string{"search:read"},
				DataScopes:           []string{"docs", "wiki"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "local-dev",
				ExpiresAtUnixSecs:    &expUnix,
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	cfg := testBFFConfig(upstream.URL, "local", true)
	client, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	ctrl, err := server.NewRouterController(cfg, client, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	// Fetch /api/auth/config to bootstrap CSRF cookie.
	wCfg := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wCfg, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	if wCfg.Code != http.StatusOK || !strings.Contains(wCfg.Body.String(), `"dev_session_login_enabled":true`) {
		t.Fatalf("unexpected auth config: %d %s", wCfg.Code, wCfg.Body.String())
	}
	csrfCk := findCookie(wCfg.Result(), "aginix_console_csrf")
	if csrfCk == nil {
		t.Fatal("expected CSRF cookie minted by /api/auth/config")
	}

	// Exchange local minted session for HttpOnly sealed cookie.
	wLogin := httptest.NewRecorder()
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/auth/dev-session", strings.NewReader(`{"session_token":"local-minted-sess"}`))
	reqLogin.AddCookie(csrfCk)
	reqLogin.Header.Set("Origin", "http://localhost:5173")
	reqLogin.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wLogin, reqLogin)
	if wLogin.Code != http.StatusOK {
		body, _ := io.ReadAll(wLogin.Body)
		t.Fatalf("expected 200 on local dev-session login, got %d: %s", wLogin.Code, string(body))
	}
	if ck := findCookie(wLogin.Result(), "aginix_console_session"); ck == nil || !ck.HttpOnly {
		t.Fatalf("expected HttpOnly session cookie, got %+v", ck)
	}
}

func TestSearchUpstream403DistinguishesExpiredSessionFromForbidden(t *testing.T) {
	authMeStatus := http.StatusUnauthorized
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/search":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"permission_denied"}`))
		case "/v1/auth/me":
			w.WriteHeader(authMeStatus)
			if authMeStatus == http.StatusOK {
				_, _ = w.Write([]byte(`{"subject_fingerprint":"h:s","tenant_fingerprint":"h:t","tenant_id":"t1","permissions":[],"data_scopes":["docs"],"policy_version":"v1","authentication_source":"github-oauth"}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	cfg := testBFFConfig(upstream.URL, "production", false)
	client, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	ctrl, err := server.NewRouterController(cfg, client, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	// Seed CSRF cookie + sealed session cookie.
	wCfg := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wCfg, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	csrfCk := findCookie(wCfg.Result(), cfg.Auth.CSRFCookieName)

	// Seal a session directly via OAuth callback or protector.
	wStart := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wStart, httptest.NewRequest(http.MethodGet, "/api/auth/me", nil))
	// Mint a valid sealed cookie using the same config key.
	sessCk := mustSealTestSession(t, cfg, "expired-bearer-token")

	// Case 1: /v1/search returns 403 and /v1/auth/me returns 401 -> BFF clears cookie & returns 401.
	wExpired := httptest.NewRecorder()
	reqExpired := httptest.NewRequest(http.MethodPost, "/api/search", strings.NewReader(`{"query":"hello"}`))
	reqExpired.AddCookie(sessCk)
	reqExpired.AddCookie(csrfCk)
	reqExpired.Header.Set("Origin", "https://search.example.com")
	reqExpired.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wExpired, reqExpired)
	if wExpired.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired session on /api/search, got %d %s", wExpired.Code, wExpired.Body.String())
	}
	if cleared := findCookie(wExpired.Result(), cfg.Auth.CookieName); cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected session cookie to be cleared on 401, got %+v", cleared)
	}

	// Case 2: /v1/search returns 403 and /v1/auth/me returns 200 -> genuine 403 preserved, cookie NOT cleared.
	authMeStatus = http.StatusOK
	wDenied := httptest.NewRecorder()
	reqDenied := httptest.NewRequest(http.MethodPost, "/api/search", strings.NewReader(`{"query":"hello"}`))
	reqDenied.AddCookie(sessCk)
	reqDenied.AddCookie(csrfCk)
	reqDenied.Header.Set("Origin", "https://search.example.com")
	reqDenied.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wDenied, reqDenied)
	if wDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for active session missing search:read, got %d %s", wDenied.Code, wDenied.Body.String())
	}
	if cleared := findCookie(wDenied.Result(), cfg.Auth.CookieName); cleared != nil {
		t.Fatalf("expected session cookie to stay intact on genuine 403, got %+v", cleared)
	}
}

func TestMultiTenantSelectionAndSwitchFlowInBFF(t *testing.T) {
	var sawSelectToken, sawSelectTenant, sawSwitchAuth, sawSwitchTenant string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/auth/github/callback":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"status":"tenant_selection_required",
				"selection_token":"raw-secret-selection-token-xyz",
				"expires_in_secs":300,
				"tenants":[
					{"tenant_id":"tenant-a","permissions":["search:read","documents:write"],"data_scopes":["docs","wiki"]},
					{"tenant_id":"tenant-b","permissions":["ops:read"],"data_scopes":["runbooks"]}
				]
			}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/github/tenant-selection":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["selection_token"] != "raw-secret-selection-token-xyz" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"tenants":[
					{"tenant_id":"tenant-a","permissions":["search:read","documents:write"],"data_scopes":["docs","wiki"]},
					{"tenant_id":"tenant-b","permissions":["ops:read"],"data_scopes":["runbooks"]}
				]
			}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/github/select-tenant":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			sawSelectToken = body["selection_token"]
			sawSelectTenant = body["tenant_id"]
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_token":"sess-token-tenant-a","expires_in_secs":3600,"tenant_id":"tenant-a"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/github/switch-tenant":
			sawSwitchAuth = r.Header.Get("Authorization")
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			sawSwitchTenant = body["tenant_id"]
			if sawSwitchTenant == "tenant-forbidden" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_token":"sess-token-tenant-b","expires_in_secs":3600,"tenant_id":"tenant-b"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/me":
			w.Header().Set("Content-Type", "application/json")
			switch r.Header.Get("Authorization") {
			case "Bearer sess-token-tenant-a":
				_, _ = w.Write([]byte(`{"subject_fingerprint":"h:u","tenant_fingerprint":"h:ta","tenant_id":"tenant-a","permissions":["search:read","documents:write"],"data_scopes":["docs","wiki"],"available_tenants":["tenant-a","tenant-b"],"policy_version":"policy-v1","authentication_source":"github-oauth"}`))
			case "Bearer sess-token-tenant-b":
				_, _ = w.Write([]byte(`{"subject_fingerprint":"h:u","tenant_fingerprint":"h:tb","tenant_id":"tenant-b","permissions":["ops:read"],"data_scopes":["runbooks"],"available_tenants":["tenant-a","tenant-b"],"policy_version":"policy-v1","authentication_source":"github-oauth"}`))
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	cfg := testBFFConfig(upstream.URL, "production", false)
	client, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	ctrl, err := server.NewRouterController(cfg, client, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	// 1. OAuth callback with tenant_selection_required seals HttpOnly selection cookie and redirects to /select-tenant.
	wCB := httptest.NewRecorder()
	reqCB := httptest.NewRequest(http.MethodGet, "/auth/github/callback?code=c1&state=s1", nil)
	reqCB.AddCookie(&http.Cookie{Name: "aginix_oauth_binding", Value: "bind-1"})
	reqCB.AddCookie(&http.Cookie{Name: "aginix_console_next", Value: "/kb"})
	ctrl.Engine.ServeHTTP(wCB, reqCB)
	if wCB.Code != http.StatusFound || wCB.Header().Get("Location") != "/select-tenant" {
		t.Fatalf("expected 302 to /select-tenant, got %d loc=%q", wCB.Code, wCB.Header().Get("Location"))
	}
	selCk := findCookie(wCB.Result(), "aginix_console_tenant_select")
	csrfCk := findCookie(wCB.Result(), cfg.Auth.CSRFCookieName)
	if selCk == nil || !selCk.HttpOnly || strings.Contains(selCk.Value, "raw-secret-selection-token-xyz") {
		t.Fatalf("expected sealed HttpOnly selection cookie, got %+v", selCk)
	}
	if len(selCk.Value) > 512 {
		t.Fatalf("selection cookie must stay compact O(1) to avoid 4KB browser drop, got %d bytes", len(selCk.Value))
	}

	// 2. GET /api/auth/tenant-selection returns tenant list & next without leaking selection_token.
	wGetSel := httptest.NewRecorder()
	reqGetSel := httptest.NewRequest(http.MethodGet, "/api/auth/tenant-selection", nil)
	reqGetSel.AddCookie(selCk)
	ctrl.Engine.ServeHTTP(wGetSel, reqGetSel)
	if wGetSel.Code != http.StatusOK || !strings.Contains(wGetSel.Body.String(), `"tenant-a"`) || !strings.Contains(wGetSel.Body.String(), `"/kb"`) {
		t.Fatalf("unexpected GET tenant-selection: %d %s", wGetSel.Code, wGetSel.Body.String())
	}
	if strings.Contains(wGetSel.Body.String(), "raw-secret-selection-token-xyz") {
		t.Fatalf("selection_token must never leak to browser: %s", wGetSel.Body.String())
	}

	// 2b. Trailing JSON tokens on select-tenant must fail closed with 400 without consuming cookie.
	wBadJSON := httptest.NewRecorder()
	reqBadJSON := httptest.NewRequest(http.MethodPost, "/api/auth/select-tenant", strings.NewReader(`{"tenant_id":"tenant-a"}{"extra":1}`))
	reqBadJSON.AddCookie(selCk)
	reqBadJSON.AddCookie(csrfCk)
	reqBadJSON.Header.Set("Origin", "https://search.example.com")
	reqBadJSON.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wBadJSON, reqBadJSON)
	if wBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON token, got %d %s", wBadJSON.Code, wBadJSON.Body.String())
	}

	// 3. POST /api/auth/select-tenant exchanges selection token for sealed session cookie.
	wSel := httptest.NewRecorder()
	reqSel := httptest.NewRequest(http.MethodPost, "/api/auth/select-tenant", strings.NewReader(`{"tenant_id":"tenant-a"}`))
	reqSel.AddCookie(selCk)
	reqSel.AddCookie(csrfCk)
	reqSel.Header.Set("Origin", "https://search.example.com")
	reqSel.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wSel, reqSel)
	if wSel.Code != http.StatusOK || sawSelectToken != "raw-secret-selection-token-xyz" || sawSelectTenant != "tenant-a" {
		t.Fatalf("unexpected POST select-tenant: %d %s tok=%q tenant=%q", wSel.Code, wSel.Body.String(), sawSelectToken, sawSelectTenant)
	}
	sessCkA := findCookie(wSel.Result(), cfg.Auth.CookieName)
	csrfCkA := findCookie(wSel.Result(), cfg.Auth.CSRFCookieName)
	if sessCkA == nil || !sessCkA.HttpOnly || csrfCkA == nil {
		t.Fatalf("expected rotated session + csrf cookies, got sess=%+v csrf=%+v", sessCkA, csrfCkA)
	}

	// 4. POST /api/auth/switch-tenant to unauthorized tenant returns 403 and preserves active session.
	wSwForb := httptest.NewRecorder()
	reqSwForb := httptest.NewRequest(http.MethodPost, "/api/auth/switch-tenant", strings.NewReader(`{"tenant_id":"tenant-forbidden"}`))
	reqSwForb.AddCookie(sessCkA)
	reqSwForb.AddCookie(csrfCkA)
	reqSwForb.Header.Set("Origin", "https://search.example.com")
	reqSwForb.Header.Set("X-CSRF-Token", csrfCkA.Value)
	ctrl.Engine.ServeHTTP(wSwForb, reqSwForb)
	if wSwForb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized tenant switch, got %d %s", wSwForb.Code, wSwForb.Body.String())
	}
	if cleared := findCookie(wSwForb.Result(), cfg.Auth.CookieName); cleared != nil {
		t.Fatalf("active session must not be cleared on 403 tenant switch denial")
	}

	// 5. POST /api/auth/switch-tenant to tenant-b rotates session cookie and returns tenant-b identity.
	wSwOK := httptest.NewRecorder()
	reqSwOK := httptest.NewRequest(http.MethodPost, "/api/auth/switch-tenant", strings.NewReader(`{"tenant_id":"tenant-b"}`))
	reqSwOK.AddCookie(sessCkA)
	reqSwOK.AddCookie(csrfCkA)
	reqSwOK.Header.Set("Origin", "https://search.example.com")
	reqSwOK.Header.Set("X-CSRF-Token", csrfCkA.Value)
	ctrl.Engine.ServeHTTP(wSwOK, reqSwOK)
	if wSwOK.Code != http.StatusOK || sawSwitchAuth != "Bearer sess-token-tenant-a" || !strings.Contains(wSwOK.Body.String(), `"identity":`) || !strings.Contains(wSwOK.Body.String(), `"tenant_id":"tenant-b"`) {
		t.Fatalf("unexpected switch-tenant response: %d %s auth=%q", wSwOK.Code, wSwOK.Body.String(), sawSwitchAuth)
	}
	sessCkB := findCookie(wSwOK.Result(), cfg.Auth.CookieName)
	if sessCkB == nil || sessCkB.Value == sessCkA.Value {
		t.Fatalf("expected rotated session cookie after tenant switch")
	}
}

func TestAuthConfigOIDCAndMultiTenantFlow(t *testing.T) {
	var (
		sawOidcStartProvider   string
		sawOidcCallbackCookie  string
		sawOidcSelectToken     string
		sawOidcSwitchTenant    string
		sawOidcLogoutAuth      string
		providersEndpointFails bool
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/providers":
			if providersEndpointFails {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"github_enabled":false,"oidc_providers":[{"provider_id":"okta","display_name":"Okta SSO"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/auth/oidc/okta/start":
			sawOidcStartProvider = "okta"
			w.Header().Set("Set-Cookie", "aginix_oidc_binding=oidc-bind-777; HttpOnly; Secure; SameSite=Lax; Path=/auth/oidc/okta/callback; Max-Age=300")
			w.Header().Set("Location", "https://idp.example.internal/authorize?state=st-oidc-1")
			w.WriteHeader(http.StatusFound)
		case r.Method == http.MethodGet && r.URL.Path == "/auth/oidc/okta/callback":
			sawOidcCallbackCookie = r.Header.Get("Cookie")
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("multi") == "1" {
				_, _ = w.Write([]byte(`{
					"status":"tenant_selection_required",
					"selection_token":"oidc-sel-tok-123",
					"expires_in_secs":300,
					"tenants":[
						{"tenant_id":"tenant-a","permissions":["search:read"],"data_scopes":["docs"]},
						{"tenant_id":"tenant-b","permissions":["ops:read"],"data_scopes":["runbooks"]}
					]
				}`))
				return
			}
			_, _ = w.Write([]byte(`{"session_token":"oidc-sess-single","expires_in_secs":3600}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/oidc/tenant-selection":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tenants":[{"tenant_id":"tenant-a","permissions":["search:read"],"data_scopes":["docs"]},{"tenant_id":"tenant-b","permissions":["ops:read"],"data_scopes":["runbooks"]}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/oidc/select-tenant":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			sawOidcSelectToken = body["selection_token"]
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_token":"oidc-sess-tenant-a","expires_in_secs":3600,"tenant_id":"tenant-a"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/oidc/switch-tenant":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			sawOidcSwitchTenant = body["tenant_id"]
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_token":"oidc-sess-tenant-b","expires_in_secs":3600,"tenant_id":"tenant-b"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/auth/oidc/logout":
			sawOidcLogoutAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/me":
			w.Header().Set("Content-Type", "application/json")
			switch r.Header.Get("Authorization") {
			case "Bearer oidc-sess-single", "Bearer oidc-sess-tenant-a":
				_, _ = w.Write([]byte(`{"subject_fingerprint":"h:ou","tenant_fingerprint":"h:ta","tenant_id":"tenant-a","permissions":["search:read"],"data_scopes":["docs"],"available_tenants":["tenant-a","tenant-b"],"policy_version":"policy-v1","authentication_source":"oidc:okta"}`))
			case "Bearer oidc-sess-tenant-b":
				_, _ = w.Write([]byte(`{"subject_fingerprint":"h:ou","tenant_fingerprint":"h:tb","tenant_id":"tenant-b","permissions":["ops:read"],"data_scopes":["runbooks"],"available_tenants":["tenant-a","tenant-b"],"policy_version":"policy-v1","authentication_source":"oidc:okta"}`))
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	cfg := testBFFConfig(upstream.URL, "production", false)
	client, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	ctrl, err := server.NewRouterController(cfg, client, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	// 1. Both /api/auth/config and /api/v1/auth/config return upstream OIDC providers and github_enabled=false.
	for _, path := range []string{"/api/auth/config", "/api/v1/auth/config"} {
		wCfg := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(wCfg, httptest.NewRequest(http.MethodGet, path, nil))
		if wCfg.Code != http.StatusOK {
			t.Fatalf("%s expected 200, got %d %s", path, wCfg.Code, wCfg.Body.String())
		}
		var body struct {
			GitHubEnabled bool `json:"github_enabled"`
			OIDCProviders []struct {
				ProviderID  string `json:"provider_id"`
				DisplayName string `json:"display_name"`
			} `json:"oidc_providers"`
		}
		if err := json.Unmarshal(wCfg.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s invalid json: %v", path, err)
		}
		if body.GitHubEnabled || len(body.OIDCProviders) != 1 || body.OIDCProviders[0].ProviderID != "okta" || body.OIDCProviders[0].DisplayName != "Okta SSO" {
			t.Fatalf("%s unexpected providers payload: %+v", path, body)
		}
	}

	// 1b. Graceful fallback when upstream /v1/auth/providers is unavailable.
	providersEndpointFails = true
	wFallback := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wFallback, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	if wFallback.Code != http.StatusOK || !strings.Contains(wFallback.Body.String(), `"github_enabled":true`) || !strings.Contains(wFallback.Body.String(), `"oidc_providers":[]`) {
		t.Fatalf("expected graceful fallback on /api/auth/config, got %d %s", wFallback.Code, wFallback.Body.String())
	}
	providersEndpointFails = false

	// 2. Invalid OIDC provider name is rejected with 400.
	for _, badProv := range []string{"github", "GitHub", "bad.provider", strings.Repeat("a", 65)} {
		wBadProv := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(wBadProv, httptest.NewRequest(http.MethodGet, "/auth/oidc/"+badProv+"/start", nil))
		if wBadProv.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid provider %q, got %d", badProv, wBadProv.Code)
		}
	}
	// 2b. Mixed-case and leading-underscore provider IDs aligned with Rust are forwarded (upstream returns 404 when unconfigured).
	for _, validProv := range []string{"Okta-Prod", "_corp_sso"} {
		wValidProv := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(wValidProv, httptest.NewRequest(http.MethodGet, "/auth/oidc/"+validProv+"/start", nil))
		if wValidProv.Code != http.StatusNotFound {
			t.Fatalf("expected valid provider %q to pass BFF validation and reach upstream (404), got %d %s", validProv, wValidProv.Code, wValidProv.Body.String())
		}
	}

	// 3. OIDC start preserves aginix_oidc_binding cookie and redirects to IdP.
	wStart := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wStart, httptest.NewRequest(http.MethodGet, "/auth/oidc/okta/start?next=/kb", nil))
	if wStart.Code != http.StatusFound || sawOidcStartProvider != "okta" {
		t.Fatalf("expected 302 from oidc start, got %d prov=%q", wStart.Code, sawOidcStartProvider)
	}
	bindCk := findCookie(wStart.Result(), "aginix_oidc_binding")
	nextCk := findCookie(wStart.Result(), "aginix_console_next")
	if bindCk == nil || bindCk.Value != "oidc-bind-777" || bindCk.Path != "/auth/oidc/okta/callback" {
		t.Fatalf("expected aginix_oidc_binding cookie preserved, got %+v", bindCk)
	}
	if nextCk == nil || nextCk.Value != "/kb" || nextCk.Path != "/auth/oidc/okta/callback" {
		t.Fatalf("expected next cookie scoped to oidc callback, got %+v", nextCk)
	}

	// 3b. Missing binding cookie fails closed with 401.
	wNoBind := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wNoBind, httptest.NewRequest(http.MethodGet, "/auth/oidc/okta/callback?code=c&state=s", nil))
	if wNoBind.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when aginix_oidc_binding missing, got %d", wNoBind.Code)
	}

	// 4. Single-tenant OIDC callback seals session cookie and redirects to next.
	wSingle := httptest.NewRecorder()
	reqSingle := httptest.NewRequest(http.MethodGet, "/auth/oidc/okta/callback?code=c1&state=s1", nil)
	reqSingle.AddCookie(bindCk)
	reqSingle.AddCookie(nextCk)
	ctrl.Engine.ServeHTTP(wSingle, reqSingle)
	if wSingle.Code != http.StatusFound || wSingle.Header().Get("Location") != "/kb" {
		t.Fatalf("expected 302 to /kb, got %d loc=%q body=%s", wSingle.Code, wSingle.Header().Get("Location"), wSingle.Body.String())
	}
	if sawOidcCallbackCookie != "aginix_oidc_binding=oidc-bind-777" {
		t.Fatalf("expected only aginix_oidc_binding forwarded, got %q", sawOidcCallbackCookie)
	}
	if sessCk := findCookie(wSingle.Result(), cfg.Auth.CookieName); sessCk == nil || !sessCk.HttpOnly {
		t.Fatalf("expected sealed session cookie on single-tenant OIDC callback")
	}

	// 5. Multi-tenant OIDC callback -> select-tenant -> switch-tenant -> logout all use /auth/oidc/*.
	wMulti := httptest.NewRecorder()
	reqMulti := httptest.NewRequest(http.MethodGet, "/auth/oidc/okta/callback?code=c2&state=s2&multi=1", nil)
	reqMulti.AddCookie(bindCk)
	ctrl.Engine.ServeHTTP(wMulti, reqMulti)
	if wMulti.Code != http.StatusFound || wMulti.Header().Get("Location") != "/select-tenant" {
		t.Fatalf("expected 302 to /select-tenant, got %d loc=%q", wMulti.Code, wMulti.Header().Get("Location"))
	}
	selCk := findCookie(wMulti.Result(), "aginix_console_tenant_select")
	csrfCk := findCookie(wMulti.Result(), cfg.Auth.CSRFCookieName)
	if selCk == nil || csrfCk == nil {
		t.Fatalf("expected selection and csrf cookies")
	}

	wPeek := httptest.NewRecorder()
	reqPeek := httptest.NewRequest(http.MethodGet, "/api/auth/tenant-selection", nil)
	reqPeek.AddCookie(selCk)
	ctrl.Engine.ServeHTTP(wPeek, reqPeek)
	if wPeek.Code != http.StatusOK || !strings.Contains(wPeek.Body.String(), "tenant-b") {
		t.Fatalf("expected OIDC tenant-selection peek 200, got %d %s", wPeek.Code, wPeek.Body.String())
	}

	wSel := httptest.NewRecorder()
	reqSel := httptest.NewRequest(http.MethodPost, "/api/auth/select-tenant", strings.NewReader(`{"tenant_id":"tenant-a"}`))
	reqSel.AddCookie(selCk)
	reqSel.AddCookie(csrfCk)
	reqSel.Header.Set("Origin", "https://search.example.com")
	reqSel.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wSel, reqSel)
	if wSel.Code != http.StatusOK || sawOidcSelectToken != "oidc-sel-tok-123" {
		t.Fatalf("expected OIDC select-tenant 200, got %d tok=%q body=%s", wSel.Code, sawOidcSelectToken, wSel.Body.String())
	}
	sessA := findCookie(wSel.Result(), cfg.Auth.CookieName)
	csrfA := findCookie(wSel.Result(), cfg.Auth.CSRFCookieName)

	wSw := httptest.NewRecorder()
	reqSw := httptest.NewRequest(http.MethodPost, "/api/auth/switch-tenant", strings.NewReader(`{"tenant_id":"tenant-b"}`))
	reqSw.AddCookie(sessA)
	reqSw.AddCookie(csrfA)
	reqSw.Header.Set("Origin", "https://search.example.com")
	reqSw.Header.Set("X-CSRF-Token", csrfA.Value)
	ctrl.Engine.ServeHTTP(wSw, reqSw)
	if wSw.Code != http.StatusOK || sawOidcSwitchTenant != "tenant-b" {
		t.Fatalf("expected OIDC switch-tenant 200, got %d target=%q body=%s", wSw.Code, sawOidcSwitchTenant, wSw.Body.String())
	}
	sessB := findCookie(wSw.Result(), cfg.Auth.CookieName)
	csrfB := findCookie(wSw.Result(), cfg.Auth.CSRFCookieName)

	wOut := httptest.NewRecorder()
	reqOut := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	reqOut.AddCookie(sessB)
	reqOut.AddCookie(csrfB)
	reqOut.Header.Set("Origin", "https://search.example.com")
	reqOut.Header.Set("X-CSRF-Token", csrfB.Value)
	ctrl.Engine.ServeHTTP(wOut, reqOut)
	if wOut.Code != http.StatusOK || sawOidcLogoutAuth != "Bearer oidc-sess-tenant-b" {
		t.Fatalf("expected OIDC logout 200, got %d auth=%q", wOut.Code, sawOidcLogoutAuth)
	}
}

func TestOIDCLogoutSwitchFailClosedAndOpenRedirectRejection(t *testing.T) {
	var (
		authMeStatus     = http.StatusServiceUnavailable
		authMeSource     = "oidc:okta"
		oidcLogoutStatus = http.StatusOK
		githubCalls      int
		oidcCalls        int
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/me":
			w.WriteHeader(authMeStatus)
			if authMeStatus == http.StatusOK {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"subject_fingerprint":"h:ou","tenant_fingerprint":"h:ta","tenant_id":"tenant-a","permissions":["search:read"],"data_scopes":["docs"],"available_tenants":["tenant-a","tenant-b"],"policy_version":"policy-v1","authentication_source":"` + authMeSource + `"}`))
			}
		case "/auth/github/logout", "/auth/github/switch-tenant":
			githubCalls++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
		case "/auth/oidc/logout":
			oidcCalls++
			w.WriteHeader(oidcLogoutStatus)
			if oidcLogoutStatus == http.StatusOK {
				_, _ = w.Write([]byte(`{"status":"revoked"}`))
			}
		case "/auth/oidc/switch-tenant":
			oidcCalls++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"session_token":"oidc-sess-b","expires_in_secs":3600,"tenant_id":"tenant-b"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	cfg := testBFFConfig(upstream.URL, "production", false)
	client, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	ctrl, err := server.NewRouterController(cfg, client, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	// 1. /auth/oidc/:provider/start rejects open-redirect next targets with 400.
	for _, badNext := range []string{"https://evil.com", "//evil.com/path", "http://evil.com/x"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/oidc/okta/start?next="+url.QueryEscape(badNext), nil)
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for OIDC open redirect %q, got %d %s", badNext, w.Code, w.Body.String())
		}
	}

	sessCk := mustSealTestSession(t, cfg, "oidc-sess-active")
	csrfCk := &http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-oidc-1"}
	postWithSession := func(path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.AddCookie(sessCk)
		req.AddCookie(csrfCk)
		req.Header.Set("Origin", "https://search.example.com")
		req.Header.Set("X-CSRF-Token", csrfCk.Value)
		ctrl.Engine.ServeHTTP(w, req)
		return w
	}

	// 2. When AuthMe returns 5xx, logout and switch-tenant fail closed with 503, preserve cookies, and never fall back to GitHub.
	authMeStatus = http.StatusServiceUnavailable
	wLogout5xx := postWithSession("/api/auth/logout", "")
	if wLogout5xx.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on logout when AuthMe returns 503, got %d %s", wLogout5xx.Code, wLogout5xx.Body.String())
	}
	if ck := findCookie(wLogout5xx.Result(), cfg.Auth.CookieName); ck != nil {
		t.Fatalf("session cookie must NOT be cleared when AuthMe fails with 5xx, got %+v", ck)
	}

	wSwitch5xx := postWithSession("/api/auth/switch-tenant", `{"tenant_id":"tenant-b"}`)
	if wSwitch5xx.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on switch-tenant when AuthMe returns 503, got %d %s", wSwitch5xx.Code, wSwitch5xx.Body.String())
	}
	if ck := findCookie(wSwitch5xx.Result(), cfg.Auth.CookieName); ck != nil {
		t.Fatalf("session cookie must NOT be cleared when switch-tenant AuthMe fails with 5xx, got %+v", ck)
	}
	if githubCalls != 0 || oidcCalls != 0 {
		t.Fatalf("expected 0 upstream logout/switch calls when AuthMe returns 5xx, got github=%d oidc=%d", githubCalls, oidcCalls)
	}

	// 3. When AuthMe returns 401, switch-tenant clears cookie & returns 401, logout clears cookies & returns 200 logged_out.
	authMeStatus = http.StatusUnauthorized
	wSwitch401 := postWithSession("/api/auth/switch-tenant", `{"tenant_id":"tenant-b"}`)
	if wSwitch401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on switch-tenant when AuthMe returns 401, got %d %s", wSwitch401.Code, wSwitch401.Body.String())
	}
	if ck := findCookie(wSwitch401.Result(), cfg.Auth.CookieName); ck == nil || ck.MaxAge >= 0 {
		t.Fatalf("expected cleared session cookie on 401 switch-tenant, got %+v", ck)
	}

	wLogout401 := postWithSession("/api/auth/logout", "")
	if wLogout401.Code != http.StatusOK || !strings.Contains(wLogout401.Body.String(), `"logged_out"`) {
		t.Fatalf("expected 200 logged_out when AuthMe returns 401, got %d %s", wLogout401.Code, wLogout401.Body.String())
	}
	if ck := findCookie(wLogout401.Result(), cfg.Auth.CookieName); ck == nil || ck.MaxAge >= 0 {
		t.Fatalf("expected cleared session cookie on 401 logout, got %+v", ck)
	}
	if githubCalls != 0 || oidcCalls != 0 {
		t.Fatalf("expected 0 upstream logout/switch calls when AuthMe returns 401, got github=%d oidc=%d", githubCalls, oidcCalls)
	}

	// 4. When AuthMe succeeds for OIDC ("oidc" or "oidc:<provider>") and /auth/oidc/logout returns 404 or 500, fail closed with 503.
	authMeStatus = http.StatusOK
	for _, tc := range []struct {
		source string
		status int
	}{
		{"oidc", http.StatusNotFound},
		{"oidc:okta", http.StatusInternalServerError},
	} {
		authMeSource = tc.source
		oidcLogoutStatus = tc.status
		w := postWithSession("/api/auth/logout", "")
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("source=%s status=%d: expected 503 on upstream oidc logout failure, got %d %s", tc.source, tc.status, w.Code, w.Body.String())
		}
		if ck := findCookie(w.Result(), cfg.Auth.CookieName); ck != nil {
			t.Fatalf("source=%s status=%d: session cookie must NOT be cleared on upstream logout failure", tc.source, tc.status)
		}
	}
	if githubCalls != 0 || oidcCalls != 2 {
		t.Fatalf("expected strict OIDC routing without GitHub fallback, got github=%d oidc=%d", githubCalls, oidcCalls)
	}

	// 5. When AuthMe fails with transport error (upstream down), both logout and switch-tenant fail closed with 503 and preserve cookie.
	upstream.Close()
	wLogoutErr := postWithSession("/api/auth/logout", "")
	if wLogoutErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on logout transport error, got %d %s", wLogoutErr.Code, wLogoutErr.Body.String())
	}
	if ck := findCookie(wLogoutErr.Result(), cfg.Auth.CookieName); ck != nil {
		t.Fatalf("session cookie must NOT be cleared on logout transport error")
	}
	wSwitchErr := postWithSession("/api/auth/switch-tenant", `{"tenant_id":"tenant-b"}`)
	if wSwitchErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on switch-tenant transport error, got %d %s", wSwitchErr.Code, wSwitchErr.Body.String())
	}
	if ck := findCookie(wSwitchErr.Result(), cfg.Auth.CookieName); ck != nil {
		t.Fatalf("session cookie must NOT be cleared on switch-tenant transport error")
	}
}

func TestSearchStreamProxyLongStreamHeadersAndClientCancellation(t *testing.T) {
	var (
		mu                sync.Mutex
		sawTraceparent    string
		sawRequestID      string
		sawTraceID        string
		sawAuth           string
		upstreamCancelled = make(chan struct{}, 1)
		blockStream       bool
		returnErrorStatus int
		returnErrorBody   []byte
		authMeStatus      = http.StatusOK
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/me":
			mu.Lock()
			meSt := authMeStatus
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(meSt)
			if meSt == http.StatusOK {
				_, _ = w.Write([]byte(`{"subject_fingerprint":"h:u1","tenant_fingerprint":"h:t1","tenant_id":"tenant-1","permissions":["search:read"],"data_scopes":["docs"],"policy_version":"v1","authentication_source":"github-oauth"}`))
			} else {
				_, _ = w.Write([]byte(`{"error":{"code":"unauthorized"}}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/search/stream":
			mu.Lock()
			sawTraceparent = r.Header.Get("traceparent")
			sawRequestID = r.Header.Get("X-Request-Id")
			sawTraceID = r.Header.Get("X-Trace-Id")
			sawAuth = r.Header.Get("Authorization")
			shouldBlock := blockStream
			errStatus := returnErrorStatus
			errBody := returnErrorBody
			mu.Unlock()

			if errStatus != 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(errStatus)
				if len(errBody) > 0 {
					_, _ = w.Write(errBody)
				} else {
					_, _ = w.Write([]byte(`{"error":{"code":"budget_exceeded","retryable":true}}`))
				}
				return
			}

			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache, no-store")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			flusher, ok := w.(http.Flusher)
			if !ok {
				return
			}
			_, _ = w.Write([]byte("event: meta\ndata: {\"request_id\":\"req-s1\",\"trace_id\":\"0123456789abcdef0123456789abcdef\"}\n\n"))
			flusher.Flush()

			if shouldBlock {
				select {
				case <-r.Context().Done():
					select {
					case upstreamCancelled <- struct{}{}:
					default:
					}
				case <-time.After(3 * time.Second):
				}
				return
			}

			// Stream total duration (180ms) intentionally exceeds regular client.Timeout (100ms).
			time.Sleep(90 * time.Millisecond)
			_, _ = w.Write([]byte("event: hits\ndata: {\"hits\":[{\"id\":\"h:1\",\"title\":\"Doc 1\",\"content\":\"Body\",\"metadata\":{},\"score\":0.9}]}\n\n"))
			flusher.Flush()

			time.Sleep(90 * time.Millisecond)
			_, _ = w.Write([]byte("event: delta\ndata: {\"text\":\"Hello [1]\"}\n\n"))
			flusher.Flush()

			_, _ = w.Write([]byte("event: done\ndata: {\"status\":\"completed\",\"stop_reason\":\"target_reached\",\"grounding\":\"grounded\",\"citations\":[{\"document_id\":\"h:1\",\"backend\":\"pgvector\"}],\"synthesis_model\":\"gpt-4o-mini\",\"fallback_used\":false,\"budget_degraded\":false}\n\n"))
			flusher.Flush()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	cfg := testBFFConfig(upstream.URL, "local", false)
	// Set a very short regular Timeout (100ms) so streamClient's Timeout: 0 + ResponseHeaderTimeout is proven.
	cfg.Upstream.Aginix.Timeout = 100 * time.Millisecond
	client, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	ctrl, err := server.NewRouterController(cfg, client, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterController: %v", err)
	}

	// Start a real httptest server for the BFF so client cancellation and chunked streaming behave realistically.
	bffSrv := httptest.NewServer(ctrl.Engine)
	defer bffSrv.Close()

	sessionCk := mustSealTestSession(t, cfg, "stream-sess-token")
	csrfCk := &http.Cookie{Name: cfg.Auth.CSRFCookieName, Value: "csrf-stream"}

	// 1. Missing CSRF fails closed with 403.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	noCSRFReq.AddCookie(sessionCk)
	noCSRFResp, err := bffSrv.Client().Do(noCSRFReq)
	if err != nil {
		t.Fatalf("no-csrf stream req: %v", err)
	}
	_ = noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF on /api/v1/search/stream, got %d", noCSRFResp.StatusCode)
	}

	// 1b. Missing session cookie fails closed with 401.
	noSessReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	noSessReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	noSessReq.Header.Set("X-CSRF-Token", csrfCk.Value)
	noSessReq.AddCookie(csrfCk)
	noSessResp, err := bffSrv.Client().Do(noSessReq)
	if err != nil {
		t.Fatalf("no-session stream req: %v", err)
	}
	_ = noSessResp.Body.Close()
	if noSessResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session on /api/v1/search/stream, got %d", noSessResp.StatusCode)
	}

	// 2. Successful long stream (> regular client.Timeout) forwards SSE headers, traceparent, and all events.
	req, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	req.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	req.Header.Set("X-CSRF-Token", csrfCk.Value)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-Id", "req-stream-check")
	req.Header.Set("traceparent", "00-0123456789abcdef0123456789abcdef-1122334455667788-01")
	req.AddCookie(sessionCk)
	req.AddCookie(csrfCk)

	resp, err := bffSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("stream req: %v", err)
	}
	bodyBytes, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read stream body: %v", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 SSE stream, got %d: %s", resp.StatusCode, string(bodyBytes))
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream Content-Type, got %q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("expected X-Accel-Buffering: no, got %q", resp.Header.Get("X-Accel-Buffering"))
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-cache") || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control containing no-cache and no-store, got %q", resp.Header.Get("Cache-Control"))
	}
	body := string(bodyBytes)
	for _, expected := range []string{"event: meta", "event: hits", "event: delta", "event: done"} {
		if !strings.Contains(body, expected) {
			t.Fatalf("expected SSE body to contain %q, got:\n%s", expected, body)
		}
	}
	mu.Lock()
	if sawAuth != "Bearer stream-sess-token" || sawRequestID != "req-stream-check" || sawTraceID != "0123456789abcdef0123456789abcdef" ||
		sawTraceparent != "00-0123456789abcdef0123456789abcdef-1122334455667788-01" {
		mu.Unlock()
		t.Fatalf("unexpected upstream headers: auth=%q reqID=%q traceID=%q tp=%q", sawAuth, sawRequestID, sawTraceID, sawTraceparent)
	}
	mu.Unlock()

	// 3. Non-200 JSON error (e.g. 429) is forwarded cleanly on /api/search/stream alias.
	mu.Lock()
	returnErrorStatus = http.StatusTooManyRequests
	returnErrorBody = nil
	mu.Unlock()
	errReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	errReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	errReq.Header.Set("X-CSRF-Token", csrfCk.Value)
	errReq.AddCookie(sessionCk)
	errReq.AddCookie(csrfCk)
	errResp, err := bffSrv.Client().Do(errReq)
	if err != nil {
		t.Fatalf("429 stream req: %v", err)
	}
	errBody, _ := io.ReadAll(errResp.Body)
	_ = errResp.Body.Close()
	if errResp.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(errBody), "budget_exceeded") {
		t.Fatalf("expected 429 budget_exceeded JSON, got %d %s", errResp.StatusCode, string(errBody))
	}

	// 3b. Upstream 401 clears session cookie and returns 401.
	mu.Lock()
	returnErrorStatus = http.StatusUnauthorized
	returnErrorBody = []byte(`{"error":{"code":"unauthorized"}}`)
	mu.Unlock()
	unauthReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	unauthReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	unauthReq.Header.Set("X-CSRF-Token", csrfCk.Value)
	unauthReq.AddCookie(sessionCk)
	unauthReq.AddCookie(csrfCk)
	unauthResp, err := bffSrv.Client().Do(unauthReq)
	if err != nil {
		t.Fatalf("401 stream req: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on upstream 401, got %d", unauthResp.StatusCode)
	}
	if ck := findCookie(unauthResp, cfg.Auth.CookieName); ck == nil || ck.MaxAge >= 0 {
		t.Fatalf("expected cleared session cookie on upstream 401, got %+v", ck)
	}

	// 3c. Upstream 403 + /v1/auth/me 401 clears session cookie and maps to 401.
	mu.Lock()
	returnErrorStatus = http.StatusForbidden
	returnErrorBody = []byte(`{"error":{"code":"permission_denied"}}`)
	authMeStatus = http.StatusUnauthorized
	mu.Unlock()
	expiredReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	expiredReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	expiredReq.Header.Set("X-CSRF-Token", csrfCk.Value)
	expiredReq.AddCookie(sessionCk)
	expiredReq.AddCookie(csrfCk)
	expiredResp, err := bffSrv.Client().Do(expiredReq)
	if err != nil {
		t.Fatalf("403->401 stream req: %v", err)
	}
	_ = expiredResp.Body.Close()
	if expiredResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when upstream 403 + AuthMe 401, got %d", expiredResp.StatusCode)
	}
	if ck := findCookie(expiredResp, cfg.Auth.CookieName); ck == nil || ck.MaxAge >= 0 {
		t.Fatalf("expected cleared session cookie when upstream 403 + AuthMe 401, got %+v", ck)
	}

	// 3d. Genuine upstream 403 (AuthMe 200) preserves session cookie and returns 403.
	mu.Lock()
	returnErrorStatus = http.StatusForbidden
	returnErrorBody = []byte(`{"error":{"code":"permission_denied"}}`)
	authMeStatus = http.StatusOK
	mu.Unlock()
	forbidReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	forbidReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	forbidReq.Header.Set("X-CSRF-Token", csrfCk.Value)
	forbidReq.AddCookie(sessionCk)
	forbidReq.AddCookie(csrfCk)
	forbidResp, err := bffSrv.Client().Do(forbidReq)
	if err != nil {
		t.Fatalf("genuine 403 stream req: %v", err)
	}
	_ = forbidResp.Body.Close()
	if forbidResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on genuine permission denied, got %d", forbidResp.StatusCode)
	}
	if ck := findCookie(forbidResp, cfg.Auth.CookieName); ck != nil {
		t.Fatalf("expected session cookie NOT to be cleared on genuine 403, got %+v", ck)
	}

	// 3e. Upstream non-SSE error body > 2 MiB fails closed with 502 invalid_upstream_response.
	mu.Lock()
	returnErrorStatus = http.StatusInternalServerError
	returnErrorBody = bytes.Repeat([]byte("x"), 2*1024*1024+16)
	mu.Unlock()
	bigErrReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"hello","answer_mode":true}`))
	bigErrReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	bigErrReq.Header.Set("X-CSRF-Token", csrfCk.Value)
	bigErrReq.AddCookie(sessionCk)
	bigErrReq.AddCookie(csrfCk)
	bigErrResp, err := bffSrv.Client().Do(bigErrReq)
	if err != nil {
		t.Fatalf("oversized error stream req: %v", err)
	}
	bigErrBody, _ := io.ReadAll(bigErrResp.Body)
	_ = bigErrResp.Body.Close()
	if bigErrResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(bigErrBody), "invalid_upstream_response") {
		t.Fatalf("expected 502 invalid_upstream_response on >2 MiB upstream error body, got %d %s", bigErrResp.StatusCode, string(bigErrBody))
	}

	// 4. Client cancellation propagates upstream promptly.
	mu.Lock()
	returnErrorStatus = 0
	returnErrorBody = nil
	blockStream = true
	mu.Unlock()
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancelReq, _ := http.NewRequestWithContext(cancelCtx, http.MethodPost, bffSrv.URL+"/api/v1/search/stream", strings.NewReader(`{"query":"cancel","answer_mode":true}`))
	cancelReq.Header.Set("Origin", cfg.Auth.AllowedOrigins[0])
	cancelReq.Header.Set("X-CSRF-Token", csrfCk.Value)
	cancelReq.AddCookie(sessionCk)
	cancelReq.AddCookie(csrfCk)
	cancelResp, err := bffSrv.Client().Do(cancelReq)
	if err != nil {
		t.Fatalf("cancel stream req: %v", err)
	}
	buf := make([]byte, 128)
	_, _ = cancelResp.Body.Read(buf)
	cancel()
	_ = cancelResp.Body.Close()

	select {
	case <-upstreamCancelled:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("expected upstream stream context cancellation when BFF client disconnects")
	}
}
