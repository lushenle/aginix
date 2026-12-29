package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aginix/web-console/internal/auth"
	"aginix/web-console/internal/config"
	"aginix/web-console/internal/metrics"
	"aginix/web-console/internal/proxy"
	"aginix/web-console/internal/server"
)

func TestPhase3OpsOverviewDirectPrometheusAndPartialDegradation(t *testing.T) {
	perms := []string{"search:read", "ops:read", "policy:read", "eval:run"}
	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
		case "/readyz":
			w.WriteHeader(http.StatusOK)
		case "/metrics":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("aginix_requests_started_total 55\naginix_revoke_outbox_dead_letters_total 1\n"))
		case "/v1/auth/me":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:ops-1",
				TenantFingerprint:    "h:tenant-ops",
				TenantID:             "tenant-ops",
				Permissions:          perms,
				DataScopes:           []string{"docs"},
				PolicyVersion:        "policy-v1",
				AuthenticationSource: "github-oauth",
			})
		case "/v1/admin/status":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ready":true,"draining":false,"failures":[],"checks":{"lifecycle":true,"identity":true,"quota":true,"runtime":true,"oauth":true,"audit":true}}`))
		case "/v1/admin/config":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"required_permission":"search:read","search_secret_source":"env:<redacted>"}`))
		case "/v1/admin/fingerprint-ids":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"fingerprints":{"doc-1":"h:11111111111111111111111111111111"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer aginixSrv.Close()

	// Gateway /healthz and /readyz succeed, but /metrics fails -> partial degradation must still return 200.
	gatewaySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz", "/readyz":
			w.WriteHeader(http.StatusOK)
		case "/metrics":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gatewaySrv.Close()

	cfg := testBFFConfig(aginixSrv.URL, "production", false)
	aginixClient, _ := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	gwURL, _ := url.Parse(gatewaySrv.URL)
	gwClient := proxy.NewHTTPGatewayClientWithTransport(config.SearchGatewayUpstreamConfig{
		BaseURL:      gatewaySrv.URL,
		AllowedHosts: []string{gwURL.Hostname()},
		SearchAPIKey: "k1",
		Timeout:      5 * time.Second,
	}, gatewaySrv.Client().Transport)

	ctrl, err := server.NewRouterControllerWithUpstreams(cfg, aginixClient, gwClient, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewRouterControllerWithUpstreams: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, cfg.Auth.CookieAESKey)
	sealed, _ := protector.Seal("ops-token", time.Now().Add(time.Hour))
	sessCk := &http.Cookie{Name: cfg.Auth.CookieName, Value: sealed}

	// 1. Direct mode returns aginix metrics + partial error for gateway metrics.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/ops/overview", nil)
	req.AddCookie(sessCk)
	ctrl.Engine.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on degraded ops overview, got %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"metrics_source":"direct_single_replica"`) ||
		!strings.Contains(body, `"revoke_outbox_dead_letters":1`) ||
		!strings.Contains(body, `"gateway_metrics":"gateway_metrics_unavailable"`) {
		t.Fatalf("unexpected degraded ops overview: %s", body)
	}

	// 2. GET /api/ops/config succeeds with policy:read.
	wCfg := httptest.NewRecorder()
	reqCfg := httptest.NewRequest(http.MethodGet, "/api/ops/config", nil)
	reqCfg.AddCookie(sessCk)
	ctrl.Engine.ServeHTTP(wCfg, reqCfg)
	if wCfg.Code != http.StatusOK || !strings.Contains(wCfg.Body.String(), `"env:<redacted>"`) {
		t.Fatalf("unexpected /api/ops/config: %d %s", wCfg.Code, wCfg.Body.String())
	}

	// 3. Prometheus cluster aggregation mode sets metrics_source="prometheus".
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(q, "aginix_requests_started_total") {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"320"]}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer promSrv.Close()
	promURL, _ := url.Parse(promSrv.URL)
	promClient, err := metrics.NewHTTPPrometheusClient(config.PrometheusUpstreamConfig{
		BaseURL:      promSrv.URL,
		AllowedHosts: []string{promURL.Hostname()},
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPPrometheusClient: %v", err)
	}
	ctrlProm, _ := server.NewRouterControllerWithUpstreams(cfg, aginixClient, gwClient, promClient, nil, nil)
	wProm := httptest.NewRecorder()
	reqProm := httptest.NewRequest(http.MethodGet, "/api/ops/overview", nil)
	reqProm.AddCookie(sessCk)
	ctrlProm.Engine.ServeHTTP(wProm, reqProm)
	if wProm.Code != http.StatusOK || !strings.Contains(wProm.Body.String(), `"metrics_source":"prometheus"`) || !strings.Contains(wProm.Body.String(), `"requests_started":320`) {
		t.Fatalf("unexpected prometheus ops overview: %d %s", wProm.Code, wProm.Body.String())
	}

	// 3b. POST /api/eval/fingerprints requires CSRF + eval:run and proxies to /v1/admin/fingerprint-ids.
	wAuthCfg := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wAuthCfg, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	csrfCk := findCookie(wAuthCfg.Result(), cfg.Auth.CSRFCookieName)

	wFP := httptest.NewRecorder()
	reqFP := httptest.NewRequest(http.MethodPost, "/api/eval/fingerprints", strings.NewReader(`{"ids":["doc-1"]}`))
	reqFP.AddCookie(sessCk)
	reqFP.AddCookie(csrfCk)
	reqFP.Header.Set("Origin", "https://search.example.com")
	reqFP.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wFP, reqFP)
	if wFP.Code != http.StatusOK || !strings.Contains(wFP.Body.String(), `"h:11111111111111111111111111111111"`) {
		t.Fatalf("unexpected /api/eval/fingerprints response: %d %s", wFP.Code, wFP.Body.String())
	}

	// 4. Without ops:read or policy:read, endpoints return 403.
	perms = []string{"search:read"}
	for _, p := range []string{"/api/ops/overview", "/api/ops/config"} {
		wForbid := httptest.NewRecorder()
		reqForbid := httptest.NewRequest(http.MethodGet, p, nil)
		reqForbid.AddCookie(sessCk)
		ctrl.Engine.ServeHTTP(wForbid, reqForbid)
		if wForbid.Code != http.StatusForbidden {
			t.Fatalf("%s without permission: expected 403, got %d", p, wForbid.Code)
		}
	}
	wFPForbid := httptest.NewRecorder()
	reqFPForbid := httptest.NewRequest(http.MethodPost, "/api/eval/fingerprints", strings.NewReader(`{"ids":["doc-1"]}`))
	reqFPForbid.AddCookie(sessCk)
	reqFPForbid.AddCookie(csrfCk)
	reqFPForbid.Header.Set("Origin", "https://search.example.com")
	reqFPForbid.Header.Set("X-CSRF-Token", csrfCk.Value)
	ctrl.Engine.ServeHTTP(wFPForbid, reqFPForbid)
	if wFPForbid.Code != http.StatusForbidden {
		t.Fatalf("/api/eval/fingerprints without eval:run: expected 403, got %d", wFPForbid.Code)
	}
}
