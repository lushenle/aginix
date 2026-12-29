package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aginix/web-console/internal/auth"
	"aginix/web-console/internal/config"
	"aginix/web-console/internal/metrics"
	"aginix/web-console/internal/proxy"
	"aginix/web-console/internal/server"
)

func TestTracesEndpointTenantIsolationAndAuditCorrelation(t *testing.T) {
	var gotListQuery, gotDetailQuery string
	var gotAuditQuery string
	tid := "4bf92f3577b34da6a3ce929d0e0e4736"

	gwSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/traces":
			gotListQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[{"trace_id":"` + tid + `","request_id":"req-1","root_service":"web-console","root_operation":"web-console.http.search","tenant_fp":"h:tenant-alpha","status_code":"ok","start_time_us":1700000000000000,"duration_us":120000,"span_count":4,"error_count":0,"services":["aginix","search-gateway","web-console"]}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/traces/"+tid:
			gotDetailQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"summary":{"trace_id":"` + tid + `","request_id":"req-1","root_service":"web-console","root_operation":"web-console.http.search","tenant_fp":"h:tenant-alpha","status_code":"ok","start_time_us":1700000000000000,"duration_us":120000,"span_count":1,"error_count":0,"services":["aginix"]},"spans":[{"trace_id":"` + tid + `","span_id":"00f067aa0ba902b7","parent_span_id":"","request_id":"req-1","service_name":"aginix","operation_name":"aginix.http.search","span_kind":"server","tenant_fp":"h:tenant-alpha","status_code":"ok","start_time_us":1700000000000000,"duration_us":120000,"attributes":{"aginix.hit_count":3}}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/internal/v1/audit/events":
			gotAuditQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[{"event_id":"audit-1","kind":"authorization","outcome":"allowed","request_id":"req-1","trace_id":"` + tid + `","operation":"search","reason":"ok","created_at":"2026-12-26T00:00:00Z"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gwSrv.Close()

	perms := []string{"search:read", "audit:read"}
	tenantFP := "h:tenant-alpha"
	aginixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/me" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(proxy.IdentityProjection{
				SubjectFingerprint:   "h:subj",
				TenantFingerprint:    tenantFP,
				TenantID:             "tenant-alpha",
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

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	cfg := config.Config{
		Env: "local",
		Server: config.ServerConfig{
			BindAddr:       "127.0.0.1:0",
			MaxBodyBytes:   256 * 1024,
			MaxConnections: 32,
		},
		Upstream: config.UpstreamConfig{
			Aginix: config.AginixUpstreamConfig{
				BaseURL:      aginixSrv.URL,
				AllowedHosts: []string{"127.0.0.1"},
				Timeout:      5 * time.Second,
			},
			SearchGateway: &config.SearchGatewayUpstreamConfig{
				BaseURL:            gwSrv.URL,
				AllowedHosts:       []string{"127.0.0.1"},
				SearchAPIKey:       "search-k",
				AuditAPIKey:        "audit-k",
				ControlPlaneAPIKey: "cp-k",
				Timeout:            5 * time.Second,
			},
		},
		Auth: config.AuthConfig{
			CookieName:     "aginix_console_session",
			CSRFCookieName: "aginix_console_csrf",
			CookieAESKey:   key,
			AllowedOrigins: []string{"https://localhost:8444"},
		},
	}

	aginixClient, err := proxy.NewHTTPClient(cfg.Upstream.Aginix)
	if err != nil {
		t.Fatalf("aginix client: %v", err)
	}
	gwClient := proxy.NewHTTPGatewayClientWithTransport(*cfg.Upstream.SearchGateway, gwSrv.Client().Transport)
	ctrl, err := server.NewRouterControllerWithGateway(cfg, aginixClient, gwClient, nil, nil)
	if err != nil {
		t.Fatalf("router: %v", err)
	}

	protector, _ := auth.NewSessionCookieProtector(cfg.Auth.CookieName, key)
	sealed, _ := protector.Seal("tok-1", time.Now().Add(time.Hour))

	// 1. Non-ops user trying to spoof tenant_fp must be locked to h:tenant-alpha.
	req := httptest.NewRequest(http.MethodGet, "/api/traces?tenant_fp=h:evil-other&status=ok", nil)
	req.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: sealed})
	rec := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/traces, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(gotListQuery, "tenant_fp=h%3Atenant-alpha") || strings.Contains(gotListQuery, "evil-other") {
		t.Fatalf("expected tenant_fp locked to h:tenant-alpha, got %q", gotListQuery)
	}

	// 2. Invalid trace_id returns 400.
	badReq := httptest.NewRequest(http.MethodGet, "/api/traces/not-a-valid-w3c-id", nil)
	badReq.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: sealed})
	badRec := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid trace_id, got %d", badRec.Code)
	}

	// 3. Valid detail query enforces tenant_fp and attaches correlated audit_events.
	detReq := httptest.NewRequest(http.MethodGet, "/api/traces/"+tid, nil)
	detReq.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: sealed})
	detRec := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(detRec, detReq)
	if detRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on trace detail, got %d: %s", detRec.Code, detRec.Body.String())
	}
	if !strings.Contains(gotDetailQuery, "tenant_fp=h%3Atenant-alpha") {
		t.Fatalf("expected detail query locked to tenant_fp, got %q", gotDetailQuery)
	}
	if !strings.Contains(gotAuditQuery, "trace_id="+tid) {
		t.Fatalf("expected correlated audit lookup by trace_id, got %q", gotAuditQuery)
	}
	if !strings.Contains(detRec.Body.String(), `"audit-1"`) {
		t.Fatalf("expected audit_events in trace detail response: %s", detRec.Body.String())
	}

	// 4. User without audit:read or ops:read gets 403.
	perms = []string{"search:read"}
	forbReq := httptest.NewRequest(http.MethodGet, "/api/traces", nil)
	forbReq.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: sealed})
	forbRec := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(forbRec, forbReq)
	if forbRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without audit:read/ops:read, got %d", forbRec.Code)
	}

	// 5. Non-ops user with empty tenant_fingerprint must fail closed (403) without hitting upstream.
	perms = []string{"search:read", "audit:read"}
	tenantFP = ""
	gotListQuery = ""
	gotDetailQuery = ""
	gotAuditQuery = ""
	missingListReq := httptest.NewRequest(http.MethodGet, "/api/traces", nil)
	missingListReq.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: sealed})
	missingListRec := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(missingListRec, missingListReq)
	if missingListRec.Code != http.StatusForbidden || gotListQuery != "" {
		t.Fatalf("expected 403 and no upstream call on missing tenant_fp list, got %d query=%q", missingListRec.Code, gotListQuery)
	}
	missingDetReq := httptest.NewRequest(http.MethodGet, "/api/traces/"+tid, nil)
	missingDetReq.AddCookie(&http.Cookie{Name: cfg.Auth.CookieName, Value: sealed})
	missingDetRec := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(missingDetRec, missingDetReq)
	if missingDetRec.Code != http.StatusForbidden || gotDetailQuery != "" || gotAuditQuery != "" {
		t.Fatalf("expected 403 and no upstream call on missing tenant_fp detail, got %d det=%q audit=%q", missingDetRec.Code, gotDetailQuery, gotAuditQuery)
	}
}

func TestParseExtendedObservabilityMetrics(t *testing.T) {
	rawAginix := `
# TYPE aginix_stage_duration_seconds histogram
aginix_stage_duration_seconds_bucket{stage="retrieve",le="0.05"} 1
aginix_stage_duration_seconds_bucket{stage="retrieve",le="0.1"} 2
aginix_stage_duration_seconds_bucket{stage="retrieve",le="+Inf"} 2
aginix_stage_duration_seconds_sum{stage="retrieve"} 0.12
aginix_stage_duration_seconds_count{stage="retrieve"} 2
# TYPE aginix_grounding_outcomes_total counter
aginix_grounding_outcomes_total{status="grounded"} 5
# TYPE aginix_stop_reasons_total counter
aginix_stop_reasons_total{reason="target_reached"} 4
# TYPE aginix_llm_tokens_total counter
aginix_llm_tokens_total{direction="prompt",model="deepseek-flash"} 120
aginix_llm_tokens_total{direction="completion",model="deepseek-flash"} 45
`
	snap := metrics.ParseAginixMetrics(rawAginix)
	if snap.GroundingOutcomes["grounded"] != 5 || snap.StopReasons["target_reached"] != 4 {
		t.Fatalf("unexpected grounding/stop snapshots: %+v", snap)
	}
	if snap.LLMTokens["prompt"] != 120 || snap.LLMTokens["completion"] != 45 {
		t.Fatalf("unexpected llm tokens: %+v", snap.LLMTokens)
	}
	if snap.StageP95Ms["retrieve"] <= 0 {
		t.Fatalf("expected positive retrieve stage P95, got %+v", snap.StageP95Ms)
	}
}
