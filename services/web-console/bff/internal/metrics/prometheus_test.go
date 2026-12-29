package metrics_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aginix/web-console/internal/config"
	"aginix/web-console/internal/metrics"
)

func TestParseAginixAndGatewayPrometheusText(t *testing.T) {
	aginixRaw := `
# TYPE aginix_requests_started_total counter
aginix_requests_started_total 120
aginix_requests_admitted_total 115
aginix_requests_completed_total 114
aginix_active_requests 3
aginix_request_outcomes_total{outcome="completed"} 100
aginix_request_outcomes_total{outcome="partial"} 10
aginix_request_outcomes_total{outcome="budget_exceeded"} 4
aginix_dependency_outcomes_total{outcome="failure"} 2
aginix_audit_failures_total 1
aginix_readiness_losses_total 0
aginix_telemetry_dropped_total 5
aginix_revoke_outbox_dead_letters_total 2
aginix_request_duration_seconds_bucket{le="0.010"} 20
aginix_request_duration_seconds_bucket{le="0.050"} 60
aginix_request_duration_seconds_bucket{le="0.100"} 95
aginix_request_duration_seconds_bucket{le="0.500"} 100
aginix_request_duration_seconds_bucket{le="+Inf"} 100
`
	snap := metrics.ParseAginixMetrics(aginixRaw)
	if snap.RequestsStarted != 120 || snap.ActiveRequests != 3 || snap.RevokeOutboxDeadLetters != 2 {
		t.Fatalf("unexpected aginix snapshot: %+v", snap)
	}
	if snap.Outcomes["completed"] != 100 || snap.Outcomes["budget_exceeded"] != 4 {
		t.Fatalf("unexpected outcomes: %+v", snap.Outcomes)
	}
	if snap.LatencyP50Ms == nil || *snap.LatencyP50Ms <= 10 || *snap.LatencyP50Ms >= 50 {
		t.Fatalf("expected p50 between 10 and 50ms, got %v", snap.LatencyP50Ms)
	}
	if snap.LatencyP95Ms == nil || *snap.LatencyP95Ms != 100 {
		t.Fatalf("expected p95 == 100ms, got %v", snap.LatencyP95Ms)
	}

	gwRaw := `
search_gateway_http_requests_total{route="query",status_class="2xx"} 88
search_gateway_http_requests_total{route="documents_list",status_class="2xx"} 12
search_gateway_http_requests_total{route="query",status_class="5xx"} 1
search_gateway_in_flight_requests{pool="search"} 4
search_gateway_in_flight_requests{pool="audit"} 1
search_gateway_embedding_fallbacks_total 3
search_gateway_db_pool_total_conns{pool="search"} 8
search_gateway_db_pool_acquired_conns{pool="search"} 5
search_gateway_db_pool_max_conns{pool="search"} 16
search_gateway_db_pool_total_conns{pool="audit"} 2
search_gateway_db_pool_acquired_conns{pool="audit"} 1
search_gateway_db_pool_max_conns{pool="audit"} 4
`
	gw := metrics.ParseGatewayMetrics(gwRaw)
	if gw.RequestsByStatusClass["2xx"] != 100 || gw.RequestsByStatusClass["5xx"] != 1 {
		t.Fatalf("unexpected gateway requests: %+v", gw.RequestsByStatusClass)
	}
	if gw.EmbeddingFallbacks != 3 || gw.SearchPool.AcquiredConns != 5 || gw.AuditPool == nil || gw.AuditPool.MaxConns != 4 {
		t.Fatalf("unexpected gateway snapshot: %+v", gw)
	}
}

func TestHTTPPrometheusClientParallelQueriesIncludeAuditPool(t *testing.T) {
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "aginix_requests_started_total"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"250"]}]}}`))
		case strings.Contains(q, "search_gateway_db_pool_acquired_conns"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pool":"search"},"value":[1700000000,"6"]},{"metric":{"pool":"audit"},"value":[1700000000,"2"]}]}}`))
		case strings.Contains(q, "search_gateway_db_pool_max_conns"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pool":"search"},"value":[1700000000,"16"]},{"metric":{"pool":"audit"},"value":[1700000000,"4"]}]}}`))
		case strings.Contains(q, "search_gateway_db_pool_idle_conns"):
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"pool":"search"},"value":[1700000000,"4"]},{"metric":{"pool":"audit"},"value":[1700000000,"1"]}]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	}))
	defer promSrv.Close()

	u, _ := url.Parse(promSrv.URL)
	client, err := metrics.NewHTTPPrometheusClient(config.PrometheusUpstreamConfig{
		BaseURL:      promSrv.URL,
		AllowedHosts: []string{u.Hostname()},
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPPrometheusClient: %v", err)
	}

	ag, err := client.QueryAginix(context.Background())
	if err != nil || ag.RequestsStarted != 250 {
		t.Fatalf("unexpected aginix prom query: %+v err=%v", ag, err)
	}

	gw, err := client.QueryGateway(context.Background())
	if err != nil {
		t.Fatalf("unexpected gateway prom query err: %v", err)
	}
	if gw.SearchPool.AcquiredConns != 6 || gw.SearchPool.MaxConns != 16 || gw.SearchPool.IdleConns != 4 {
		t.Fatalf("unexpected search pool metrics: %+v", gw.SearchPool)
	}
	if gw.AuditPool == nil || gw.AuditPool.AcquiredConns != 2 || gw.AuditPool.MaxConns != 4 || gw.AuditPool.IdleConns != 1 {
		t.Fatalf("expected audit pool metrics from Prometheus, got %+v", gw.AuditPool)
	}
}

func TestBFFMetricsPrometheusExpositionAndLowCardinality(t *testing.T) {
	m := metrics.NewBFFMetrics()
	m.IncRequest()
	m.IncInFlight()
	m.ObserveHTTPRequest("/api/search", "/api/search", http.StatusOK, 25*time.Millisecond)
	m.ObserveHTTPRequest("", "/api/untrusted-adversarial-path-12345", http.StatusNotFound, 5*time.Millisecond)
	m.ObserveHTTPRequest("", "/search", http.StatusOK, 10*time.Millisecond)
	m.DecInFlight()

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from BFF /metrics handler, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# TYPE aginix_web_console_requests_total counter",
		"aginix_web_console_requests_total 1",
		"# TYPE aginix_web_console_in_flight_requests gauge",
		"aginix_web_console_in_flight_requests 0",
		`aginix_web_console_http_requests_total{route="search",status_class="2xx"} 1`,
		`aginix_web_console_http_requests_total{route="other",status_class="4xx"} 1`,
		`aginix_web_console_http_requests_total{route="spa",status_class="2xx"} 1`,
		"# TYPE aginix_web_console_http_request_duration_seconds histogram",
		"aginix_web_console_http_request_duration_seconds_count 3",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in BFF /metrics output:\n%s", want, body)
		}
	}
	if strings.Contains(body, "untrusted-adversarial-path-12345") {
		t.Fatalf("untrusted raw path leaked into BFF /metrics:\n%s", body)
	}

	// Verify ParseAginixMetrics handles prometheus-client Rust output with concise float bucket labels (e.g. 0.01, 0.1).
	rustPromClientRaw := `# HELP aginix_requests_started_total Requests received for processing.
# TYPE aginix_requests_started_total counter
aginix_requests_started_total 42
# HELP aginix_request_duration_seconds Request duration in seconds.
# TYPE aginix_request_duration_seconds histogram
aginix_request_duration_seconds_bucket{le="0.01"} 10
aginix_request_duration_seconds_bucket{le="0.025"} 25
aginix_request_duration_seconds_bucket{le="0.1"} 40
aginix_request_duration_seconds_bucket{le="+Inf"} 42
aginix_request_duration_seconds_sum 1.25
aginix_request_duration_seconds_count 42
`
	parsed := metrics.ParseAginixMetrics(rustPromClientRaw)
	if parsed.RequestsStarted != 42 {
		t.Fatalf("expected RequestsStarted=42, got %v", parsed.RequestsStarted)
	}
	if parsed.LatencyP50Ms == nil || *parsed.LatencyP50Ms <= 10 || *parsed.LatencyP50Ms > 25 {
		t.Fatalf("expected p50 in (10,25], got %v", parsed.LatencyP50Ms)
	}

	// Regression: histogram with explicit +Inf bucket but omitted _count line must not emit duplicate +Inf=0.
	histWithoutCount := `# TYPE aginix_request_duration_seconds histogram
aginix_request_duration_seconds_bucket{le="0.01"} 10
aginix_request_duration_seconds_bucket{le="0.05"} 50
aginix_request_duration_seconds_bucket{le="0.1"} 95
aginix_request_duration_seconds_bucket{le="+Inf"} 100
`
	parsedNoCount := metrics.ParseAginixMetrics(histWithoutCount)
	if parsedNoCount.LatencyP95Ms == nil || *parsedNoCount.LatencyP95Ms != 100 {
		t.Fatalf("expected p95==100 when _count omitted, got %v", parsedNoCount.LatencyP95Ms)
	}

	// Security negative test: oversized Prometheus API response (>512 KiB) must fail closed.
	oversizedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]},"pad":"` + strings.Repeat("a", 600*1024) + `"}`))
	}))
	defer oversizedSrv.Close()
	ou, _ := url.Parse(oversizedSrv.URL)
	oversizedClient, err := metrics.NewHTTPPrometheusClient(config.PrometheusUpstreamConfig{
		BaseURL:      oversizedSrv.URL,
		AllowedHosts: []string{ou.Hostname()},
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPPrometheusClient oversized: %v", err)
	}
	if _, err := oversizedClient.QueryAginix(context.Background()); err == nil {
		t.Fatalf("expected error on >512KiB Prometheus API response")
	}
}

func TestHTTPPrometheusClientQueriesExtendedObservabilityMetrics(t *testing.T) {
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		switch q {
		case "sum by (status) (aginix_grounding_outcomes_total)":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"status":"grounded"},"value":[1700000000,"12"]}]}}`))
		case "sum by (reason) (aginix_stop_reasons_total)":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"reason":"target_reached"},"value":[1700000000,"11"]}]}}`))
		case "sum by (direction) (aginix_llm_tokens_total)":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"direction":"prompt"},"value":[1700000000,"320"]},{"metric":{"direction":"completion"},"value":[1700000000,"95"]}]}}`))
		case "histogram_quantile(0.95, sum by (stage, le) (aginix_stage_duration_seconds_bucket)) * 1000":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"stage":"retrieve"},"value":[1700000000,"42.56"]},{"metric":{"stage":"synthesize"},"value":[1700000000,"180.12"]}]}}`))
		case "sum(search_gateway_pg_slow_queries_total)":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1700000000,"3"]}]}}`))
		case "histogram_quantile(0.95, sum by (stage, le) (search_gateway_query_stage_duration_seconds_bucket)) * 1000":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"stage":"embed"},"value":[1700000000,"65.44"]},{"metric":{"stage":"pg_query"},"value":[1700000000,"8.34"]}]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	}))
	defer promSrv.Close()

	pu, _ := url.Parse(promSrv.URL)
	client, err := metrics.NewHTTPPrometheusClient(config.PrometheusUpstreamConfig{
		BaseURL:      promSrv.URL,
		AllowedHosts: []string{pu.Hostname()},
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPPrometheusClient: %v", err)
	}

	ag, err := client.QueryAginix(context.Background())
	if err != nil {
		t.Fatalf("QueryAginix: %v", err)
	}
	if ag.GroundingOutcomes["grounded"] != 12 || ag.StopReasons["target_reached"] != 11 {
		t.Fatalf("unexpected grounding/stop metrics: %+v", ag)
	}
	if ag.LLMTokens["prompt"] != 320 || ag.LLMTokens["completion"] != 95 {
		t.Fatalf("unexpected llm tokens: %+v", ag.LLMTokens)
	}
	if ag.StageP95Ms["retrieve"] != 42.6 || ag.StageP95Ms["synthesize"] != 180.1 {
		t.Fatalf("unexpected aginix stage p95: %+v", ag.StageP95Ms)
	}

	gw, err := client.QueryGateway(context.Background())
	if err != nil {
		t.Fatalf("QueryGateway: %v", err)
	}
	if gw.SlowQueries != 3 {
		t.Fatalf("expected SlowQueries=3, got %v", gw.SlowQueries)
	}
	if gw.StageP95Ms["embed"] != 65.4 || gw.StageP95Ms["pg_query"] != 8.3 {
		t.Fatalf("unexpected gateway stage p95: %+v", gw.StageP95Ms)
	}

	// Verify BFF trace span export backpressure metric exposes ok/error/dropped counters.
	bff := metrics.NewBFFMetrics()
	bff.ObserveTraceSpanExport("internal", "ok")
	bff.ObserveTraceSpanExport("internal", "dropped")
	rec := httptest.NewRecorder()
	bff.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`aginix_web_console_trace_spans_exported_total{outcome="ok",sink="internal"} 1`,
		`aginix_web_console_trace_spans_exported_total{outcome="dropped",sink="internal"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in BFF metrics:\n%s", want, body)
		}
	}
}
