package metrics

import (
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// BFFMetrics tracks low-cardinality operational metrics for web-console BFF via prometheus/client_golang.
type BFFMetrics struct {
	registry           *prometheus.Registry
	requestsTotal      prometheus.Counter
	inFlight           prometheus.Gauge
	httpRequests       *prometheus.CounterVec
	requestDuration    prometheus.Histogram
	upstreamDuration   *prometheus.HistogramVec
	traceSpansExported *prometheus.CounterVec
}

// NewBFFMetrics allocates an isolated Prometheus registry and registers all web-console BFF metrics.
func NewBFFMetrics() *BFFMetrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	requestsTotal := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aginix_web_console_requests_total",
		Help: "Total HTTP requests received by web-console BFF.",
	})
	inFlight := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "aginix_web_console_in_flight_requests",
		Help: "Active business requests in web-console BFF.",
	})
	httpRequests := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aginix_web_console_http_requests_total",
		Help: "Total HTTP requests handled by web-console BFF by route group and status class.",
	}, []string{"route", "status_class"})
	requestDuration := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "aginix_web_console_http_request_duration_seconds",
		Help:    "HTTP request duration in seconds for web-console BFF.",
		Buckets: []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0},
	})
	upstreamDuration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "aginix_web_console_upstream_duration_seconds",
		Help:    "Upstream HTTP call duration in seconds from web-console BFF.",
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0},
	}, []string{"upstream", "status_class"})
	traceSpansExported := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aginix_web_console_trace_spans_exported_total",
		Help: "Total trace span batch export outcomes by sink from web-console BFF.",
	}, []string{"sink", "outcome"})
	for _, outcome := range []string{"ok", "error", "dropped"} {
		traceSpansExported.WithLabelValues("internal", outcome).Add(0)
	}

	reg.MustRegister(requestsTotal, inFlight, httpRequests, requestDuration, upstreamDuration, traceSpansExported)

	return &BFFMetrics{
		registry:           reg,
		requestsTotal:      requestsTotal,
		inFlight:           inFlight,
		httpRequests:       httpRequests,
		requestDuration:    requestDuration,
		upstreamDuration:   upstreamDuration,
		traceSpansExported: traceSpansExported,
	}
}

// IncRequest increments the total HTTP request counter.
func (m *BFFMetrics) IncRequest() {
	if m != nil {
		m.requestsTotal.Inc()
	}
}

// ObserveHTTPRequest records a completed request's low-cardinality route group, status class, and latency.
func (m *BFFMetrics) ObserveHTTPRequest(routePath, rawPath string, statusCode int, duration time.Duration) {
	m.ObserveHTTPRequestWithTrace(routePath, rawPath, statusCode, duration, "")
}

// ObserveHTTPRequestWithTrace records HTTP request metrics and attaches a trace_id exemplar when available.
func (m *BFFMetrics) ObserveHTTPRequestWithTrace(routePath, rawPath string, statusCode int, duration time.Duration, traceID string) {
	if m == nil {
		return
	}
	m.httpRequests.WithLabelValues(classifyBFFRoute(routePath, rawPath), classifyStatusClass(statusCode)).Inc()
	if duration >= 0 {
		if traceID != "" {
			if exObs, ok := m.requestDuration.(prometheus.ExemplarObserver); ok {
				exObs.ObserveWithExemplar(duration.Seconds(), prometheus.Labels{"trace_id": traceID})
				return
			}
		}
		m.requestDuration.Observe(duration.Seconds())
	}
}

// ObserveUpstream records outbound call duration to aginix or search_gateway.
func (m *BFFMetrics) ObserveUpstream(upstream string, statusCode int, duration time.Duration, traceID string) {
	if m == nil || duration < 0 {
		return
	}
	obs := m.upstreamDuration.WithLabelValues(upstream, classifyStatusClass(statusCode))
	if traceID != "" {
		if exObs, ok := obs.(prometheus.ExemplarObserver); ok {
			exObs.ObserveWithExemplar(duration.Seconds(), prometheus.Labels{"trace_id": traceID})
			return
		}
	}
	obs.Observe(duration.Seconds())
}

// ObserveTraceSpanExport increments trace span export outcomes (ok/error/dropped) for BFF telemetry.
func (m *BFFMetrics) ObserveTraceSpanExport(sink, outcome string) {
	if m == nil || m.traceSpansExported == nil {
		return
	}
	if sink != "internal" && sink != "otlp" {
		sink = "internal"
	}
	if outcome != "ok" && outcome != "error" && outcome != "dropped" {
		outcome = "error"
	}
	m.traceSpansExported.WithLabelValues(sink, outcome).Inc()
}

// IncInFlight increments the active business request gauge.
func (m *BFFMetrics) IncInFlight() {
	if m != nil {
		m.inFlight.Inc()
	}
}

// DecInFlight decrements the active business request gauge.
func (m *BFFMetrics) DecInFlight() {
	if m != nil {
		m.inFlight.Dec()
	}
}

// Handler returns the standard promhttp handler backed by this collector's isolated registry.
func (m *BFFMetrics) Handler() http.Handler {
	if m == nil {
		return promhttp.HandlerFor(prometheus.NewRegistry(), promhttp.HandlerOpts{})
	}
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{EnableOpenMetrics: true})
}

func classifyBFFRoute(fullPath, rawPath string) string {
	switch {
	case fullPath == "/healthz":
		return "healthz"
	case fullPath == "/readyz":
		return "readyz"
	case fullPath == "/metrics":
		return "metrics"
	case strings.HasPrefix(fullPath, "/api/auth/") || strings.HasPrefix(fullPath, "/auth/"):
		return "auth"
	case strings.HasPrefix(fullPath, "/api/search"):
		return "search"
	case strings.HasPrefix(fullPath, "/api/kb"):
		return "kb"
	case strings.HasPrefix(fullPath, "/api/audit"):
		return "audit"
	case strings.HasPrefix(fullPath, "/api/quota"):
		return "quota"
	case strings.HasPrefix(fullPath, "/api/ops"):
		return "ops"
	case strings.HasPrefix(fullPath, "/api/eval"):
		return "eval"
	case strings.HasPrefix(fullPath, "/api/admin"):
		return "admin"
	case strings.HasPrefix(fullPath, "/api/traces"):
		return "traces"
	case fullPath == "":
		if strings.HasPrefix(rawPath, "/api/") || strings.HasPrefix(rawPath, "/auth/") {
			return "other"
		}
		return "spa"
	default:
		return "other"
	}
}

func classifyStatusClass(statusCode int) string {
	switch {
	case statusCode >= 200 && statusCode <= 299:
		return "2xx"
	case statusCode >= 300 && statusCode <= 399:
		return "3xx"
	case statusCode >= 400 && statusCode <= 499:
		return "4xx"
	case statusCode >= 500 && statusCode <= 599:
		return "5xx"
	default:
		return "other"
	}
}
