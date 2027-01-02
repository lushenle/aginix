package server

import (
	"bytes"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/common/expfmt"

	"aginix/search-gateway/internal/store"
)

const (
	routeHealthz           = "healthz"
	routeReadyz            = "readyz"
	routeMetrics           = "metrics"
	routeQuery             = "query"
	routeDocumentsList     = "documents_list"
	routeDocumentsGet      = "documents_get"
	routeDocumentsStats    = "documents_stats"
	routeDocumentsUpsert   = "documents_upsert"
	routeDocumentsUpload   = "documents_upload"
	routeDocumentsDelete   = "documents_delete"
	routeInternalAudit     = "internal_audit"
	routeInternalAuditList = "internal_audit_list"
	routeInternalTraces    = "internal_traces"
	routeInternalCPSnap    = "internal_cp_snapshot"
	routeInternalCP        = "internal_control_plane"
	routeInternalUsage     = "internal_usage"
	routeOther             = "other"
)

var knownRoutes = [...]string{
	routeHealthz,
	routeReadyz,
	routeMetrics,
	routeQuery,
	routeDocumentsList,
	routeDocumentsGet,
	routeDocumentsStats,
	routeDocumentsUpsert,
	routeDocumentsUpload,
	routeDocumentsDelete,
	routeInternalAudit,
	routeInternalAuditList,
	routeInternalTraces,
	routeInternalCPSnap,
	routeInternalCP,
	routeInternalUsage,
	routeOther,
}

var knownStatusClasses = [...]string{
	"2xx",
	"3xx",
	"4xx",
	"5xx",
	"other",
}

var baselineStatusClasses = [...]string{"2xx", "4xx", "5xx"}

var (
	dbPoolTotalConnsDesc = prometheus.NewDesc(
		"search_gateway_db_pool_total_conns",
		"Total connections currently in the PostgreSQL pool.",
		[]string{"pool"},
		nil,
	)
	dbPoolAcquiredConnsDesc = prometheus.NewDesc(
		"search_gateway_db_pool_acquired_conns",
		"Currently acquired connections in the PostgreSQL pool.",
		[]string{"pool"},
		nil,
	)
	dbPoolIdleConnsDesc = prometheus.NewDesc(
		"search_gateway_db_pool_idle_conns",
		"Currently idle connections in the PostgreSQL pool.",
		[]string{"pool"},
		nil,
	)
	dbPoolMaxConnsDesc = prometheus.NewDesc(
		"search_gateway_db_pool_max_conns",
		"Configured maximum connections in the PostgreSQL pool.",
		[]string{"pool"},
		nil,
	)
	dbPoolEmptyAcquireTotalDesc = prometheus.NewDesc(
		"search_gateway_db_pool_empty_acquire_total",
		"Total times acquiring a connection waited on an empty pool.",
		[]string{"pool"},
		nil,
	)
)

type dbPoolCollector struct {
	searchStats store.PoolStatSnapshot
	auditStats  *store.PoolStatSnapshot
}

func (c dbPoolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- dbPoolTotalConnsDesc
	ch <- dbPoolAcquiredConnsDesc
	ch <- dbPoolIdleConnsDesc
	ch <- dbPoolMaxConnsDesc
	ch <- dbPoolEmptyAcquireTotalDesc
}

func (c dbPoolCollector) Collect(ch chan<- prometheus.Metric) {
	emitPool := func(pool string, snap store.PoolStatSnapshot) {
		ch <- prometheus.MustNewConstMetric(dbPoolTotalConnsDesc, prometheus.GaugeValue, float64(snap.TotalConns), pool)
		ch <- prometheus.MustNewConstMetric(dbPoolAcquiredConnsDesc, prometheus.GaugeValue, float64(snap.AcquiredConns), pool)
		ch <- prometheus.MustNewConstMetric(dbPoolIdleConnsDesc, prometheus.GaugeValue, float64(snap.IdleConns), pool)
		ch <- prometheus.MustNewConstMetric(dbPoolMaxConnsDesc, prometheus.GaugeValue, float64(snap.MaxConns), pool)
		ch <- prometheus.MustNewConstMetric(dbPoolEmptyAcquireTotalDesc, prometheus.CounterValue, float64(snap.EmptyAcquireCount), pool)
	}
	emitPool("search", c.searchStats)
	if c.auditStats != nil {
		emitPool("audit", *c.auditStats)
	}
}

// Metrics tracks low-cardinality operational metrics via prometheus/client_golang.
type Metrics struct {
	registry           *prometheus.Registry
	httpRequests       *prometheus.CounterVec
	requestDurationMs  prometheus.Summary
	inFlight           *prometheus.GaugeVec
	embeddingFallbacks prometheus.Counter
	queryStageDuration *prometheus.HistogramVec
	pgSlowQueries      *prometheus.CounterVec
	traceSpansExported *prometheus.CounterVec
}

// NewMetrics allocates an isolated Prometheus registry and registers all gateway metrics.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	httpRequests := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "search_gateway_http_requests_total",
		Help: "Total HTTP requests handled by route and status class.",
	}, []string{"route", "status_class"})
	for _, route := range knownRoutes {
		for _, cls := range baselineStatusClasses {
			httpRequests.WithLabelValues(route, cls)
		}
	}

	requestDurationMs := prometheus.NewSummary(prometheus.SummaryOpts{
		Name: "search_gateway_http_request_duration_ms",
		Help: "HTTP request duration summary in milliseconds.",
	})

	inFlight := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "search_gateway_in_flight_requests",
		Help: "Current in-flight requests per concurrency pool.",
	}, []string{"pool"})
	inFlight.WithLabelValues("search")
	inFlight.WithLabelValues("audit")
	inFlight.WithLabelValues("ingest")

	embeddingFallbacks := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "search_gateway_embedding_fallbacks_total",
		Help: "Total requests that fell back from embedding generation.",
	})

	queryStageDuration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "search_gateway_query_stage_duration_seconds",
		Help:    "Duration of search-gateway query stages in seconds.",
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0},
	}, []string{"stage"})
	for _, st := range []string{"embed", "pg_query"} {
		queryStageDuration.WithLabelValues(st)
	}

	pgSlowQueries := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "search_gateway_pg_slow_queries_total",
		Help: "Total PostgreSQL queries exceeding the configured slow_query_ms threshold.",
	}, []string{"pool"})
	pgSlowQueries.WithLabelValues("search")
	pgSlowQueries.WithLabelValues("audit")

	traceSpansExported := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "search_gateway_trace_spans_exported_total",
		Help: "Total trace span batch export outcomes by sink.",
	}, []string{"sink", "outcome"})
	for _, outcome := range []string{"ok", "dropped", "error"} {
		traceSpansExported.WithLabelValues("internal", outcome)
	}

	reg.MustRegister(
		httpRequests,
		requestDurationMs,
		inFlight,
		embeddingFallbacks,
		queryStageDuration,
		pgSlowQueries,
		traceSpansExported,
	)

	return &Metrics{
		registry:           reg,
		httpRequests:       httpRequests,
		requestDurationMs:  requestDurationMs,
		inFlight:           inFlight,
		embeddingFallbacks: embeddingFallbacks,
		queryStageDuration: queryStageDuration,
		pgSlowQueries:      pgSlowQueries,
		traceSpansExported: traceSpansExported,
	}
}

// ObserveHTTPRequest records a completed HTTP request with a fixed route label and status class.
func (m *Metrics) ObserveHTTPRequest(route string, statusCode int, duration time.Duration) {
	if m == nil {
		return
	}
	canonicalRoute := knownRoutes[routeIndex(route)]
	statusClass := knownStatusClasses[statusClassIndex(statusCode)]
	m.httpRequests.WithLabelValues(canonicalRoute, statusClass).Inc()

	ms := 0.0
	if duration > 0 {
		ms = float64(duration.Microseconds()) / 1000.0
	}
	m.requestDurationMs.Observe(ms)
}

// IncInFlightSearch increments the search pool in-flight request gauge.
func (m *Metrics) IncInFlightSearch() {
	if m != nil {
		m.inFlight.WithLabelValues("search").Inc()
	}
}

// DecInFlightSearch decrements the search pool in-flight request gauge.
func (m *Metrics) DecInFlightSearch() {
	if m != nil {
		m.inFlight.WithLabelValues("search").Dec()
	}
}

// IncInFlightAudit increments the audit pool in-flight request gauge.
func (m *Metrics) IncInFlightAudit() {
	if m != nil {
		m.inFlight.WithLabelValues("audit").Inc()
	}
}

// DecInFlightAudit decrements the audit pool in-flight request gauge.
func (m *Metrics) DecInFlightAudit() {
	if m != nil {
		m.inFlight.WithLabelValues("audit").Dec()
	}
}

// IncInFlightIngest increments the ingest pool in-flight request gauge.
func (m *Metrics) IncInFlightIngest() {
	if m != nil {
		m.inFlight.WithLabelValues("ingest").Inc()
	}
}

// DecInFlightIngest decrements the ingest pool in-flight request gauge.
func (m *Metrics) DecInFlightIngest() {
	if m != nil {
		m.inFlight.WithLabelValues("ingest").Dec()
	}
}

// IncEmbeddingFallback increments the embedding fallback counter.
func (m *Metrics) IncEmbeddingFallback() {
	if m != nil {
		m.embeddingFallbacks.Inc()
	}
}

// ObserveQueryStage records stage latency in seconds and attaches a trace_id exemplar when available.
func (m *Metrics) ObserveQueryStage(stage string, duration time.Duration, traceID string) {
	if m == nil || duration < 0 {
		return
	}
	obs := m.queryStageDuration.WithLabelValues(stage)
	if traceID != "" {
		if exObs, ok := obs.(prometheus.ExemplarObserver); ok {
			exObs.ObserveWithExemplar(duration.Seconds(), prometheus.Labels{"trace_id": traceID})
			return
		}
	}
	obs.Observe(duration.Seconds())
}

// IncSlowQuery increments the slow PostgreSQL query counter for a pool.
func (m *Metrics) IncSlowQuery(pool string) {
	if m != nil {
		m.pgSlowQueries.WithLabelValues(pool).Inc()
	}
}

// IncTraceSpanExport records a trace span export outcome.
func (m *Metrics) IncTraceSpanExport(sink, outcome string) {
	if m != nil {
		m.traceSpansExported.WithLabelValues(sink, outcome).Inc()
	}
}

// RenderPrometheus formats all gateway counters, gauges, and live DB pool stats in Prometheus 0.0.4 text format.
func (m *Metrics) RenderPrometheus(searchStats store.PoolStatSnapshot, auditStats *store.PoolStatSnapshot) string {
	body, _ := m.RenderWithFormat(searchStats, auditStats, expfmt.NewFormat(expfmt.TypeTextPlain))
	return body
}

// RenderWithFormat formats all gateway metrics using the negotiated Prometheus or OpenMetrics format.
func (m *Metrics) RenderWithFormat(searchStats store.PoolStatSnapshot, auditStats *store.PoolStatSnapshot, format expfmt.Format) (string, string) {
	if m == nil {
		return "", string(format)
	}
	poolReg := prometheus.NewRegistry()
	poolReg.MustRegister(dbPoolCollector{
		searchStats: searchStats,
		auditStats:  auditStats,
	})
	mfs, err := prometheus.Gatherers{m.registry, poolReg}.Gather()
	if err != nil {
		return "", string(format)
	}
	var buf bytes.Buffer
	enc := expfmt.NewEncoder(&buf, format)
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			return "", string(format)
		}
	}
	if closer, ok := enc.(expfmt.Closer); ok {
		_ = closer.Close()
	}
	return buf.String(), string(format)
}

func routeIndex(route string) int {
	for i, known := range knownRoutes {
		if known == route {
			return i
		}
	}
	return len(knownRoutes) - 1 // routeOther
}

func statusClassIndex(statusCode int) int {
	switch {
	case statusCode >= 200 && statusCode <= 299:
		return 0 // 2xx
	case statusCode >= 300 && statusCode <= 399:
		return 1 // 3xx
	case statusCode >= 400 && statusCode <= 499:
		return 2 // 4xx
	case statusCode >= 500 && statusCode <= 599:
		return 3 // 5xx
	default:
		return 4 // other
	}
}
