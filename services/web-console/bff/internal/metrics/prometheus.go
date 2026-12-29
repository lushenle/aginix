package metrics

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	promapi "github.com/prometheus/client_golang/api"
	promv1 "github.com/prometheus/client_golang/api/prometheus/v1"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"aginix/web-console/internal/config"
)

// AginixMetricsSnapshot summarizes core aginix-server operational metrics.
type AginixMetricsSnapshot struct {
	RequestsStarted         float64            `json:"requests_started"`
	RequestsAdmitted        float64            `json:"requests_admitted"`
	RequestsCompleted       float64            `json:"requests_completed"`
	ActiveRequests          float64            `json:"active_requests"`
	Outcomes                map[string]float64 `json:"outcomes"`
	DependencyOutcomes      map[string]float64 `json:"dependency_outcomes"`
	GroundingOutcomes       map[string]float64 `json:"grounding_outcomes,omitempty"`
	StopReasons             map[string]float64 `json:"stop_reasons,omitempty"`
	LLMTokens               map[string]float64 `json:"llm_tokens,omitempty"`
	StageP95Ms              map[string]float64 `json:"stage_p95_ms,omitempty"`
	AuditFailures           float64            `json:"audit_failures"`
	ReadinessLosses         float64            `json:"readiness_losses"`
	TelemetryDropped        float64            `json:"telemetry_dropped"`
	RevokeOutboxDeadLetters float64            `json:"revoke_outbox_dead_letters"`
	LatencyP50Ms            *float64           `json:"latency_p50_ms"`
	LatencyP95Ms            *float64           `json:"latency_p95_ms"`
	LatencyP99Ms            *float64           `json:"latency_p99_ms"`
}

// PoolMetricsSnapshot summarizes one search-gateway pgxpool connection pool.
type PoolMetricsSnapshot struct {
	TotalConns        float64 `json:"total_conns"`
	AcquiredConns     float64 `json:"acquired_conns"`
	IdleConns         float64 `json:"idle_conns"`
	MaxConns          float64 `json:"max_conns"`
	EmptyAcquireTotal float64 `json:"empty_acquire_total"`
}

// GatewayMetricsSnapshot summarizes core search-gateway operational metrics.
type GatewayMetricsSnapshot struct {
	RequestsByStatusClass map[string]float64   `json:"requests_by_status_class"`
	InFlightSearch        float64              `json:"in_flight_search"`
	InFlightAudit         float64              `json:"in_flight_audit"`
	EmbeddingFallbacks    float64              `json:"embedding_fallbacks"`
	SlowQueries           float64              `json:"slow_queries"`
	StageP95Ms            map[string]float64   `json:"stage_p95_ms,omitempty"`
	SearchPool            PoolMetricsSnapshot  `json:"search_pool"`
	AuditPool             *PoolMetricsSnapshot `json:"audit_pool,omitempty"`
}

type sample struct {
	name   string
	labels map[string]string
	value  float64
}

type histBucket struct {
	le    float64
	count float64
}

// ParseAginixMetrics parses Prometheus 0.0.4 text exposed by aginix-server /metrics.
func ParseAginixMetrics(raw string) AginixMetricsSnapshot {
	snap := AginixMetricsSnapshot{
		Outcomes:           map[string]float64{},
		DependencyOutcomes: map[string]float64{},
		GroundingOutcomes:  map[string]float64{},
		StopReasons:        map[string]float64{},
		LLMTokens:          map[string]float64{},
		StageP95Ms:         map[string]float64{},
	}
	var buckets []histBucket
	stageBuckets := map[string][]histBucket{}

	for _, s := range parsePrometheusText(raw) {
		switch s.name {
		case "aginix_requests_started_total":
			snap.RequestsStarted = s.value
		case "aginix_requests_admitted_total":
			snap.RequestsAdmitted = s.value
		case "aginix_requests_completed_total":
			snap.RequestsCompleted = s.value
		case "aginix_active_requests":
			snap.ActiveRequests = s.value
		case "aginix_request_outcomes_total":
			if out := s.labels["outcome"]; out != "" {
				snap.Outcomes[out] = s.value
			}
		case "aginix_dependency_outcomes_total":
			if out := s.labels["outcome"]; out != "" {
				snap.DependencyOutcomes[out] = s.value
			}
		case "aginix_grounding_outcomes_total":
			if st := s.labels["status"]; st != "" {
				snap.GroundingOutcomes[st] = s.value
			}
		case "aginix_stop_reasons_total":
			if r := s.labels["reason"]; r != "" {
				snap.StopReasons[r] = s.value
			}
		case "aginix_llm_tokens_total":
			if dir := s.labels["direction"]; dir != "" {
				snap.LLMTokens[dir] += s.value
			}
		case "aginix_stage_duration_seconds_bucket":
			if st := s.labels["stage"]; st != "" {
				leStr := s.labels["le"]
				if leStr == "+Inf" {
					stageBuckets[st] = append(stageBuckets[st], histBucket{le: math.Inf(1), count: s.value})
				} else if leVal, err := strconv.ParseFloat(leStr, 64); err == nil {
					stageBuckets[st] = append(stageBuckets[st], histBucket{le: leVal, count: s.value})
				}
			}
		case "aginix_audit_failures_total":
			snap.AuditFailures = s.value
		case "aginix_readiness_losses_total":
			snap.ReadinessLosses = s.value
		case "aginix_telemetry_dropped_total":
			snap.TelemetryDropped = s.value
		case "aginix_revoke_outbox_dead_letters_total":
			snap.RevokeOutboxDeadLetters = s.value
		case "aginix_request_duration_seconds_bucket":
			leStr := s.labels["le"]
			if leStr == "+Inf" {
				buckets = append(buckets, histBucket{le: math.Inf(1), count: s.value})
			} else if leVal, err := strconv.ParseFloat(leStr, 64); err == nil {
				buckets = append(buckets, histBucket{le: leVal, count: s.value})
			}
		}
	}

	snap.LatencyP50Ms = estimateQuantileMs(buckets, 0.50)
	snap.LatencyP95Ms = estimateQuantileMs(buckets, 0.95)
	snap.LatencyP99Ms = estimateQuantileMs(buckets, 0.99)
	for stage, b := range stageBuckets {
		if p95 := estimateQuantileMs(b, 0.95); p95 != nil {
			snap.StageP95Ms[stage] = *p95
		}
	}
	return snap
}

// ParseGatewayMetrics parses Prometheus 0.0.4 text exposed by search-gateway /metrics.
func ParseGatewayMetrics(raw string) GatewayMetricsSnapshot {
	snap := GatewayMetricsSnapshot{
		RequestsByStatusClass: map[string]float64{},
		StageP95Ms:            map[string]float64{},
	}
	var auditPool PoolMetricsSnapshot
	hasAuditPool := false
	stageBuckets := map[string][]histBucket{}

	for _, s := range parsePrometheusText(raw) {
		switch s.name {
		case "search_gateway_http_requests_total":
			if cls := s.labels["status_class"]; cls != "" {
				snap.RequestsByStatusClass[cls] += s.value
			}
		case "search_gateway_in_flight_requests":
			if s.labels["pool"] == "search" {
				snap.InFlightSearch = s.value
			} else if s.labels["pool"] == "audit" {
				snap.InFlightAudit = s.value
			}
		case "search_gateway_embedding_fallbacks_total":
			snap.EmbeddingFallbacks = s.value
		case "search_gateway_pg_slow_queries_total":
			snap.SlowQueries += s.value
		case "search_gateway_query_stage_duration_seconds_bucket":
			if st := s.labels["stage"]; st != "" {
				leStr := s.labels["le"]
				if leStr == "+Inf" {
					stageBuckets[st] = append(stageBuckets[st], histBucket{le: math.Inf(1), count: s.value})
				} else if leVal, err := strconv.ParseFloat(leStr, 64); err == nil {
					stageBuckets[st] = append(stageBuckets[st], histBucket{le: leVal, count: s.value})
				}
			}
		case "search_gateway_db_pool_total_conns":
			if s.labels["pool"] == "audit" {
				auditPool.TotalConns = s.value
				hasAuditPool = true
			} else {
				snap.SearchPool.TotalConns = s.value
			}
		case "search_gateway_db_pool_acquired_conns":
			if s.labels["pool"] == "audit" {
				auditPool.AcquiredConns = s.value
				hasAuditPool = true
			} else {
				snap.SearchPool.AcquiredConns = s.value
			}
		case "search_gateway_db_pool_idle_conns":
			if s.labels["pool"] == "audit" {
				auditPool.IdleConns = s.value
				hasAuditPool = true
			} else {
				snap.SearchPool.IdleConns = s.value
			}
		case "search_gateway_db_pool_max_conns":
			if s.labels["pool"] == "audit" {
				auditPool.MaxConns = s.value
				hasAuditPool = true
			} else {
				snap.SearchPool.MaxConns = s.value
			}
		case "search_gateway_db_pool_empty_acquire_total":
			if s.labels["pool"] == "audit" {
				auditPool.EmptyAcquireTotal = s.value
				hasAuditPool = true
			} else {
				snap.SearchPool.EmptyAcquireTotal = s.value
			}
		}
	}
	if hasAuditPool {
		snap.AuditPool = &auditPool
	}
	for stage, b := range stageBuckets {
		if p95 := estimateQuantileMs(b, 0.95); p95 != nil {
			snap.StageP95Ms[stage] = *p95
		}
	}
	return snap
}

func estimateQuantileMs(buckets []histBucket, q float64) *float64 {
	if len(buckets) == 0 {
		return nil
	}
	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i].le < buckets[j].le
	})
	total := buckets[len(buckets)-1].count
	if total <= 0 {
		return nil
	}
	rank := q * total
	prevBound := 0.0
	prevCount := 0.0
	for _, b := range buckets {
		if b.count >= rank {
			if math.IsInf(b.le, 1) {
				val := math.Round(prevBound*10000) / 10
				return &val
			}
			delta := b.count - prevCount
			frac := 1.0
			if delta > 0 {
				frac = (rank - prevCount) / delta
			}
			secs := prevBound + (b.le-prevBound)*frac
			ms := math.Round(secs*10000) / 10
			return &ms
		}
		if !math.IsInf(b.le, 1) {
			prevBound = b.le
		}
		prevCount = b.count
	}
	return nil
}

func parsePrometheusText(raw string) []sample {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(raw))
	if err != nil {
		return nil
	}
	out := make([]sample, 0, 64)
	for name, mf := range families {
		for _, m := range mf.GetMetric() {
			baseLabels := make(map[string]string, len(m.GetLabel()))
			for _, lp := range m.GetLabel() {
				baseLabels[lp.GetName()] = lp.GetValue()
			}
			switch mf.GetType() {
			case dto.MetricType_COUNTER:
				v := m.GetCounter().GetValue()
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					out = append(out, sample{name: name, labels: baseLabels, value: v})
				}
			case dto.MetricType_GAUGE:
				v := m.GetGauge().GetValue()
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					out = append(out, sample{name: name, labels: baseLabels, value: v})
				}
			case dto.MetricType_UNTYPED:
				v := m.GetUntyped().GetValue()
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					out = append(out, sample{name: name, labels: baseLabels, value: v})
				}
			case dto.MetricType_HISTOGRAM:
				h := m.GetHistogram()
				hasInf := false
				for _, b := range h.GetBucket() {
					lbls := make(map[string]string, len(baseLabels)+1)
					for k, v := range baseLabels {
						lbls[k] = v
					}
					if math.IsInf(b.GetUpperBound(), 1) {
						hasInf = true
						lbls["le"] = "+Inf"
					} else {
						lbls["le"] = strconv.FormatFloat(b.GetUpperBound(), 'g', -1, 64)
					}
					out = append(out, sample{
						name:   name + "_bucket",
						labels: lbls,
						value:  float64(b.GetCumulativeCount()),
					})
				}
				if !hasInf {
					infLbls := make(map[string]string, len(baseLabels)+1)
					for k, v := range baseLabels {
						infLbls[k] = v
					}
					infLbls["le"] = "+Inf"
					out = append(out, sample{
						name:   name + "_bucket",
						labels: infLbls,
						value:  float64(h.GetSampleCount()),
					})
				}
				out = append(out,
					sample{name: name + "_sum", labels: baseLabels, value: h.GetSampleSum()},
					sample{name: name + "_count", labels: baseLabels, value: float64(h.GetSampleCount())},
				)
			case dto.MetricType_SUMMARY:
				s := m.GetSummary()
				out = append(out,
					sample{name: name + "_sum", labels: baseLabels, value: s.GetSampleSum()},
					sample{name: name + "_count", labels: baseLabels, value: float64(s.GetSampleCount())},
				)
			}
		}
	}
	return out
}

// PrometheusClient queries a cluster Prometheus HTTP API for multi-replica aggregated snapshots.
type PrometheusClient interface {
	QueryAginix(ctx context.Context) (AginixMetricsSnapshot, error)
	QueryGateway(ctx context.Context) (GatewayMetricsSnapshot, error)
}

// HTTPPrometheusClient implements PrometheusClient against /api/v1/query.
type HTTPPrometheusClient struct {
	api promv1.API
}

const maxPrometheusResponseBytes = 512 * 1024

type boundedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
}

func (b *boundedReadCloser) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.rc.Read(probe[:])
		if n > 0 {
			return 0, errors.New("prometheus response exceeds maximum allowed size")
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.rc.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func (b *boundedReadCloser) Close() error {
	return b.rc.Close()
}

type allowlistRoundTripper struct {
	allowedHosts []string
	base         http.RoundTripper
}

func (rt *allowlistRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	for _, allowed := range rt.allowedHosts {
		if strings.EqualFold(host, allowed) {
			resp, err := rt.base.RoundTrip(req)
			if err != nil || resp == nil || resp.Body == nil {
				return resp, err
			}
			resp.Body = &boundedReadCloser{
				rc:        resp.Body,
				remaining: maxPrometheusResponseBytes,
			}
			return resp, nil
		}
	}
	return nil, errors.New("prometheus host is not in allowlist")
}

// NewHTTPPrometheusClient constructs an allowlisted client for a cluster Prometheus server.
func NewHTTPPrometheusClient(cfg config.PrometheusUpstreamConfig) (*HTTPPrometheusClient, error) {
	baseURL := strings.TrimRight(cfg.BaseURL, "/")
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse prometheus base_url: %w", err)
	}
	allowed := false
	for _, h := range cfg.AllowedHosts {
		if strings.EqualFold(parsed.Hostname(), h) {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, errors.New("prometheus host is not in allowlist")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read prometheus CA cert: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("prometheus CA bundle contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	transport.TLSClientConfig = tlsCfg
	httpClient := &http.Client{
		Transport: &allowlistRoundTripper{
			allowedHosts: append([]string(nil), cfg.AllowedHosts...),
			base:         transport,
		},
		Timeout: cfg.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	apiClient, err := promapi.NewClient(promapi.Config{
		Address: baseURL,
		Client:  httpClient,
	})
	if err != nil {
		return nil, fmt.Errorf("create prometheus API client: %w", err)
	}
	return &HTTPPrometheusClient{
		api: promv1.NewAPI(apiClient),
	}, nil
}

func (c *HTTPPrometheusClient) instantQuery(ctx context.Context, promQL string) ([]sample, error) {
	val, _, _, err := c.api.Query(ctx, promQL, time.Now())
	if err != nil {
		return nil, err
	}
	switch typed := val.(type) {
	case model.Vector:
		out := make([]sample, 0, len(typed))
		for _, row := range typed {
			if row == nil {
				continue
			}
			v := float64(row.Value)
			if math.IsNaN(v) || math.IsInf(v, 0) {
				continue
			}
			labels := make(map[string]string, len(row.Metric))
			for k, lv := range row.Metric {
				labels[string(k)] = string(lv)
			}
			out = append(out, sample{labels: labels, value: v})
		}
		return out, nil
	case *model.Scalar:
		if typed == nil {
			return nil, nil
		}
		v := float64(typed.Value)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, nil
		}
		return []sample{{labels: map[string]string{}, value: v}}, nil
	default:
		return nil, errors.New("unexpected prometheus query result type")
	}
}

func (c *HTTPPrometheusClient) scalar(ctx context.Context, promQL string) (float64, bool, error) {
	rows, err := c.instantQuery(ctx, promQL)
	if err != nil {
		return 0, false, err
	}
	if len(rows) == 0 {
		return 0, false, nil
	}
	return rows[0].value, true, nil
}

const maxPromQLConcurrency = 4

func runBounded(ctx context.Context, limit int, tasks []func()) {
	if limit <= 0 {
		limit = 1
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for _, task := range tasks {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(fn func()) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			fn()
		}(task)
	}
	wg.Wait()
}

// QueryAginix aggregates multi-replica aginix-server metrics from Prometheus.
func (c *HTTPPrometheusClient) QueryAginix(ctx context.Context) (AginixMetricsSnapshot, error) {
	snap := AginixMetricsSnapshot{
		Outcomes:           map[string]float64{},
		DependencyOutcomes: map[string]float64{},
		GroundingOutcomes:  map[string]float64{},
		StopReasons:        map[string]float64{},
		LLMTokens:          map[string]float64{},
		StageP95Ms:         map[string]float64{},
	}
	var (
		mu       sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	scalarTask := func(expr string, assign func(float64)) func() {
		return func() {
			v, ok, err := c.scalar(ctx, expr)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
			} else if ok {
				assign(v)
			}
		}
	}
	quantileTask := func(expr string, target **float64) func() {
		return func() {
			if v, ok, err := c.scalar(ctx, expr); err == nil && ok {
				rounded := math.Round(v*10) / 10
				mu.Lock()
				*target = &rounded
				mu.Unlock()
			}
		}
	}

	tasks := []func(){
		scalarTask("sum(aginix_requests_started_total)", func(v float64) { snap.RequestsStarted = v }),
		scalarTask("sum(aginix_requests_admitted_total)", func(v float64) { snap.RequestsAdmitted = v }),
		scalarTask("sum(aginix_requests_completed_total)", func(v float64) { snap.RequestsCompleted = v }),
		scalarTask("sum(aginix_active_requests)", func(v float64) { snap.ActiveRequests = v }),
		func() {
			rows, err := c.instantQuery(ctx, "sum by (outcome) (aginix_request_outcomes_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if out := row.labels["outcome"]; out != "" {
					snap.Outcomes[out] = row.value
				}
			}
		},
		func() {
			rows, err := c.instantQuery(ctx, "sum by (outcome) (aginix_dependency_outcomes_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if out := row.labels["outcome"]; out != "" {
					snap.DependencyOutcomes[out] = row.value
				}
			}
		},
		scalarTask("sum(aginix_audit_failures_total)", func(v float64) { snap.AuditFailures = v }),
		scalarTask("sum(aginix_readiness_losses_total)", func(v float64) { snap.ReadinessLosses = v }),
		scalarTask("sum(aginix_telemetry_dropped_total)", func(v float64) { snap.TelemetryDropped = v }),
		scalarTask("sum(aginix_revoke_outbox_dead_letters_total)", func(v float64) { snap.RevokeOutboxDeadLetters = v }),
		quantileTask("histogram_quantile(0.50, sum by (le) (aginix_request_duration_seconds_bucket)) * 1000", &snap.LatencyP50Ms),
		quantileTask("histogram_quantile(0.95, sum by (le) (aginix_request_duration_seconds_bucket)) * 1000", &snap.LatencyP95Ms),
		quantileTask("histogram_quantile(0.99, sum by (le) (aginix_request_duration_seconds_bucket)) * 1000", &snap.LatencyP99Ms),
		func() {
			rows, err := c.instantQuery(ctx, "sum by (status) (aginix_grounding_outcomes_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if st := row.labels["status"]; st != "" {
					snap.GroundingOutcomes[st] = row.value
				}
			}
		},
		func() {
			rows, err := c.instantQuery(ctx, "sum by (reason) (aginix_stop_reasons_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if r := row.labels["reason"]; r != "" {
					snap.StopReasons[r] = row.value
				}
			}
		},
		func() {
			rows, err := c.instantQuery(ctx, "sum by (direction) (aginix_llm_tokens_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if dir := row.labels["direction"]; dir != "" {
					snap.LLMTokens[dir] = row.value
				}
			}
		},
		func() {
			rows, err := c.instantQuery(ctx, "histogram_quantile(0.95, sum by (stage, le) (aginix_stage_duration_seconds_bucket)) * 1000")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if st := row.labels["stage"]; st != "" {
					snap.StageP95Ms[st] = math.Round(row.value*10) / 10
				}
			}
		},
	}

	runBounded(ctx, maxPromQLConcurrency, tasks)
	return snap, firstErr
}

// QueryGateway aggregates multi-replica search-gateway metrics from Prometheus.
func (c *HTTPPrometheusClient) QueryGateway(ctx context.Context) (GatewayMetricsSnapshot, error) {
	snap := GatewayMetricsSnapshot{
		RequestsByStatusClass: map[string]float64{},
		StageP95Ms:            map[string]float64{},
	}
	var (
		mu           sync.Mutex
		firstErr     error
		auditPool    PoolMetricsSnapshot
		hasAuditPool bool
	)
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	poolTask := func(metricName string, assign func(p *PoolMetricsSnapshot, v float64)) func() {
		return func() {
			rows, err := c.instantQuery(ctx, "sum by (pool) ("+metricName+")")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if row.labels["pool"] == "audit" {
					assign(&auditPool, row.value)
					hasAuditPool = true
				} else {
					assign(&snap.SearchPool, row.value)
				}
			}
		}
	}

	tasks := []func(){
		func() {
			rows, err := c.instantQuery(ctx, "sum by (status_class) (search_gateway_http_requests_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if cls := row.labels["status_class"]; cls != "" {
					snap.RequestsByStatusClass[cls] = row.value
				}
			}
		},
		func() {
			rows, err := c.instantQuery(ctx, "sum by (pool) (search_gateway_in_flight_requests)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if row.labels["pool"] == "search" {
					snap.InFlightSearch = row.value
				} else if row.labels["pool"] == "audit" {
					snap.InFlightAudit = row.value
				}
			}
		},
		func() {
			v, ok, err := c.scalar(ctx, "sum(search_gateway_embedding_fallbacks_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
			} else if ok {
				snap.EmbeddingFallbacks = v
			}
		},
		poolTask("search_gateway_db_pool_acquired_conns", func(p *PoolMetricsSnapshot, v float64) { p.AcquiredConns = v }),
		poolTask("search_gateway_db_pool_total_conns", func(p *PoolMetricsSnapshot, v float64) { p.TotalConns = v }),
		poolTask("search_gateway_db_pool_idle_conns", func(p *PoolMetricsSnapshot, v float64) { p.IdleConns = v }),
		poolTask("search_gateway_db_pool_max_conns", func(p *PoolMetricsSnapshot, v float64) { p.MaxConns = v }),
		poolTask("search_gateway_db_pool_empty_acquire_total", func(p *PoolMetricsSnapshot, v float64) { p.EmptyAcquireTotal = v }),
		func() {
			v, ok, err := c.scalar(ctx, "sum(search_gateway_pg_slow_queries_total)")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
			} else if ok {
				snap.SlowQueries = v
			}
		},
		func() {
			rows, err := c.instantQuery(ctx, "histogram_quantile(0.95, sum by (stage, le) (search_gateway_query_stage_duration_seconds_bucket)) * 1000")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				recordErr(err)
				return
			}
			for _, row := range rows {
				if st := row.labels["stage"]; st != "" {
					snap.StageP95Ms[st] = math.Round(row.value*10) / 10
				}
			}
		},
	}

	runBounded(ctx, maxPromQLConcurrency, tasks)
	if hasAuditPool {
		snap.AuditPool = &auditPool
	}
	return snap, firstErr
}
