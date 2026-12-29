package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"aginix/search-gateway/internal/store"
)

const (
	maxCorrelationIDLen = 128
	maxTraceStateLen    = 512
	internalQueueCap    = 2048
	internalBatchSize   = 64
	internalFlushPeriod = 500 * time.Millisecond
)

type ctxKey string

const (
	requestIDCtxKey ctxKey = "aginix.request_id"
	tenantFPCtxKey  ctxKey = "aginix.tenant_fp"
)

// Allowed span attributes strictly prevent raw queries, documents, tokens, or PII from entering spans.
var allowedSpanAttributes = map[string]struct{}{
	"http.method":                {},
	"http.route":                 {},
	"http.status_code":           {},
	"aginix.request_id":          {},
	"aginix.tenant_fp":           {},
	"aginix.subject_fp":          {},
	"aginix.policy_version":      {},
	"aginix.query_fp":            {},
	"aginix.iteration":           {},
	"aginix.hit_count":           {},
	"aginix.stop_reason":         {},
	"aginix.grounding":           {},
	"aginix.synthesis_model":     {},
	"aginix.model.fallback_used": {},
	"aginix.prompt_tokens":       {},
	"aginix.completion_tokens":   {},
	"aginix.embedding_fallback":  {},
	"aginix.embedding_model":     {},
	"aginix.error_code":          {},
	"aginix.retry_count":         {},
	"aginix.db_pool":             {},
	"aginix.rows":                {},
	"aginix.slow_query":          {},
	"aginix.invalid_traceparent": {},
}

// Config controls OpenTelemetry and built-in trace span export for search-gateway.
type Config struct {
	ServiceName       string
	OTLPEndpoint      string
	SampleRatio       float64
	TraceStoreEnabled bool
	SlowQueryMs       int
	TraceRetention    time.Duration
}

// SpanExportObserver reports non-blocking export outcomes to Prometheus metrics.
type SpanExportObserver func(sink, outcome string)

// Runtime owns the configured OpenTelemetry TracerProvider and background exporters.
type Runtime struct {
	provider  *sdktrace.TracerProvider
	tracer    trace.Tracer
	processor *internalSpanProcessor
	pruneStop chan struct{}
	pruneOnce sync.Once
}

// Init initializes OpenTelemetry tracing with W3C propagation, optional OTLP HTTP export,
// and an optional non-blocking internal PostgreSQL span processor.
func Init(ctx context.Context, cfg Config, traceStore store.TraceStore, logger *slog.Logger, observer SpanExportObserver) (*Runtime, error) {
	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = "search-gateway"
	}
	ratio := cfg.SampleRatio
	if ratio <= 0 || ratio > 1 {
		ratio = 1.0
	}

	res, err := resource.Merge(
		resource.Default(),
		resource.NewSchemaless(attribute.String("service.name", serviceName)),
	)
	if err != nil {
		res = resource.NewSchemaless(attribute.String("service.name", serviceName))
	}

	opts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
	}

	if ep := strings.TrimSpace(cfg.OTLPEndpoint); ep != "" {
		expOpts := []otlptracehttp.Option{
			otlptracehttp.WithEndpointURL(ep),
			otlptracehttp.WithTimeout(5 * time.Second),
		}
		otlpExp, err := otlptracehttp.New(ctx, expOpts...)
		if err != nil {
			if logger != nil {
				logger.Warn("otlp_exporter_init_failed", "error", err.Error())
			}
		} else {
			opts = append(opts, sdktrace.WithBatcher(otlpExp))
		}
	}

	var proc *internalSpanProcessor
	if cfg.TraceStoreEnabled && traceStore != nil {
		proc = newInternalSpanProcessor(serviceName, traceStore, logger, observer)
		opts = append(opts, sdktrace.WithSpanProcessor(proc))
	}

	tp := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	rt := &Runtime{
		provider:  tp,
		tracer:    tp.Tracer(serviceName),
		processor: proc,
		pruneStop: make(chan struct{}),
	}

	if cfg.TraceStoreEnabled && traceStore != nil {
		retention := cfg.TraceRetention
		if retention <= 0 {
			retention = 7 * 24 * time.Hour
		}
		go rt.runPruneLoop(traceStore, retention, logger)
	}
	return rt, nil
}

// Tracer returns the service's OpenTelemetry tracer.
func (r *Runtime) Tracer() trace.Tracer {
	if r == nil || r.tracer == nil {
		return otel.Tracer("search-gateway")
	}
	return r.tracer
}

// Shutdown flushes pending spans and stops background workers cleanly.
func (r *Runtime) Shutdown(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.pruneOnce.Do(func() {
		if r.pruneStop != nil {
			close(r.pruneStop)
		}
	})
	if r.provider != nil {
		return r.provider.Shutdown(ctx)
	}
	return nil
}

func (r *Runtime) runPruneLoop(ts store.TraceStore, retention time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-r.pruneStop:
			return
		case <-ticker.C:
			pruneCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			deleted, err := ts.PruneOldTraceSpans(pruneCtx, retention)
			cancel()
			if err != nil && logger != nil {
				logger.Warn("trace_spans_prune_failed", "error", err.Error())
			} else if deleted > 0 && logger != nil {
				logger.Info("trace_spans_pruned", "deleted", deleted)
			}
		}
	}
}

// ExtractRequestContext extracts a validated W3C traceparent (or generates a fresh one),
// resolves X-Request-Id, and returns the enriched context plus canonical IDs.
func ExtractRequestContext(ctx context.Context, h http.Header) (context.Context, string, bool) {
	reqID := ResolveRequestID(h.Get("X-Request-Id"))
	ctx = context.WithValue(ctx, requestIDCtxKey, reqID)

	rawTP := strings.TrimSpace(h.Get("traceparent"))
	invalidTP := false
	if rawTP != "" {
		if !IsValidTraceParent(rawTP) {
			invalidTP = true
		} else {
			clean := http.Header{}
			clean.Set("traceparent", rawTP)
			if ts := strings.TrimSpace(h.Get("tracestate")); len(ts) > 0 && len(ts) <= maxTraceStateLen {
				clean.Set("tracestate", ts)
			}
			ctx = propagation.TraceContext{}.Extract(ctx, propagation.HeaderCarrier(clean))
		}
	}
	return ctx, reqID, invalidTP
}

// InjectResponseHeaders writes canonical W3C traceparent, X-Trace-Id (32-hex), and X-Request-Id.
func InjectResponseHeaders(ctx context.Context, w http.Header, requestID string) {
	if requestID != "" {
		w.Set("X-Request-Id", requestID)
	}
	sc := trace.SpanFromContext(ctx).SpanContext()
	if sc.IsValid() {
		w.Set("X-Trace-Id", sc.TraceID().String())
		propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(w))
	}
}

// WithTenantFP attaches a redacted tenant fingerprint to context for downstream logging.
func WithTenantFP(ctx context.Context, tenantFP string) context.Context {
	if strings.TrimSpace(tenantFP) == "" {
		return ctx
	}
	return context.WithValue(ctx, tenantFPCtxKey, strings.TrimSpace(tenantFP))
}

// RequestIDFromContext returns the bound request_id from context.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(requestIDCtxKey).(string); ok {
		return v
	}
	return ""
}

// TraceIDFromContext returns the active 32-hex W3C trace_id from context, or "".
func TraceIDFromContext(ctx context.Context) string {
	sc := trace.SpanFromContext(ctx).SpanContext()
	if sc.IsValid() {
		return sc.TraceID().String()
	}
	return ""
}

// SpanIDFromContext returns the active 16-hex W3C span_id from context, or "".
func SpanIDFromContext(ctx context.Context) string {
	sc := trace.SpanFromContext(ctx).SpanContext()
	if sc.IsValid() {
		return sc.SpanID().String()
	}
	return ""
}

// LoggerWithContext attaches trace_id, span_id, request_id, and tenant_fp to a slog.Logger.
func LoggerWithContext(ctx context.Context, base *slog.Logger) *slog.Logger {
	if base == nil {
		return slog.Default()
	}
	args := make([]any, 0, 8)
	if rid := RequestIDFromContext(ctx); rid != "" {
		args = append(args, "request_id", rid)
	}
	if tid := TraceIDFromContext(ctx); tid != "" {
		args = append(args, "trace_id", tid)
	}
	if sid := SpanIDFromContext(ctx); sid != "" {
		args = append(args, "span_id", sid)
	}
	if tfp, ok := ctx.Value(tenantFPCtxKey).(string); ok && tfp != "" {
		args = append(args, "tenant_fp", tfp)
	}
	if len(args) == 0 {
		return base
	}
	return base.With(args...)
}

// ResolveRequestID validates an incoming X-Request-Id or mints a fresh `req-<16hex>` ID.
func ResolveRequestID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" && len(trimmed) <= maxCorrelationIDLen && isPrintableASCII(trimmed) {
		return trimmed
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req-" + hex.EncodeToString(b[:])
}

// IsValidTraceParent strictly validates W3C traceparent (`00-<32hex>-<16hex>-<2hex>`).
func IsValidTraceParent(raw string) bool {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) != 4 {
		return false
	}
	if parts[0] != "00" || len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return false
	}
	return isNonZeroLowerHex(parts[1]) && isNonZeroLowerHex(parts[2]) && isLowerHex(parts[3])
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}

func isNonZeroLowerHex(s string) bool {
	if !isLowerHex(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return true
		}
	}
	return false
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// internalSpanProcessor converts completed OTel spans into bounded redacted rows for trace_spans.
type internalSpanProcessor struct {
	serviceName string
	store       store.TraceStore
	logger      *slog.Logger
	observer    SpanExportObserver
	ch          chan store.TraceSpanRecord
	stopCh      chan struct{}
	wg          sync.WaitGroup
	stopOnce    sync.Once
}

func newInternalSpanProcessor(serviceName string, ts store.TraceStore, logger *slog.Logger, obs SpanExportObserver) *internalSpanProcessor {
	p := &internalSpanProcessor{
		serviceName: serviceName,
		store:       ts,
		logger:      logger,
		observer:    obs,
		ch:          make(chan store.TraceSpanRecord, internalQueueCap),
		stopCh:      make(chan struct{}),
	}
	p.wg.Add(1)
	go p.loop()
	return p
}

func (p *internalSpanProcessor) OnStart(_ context.Context, _ sdktrace.ReadWriteSpan) {}

func (p *internalSpanProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	if s == nil || !s.SpanContext().IsValid() {
		return
	}
	// Skip high-frequency health/metrics probes to keep trace store clean and bounded.
	name := s.Name()
	if name == "search-gateway.http.healthz" ||
		name == "search-gateway.http.readyz" ||
		name == "search-gateway.http.metrics" ||
		name == "search-gateway.http.internal_traces" {
		return
	}
	rec := spanToRecord(p.serviceName, s)
	// Skip healthy 5s control-plane snapshot polls; retain error spans for diagnostics.
	if name == "search-gateway.http.internal_cp_snapshot" && rec.StatusCode == "ok" {
		return
	}
	select {
	case p.ch <- rec:
	default:
		if p.observer != nil {
			p.observer("internal", "dropped")
		}
	}
}

func (p *internalSpanProcessor) Shutdown(ctx context.Context) error {
	p.stopOnce.Do(func() { close(p.stopCh) })
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *internalSpanProcessor) ForceFlush(_ context.Context) error { return nil }

func (p *internalSpanProcessor) loop() {
	defer p.wg.Done()
	ticker := time.NewTicker(internalFlushPeriod)
	defer ticker.Stop()

	batch := make([]store.TraceSpanRecord, 0, internalBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := p.store.InsertTraceSpans(ctx, batch)
		cancel()
		if err != nil {
			if p.observer != nil {
				p.observer("internal", "error")
			}
			if p.logger != nil {
				p.logger.Warn("trace_span_batch_insert_failed", "count", len(batch), "error", err.Error())
			}
		} else if p.observer != nil {
			p.observer("internal", "ok")
		}
		batch = batch[:0]
	}

	for {
		select {
		case rec := <-p.ch:
			batch = append(batch, rec)
			if len(batch) >= internalBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-p.stopCh:
			for {
				select {
				case rec := <-p.ch:
					batch = append(batch, rec)
					if len(batch) >= internalBatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func spanToRecord(serviceName string, s sdktrace.ReadOnlySpan) store.TraceSpanRecord {
	sc := s.SpanContext()
	parentID := ""
	if s.Parent().IsValid() {
		parentID = s.Parent().SpanID().String()
	}
	attrs := make(map[string]any)
	var (
		reqID      string
		tenantFP   string
		httpStatus *int
	)
	for _, kv := range s.Attributes() {
		k := string(kv.Key)
		if _, ok := allowedSpanAttributes[k]; !ok {
			continue
		}
		v := kv.Value.AsInterface()
		switch k {
		case "aginix.request_id":
			if sv, ok := v.(string); ok {
				reqID = sv
			}
		case "aginix.tenant_fp":
			if sv, ok := v.(string); ok {
				tenantFP = sv
			}
		case "http.status_code":
			if iv, ok := v.(int64); ok {
				st := int(iv)
				httpStatus = &st
			}
		}
		attrs[k] = v
	}

	statusCode := "ok"
	if s.Status().Code == codes.Error || (httpStatus != nil && *httpStatus >= 400) {
		statusCode = "error"
	}
	kind := "internal"
	switch s.SpanKind() {
	case trace.SpanKindServer:
		kind = "server"
	case trace.SpanKindClient:
		kind = "client"
	case trace.SpanKindProducer:
		kind = "producer"
	case trace.SpanKindConsumer:
		kind = "consumer"
	}

	dur := s.EndTime().Sub(s.StartTime()).Microseconds()
	if dur < 0 {
		dur = 0
	}
	return store.TraceSpanRecord{
		TraceID:       sc.TraceID().String(),
		SpanID:        sc.SpanID().String(),
		ParentSpanID:  parentID,
		RequestID:     reqID,
		ServiceName:   serviceName,
		OperationName: s.Name(),
		SpanKind:      kind,
		TenantFP:      tenantFP,
		StatusCode:    statusCode,
		HTTPStatus:    httpStatus,
		StartTimeUs:   s.StartTime().UnixMicro(),
		DurationUs:    dur,
		Attributes:    attrs,
	}
}
