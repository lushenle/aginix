package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
)

const (
	maxTraceStateLen    = 512
	internalQueueCap    = 2048
	internalBatchSize   = 64
	internalFlushPeriod = 500 * time.Millisecond
)

var allowedSpanAttributes = map[string]struct{}{
	"http.method":                {},
	"http.route":                 {},
	"http.status_code":           {},
	"aginix.request_id":          {},
	"aginix.tenant_fp":           {},
	"aginix.upstream":            {},
	"aginix.invalid_traceparent": {},
	"aginix.error_code":          {},
}

// BatchIngestor sends a serialized `{"spans":[...]}` JSON payload to search-gateway.
type BatchIngestor interface {
	IngestTraceBatch(ctx context.Context, body []byte) error
}

// SpanExportObserver records non-blocking trace batch export outcomes (ok/error/dropped).
type SpanExportObserver func(sink, outcome string)

// SpanRecord matches search-gateway's `/internal/v1/traces/batch` span contract.
type SpanRecord struct {
	TraceID       string         `json:"trace_id"`
	SpanID        string         `json:"span_id"`
	ParentSpanID  string         `json:"parent_span_id"`
	RequestID     string         `json:"request_id"`
	ServiceName   string         `json:"service_name"`
	OperationName string         `json:"operation_name"`
	SpanKind      string         `json:"span_kind"`
	TenantFP      string         `json:"tenant_fp"`
	StatusCode    string         `json:"status_code"`
	HTTPStatus    *int           `json:"http_status,omitempty"`
	StartTimeUs   int64          `json:"start_time_us"`
	DurationUs    int64          `json:"duration_us"`
	Attributes    map[string]any `json:"attributes"`
}

// Config configures OpenTelemetry and built-in trace span export for web-console BFF.
type Config struct {
	ServiceName          string
	OTLPEndpoint         string
	SampleRatio          float64
	InternalTraceEnabled bool
}

// Runtime owns the BFF's OpenTelemetry TracerProvider and background batch processor.
type Runtime struct {
	provider *sdktrace.TracerProvider
	tracer   trace.Tracer
}

// Init configures W3C OpenTelemetry tracing for web-console BFF.
func Init(ctx context.Context, cfg Config, ingestor BatchIngestor, logger *slog.Logger, observer ...SpanExportObserver) (*Runtime, error) {
	var obs SpanExportObserver
	if len(observer) > 0 {
		obs = observer[0]
	}
	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = "web-console"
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
		exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(ep), otlptracehttp.WithTimeout(5*time.Second))
		if err != nil {
			if logger != nil {
				logger.Warn("bff_otlp_exporter_init_failed", "error", err.Error())
			}
		} else {
			opts = append(opts, sdktrace.WithBatcher(exp))
		}
	}
	if cfg.InternalTraceEnabled && ingestor != nil {
		opts = append(opts, sdktrace.WithSpanProcessor(newHTTPBatchProcessor(serviceName, ingestor, logger, obs)))
	}

	tp := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	return &Runtime{
		provider: tp,
		tracer:   tp.Tracer(serviceName),
	}, nil
}

// Tracer returns the BFF OpenTelemetry tracer.
func (r *Runtime) Tracer() trace.Tracer {
	if r == nil || r.tracer == nil {
		return otel.Tracer("web-console")
	}
	return r.tracer
}

// Shutdown flushes pending spans cleanly.
func (r *Runtime) Shutdown(ctx context.Context) error {
	if r == nil || r.provider == nil {
		return nil
	}
	return r.provider.Shutdown(ctx)
}

// ExtractW3CContext parses a valid incoming W3C traceparent (or flags malformed input).
func ExtractW3CContext(ctx context.Context, h http.Header) (context.Context, bool) {
	rawTP := strings.TrimSpace(h.Get("traceparent"))
	if rawTP == "" {
		return ctx, false
	}
	if !IsValidTraceParent(rawTP) {
		return ctx, true
	}
	clean := http.Header{}
	clean.Set("traceparent", rawTP)
	if ts := strings.TrimSpace(h.Get("tracestate")); len(ts) > 0 && len(ts) <= maxTraceStateLen {
		clean.Set("tracestate", ts)
	}
	return propagation.TraceContext{}.Extract(ctx, propagation.HeaderCarrier(clean)), false
}

// InjectHeaders writes W3C traceparent/tracestate into outbound or response HTTP headers.
func InjectHeaders(ctx context.Context, h http.Header) {
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(h))
}

// GenerateW3CTraceID mints a cryptographically random 32-hex non-zero W3C trace ID.
func GenerateW3CTraceID() string {
	var b [16]byte
	for {
		_, _ = rand.Read(b[:])
		nonZero := false
		for _, v := range b {
			if v != 0 {
				nonZero = true
				break
			}
		}
		if nonZero {
			return hex.EncodeToString(b[:])
		}
	}
}

// IsValidW3CHexID verifies a non-zero lowercase hex ID of exact length n.
func IsValidW3CHexID(s string, n int) bool {
	if len(s) != n {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			nonZero = true
		}
	}
	return nonZero
}

// IsValidTraceParent validates W3C traceparent `00-<32hex>-<16hex>-<2hex>`.
func IsValidTraceParent(raw string) bool {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) != 4 {
		return false
	}
	if parts[0] != "00" || len(parts[3]) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		c := parts[3][i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return IsValidW3CHexID(parts[1], 32) && IsValidW3CHexID(parts[2], 16)
}

type httpBatchProcessor struct {
	serviceName string
	ingestor    BatchIngestor
	logger      *slog.Logger
	observer    SpanExportObserver
	ch          chan SpanRecord
	stopCh      chan struct{}
	wg          sync.WaitGroup
	stopOnce    sync.Once
}

func newHTTPBatchProcessor(serviceName string, ingestor BatchIngestor, logger *slog.Logger, observer SpanExportObserver) *httpBatchProcessor {
	p := &httpBatchProcessor{
		serviceName: serviceName,
		ingestor:    ingestor,
		logger:      logger,
		observer:    observer,
		ch:          make(chan SpanRecord, internalQueueCap),
		stopCh:      make(chan struct{}),
	}
	p.wg.Add(1)
	go p.loop()
	return p
}

func (p *httpBatchProcessor) OnStart(_ context.Context, _ sdktrace.ReadWriteSpan) {}

func (p *httpBatchProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	if s == nil || !s.SpanContext().IsValid() {
		return
	}
	name := s.Name()
	if name == "web-console.http.healthz" || name == "web-console.http.readyz" || name == "web-console.http.metrics" || name == "web-console.http.spa" || name == "web-console.http.traces" {
		return
	}
	rec := toSpanRecord(p.serviceName, s)
	select {
	case p.ch <- rec:
	default:
		if p.observer != nil {
			p.observer("internal", "dropped")
		}
	}
}

func (p *httpBatchProcessor) Shutdown(ctx context.Context) error {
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

func (p *httpBatchProcessor) ForceFlush(_ context.Context) error { return nil }

func (p *httpBatchProcessor) loop() {
	defer p.wg.Done()
	ticker := time.NewTicker(internalFlushPeriod)
	defer ticker.Stop()

	batch := make([]SpanRecord, 0, internalBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		body, err := json.Marshal(map[string]any{"spans": batch})
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err = p.ingestor.IngestTraceBatch(ctx, body)
			cancel()
			if err != nil {
				if p.observer != nil {
					p.observer("internal", "error")
				}
				if p.logger != nil {
					p.logger.Warn("bff_trace_batch_export_failed", "count", len(batch), "error", err.Error())
				}
			} else if p.observer != nil {
				p.observer("internal", "ok")
			}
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

func toSpanRecord(serviceName string, s sdktrace.ReadOnlySpan) SpanRecord {
	sc := s.SpanContext()
	parentID := ""
	if s.Parent().IsValid() {
		parentID = s.Parent().SpanID().String()
	}
	attrs := map[string]any{}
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
	}
	dur := s.EndTime().Sub(s.StartTime()).Microseconds()
	if dur < 0 {
		dur = 0
	}
	return SpanRecord{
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
