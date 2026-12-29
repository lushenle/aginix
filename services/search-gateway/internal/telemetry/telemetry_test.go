package telemetry

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"aginix/search-gateway/internal/store"
)

type captureTraceStore struct {
	mu    sync.Mutex
	spans []store.TraceSpanRecord
}

func (c *captureTraceStore) InsertTraceSpans(_ context.Context, spans []store.TraceSpanRecord) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.spans = append(c.spans, spans...)
	return len(spans), nil
}
func (c *captureTraceStore) ListTraces(context.Context, store.TraceListFilter) (store.TraceListPage, error) {
	return store.TraceListPage{}, nil
}
func (c *captureTraceStore) GetTrace(context.Context, string, string) (store.TraceDetail, error) {
	return store.TraceDetail{}, store.ErrTraceNotFound
}
func (c *captureTraceStore) PruneOldTraceSpans(context.Context, time.Duration) (int64, error) {
	return 0, nil
}

func TestIsValidTraceParent(t *testing.T) {
	if !IsValidTraceParent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") {
		t.Fatal("expected valid W3C traceparent to pass")
	}
	invalids := []string{
		"",
		"trace-12345678",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
	}
	for _, raw := range invalids {
		if IsValidTraceParent(raw) {
			t.Fatalf("expected invalid traceparent %q to fail", raw)
		}
	}
}

func TestExtractAndInjectW3CContext(t *testing.T) {
	rt, err := Init(context.Background(), Config{ServiceName: "test-gw", SampleRatio: 1.0}, nil, nil, nil)
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
	defer func() { _ = rt.Shutdown(context.Background()) }()

	inHeaders := http.Header{}
	inHeaders.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	inHeaders.Set("X-Request-Id", "req-abc123")

	ctx, reqID, invalid := ExtractRequestContext(context.Background(), inHeaders)
	if invalid || reqID != "req-abc123" {
		t.Fatalf("unexpected extraction: reqID=%q invalid=%v", reqID, invalid)
	}
	ctx, span := rt.Tracer().Start(ctx, "test.op", trace.WithAttributes(attribute.String("aginix.request_id", reqID)))
	defer span.End()

	out := http.Header{}
	InjectResponseHeaders(ctx, out, reqID)
	if got := out.Get("X-Trace-Id"); got != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("expected propagated trace_id, got %q", got)
	}
	if !IsValidTraceParent(out.Get("traceparent")) {
		t.Fatalf("expected valid traceparent response header, got %q", out.Get("traceparent"))
	}

	// Malformed traceparent must be rejected and flagged.
	bad := http.Header{}
	bad.Set("traceparent", "00-00000000000000000000000000000000-00f067aa0ba902b7-01")
	_, _, badFlag := ExtractRequestContext(context.Background(), bad)
	if !badFlag {
		t.Fatal("expected malformed all-zero traceparent to set invalid flag")
	}
}

func TestInternalProcessorSkipsHealthySnapshotPollButKeepsErrors(t *testing.T) {
	capStore := &captureTraceStore{}
	rt, err := Init(context.Background(), Config{
		ServiceName:       "search-gateway",
		SampleRatio:       1.0,
		TraceStoreEnabled: true,
	}, capStore, nil, nil)
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}

	_, okSpan := rt.Tracer().Start(context.Background(), "search-gateway.http.internal_cp_snapshot")
	okSpan.SetAttributes(attribute.Int("http.status_code", 304))
	okSpan.End()

	_, errSpan := rt.Tracer().Start(context.Background(), "search-gateway.http.internal_cp_snapshot")
	errSpan.SetAttributes(attribute.Int("http.status_code", 503))
	errSpan.SetStatus(codes.Error, "db_error")
	errSpan.End()

	if err := rt.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	capStore.mu.Lock()
	defer capStore.mu.Unlock()
	if len(capStore.spans) != 1 || capStore.spans[0].StatusCode != "error" {
		t.Fatalf("expected only error snapshot span persisted, got %+v", capStore.spans)
	}
}
