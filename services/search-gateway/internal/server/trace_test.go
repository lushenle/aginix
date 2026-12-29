package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/server"
	"aginix/search-gateway/internal/store"
	"aginix/search-gateway/internal/telemetry"
)

type fakeTraceStore struct {
	*fakeStore
	mu    sync.Mutex
	spans map[string][]store.TraceSpanRecord
}

func newFakeTraceStore() *fakeTraceStore {
	return &fakeTraceStore{
		fakeStore: &fakeStore{},
		spans:     map[string][]store.TraceSpanRecord{},
	}
}

func (f *fakeTraceStore) InsertTraceSpans(_ context.Context, spans []store.TraceSpanRecord) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, raw := range spans {
		sp, err := store.ValidateTraceSpan(raw)
		if err != nil {
			return 0, err
		}
		f.spans[sp.TraceID] = append(f.spans[sp.TraceID], sp)
	}
	return len(spans), nil
}

func (f *fakeTraceStore) ListTraces(_ context.Context, filter store.TraceListFilter) (store.TraceListPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]store.TraceSummary, 0)
	for tid, list := range f.spans {
		if filter.TraceID != "" && tid != strings.ToLower(filter.TraceID) {
			continue
		}
		if filter.TenantFP != "" {
			matched := false
			for _, sp := range list {
				if sp.TenantFP == filter.TenantFP {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		items = append(items, store.TraceSummary{
			TraceID:       tid,
			RequestID:     list[0].RequestID,
			RootService:   list[0].ServiceName,
			RootOperation: list[0].OperationName,
			TenantFP:      list[0].TenantFP,
			StatusCode:    list[0].StatusCode,
			StartTimeUs:   list[0].StartTimeUs,
			DurationUs:    list[0].DurationUs,
			SpanCount:     len(list),
			Services:      []string{list[0].ServiceName},
		})
	}
	return store.TraceListPage{Items: items, Total: int64(len(items))}, nil
}

func (f *fakeTraceStore) GetTrace(_ context.Context, traceID string, lockedTenantFP string) (store.TraceDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.spans[strings.ToLower(traceID)]
	if len(list) == 0 {
		return store.TraceDetail{}, store.ErrTraceNotFound
	}
	if lockedTenantFP != "" {
		matched := false
		for _, sp := range list {
			if sp.TenantFP == lockedTenantFP {
				matched = true
				break
			}
		}
		if !matched {
			return store.TraceDetail{}, store.ErrTraceNotFound
		}
	}
	return store.TraceDetail{
		Summary: store.TraceSummary{
			TraceID:       traceID,
			RequestID:     list[0].RequestID,
			RootService:   list[0].ServiceName,
			RootOperation: list[0].OperationName,
			TenantFP:      list[0].TenantFP,
			StatusCode:    list[0].StatusCode,
			SpanCount:     len(list),
			Services:      []string{list[0].ServiceName},
		},
		Spans: list,
	}, nil
}

func (f *fakeTraceStore) PruneOldTraceSpans(context.Context, time.Duration) (int64, error) {
	return 0, nil
}

func TestTraceIngestQueryAndTenantIsolation(t *testing.T) {
	ts := newFakeTraceStore()
	cfg := config.Config{
		SearchAPIKey:   "search-key",
		MaxConcurrency: 8,
		MaxBodyBytes:   1 << 20,
		ControlPlane:   config.ControlPlaneConfig{APIKey: "cp-key"},
		Observability:  config.ObservabilityConfig{SampleRatio: 1.0, TraceStoreEnabled: true, SlowQueryMs: 200},
	}
	rc := server.NewRouterController(cfg, ts, nil, nil, nil)
	defer rc.Close()

	rt, err := telemetry.Init(context.Background(), telemetry.Config{ServiceName: "search-gateway", SampleRatio: 1.0}, nil, nil, nil)
	if err != nil {
		t.Fatalf("init telemetry: %v", err)
	}
	rc.SetTelemetry(rt)

	// 1. Unauthorized batch ingest rejected.
	req := httptest.NewRequest(http.MethodPost, "/internal/v1/traces/batch", bytes.NewBufferString(`{"spans":[]}`))
	rec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer, got %d", rec.Code)
	}

	// 2. Malformed trace_id rejected with 400.
	badBody := `{"spans":[{"trace_id":"not-hex","span_id":"00f067aa0ba902b7","service_name":"aginix","operation_name":"op","start_time_us":1000,"duration_us":10}]}`
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/traces/batch", bytes.NewBufferString(badBody))
	req.Header.Set("Authorization", "Bearer cp-key")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed trace_id, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Valid span batch accepted and tenant-isolated on GET.
	tid := "4bf92f3577b34da6a3ce929d0e0e4736"
	// Include disallowed sensitive attributes (`raw_query`, `authorization`) to verify storage-boundary stripping.
	goodBody := `{"spans":[{"trace_id":"` + tid + `","span_id":"00f067aa0ba902b7","request_id":"req-1","service_name":"aginix","operation_name":"aginix.http.search","span_kind":"server","tenant_fp":"h:tenant-a","status_code":"ok","start_time_us":1700000000000000,"duration_us":42000,"attributes":{"aginix.hit_count":3,"raw_query":"secret-user-pii","authorization":"Bearer leaked"}}]}`
	req = httptest.NewRequest(http.MethodPost, "/internal/v1/traces/batch", bytes.NewBufferString(goodBody))
	req.Header.Set("Authorization", "Bearer cp-key")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid trace batch, got %d: %s", rec.Code, rec.Body.String())
	}

	// Cross-tenant GET must return 404.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/traces/"+tid+"?tenant_fp=h:tenant-b", nil)
	req.Header.Set("Authorization", "Bearer cp-key")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant trace lookup, got %d", rec.Code)
	}

	// Same-tenant GET succeeds.
	req = httptest.NewRequest(http.MethodGet, "/internal/v1/traces/"+tid+"?tenant_fp=h:tenant-a", nil)
	req.Header.Set("Authorization", "Bearer cp-key")
	rec = httptest.NewRecorder()
	rc.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-tenant trace lookup, got %d", rec.Code)
	}
	var detail store.TraceDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil || len(detail.Spans) != 1 {
		t.Fatalf("unexpected trace detail: err=%v spans=%d", err, len(detail.Spans))
	}
	if _, leaked := detail.Spans[0].Attributes["raw_query"]; leaked {
		t.Fatalf("disallowed attribute raw_query must be stripped at storage boundary: %+v", detail.Spans[0].Attributes)
	}
	if _, leaked := detail.Spans[0].Attributes["authorization"]; leaked {
		t.Fatalf("disallowed attribute authorization must be stripped at storage boundary: %+v", detail.Spans[0].Attributes)
	}
	if detail.Spans[0].Attributes["aginix.hit_count"] == nil {
		t.Fatalf("expected allowlisted attribute aginix.hit_count to be preserved: %+v", detail.Spans[0].Attributes)
	}

	// 4. W3C traceparent propagates and echoes on /v1/query, and /metrics includes new stage histogram.
	qReq := httptest.NewRequest(http.MethodPost, "/v1/query", bytes.NewBufferString(`{"query":"rust","tenant_id":"t1","data_scopes":["docs"]}`))
	qReq.Header.Set("Authorization", "Bearer search-key")
	qReq.Header.Set("traceparent", "00-"+tid+"-00f067aa0ba902b7-01")
	qReq.Header.Set("X-Request-Id", "req-query-1")
	qRec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(qRec, qReq)
	if qRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on query, got %d", qRec.Code)
	}
	if qRec.Header().Get("X-Trace-Id") != tid {
		t.Fatalf("expected echoed W3C trace_id %q, got %q", tid, qRec.Header().Get("X-Trace-Id"))
	}
	if qRec.Header().Get("X-Request-Id") != "req-query-1" {
		t.Fatalf("expected echoed request_id, got %q", qRec.Header().Get("X-Request-Id"))
	}

	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mReq.Header.Set("Accept", "application/openmetrics-text; version=1.0.0")
	mRec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "search_gateway_query_stage_duration_seconds") {
		t.Fatalf("expected query stage histogram in /metrics, status=%d", mRec.Code)
	}

	// 5. Oversized trace offset is rejected with 400.
	badOffReq := httptest.NewRequest(http.MethodGet, "/internal/v1/traces?offset=100001", nil)
	badOffReq.Header.Set("Authorization", "Bearer cp-key")
	badOffRec := httptest.NewRecorder()
	rc.Engine.ServeHTTP(badOffRec, badOffReq)
	if badOffRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized trace offset, got %d", badOffRec.Code)
	}
}
