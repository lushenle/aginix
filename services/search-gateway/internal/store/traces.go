package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"aginix/search-gateway/internal/store/db"
)

const (
	maxTraceBatchSpans  = 500
	maxTraceListLimit   = 100
	maxTraceDetailSpans = 1000
	maxAttrJSONBytes    = 8 * 1024
	maxAttrStringRunes  = 128
)

// allowedPersistedSpanAttributes enforces defense-in-depth attribute redaction at the storage boundary.
var allowedPersistedSpanAttributes = map[string]struct{}{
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
	"aginix.backend":             {},
	"aginix.response_bytes":      {},
	"aginix.upstream":            {},
	"aginix.db_pool":             {},
	"aginix.rows":                {},
	"aginix.slow_query":          {},
	"aginix.invalid_traceparent": {},
}

// ErrTraceNotFound is returned when a trace does not exist or is outside the caller's tenant boundary.
var ErrTraceNotFound = errors.New("trace not found")

// TraceSpanRecord is one redacted distributed span persisted for diagnostics.
type TraceSpanRecord struct {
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

// TraceSummary aggregates spans belonging to a single distributed trace_id.
type TraceSummary struct {
	TraceID       string   `json:"trace_id"`
	RequestID     string   `json:"request_id"`
	RootService   string   `json:"root_service"`
	RootOperation string   `json:"root_operation"`
	TenantFP      string   `json:"tenant_fp"`
	StatusCode    string   `json:"status_code"`
	HTTPStatus    *int     `json:"http_status,omitempty"`
	StartTimeUs   int64    `json:"start_time_us"`
	DurationUs    int64    `json:"duration_us"`
	SpanCount     int      `json:"span_count"`
	ErrorCount    int      `json:"error_count"`
	Services      []string `json:"services"`
}

// TraceListFilter defines query constraints for listing traces.
type TraceListFilter struct {
	From          time.Time
	To            time.Time
	TraceID       string
	RequestID     string
	ServiceName   string
	StatusCode    string
	TenantFP      string
	MinDurationMs int64
	Limit         int
	Offset        int
}

// TraceListPage is one paginated slice of trace summaries.
type TraceListPage struct {
	Items      []TraceSummary `json:"items"`
	Total      int64          `json:"total"`
	NextOffset *int           `json:"next_offset,omitempty"`
}

// TraceDetail contains all redacted spans for a single trace_id.
type TraceDetail struct {
	Summary TraceSummary      `json:"summary"`
	Spans   []TraceSpanRecord `json:"spans"`
}

// TraceStore defines persistence and query operations for redacted trace spans.
type TraceStore interface {
	InsertTraceSpans(ctx context.Context, spans []TraceSpanRecord) (int, error)
	ListTraces(ctx context.Context, filter TraceListFilter) (TraceListPage, error)
	GetTrace(ctx context.Context, traceID string, lockedTenantFP string) (TraceDetail, error)
	PruneOldTraceSpans(ctx context.Context, retention time.Duration) (int64, error)
}

// ValidateTraceSpan validates and normalizes a span before persistence.
func ValidateTraceSpan(in TraceSpanRecord) (TraceSpanRecord, error) {
	in.TraceID = strings.ToLower(strings.TrimSpace(in.TraceID))
	in.SpanID = strings.ToLower(strings.TrimSpace(in.SpanID))
	in.ParentSpanID = strings.ToLower(strings.TrimSpace(in.ParentSpanID))
	in.RequestID = strings.TrimSpace(in.RequestID)
	in.ServiceName = strings.TrimSpace(in.ServiceName)
	in.OperationName = strings.TrimSpace(in.OperationName)
	in.SpanKind = strings.ToLower(strings.TrimSpace(in.SpanKind))
	in.TenantFP = strings.TrimSpace(in.TenantFP)
	in.StatusCode = strings.ToLower(strings.TrimSpace(in.StatusCode))

	if !isValidHexID(in.TraceID, 32) {
		return TraceSpanRecord{}, fmt.Errorf("%w: trace_id must be 32 lowercase hex chars", ErrInvalidControlPlaneInput)
	}
	if !isValidHexID(in.SpanID, 16) {
		return TraceSpanRecord{}, fmt.Errorf("%w: span_id must be 16 lowercase hex chars", ErrInvalidControlPlaneInput)
	}
	if in.ParentSpanID != "" && !isValidHexID(in.ParentSpanID, 16) {
		return TraceSpanRecord{}, fmt.Errorf("%w: parent_span_id must be empty or 16 lowercase hex chars", ErrInvalidControlPlaneInput)
	}
	if in.ServiceName == "" || len(in.ServiceName) > 64 {
		return TraceSpanRecord{}, fmt.Errorf("%w: service_name must be 1..=64 chars", ErrInvalidControlPlaneInput)
	}
	if in.OperationName == "" || len(in.OperationName) > 128 {
		return TraceSpanRecord{}, fmt.Errorf("%w: operation_name must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	if len(in.RequestID) > 128 || len(in.TenantFP) > 128 {
		return TraceSpanRecord{}, fmt.Errorf("%w: request_id/tenant_fp exceeds 128 chars", ErrInvalidControlPlaneInput)
	}
	if in.HTTPStatus != nil && (*in.HTTPStatus < math.MinInt32 || *in.HTTPStatus > math.MaxInt32) {
		return TraceSpanRecord{}, fmt.Errorf("%w: http_status out of int32 range", ErrInvalidControlPlaneInput)
	}
	switch in.SpanKind {
	case "", "internal", "server", "client", "producer", "consumer":
		if in.SpanKind == "" {
			in.SpanKind = "internal"
		}
	default:
		in.SpanKind = "internal"
	}
	switch in.StatusCode {
	case "", "ok", "error", "timeout", "cancelled":
		if in.StatusCode == "" {
			in.StatusCode = "ok"
		}
	default:
		in.StatusCode = "error"
	}
	if in.DurationUs < 0 {
		in.DurationUs = 0
	}
	if in.StartTimeUs < 0 {
		in.StartTimeUs = 0
	}
	cleanAttrs := make(map[string]any, len(in.Attributes))
	for k, v := range in.Attributes {
		if _, allowed := allowedPersistedSpanAttributes[k]; !allowed {
			continue
		}
		switch tv := v.(type) {
		case string:
			runes := []rune(tv)
			if len(runes) > maxAttrStringRunes {
				tv = string(runes[:maxAttrStringRunes])
			}
			cleanAttrs[k] = tv
		case float64, int, int64, bool:
			cleanAttrs[k] = tv
		}
	}
	in.Attributes = cleanAttrs
	return in, nil
}

func isValidHexID(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

// InsertTraceSpans persists a validated batch of redacted trace spans idempotently.
func (s *PostgresStore) InsertTraceSpans(ctx context.Context, spans []TraceSpanRecord) (int, error) {
	if len(spans) == 0 {
		return 0, nil
	}
	if len(spans) > maxTraceBatchSpans {
		return 0, fmt.Errorf("%w: trace span batch exceeds %d", ErrInvalidControlPlaneInput, maxTraceBatchSpans)
	}

	params := make([]db.InsertTraceSpansBatchParams, 0, len(spans))
	for _, raw := range spans {
		sp, err := ValidateTraceSpan(raw)
		if err != nil {
			return 0, err
		}
		attrBytes, err := json.Marshal(sp.Attributes)
		if err != nil || len(attrBytes) > maxAttrJSONBytes {
			attrBytes = []byte("{}")
		}
		params = append(params, db.InsertTraceSpansBatchParams{
			TraceID:        sp.TraceID,
			SpanID:         sp.SpanID,
			ParentSpanID:   sp.ParentSpanID,
			RequestID:      sp.RequestID,
			ServiceName:    sp.ServiceName,
			OperationName:  sp.OperationName,
			SpanKind:       sp.SpanKind,
			TenantFp:       sp.TenantFP,
			StatusCode:     sp.StatusCode,
			HttpStatus:     pgInt4FromPtr(sp.HTTPStatus),
			StartTimeUs:    sp.StartTimeUs,
			DurationUs:     sp.DurationUs,
			AttributesJson: attrBytes,
		})
	}

	var batchErr error
	results := s.queries.InsertTraceSpansBatch(ctx, params)
	results.Exec(func(_ int, err error) {
		if err != nil && batchErr == nil {
			batchErr = err
		}
	})
	if err := results.Close(); err != nil && batchErr == nil {
		batchErr = err
	}
	if batchErr != nil {
		return 0, batchErr
	}
	return len(params), nil
}

func buildListTracesParams(filter TraceListFilter) (db.ListTracesParams, int, int) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 30
	}
	if limit > maxTraceListLimit {
		limit = maxTraceListLimit
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	p := db.ListTracesParams{
		PageLimit:  int32(limit + 1),
		PageOffset: int32(offset),
	}
	if !filter.From.IsZero() {
		t := filter.From.UTC()
		p.FromTs = &t
	}
	if !filter.To.IsZero() {
		t := filter.To.UTC()
		p.ToTs = &t
	}
	if tid := strings.ToLower(strings.TrimSpace(filter.TraceID)); tid != "" {
		p.TraceID = pgtype.Text{String: tid, Valid: true}
	}
	if rid := strings.TrimSpace(filter.RequestID); rid != "" {
		p.RequestID = pgtype.Text{String: rid, Valid: true}
	}
	if tfp := strings.TrimSpace(filter.TenantFP); tfp != "" {
		p.TenantFp = pgtype.Text{String: tfp, Valid: true}
	}
	if svc := strings.TrimSpace(filter.ServiceName); svc != "" {
		p.ServiceName = pgtype.Text{String: svc, Valid: true}
	}
	if st := strings.ToLower(strings.TrimSpace(filter.StatusCode)); st != "" {
		if st == "error" || st == "ok" {
			p.StatusCode = pgtype.Text{String: st, Valid: true}
		}
	}
	if filter.MinDurationMs > 0 {
		p.MinDurationUs = pgtype.Int8{Int64: filter.MinDurationMs * 1000, Valid: true}
	}
	return p, limit, offset
}

// ListTraces returns paginated trace summaries matching the provided filters.
func (s *PostgresStore) ListTraces(ctx context.Context, filter TraceListFilter) (TraceListPage, error) {
	params, limit, offset := buildListTracesParams(filter)
	rows, err := s.queries.ListTraces(ctx, params)
	if err != nil {
		return TraceListPage{}, err
	}

	var total int64
	items := make([]TraceSummary, 0, limit)
	for _, row := range rows {
		total = row.TotalCount
		if !row.TraceID.Valid {
			continue
		}
		services := row.Services
		if services == nil {
			services = []string{}
		}
		items = append(items, TraceSummary{
			TraceID:       row.TraceID.String,
			RequestID:     row.RequestID,
			RootService:   row.RootService,
			RootOperation: row.RootOperation,
			TenantFP:      row.TenantFp,
			StatusCode:    row.StatusCode,
			HTTPStatus:    intPtrFromPgInt4(row.HttpStatus),
			StartTimeUs:   row.StartTimeUs,
			DurationUs:    row.DurationUs,
			SpanCount:     int(row.SpanCount),
			ErrorCount:    int(row.ErrorCount),
			Services:      services,
		})
	}

	var nextOffset *int
	if len(items) > limit {
		items = items[:limit]
		next := offset + limit
		nextOffset = &next
	}
	return TraceListPage{Items: items, Total: total, NextOffset: nextOffset}, nil
}

// GetTrace loads all redacted spans for one trace_id, enforcing tenant isolation when lockedTenantFP is non-empty.
func (s *PostgresStore) GetTrace(ctx context.Context, traceID string, lockedTenantFP string) (TraceDetail, error) {
	tid := strings.ToLower(strings.TrimSpace(traceID))
	if !isValidHexID(tid, 32) {
		return TraceDetail{}, ErrTraceNotFound
	}

	dbRows, err := s.queries.ListTraceSpansByTraceID(ctx, db.ListTraceSpansByTraceIDParams{
		TraceID:   tid,
		PageLimit: int32(maxTraceDetailSpans),
	})
	if err != nil {
		return TraceDetail{}, err
	}

	spans := make([]TraceSpanRecord, 0, len(dbRows))
	serviceSet := map[string]struct{}{}
	var (
		minStart   int64
		maxEnd     int64
		errorCount int
		requestID  string
		tenantFP   string
		rootSpan   *TraceSpanRecord
	)
	for _, row := range dbRows {
		var httpStatus *int
		if row.HttpStatus.Valid {
			v := int(row.HttpStatus.Int32)
			httpStatus = &v
		}
		sp := TraceSpanRecord{
			TraceID:       row.TraceID,
			SpanID:        row.SpanID,
			ParentSpanID:  row.ParentSpanID,
			RequestID:     row.RequestID,
			ServiceName:   row.ServiceName,
			OperationName: row.OperationName,
			SpanKind:      row.SpanKind,
			TenantFP:      row.TenantFp,
			StatusCode:    row.StatusCode,
			HTTPStatus:    httpStatus,
			StartTimeUs:   row.StartTimeUs,
			DurationUs:    row.DurationUs,
			Attributes:    map[string]any{},
		}
		if len(row.AttributesJson) > 0 {
			_ = json.Unmarshal(row.AttributesJson, &sp.Attributes)
		}
		if len(spans) == 0 || sp.StartTimeUs < minStart {
			minStart = sp.StartTimeUs
		}
		if end := sp.StartTimeUs + sp.DurationUs; end > maxEnd {
			maxEnd = end
		}
		if sp.StatusCode != "ok" {
			errorCount++
		}
		if requestID == "" && sp.RequestID != "" {
			requestID = sp.RequestID
		}
		if tenantFP == "" && sp.TenantFP != "" {
			tenantFP = sp.TenantFP
		}
		serviceSet[sp.ServiceName] = struct{}{}
		spans = append(spans, sp)
		if rootSpan == nil || (rootSpan.ParentSpanID != "" && sp.ParentSpanID == "") {
			cp := sp
			rootSpan = &cp
		}
	}
	if len(spans) == 0 {
		return TraceDetail{}, ErrTraceNotFound
	}

	locked := strings.TrimSpace(lockedTenantFP)
	if locked != "" {
		matchedTenant := false
		for _, sp := range spans {
			if sp.TenantFP == locked {
				matchedTenant = true
				break
			}
		}
		if !matchedTenant {
			return TraceDetail{}, ErrTraceNotFound
		}
	}

	services := make([]string, 0, len(serviceSet))
	for svc := range serviceSet {
		services = append(services, svc)
	}
	// Deterministic sort
	for i := 0; i < len(services); i++ {
		for j := i + 1; j < len(services); j++ {
			if services[j] < services[i] {
				services[i], services[j] = services[j], services[i]
			}
		}
	}

	statusCode := "ok"
	if errorCount > 0 {
		statusCode = "error"
	}
	summary := TraceSummary{
		TraceID:     tid,
		RequestID:   requestID,
		TenantFP:    tenantFP,
		StatusCode:  statusCode,
		StartTimeUs: minStart,
		DurationUs:  max(int64(0), maxEnd-minStart),
		SpanCount:   len(spans),
		ErrorCount:  errorCount,
		Services:    services,
	}
	if rootSpan != nil {
		summary.RootService = rootSpan.ServiceName
		summary.RootOperation = rootSpan.OperationName
		summary.HTTPStatus = rootSpan.HTTPStatus
	}
	return TraceDetail{Summary: summary, Spans: spans}, nil
}

// PruneOldTraceSpans deletes expired trace spans older than retention.
func (s *PostgresStore) PruneOldTraceSpans(ctx context.Context, retention time.Duration) (int64, error) {
	if retention <= 0 {
		retention = 7 * 24 * time.Hour
	}
	cutoff := time.Now().UTC().Add(-retention)
	affected, err := s.queries.DeleteExpiredTraceSpans(ctx, cutoff)
	if err != nil {
		return 0, err
	}
	return affected, nil
}
