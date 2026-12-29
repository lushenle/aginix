package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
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

	batch := &pgx.Batch{}
	validCount := 0
	for _, raw := range spans {
		sp, err := ValidateTraceSpan(raw)
		if err != nil {
			return 0, err
		}
		attrBytes, err := json.Marshal(sp.Attributes)
		if err != nil || len(attrBytes) > maxAttrJSONBytes {
			attrBytes = []byte("{}")
		}
		batch.Queue(`
			INSERT INTO trace_spans (
				trace_id, span_id, parent_span_id, request_id,
				service_name, operation_name, span_kind, tenant_fp,
				status_code, http_status, start_time_us, duration_us,
				attributes_json
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			ON CONFLICT (trace_id, span_id) DO NOTHING
		`,
			sp.TraceID, sp.SpanID, sp.ParentSpanID, sp.RequestID,
			sp.ServiceName, sp.OperationName, sp.SpanKind, sp.TenantFP,
			sp.StatusCode, sp.HTTPStatus, sp.StartTimeUs, sp.DurationUs,
			attrBytes,
		)
		validCount++
	}

	br := s.pool.SendBatch(ctx, batch)
	defer br.Close()
	for i := 0; i < validCount; i++ {
		if _, err := br.Exec(); err != nil {
			return 0, err
		}
	}
	return validCount, nil
}

// ListTraces returns paginated trace summaries matching the provided filters.
func (s *PostgresStore) ListTraces(ctx context.Context, filter TraceListFilter) (TraceListPage, error) {
	sqlQuery, args, limit, offset := buildListTracesQuery(filter)

	rows, err := s.pool.Query(ctx, sqlQuery, args...)
	if err != nil {
		return TraceListPage{}, err
	}
	defer rows.Close()

	var total int64
	items := make([]TraceSummary, 0, limit)
	for rows.Next() {
		var (
			rowTotal int64
			traceID  *string
			item     TraceSummary
		)
		if err := rows.Scan(
			&rowTotal,
			&traceID,
			&item.RequestID,
			&item.RootService,
			&item.RootOperation,
			&item.TenantFP,
			&item.StatusCode,
			&item.HTTPStatus,
			&item.StartTimeUs,
			&item.DurationUs,
			&item.SpanCount,
			&item.ErrorCount,
			&item.Services,
		); err != nil {
			return TraceListPage{}, err
		}
		total = rowTotal
		if traceID == nil {
			continue
		}
		item.TraceID = *traceID
		if item.Services == nil {
			item.Services = []string{}
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return TraceListPage{}, err
	}

	var nextOffset *int
	if len(items) > limit {
		items = items[:limit]
		next := offset + limit
		nextOffset = &next
	}
	return TraceListPage{Items: items, Total: total, NextOffset: nextOffset}, nil
}

// buildListTracesQuery constructs a single-snapshot materialized CTE query that computes both
// the filtered trace total and the requested page without scanning or aggregating trace_spans twice.
func buildListTracesQuery(filter TraceListFilter) (string, []any, int, int) {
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

	var args []any
	var where []string
	var fromArg, toArg string
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if !filter.From.IsZero() {
		fromArg = addArg(filter.From.UTC())
		where = append(where, "created_at >= "+fromArg)
	}
	if !filter.To.IsZero() {
		toArg = addArg(filter.To.UTC())
		where = append(where, "created_at <= "+toArg)
	}
	if tid := strings.ToLower(strings.TrimSpace(filter.TraceID)); tid != "" {
		where = append(where, "trace_id = "+addArg(tid))
	}
	if rid := strings.TrimSpace(filter.RequestID); rid != "" {
		where = append(where, "request_id = "+addArg(rid))
	}
	if tfp := strings.TrimSpace(filter.TenantFP); tfp != "" {
		// Authorize full trace_ids belonging to this tenant within the requested time window
		// so idx_trace_spans_tenant_created (tenant_fp, created_at DESC) bounds the scan.
		subWhere := []string{"tenant_fp = " + addArg(tfp)}
		if fromArg != "" {
			subWhere = append(subWhere, "created_at >= "+fromArg)
		}
		if toArg != "" {
			subWhere = append(subWhere, "created_at <= "+toArg)
		}
		where = append(where, "trace_id IN (SELECT DISTINCT trace_id FROM trace_spans WHERE "+strings.Join(subWhere, " AND ")+")")
	}

	whereClause := ""
	if len(where) > 0 {
		whereClause = "WHERE " + strings.Join(where, " AND ")
	}

	var having []string
	if svc := strings.TrimSpace(filter.ServiceName); svc != "" {
		having = append(having, addArg(svc)+" = ANY(ARRAY_AGG(DISTINCT service_name))")
	}
	if st := strings.ToLower(strings.TrimSpace(filter.StatusCode)); st != "" {
		if st == "error" {
			having = append(having, "COUNT(*) FILTER (WHERE status_code <> 'ok') > 0")
		} else if st == "ok" {
			having = append(having, "COUNT(*) FILTER (WHERE status_code <> 'ok') = 0")
		}
	}
	if filter.MinDurationMs > 0 {
		having = append(having, "(MAX(start_time_us + duration_us) - MIN(start_time_us)) >= "+addArg(filter.MinDurationMs*1000))
	}
	havingClause := ""
	if len(having) > 0 {
		havingClause = "HAVING " + strings.Join(having, " AND ")
	}

	limitArg := addArg(limit + 1)
	offsetArg := addArg(offset)

	sqlQuery := fmt.Sprintf(`
		WITH all_grouped AS MATERIALIZED (
			SELECT
				trace_id,
				COALESCE(MAX(NULLIF(request_id, '')), '') AS request_id,
				COALESCE(MAX(NULLIF(tenant_fp, '')), '') AS tenant_fp,
				MIN(start_time_us) AS start_time_us,
				GREATEST(0, MAX(start_time_us + duration_us) - MIN(start_time_us)) AS duration_us,
				COUNT(*)::int AS span_count,
				(COUNT(*) FILTER (WHERE status_code <> 'ok'))::int AS error_count,
				ARRAY_AGG(DISTINCT service_name ORDER BY service_name) AS services
			FROM trace_spans
			%s
			GROUP BY trace_id
			%s
		),
		total_cnt AS (
			SELECT COUNT(*)::bigint AS total_count FROM all_grouped
		),
		paged AS (
			SELECT *
			FROM all_grouped
			ORDER BY start_time_us DESC
			LIMIT %s OFFSET %s
		)
		SELECT
			tc.total_count,
			p.trace_id,
			COALESCE(p.request_id, '') AS request_id,
			COALESCE(r.service_name, '') AS root_service,
			COALESCE(r.operation_name, '') AS root_operation,
			COALESCE(p.tenant_fp, '') AS tenant_fp,
			CASE WHEN COALESCE(p.error_count, 0) > 0 THEN 'error' ELSE 'ok' END AS status_code,
			r.http_status,
			COALESCE(p.start_time_us, 0) AS start_time_us,
			COALESCE(p.duration_us, 0) AS duration_us,
			COALESCE(p.span_count, 0) AS span_count,
			COALESCE(p.error_count, 0) AS error_count,
			COALESCE(p.services, ARRAY[]::text[]) AS services
		FROM total_cnt tc
		LEFT JOIN paged p ON TRUE
		LEFT JOIN LATERAL (
			SELECT service_name, operation_name, http_status
			FROM trace_spans s
			WHERE s.trace_id = p.trace_id
			ORDER BY (s.parent_span_id = '') DESC, s.start_time_us ASC
			LIMIT 1
		) r ON p.trace_id IS NOT NULL
		ORDER BY p.start_time_us DESC NULLS LAST
	`, whereClause, havingClause, limitArg, offsetArg)

	return sqlQuery, args, limit, offset
}

// GetTrace loads all redacted spans for one trace_id, enforcing tenant isolation when lockedTenantFP is non-empty.
func (s *PostgresStore) GetTrace(ctx context.Context, traceID string, lockedTenantFP string) (TraceDetail, error) {
	tid := strings.ToLower(strings.TrimSpace(traceID))
	if !isValidHexID(tid, 32) {
		return TraceDetail{}, ErrTraceNotFound
	}

	rows, err := s.pool.Query(ctx, `
		SELECT
			trace_id, span_id, parent_span_id, request_id,
			service_name, operation_name, span_kind, tenant_fp,
			status_code, http_status, start_time_us, duration_us,
			attributes_json
		FROM trace_spans
		WHERE trace_id = $1
		ORDER BY start_time_us ASC, span_id ASC
		LIMIT $2
	`, tid, maxTraceDetailSpans)
	if err != nil {
		return TraceDetail{}, err
	}
	defer rows.Close()

	spans := make([]TraceSpanRecord, 0, 16)
	serviceSet := map[string]struct{}{}
	var (
		minStart   int64
		maxEnd     int64
		errorCount int
		requestID  string
		tenantFP   string
		rootSpan   *TraceSpanRecord
	)
	for rows.Next() {
		var (
			sp        TraceSpanRecord
			attrBytes []byte
		)
		if err := rows.Scan(
			&sp.TraceID,
			&sp.SpanID,
			&sp.ParentSpanID,
			&sp.RequestID,
			&sp.ServiceName,
			&sp.OperationName,
			&sp.SpanKind,
			&sp.TenantFP,
			&sp.StatusCode,
			&sp.HTTPStatus,
			&sp.StartTimeUs,
			&sp.DurationUs,
			&attrBytes,
		); err != nil {
			return TraceDetail{}, err
		}
		sp.Attributes = map[string]any{}
		if len(attrBytes) > 0 {
			_ = json.Unmarshal(attrBytes, &sp.Attributes)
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
	if err := rows.Err(); err != nil {
		return TraceDetail{}, err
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
	tag, err := s.pool.Exec(ctx, `DELETE FROM trace_spans WHERE created_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
