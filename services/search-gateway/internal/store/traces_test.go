package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildListTracesQuerySingleMaterializedCTE(t *testing.T) {
	from := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	params, limit, offset := buildListTracesParams(TraceListFilter{
		From:          from,
		To:            to,
		TenantFP:      "h:tenant-a",
		ServiceName:   "aginix",
		StatusCode:    "error",
		MinDurationMs: 250,
		Limit:         20,
		Offset:        40,
	})

	if limit != 20 || offset != 40 {
		t.Fatalf("unexpected limit=%d offset=%d", limit, offset)
	}
	if params.MinDurationUs.Int64 != 250000 || params.PageLimit != 21 || params.PageOffset != 40 {
		t.Fatalf("unexpected params: %+v", params)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "sql", "queries", "traces.sql"))
	if err != nil {
		t.Fatalf("read traces.sql: %v", err)
	}
	sqlQuery := string(raw)
	if !strings.Contains(sqlQuery, "WITH all_grouped AS MATERIALIZED") {
		t.Fatalf("expected single materialized CTE in traces.sql")
	}
	if count := strings.Count(sqlQuery, "GROUP BY trace_id"); count != 1 {
		t.Fatalf("expected exactly 1 GROUP BY trace_id, got %d", count)
	}
	if !strings.Contains(sqlQuery, "FROM total_cnt tc") || !strings.Contains(sqlQuery, "LEFT JOIN paged p ON TRUE") {
		t.Fatalf("expected LEFT JOIN paged so total is preserved when offset >= total")
	}
}
