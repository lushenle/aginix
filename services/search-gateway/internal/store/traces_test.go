package store

import (
	"strings"
	"testing"
	"time"
)

func TestBuildListTracesQuerySingleMaterializedCTE(t *testing.T) {
	from := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	sqlQuery, args, limit, offset := buildListTracesQuery(TraceListFilter{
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
	if !strings.Contains(sqlQuery, "WITH all_grouped AS MATERIALIZED") {
		t.Fatalf("expected single materialized CTE, got:\n%s", sqlQuery)
	}
	if count := strings.Count(sqlQuery, "GROUP BY trace_id"); count != 1 {
		t.Fatalf("expected exactly 1 GROUP BY trace_id, got %d", count)
	}
	if !strings.Contains(sqlQuery, "FROM total_cnt tc") || !strings.Contains(sqlQuery, "LEFT JOIN paged p ON TRUE") {
		t.Fatalf("expected LEFT JOIN paged so total is preserved when offset >= total")
	}
	// Args: from($1), to($2), tenant_fp($3), service($4), min_duration_us($5), limit+1($6), offset($7)
	if len(args) != 7 {
		t.Fatalf("expected 7 bound args, got %d: %#v", len(args), args)
	}
	if args[4] != int64(250000) || args[5] != 21 || args[6] != 40 {
		t.Fatalf("unexpected tail args: %#v", args[4:])
	}
}
