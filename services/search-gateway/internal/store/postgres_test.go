package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/store"
)

func TestEscapeLike(t *testing.T) {
	if got := store.EscapeLike(`a%b_c\d`); got != `a\%b\_c\\d` {
		t.Fatalf("unexpected EscapeLike: %q", got)
	}
}

func TestBuildPoolConfigPgBouncerCompat(t *testing.T) {
	dsn := "postgresql://aginix@postgres:5432/aginix"

	stdCfg, err := store.BuildPoolConfig(dsn, "pw#1", 2, 10, 4*time.Second, 3000, false)
	if err != nil {
		t.Fatalf("BuildPoolConfig(false) failed: %v", err)
	}
	if stdCfg.MinConns != 2 || stdCfg.MaxConns != 10 {
		t.Fatalf("unexpected pool bounds: %d..%d", stdCfg.MinConns, stdCfg.MaxConns)
	}
	if stdCfg.ConnConfig.Password != "pw#1" {
		t.Fatalf("expected password override to be applied")
	}
	if stdCfg.ConnConfig.ConnectTimeout != 4*time.Second {
		t.Fatalf("unexpected connect timeout: %v", stdCfg.ConnConfig.ConnectTimeout)
	}
	if stdCfg.ConnConfig.RuntimeParams["statement_timeout"] != "3000" {
		t.Fatalf("unexpected statement_timeout: %q", stdCfg.ConnConfig.RuntimeParams["statement_timeout"])
	}
	if stdCfg.ConnConfig.DefaultQueryExecMode == pgx.QueryExecModeSimpleProtocol {
		t.Fatalf("expected default query exec mode when pgbouncer_compat=false")
	}

	pgbCfg, err := store.BuildPoolConfig(dsn, "", 1, 4, 3*time.Second, 2000, true)
	if err != nil {
		t.Fatalf("BuildPoolConfig(true) failed: %v", err)
	}
	if pgbCfg.ConnConfig.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		t.Fatalf("expected QueryExecModeSimpleProtocol when pgbouncer_compat=true, got %v", pgbCfg.ConnConfig.DefaultQueryExecMode)
	}
	if pgbCfg.ConnConfig.RuntimeParams["statement_timeout"] != "2000" {
		t.Fatalf("unexpected statement_timeout: %q", pgbCfg.ConnConfig.RuntimeParams["statement_timeout"])
	}

	if _, err := store.BuildPoolConfig("", "", 1, 4, 3*time.Second, 2000, false); err == nil {
		t.Fatal("expected error for empty DATABASE_URL")
	}
	if _, err := store.BuildPoolConfig("://invalid-dsn", "", 1, 4, 3*time.Second, 2000, false); err == nil {
		t.Fatal("expected error for invalid DATABASE_URL")
	}
	if _, err := store.BuildPoolConfig(dsn, "", 5, 4, 3*time.Second, 2000, false); err == nil {
		t.Fatal("expected error for minConns > maxConns")
	}
	if _, err := store.BuildPoolConfig(dsn, "", 1, 4, 0, 2000, false); err == nil {
		t.Fatal("expected error for non-positive connect timeout")
	}
	if _, err := store.BuildPoolConfig(dsn, "", 1, 4, 3*time.Second, 50, false); err == nil {
		t.Fatal("expected error for statement_timeout < 100")
	}
}

func TestValidateAuditEventRecord(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	validBase := func() store.AuditEventRecord {
		return store.AuditEventRecord{
			EventID:            "evt-01J9Z1234567890",
			Kind:               "authorization",
			Outcome:            "allowed",
			RequestID:          "req-123",
			TraceID:            "trace-456",
			TenantFingerprint:  strPtr("hmac-tenant-abc"),
			SubjectFingerprint: strPtr("hmac-subject-def"),
			PolicyVersion:      strPtr("v1"),
			Operation:          "oauth.callback",
			Reason:             "session_issued",
			RelatedEventID:     strPtr("evt-01J9Z0000000000"),
		}
	}

	if err := store.ValidateAuditEventRecord(validBase()); err != nil {
		t.Fatalf("expected valid audit record to pass, got %v", err)
	}

	// All allowed kinds & outcomes with nil optional fields and boundary 256-byte values.
	rec256 := store.AuditEventRecord{
		EventID:   strings.Repeat("a", 256),
		Kind:      "release",
		Outcome:   "failed",
		RequestID: "req-1",
		TraceID:   "trace-1",
		Operation: "oauth.logout",
		Reason:    strings.Repeat("r", 256),
	}
	if err := store.ValidateAuditEventRecord(rec256); err != nil {
		t.Fatalf("expected 256-byte audit record to pass, got %v", err)
	}
	for _, kind := range []string{"authorization", "denial", "confirmation", "mutation", "release"} {
		for _, outcome := range []string{"allowed", "denied", "succeeded", "failed"} {
			r := validBase()
			r.Kind = kind
			r.Outcome = outcome
			if err := store.ValidateAuditEventRecord(r); err != nil {
				t.Fatalf("expected kind=%q outcome=%q to pass, got %v", kind, outcome, err)
			}
		}
	}

	badCases := []struct {
		name   string
		mutate func(*store.AuditEventRecord)
	}{
		{"blank event_id", func(r *store.AuditEventRecord) { r.EventID = "   " }},
		{"blank request_id", func(r *store.AuditEventRecord) { r.RequestID = "" }},
		{"blank trace_id", func(r *store.AuditEventRecord) { r.TraceID = "" }},
		{"blank operation", func(r *store.AuditEventRecord) { r.Operation = "" }},
		{"blank reason", func(r *store.AuditEventRecord) { r.Reason = "" }},
		{"invalid kind", func(r *store.AuditEventRecord) { r.Kind = "audit" }},
		{"invalid outcome", func(r *store.AuditEventRecord) { r.Outcome = "ok" }},
		{"oversized event_id", func(r *store.AuditEventRecord) { r.EventID = strings.Repeat("x", 257) }},
		{"oversized reason", func(r *store.AuditEventRecord) { r.Reason = strings.Repeat("x", 257) }},
		{"oversized optional tenant_fingerprint", func(r *store.AuditEventRecord) { r.TenantFingerprint = strPtr(strings.Repeat("t", 257)) }},
		{"blank optional subject_fingerprint", func(r *store.AuditEventRecord) { r.SubjectFingerprint = strPtr("  ") }},
		{"newline control char in reason", func(r *store.AuditEventRecord) { r.Reason = "bad\nreason" }},
		{"null control char in operation", func(r *store.AuditEventRecord) { r.Operation = "op\x00name" }},
		{"DEL control char in optional field", func(r *store.AuditEventRecord) { r.RelatedEventID = strPtr("evt\x7f1") }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			r := validBase()
			tc.mutate(&r)
			if err := store.ValidateAuditEventRecord(r); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func openRealPostgresStore(t *testing.T) (*store.PostgresStore, *pgxpool.Pool, string) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run real PostgreSQL + pgvector store tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	schemaPath := filepath.Join("..", "..", "sql", "schema.sql")
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read schema.sql: %v", err)
	}

	adminPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect test postgres: %v", err)
	}
	t.Cleanup(adminPool.Close)

	if _, err := adminPool.Exec(ctx, string(schemaBytes)); err != nil {
		t.Fatalf("apply schema.sql: %v", err)
	}

	cfg := config.Config{
		BackendName:           "pgvector-search",
		IndexVersion:          "pgvector-v1",
		DatabaseURL:           dsn,
		DatabasePassword:      strings.TrimSpace(os.Getenv("TEST_DATABASE_PASSWORD")),
		DBPoolMin:             1,
		DBPoolMax:             4,
		DBConnectTimeout:      5 * time.Second,
		SQLStatementTimeoutMs: 5000,
	}
	pgStore, err := store.NewPostgresStore(ctx, cfg)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	t.Cleanup(pgStore.Close)

	prefix := fmt.Sprintf("test-%d-", time.Now().UnixNano())
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_, _ = adminPool.Exec(cleanCtx, "DELETE FROM documents WHERE id LIKE $1", prefix+"%")
	})

	return pgStore, adminPool, prefix
}

func TestPostgresStoreHealthCheck(t *testing.T) {
	pgStore, _, _ := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := pgStore.HealthCheck(ctx); err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}
}

func TestPostgresStoreACLIsolationCJKAndLikeEscaping(t *testing.T) {
	pgStore, _, prefix := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tenantA := prefix + "tenant-a"
	tenantB := prefix + "tenant-b"
	docs := []store.UpsertDocument{
		{
			ID:           prefix + "doc-1",
			TenantID:     tenantA,
			DataScope:    "docs",
			Title:        "会话加密与租户 ACL 下推",
			Content:      "Aginix Rust async runtime uses AES-256-GCM and enforces tenant_id isolation.",
			Sensitivity:  "internal",
			MetadataJSON: `{"source":"kb","lang":"zh"}`,
			IndexVersion: "pgvector-v1",
		},
		{
			ID:           prefix + "doc-2",
			TenantID:     tenantA,
			DataScope:    "wiki",
			Title:        "Wiki Only Scope",
			Content:      "Rust async runtime wiki note.",
			Sensitivity:  "public",
			MetadataJSON: `{"source":"wiki"}`,
			IndexVersion: "pgvector-v1",
		},
		{
			ID:           prefix + "doc-3",
			TenantID:     tenantA,
			DataScope:    "docs",
			Title:        "Special Wildcard 100%_test\\path",
			Content:      "Literal percent and underscore marker.",
			Sensitivity:  "internal",
			MetadataJSON: `{}`,
			IndexVersion: "pgvector-v1",
		},
		{
			ID:           prefix + "doc-other",
			TenantID:     tenantB,
			DataScope:    "docs",
			Title:        "会话加密与租户秘密文档",
			Content:      "Rust async runtime secret belonging to tenant-b.",
			Sensitivity:  "confidential",
			MetadataJSON: `{}`,
			IndexVersion: "pgvector-v1",
		},
	}
	ids, err := pgStore.UpsertBatch(ctx, docs, nil)
	if err != nil {
		t.Fatalf("UpsertBatch failed: %v", err)
	}
	if len(ids) != 4 {
		t.Fatalf("expected 4 upserted ids, got %d", len(ids))
	}

	// 1. Multi-term CJK query under tenantA + scope=["docs"] must exclude tenantB and wiki scope.
	page, err := pgStore.Query(ctx, store.QueryParams{
		Query:      "会话加密 租户",
		TenantID:   tenantA,
		DataScopes: []string{"docs"},
		PageSize:   10,
		Offset:     0,
	})
	if err != nil {
		t.Fatalf("CJK Query failed: %v", err)
	}
	if len(page.Hits) != 1 || page.Hits[0].Document.ID != prefix+"doc-1" {
		t.Fatalf("expected only doc-1 for tenantA docs CJK query, got %+v", page.Hits)
	}
	if page.Hits[0].Document.Metadata["source"] != "kb" || page.Hits[0].Provenance.Backend != "pgvector-search" {
		t.Fatalf("unexpected metadata/provenance: %+v", page.Hits[0])
	}

	// 2. Wildcard characters `%`, `_`, `\` must match literally, not act as SQL wildcards.
	wildPage, err := pgStore.Query(ctx, store.QueryParams{
		Query:      `100%_test\path`,
		TenantID:   tenantA,
		DataScopes: []string{"docs", "wiki"},
		PageSize:   10,
		Offset:     0,
	})
	if err != nil {
		t.Fatalf("Wildcard Query failed: %v", err)
	}
	if len(wildPage.Hits) != 1 || wildPage.Hits[0].Document.ID != prefix+"doc-3" {
		t.Fatalf("expected only doc-3 for escaped wildcard query, got %+v", wildPage.Hits)
	}
}

func TestPostgresStorePaginationCursor(t *testing.T) {
	pgStore, _, prefix := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tenant := prefix + "tenant-page"
	var docs []store.UpsertDocument
	for i := 1; i <= 3; i++ {
		docs = append(docs, store.UpsertDocument{
			ID:           fmt.Sprintf("%spage-%d", prefix, i),
			TenantID:     tenant,
			DataScope:    "docs",
			Title:        fmt.Sprintf("Pagination Marker %d", i),
			Content:      "pagination_unique_token_xyz",
			Sensitivity:  "internal",
			MetadataJSON: `{}`,
			IndexVersion: "pgvector-v1",
		})
	}
	if _, err := pgStore.UpsertBatch(ctx, docs, nil); err != nil {
		t.Fatalf("UpsertBatch: %v", err)
	}

	page1, err := pgStore.Query(ctx, store.QueryParams{
		Query:      "pagination_unique_token_xyz",
		TenantID:   tenant,
		DataScopes: []string{"docs"},
		PageSize:   2,
		Offset:     0,
	})
	if err != nil {
		t.Fatalf("page1 query: %v", err)
	}
	if len(page1.Hits) != 2 || page1.NextPageToken == nil || *page1.NextPageToken != "offset:2" {
		t.Fatalf("expected 2 hits and next token offset:2, got len=%d token=%v", len(page1.Hits), page1.NextPageToken)
	}

	page2, err := pgStore.Query(ctx, store.QueryParams{
		Query:      "pagination_unique_token_xyz",
		TenantID:   tenant,
		DataScopes: []string{"docs"},
		PageSize:   2,
		Offset:     2,
	})
	if err != nil {
		t.Fatalf("page2 query: %v", err)
	}
	if len(page2.Hits) != 1 || page2.NextPageToken != nil {
		t.Fatalf("expected 1 hit and nil next token on final page, got len=%d token=%v", len(page2.Hits), page2.NextPageToken)
	}
}

func makeUnitVectorLiteral(dims, hotIdx int, hotVal, secondVal float64) string {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < dims; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		switch i {
		case hotIdx:
			b.WriteString(fmt.Sprintf("%.4f", hotVal))
		case (hotIdx + 1) % dims:
			b.WriteString(fmt.Sprintf("%.4f", secondVal))
		default:
			b.WriteByte('0')
		}
	}
	b.WriteByte(']')
	return b.String()
}

func TestPostgresStoreHybridPgvectorDualPathRRFAndDimensionGuard(t *testing.T) {
	pgStore, _, prefix := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tenant := prefix + "tenant-vec"
	dims := config.DefaultEmbeddingDims
	vecClose := makeUnitVectorLiteral(dims, 0, 1.0, 0.0)
	vecFar := makeUnitVectorLiteral(dims, 1, 1.0, 0.0)
	vecWrongDim := "[1.0,0.0,0.0,0.0]"
	docs := []store.UpsertDocument{
		{
			ID:            prefix + "vec-close",
			TenantID:      tenant,
			DataScope:     "docs",
			Title:         "Vector Close",
			Content:       "Unrelated lexical text alpha",
			Sensitivity:   "internal",
			MetadataJSON:  `{}`,
			IndexVersion:  "pgvector-v1",
			VectorLiteral: &vecClose,
		},
		{
			ID:            prefix + "vec-far",
			TenantID:      tenant,
			DataScope:     "docs",
			Title:         "Vector Far",
			Content:       "Unrelated lexical text beta",
			Sensitivity:   "internal",
			MetadataJSON:  `{}`,
			IndexVersion:  "pgvector-v1",
			VectorLiteral: &vecFar,
		},
	}
	if _, err := pgStore.UpsertBatch(ctx, docs, nil); err != nil {
		t.Fatalf("UpsertBatch vectors: %v", err)
	}
	if _, err := pgStore.Query(ctx, store.QueryParams{
		Query:         "nonmatching_lexical_term",
		TenantID:      tenant,
		DataScopes:    []string{"docs"},
		PageSize:      5,
		Offset:        0,
		VectorLiteral: vecWrongDim,
	}); !errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
		t.Fatalf("expected ErrEmbeddingDimensionMismatch on wrong-dim query vector, got %v", err)
	}

	page, err := pgStore.Query(ctx, store.QueryParams{
		Query:         "nonmatching_lexical_term",
		TenantID:      tenant,
		DataScopes:    []string{"docs"},
		PageSize:      5,
		Offset:        0,
		VectorLiteral: makeUnitVectorLiteral(dims, 0, 0.99, 0.01),
	})
	if err != nil {
		t.Fatalf("Hybrid pgvector Query failed: %v", err)
	}
	if len(page.Hits) != 2 {
		t.Fatalf("expected 2 matching %d-dim hits, got %+v", dims, page.Hits)
	}
	if page.Hits[0].Document.ID != prefix+"vec-close" {
		t.Fatalf("expected vec-close ranked #1, got %+v", page.Hits[0])
	}
	if page.Hits[0].Score <= page.Hits[1].Score {
		t.Fatalf("expected close vector score (%f) > far vector score (%f)", page.Hits[0].Score, page.Hits[1].Score)
	}
	if page.Hits[0].Document.Metadata["parent_document_id"] != prefix+"vec-close" ||
		page.Hits[0].Document.Metadata["chunk_index"] != "0" {
		t.Fatalf("expected chunk provenance metadata injected, got %+v", page.Hits[0].Document.Metadata)
	}
}

func TestPostgresStoreDeleteAndTransactionRollback(t *testing.T) {
	pgStore, _, prefix := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tenant := prefix + "tenant-tx"
	// Atomic transaction check: second doc violates sensitivity CHECK constraint -> first doc must roll back.
	_, err := pgStore.UpsertBatch(ctx, []store.UpsertDocument{
		{
			ID:           prefix + "tx-ok",
			TenantID:     tenant,
			DataScope:    "docs",
			Title:        "Should Rollback",
			Content:      "tx_rollback_marker_999",
			Sensitivity:  "internal",
			MetadataJSON: `{}`,
			IndexVersion: "pgvector-v1",
		},
		{
			ID:           prefix + "tx-bad",
			TenantID:     tenant,
			DataScope:    "docs",
			Title:        "Invalid Sensitivity",
			Content:      "tx_rollback_marker_999",
			Sensitivity:  "top-secret-invalid",
			MetadataJSON: `{}`,
			IndexVersion: "pgvector-v1",
		},
	}, nil)
	if err == nil {
		t.Fatal("expected CHECK constraint failure on invalid sensitivity")
	}
	page, err := pgStore.Query(ctx, store.QueryParams{
		Query:      "tx_rollback_marker_999",
		TenantID:   tenant,
		DataScopes: []string{"docs"},
		PageSize:   10,
		Offset:     0,
	})
	if err != nil {
		t.Fatalf("Query after rollback failed: %v", err)
	}
	if len(page.Hits) != 0 {
		t.Fatalf("expected 0 hits after rolled-back batch, got %+v", page.Hits)
	}

	// Insert one doc, verify cross-tenant delete returns ErrNotFound, then same-tenant delete succeeds.
	docID := prefix + "del-1"
	if _, err := pgStore.UpsertBatch(ctx, []store.UpsertDocument{
		{
			ID:           docID,
			TenantID:     tenant,
			DataScope:    "docs",
			Title:        "To Delete",
			Content:      "delete_marker",
			Sensitivity:  "internal",
			MetadataJSON: `{}`,
			IndexVersion: "pgvector-v1",
		},
	}, nil); err != nil {
		t.Fatalf("UpsertBatch delete target: %v", err)
	}
	if err := pgStore.Delete(ctx, docID, prefix+"other-tenant", nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on cross-tenant delete, got %v", err)
	}
	if err := pgStore.Delete(ctx, docID, tenant, []string{"other-scope"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on out-of-scope delete, got %v", err)
	}
	if err := pgStore.Delete(ctx, docID, tenant, []string{"docs"}); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if err := pgStore.Delete(ctx, docID, tenant, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second delete, got %v", err)
	}
}

func TestPostgresAuditStoreIdempotentInsert(t *testing.T) {
	_, adminPool, prefix := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	eventID := prefix + "evt-1"
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_, _ = adminPool.Exec(cleanCtx, "DELETE FROM audit_events WHERE event_id = $1", eventID)
	})

	cfg := config.Config{
		DatabaseURL:      strings.TrimSpace(os.Getenv("TEST_DATABASE_URL")),
		DatabasePassword: strings.TrimSpace(os.Getenv("TEST_DATABASE_PASSWORD")),
		DBConnectTimeout: 5 * time.Second,
		PgBouncerCompat:  true,
		Audit: config.AuditConfig{
			APIKey:                "audit-key-test",
			MaxConcurrency:        4,
			DBPoolMin:             1,
			DBPoolMax:             2,
			SQLStatementTimeoutMs: 2000,
		},
	}
	auditStore, err := store.NewPostgresAuditStore(ctx, cfg)
	if err != nil {
		t.Fatalf("NewPostgresAuditStore: %v", err)
	}
	defer auditStore.Close()

	if err := auditStore.HealthCheck(ctx); err != nil {
		t.Fatalf("audit HealthCheck: %v", err)
	}
	if stats := auditStore.PoolStats(); stats.MaxConns != 2 {
		t.Fatalf("expected audit pool max conns 2, got %+v", stats)
	}

	tf := "hmac-tenant"
	rec := store.AuditEventRecord{
		EventID:           eventID,
		Kind:              "authorization",
		Outcome:           "allowed",
		RequestID:         prefix + "req-1",
		TraceID:           prefix + "trace-1",
		TenantFingerprint: &tf,
		Operation:         "oauth.callback",
		Reason:            "session_issued",
	}
	if err := auditStore.InsertAuditEvent(ctx, rec); err != nil {
		t.Fatalf("first InsertAuditEvent: %v", err)
	}
	// Duplicate event_id must succeed idempotently (ON CONFLICT DO NOTHING).
	if err := auditStore.InsertAuditEvent(ctx, rec); err != nil {
		t.Fatalf("duplicate InsertAuditEvent must be idempotent, got %v", err)
	}
}

func TestPrepareUpsertBatchSortsAndRejectsDuplicates(t *testing.T) {
	docs := []store.UpsertDocument{
		{ID: "doc-c", TenantID: "t1", DataScope: "docs", Title: "C", Content: "C", Sensitivity: "internal"},
		{ID: "doc-a", TenantID: "t1", DataScope: "docs", Title: "A", Content: "A", Sensitivity: "internal"},
		{ID: "doc-b", TenantID: "t1", DataScope: "docs", Title: "B", Content: "B", Sensitivity: "internal"},
	}
	ordered, err := store.PrepareUpsertBatch(docs)
	if err != nil {
		t.Fatalf("PrepareUpsertBatch unexpected error: %v", err)
	}
	if ordered[0].ID != "doc-a" || ordered[1].ID != "doc-b" || ordered[2].ID != "doc-c" {
		t.Fatalf("expected ascending ID order, got %+v", ordered)
	}
	// Input slice must not be mutated in place.
	if docs[0].ID != "doc-c" {
		t.Fatalf("expected input slice order preserved, got %s", docs[0].ID)
	}

	dup := []store.UpsertDocument{
		{ID: "doc-1", TenantID: "t1"},
		{ID: "doc-2", TenantID: "t1"},
		{ID: "doc-1", TenantID: "t1"},
	}
	if _, err := store.PrepareUpsertBatch(dup); !errors.Is(err, store.ErrDuplicateDocumentID) {
		t.Fatalf("expected ErrDuplicateDocumentID, got %v", err)
	}
}

func TestPostgresStoreUpsertRejectsCrossTenantOverwriteAndRollsBackBatch(t *testing.T) {
	st, adminPool, prefix := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	docOwned := prefix + "doc-owned"
	docNew := prefix + "doc-new"
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_, _ = adminPool.Exec(cleanCtx, "DELETE FROM documents WHERE id = ANY($1)", []string{docOwned, docNew})
	})

	// Tenant A inserts docOwned.
	if _, err := st.UpsertBatch(ctx, []store.UpsertDocument{{
		ID:           docOwned,
		TenantID:     "tenant-a",
		DataScope:    "docs",
		Title:        "Original A",
		Content:      "Body A",
		Sensitivity:  "internal",
		MetadataJSON: "{}",
		IndexVersion: "pgvector-v1",
	}}, nil); err != nil {
		t.Fatalf("initial Tenant A upsert failed: %v", err)
	}

	// Same tenant update must succeed.
	if _, err := st.UpsertBatch(ctx, []store.UpsertDocument{{
		ID:           docOwned,
		TenantID:     "tenant-a",
		DataScope:    "docs",
		Title:        "Updated A",
		Content:      "Body A v2",
		Sensitivity:  "internal",
		MetadataJSON: "{}",
		IndexVersion: "pgvector-v1",
	}}, []string{"docs"}); err != nil {
		t.Fatalf("same-tenant update failed: %v", err)
	}

	// Tenant B batch with one brand-new doc and one conflicting ID must fail with ErrTenantConflict
	// and roll back the entire batch (docNew must not be committed; docOwned remains owned by tenant-a).
	_, err := st.UpsertBatch(ctx, []store.UpsertDocument{
		{
			ID:           docNew,
			TenantID:     "tenant-b",
			DataScope:    "docs",
			Title:        "New B",
			Content:      "Body B",
			Sensitivity:  "internal",
			MetadataJSON: "{}",
			IndexVersion: "pgvector-v1",
		},
		{
			ID:           docOwned,
			TenantID:     "tenant-b",
			DataScope:    "docs",
			Title:        "Hijacked",
			Content:      "Hijacked",
			Sensitivity:  "public",
			MetadataJSON: "{}",
			IndexVersion: "pgvector-v1",
		},
	}, nil)
	if !errors.Is(err, store.ErrTenantConflict) {
		t.Fatalf("expected ErrTenantConflict on cross-tenant upsert, got %v", err)
	}

	var owner, title string
	if err := adminPool.QueryRow(ctx, "SELECT tenant_id, title FROM documents WHERE id = $1", docOwned).Scan(&owner, &title); err != nil {
		t.Fatalf("query docOwned: %v", err)
	}
	if owner != "tenant-a" || title != "Updated A" {
		t.Fatalf("docOwned must remain intact for tenant-a, got owner=%q title=%q", owner, title)
	}
	var newCount int
	if err := adminPool.QueryRow(ctx, "SELECT COUNT(*) FROM documents WHERE id = $1", docNew).Scan(&newCount); err != nil {
		t.Fatalf("query docNew: %v", err)
	}
	if newCount != 0 {
		t.Fatalf("expected docNew rolled back on batch conflict, found %d rows", newCount)
	}
}

func TestValidateVectorDims(t *testing.T) {
	if err := store.ValidateVectorDims("[0.1,0.2,0.3]", 3); err != nil {
		t.Fatalf("expected 3-dim vector to pass, got %v", err)
	}
	if err := store.ValidateVectorDims("[0.1,0.2]", 3); !errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
		t.Fatalf("expected ErrEmbeddingDimensionMismatch, got %v", err)
	}
	if err := store.ValidateVectorDims("not-a-vector", 3); err == nil {
		t.Fatal("expected error for malformed vector literal")
	}
	if err := store.ValidateVectorDims("[]", 3); err == nil {
		t.Fatal("expected error for empty vector literal")
	}
}

func TestBuildChunksForDocumentTokenizesAndChecksVectorDims(t *testing.T) {
	limits := config.DefaultIngestConfig()
	limits.ChunkMaxChars = 60
	limits.ChunkOverlapChars = 10

	vec3 := "[0.1,0.2,0.3]"
	vec4 := "[0.1,0.2,0.3,0.4]"

	// Single-chunk doc with matching vector dims preserves vector on chunk 0.
	single, err := store.BuildChunksForDocument("退款手册", "短文内容", limits, &vec3, 3)
	if err != nil {
		t.Fatalf("BuildChunksForDocument single failed: %v", err)
	}
	if len(single) != 1 || single[0].VectorLiteral == nil || *single[0].VectorLiteral != vec3 {
		t.Fatalf("expected single chunk with preserved 3-dim vector, got %+v", single)
	}
	if !strings.Contains(single[0].TokenizedText, "退款") {
		t.Fatalf("expected CJK bigram in tokenized text, got %q", single[0].TokenizedText)
	}

	// Mismatched vector dims must fail closed with ErrEmbeddingDimensionMismatch.
	if _, err := store.BuildChunksForDocument("Title", "Short body", limits, &vec4, 3); !errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
		t.Fatalf("expected ErrEmbeddingDimensionMismatch for mismatched doc vector, got %v", err)
	}

	// Multi-chunk doc with mismatched vector also fails closed with ErrEmbeddingDimensionMismatch.
	if _, err := store.BuildChunksForDocument("指南", strings.Repeat("退款对账失败排查。", 20), limits, &vec4, 3); !errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
		t.Fatalf("expected ErrEmbeddingDimensionMismatch on multi-chunk doc, got %v", err)
	}

	// Multi-chunk doc splits into deterministic sequential chunks.
	multi, err := store.BuildChunksForDocument("指南", strings.Repeat("退款对账失败排查。", 20), limits, &vec3, 3)
	if err != nil {
		t.Fatalf("BuildChunksForDocument multi failed: %v", err)
	}
	if len(multi) < 2 {
		t.Fatalf("expected multiple chunks, got %d", len(multi))
	}
	for i, ch := range multi {
		if ch.ChunkIndex != i {
			t.Fatalf("chunk[%d].ChunkIndex = %d", i, ch.ChunkIndex)
		}
		if ch.VectorLiteral != nil {
			t.Fatalf("expected nil doc-level vector on multi-chunk doc")
		}
	}

	// UpsertBatch fails closed with ErrEmbeddingDimensionMismatch before starting a DB transaction.
	var st store.PostgresStore
	badVec := "[0.1,0.2,0.3]"
	_, err = st.UpsertBatch(context.Background(), []store.UpsertDocument{{
		ID:            "doc-dim-err",
		TenantID:      "tenant-a",
		DataScope:     "docs",
		Title:         "Bad Dim",
		Content:       "Body",
		Sensitivity:   "internal",
		MetadataJSON:  "{}",
		IndexVersion:  "pgvector-v1",
		VectorLiteral: &badVec,
	}}, nil)
	if !errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
		t.Fatalf("expected UpsertBatch ErrEmbeddingDimensionMismatch, got %v", err)
	}
}

func TestPostgresStoreUpsertDocumentWithChunksAndContentHashSkip(t *testing.T) {
	st, adminPool, prefix := openRealPostgresStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	docID := prefix + "upload-1"
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_, _ = adminPool.Exec(cleanCtx, "DELETE FROM documents WHERE id = $1", docID)
	})

	doc := store.DocumentUploadInput{
		ID:           docID,
		TenantID:     "tenant-a",
		DataScope:    "docs",
		Title:        "退款对账手册",
		Content:      "第一段内容。\n\n第二段内容。",
		Sensitivity:  "internal",
		MetadataJSON: `{"source":"upload"}`,
		IndexVersion: "pgvector-v1",
		ContentHash:  "hash-v1",
		SourceFormat: "md",
	}
	chunks := []store.UpsertChunk{
		{ChunkIndex: 0, HeadingPath: "总览", Content: "第一段内容。", TokenizedText: "退 款 退款 第一段"},
		{ChunkIndex: 1, HeadingPath: "总览 > 排查", Content: "第二段内容。", TokenizedText: "对 账 对账 第二段"},
	}

	res1, err := st.UpsertDocumentWithChunks(ctx, doc, chunks, []string{"docs"})
	if err != nil {
		t.Fatalf("first UpsertDocumentWithChunks failed: %v", err)
	}
	if res1.Skipped || res1.ChunkCount != 2 || res1.DocumentID != docID || res1.ContentHash != "hash-v1" {
		t.Fatalf("unexpected first UploadResult: %+v", res1)
	}

	// Identical content_hash must skip rewriting chunks.
	// Updated sensitivity/metadata/index_version must still be persisted on the parent row.
	docMetaUpdate := doc
	docMetaUpdate.Sensitivity = "confidential"
	docMetaUpdate.MetadataJSON = `{"source":"upload","owner":"ops"}`
	docMetaUpdate.IndexVersion = "pgvector-v2"
	res2, err := st.UpsertDocumentWithChunks(ctx, docMetaUpdate, chunks, []string{"docs"})
	if err != nil {
		t.Fatalf("duplicate UpsertDocumentWithChunks failed: %v", err)
	}
	if !res2.Skipped || res2.ChunkCount != 2 {
		t.Fatalf("expected skipped=true chunk_count=2 on duplicate content_hash, got %+v", res2)
	}
	var updatedSens, updatedMeta, updatedIdxVer string
	if err := adminPool.QueryRow(ctx, "SELECT sensitivity, metadata::text, index_version FROM documents WHERE id = $1", docID).Scan(&updatedSens, &updatedMeta, &updatedIdxVer); err != nil {
		t.Fatalf("query updated parent metadata: %v", err)
	}
	if updatedSens != "confidential" || !strings.Contains(updatedMeta, `"ops"`) || updatedIdxVer != "pgvector-v2" {
		t.Fatalf("expected metadata/sensitivity/index_version updated on content_hash hit, got sens=%q meta=%q idx=%q", updatedSens, updatedMeta, updatedIdxVer)
	}

	// Cross-tenant overwrite must fail with ErrTenantConflict.
	conflictDoc := doc
	conflictDoc.TenantID = "tenant-b"
	conflictDoc.ContentHash = "hash-v2"
	if _, err := st.UpsertDocumentWithChunks(ctx, conflictDoc, chunks, nil); !errors.Is(err, store.ErrTenantConflict) {
		t.Fatalf("expected ErrTenantConflict on cross-tenant upload, got %v", err)
	}

	// Out-of-scope overwrite must fail with ErrTenantConflict.
	if _, err := st.UpsertDocumentWithChunks(ctx, doc, chunks, []string{"wiki"}); !errors.Is(err, store.ErrTenantConflict) {
		t.Fatalf("expected ErrTenantConflict on out-of-scope upload, got %v", err)
	}

	// Updated content_hash replaces chunks cleanly.
	docV2 := doc
	docV2.ContentHash = "hash-v2"
	res3, err := st.UpsertDocumentWithChunks(ctx, docV2, chunks[:1], []string{"docs"})
	if err != nil {
		t.Fatalf("v2 UpsertDocumentWithChunks failed: %v", err)
	}
	if res3.Skipped || res3.ChunkCount != 1 {
		t.Fatalf("expected skipped=false chunk_count=1 on updated content_hash, got %+v", res3)
	}
	var dbChunkCount int
	if err := adminPool.QueryRow(ctx, "SELECT COUNT(*) FROM document_chunks WHERE document_id = $1", docID).Scan(&dbChunkCount); err != nil {
		t.Fatalf("count chunks: %v", err)
	}
	if dbChunkCount != 1 {
		t.Fatalf("expected 1 chunk in DB after update, got %d", dbChunkCount)
	}

	// Cascade delete removes child chunks too.
	if err := st.Delete(ctx, docID, "tenant-a", []string{"docs"}); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if err := adminPool.QueryRow(ctx, "SELECT COUNT(*) FROM document_chunks WHERE document_id = $1", docID).Scan(&dbChunkCount); err != nil {
		t.Fatalf("count chunks after delete: %v", err)
	}
	if dbChunkCount != 0 {
		t.Fatalf("expected 0 chunks after cascade delete, got %d", dbChunkCount)
	}
}

func TestFuseRRFAndDimensionGuard(t *testing.T) {
	fts := []store.RankedChunk{
		{
			ChunkID:      "d1#0",
			DocumentID:   "d1",
			ChunkIndex:   0,
			HeadingPath:  "Overview",
			Title:        "Doc 1",
			Content:      "Chunk 0 of Doc 1",
			Sensitivity:  "internal",
			Metadata:     map[string]string{"source": "kb"},
			IndexVersion: "pgvector-v1",
		},
		{
			ChunkID:      "d2#0",
			DocumentID:   "d2",
			ChunkIndex:   0,
			HeadingPath:  "Guide > Refund",
			Title:        "Doc 2",
			Content:      "Chunk 0 of Doc 2",
			Sensitivity:  "internal",
			Metadata:     map[string]string{"source": "wiki"},
			IndexVersion: "pgvector-v1",
		},
		{
			ChunkID:      "d3#0",
			DocumentID:   "d3",
			ChunkIndex:   0,
			HeadingPath:  "",
			Title:        "Doc 3",
			Content:      "Chunk 0 of Doc 3",
			Sensitivity:  "public",
			Metadata:     map[string]string{"source": "docs"},
			IndexVersion: "pgvector-v1",
		},
	}
	vec := []store.RankedChunk{
		{
			ChunkID:      "d2#0",
			DocumentID:   "d2",
			ChunkIndex:   0,
			HeadingPath:  "Guide > Refund",
			Title:        "Doc 2",
			Content:      "Chunk 0 of Doc 2",
			Sensitivity:  "internal",
			Metadata:     map[string]string{"source": "wiki"},
			IndexVersion: "pgvector-v1",
		},
		{
			ChunkID:      "d1#1",
			DocumentID:   "d1",
			ChunkIndex:   1,
			HeadingPath:  "Details",
			Title:        "Doc 1",
			Content:      "Chunk 1 of Doc 1",
			Sensitivity:  "internal",
			Metadata:     map[string]string{"source": "kb"},
			IndexVersion: "pgvector-v1",
		},
	}

	hits, hasMore := store.FuseRRF(fts, vec, 60, 0, 10)
	if hasMore {
		t.Fatalf("expected hasMore=false when pageSize=10 > 3 unique docs")
	}
	if len(hits) != 3 {
		t.Fatalf("expected 3 parent-deduped hits, got %d: %+v", len(hits), hits)
	}
	// d2#0 appears in both FTS (rank 2 -> 1/62) and Vec (rank 1 -> 1/61), strictly beating single-path d1#0 (1/61).
	if hits[0].Document.ID != "d2" || hits[1].Document.ID != "d1" || hits[2].Document.ID != "d3" {
		t.Fatalf("unexpected RRF ranking order: got [%s, %s, %s]", hits[0].Document.ID, hits[1].Document.ID, hits[2].Document.ID)
	}
	if hits[0].Score <= hits[1].Score || hits[1].Score <= hits[2].Score {
		t.Fatalf("expected strictly descending RRF scores, got %f, %f, %f", hits[0].Score, hits[1].Score, hits[2].Score)
	}
	// Parent d1 must retain its highest-RRF chunk (d1#0 at 1/61 > d1#1 at 1/62).
	if hits[1].Document.Content != "Chunk 0 of Doc 1" || hits[1].Document.Metadata["chunk_index"] != "0" {
		t.Fatalf("expected best chunk d1#0 retained for parent d1, got %+v", hits[1].Document)
	}
	// Provenance metadata keys must be injected without mutating input metadata maps.
	if hits[0].Document.Metadata["parent_document_id"] != "d2" ||
		hits[0].Document.Metadata["chunk_index"] != "0" ||
		hits[0].Document.Metadata["heading_path"] != "Guide > Refund" ||
		hits[0].Document.Metadata["source"] != "wiki" {
		t.Fatalf("unexpected provenance metadata on d2: %+v", hits[0].Document.Metadata)
	}
	if _, mutated := fts[1].Metadata["parent_document_id"]; mutated {
		t.Fatalf("FuseRRF must not mutate caller metadata maps")
	}
	if hits[2].Document.Metadata["heading_path"] != "" {
		t.Fatalf("expected empty heading_path preserved cleanly, got %q", hits[2].Document.Metadata["heading_path"])
	}

	// Pagination slicing [offset : offset+pageSize] and hasMore flag.
	page1, more1 := store.FuseRRF(fts, vec, 60, 0, 2)
	if len(page1) != 2 || !more1 || page1[0].Document.ID != "d2" || page1[1].Document.ID != "d1" {
		t.Fatalf("unexpected page1: len=%d more=%v hits=%+v", len(page1), more1, page1)
	}
	page2, more2 := store.FuseRRF(fts, vec, 60, 2, 2)
	if len(page2) != 1 || more2 || page2[0].Document.ID != "d3" {
		t.Fatalf("unexpected page2: len=%d more=%v hits=%+v", len(page2), more2, page2)
	}
	page3, more3 := store.FuseRRF(fts, vec, 60, 5, 2)
	if len(page3) != 0 || more3 {
		t.Fatalf("expected empty page beyond end, got len=%d more=%v", len(page3), more3)
	}

	// Non-positive pageSize must return empty hits and hasMore=false so callers never emit self-referential cursors.
	for _, badPageSize := range []int{0, -1, -50} {
		emptyHits, emptyMore := store.FuseRRF(fts, vec, 60, 0, badPageSize)
		if len(emptyHits) != 0 || emptyMore {
			t.Fatalf("expected empty hits and hasMore=false for pageSize=%d, got len=%d more=%v", badPageSize, len(emptyHits), emptyMore)
		}
	}

	// Duplicate chunk IDs within the same candidate list must be ignored without inflating RRF scores.
	dupFTS := []store.RankedChunk{
		{ChunkID: "dup#0", DocumentID: "dup", ChunkIndex: 0, Title: "Dup", Content: "First"},
		{ChunkID: "dup#0", DocumentID: "dup", ChunkIndex: 0, Title: "Dup", Content: "Duplicate"},
		{ChunkID: "", DocumentID: "fallback", ChunkIndex: 0, Title: "Fallback", Content: "F0"},
		{ChunkID: "", DocumentID: "fallback", ChunkIndex: 0, Title: "Fallback", Content: "F0-dup"},
	}
	dupVec := []store.RankedChunk{
		{ChunkID: "other#0", DocumentID: "other", ChunkIndex: 0, Title: "Other", Content: "O0"},
		{ChunkID: "other#0", DocumentID: "other", ChunkIndex: 0, Title: "Other", Content: "O0-dup"},
	}
	dupHits, dupMore := store.FuseRRF(dupFTS, dupVec, 60, 0, 10)
	if dupMore || len(dupHits) != 3 {
		t.Fatalf("expected 3 deduplicated hits and hasMore=false, got len=%d more=%v hits=%+v", len(dupHits), dupMore, dupHits)
	}
	wantTopScore := 1.0 / 61.0
	if diff := dupHits[0].Score - wantTopScore; diff < -1e-12 || diff > 1e-12 {
		t.Fatalf("duplicate chunk ID inflated RRF score: got %.12f want %.12f", dupHits[0].Score, wantTopScore)
	}
	if dupHits[0].Document.ID != "dup" || dupHits[1].Document.ID != "other" || dupHits[2].Document.ID != "fallback" {
		t.Fatalf("unexpected order after duplicate chunk ID dedupe: %+v", dupHits)
	}
	if diff := dupHits[1].Score - wantTopScore; diff < -1e-12 || diff > 1e-12 {
		t.Fatalf("duplicate vec chunk ID inflated RRF score: got %.12f want %.12f", dupHits[1].Score, wantTopScore)
	}
	if diff := dupHits[2].Score - (1.0 / 63.0); diff < -1e-12 || diff > 1e-12 {
		t.Fatalf("duplicate fallback chunk ID inflated RRF score: got %.12f want %.12f", dupHits[2].Score, 1.0/63.0)
	}

	// Deterministic tie-breaking: equal scores sort by DocumentID ASC, and same-parent ties pick smaller ChunkIndex.
	tieFTS := []store.RankedChunk{
		{ChunkID: "doc-b#0", DocumentID: "doc-b", ChunkIndex: 0, Title: "B", Content: "B0"},
		{ChunkID: "doc-a#2", DocumentID: "doc-a", ChunkIndex: 2, Title: "A", Content: "A2"},
	}
	tieVec := []store.RankedChunk{
		{ChunkID: "doc-a#1", DocumentID: "doc-a", ChunkIndex: 1, Title: "A", Content: "A1"},
		{ChunkID: "doc-b#0", DocumentID: "doc-b", ChunkIndex: 0, Title: "B", Content: "B0"},
	}
	tieHits, _ := store.FuseRRF(tieFTS, tieVec, 60, 0, 10)
	if len(tieHits) != 2 || tieHits[0].Document.ID != "doc-b" || tieHits[1].Document.Metadata["chunk_index"] != "1" {
		t.Fatalf("unexpected tie-break result: %+v", tieHits)
	}

	// Dimension guard must reject mismatched vector dimensions before executing vector search.
	if err := store.ValidateVectorDims("[0.1,0.2]", 1536); !errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
		t.Fatalf("expected ErrEmbeddingDimensionMismatch, got %v", err)
	}
	var st store.PostgresStore
	if _, err := st.Query(context.Background(), store.QueryParams{
		Query:         "退款对账",
		TenantID:      "tenant-a",
		DataScopes:    []string{"docs"},
		PageSize:      10,
		Offset:        0,
		VectorLiteral: "[0.1,0.2]",
	}); !errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
		t.Fatalf("expected PostgresStore.Query to fail closed on mismatched vector dims, got %v", err)
	}
}

func TestSearchSQLHasZeroILIKEAndUsesHNSWLimit(t *testing.T) {
	queriesPath := filepath.Join("..", "..", "sql", "queries", "documents.sql")
	raw, err := os.ReadFile(queriesPath)
	if err != nil {
		t.Fatalf("read sql/queries/documents.sql: %v", err)
	}
	content := string(raw)
	if strings.Contains(content, "SearchDocumentsFTS") || strings.Contains(content, "SearchDocumentsHybrid") {
		t.Fatalf("legacy SearchDocuments* queries must be removed from sql/queries.sql")
	}
	for _, name := range []string{"-- name: SearchChunksFTS :many", "-- name: SearchChunksVector :many"} {
		idx := strings.Index(content, name)
		if idx < 0 {
			t.Fatalf("missing %q in sql/queries.sql", name)
		}
		end := strings.Index(content[idx+len(name):], "-- name:")
		var block string
		if end < 0 {
			block = content[idx:]
		} else {
			block = content[idx : idx+len(name)+end]
		}
		if strings.Contains(strings.ToUpper(block), "ILIKE") {
			t.Fatalf("search query %q must not contain ILIKE:\n%s", name, block)
		}
		if !strings.Contains(block, "LIMIT") {
			t.Fatalf("search query %q must contain bounded LIMIT:\n%s", name, block)
		}
	}
}
