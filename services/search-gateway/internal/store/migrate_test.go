package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"aginix/search-gateway/internal/tokenizer"
)

func TestEmbeddedMigrationsMonotonicAndTargetVersion(t *testing.T) {
	if TargetSchemaVersion != 8 {
		t.Fatalf("TargetSchemaVersion = %d, want 8", TargetSchemaVersion)
	}

	migs, err := LoadEmbeddedMigrations(1536)
	if err != nil {
		t.Fatalf("LoadEmbeddedMigrations(1536) failed: %v", err)
	}
	if len(migs) != 8 {
		t.Fatalf("expected 8 migrations, got %d", len(migs))
	}
	if !strings.Contains(migs[4].SQL, "runtime_observability_settings") || !strings.Contains(migs[4].SQL, "reranker_enabled") || !strings.Contains(migs[4].SQL, "chunk_max_chars") {
		t.Fatalf("migration 0005 missing expected governance DDL: %s", migs[4].SQL)
	}
	if !strings.Contains(migs[5].SQL, "dynamic_model_providers") || !strings.Contains(migs[5].SQL, "dynamic_oidc_providers") {
		t.Fatalf("migration 0006 missing expected dynamic provider DDL: %s", migs[5].SQL)
	}
	if !strings.Contains(migs[6].SQL, "eval_datasets") || !strings.Contains(migs[6].SQL, "eval_runs") {
		t.Fatalf("migration 0007 missing expected eval persistence DDL: %s", migs[6].SQL)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS knowledge_spaces",
		"CREATE TABLE IF NOT EXISTS knowledge_folders",
		"ON DELETE RESTRICT",
		"idx_knowledge_spaces_default_per_scope",
		"idx_knowledge_folders_space_path_prefix",
		"idx_documents_tenant_source_external",
		"ALTER COLUMN space_id SET NOT NULL",
	} {
		if !strings.Contains(migs[7].SQL, want) {
			t.Fatalf("migration 0008 missing %q", want)
		}
	}
	for i, m := range migs {
		want := int64(i + 1)
		if m.Version != want {
			t.Fatalf("migration[%d] version = %d, want %d", i, m.Version, want)
		}
		if strings.TrimSpace(m.SQL) == "" {
			t.Fatalf("migration[%d] (%s) SQL is empty", i, m.Name)
		}
		if strings.Contains(m.SQL, "__EMBEDDING_DIM__") {
			t.Fatalf("migration[%d] (%s) still contains unreplaced __EMBEDDING_DIM__ placeholder", i, m.Name)
		}
	}

	// Custom embedding dimensions must be substituted into migration 2.
	migs768, err := LoadEmbeddedMigrations(768)
	if err != nil {
		t.Fatalf("LoadEmbeddedMigrations(768) failed: %v", err)
	}
	if !strings.Contains(migs768[1].SQL, "vector(768)") {
		t.Fatalf("expected migration 2 to contain vector(768), got:\n%s", migs768[1].SQL)
	}
	if strings.Contains(migs768[1].SQL, "vector(1536)") {
		t.Fatalf("migration 2 unexpectedly retained hardcoded vector(1536)")
	}

	// Verify critical DDL elements across migrations 1..4.
	for _, want := range []string{
		"CREATE EXTENSION IF NOT EXISTS vector",
		"CREATE TABLE IF NOT EXISTS documents",
		"CREATE TABLE IF NOT EXISTS audit_events",
		"CREATE TABLE IF NOT EXISTS tenants",
		"CREATE TABLE IF NOT EXISTS org_tenant_mappings",
		"CREATE TABLE IF NOT EXISTS prompt_profiles",
		"CREATE TABLE IF NOT EXISTS tenant_policies",
		"CREATE TABLE IF NOT EXISTS control_plane_revisions",
		"CREATE TABLE IF NOT EXISTS embedding_jobs",
		"CREATE TABLE IF NOT EXISTS trace_spans",
	} {
		if !strings.Contains(migs[0].SQL, want) {
			t.Fatalf("migration 1 missing %q", want)
		}
	}
	for _, want := range []string{
		"content_hash",
		"source_format",
		"chunk_count",
		"ingest_status",
		"CREATE TABLE IF NOT EXISTS document_chunks",
		"ON DELETE CASCADE",
		"vector(1536)",
		"idx_chunks_tenant_scope",
		"idx_chunks_document",
		"idx_chunks_tsv",
		"idx_chunks_embedding_hnsw",
		"USING hnsw (embedding vector_cosine_ops)",
		"vector_dims(d.embedding) = 1536",
		"SELECT COUNT(*) FROM document_chunks c WHERE c.document_id = documents.id",
		"lease_owner",
		"lease_expires_at",
		"attempt",
		"max_attempts",
		"next_run_at",
		"cursor_chunk_id",
		"idx_embedding_jobs_sched",
	} {
		if !strings.Contains(migs[1].SQL, want) {
			t.Fatalf("migration 2 missing %q", want)
		}
	}
	for _, want := range []string{
		"org_tenant_mappings",
		"provider",
		"PRIMARY KEY (provider, organization)",
		"CREATE TABLE IF NOT EXISTS tenant_api_keys",
		"idx_tenant_api_keys_tenant",
	} {
		if !strings.Contains(migs[2].SQL, want) {
			t.Fatalf("migration 3 missing %q", want)
		}
	}
	for _, want := range []string{
		"chat_fallback_models",
		"daily_token_limit",
		"monthly_token_limit",
		"daily_cost_limit_micros",
		"monthly_cost_limit_micros",
		"budget_warn_percent",
		"budget_exceeded_action",
		"CREATE TABLE IF NOT EXISTS model_pricing",
		"CREATE TABLE IF NOT EXISTS token_usage_ledger",
		"idx_token_usage_ledger_tenant_date",
	} {
		if !strings.Contains(migs[3].SQL, want) {
			t.Fatalf("migration 4 missing %q", want)
		}
	}
}

func TestLoadEmbeddedMigrationsRejectsInvalidDims(t *testing.T) {
	for _, bad := range []int{-1, 0, 1, 63, 2001, 4096, 100000} {
		if _, err := LoadEmbeddedMigrations(bad); err == nil {
			t.Fatalf("expected LoadEmbeddedMigrations(%d) to fail", bad)
		}
	}
	for _, good := range []int{64, 768, 1536, 2000} {
		if _, err := LoadEmbeddedMigrations(good); err != nil {
			t.Fatalf("expected LoadEmbeddedMigrations(%d) to succeed, got %v", good, err)
		}
	}
}

func TestCheckSchemaVersionMatch(t *testing.T) {
	if err := CheckSchemaVersionMatch(0, false, TargetSchemaVersion); err == nil || !strings.Contains(err.Error(), "search-gateway migrate") {
		t.Fatalf("expected error mentioning search-gateway migrate when current=0, got %v", err)
	}
	if err := CheckSchemaVersionMatch(3, false, TargetSchemaVersion); err == nil || !strings.Contains(err.Error(), "search-gateway migrate") {
		t.Fatalf("expected error when db version lags target, got %v", err)
	}
	if err := CheckSchemaVersionMatch(TargetSchemaVersion+1, false, TargetSchemaVersion); err == nil {
		t.Fatal("expected error when db version is ahead of target")
	}
	if err := CheckSchemaVersionMatch(TargetSchemaVersion, true, TargetSchemaVersion); err == nil || !strings.Contains(strings.ToLower(err.Error()), "dirty") {
		t.Fatalf("expected dirty error when schema_migrations is dirty, got %v", err)
	}
	if err := CheckSchemaVersionMatch(2, true, TargetSchemaVersion); err == nil || !strings.Contains(strings.ToLower(err.Error()), "dirty") {
		t.Fatalf("expected dirty error for lagging dirty version, got %v", err)
	}
	if err := CheckSchemaVersionMatch(TargetSchemaVersion, false, TargetSchemaVersion); err != nil {
		t.Fatalf("expected exact clean match to succeed, got %v", err)
	}
}

func TestPlanPendingMigrations(t *testing.T) {
	all, err := LoadEmbeddedMigrations(1536)
	if err != nil {
		t.Fatalf("LoadEmbeddedMigrations failed: %v", err)
	}

	// Empty DB -> all 8 pending.
	pending, err := PlanPendingMigrations(all, 0, false)
	if err != nil {
		t.Fatalf("PlanPendingMigrations(0, false) error: %v", err)
	}
	if len(pending) != 8 || pending[0].Version != 1 || pending[7].Version != 8 {
		t.Fatalf("unexpected pending for empty DB: %d", len(pending))
	}

	// Baseline DB at v1 -> 2..8 pending.
	pending, err = PlanPendingMigrations(all, 1, false)
	if err != nil {
		t.Fatalf("PlanPendingMigrations(1, false) error: %v", err)
	}
	if len(pending) != 7 || pending[0].Version != 2 || pending[6].Version != 8 {
		t.Fatalf("unexpected pending for v1 DB: %+v", pending)
	}

	// Already at TargetSchemaVersion -> 0 pending.
	pending, err = PlanPendingMigrations(all, TargetSchemaVersion, false)
	if err != nil {
		t.Fatalf("PlanPendingMigrations(target, false) error: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending at target version, got %d", len(pending))
	}

	// Dirty DB -> error.
	if _, err := PlanPendingMigrations(all, 2, true); err == nil {
		t.Fatal("expected error when current version is dirty")
	}

	// Ahead DB -> error (no automatic destructive downgrade).
	if _, err := PlanPendingMigrations(all, TargetSchemaVersion+1, false); err == nil {
		t.Fatal("expected error when db version is ahead of target")
	}

	// Negative current version -> error.
	if _, err := PlanPendingMigrations(all, -1, false); err == nil {
		t.Fatal("expected error for negative current version")
	}

	// Empty migration list -> error.
	if _, err := PlanPendingMigrations(nil, 0, false); err == nil {
		t.Fatal("expected error for nil migrations list")
	}
	if _, err := PlanPendingMigrations([]Migration{}, 0, false); err == nil {
		t.Fatal("expected error for empty migrations list")
	}

	// Non-ascending and duplicate migration versions -> error before checking max version.
	for _, badList := range [][]Migration{
		{{Version: 0, Name: "0000_zero.sql"}, {Version: 1, Name: "0001_a.sql"}},
		{{Version: -1, Name: "neg.sql"}, {Version: 1, Name: "0001_a.sql"}},
		{{Version: 2, Name: "0002_b.sql"}, {Version: 1, Name: "0001_a.sql"}},
		{{Version: 1, Name: "0001_a.sql"}, {Version: 3, Name: "0003_c.sql"}, {Version: 2, Name: "0002_b.sql"}},
		{{Version: 1, Name: "0001_a.sql"}, {Version: 2, Name: "0002_b.sql"}, {Version: 2, Name: "0002_dup.sql"}},
	} {
		if _, err := PlanPendingMigrations(badList, 0, false); err == nil {
			t.Fatalf("expected PlanPendingMigrations to reject invalid sequence %+v", badList)
		}
	}

	// Ahead of max in a smaller migration slice -> error unconditionally even if < TargetSchemaVersion.
	short := []Migration{
		{Version: 1, Name: "0001_a.sql"},
		{Version: 2, Name: "0002_b.sql"},
	}
	if _, err := PlanPendingMigrations(short, 3, false); err == nil {
		t.Fatal("expected error when current=3 exceeds slice max version=2")
	}
}

func TestParseMigrationVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int64
	}{
		{"0001_baseline.sql", 1},
		{"0042_custom_step.sql", 42},
		{"9_short.sql", 9},
	} {
		got, err := parseMigrationVersion(tc.name)
		if err != nil || got != tc.want {
			t.Fatalf("parseMigrationVersion(%q) = (%d, %v), want (%d, nil)", tc.name, got, err, tc.want)
		}
	}

	for _, bad := range []string{
		"",
		"baseline.sql",
		"_baseline.sql",
		"0000_zero.sql",
		"-0001_negative.sql",
		"abcd_nonnumeric.sql",
		"1.5_float.sql",
	} {
		if ver, err := parseMigrationVersion(bad); err == nil {
			t.Fatalf("expected parseMigrationVersion(%q) to fail, got version %d", bad, ver)
		}
	}
}

type fakeRow struct {
	scanFn func(dest ...any) error
}

func (r fakeRow) Scan(dest ...any) error {
	return r.scanFn(dest...)
}

type fakeRowQuerier struct {
	lastSQL  string
	lastArgs []any
	row      pgx.Row
}

func (q *fakeRowQuerier) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	q.lastSQL = sql
	q.lastArgs = args
	return q.row
}

func TestQuerySchemaVersionOffline(t *testing.T) {
	// Empty table -> pgx.ErrNoRows maps to version 0, dirty false, nil error.
	emptyQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(...any) error { return pgx.ErrNoRows }},
	}
	ver, dirty, err := querySchemaVersion(context.Background(), emptyQ)
	if err != nil || ver != 0 || dirty {
		t.Fatalf("empty querySchemaVersion = (%d, %t, %v), want (0, false, nil)", ver, dirty, err)
	}
	if !strings.Contains(emptyQ.lastSQL, "ORDER BY dirty DESC, version DESC LIMIT 1") {
		t.Fatalf("expected dirty-row priority ORDER BY clause, got SQL: %s", emptyQ.lastSQL)
	}

	// Dirty row takes priority when returned first by ORDER BY dirty DESC, version DESC.
	dirtyQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(dest ...any) error {
			*(dest[0].(*int64)) = 2
			*(dest[1].(*bool)) = true
			return nil
		}},
	}
	ver, dirty, err = querySchemaVersion(context.Background(), dirtyQ)
	if err != nil || ver != 2 || !dirty {
		t.Fatalf("dirty querySchemaVersion = (%d, %t, %v), want (2, true, nil)", ver, dirty, err)
	}

	// Query error is wrapped with context.
	boom := errors.New("connection reset by peer")
	errQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(...any) error { return boom }},
	}
	_, _, err = querySchemaVersion(context.Background(), errQ)
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "query schema_migrations") {
		t.Fatalf("expected wrapped boom error, got %v", err)
	}
}

func TestVerifySchemaVersionOffline(t *testing.T) {
	// Missing table (SQLSTATE 42P01) returns actionable migrate hint wrapping PgError.
	missingErr := &pgconn.PgError{Code: "42P01", Message: `relation "schema_migrations" does not exist`}
	missingQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(...any) error { return missingErr }},
	}
	err := verifySchemaVersionWithQuerier(context.Background(), missingQ)
	if err == nil || !strings.Contains(err.Error(), "schema_migrations table does not exist") || !strings.Contains(err.Error(), "search-gateway migrate") {
		t.Fatalf("expected 42P01 missing-table hint, got %v", err)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
		t.Fatalf("expected wrapped 42P01 PgError, got %v", err)
	}

	// Non-42P01 PG error is surfaced directly without misreporting missing table.
	permErr := &pgconn.PgError{Code: "42501", Message: "permission denied"}
	permQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(...any) error { return permErr }},
	}
	err = verifySchemaVersionWithQuerier(context.Background(), permQ)
	if err == nil || strings.Contains(err.Error(), "does not exist") || !errors.Is(err, permErr) {
		t.Fatalf("expected wrapped 42501 error without missing-table message, got %v", err)
	}

	// Clean match at TargetSchemaVersion succeeds.
	okQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(dest ...any) error {
			*(dest[0].(*int64)) = TargetSchemaVersion
			*(dest[1].(*bool)) = false
			return nil
		}},
	}
	if err := verifySchemaVersionWithQuerier(context.Background(), okQ); err != nil {
		t.Fatalf("expected clean match to succeed, got %v", err)
	}
}

func TestReleaseAdvisoryLockOffline(t *testing.T) {
	okQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(dest ...any) error {
			*(dest[0].(*bool)) = true
			return nil
		}},
	}
	if err := releaseAdvisoryLock(context.Background(), okQ, migrationAdvisoryLockID); err != nil {
		t.Fatalf("expected unlock=true to succeed, got %v", err)
	}
	if len(okQ.lastArgs) != 1 || okQ.lastArgs[0] != migrationAdvisoryLockID {
		t.Fatalf("unexpected unlock args: %+v", okQ.lastArgs)
	}

	falseQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(dest ...any) error {
			*(dest[0].(*bool)) = false
			return nil
		}},
	}
	if err := releaseAdvisoryLock(context.Background(), falseQ, migrationAdvisoryLockID); err == nil || !strings.Contains(err.Error(), "returned false") {
		t.Fatalf("expected error when pg_advisory_unlock returns false, got %v", err)
	}

	boom := fmt.Errorf("broken pipe")
	errQ := &fakeRowQuerier{
		row: fakeRow{scanFn: func(...any) error { return boom }},
	}
	if err := releaseAdvisoryLock(context.Background(), errQ, migrationAdvisoryLockID); !errors.Is(err, boom) {
		t.Fatalf("expected wrapped unlock error, got %v", err)
	}
}

func TestVerifySchemaVersionNilPoolFailsClosed(t *testing.T) {
	var s *PostgresStore
	if err := s.VerifySchemaVersion(context.Background()); err == nil {
		t.Fatal("expected error for nil PostgresStore")
	}
	emptyStore := &PostgresStore{}
	if err := emptyStore.VerifySchemaVersion(context.Background()); err == nil {
		t.Fatal("expected error for PostgresStore with nil pool")
	}
	if _, err := RunMigrations(context.Background(), nil, 1536); err == nil {
		t.Fatal("expected error for RunMigrations with nil pool")
	}
}

type fakeMigrationChunkRow struct {
	id          string
	title       string
	headingPath string
	content     string
}

type fakeMigrationRows struct {
	pgx.Rows
	rows      []fakeMigrationChunkRow
	idx       int
	closed    bool
	onClose   func()
	scanErrAt int
	scanErr   error
	iterErr   error
}

func (r *fakeMigrationRows) Close() {
	if !r.closed {
		r.closed = true
		if r.onClose != nil {
			r.onClose()
		}
	}
}

func (r *fakeMigrationRows) Err() error { return r.iterErr }
func (r *fakeMigrationRows) Next() bool {
	if r.closed || r.idx >= len(r.rows) {
		return false
	}
	r.idx++
	return true
}
func (r *fakeMigrationRows) Scan(dest ...any) error {
	cur := r.idx - 1
	if r.scanErr != nil && cur == r.scanErrAt {
		return r.scanErr
	}
	row := r.rows[cur]
	*(dest[0].(*string)) = row.id
	*(dest[1].(*string)) = row.title
	*(dest[2].(*string)) = row.headingPath
	*(dest[3].(*string)) = row.content
	return nil
}

type fakeMigrationBatchTx struct {
	rows          []fakeMigrationChunkRow
	openRows      bool
	queryCursors  []string
	updates       map[string]string
	execWhileOpen bool
	queryErr      error
	scanErr       error
	iterErr       error
	execErrAtID   string
	execErr       error
}

func (f *fakeMigrationBatchTx) Query(_ context.Context, _ string, args ...any) (pgx.Rows, error) {
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	cursor := args[0].(string)
	limit := args[1].(int)
	f.queryCursors = append(f.queryCursors, cursor)

	matched := make([]fakeMigrationChunkRow, 0, limit)
	for _, row := range f.rows {
		if row.id > cursor {
			matched = append(matched, row)
			if len(matched) == limit {
				break
			}
		}
	}
	f.openRows = true
	return &fakeMigrationRows{
		rows:      matched,
		scanErrAt: 0,
		scanErr:   f.scanErr,
		iterErr:   f.iterErr,
		onClose:   func() { f.openRows = false },
	}, nil
}

func (f *fakeMigrationBatchTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if f.openRows {
		f.execWhileOpen = true
		return pgconn.CommandTag{}, errors.New("conn busy: rows still open")
	}
	if !strings.Contains(sql, "to_tsvector('simple', $2::text)") {
		return pgconn.CommandTag{}, fmt.Errorf("unexpected update SQL: %s", sql)
	}
	id := args[0].(string)
	tokenized := args[1].(string)
	if f.execErr != nil && id == f.execErrAtID {
		return pgconn.CommandTag{}, f.execErr
	}
	if f.updates == nil {
		f.updates = make(map[string]string)
	}
	f.updates[id] = tokenized
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func TestBackfillMigration2CJKTSVectors(t *testing.T) {
	t.Run("empty table returns cleanly with zero updates", func(t *testing.T) {
		tx := &fakeMigrationBatchTx{}
		if err := backfillMigration2CJKTSVectorsWithBatchSize(context.Background(), tx, 2); err != nil {
			t.Fatalf("expected nil error on empty table, got %v", err)
		}
		if len(tx.queryCursors) != 1 || tx.queryCursors[0] != "" {
			t.Fatalf("unexpected query cursors: %+v", tx.queryCursors)
		}
		if len(tx.updates) != 0 {
			t.Fatalf("expected 0 updates on empty table, got %d", len(tx.updates))
		}
	})

	t.Run("multi-batch CJK backfill matches BuildTSQuery tokens", func(t *testing.T) {
		tx := &fakeMigrationBatchTx{
			rows: []fakeMigrationChunkRow{
				{id: "doc-1#0", title: "退款对账手册", headingPath: "总览", content: "核对异步回调与对账单状态"},
				{id: "doc-2#0", title: "Aginix 异步运行时架构", headingPath: "", content: "支持高并发异步检索编排"},
				{id: "doc-3#0", title: "会话加密与租户 ACL 下推", headingPath: "安全", content: "强制下推 tenant_id 过滤"},
				{id: "doc-4#0", title: "English Only", headingPath: "Guide", content: "Hybrid pgvector search"},
				{id: "doc-5#0", title: "大模型引用溯源", headingPath: "", content: "验证 Grounding 引用来源"},
			},
		}
		if err := backfillMigration2CJKTSVectorsWithBatchSize(context.Background(), tx, 2); err != nil {
			t.Fatalf("backfillMigration2CJKTSVectorsWithBatchSize failed: %v", err)
		}
		if tx.execWhileOpen {
			t.Fatal("Exec was called while pgx.Rows was still open")
		}
		wantCursors := []string{"", "doc-2#0", "doc-4#0"}
		if len(tx.queryCursors) != len(wantCursors) {
			t.Fatalf("query cursors = %+v, want %+v", tx.queryCursors, wantCursors)
		}
		for i, want := range wantCursors {
			if tx.queryCursors[i] != want {
				t.Fatalf("cursor[%d] = %q, want %q", i, tx.queryCursors[i], want)
			}
		}
		if len(tx.updates) != len(tx.rows) {
			t.Fatalf("updated %d rows, want %d", len(tx.updates), len(tx.rows))
		}

		// Verify each updated token string equals TokenizeForIndex and contains every BuildTSQuery token.
		queryChecks := map[string]string{
			"doc-1#0": "退款对账 异步回调",
			"doc-2#0": "异步运行时 检索编排",
			"doc-3#0": "会话加密 租户",
			"doc-4#0": "hybrid pgvector",
			"doc-5#0": "引用溯源 grounding",
		}
		for _, row := range tx.rows {
			wantIndexed := tokenizer.TokenizeForIndex(row.title + " " + row.headingPath + " " + row.content)
			gotIndexed := tx.updates[row.id]
			if gotIndexed != wantIndexed {
				t.Fatalf("row %s indexed = %q, want %q", row.id, gotIndexed, wantIndexed)
			}
			tokenSet := make(map[string]struct{})
			for _, tok := range strings.Fields(gotIndexed) {
				tokenSet[tok] = struct{}{}
			}
			for _, qTok := range strings.Fields(tokenizer.BuildTSQuery(queryChecks[row.id])) {
				if _, ok := tokenSet[qTok]; !ok {
					t.Fatalf("row %s missing query token %q from %q (indexed: %q)", row.id, qTok, queryChecks[row.id], gotIndexed)
				}
			}
		}
	})

	t.Run("propagates query, scan, iteration, and exec errors", func(t *testing.T) {
		boom := errors.New("db failure")
		if err := backfillMigration2CJKTSVectorsWithBatchSize(context.Background(), &fakeMigrationBatchTx{queryErr: boom}, 2); !errors.Is(err, boom) {
			t.Fatalf("expected query error, got %v", err)
		}
		rows := []fakeMigrationChunkRow{{id: "doc-1#0", title: "测试", content: "正文"}}
		if err := backfillMigration2CJKTSVectorsWithBatchSize(context.Background(), &fakeMigrationBatchTx{rows: rows, scanErr: boom}, 2); !errors.Is(err, boom) {
			t.Fatalf("expected scan error, got %v", err)
		}
		if err := backfillMigration2CJKTSVectorsWithBatchSize(context.Background(), &fakeMigrationBatchTx{rows: rows, iterErr: boom}, 2); !errors.Is(err, boom) {
			t.Fatalf("expected iter error, got %v", err)
		}
		if err := backfillMigration2CJKTSVectorsWithBatchSize(context.Background(), &fakeMigrationBatchTx{rows: rows, execErrAtID: "doc-1#0", execErr: boom}, 2); !errors.Is(err, boom) {
			t.Fatalf("expected exec error, got %v", err)
		}
	})
}

func TestRunMigrationsAndVerifySchemaVersionRealPostgres(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to run real PostgreSQL migration integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect test postgres: %v", err)
	}
	defer pool.Close()

	report1, err := RunMigrations(ctx, pool, 1536)
	if err != nil {
		t.Fatalf("first RunMigrations failed: %v", err)
	}
	if report1.FinalVersion != TargetSchemaVersion {
		t.Fatalf("FinalVersion = %d, want %d", report1.FinalVersion, TargetSchemaVersion)
	}

	// Idempotent second run applies 0 migrations.
	report2, err := RunMigrations(ctx, pool, 1536)
	if err != nil {
		t.Fatalf("second RunMigrations failed: %v", err)
	}
	if len(report2.Applied) != 0 || report2.FinalVersion != TargetSchemaVersion {
		t.Fatalf("expected idempotent re-run with 0 applied, got %+v", report2)
	}

	st := &PostgresStore{pool: pool}
	if err := st.VerifySchemaVersion(ctx); err != nil {
		t.Fatalf("VerifySchemaVersion failed after migrate: %v", err)
	}
}
