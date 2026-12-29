package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/tokenizer"
	"aginix/search-gateway/migrations"
)

const (
	// TargetSchemaVersion is the exact schema version required by this binary.
	TargetSchemaVersion int64 = 4

	migrationAdvisoryLockID     int64 = 78123941
	embeddingDimPlaceholder           = "__EMBEDDING_DIM__"
	migration2BackfillBatchSize       = 500
)

const createSchemaMigrationsTableSQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version BIGINT PRIMARY KEY,
    dirty BOOLEAN NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);`

// Migration represents a single versioned SQL migration script embedded in the binary.
type Migration struct {
	Version int64
	Name    string
	SQL     string
}

// MigrationReport summarizes the schema versions before and after RunMigrations.
type MigrationReport struct {
	InitialVersion int64
	FinalVersion   int64
	Applied        []int64
}

// LoadEmbeddedMigrations loads, validates, and renders all embedded SQL migrations
// with the configured pgvector embedding dimension.
func LoadEmbeddedMigrations(embeddingDims int) ([]Migration, error) {
	if embeddingDims < config.MinEmbeddingDims || embeddingDims > config.MaxEmbeddingDims {
		return nil, fmt.Errorf(
			"embedding_dims %d out of allowed range %d..=%d",
			embeddingDims,
			config.MinEmbeddingDims,
			config.MaxEmbeddingDims,
		)
	}

	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations directory: %w", err)
	}

	dimStr := strconv.Itoa(embeddingDims)
	var result []Migration
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		ver, err := parseMigrationVersion(entry.Name())
		if err != nil {
			return nil, err
		}
		raw, err := fs.ReadFile(migrations.FS, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read embedded migration %s: %w", entry.Name(), err)
		}
		rendered := strings.ReplaceAll(string(raw), embeddingDimPlaceholder, dimStr)
		if strings.TrimSpace(rendered) == "" {
			return nil, fmt.Errorf("embedded migration %s is empty", entry.Name())
		}
		result = append(result, Migration{
			Version: ver,
			Name:    entry.Name(),
			SQL:     rendered,
		})
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Version < result[j].Version
	})

	if len(result) == 0 {
		return nil, errors.New("no embedded SQL migrations found")
	}
	for i, m := range result {
		want := int64(i + 1)
		if m.Version != want {
			return nil, fmt.Errorf("non-monotonic embedded migration sequence: index %d has version %d, want %d (%s)", i, m.Version, want, m.Name)
		}
	}
	if last := result[len(result)-1].Version; last != TargetSchemaVersion {
		return nil, fmt.Errorf("embedded migrations max version %d does not match TargetSchemaVersion %d", last, TargetSchemaVersion)
	}

	return result, nil
}

func parseMigrationVersion(filename string) (int64, error) {
	prefix, _, ok := strings.Cut(filename, "_")
	if !ok || prefix == "" {
		return 0, fmt.Errorf("migration filename %q must follow <NNNN>_<name>.sql", filename)
	}
	ver, err := strconv.ParseInt(prefix, 10, 64)
	if err != nil || ver <= 0 {
		return 0, fmt.Errorf("invalid migration version prefix in %q", filename)
	}
	return ver, nil
}

// CheckSchemaVersionMatch enforces that the database schema matches target cleanly.
func CheckSchemaVersionMatch(current int64, dirty bool, target int64) error {
	if dirty {
		return fmt.Errorf("database schema version %d is dirty; manual inspection required before starting search-gateway", current)
	}
	if current != target {
		return fmt.Errorf("database schema version mismatch: current=%d target=%d (run 'search-gateway migrate')", current, target)
	}
	return nil
}

// PlanPendingMigrations returns the strictly ascending subset of migrations with Version > current.
// It fails closed if the migration list is empty/non-ascending or if the database is dirty,
// negative, or ahead of the highest available migration version.
func PlanPendingMigrations(all []Migration, current int64, dirty bool) ([]Migration, error) {
	if dirty {
		return nil, fmt.Errorf("database schema version %d is dirty; manual inspection required before running migrations", current)
	}
	if current < 0 {
		return nil, fmt.Errorf("invalid current schema version %d", current)
	}
	if len(all) == 0 {
		return nil, errors.New("migrations list must not be empty")
	}

	var prev int64
	for _, m := range all {
		if m.Version <= prev {
			return nil, fmt.Errorf("migrations list is not strictly ascending at version %d", m.Version)
		}
		prev = m.Version
	}

	maxVersion := all[len(all)-1].Version
	if current > maxVersion {
		return nil, fmt.Errorf("database schema version %d is ahead of binary target version %d; automatic downgrade is forbidden", current, maxVersion)
	}

	pending := make([]Migration, 0, len(all))
	for _, m := range all {
		if m.Version > current {
			pending = append(pending, m)
		}
	}
	return pending, nil
}

// RunMigrations acquires a PostgreSQL advisory lock on a dedicated session connection,
// ensures schema_migrations exists, and applies all pending migrations in order.
func RunMigrations(ctx context.Context, pool *pgxpool.Pool, embeddingDims int) (report MigrationReport, retErr error) {
	if pool == nil {
		return MigrationReport{}, errors.New("postgres pool must not be nil")
	}
	all, err := LoadEmbeddedMigrations(embeddingDims)
	if err != nil {
		return MigrationReport{}, err
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return MigrationReport{}, fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	// Disable any short runtime statement_timeout on the dedicated migration session
	// before waiting on pg_advisory_lock or executing DDL.
	if _, err := conn.Exec(ctx, "SET statement_timeout = 0"); err != nil {
		return MigrationReport{}, fmt.Errorf("disable statement_timeout for migration session: %w", err)
	}
	defer func() {
		if conn.Conn().IsClosed() {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(cleanupCtx, "RESET statement_timeout"); err != nil {
			_ = conn.Conn().Close(cleanupCtx)
		}
	}()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationAdvisoryLockID); err != nil {
		return MigrationReport{}, fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := releaseAdvisoryLock(unlockCtx, conn, migrationAdvisoryLockID); err != nil {
			// Close the physical connection before conn.Release() so a session that
			// may still hold the advisory lock is destroyed rather than returned to the pool.
			_ = conn.Conn().Close(unlockCtx)
			if retErr == nil {
				retErr = err
			}
		}
	}()

	if _, err := conn.Exec(ctx, createSchemaMigrationsTableSQL); err != nil {
		return MigrationReport{}, fmt.Errorf("create schema_migrations table: %w", err)
	}

	current, dirty, err := querySchemaVersion(ctx, conn)
	if err != nil {
		return MigrationReport{}, err
	}

	pending, err := PlanPendingMigrations(all, current, dirty)
	if err != nil {
		return MigrationReport{}, err
	}

	report = MigrationReport{
		InitialVersion: current,
		FinalVersion:   current,
	}

	for _, m := range pending {
		// Durably record dirty=true before running the migration transaction so an
		// interrupted or failed migration fails closed on subsequent startups.
		if _, err := conn.Exec(
			ctx,
			`INSERT INTO schema_migrations (version, dirty, applied_at)
			 VALUES ($1, TRUE, NOW())
			 ON CONFLICT (version) DO UPDATE SET dirty = TRUE, applied_at = NOW()`,
			m.Version,
		); err != nil {
			return report, fmt.Errorf("mark migration %d (%s) dirty: %w", m.Version, m.Name, err)
		}

		if err := applyMigrationTx(ctx, conn, m); err != nil {
			return report, err
		}

		report.Applied = append(report.Applied, m.Version)
		report.FinalVersion = m.Version
	}

	return report, nil
}

func applyMigrationTx(ctx context.Context, conn *pgxpool.Conn, m Migration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin transaction for migration %d (%s): %w", m.Version, m.Name, err)
	}
	committed := false
	defer func() {
		if !committed {
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(rollbackCtx)
		}
	}()

	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = 0"); err != nil {
		return fmt.Errorf("disable statement_timeout for migration %d (%s): %w", m.Version, m.Name, err)
	}
	if _, err := tx.Exec(ctx, m.SQL, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("execute migration %d (%s): %w", m.Version, m.Name, err)
	}
	if m.Version == 2 {
		if err := backfillMigration2CJKTSVectors(ctx, tx); err != nil {
			return fmt.Errorf("backfill CJK tsvectors for migration %d (%s): %w", m.Version, m.Name, err)
		}
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE schema_migrations SET dirty = FALSE, applied_at = NOW() WHERE version = $1`,
		m.Version,
	); err != nil {
		return fmt.Errorf("clear dirty flag for migration %d (%s): %w", m.Version, m.Name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit migration %d (%s): %w", m.Version, m.Name, err)
	}
	committed = true
	return nil
}

type migrationBatchTx interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

const (
	selectMigration2BackfillBatchSQL = `
SELECT c.id, COALESCE(d.title, ''), COALESCE(c.heading_path, ''), COALESCE(c.content, '')
FROM document_chunks c
JOIN documents d ON d.id = c.document_id
WHERE c.id > $1::text
ORDER BY c.id ASC
LIMIT $2`

	updateMigration2ChunkTSVectorSQL = `
UPDATE document_chunks
SET content_tsv = to_tsvector('simple', $2::text)
WHERE id = $1::text`
)

func backfillMigration2CJKTSVectors(ctx context.Context, tx migrationBatchTx) error {
	return backfillMigration2CJKTSVectorsWithBatchSize(ctx, tx, migration2BackfillBatchSize)
}

func backfillMigration2CJKTSVectorsWithBatchSize(ctx context.Context, tx migrationBatchTx, batchSize int) error {
	if batchSize <= 0 {
		batchSize = migration2BackfillBatchSize
	}
	type chunkBackfillRow struct {
		id          string
		title       string
		headingPath string
		content     string
	}

	lastID := ""
	for {
		rows, err := tx.Query(ctx, selectMigration2BackfillBatchSQL, lastID, batchSize)
		if err != nil {
			return fmt.Errorf("query document_chunks batch after %q: %w", lastID, err)
		}
		batch := make([]chunkBackfillRow, 0, batchSize)
		for rows.Next() {
			var r chunkBackfillRow
			if err := rows.Scan(&r.id, &r.title, &r.headingPath, &r.content); err != nil {
				rows.Close()
				return fmt.Errorf("scan document_chunks row: %w", err)
			}
			batch = append(batch, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("iterate document_chunks batch: %w", err)
		}
		rows.Close()

		if len(batch) == 0 {
			return nil
		}
		for _, r := range batch {
			tokenized := tokenizer.TokenizeForIndex(r.title + " " + r.headingPath + " " + r.content)
			if _, err := tx.Exec(ctx, updateMigration2ChunkTSVectorSQL, r.id, tokenized); err != nil {
				return fmt.Errorf("update content_tsv for chunk %q: %w", r.id, err)
			}
		}
		lastID = batch[len(batch)-1].id
		if len(batch) < batchSize {
			return nil
		}
	}
}

func releaseAdvisoryLock(ctx context.Context, q rowQuerier, lockID int64) error {
	var unlocked bool
	if err := q.QueryRow(ctx, "SELECT pg_advisory_unlock($1)", lockID).Scan(&unlocked); err != nil {
		return fmt.Errorf("release migration advisory lock: %w", err)
	}
	if !unlocked {
		return fmt.Errorf("release migration advisory lock: pg_advisory_unlock(%d) returned false", lockID)
	}
	return nil
}

// VerifySchemaVersion checks that schema_migrations exists, is not dirty, and equals TargetSchemaVersion.
func (s *PostgresStore) VerifySchemaVersion(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return errors.New("postgres store is not initialized")
	}
	return VerifySchemaVersion(ctx, s.pool)
}

// VerifySchemaVersion checks that schema_migrations exists, is not dirty, and equals TargetSchemaVersion.
func VerifySchemaVersion(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return errors.New("postgres pool must not be nil")
	}
	return verifySchemaVersionWithQuerier(ctx, pool)
}

func verifySchemaVersionWithQuerier(ctx context.Context, q rowQuerier) error {
	current, dirty, err := querySchemaVersion(ctx, q)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
			return fmt.Errorf("schema_migrations table does not exist (run 'search-gateway migrate'): %w", err)
		}
		return err
	}
	return CheckSchemaVersionMatch(current, dirty, TargetSchemaVersion)
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func querySchemaVersion(ctx context.Context, q rowQuerier) (int64, bool, error) {
	var (
		version int64
		dirty   bool
	)
	err := q.QueryRow(
		ctx,
		`SELECT version, dirty FROM schema_migrations ORDER BY dirty DESC, version DESC LIMIT 1`,
	).Scan(&version, &dirty)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("query schema_migrations: %w", err)
	}
	return version, dirty, nil
}
