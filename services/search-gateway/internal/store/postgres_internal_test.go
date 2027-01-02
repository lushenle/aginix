package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readDocumentQuerySection(t *testing.T, queryName string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "sql", "queries", "documents.sql"))
	if err != nil {
		t.Fatalf("read documents.sql: %v", err)
	}
	marker := "-- name: " + queryName + " "
	text := string(raw)
	start := strings.Index(text, marker)
	if start < 0 {
		t.Fatalf("query %q not found in documents.sql", queryName)
	}
	rest := text[start+len(marker):]
	if next := strings.Index(rest, "\n-- name:"); next >= 0 {
		return rest[:next]
	}
	return rest
}

func TestUpsertParentDocumentSQLClearsStaleEmbeddingOnContentHashChange(t *testing.T) {
	q := readDocumentQuerySection(t, "UpsertParentDocument")
	if strings.Contains(q, "COALESCE(EXCLUDED.embedding, documents.embedding)") {
		t.Fatalf("UpsertParentDocument must not preserve stale embedding via COALESCE:\n%s", q)
	}
	for _, want := range []string{
		"WHEN EXCLUDED.embedding IS NOT NULL THEN EXCLUDED.embedding",
		"WHEN documents.content_hash IS DISTINCT FROM EXCLUDED.content_hash THEN NULL",
		"ELSE documents.embedding",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("UpsertParentDocument missing %q:\n%s", want, q)
		}
	}
}

func TestUpdateDocumentMetadataOnHashHitSQLContract(t *testing.T) {
	q := readDocumentQuerySection(t, "UpdateDocumentMetadataOnHashHit")
	for _, want := range []string{
		"UPDATE documents",
		"sensitivity = sqlc.arg(sensitivity)::text",
		"metadata = sqlc.arg(metadata)::text::jsonb",
		"index_version = sqlc.arg(index_version)::text",
		"updated_at = NOW()",
		"WHERE id = sqlc.arg(id)::text",
		"AND tenant_id = sqlc.arg(tenant_id)::text",
		"AND data_scope = sqlc.arg(data_scope)::text",
		"AND (sqlc.narg(allowed_scopes)::text[] IS NULL OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[]))",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("UpdateDocumentMetadataOnHashHit missing %q:\n%s", want, q)
		}
	}
	for _, forbidden := range []string{"embedding", "document_chunks", "content ="} {
		if strings.Contains(strings.ToLower(q), forbidden) {
			t.Fatalf("UpdateDocumentMetadataOnHashHit must not modify %q:\n%s", forbidden, q)
		}
	}
}

func TestDocumentQuerySpaceAndFolderPrefixContract(t *testing.T) {
	for _, name := range []string{"SearchChunksFTS", "SearchChunksVector", "ListDocumentsByTenant", "ListDocumentsByTenantOffset"} {
		q := readDocumentQuerySection(t, name)
		for _, want := range []string{
			"sqlc.narg(space_id)::text",
			"f.path = sqlc.narg(folder_path_prefix)::text",
			"f.path LIKE sqlc.narg(folder_path_like)::text || '/%' ESCAPE '\\'",
		} {
			if !strings.Contains(q, want) {
				t.Fatalf("%s missing exact folder-prefix contract %q:\n%s", name, want, q)
			}
		}
	}
}
