package store

import (
	"strings"
	"testing"
)

func TestUpsertParentDocumentSQLClearsStaleEmbeddingOnContentHashChange(t *testing.T) {
	if strings.Contains(upsertParentDocumentSQL, "COALESCE(EXCLUDED.embedding, documents.embedding)") {
		t.Fatalf("upsertParentDocumentSQL must not preserve stale embedding via COALESCE:\n%s", upsertParentDocumentSQL)
	}
	for _, want := range []string{
		"WHEN EXCLUDED.embedding IS NOT NULL THEN EXCLUDED.embedding",
		"WHEN documents.content_hash IS DISTINCT FROM EXCLUDED.content_hash THEN NULL",
		"ELSE documents.embedding",
	} {
		if !strings.Contains(upsertParentDocumentSQL, want) {
			t.Fatalf("upsertParentDocumentSQL missing %q:\n%s", want, upsertParentDocumentSQL)
		}
	}
}

func TestUpdateDocumentMetadataOnHashHitSQLContract(t *testing.T) {
	for _, want := range []string{
		"UPDATE documents",
		"sensitivity = $4::text",
		"metadata = $5::text::jsonb",
		"index_version = $6::text",
		"updated_at = NOW()",
		"WHERE id = $1::text",
		"AND tenant_id = $2::text",
		"AND data_scope = $3::text",
		"AND ($7::text[] IS NULL OR data_scope = ANY($7::text[]))",
	} {
		if !strings.Contains(updateDocumentMetadataOnHashHitSQL, want) {
			t.Fatalf("updateDocumentMetadataOnHashHitSQL missing %q:\n%s", want, updateDocumentMetadataOnHashHitSQL)
		}
	}
	for _, forbidden := range []string{"embedding", "document_chunks", "content ="} {
		if strings.Contains(strings.ToLower(updateDocumentMetadataOnHashHitSQL), forbidden) {
			t.Fatalf("updateDocumentMetadataOnHashHitSQL must not modify %q:\n%s", forbidden, updateDocumentMetadataOnHashHitSQL)
		}
	}
}
