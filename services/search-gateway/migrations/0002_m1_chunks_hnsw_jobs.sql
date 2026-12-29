ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS content_hash TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS source_format TEXT NOT NULL DEFAULT 'json',
    ADD COLUMN IF NOT EXISTS chunk_count INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS ingest_status TEXT NOT NULL DEFAULT 'ready';

CREATE TABLE IF NOT EXISTS document_chunks (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    data_scope TEXT NOT NULL,
    chunk_index INT NOT NULL,
    heading_path TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    content_tsv TSVECTOR NOT NULL,
    embedding vector(__EMBEDDING_DIM__),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chunks_tenant_scope
    ON document_chunks (tenant_id, data_scope);

CREATE INDEX IF NOT EXISTS idx_chunks_document
    ON document_chunks (document_id, chunk_index);

CREATE INDEX IF NOT EXISTS idx_chunks_tsv
    ON document_chunks USING GIN (content_tsv);

CREATE INDEX IF NOT EXISTS idx_chunks_embedding_hnsw
    ON document_chunks USING hnsw (embedding vector_cosine_ops);

INSERT INTO document_chunks (
    id,
    document_id,
    tenant_id,
    data_scope,
    chunk_index,
    heading_path,
    content,
    content_tsv,
    embedding,
    created_at,
    updated_at
)
SELECT
    d.id || '#0',
    d.id,
    d.tenant_id,
    d.data_scope,
    0,
    '',
    d.content,
    to_tsvector('simple', coalesce(d.title, '') || ' ' || coalesce(d.content, '')),
    CASE
        WHEN d.embedding IS NOT NULL AND vector_dims(d.embedding) = __EMBEDDING_DIM__
            THEN d.embedding::vector(__EMBEDDING_DIM__)
        ELSE NULL
    END,
    d.created_at,
    d.updated_at
FROM documents d
WHERE NOT EXISTS (
    SELECT 1 FROM document_chunks c WHERE c.document_id = d.id
)
ON CONFLICT (id) DO NOTHING;

UPDATE documents
SET chunk_count = (
    SELECT COUNT(*) FROM document_chunks c WHERE c.document_id = documents.id
)
WHERE chunk_count = 0;

ALTER TABLE embedding_jobs
    ADD COLUMN IF NOT EXISTS lease_owner TEXT,
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attempt INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_attempts INT NOT NULL DEFAULT 5,
    ADD COLUMN IF NOT EXISTS next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS cursor_chunk_id TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_embedding_jobs_sched
    ON embedding_jobs (status, next_run_at, lease_expires_at);
