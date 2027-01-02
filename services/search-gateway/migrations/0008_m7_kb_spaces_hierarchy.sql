CREATE TABLE IF NOT EXISTS knowledge_spaces (
    space_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    data_scope TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    default_sensitivity TEXT NOT NULL DEFAULT 'internal'
        CHECK (default_sensitivity IN ('public', 'internal', 'confidential', 'restricted')),
    default_chunk_max_chars INT NULL
        CHECK (default_chunk_max_chars IS NULL OR (default_chunk_max_chars >= 200 AND default_chunk_max_chars <= 8000)),
    default_chunk_overlap_chars INT NULL
        CHECK (default_chunk_overlap_chars IS NULL OR (default_chunk_overlap_chars >= 0 AND default_chunk_overlap_chars <= 4000)),
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_knowledge_spaces_tenant_scope_name
    ON knowledge_spaces (tenant_id, data_scope, name);

CREATE UNIQUE INDEX IF NOT EXISTS idx_knowledge_spaces_default_per_scope
    ON knowledge_spaces (tenant_id, data_scope)
    WHERE is_default = TRUE;

CREATE INDEX IF NOT EXISTS idx_knowledge_spaces_tenant_scope
    ON knowledge_spaces (tenant_id, data_scope);

CREATE TABLE IF NOT EXISTS knowledge_folders (
    folder_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    space_id TEXT NOT NULL REFERENCES knowledge_spaces(space_id) ON DELETE RESTRICT,
    parent_id TEXT NULL REFERENCES knowledge_folders(folder_id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    depth INT NOT NULL CHECK (depth >= 1 AND depth <= 5),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_knowledge_folders_space_path
    ON knowledge_folders (space_id, path);

CREATE INDEX IF NOT EXISTS idx_knowledge_folders_space_path_prefix
    ON knowledge_folders (space_id, path text_pattern_ops);

CREATE INDEX IF NOT EXISTS idx_knowledge_folders_parent
    ON knowledge_folders (parent_id)
    WHERE parent_id IS NOT NULL;

ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS space_id TEXT NULL REFERENCES knowledge_spaces(space_id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS folder_id TEXT NULL REFERENCES knowledge_folders(folder_id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS source_id TEXT NULL,
    ADD COLUMN IF NOT EXISTS external_id TEXT NULL,
    ADD COLUMN IF NOT EXISTS source_url TEXT NULL;

INSERT INTO knowledge_spaces (
    space_id,
    tenant_id,
    data_scope,
    name,
    description,
    is_default,
    default_sensitivity
)
SELECT DISTINCT
    'sp_def_' || md5(convert_to(d.tenant_id, 'UTF8') || '\x00'::bytea || convert_to(d.data_scope, 'UTF8')),
    d.tenant_id,
    d.data_scope,
    'Default',
    'Auto-created default knowledge space',
    TRUE,
    'internal'
FROM documents d
ON CONFLICT DO NOTHING;

UPDATE documents d
SET space_id = s.space_id
FROM knowledge_spaces s
WHERE d.space_id IS NULL
  AND s.tenant_id = d.tenant_id
  AND s.data_scope = d.data_scope
  AND s.is_default = TRUE;

ALTER TABLE documents
    ALTER COLUMN space_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_documents_tenant_space_folder
    ON documents (tenant_id, space_id, folder_id);

CREATE INDEX IF NOT EXISTS idx_documents_tenant_source
    ON documents (tenant_id, source_id)
    WHERE source_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_documents_tenant_source_external
    ON documents (tenant_id, source_id, external_id)
    WHERE source_id IS NOT NULL AND external_id IS NOT NULL;
