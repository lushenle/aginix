-- name: GetObservabilitySettings :one
SELECT trace_sample_ratio, slow_query_threshold_ms, revision, updated_at
FROM runtime_observability_settings
WHERE id = 1;

-- name: LockObservabilitySettingsRevision :one
SELECT revision
FROM runtime_observability_settings
WHERE id = 1
FOR UPDATE;

-- name: UpsertObservabilitySettings :one
INSERT INTO runtime_observability_settings (id, trace_sample_ratio, slow_query_threshold_ms, revision, updated_at)
VALUES (1, sqlc.arg(trace_sample_ratio)::double precision, sqlc.arg(slow_query_threshold_ms)::int, sqlc.arg(revision)::bigint, NOW())
ON CONFLICT (id) DO UPDATE SET
    trace_sample_ratio = EXCLUDED.trace_sample_ratio,
    slow_query_threshold_ms = EXCLUDED.slow_query_threshold_ms,
    revision = EXCLUDED.revision,
    updated_at = NOW()
RETURNING trace_sample_ratio, slow_query_threshold_ms, revision, updated_at;

-- name: InsertControlPlaneAuditEvent :exec
INSERT INTO audit_events (
    event_id, kind, outcome, request_id, trace_id,
    tenant_fingerprint, subject_fingerprint, policy_version,
    operation, reason
)
VALUES (
    sqlc.arg(event_id)::text,
    'mutation',
    'succeeded',
    sqlc.arg(request_id)::text,
    sqlc.arg(trace_id)::text,
    sqlc.narg(tenant_fingerprint)::text,
    sqlc.arg(subject_fingerprint)::text,
    sqlc.narg(policy_version)::text,
    sqlc.arg(operation)::text,
    sqlc.arg(reason)::text
);

-- name: InsertControlPlaneRevision :one
INSERT INTO control_plane_revisions (
    kind, target_id, payload_json, change_summary, actor_subject_fp, audit_event_id
)
VALUES (
    sqlc.arg(kind)::text,
    sqlc.arg(target_id)::text,
    sqlc.arg(payload_json)::jsonb,
    sqlc.arg(change_summary)::text,
    sqlc.arg(actor_subject_fp)::text,
    sqlc.arg(audit_event_id)::text
)
RETURNING revision;

-- name: GetLatestControlPlaneRevision :one
SELECT COALESCE(MAX(revision), 0)::bigint AS latest_revision
FROM control_plane_revisions;

-- name: GetControlPlaneRevision :one
SELECT revision, kind, target_id, payload_json, change_summary, actor_subject_fp, audit_event_id, created_at
FROM control_plane_revisions
WHERE revision = sqlc.arg(revision)::bigint;

-- name: ListControlPlaneRevisions :many
SELECT revision, kind, target_id, payload_json, change_summary, actor_subject_fp, audit_event_id, created_at
FROM control_plane_revisions
WHERE (sqlc.arg(kind)::text = '' OR kind = sqlc.arg(kind)::text)
  AND (sqlc.arg(target_id)::text = '' OR target_id = sqlc.arg(target_id)::text)
ORDER BY revision DESC
LIMIT sqlc.arg(page_limit)::int;

-- name: ListTenants :many
SELECT tenant_id, display_name, status, revision, updated_at
FROM tenants
ORDER BY tenant_id ASC;

-- name: LockTenantRevision :one
SELECT revision
FROM tenants
WHERE tenant_id = sqlc.arg(tenant_id)::text
FOR UPDATE;

-- name: EnsureTenantExists :exec
INSERT INTO tenants (tenant_id, display_name, status, revision, updated_at)
VALUES (sqlc.arg(tenant_id)::text, sqlc.arg(tenant_id)::text, 'active', 1, NOW())
ON CONFLICT (tenant_id) DO NOTHING;

-- name: UpsertTenant :one
INSERT INTO tenants (tenant_id, display_name, status, revision, updated_at)
VALUES (sqlc.arg(tenant_id)::text, sqlc.arg(display_name)::text, sqlc.arg(status)::text, sqlc.arg(revision)::bigint, NOW())
ON CONFLICT (tenant_id) DO UPDATE SET
    display_name = EXCLUDED.display_name,
    status = EXCLUDED.status,
    revision = EXCLUDED.revision,
    updated_at = NOW()
RETURNING tenant_id, display_name, status, revision, updated_at;

-- name: ListOrgMappings :many
SELECT provider, organization, tenant_id, permissions, data_scopes, enabled, revision, updated_at
FROM org_tenant_mappings
ORDER BY provider ASC, organization ASC;

-- name: GetMaxOrgMappingRevision :one
SELECT COALESCE(MAX(revision), 0)::bigint AS max_revision
FROM org_tenant_mappings;

-- name: ClearOrgMappings :exec
DELETE FROM org_tenant_mappings;

-- name: InsertOrgMapping :one
INSERT INTO org_tenant_mappings (provider, organization, tenant_id, permissions, data_scopes, enabled, revision, updated_at)
VALUES (
    sqlc.arg(provider)::text,
    sqlc.arg(organization)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(permissions)::text[],
    sqlc.arg(data_scopes)::text[],
    sqlc.arg(enabled)::boolean,
    sqlc.arg(revision)::bigint,
    NOW()
)
RETURNING provider, organization, tenant_id, permissions, data_scopes, enabled, revision, updated_at;

-- name: ListTenantPolicies :many
SELECT *
FROM tenant_policies
ORDER BY tenant_id ASC;

-- name: GetTenantPolicy :one
SELECT *
FROM tenant_policies
WHERE tenant_id = sqlc.arg(tenant_id)::text;

-- name: LockTenantPolicyRevision :one
SELECT revision
FROM tenant_policies
WHERE tenant_id = sqlc.arg(tenant_id)::text
FOR UPDATE;

-- name: UpsertTenantPolicy :one
INSERT INTO tenant_policies (
    tenant_id, quota_window_secs, quota_max_requests, quota_max_active,
    max_iterations, max_tasks, max_candidates, max_limit,
    default_answer_mode, require_grounding, max_sensitivity,
    allowed_metadata_fields, chat_provider_id, chat_model, chat_fallback_models, prompt_profile_id,
    daily_token_limit, monthly_token_limit, daily_cost_limit_micros, monthly_cost_limit_micros,
    budget_warn_percent, budget_exceeded_action,
    reranker_enabled, reranker_top_n, chunk_max_chars, chunk_overlap_chars,
    revision, updated_at
) VALUES (
    sqlc.arg(tenant_id)::text,
    sqlc.narg(quota_window_secs)::int,
    sqlc.narg(quota_max_requests)::int,
    sqlc.narg(quota_max_active)::int,
    sqlc.narg(max_iterations)::int,
    sqlc.narg(max_tasks)::int,
    sqlc.narg(max_candidates)::int,
    sqlc.narg(max_limit)::int,
    sqlc.arg(default_answer_mode)::boolean,
    sqlc.arg(require_grounding)::boolean,
    sqlc.arg(max_sensitivity)::text,
    sqlc.arg(allowed_metadata_fields)::text[],
    sqlc.narg(chat_provider_id)::text,
    sqlc.narg(chat_model)::text,
    sqlc.arg(chat_fallback_models)::jsonb,
    sqlc.narg(prompt_profile_id)::text,
    sqlc.narg(daily_token_limit)::bigint,
    sqlc.narg(monthly_token_limit)::bigint,
    sqlc.narg(daily_cost_limit_micros)::bigint,
    sqlc.narg(monthly_cost_limit_micros)::bigint,
    sqlc.arg(budget_warn_percent)::int,
    sqlc.arg(budget_exceeded_action)::text,
    sqlc.narg(reranker_enabled)::boolean,
    sqlc.narg(reranker_top_n)::int,
    sqlc.narg(chunk_max_chars)::int,
    sqlc.narg(chunk_overlap_chars)::int,
    sqlc.arg(revision)::bigint,
    NOW()
)
ON CONFLICT (tenant_id) DO UPDATE SET
    quota_window_secs = EXCLUDED.quota_window_secs,
    quota_max_requests = EXCLUDED.quota_max_requests,
    quota_max_active = EXCLUDED.quota_max_active,
    max_iterations = EXCLUDED.max_iterations,
    max_tasks = EXCLUDED.max_tasks,
    max_candidates = EXCLUDED.max_candidates,
    max_limit = EXCLUDED.max_limit,
    default_answer_mode = EXCLUDED.default_answer_mode,
    require_grounding = EXCLUDED.require_grounding,
    max_sensitivity = EXCLUDED.max_sensitivity,
    allowed_metadata_fields = EXCLUDED.allowed_metadata_fields,
    chat_provider_id = EXCLUDED.chat_provider_id,
    chat_model = EXCLUDED.chat_model,
    chat_fallback_models = EXCLUDED.chat_fallback_models,
    prompt_profile_id = EXCLUDED.prompt_profile_id,
    daily_token_limit = EXCLUDED.daily_token_limit,
    monthly_token_limit = EXCLUDED.monthly_token_limit,
    daily_cost_limit_micros = EXCLUDED.daily_cost_limit_micros,
    monthly_cost_limit_micros = EXCLUDED.monthly_cost_limit_micros,
    budget_warn_percent = EXCLUDED.budget_warn_percent,
    budget_exceeded_action = EXCLUDED.budget_exceeded_action,
    reranker_enabled = EXCLUDED.reranker_enabled,
    reranker_top_n = EXCLUDED.reranker_top_n,
    chunk_max_chars = EXCLUDED.chunk_max_chars,
    chunk_overlap_chars = EXCLUDED.chunk_overlap_chars,
    revision = EXCLUDED.revision,
    updated_at = NOW()
RETURNING *;

-- name: ListPromptProfiles :many
SELECT profile_id, name, system_prompt, temperature, max_context_chars, min_citations, revision, updated_at
FROM prompt_profiles
ORDER BY profile_id ASC;

-- name: LockPromptProfileRevision :one
SELECT revision
FROM prompt_profiles
WHERE profile_id = sqlc.arg(profile_id)::text
FOR UPDATE;

-- name: UpsertPromptProfile :one
INSERT INTO prompt_profiles (profile_id, name, system_prompt, temperature, max_context_chars, min_citations, revision, updated_at)
VALUES (
    sqlc.arg(profile_id)::text,
    sqlc.arg(name)::text,
    sqlc.arg(system_prompt)::text,
    sqlc.arg(temperature)::real,
    sqlc.arg(max_context_chars)::int,
    sqlc.arg(min_citations)::int,
    sqlc.arg(revision)::bigint,
    NOW()
)
ON CONFLICT (profile_id) DO UPDATE SET
    name = EXCLUDED.name,
    system_prompt = EXCLUDED.system_prompt,
    temperature = EXCLUDED.temperature,
    max_context_chars = EXCLUDED.max_context_chars,
    min_citations = EXCLUDED.min_citations,
    revision = EXCLUDED.revision,
    updated_at = NOW()
RETURNING profile_id, name, system_prompt, temperature, max_context_chars, min_citations, revision, updated_at;

-- name: DeletePromptProfile :execrows
DELETE FROM prompt_profiles
WHERE profile_id = sqlc.arg(profile_id)::text;

-- name: ListModelPricing :many
SELECT provider_id, model, input_cost_per_million_micros, output_cost_per_million_micros, updated_at
FROM model_pricing
ORDER BY provider_id ASC, model ASC;

-- name: UpsertModelPricing :one
INSERT INTO model_pricing (provider_id, model, input_cost_per_million_micros, output_cost_per_million_micros, updated_at)
VALUES (
    sqlc.arg(provider_id)::text,
    sqlc.arg(model)::text,
    sqlc.arg(input_cost_per_million_micros)::bigint,
    sqlc.arg(output_cost_per_million_micros)::bigint,
    NOW()
)
ON CONFLICT (provider_id, model) DO UPDATE SET
    input_cost_per_million_micros = EXCLUDED.input_cost_per_million_micros,
    output_cost_per_million_micros = EXCLUDED.output_cost_per_million_micros,
    updated_at = NOW()
RETURNING provider_id, model, input_cost_per_million_micros, output_cost_per_million_micros, updated_at;
