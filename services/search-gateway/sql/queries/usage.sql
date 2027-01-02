-- name: AggregateTokenUsageByDate :many
SELECT
    TO_CHAR(usage_date, 'YYYY-MM-DD')::text AS day,
    COALESCE(SUM(input_tokens), 0)::bigint AS input_tokens,
    COALESCE(SUM(output_tokens), 0)::bigint AS output_tokens,
    COALESCE(SUM(cost_micros), 0)::bigint AS cost_micros,
    COUNT(*)::bigint AS request_count
FROM token_usage_ledger
WHERE (sqlc.arg(tenant_id)::text = '' OR tenant_id = sqlc.arg(tenant_id)::text)
  AND usage_date >= sqlc.arg(from_date)::text::date
  AND usage_date <= sqlc.arg(to_date)::text::date
GROUP BY usage_date
ORDER BY usage_date ASC;

-- name: AggregateTokenUsageByModel :many
SELECT
    provider_id,
    model,
    COALESCE(SUM(input_tokens), 0)::bigint AS input_tokens,
    COALESCE(SUM(output_tokens), 0)::bigint AS output_tokens,
    COALESCE(SUM(cost_micros), 0)::bigint AS cost_micros,
    COUNT(*)::bigint AS request_count
FROM token_usage_ledger
WHERE (sqlc.arg(tenant_id)::text = '' OR tenant_id = sqlc.arg(tenant_id)::text)
  AND usage_date >= sqlc.arg(from_date)::text::date
  AND usage_date <= sqlc.arg(to_date)::text::date
GROUP BY provider_id, model
ORDER BY SUM(cost_micros) DESC, (SUM(input_tokens) + SUM(output_tokens)) DESC, provider_id ASC, model ASC;

-- name: InsertTokenUsageBatch :batchone
INSERT INTO token_usage_ledger (
    request_id, tenant_id, provider_id, model,
    input_tokens, output_tokens, cost_micros, estimated, usage_date
)
VALUES (
    sqlc.arg(request_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(provider_id)::text,
    sqlc.arg(model)::text,
    sqlc.arg(input_tokens)::bigint,
    sqlc.arg(output_tokens)::bigint,
    sqlc.arg(cost_micros)::bigint,
    sqlc.arg(estimated)::boolean,
    sqlc.arg(usage_date)::text::date
)
ON CONFLICT (request_id) DO NOTHING
RETURNING request_id;
