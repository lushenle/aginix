package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// MaxUsageBatchSize bounds the number of token usage records accepted in one batch request.
	MaxUsageBatchSize = 256
	// MaxUsageSummaryWindowDays bounds the inclusive calendar date span for usage summary queries.
	MaxUsageSummaryWindowDays = 93
	// DefaultUsageSummaryWindowDays is used when `from` is omitted on summary queries.
	DefaultUsageSummaryWindowDays = 30
	maxUsageIdentifierLen         = 128
)

// TokenUsageRecord represents one idempotent per-request LLM token usage entry.
type TokenUsageRecord struct {
	RequestID    string `json:"request_id"`
	TenantID     string `json:"tenant_id"`
	ProviderID   string `json:"provider_id"`
	Model        string `json:"model"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	CostMicros   int64  `json:"cost_micros"`
	Estimated    bool   `json:"estimated"`
	UsageDate    string `json:"usage_date,omitempty"`
}

// TokenUsageSummaryFilter defines date-bounded aggregation parameters for token_usage_ledger.
type TokenUsageSummaryFilter struct {
	TenantID string
	From     time.Time
	To       time.Time
}

// TokenUsageDateBreakdown aggregates token consumption and cost for one UTC calendar day.
type TokenUsageDateBreakdown struct {
	Date         string `json:"date"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	TotalTokens  int64  `json:"total_tokens"`
	CostMicros   int64  `json:"cost_micros"`
	RequestCount int64  `json:"request_count"`
}

// TokenUsageModelBreakdown aggregates token consumption and cost for one (provider_id, model) pair.
type TokenUsageModelBreakdown struct {
	ProviderID   string `json:"provider_id"`
	Model        string `json:"model"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	TotalTokens  int64  `json:"total_tokens"`
	CostMicros   int64  `json:"cost_micros"`
	RequestCount int64  `json:"request_count"`
}

// TokenUsageSummary holds total, daily, and per-model token consumption for a bounded date window.
type TokenUsageSummary struct {
	TenantID     string                     `json:"tenant_id,omitempty"`
	From         string                     `json:"from"`
	To           string                     `json:"to"`
	InputTokens  int64                      `json:"input_tokens"`
	OutputTokens int64                      `json:"output_tokens"`
	TotalTokens  int64                      `json:"total_tokens"`
	CostMicros   int64                      `json:"cost_micros"`
	RequestCount int64                      `json:"request_count"`
	ByDate       []TokenUsageDateBreakdown  `json:"by_date"`
	ByModel      []TokenUsageModelBreakdown `json:"by_model"`
}

// UsageStore defines idempotent token usage ingestion and bounded summary queries.
type UsageStore interface {
	InsertTokenUsageBatch(ctx context.Context, records []TokenUsageRecord) (int, error)
	QueryTokenUsageSummary(ctx context.Context, filter TokenUsageSummaryFilter) (TokenUsageSummary, error)
}

// ValidateBoundedUsageIdentifier trims and validates a bounded identifier without control characters.
func ValidateBoundedUsageIdentifier(field, raw string) (string, error) {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x1f || b == 0x7f {
			return "", fmt.Errorf("%w: %s contains control characters", ErrInvalidControlPlaneInput, field)
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxUsageIdentifierLen {
		return "", fmt.Errorf("%w: %s must be 1..=%d chars", ErrInvalidControlPlaneInput, field, maxUsageIdentifierLen)
	}
	return trimmed, nil
}

// ValidateTokenUsageRecord validates and normalizes one token usage ledger record.
func ValidateTokenUsageRecord(in TokenUsageRecord, now time.Time) (TokenUsageRecord, error) {
	var err error
	if in.RequestID, err = ValidateBoundedUsageIdentifier("request_id", in.RequestID); err != nil {
		return TokenUsageRecord{}, err
	}
	if in.TenantID, err = ValidateBoundedUsageIdentifier("tenant_id", in.TenantID); err != nil {
		return TokenUsageRecord{}, err
	}
	if in.ProviderID, err = ValidateBoundedUsageIdentifier("provider_id", in.ProviderID); err != nil {
		return TokenUsageRecord{}, err
	}
	if in.Model, err = ValidateBoundedUsageIdentifier("model", in.Model); err != nil {
		return TokenUsageRecord{}, err
	}
	if in.InputTokens < 0 || in.OutputTokens < 0 || in.CostMicros < 0 {
		return TokenUsageRecord{}, fmt.Errorf("%w: token counts and cost_micros must be >= 0", ErrInvalidControlPlaneInput)
	}
	usageDate := strings.TrimSpace(in.UsageDate)
	if usageDate == "" {
		usageDate = now.UTC().Format("2006-01-02")
	} else {
		parsed, parseErr := time.Parse("2006-01-02", usageDate)
		if parseErr != nil || parsed.Format("2006-01-02") != usageDate || parsed.Year() < 1 {
			return TokenUsageRecord{}, fmt.Errorf("%w: usage_date must be YYYY-MM-DD", ErrInvalidControlPlaneInput)
		}
	}
	in.UsageDate = usageDate
	return in, nil
}

// ValidateUsageSummaryWindow parses and bounds `from`/`to` YYYY-MM-DD query dates (span <= 93 days).
func ValidateUsageSummaryWindow(fromStr, toStr string, now time.Time) (time.Time, time.Time, error) {
	utcNow := now.UTC()
	today := time.Date(utcNow.Year(), utcNow.Month(), utcNow.Day(), 0, 0, 0, 0, time.UTC)

	toDate := today
	if trimmed := strings.TrimSpace(toStr); trimmed != "" {
		parsed, err := time.Parse("2006-01-02", trimmed)
		if err != nil || parsed.Format("2006-01-02") != trimmed {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: to must be YYYY-MM-DD", ErrInvalidControlPlaneInput)
		}
		toDate = parsed.UTC()
	}
	fromDate := toDate.AddDate(0, 0, -(DefaultUsageSummaryWindowDays - 1))
	if trimmed := strings.TrimSpace(fromStr); trimmed != "" {
		parsed, err := time.Parse("2006-01-02", trimmed)
		if err != nil || parsed.Format("2006-01-02") != trimmed {
			return time.Time{}, time.Time{}, fmt.Errorf("%w: from must be YYYY-MM-DD", ErrInvalidControlPlaneInput)
		}
		fromDate = parsed.UTC()
	}
	if fromDate.Year() < 1 || toDate.Year() < 1 {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: date year must be >= 0001", ErrInvalidControlPlaneInput)
	}
	if fromDate.After(toDate) {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: from must not be after to", ErrInvalidControlPlaneInput)
	}
	days := int(toDate.Sub(fromDate)/(24*time.Hour)) + 1
	if days > MaxUsageSummaryWindowDays {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: date window exceeds %d days", ErrInvalidControlPlaneInput, MaxUsageSummaryWindowDays)
	}
	return fromDate, toDate, nil
}

// InsertTokenUsageBatch idempotently persists up to 256 usage rows keyed by request_id.
func (s *PostgresStore) InsertTokenUsageBatch(ctx context.Context, records []TokenUsageRecord) (int, error) {
	if len(records) == 0 {
		return 0, nil
	}
	if len(records) > MaxUsageBatchSize {
		return 0, fmt.Errorf("%w: usage batch exceeds maximum of %d records", ErrInvalidControlPlaneInput, MaxUsageBatchSize)
	}

	now := time.Now().UTC()
	batch := &pgx.Batch{}
	for _, raw := range records {
		rec, err := ValidateTokenUsageRecord(raw, now)
		if err != nil {
			return 0, err
		}
		batch.Queue(`
			INSERT INTO token_usage_ledger (
				request_id, tenant_id, provider_id, model,
				input_tokens, output_tokens, cost_micros, estimated, usage_date
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::date)
			ON CONFLICT (request_id) DO NOTHING
		`,
			rec.RequestID,
			rec.TenantID,
			rec.ProviderID,
			rec.Model,
			rec.InputTokens,
			rec.OutputTokens,
			rec.CostMicros,
			rec.Estimated,
			rec.UsageDate,
		)
	}

	br := s.pool.SendBatch(ctx, batch)
	inserted := 0
	for i := 0; i < len(records); i++ {
		tag, err := br.Exec()
		if err != nil {
			_ = br.Close()
			return 0, fmt.Errorf("insert token usage batch: %w", err)
		}
		inserted += int(tag.RowsAffected())
	}
	if err := br.Close(); err != nil {
		return 0, fmt.Errorf("close token usage batch: %w", err)
	}
	return inserted, nil
}

// QueryTokenUsageSummary returns aggregated totals, daily breakdown, and per-model breakdown.
func (s *PostgresStore) QueryTokenUsageSummary(ctx context.Context, filter TokenUsageSummaryFilter) (TokenUsageSummary, error) {
	tenantID := ""
	if strings.Trim(filter.TenantID, " ") != "" {
		var err error
		tenantID, err = ValidateBoundedUsageIdentifier("tenant_id", filter.TenantID)
		if err != nil {
			return TokenUsageSummary{}, err
		}
	}
	fromDate := filter.From.UTC().Format("2006-01-02")
	toDate := filter.To.UTC().Format("2006-01-02")

	dateRows, err := s.pool.Query(ctx, `
		SELECT
			TO_CHAR(usage_date, 'YYYY-MM-DD') AS day,
			COALESCE(SUM(input_tokens), 0)::bigint,
			COALESCE(SUM(output_tokens), 0)::bigint,
			COALESCE(SUM(cost_micros), 0)::bigint,
			COUNT(*)::bigint
		FROM token_usage_ledger
		WHERE ($1 = '' OR tenant_id = $1)
		  AND usage_date >= $2::date
		  AND usage_date <= $3::date
		GROUP BY usage_date
		ORDER BY usage_date ASC
	`, tenantID, fromDate, toDate)
	if err != nil {
		return TokenUsageSummary{}, fmt.Errorf("query token usage by date: %w", err)
	}
	defer dateRows.Close()

	summary := TokenUsageSummary{
		TenantID: tenantID,
		From:     fromDate,
		To:       toDate,
		ByDate:   make([]TokenUsageDateBreakdown, 0),
		ByModel:  make([]TokenUsageModelBreakdown, 0),
	}
	for dateRows.Next() {
		var row TokenUsageDateBreakdown
		if err := dateRows.Scan(&row.Date, &row.InputTokens, &row.OutputTokens, &row.CostMicros, &row.RequestCount); err != nil {
			return TokenUsageSummary{}, fmt.Errorf("scan token usage date row: %w", err)
		}
		row.TotalTokens = row.InputTokens + row.OutputTokens
		summary.InputTokens += row.InputTokens
		summary.OutputTokens += row.OutputTokens
		summary.TotalTokens += row.TotalTokens
		summary.CostMicros += row.CostMicros
		summary.RequestCount += row.RequestCount
		summary.ByDate = append(summary.ByDate, row)
	}
	if err := dateRows.Err(); err != nil {
		return TokenUsageSummary{}, err
	}

	modelRows, err := s.pool.Query(ctx, `
		SELECT
			provider_id,
			model,
			COALESCE(SUM(input_tokens), 0)::bigint,
			COALESCE(SUM(output_tokens), 0)::bigint,
			COALESCE(SUM(cost_micros), 0)::bigint,
			COUNT(*)::bigint
		FROM token_usage_ledger
		WHERE ($1 = '' OR tenant_id = $1)
		  AND usage_date >= $2::date
		  AND usage_date <= $3::date
		GROUP BY provider_id, model
		ORDER BY SUM(cost_micros) DESC, (SUM(input_tokens) + SUM(output_tokens)) DESC, provider_id ASC, model ASC
	`, tenantID, fromDate, toDate)
	if err != nil {
		return TokenUsageSummary{}, fmt.Errorf("query token usage by model: %w", err)
	}
	defer modelRows.Close()
	for modelRows.Next() {
		var row TokenUsageModelBreakdown
		if err := modelRows.Scan(&row.ProviderID, &row.Model, &row.InputTokens, &row.OutputTokens, &row.CostMicros, &row.RequestCount); err != nil {
			return TokenUsageSummary{}, fmt.Errorf("scan token usage model row: %w", err)
		}
		row.TotalTokens = row.InputTokens + row.OutputTokens
		summary.ByModel = append(summary.ByModel, row)
	}
	if err := modelRows.Err(); err != nil {
		return TokenUsageSummary{}, err
	}
	return summary, nil
}

// InMemoryUsageStore is a concurrency-safe offline UsageStore used for unit and handler tests.
type InMemoryUsageStore struct {
	mu      sync.Mutex
	records map[string]TokenUsageRecord
}

// NewInMemoryUsageStore constructs an empty in-memory token usage ledger.
func NewInMemoryUsageStore() *InMemoryUsageStore {
	return &InMemoryUsageStore{
		records: make(map[string]TokenUsageRecord),
	}
}

// InsertTokenUsageBatch validates and idempotently inserts records keyed by request_id.
func (m *InMemoryUsageStore) InsertTokenUsageBatch(_ context.Context, records []TokenUsageRecord) (int, error) {
	if len(records) == 0 {
		return 0, nil
	}
	if len(records) > MaxUsageBatchSize {
		return 0, fmt.Errorf("%w: usage batch exceeds maximum of %d records", ErrInvalidControlPlaneInput, MaxUsageBatchSize)
	}
	now := time.Now().UTC()
	validated := make([]TokenUsageRecord, 0, len(records))
	for _, raw := range records {
		rec, err := ValidateTokenUsageRecord(raw, now)
		if err != nil {
			return 0, err
		}
		validated = append(validated, rec)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	inserted := 0
	for _, rec := range validated {
		if _, exists := m.records[rec.RequestID]; exists {
			continue
		}
		m.records[rec.RequestID] = rec
		inserted++
	}
	return inserted, nil
}

// QueryTokenUsageSummary aggregates stored records matching the tenant and UTC date range.
func (m *InMemoryUsageStore) QueryTokenUsageSummary(_ context.Context, filter TokenUsageSummaryFilter) (TokenUsageSummary, error) {
	tenantID := ""
	if strings.Trim(filter.TenantID, " ") != "" {
		var err error
		tenantID, err = ValidateBoundedUsageIdentifier("tenant_id", filter.TenantID)
		if err != nil {
			return TokenUsageSummary{}, err
		}
	}
	fromStr := filter.From.UTC().Format("2006-01-02")
	toStr := filter.To.UTC().Format("2006-01-02")

	m.mu.Lock()
	defer m.mu.Unlock()

	byDate := make(map[string]*TokenUsageDateBreakdown)
	type modelKey struct{ provider, model string }
	byModel := make(map[modelKey]*TokenUsageModelBreakdown)

	summary := TokenUsageSummary{
		TenantID: tenantID,
		From:     fromStr,
		To:       toStr,
		ByDate:   make([]TokenUsageDateBreakdown, 0),
		ByModel:  make([]TokenUsageModelBreakdown, 0),
	}

	for _, rec := range m.records {
		if tenantID != "" && rec.TenantID != tenantID {
			continue
		}
		if rec.UsageDate < fromStr || rec.UsageDate > toStr {
			continue
		}
		tot := rec.InputTokens + rec.OutputTokens
		summary.InputTokens += rec.InputTokens
		summary.OutputTokens += rec.OutputTokens
		summary.TotalTokens += tot
		summary.CostMicros += rec.CostMicros
		summary.RequestCount++

		d := byDate[rec.UsageDate]
		if d == nil {
			d = &TokenUsageDateBreakdown{Date: rec.UsageDate}
			byDate[rec.UsageDate] = d
		}
		d.InputTokens += rec.InputTokens
		d.OutputTokens += rec.OutputTokens
		d.TotalTokens += tot
		d.CostMicros += rec.CostMicros
		d.RequestCount++

		mk := modelKey{provider: rec.ProviderID, model: rec.Model}
		mm := byModel[mk]
		if mm == nil {
			mm = &TokenUsageModelBreakdown{ProviderID: rec.ProviderID, Model: rec.Model}
			byModel[mk] = mm
		}
		mm.InputTokens += rec.InputTokens
		mm.OutputTokens += rec.OutputTokens
		mm.TotalTokens += tot
		mm.CostMicros += rec.CostMicros
		mm.RequestCount++
	}

	for _, d := range byDate {
		summary.ByDate = append(summary.ByDate, *d)
	}
	sort.Slice(summary.ByDate, func(i, j int) bool {
		return summary.ByDate[i].Date < summary.ByDate[j].Date
	})

	for _, mm := range byModel {
		summary.ByModel = append(summary.ByModel, *mm)
	}
	sort.Slice(summary.ByModel, func(i, j int) bool {
		if summary.ByModel[i].CostMicros != summary.ByModel[j].CostMicros {
			return summary.ByModel[i].CostMicros > summary.ByModel[j].CostMicros
		}
		if summary.ByModel[i].TotalTokens != summary.ByModel[j].TotalTokens {
			return summary.ByModel[i].TotalTokens > summary.ByModel[j].TotalTokens
		}
		if summary.ByModel[i].ProviderID != summary.ByModel[j].ProviderID {
			return summary.ByModel[i].ProviderID < summary.ByModel[j].ProviderID
		}
		return summary.ByModel[i].Model < summary.ByModel[j].Model
	})
	return summary, nil
}
