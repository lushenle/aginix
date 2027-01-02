package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"aginix/search-gateway/internal/store/db"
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
	params := make([]db.InsertTokenUsageBatchParams, 0, len(records))
	for _, raw := range records {
		rec, err := ValidateTokenUsageRecord(raw, now)
		if err != nil {
			return 0, err
		}
		params = append(params, db.InsertTokenUsageBatchParams{
			RequestID:    rec.RequestID,
			TenantID:     rec.TenantID,
			ProviderID:   rec.ProviderID,
			Model:        rec.Model,
			InputTokens:  rec.InputTokens,
			OutputTokens: rec.OutputTokens,
			CostMicros:   rec.CostMicros,
			Estimated:    rec.Estimated,
			UsageDate:    rec.UsageDate,
		})
	}

	var batchErr error
	inserted := 0
	results := s.queries.InsertTokenUsageBatch(ctx, params)
	results.QueryRow(func(_ int, _ string, err error) {
		if errors.Is(err, pgx.ErrNoRows) {
			return
		}
		if err != nil {
			if batchErr == nil {
				batchErr = fmt.Errorf("insert token usage batch: %w", err)
			}
			return
		}
		inserted++
	})
	if err := results.Close(); err != nil && batchErr == nil {
		return 0, fmt.Errorf("close token usage batch: %w", err)
	}
	if batchErr != nil {
		return 0, batchErr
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

	dateRows, err := s.queries.AggregateTokenUsageByDate(ctx, db.AggregateTokenUsageByDateParams{
		TenantID: tenantID,
		FromDate: fromDate,
		ToDate:   toDate,
	})
	if err != nil {
		return TokenUsageSummary{}, fmt.Errorf("query token usage by date: %w", err)
	}

	summary := TokenUsageSummary{
		TenantID: tenantID,
		From:     fromDate,
		To:       toDate,
		ByDate:   make([]TokenUsageDateBreakdown, 0, len(dateRows)),
		ByModel:  make([]TokenUsageModelBreakdown, 0),
	}
	for _, r := range dateRows {
		row := TokenUsageDateBreakdown{
			Date:         r.Day,
			InputTokens:  r.InputTokens,
			OutputTokens: r.OutputTokens,
			TotalTokens:  r.InputTokens + r.OutputTokens,
			CostMicros:   r.CostMicros,
			RequestCount: r.RequestCount,
		}
		summary.InputTokens += row.InputTokens
		summary.OutputTokens += row.OutputTokens
		summary.TotalTokens += row.TotalTokens
		summary.CostMicros += row.CostMicros
		summary.RequestCount += row.RequestCount
		summary.ByDate = append(summary.ByDate, row)
	}

	modelRows, err := s.queries.AggregateTokenUsageByModel(ctx, db.AggregateTokenUsageByModelParams{
		TenantID: tenantID,
		FromDate: fromDate,
		ToDate:   toDate,
	})
	if err != nil {
		return TokenUsageSummary{}, fmt.Errorf("query token usage by model: %w", err)
	}
	for _, r := range modelRows {
		row := TokenUsageModelBreakdown{
			ProviderID:   r.ProviderID,
			Model:        r.Model,
			InputTokens:  r.InputTokens,
			OutputTokens: r.OutputTokens,
			TotalTokens:  r.InputTokens + r.OutputTokens,
			CostMicros:   r.CostMicros,
			RequestCount: r.RequestCount,
		}
		summary.ByModel = append(summary.ByModel, row)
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
