package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"aginix/search-gateway/internal/store"
)

func TestValidateTokenUsageRecord_BoundsAndDefaults(t *testing.T) {
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)
	rec, err := store.ValidateTokenUsageRecord(store.TokenUsageRecord{
		RequestID:    " req-123 ",
		TenantID:     " tenant-a ",
		ProviderID:   " openai ",
		Model:        " gpt-4o ",
		InputTokens:  120,
		OutputTokens: 45,
		CostMicros:   900,
		Estimated:    false,
	}, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rec.RequestID != "req-123" || rec.TenantID != "tenant-a" || rec.ProviderID != "openai" || rec.Model != "gpt-4o" {
		t.Fatalf("expected trimmed identifiers, got %+v", rec)
	}
	if rec.UsageDate != "2026-12-28" {
		t.Fatalf("expected default UTC usage_date 2026-12-28, got %q", rec.UsageDate)
	}

	cases := []struct {
		name string
		in   store.TokenUsageRecord
	}{
		{
			name: "missing request_id",
			in:   store.TokenUsageRecord{TenantID: "t", ProviderID: "p", Model: "m"},
		},
		{
			name: "control char in tenant_id",
			in:   store.TokenUsageRecord{RequestID: "r", TenantID: "t\n1", ProviderID: "p", Model: "m"},
		},
		{
			name: "overlong model",
			in:   store.TokenUsageRecord{RequestID: "r", TenantID: "t", ProviderID: "p", Model: strings.Repeat("m", 129)},
		},
		{
			name: "negative input tokens",
			in:   store.TokenUsageRecord{RequestID: "r", TenantID: "t", ProviderID: "p", Model: "m", InputTokens: -1},
		},
		{
			name: "negative output tokens",
			in:   store.TokenUsageRecord{RequestID: "r", TenantID: "t", ProviderID: "p", Model: "m", OutputTokens: -1},
		},
		{
			name: "negative cost micros",
			in:   store.TokenUsageRecord{RequestID: "r", TenantID: "t", ProviderID: "p", Model: "m", CostMicros: -5},
		},
		{
			name: "invalid usage_date",
			in:   store.TokenUsageRecord{RequestID: "r", TenantID: "t", ProviderID: "p", Model: "m", UsageDate: "2026/12/28"},
		},
		{
			name: "year zero usage_date",
			in:   store.TokenUsageRecord{RequestID: "r", TenantID: "t", ProviderID: "p", Model: "m", UsageDate: "0000-01-01"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.ValidateTokenUsageRecord(tc.in, now); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
				t.Fatalf("expected ErrInvalidControlPlaneInput for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestValidateUsageSummaryWindow(t *testing.T) {
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)

	from, to, err := store.ValidateUsageSummaryWindow("2026-10-01", "2026-12-28", now)
	if err != nil {
		t.Fatalf("expected <=93 day window to succeed, got %v", err)
	}
	if from.Format("2006-01-02") != "2026-10-01" || to.Format("2006-01-02") != "2026-12-28" {
		t.Fatalf("unexpected window %s..%s", from, to)
	}

	// Exactly 93-day delta (94 calendar days inclusive) must fail; max allowed span is 93 days.
	if _, _, err := store.ValidateUsageSummaryWindow("2026-09-25", "2026-12-28", now); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected >93 day window to fail, got %v", err)
	}
	// Reversed range must fail.
	if _, _, err := store.ValidateUsageSummaryWindow("2026-12-29", "2026-12-28", now); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected reversed window to fail, got %v", err)
	}
	// Malformed date must fail.
	if _, _, err := store.ValidateUsageSummaryWindow("not-a-date", "2026-12-28", now); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected malformed from date to fail, got %v", err)
	}
	// to=0001-01-01 with omitted from would subtract 29 days into year 0000 (invalid in PostgreSQL DATE) and must fail cleanly.
	if _, _, err := store.ValidateUsageSummaryWindow("", "0001-01-01", now); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected to=0001-01-01 with omitted from to fail, got %v", err)
	}
	// Explicit year 0000 dates must fail cleanly.
	if _, _, err := store.ValidateUsageSummaryWindow("0000-01-01", "0000-01-10", now); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected year 0000 window to fail, got %v", err)
	}
}

func TestInMemoryUsageLedger_IdempotentBatchAndSummaryAggregation(t *testing.T) {
	ledger := store.NewInMemoryUsageStore()
	ctx := context.Background()

	batch1 := []store.TokenUsageRecord{
		{
			RequestID:    "req-1",
			TenantID:     "tenant-a",
			ProviderID:   "openai",
			Model:        "gpt-4o",
			InputTokens:  500,
			OutputTokens: 200,
			CostMicros:   1500,
			UsageDate:    "2026-12-27",
		},
		{
			RequestID:    "req-2",
			TenantID:     "tenant-a",
			ProviderID:   "anthropic",
			Model:        "claude-3-5",
			InputTokens:  300,
			OutputTokens: 100,
			CostMicros:   800,
			Estimated:    true,
			UsageDate:    "2026-12-28",
		},
		{
			RequestID:    "req-other",
			TenantID:     "tenant-b",
			ProviderID:   "openai",
			Model:        "gpt-4o",
			InputTokens:  999,
			OutputTokens: 999,
			CostMicros:   9999,
			UsageDate:    "2026-12-28",
		},
	}
	inserted, err := ledger.InsertTokenUsageBatch(ctx, batch1)
	if err != nil {
		t.Fatalf("first insert failed: %v", err)
	}
	if inserted != 3 {
		t.Fatalf("expected 3 inserted rows, got %d", inserted)
	}

	// Re-submit duplicate request_ids alongside one new record: duplicates must be ignored (no doubling).
	batch2 := []store.TokenUsageRecord{
		batch1[0],
		batch1[1],
		{
			RequestID:    "req-3",
			TenantID:     "tenant-a",
			ProviderID:   "openai",
			Model:        "gpt-4o",
			InputTokens:  100,
			OutputTokens: 50,
			CostMicros:   300,
			UsageDate:    "2026-12-28",
		},
	}
	inserted2, err := ledger.InsertTokenUsageBatch(ctx, batch2)
	if err != nil {
		t.Fatalf("second insert failed: %v", err)
	}
	if inserted2 != 1 {
		t.Fatalf("expected only 1 new row inserted on duplicate replay, got %d", inserted2)
	}

	// Exceeding MaxUsageBatchSize must be rejected.
	oversized := make([]store.TokenUsageRecord, store.MaxUsageBatchSize+1)
	for i := range oversized {
		oversized[i] = store.TokenUsageRecord{
			RequestID:  "req-over",
			TenantID:   "tenant-a",
			ProviderID: "openai",
			Model:      "gpt-4o",
			UsageDate:  "2026-12-28",
		}
	}
	if _, err := ledger.InsertTokenUsageBatch(ctx, oversized); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected oversized batch to fail validation, got %v", err)
	}

	from := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	summary, err := ledger.QueryTokenUsageSummary(ctx, store.TokenUsageSummaryFilter{
		TenantID: "tenant-a",
		From:     from,
		To:       to,
	})
	if err != nil {
		t.Fatalf("summary query failed: %v", err)
	}
	if summary.InputTokens != 900 || summary.OutputTokens != 350 || summary.TotalTokens != 1250 || summary.CostMicros != 2600 || summary.RequestCount != 3 {
		t.Fatalf("unexpected totals for tenant-a (must not double duplicates or include tenant-b): %+v", summary)
	}
	if len(summary.ByDate) != 2 {
		t.Fatalf("expected 2 daily buckets, got %d", len(summary.ByDate))
	}
	if summary.ByDate[0].Date != "2026-12-27" || summary.ByDate[0].TotalTokens != 700 || summary.ByDate[0].CostMicros != 1500 {
		t.Fatalf("unexpected day 0 breakdown: %+v", summary.ByDate[0])
	}
	if summary.ByDate[1].Date != "2026-12-28" || summary.ByDate[1].TotalTokens != 550 || summary.ByDate[1].CostMicros != 1100 {
		t.Fatalf("unexpected day 1 breakdown: %+v", summary.ByDate[1])
	}
	if len(summary.ByModel) != 2 {
		t.Fatalf("expected 2 model buckets, got %d", len(summary.ByModel))
	}
	// Ordered by cost_micros DESC: openai/gpt-4o (1800) before anthropic/claude-3-5 (800).
	if summary.ByModel[0].ProviderID != "openai" || summary.ByModel[0].Model != "gpt-4o" || summary.ByModel[0].CostMicros != 1800 || summary.ByModel[0].TotalTokens != 850 {
		t.Fatalf("unexpected model[0] breakdown: %+v", summary.ByModel[0])
	}
	if summary.ByModel[1].ProviderID != "anthropic" || summary.ByModel[1].Model != "claude-3-5" || summary.ByModel[1].CostMicros != 800 || summary.ByModel[1].TotalTokens != 400 {
		t.Fatalf("unexpected model[1] breakdown: %+v", summary.ByModel[1])
	}
}

func TestValidateAndNormalizeTenantPolicy_BudgetFieldsAndModelPricing(t *testing.T) {
	dailyTok := int64(50000)
	monthlyCost := int64(2500000)
	norm, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:               "tenant-a",
		DailyTokenLimit:        &dailyTok,
		MonthlyCostLimitMicros: &monthlyCost,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if norm.BudgetWarnPercent != 80 {
		t.Fatalf("expected default budget_warn_percent=80, got %d", norm.BudgetWarnPercent)
	}
	if norm.BudgetExceededAction != "degrade_to_retrieval" {
		t.Fatalf("expected default budget_exceeded_action=degrade_to_retrieval, got %q", norm.BudgetExceededAction)
	}

	zero := int64(0)
	if _, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:        "tenant-a",
		DailyTokenLimit: &zero,
	}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected zero daily_token_limit to fail, got %v", err)
	}
	if _, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:          "tenant-a",
		BudgetWarnPercent: 100,
	}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected budget_warn_percent=100 to fail, got %v", err)
	}
	if _, err := store.ValidateAndNormalizeTenantPolicy(store.TenantPolicyRecord{
		TenantID:             "tenant-a",
		BudgetExceededAction: "drop_silently",
	}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected invalid budget_exceeded_action to fail, got %v", err)
	}

	pricing, err := store.ValidateModelPricing(store.ModelPricingRecord{
		ProviderID:                 " openai ",
		Model:                      " gpt-4o ",
		InputCostPerMillionMicros:  2500000,
		OutputCostPerMillionMicros: 10000000,
	})
	if err != nil {
		t.Fatalf("unexpected model pricing error: %v", err)
	}
	if pricing.ProviderID != "openai" || pricing.Model != "gpt-4o" {
		t.Fatalf("expected trimmed pricing identifiers, got %+v", pricing)
	}
	if _, err := store.ValidateModelPricing(store.ModelPricingRecord{
		ProviderID:                "openai",
		Model:                     "gpt-4o",
		InputCostPerMillionMicros: -1,
	}); !errors.Is(err, store.ErrInvalidControlPlaneInput) {
		t.Fatalf("expected negative model pricing to fail, got %v", err)
	}
}
