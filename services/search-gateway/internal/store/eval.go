package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"aginix/search-gateway/internal/store/db"
)

const (
	// MaxEvalCasesPerDataset caps cases in one persisted evaluation dataset.
	MaxEvalCasesPerDataset = 100
	// MaxEvalDatasetsPerTenant caps persisted evaluation datasets per tenant.
	MaxEvalDatasetsPerTenant = 200
	// MaxEvalAnswerExcerptBytes caps persisted per-case answer excerpt length (UTF-8 safe).
	MaxEvalAnswerExcerptBytes = 4096
)

// EvalCaseInput defines one evaluation test case persisted inside an EvalDatasetRecord.
type EvalCaseInput struct {
	Query               string   `json:"query"`
	ExpectedDocumentIDs []string `json:"expected_document_ids"`
	AnswerMode          *bool    `json:"answer_mode,omitempty"`
}

// EvalDatasetRecord stores one tenant-scoped evaluation dataset.
type EvalDatasetRecord struct {
	DatasetID   string          `json:"dataset_id"`
	TenantID    string          `json:"tenant_id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Cases       []EvalCaseInput `json:"cases"`
	CaseCount   int             `json:"case_count"`
	Revision    int64           `json:"revision"`
	CreatedByFP string          `json:"created_by_fp,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// EvalRunSummary stores aggregate metrics for one evaluation run.
type EvalRunSummary struct {
	TotalCases    int     `json:"total_cases"`
	ErrorCount    int     `json:"error_count"`
	AvgRecall     float64 `json:"avg_recall"`
	HitRate       float64 `json:"hit_rate"`
	P50Ms         float64 `json:"p50_ms"`
	P95Ms         float64 `json:"p95_ms"`
	GroundedRate  float64 `json:"grounded_rate"`
	TotalTokens   int64   `json:"total_tokens,omitempty"`
	EstCostMicros int64   `json:"est_cost_micros,omitempty"`
}

// EvalCaseOutcome stores one per-case outcome including an optional 4 KiB UTF-8 truncated answer excerpt.
type EvalCaseOutcome struct {
	QueryIndex    int     `json:"query_index"`
	Query         string  `json:"query"`
	ExpectedCount int     `json:"expected_count"`
	MatchedCount  int     `json:"matched_count"`
	Recall        float64 `json:"recall"`
	Hit           bool    `json:"hit"`
	Status        string  `json:"status"`
	Grounding     string  `json:"grounding"`
	LatencyMs     float64 `json:"latency_ms"`
	RequestID     string  `json:"request_id,omitempty"`
	TraceID       string  `json:"trace_id,omitempty"`
	ErrorCode     string  `json:"error_code,omitempty"`
	AnswerExcerpt string  `json:"answer_excerpt,omitempty"`
}

// EvalRunRecord stores one tenant-scoped historical evaluation run.
type EvalRunRecord struct {
	RunID            string            `json:"run_id"`
	DatasetID        string            `json:"dataset_id,omitempty"`
	TenantID         string            `json:"tenant_id"`
	Label            string            `json:"label"`
	ExperimentConfig json.RawMessage   `json:"experiment_config"`
	Summary          EvalRunSummary    `json:"summary"`
	CaseOutcomes     []EvalCaseOutcome `json:"case_outcomes,omitempty"`
	Status           string            `json:"status"`
	CreatedByFP      string            `json:"created_by_fp,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
}

// EvalStore provides tenant-isolated persistence for evaluation datasets and runs.
type EvalStore interface {
	ListEvalDatasets(ctx context.Context, tenantID string, limit, offset int) ([]EvalDatasetRecord, int, error)
	UpsertEvalDataset(ctx context.Context, rec EvalDatasetRecord, expectedRev *int64) (EvalDatasetRecord, error)
	DeleteEvalDataset(ctx context.Context, tenantID, datasetID string) error
	ListEvalRuns(ctx context.Context, tenantID, datasetID string, limit, offset int) ([]EvalRunRecord, int, error)
	GetEvalRun(ctx context.Context, tenantID, runID string) (EvalRunRecord, error)
	CreateEvalRun(ctx context.Context, rec EvalRunRecord) (EvalRunRecord, error)
	DeleteEvalRun(ctx context.Context, tenantID, runID string) error
}

// TruncateUTF8Bytes truncates s to at most maxBytes bytes without splitting a multi-byte UTF-8 rune.
func TruncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func isValidEvalID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
		if !ok {
			return false
		}
	}
	return true
}

// ValidateEvalDataset normalizes and validates an EvalDatasetRecord.
func ValidateEvalDataset(rec EvalDatasetRecord) (EvalDatasetRecord, error) {
	rec.DatasetID = strings.TrimSpace(rec.DatasetID)
	rec.TenantID = strings.TrimSpace(rec.TenantID)
	rec.Name = strings.TrimSpace(rec.Name)
	rec.Description = strings.TrimSpace(rec.Description)
	if !isValidEvalID(rec.DatasetID) {
		return EvalDatasetRecord{}, fmt.Errorf("%w: dataset_id must be 1..=64 [a-zA-Z0-9_-]", ErrInvalidControlPlaneInput)
	}
	if rec.TenantID == "" || len(rec.TenantID) > 128 {
		return EvalDatasetRecord{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidControlPlaneInput)
	}
	if rec.Name == "" || len(rec.Name) > 128 {
		return EvalDatasetRecord{}, fmt.Errorf("%w: name must be 1..=128 chars", ErrInvalidControlPlaneInput)
	}
	if len(rec.Description) > 1024 {
		return EvalDatasetRecord{}, fmt.Errorf("%w: description exceeds 1024 chars", ErrInvalidControlPlaneInput)
	}
	if len(rec.Cases) == 0 || len(rec.Cases) > MaxEvalCasesPerDataset {
		return EvalDatasetRecord{}, fmt.Errorf("%w: cases must contain 1..=%d items", ErrInvalidControlPlaneInput, MaxEvalCasesPerDataset)
	}
	normalized := make([]EvalCaseInput, 0, len(rec.Cases))
	for _, c := range rec.Cases {
		q := strings.TrimSpace(c.Query)
		if q == "" || len(q) > 2048 {
			return EvalDatasetRecord{}, fmt.Errorf("%w: each case query must be 1..=2048 chars", ErrInvalidControlPlaneInput)
		}
		if len(c.ExpectedDocumentIDs) > 50 {
			return EvalDatasetRecord{}, fmt.Errorf("%w: expected_document_ids exceeds 50 items", ErrInvalidControlPlaneInput)
		}
		ids := make([]string, 0, len(c.ExpectedDocumentIDs))
		for _, id := range c.ExpectedDocumentIDs {
			if trimmed := strings.TrimSpace(id); trimmed != "" {
				ids = append(ids, trimmed)
			}
		}
		normalized = append(normalized, EvalCaseInput{
			Query:               q,
			ExpectedDocumentIDs: ids,
			AnswerMode:          c.AnswerMode,
		})
	}
	rec.Cases = normalized
	rec.CaseCount = len(normalized)
	return rec, nil
}

// ValidateEvalRun normalizes, truncates answer excerpts to 4 KiB UTF-8 safe, and validates an EvalRunRecord.
func ValidateEvalRun(rec EvalRunRecord) (EvalRunRecord, error) {
	rec.RunID = strings.TrimSpace(rec.RunID)
	rec.DatasetID = strings.TrimSpace(rec.DatasetID)
	rec.TenantID = strings.TrimSpace(rec.TenantID)
	rec.Label = strings.TrimSpace(rec.Label)
	rec.Status = strings.TrimSpace(rec.Status)
	if !isValidEvalID(rec.RunID) {
		return EvalRunRecord{}, fmt.Errorf("%w: run_id must be 1..=64 [a-zA-Z0-9_-]", ErrInvalidControlPlaneInput)
	}
	if rec.DatasetID != "" && !isValidEvalID(rec.DatasetID) {
		return EvalRunRecord{}, fmt.Errorf("%w: dataset_id must be 1..=64 [a-zA-Z0-9_-]", ErrInvalidControlPlaneInput)
	}
	if rec.TenantID == "" || len(rec.TenantID) > 128 {
		return EvalRunRecord{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidControlPlaneInput)
	}
	if len(rec.Label) > 128 {
		return EvalRunRecord{}, fmt.Errorf("%w: label exceeds 128 chars", ErrInvalidControlPlaneInput)
	}
	if rec.Status == "" {
		rec.Status = "completed"
	}
	if rec.Status != "completed" && rec.Status != "partial" && rec.Status != "failed" {
		return EvalRunRecord{}, fmt.Errorf("%w: status must be completed, partial, or failed", ErrInvalidControlPlaneInput)
	}
	if len(rec.CaseOutcomes) == 0 || len(rec.CaseOutcomes) > MaxEvalCasesPerDataset {
		return EvalRunRecord{}, fmt.Errorf("%w: case_outcomes must contain 1..=%d items", ErrInvalidControlPlaneInput, MaxEvalCasesPerDataset)
	}
	if len(rec.ExperimentConfig) == 0 {
		rec.ExperimentConfig = json.RawMessage(`{}`)
	}
	outcomes := make([]EvalCaseOutcome, 0, len(rec.CaseOutcomes))
	for i, o := range rec.CaseOutcomes {
		o.QueryIndex = i
		o.Query = TruncateUTF8Bytes(strings.TrimSpace(o.Query), 2048)
		o.AnswerExcerpt = TruncateUTF8Bytes(o.AnswerExcerpt, MaxEvalAnswerExcerptBytes)
		outcomes = append(outcomes, o)
	}
	rec.CaseOutcomes = outcomes
	return rec, nil
}

// ListEvalDatasets lists tenant-scoped evaluation datasets ordered by updated_at DESC.
func (s *PostgresStore) ListEvalDatasets(ctx context.Context, tenantID string, limit, offset int) ([]EvalDatasetRecord, int, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, 0, fmt.Errorf("%w: tenant_id is required", ErrInvalidControlPlaneInput)
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	total32, err := s.queries.CountEvalDatasetsByTenant(ctx, tenantID)
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.queries.ListEvalDatasetsByTenant(ctx, db.ListEvalDatasetsByTenantParams{
		TenantID:   tenantID,
		PageLimit:  int32(limit),
		PageOffset: int32(offset),
	})
	if err != nil {
		return nil, 0, err
	}
	items := make([]EvalDatasetRecord, 0, len(rows))
	for _, row := range rows {
		var cases []EvalCaseInput
		if err := json.Unmarshal(row.CasesJson, &cases); err != nil {
			return nil, 0, err
		}
		items = append(items, EvalDatasetRecord{
			DatasetID:   row.DatasetID,
			TenantID:    row.TenantID,
			Name:        row.Name,
			Description: row.Description,
			Cases:       cases,
			CaseCount:   int(row.CaseCount),
			Revision:    row.Revision,
			CreatedByFP: row.CreatedByFp,
			CreatedAt:   row.CreatedAt.Time,
			UpdatedAt:   row.UpdatedAt.Time,
		})
	}
	return items, int(total32), nil
}

// UpsertEvalDataset creates or updates a tenant-scoped evaluation dataset with optimistic locking.
func (s *PostgresStore) UpsertEvalDataset(ctx context.Context, rec EvalDatasetRecord, expectedRev *int64) (EvalDatasetRecord, error) {
	validated, err := ValidateEvalDataset(rec)
	if err != nil {
		return EvalDatasetRecord{}, err
	}
	casesRaw, err := json.Marshal(validated.Cases)
	if err != nil {
		return EvalDatasetRecord{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return EvalDatasetRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	qtx := s.queries.WithTx(tx)

	locked, err := qtx.LockEvalDataset(ctx, validated.DatasetID)
	exists := true
	if errors.Is(err, pgx.ErrNoRows) {
		exists = false
	} else if err != nil {
		return EvalDatasetRecord{}, err
	}
	if exists && locked.TenantID != validated.TenantID {
		return EvalDatasetRecord{}, ErrControlPlaneNotFound
	}
	if !exists {
		count, err := qtx.CountEvalDatasetsByTenant(ctx, validated.TenantID)
		if err != nil {
			return EvalDatasetRecord{}, err
		}
		if int(count) >= MaxEvalDatasetsPerTenant {
			return EvalDatasetRecord{}, fmt.Errorf("%w: tenant dataset limit (%d) reached", ErrInvalidControlPlaneInput, MaxEvalDatasetsPerTenant)
		}
		if expectedRev != nil && *expectedRev != 0 {
			return EvalDatasetRecord{}, ErrRevisionConflict
		}
		row, err := qtx.InsertEvalDataset(ctx, db.InsertEvalDatasetParams{
			DatasetID:   validated.DatasetID,
			TenantID:    validated.TenantID,
			Name:        validated.Name,
			Description: validated.Description,
			CasesJson:   casesRaw,
			CaseCount:   int32(validated.CaseCount),
			CreatedByFp: validated.CreatedByFP,
		})
		if err != nil {
			return EvalDatasetRecord{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return EvalDatasetRecord{}, err
		}
		return EvalDatasetRecord{
			DatasetID:   row.DatasetID,
			TenantID:    row.TenantID,
			Name:        row.Name,
			Description: row.Description,
			Cases:       validated.Cases,
			CaseCount:   int(row.CaseCount),
			Revision:    row.Revision,
			CreatedByFP: row.CreatedByFp,
			CreatedAt:   row.CreatedAt.Time,
			UpdatedAt:   row.UpdatedAt.Time,
		}, nil
	}
	if expectedRev != nil && *expectedRev != locked.Revision {
		return EvalDatasetRecord{}, ErrRevisionConflict
	}
	row, err := qtx.UpdateEvalDataset(ctx, db.UpdateEvalDatasetParams{
		DatasetID:   validated.DatasetID,
		TenantID:    validated.TenantID,
		Name:        validated.Name,
		Description: validated.Description,
		CasesJson:   casesRaw,
		CaseCount:   int32(validated.CaseCount),
	})
	if err != nil {
		return EvalDatasetRecord{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return EvalDatasetRecord{}, err
	}
	return EvalDatasetRecord{
		DatasetID:   row.DatasetID,
		TenantID:    row.TenantID,
		Name:        row.Name,
		Description: row.Description,
		Cases:       validated.Cases,
		CaseCount:   int(row.CaseCount),
		Revision:    row.Revision,
		CreatedByFP: row.CreatedByFp,
		CreatedAt:   row.CreatedAt.Time,
		UpdatedAt:   row.UpdatedAt.Time,
	}, nil
}

// DeleteEvalDataset deletes a tenant-scoped evaluation dataset.
func (s *PostgresStore) DeleteEvalDataset(ctx context.Context, tenantID, datasetID string) error {
	affected, err := s.queries.DeleteEvalDataset(ctx, db.DeleteEvalDatasetParams{
		DatasetID: strings.TrimSpace(datasetID),
		TenantID:  strings.TrimSpace(tenantID),
	})
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrControlPlaneNotFound
	}
	return nil
}

// ListEvalRuns lists tenant-scoped evaluation run summaries (without bulky case_outcomes) ordered by created_at DESC.
func (s *PostgresStore) ListEvalRuns(ctx context.Context, tenantID, datasetID string, limit, offset int) ([]EvalRunRecord, int, error) {
	tenantID = strings.TrimSpace(tenantID)
	datasetID = strings.TrimSpace(datasetID)
	if tenantID == "" {
		return nil, 0, fmt.Errorf("%w: tenant_id is required", ErrInvalidControlPlaneInput)
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	dsArg := pgtype.Text{}
	if datasetID != "" {
		dsArg = pgtype.Text{String: datasetID, Valid: true}
	}
	total32, err := s.queries.CountEvalRunsByTenant(ctx, db.CountEvalRunsByTenantParams{
		TenantID:  tenantID,
		DatasetID: dsArg,
	})
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.queries.ListEvalRunsByTenant(ctx, db.ListEvalRunsByTenantParams{
		TenantID:   tenantID,
		DatasetID:  dsArg,
		PageLimit:  int32(limit),
		PageOffset: int32(offset),
	})
	if err != nil {
		return nil, 0, err
	}
	items := make([]EvalRunRecord, 0, len(rows))
	for _, row := range rows {
		var summary EvalRunSummary
		if err := json.Unmarshal(row.SummaryJson, &summary); err != nil {
			return nil, 0, err
		}
		items = append(items, EvalRunRecord{
			RunID:            row.RunID,
			DatasetID:        row.DatasetID,
			TenantID:         row.TenantID,
			Label:            row.Label,
			ExperimentConfig: json.RawMessage(row.ExperimentConfigJson),
			Summary:          summary,
			Status:           row.Status,
			CreatedByFP:      row.CreatedByFp,
			CreatedAt:        row.CreatedAt.Time,
		})
	}
	return items, int(total32), nil
}

// GetEvalRun fetches a single tenant-scoped evaluation run including case_outcomes.
func (s *PostgresStore) GetEvalRun(ctx context.Context, tenantID, runID string) (EvalRunRecord, error) {
	row, err := s.queries.GetEvalRunByTenant(ctx, db.GetEvalRunByTenantParams{
		RunID:    strings.TrimSpace(runID),
		TenantID: strings.TrimSpace(tenantID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return EvalRunRecord{}, ErrControlPlaneNotFound
	}
	if err != nil {
		return EvalRunRecord{}, err
	}
	var summary EvalRunSummary
	if err := json.Unmarshal(row.SummaryJson, &summary); err != nil {
		return EvalRunRecord{}, err
	}
	var outcomes []EvalCaseOutcome
	if err := json.Unmarshal(row.CaseOutcomesJson, &outcomes); err != nil {
		return EvalRunRecord{}, err
	}
	return EvalRunRecord{
		RunID:            row.RunID,
		DatasetID:        row.DatasetID,
		TenantID:         row.TenantID,
		Label:            row.Label,
		ExperimentConfig: json.RawMessage(row.ExperimentConfigJson),
		Summary:          summary,
		CaseOutcomes:     outcomes,
		Status:           row.Status,
		CreatedByFP:      row.CreatedByFp,
		CreatedAt:        row.CreatedAt.Time,
	}, nil
}

// CreateEvalRun inserts a tenant-scoped evaluation run, verifying dataset ownership when dataset_id is set.
func (s *PostgresStore) CreateEvalRun(ctx context.Context, rec EvalRunRecord) (EvalRunRecord, error) {
	validated, err := ValidateEvalRun(rec)
	if err != nil {
		return EvalRunRecord{}, err
	}
	dsArg := pgtype.Text{}
	if validated.DatasetID != "" {
		ownerTenant, err := s.queries.GetEvalDatasetOwner(ctx, validated.DatasetID)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && ownerTenant != validated.TenantID) {
			return EvalRunRecord{}, ErrControlPlaneNotFound
		}
		if err != nil {
			return EvalRunRecord{}, err
		}
		dsArg = pgtype.Text{String: validated.DatasetID, Valid: true}
	}
	sumRaw, err := json.Marshal(validated.Summary)
	if err != nil {
		return EvalRunRecord{}, err
	}
	outRaw, err := json.Marshal(validated.CaseOutcomes)
	if err != nil {
		return EvalRunRecord{}, err
	}
	row, err := s.queries.InsertEvalRun(ctx, db.InsertEvalRunParams{
		RunID:                validated.RunID,
		DatasetID:            dsArg,
		TenantID:             validated.TenantID,
		Label:                validated.Label,
		ExperimentConfigJson: validated.ExperimentConfig,
		SummaryJson:          sumRaw,
		CaseOutcomesJson:     outRaw,
		Status:               validated.Status,
		CreatedByFp:          validated.CreatedByFP,
	})
	if err != nil {
		return EvalRunRecord{}, err
	}
	return EvalRunRecord{
		RunID:            row.RunID,
		DatasetID:        row.DatasetID,
		TenantID:         row.TenantID,
		Label:            row.Label,
		ExperimentConfig: validated.ExperimentConfig,
		Summary:          validated.Summary,
		CaseOutcomes:     validated.CaseOutcomes,
		Status:           row.Status,
		CreatedByFP:      row.CreatedByFp,
		CreatedAt:        row.CreatedAt.Time,
	}, nil
}

// DeleteEvalRun deletes a tenant-scoped evaluation run.
func (s *PostgresStore) DeleteEvalRun(ctx context.Context, tenantID, runID string) error {
	affected, err := s.queries.DeleteEvalRun(ctx, db.DeleteEvalRunParams{
		RunID:    strings.TrimSpace(runID),
		TenantID: strings.TrimSpace(tenantID),
	})
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrControlPlaneNotFound
	}
	return nil
}
