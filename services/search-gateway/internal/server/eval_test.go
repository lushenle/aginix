package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/server"
	"aginix/search-gateway/internal/store"
)

type fakeEvalStore struct {
	fakeStore
	mu       sync.Mutex
	datasets map[string]store.EvalDatasetRecord
	runs     map[string]store.EvalRunRecord
}

func newFakeEvalStore() *fakeEvalStore {
	return &fakeEvalStore{
		datasets: make(map[string]store.EvalDatasetRecord),
		runs:     make(map[string]store.EvalRunRecord),
	}
}

func (f *fakeEvalStore) ListEvalDatasets(_ context.Context, tenantID string, limit, offset int) ([]store.EvalDatasetRecord, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []store.EvalDatasetRecord
	for _, ds := range f.datasets {
		if ds.TenantID == tenantID {
			all = append(all, ds)
		}
	}
	total := len(all)
	if offset >= total {
		return []store.EvalDatasetRecord{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

func (f *fakeEvalStore) UpsertEvalDataset(_ context.Context, rec store.EvalDatasetRecord, expectedRev *int64) (store.EvalDatasetRecord, error) {
	validated, err := store.ValidateEvalDataset(rec)
	if err != nil {
		return store.EvalDatasetRecord{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.datasets[validated.DatasetID]
	if ok {
		if existing.TenantID != validated.TenantID {
			return store.EvalDatasetRecord{}, store.ErrControlPlaneNotFound
		}
		if expectedRev != nil && *expectedRev != existing.Revision {
			return store.EvalDatasetRecord{}, store.ErrRevisionConflict
		}
		validated.Revision = existing.Revision + 1
		validated.CreatedAt = existing.CreatedAt
		validated.UpdatedAt = time.Now().UTC()
		f.datasets[validated.DatasetID] = validated
		return validated, nil
	}
	count := 0
	for _, ds := range f.datasets {
		if ds.TenantID == validated.TenantID {
			count++
		}
	}
	if count >= store.MaxEvalDatasetsPerTenant {
		return store.EvalDatasetRecord{}, fmt.Errorf("%w: tenant dataset limit reached", store.ErrInvalidControlPlaneInput)
	}
	if expectedRev != nil && *expectedRev != 0 {
		return store.EvalDatasetRecord{}, store.ErrRevisionConflict
	}
	now := time.Now().UTC()
	validated.Revision = 1
	validated.CreatedAt = now
	validated.UpdatedAt = now
	f.datasets[validated.DatasetID] = validated
	return validated, nil
}

func (f *fakeEvalStore) DeleteEvalDataset(_ context.Context, tenantID, datasetID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.datasets[datasetID]
	if !ok || existing.TenantID != tenantID {
		return store.ErrControlPlaneNotFound
	}
	delete(f.datasets, datasetID)
	return nil
}

func (f *fakeEvalStore) ListEvalRuns(_ context.Context, tenantID, datasetID string, limit, offset int) ([]store.EvalRunRecord, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []store.EvalRunRecord
	for _, r := range f.runs {
		if r.TenantID != tenantID {
			continue
		}
		if datasetID != "" && r.DatasetID != datasetID {
			continue
		}
		cp := r
		cp.CaseOutcomes = nil
		all = append(all, cp)
	}
	total := len(all)
	if offset >= total {
		return []store.EvalRunRecord{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return all[offset:end], total, nil
}

func (f *fakeEvalStore) GetEvalRun(_ context.Context, tenantID, runID string) (store.EvalRunRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.runs[runID]
	if !ok || r.TenantID != tenantID {
		return store.EvalRunRecord{}, store.ErrControlPlaneNotFound
	}
	return r, nil
}

func (f *fakeEvalStore) CreateEvalRun(_ context.Context, rec store.EvalRunRecord) (store.EvalRunRecord, error) {
	validated, err := store.ValidateEvalRun(rec)
	if err != nil {
		return store.EvalRunRecord{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if validated.DatasetID != "" {
		ds, ok := f.datasets[validated.DatasetID]
		if !ok || ds.TenantID != validated.TenantID {
			return store.EvalRunRecord{}, store.ErrControlPlaneNotFound
		}
	}
	validated.CreatedAt = time.Now().UTC()
	f.runs[validated.RunID] = validated
	return validated, nil
}

func (f *fakeEvalStore) DeleteEvalRun(_ context.Context, tenantID, runID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.runs[runID]
	if !ok || r.TenantID != tenantID {
		return store.ErrControlPlaneNotFound
	}
	delete(f.runs, runID)
	return nil
}

func TestEvalPersistenceTenantIsolationAndTruncation(t *testing.T) {
	cfg := config.Config{
		SearchAPIKey:   "search-key",
		MaxBodyBytes:   64 * 1024,
		MaxConcurrency: 8,
		ControlPlane:   config.ControlPlaneConfig{APIKey: "cp-eval-key"},
	}
	st := newFakeEvalStore()
	engine := server.NewRouter(cfg, st, nil, nil)

	doReq := func(method, path string, body any, token string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	// 1. Missing auth -> 401.
	if w := doReq(http.MethodGet, "/internal/v1/eval/datasets?tenant_id=tenant-a", nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", w.Code)
	}

	// 2. Create dataset for tenant-a.
	dsBody := map[string]any{
		"tenant_id":   "tenant-a",
		"name":        "Core RAG Regression",
		"description": "Baseline suite",
		"cases": []map[string]any{
			{"query": "Aginix async runtime", "expected_document_ids": []string{"doc-1"}},
		},
	}
	if w := doReq(http.MethodPut, "/internal/v1/eval/datasets/ds-core", dsBody, "cp-eval-key"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on create dataset, got %d %s", w.Code, w.Body.String())
	}

	// 3. Cross-tenant update/delete on ds-core must return 404.
	crossBody := map[string]any{
		"tenant_id": "tenant-b",
		"name":      "Hijack",
		"cases":     []map[string]any{{"query": "x", "expected_document_ids": []string{"doc-1"}}},
	}
	if w := doReq(http.MethodPut, "/internal/v1/eval/datasets/ds-core", crossBody, "cp-eval-key"); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant dataset overwrite, got %d", w.Code)
	}
	if w := doReq(http.MethodDelete, "/internal/v1/eval/datasets/ds-core?tenant_id=tenant-b", nil, "cp-eval-key"); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant dataset delete, got %d", w.Code)
	}

	// 4. Create run with >4 KiB multi-byte Chinese answer_excerpt -> UTF-8 safe truncation <= 4096 bytes.
	longChinese := strings.Repeat("检索增强", 1500) // 18000 bytes
	runBody := map[string]any{
		"run_id":            "run-001",
		"dataset_id":        "ds-core",
		"tenant_id":         "tenant-a",
		"label":             "DeepSeek v3 baseline",
		"experiment_config": map[string]any{"chat_provider_id": "deepseek", "reranker_enabled": true},
		"summary":           map[string]any{"total_cases": 1, "avg_recall": 1.0, "hit_rate": 1.0, "p50_ms": 120, "p95_ms": 120, "grounded_rate": 1.0},
		"case_outcomes": []map[string]any{
			{
				"query":          "Aginix async runtime",
				"expected_count": 1,
				"matched_count":  1,
				"recall":         1.0,
				"hit":            true,
				"status":         "completed",
				"grounding":      "grounded",
				"latency_ms":     120,
				"answer_excerpt": longChinese,
			},
		},
	}
	w := doReq(http.MethodPost, "/internal/v1/eval/runs", runBody, "cp-eval-key")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on create eval run, got %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Run store.EvalRunRecord `json:"run"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal run: %v", err)
	}
	excerpt := created.Run.CaseOutcomes[0].AnswerExcerpt
	if len(excerpt) > store.MaxEvalAnswerExcerptBytes || len(excerpt) < store.MaxEvalAnswerExcerptBytes-4 {
		t.Fatalf("expected truncated excerpt near 4096 bytes, got %d", len(excerpt))
	}
	if !utf8.ValidString(excerpt) {
		t.Fatalf("truncated answer_excerpt is not valid UTF-8")
	}

	// 5. Cross-tenant run creation referencing tenant-a's dataset_id -> 404.
	crossRun := map[string]any{
		"run_id":        "run-cross",
		"dataset_id":    "ds-core",
		"tenant_id":     "tenant-b",
		"summary":       map[string]any{"total_cases": 1},
		"case_outcomes": []map[string]any{{"query": "q", "status": "completed", "grounding": "none"}},
	}
	if w := doReq(http.MethodPost, "/internal/v1/eval/runs", crossRun, "cp-eval-key"); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant dataset_id in run, got %d", w.Code)
	}

	// 6. Cross-tenant GET/DELETE run -> 404; same-tenant GET/DELETE -> 200.
	if w := doReq(http.MethodGet, "/internal/v1/eval/runs/run-001?tenant_id=tenant-b", nil, "cp-eval-key"); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant GET run, got %d", w.Code)
	}
	if w := doReq(http.MethodGet, "/internal/v1/eval/runs/run-001?tenant_id=tenant-a", nil, "cp-eval-key"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on same-tenant GET run, got %d", w.Code)
	}
	if w := doReq(http.MethodDelete, "/internal/v1/eval/runs/run-001?tenant_id=tenant-a", nil, "cp-eval-key"); w.Code != http.StatusOK {
		t.Fatalf("expected 200 on same-tenant DELETE run, got %d", w.Code)
	}
}
