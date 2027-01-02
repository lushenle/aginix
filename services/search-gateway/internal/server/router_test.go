package server_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/embedding"
	"aginix/search-gateway/internal/ingest"
	"aginix/search-gateway/internal/server"
	"aginix/search-gateway/internal/store"
)

type fakeStore struct {
	mu           sync.Mutex
	healthy      bool
	queryErr     error
	queryPanic   any
	queryDelay   time.Duration
	startedOnce  sync.Once
	queryStarted chan struct{}
	releaseQuery chan struct{}
	lastQuery    store.QueryParams
	page         store.RetrievalPage
	upserted     []store.UpsertDocument
	upsertErr    error
	deleted      map[string]string
	docsByID     map[string]store.DocumentDetail
	chunksByDoc  map[string][]store.DocumentChunkView
	deleteCalls  int
	poolStats    store.PoolStatSnapshot

	uploadStartedOnce sync.Once
	uploadStarted     chan struct{}
	releaseUpload     chan struct{}
	uploadedDocs      map[string]fakeUploadedDoc
	uploadErr         error
}

type fakeUploadedDoc struct {
	doc    store.DocumentUploadInput
	chunks []store.UpsertChunk
}

func (f *fakeStore) setHealthy(v bool) {
	f.mu.Lock()
	f.healthy = v
	f.mu.Unlock()
}

func (f *fakeStore) HealthCheck(context.Context) error {
	f.mu.Lock()
	ok := f.healthy
	f.mu.Unlock()
	if !ok {
		return errors.New("db down")
	}
	return nil
}

func (f *fakeStore) Query(_ context.Context, params store.QueryParams) (store.RetrievalPage, error) {
	if f.queryStarted != nil {
		f.startedOnce.Do(func() { close(f.queryStarted) })
	}
	if f.releaseQuery != nil {
		<-f.releaseQuery
	}
	if f.queryDelay > 0 {
		time.Sleep(f.queryDelay)
	}
	f.mu.Lock()
	f.lastQuery = params
	panicVal := f.queryPanic
	f.mu.Unlock()
	if panicVal != nil {
		panic(panicVal)
	}
	if f.queryErr != nil {
		return store.RetrievalPage{}, f.queryErr
	}
	return f.page, nil
}

func fakeScopeAllowed(allowed []string, scope string) bool {
	if allowed == nil {
		return true
	}
	for _, s := range allowed {
		if s == scope {
			return true
		}
	}
	return false
}

func (f *fakeStore) UpsertBatch(_ context.Context, docs []store.UpsertDocument, allowedScopes []string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.upsertErr != nil {
		return nil, f.upsertErr
	}
	ordered, err := store.PrepareUpsertBatch(docs)
	if err != nil {
		return nil, err
	}
	// Simulate cross-tenant ownership conflict if deleted map tracks existing doc owners.
	if f.deleted != nil {
		for _, d := range ordered {
			if owner, exists := f.deleted[d.ID]; exists && owner != d.TenantID {
				return nil, store.ErrTenantConflict
			}
		}
		for _, d := range ordered {
			f.deleted[d.ID] = d.TenantID
		}
	}
	// Simulate within-tenant out-of-scope existing document overwrite conflict when docsByID is populated.
	if f.docsByID != nil {
		for _, d := range ordered {
			if existing, exists := f.docsByID[d.ID]; exists {
				if existing.TenantID != d.TenantID || !fakeScopeAllowed(allowedScopes, existing.DataScope) {
					return nil, store.ErrTenantConflict
				}
			}
		}
		for _, d := range ordered {
			f.docsByID[d.ID] = store.DocumentDetail{
				ID:           d.ID,
				TenantID:     d.TenantID,
				DataScope:    d.DataScope,
				Title:        d.Title,
				Content:      d.Content,
				Sensitivity:  d.Sensitivity,
				IndexVersion: d.IndexVersion,
			}
		}
	}
	f.upserted = append(f.upserted, ordered...)
	ids := make([]string, 0, len(ordered))
	for _, d := range ordered {
		ids = append(ids, d.ID)
	}
	return ids, nil
}

func (f *fakeStore) GetDocumentContentHash(_ context.Context, docID, tenantID, dataScope string, allowedScopes []string) (string, string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.uploadedDocs == nil {
		return "", "", false, nil
	}
	existing, ok := f.uploadedDocs[docID]
	if !ok || existing.doc.TenantID != tenantID || existing.doc.DataScope != dataScope || len(existing.chunks) == 0 || !fakeScopeAllowed(allowedScopes, existing.doc.DataScope) {
		return "", "", false, nil
	}
	return existing.doc.ContentHash, "ready", true, nil
}

func (f *fakeStore) UpsertDocumentWithChunks(
	_ context.Context,
	doc store.DocumentUploadInput,
	chunks []store.UpsertChunk,
	allowedScopes []string,
) (store.UploadResult, error) {
	if f.uploadStarted != nil {
		f.uploadStartedOnce.Do(func() { close(f.uploadStarted) })
	}
	if f.releaseUpload != nil {
		<-f.releaseUpload
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.uploadErr != nil {
		return store.UploadResult{}, f.uploadErr
	}
	if f.deleted != nil {
		if owner, exists := f.deleted[doc.ID]; exists && owner != doc.TenantID {
			return store.UploadResult{}, store.ErrTenantConflict
		}
	}
	if f.docsByID != nil {
		if existing, exists := f.docsByID[doc.ID]; exists {
			if existing.TenantID != doc.TenantID || !fakeScopeAllowed(allowedScopes, existing.DataScope) {
				return store.UploadResult{}, store.ErrTenantConflict
			}
		}
	}
	if f.uploadedDocs == nil {
		f.uploadedDocs = make(map[string]fakeUploadedDoc)
	}
	if existing, exists := f.uploadedDocs[doc.ID]; exists {
		if existing.doc.TenantID != doc.TenantID || !fakeScopeAllowed(allowedScopes, existing.doc.DataScope) {
			return store.UploadResult{}, store.ErrTenantConflict
		}
		if existing.doc.DataScope == doc.DataScope && existing.doc.ContentHash != "" && existing.doc.ContentHash == doc.ContentHash {
			return store.UploadResult{
				DocumentID:  doc.ID,
				ChunkCount:  len(existing.chunks),
				Skipped:     true,
				ContentHash: doc.ContentHash,
			}, nil
		}
	}
	copiedChunks := make([]store.UpsertChunk, len(chunks))
	copy(copiedChunks, chunks)
	f.uploadedDocs[doc.ID] = fakeUploadedDoc{doc: doc, chunks: copiedChunks}
	if f.deleted != nil {
		f.deleted[doc.ID] = doc.TenantID
	}
	return store.UploadResult{
		DocumentID:  doc.ID,
		ChunkCount:  len(chunks),
		Skipped:     false,
		ContentHash: doc.ContentHash,
	}, nil
}

func (f *fakeStore) Delete(_ context.Context, docID, tenantID string, allowedScopes []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleteCalls++
	if f.docsByID != nil {
		doc, exists := f.docsByID[docID]
		if !exists || doc.TenantID != tenantID || !fakeScopeAllowed(allowedScopes, doc.DataScope) {
			return store.ErrNotFound
		}
		delete(f.docsByID, docID)
		if f.deleted != nil {
			delete(f.deleted, docID)
		}
		return nil
	}
	if f.deleted == nil {
		return store.ErrNotFound
	}
	owner, exists := f.deleted[docID]
	if !exists || owner != tenantID {
		return store.ErrNotFound
	}
	delete(f.deleted, docID)
	return nil
}

func (f *fakeStore) ListDocuments(_ context.Context, params store.DocumentListParams) (store.DocumentPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]store.DocumentSummary, 0)
	for _, d := range f.docsByID {
		if d.TenantID != params.TenantID {
			continue
		}
		if !fakeScopeAllowed(params.AllowedScopes, d.DataScope) {
			continue
		}
		if params.DataScope != "" && d.DataScope != params.DataScope {
			continue
		}
		if params.Sensitivity != "" && d.Sensitivity != params.Sensitivity {
			continue
		}
		items = append(items, store.DocumentSummary{
			ID:             d.ID,
			TenantID:       d.TenantID,
			DataScope:      d.DataScope,
			Title:          d.Title,
			ContentPreview: d.Content,
			Sensitivity:    d.Sensitivity,
			Metadata:       d.Metadata,
			IndexVersion:   d.IndexVersion,
			HasEmbedding:   d.HasEmbedding,
			EmbeddingDims:  d.EmbeddingDims,
			CreatedAt:      d.CreatedAt,
			UpdatedAt:      d.UpdatedAt,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	var totalPtr *int64
	if params.Offset != nil {
		total := int64(len(items))
		totalPtr = &total
		off := *params.Offset
		if off >= len(items) {
			items = []store.DocumentSummary{}
		} else {
			items = items[off:]
		}
	}
	if params.Limit > 0 && len(items) > params.Limit {
		items = items[:params.Limit]
	}
	return store.DocumentPage{Items: items, Total: totalPtr}, nil
}

func (f *fakeStore) GetDocument(_ context.Context, docID, tenantID string, allowedScopes []string) (store.DocumentDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	doc, ok := f.docsByID[docID]
	if !ok || doc.TenantID != tenantID || !fakeScopeAllowed(allowedScopes, doc.DataScope) {
		return store.DocumentDetail{}, store.ErrNotFound
	}
	return doc, nil
}

func (f *fakeStore) ListDocumentChunks(_ context.Context, docID, tenantID string, allowedScopes []string, limit, offset int) (store.DocumentChunksPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.docsByID != nil {
		if doc, ok := f.docsByID[docID]; ok && (doc.TenantID != tenantID || !fakeScopeAllowed(allowedScopes, doc.DataScope)) {
			return store.DocumentChunksPage{}, store.ErrNotFound
		}
	}
	if f.chunksByDoc == nil {
		return store.DocumentChunksPage{}, store.ErrNotFound
	}
	all, ok := f.chunksByDoc[tenantID+"/"+docID]
	if !ok {
		return store.DocumentChunksPage{}, store.ErrNotFound
	}
	embedded := 0
	for _, ch := range all {
		if ch.HasEmbedding {
			embedded++
		}
	}
	if offset >= len(all) {
		return store.DocumentChunksPage{
			DocumentID:    docID,
			Total:         len(all),
			EmbeddedCount: embedded,
			Limit:         limit,
			Offset:        offset,
			Chunks:        []store.DocumentChunkView{},
		}, nil
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	out := make([]store.DocumentChunkView, end-offset)
	copy(out, all[offset:end])
	return store.DocumentChunksPage{
		DocumentID:    docID,
		Total:         len(all),
		EmbeddedCount: embedded,
		Limit:         limit,
		Offset:        offset,
		Chunks:        out,
	}, nil
}

func (f *fakeStore) DocumentStats(_ context.Context, tenantID string, allowedScopes []string) (store.DocumentStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stats := store.DocumentStats{
		TenantID:      tenantID,
		ByDataScope:   []store.ScopeStat{},
		BySensitivity: map[string]int64{},
	}
	scopeMap := map[string]*store.ScopeStat{}
	for _, d := range f.docsByID {
		if d.TenantID != tenantID || !fakeScopeAllowed(allowedScopes, d.DataScope) {
			continue
		}
		stats.TotalDocuments++
		if d.HasEmbedding {
			stats.EmbeddedDocuments++
		}
		stats.BySensitivity[d.Sensitivity]++
		sc, ok := scopeMap[d.DataScope]
		if !ok {
			sc = &store.ScopeStat{DataScope: d.DataScope}
			scopeMap[d.DataScope] = sc
		}
		sc.TotalDocuments++
		if d.HasEmbedding {
			sc.EmbeddedDocuments++
		}
	}
	for _, sc := range scopeMap {
		stats.ByDataScope = append(stats.ByDataScope, *sc)
	}
	return stats, nil
}

func (f *fakeStore) PoolStats() store.PoolStatSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.poolStats
}

func (f *fakeStore) Close() {}

type fakeAuditStore struct {
	mu            sync.Mutex
	healthy       bool
	insertErr     error
	events        map[string]store.AuditEventRecord
	insertCalls   int
	poolStats     store.PoolStatSnapshot
	startedOnce   sync.Once
	insertStarted chan struct{}
	releaseInsert chan struct{}
}

func (f *fakeAuditStore) setHealthy(v bool) {
	f.mu.Lock()
	f.healthy = v
	f.mu.Unlock()
}

func (f *fakeAuditStore) HealthCheck(context.Context) error {
	f.mu.Lock()
	ok := f.healthy
	f.mu.Unlock()
	if !ok {
		return errors.New("audit db down")
	}
	return nil
}

func (f *fakeAuditStore) InsertAuditEvent(_ context.Context, rec store.AuditEventRecord) error {
	if f.insertStarted != nil {
		f.startedOnce.Do(func() { close(f.insertStarted) })
	}
	if f.releaseInsert != nil {
		<-f.releaseInsert
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.insertCalls++
	if f.insertErr != nil {
		return f.insertErr
	}
	if f.events == nil {
		f.events = make(map[string]store.AuditEventRecord)
	}
	if _, exists := f.events[rec.EventID]; !exists {
		f.events[rec.EventID] = rec
	}
	return nil
}

func (f *fakeAuditStore) ListAuditEvents(_ context.Context, params store.AuditListParams) (store.AuditEventPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items := make([]store.AuditEventItem, 0)
	for _, rec := range f.events {
		if params.TenantFingerprint != "" {
			if rec.TenantFingerprint == nil || *rec.TenantFingerprint != params.TenantFingerprint {
				continue
			}
		}
		if params.RequestID != "" && rec.RequestID != params.RequestID {
			continue
		}
		if params.Kind != "" && rec.Kind != params.Kind {
			continue
		}
		if params.Outcome != "" && rec.Outcome != params.Outcome {
			continue
		}
		items = append(items, store.AuditEventItem{
			EventID:            rec.EventID,
			Kind:               rec.Kind,
			Outcome:            rec.Outcome,
			RequestID:          rec.RequestID,
			TraceID:            rec.TraceID,
			TenantFingerprint:  rec.TenantFingerprint,
			SubjectFingerprint: rec.SubjectFingerprint,
			PolicyVersion:      rec.PolicyVersion,
			Operation:          rec.Operation,
			Reason:             rec.Reason,
			RelatedEventID:     rec.RelatedEventID,
			CreatedAt:          time.Now().UTC(),
		})
	}
	var totalPtr *int64
	if params.Offset != nil {
		total := int64(len(items))
		totalPtr = &total
		off := *params.Offset
		if off >= len(items) {
			items = []store.AuditEventItem{}
		} else {
			items = items[off:]
		}
	}
	if params.Limit > 0 && len(items) > params.Limit {
		items = items[:params.Limit]
	}
	return store.AuditEventPage{Items: items, Total: totalPtr}, nil
}

func (f *fakeAuditStore) PoolStats() store.PoolStatSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.poolStats
}

func (f *fakeAuditStore) Close() {}

type fakeEmbedder struct {
	mu             sync.Mutex
	enabled        bool
	vec            string
	batchVecs      []string
	forceBatchVecs bool
	err            error
	batchCalls     int
	lastBatch      []string
}

func (e *fakeEmbedder) Enabled() bool { return e.enabled }
func (e *fakeEmbedder) Embed(context.Context, string) (string, error) {
	return e.vec, e.err
}
func (e *fakeEmbedder) EmbedBatch(_ context.Context, texts []string) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.batchCalls++
	e.lastBatch = append([]string(nil), texts...)
	if e.err != nil {
		return nil, e.err
	}
	if e.forceBatchVecs || len(e.batchVecs) == len(texts) {
		return e.batchVecs, nil
	}
	out := make([]string, len(texts))
	for i := range texts {
		out[i] = e.vec
	}
	return out, nil
}

func testConfig() config.Config {
	return config.Config{
		BindAddr:              "127.0.0.1:8443",
		TLSCertPath:           "/certs/server.pem",
		TLSKeyPath:            "/certs/server.key",
		SearchAPIKey:          "test-secret-key",
		BackendName:           "pgvector-search",
		IndexVersion:          "pgvector-v1",
		DatabaseURL:           "postgresql://aginix:pw@localhost:5432/aginix",
		DBPoolMin:             1,
		DBPoolMax:             4,
		DBConnectTimeout:      2 * time.Second,
		SQLStatementTimeoutMs: 2000,
		MaxConcurrency:        8,
		MaxBodyBytes:          2048,
		ReadTimeout:           5 * time.Second,
		WriteTimeout:          5 * time.Second,
		DrainTimeout:          5 * time.Second,
		Vector:                config.VectorConfig{EmbeddingDims: config.DefaultEmbeddingDims},
		Ingest:                config.DefaultIngestConfig(),
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHealthzAndReadyzLifecycle(t *testing.T) {
	st := &fakeStore{healthy: true}
	auditSt := &fakeAuditStore{healthy: true}
	cfg := testConfig()
	cfg.Audit = config.AuditConfig{
		APIKey:                "audit-secret-key",
		MaxConcurrency:        4,
		DBPoolMin:             1,
		DBPoolMax:             4,
		SQLStatementTimeoutMs: 2000,
	}
	ctrl := server.NewRouterController(cfg, st, auditSt, &fakeEmbedder{}, discardLogger())

	// Healthy & not draining: both /healthz and /readyz return 200.
	wh := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wh, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if wh.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", wh.Code)
	}
	wr := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wr, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wr.Code != http.StatusOK {
		t.Fatalf("expected /readyz 200, got %d: %s", wr.Code, wr.Body.String())
	}

	// Search DB down: /healthz stays 200 (pure liveness), /readyz returns 503.
	st.setHealthy(false)
	whDown := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(whDown, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if whDown.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200 even when search DB down, got %d", whDown.Code)
	}
	wrSearchDown := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wrSearchDown, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wrSearchDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 when search DB down, got %d", wrSearchDown.Code)
	}
	st.setHealthy(true)

	// Audit DB down: /healthz stays 200, /readyz returns 503.
	auditSt.setHealthy(false)
	wrAuditDown := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wrAuditDown, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wrAuditDown.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 when audit DB down, got %d", wrAuditDown.Code)
	}
	auditSt.setHealthy(true)

	// Draining: /healthz stays 200, /readyz returns 503 with reason=draining.
	ctrl.SetDraining(true)
	if !ctrl.IsDraining() {
		t.Fatal("expected IsDraining() == true")
	}
	whDrain := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(whDrain, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if whDrain.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200 while draining, got %d", whDrain.Code)
	}
	wrDrain := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wrDrain, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wrDrain.Code != http.StatusServiceUnavailable || !strings.Contains(wrDrain.Body.String(), `"draining"`) {
		t.Fatalf("expected /readyz 503 with draining reason, got %d: %s", wrDrain.Code, wrDrain.Body.String())
	}

	ctrl.SetDraining(false)
	wrRecovered := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wrRecovered, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wrRecovered.Code != http.StatusOK {
		t.Fatalf("expected /readyz 200 after drain cleared, got %d", wrRecovered.Code)
	}
}

func TestBearerAuthRejectsInvalidCredentialsAndOversizedBodyReturns413(t *testing.T) {
	st := &fakeStore{healthy: true}
	cfg := testConfig()
	cfg.MaxBodyBytes = 64
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	// Missing/wrong auth returns 401 before body parsing.
	req := httptest.NewRequest(http.MethodPost, "/v1/query", bytes.NewReader(bytes.Repeat([]byte("a"), 256)))
	req.Header.Set("Authorization", "Bearer wrong-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	// Valid auth with oversized body returns 413.
	req2 := httptest.NewRequest(http.MethodPost, "/v1/query", bytes.NewReader(bytes.Repeat([]byte("a"), 256)))
	req2.Header.Set("Authorization", "Bearer test-secret-key")
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)
	if w2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestQueryValidationFallbackAndErrorMapping(t *testing.T) {
	st := &fakeStore{
		healthy: true,
		page: store.RetrievalPage{
			Backend:      "pgvector-search",
			IndexVersion: "pgvector-v1",
			Hits: []store.SearchHit{
				{
					Document: store.DocumentRecord{
						ID:          "doc-1",
						Title:       "Title",
						Content:     "Body",
						Sensitivity: "internal",
						Metadata:    map[string]string{"source": "kb"},
					},
					Score:        1.5,
					MatchedQuery: "rust",
					Provenance:   store.HitProvenance{Backend: "pgvector-search", IndexVersion: "pgvector-v1"},
				},
			},
		},
	}
	// Embedding failure must gracefully fall back to FTS (VectorLiteral == "").
	router := server.NewRouter(
		testConfig(),
		st,
		&fakeEmbedder{enabled: true, err: errors.New("embedding 503")},
		discardLogger(),
	)

	body := `{"query":"rust","tenant_id":"tenant-local","data_scopes":["docs"],"page_size":5,"page_token":"offset:5"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-secret-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if st.lastQuery.Offset != 5 || st.lastQuery.VectorLiteral != "" || st.lastQuery.TenantID != "tenant-local" {
		t.Fatalf("unexpected query params: %+v", st.lastQuery)
	}

	// Invalid ACL/page parameters return 400.
	for _, bad := range []string{
		`{"query":"rust","tenant_id":"","data_scopes":["docs"]}`,
		`{"query":"rust","tenant_id":"t1","data_scopes":[]}`,
		`{"query":"rust","tenant_id":"t1","data_scopes":["docs"],"page_size":0}`,
		`{"query":"rust","tenant_id":"t1","data_scopes":["docs"],"page_size":101}`,
		`{"query":"rust","tenant_id":"t1","data_scopes":["docs"],"page_token":"bad"}`,
	} {
		reqBad := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(bad))
		reqBad.Header.Set("Authorization", "Bearer test-secret-key")
		wb := httptest.NewRecorder()
		router.ServeHTTP(wb, reqBad)
		if wb.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", bad, wb.Code)
		}
	}

	// Query timeout maps to 504; generic DB failure maps to 503.
	st.queryErr = context.DeadlineExceeded
	reqTimeout := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
	reqTimeout.Header.Set("Authorization", "Bearer test-secret-key")
	wt := httptest.NewRecorder()
	router.ServeHTTP(wt, reqTimeout)
	if wt.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504, got %d", wt.Code)
	}
}

func TestQueryEmbeddingDimensionMismatchFallsBackToFTS(t *testing.T) {
	var logBuf lockedBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	st := &fakeStore{
		healthy: true,
		page: store.RetrievalPage{
			Backend:      "pgvector-search",
			IndexVersion: "pgvector-v1",
			Hits:         []store.SearchHit{},
		},
	}
	cfg := testConfig()
	cfg.Vector.EmbeddingDims = 64
	// Embedder returns 3-dim vector when 64-dim is expected -> must log warning, increment fallback metric, and pass empty VectorLiteral.
	emb := &fakeEmbedder{enabled: true, vec: "[0.1,0.2,0.3]"}
	router := server.NewRouter(cfg, st, emb, logger)

	body := `{"query":"退款对账","tenant_id":"tenant-local","data_scopes":["docs"],"page_size":5}`
	req := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-secret-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 FTS fallback on query dim mismatch, got %d: %s", w.Code, w.Body.String())
	}
	if st.lastQuery.VectorLiteral != "" {
		t.Fatalf("expected empty VectorLiteral after dim mismatch fallback, got %q", st.lastQuery.VectorLiteral)
	}
	if !strings.Contains(logBuf.String(), "query_embedding_dim_mismatch") {
		t.Fatalf("expected warning log for query_embedding_dim_mismatch, got %q", logBuf.String())
	}
	wm := httptest.NewRecorder()
	router.ServeHTTP(wm, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(wm.Body.String(), "search_gateway_embedding_fallbacks_total 1") {
		t.Fatalf("expected search_gateway_embedding_fallbacks_total 1, got:\n%s", wm.Body.String())
	}
}

func TestConcurrencyCapReturns503AndReleasesPermit(t *testing.T) {
	st := &fakeStore{
		healthy:      true,
		queryStarted: make(chan struct{}),
		releaseQuery: make(chan struct{}),
		page:         store.RetrievalPage{Backend: "pgvector-search", IndexVersion: "pgvector-v1", Hits: []store.SearchHit{}},
	}
	cfg := testConfig()
	cfg.MaxConcurrency = 1
	router := server.NewRouter(cfg, st, &fakeEmbedder{}, discardLogger())

	body := `{"query":"rust","tenant_id":"tenant-local","data_scopes":["docs"]}`
	var wg sync.WaitGroup
	wg.Add(1)
	firstCode := 0
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer test-secret-key")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		firstCode = w.Code
	}()

	<-st.queryStarted
	// /healthz must stay responsive (200) even while /v1 concurrency is saturated.
	wHealth := httptest.NewRecorder()
	router.ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if wHealth.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200 under load, got %d", wHealth.Code)
	}

	// /metrics must also bypass auth and concurrency cap and report in-flight search=1.
	wMetrics := httptest.NewRecorder()
	router.ServeHTTP(wMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if wMetrics.Code != http.StatusOK {
		t.Fatalf("expected /metrics 200 under load, got %d", wMetrics.Code)
	}
	if !strings.Contains(wMetrics.Body.String(), `search_gateway_in_flight_requests{pool="search"} 1`) {
		t.Fatalf("expected in_flight search=1 in /metrics, got:\n%s", wMetrics.Body.String())
	}

	// Second /v1 request while sole slot is occupied must immediately get 503.
	reqBusy := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
	reqBusy.Header.Set("Authorization", "Bearer test-secret-key")
	wBusy := httptest.NewRecorder()
	router.ServeHTTP(wBusy, reqBusy)
	if wBusy.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when /v1 saturated, got %d", wBusy.Code)
	}

	close(st.releaseQuery)
	wg.Wait()
	if firstCode != http.StatusOK {
		t.Fatalf("expected first request 200, got %d", firstCode)
	}

	// Permit must be released after first request completes.
	reqAfter := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
	reqAfter.Header.Set("Authorization", "Bearer test-secret-key")
	wAfter := httptest.NewRecorder()
	router.ServeHTTP(wAfter, reqAfter)
	if wAfter.Code != http.StatusOK {
		t.Fatalf("expected 200 after permit release, got %d", wAfter.Code)
	}
}

func TestUpsertBatchAndDeleteDocuments(t *testing.T) {
	st := &fakeStore{
		healthy: true,
		deleted: map[string]string{"doc-1": "t1"},
	}
	emb := &fakeEmbedder{
		enabled:   true,
		batchVecs: []string{"[0.30000000,0.40000000]", "[0.50000000,0.60000000]"},
	}
	cfg := testConfig()
	cfg.Vector.EmbeddingDims = 2
	router := server.NewRouter(cfg, st, emb, discardLogger())

	// doc-1 carries an explicit embedding; doc-2 and doc-3 must be embedded together in ONE EmbedBatch call.
	batch := `{"documents":[{"id":"doc-1","tenant_id":"t1","data_scope":"docs","title":"A","content":"B","embedding":[0.1,0.2]},{"id":"doc-2","tenant_id":"t1","data_scope":"wiki","title":"C","content":"D","sensitivity":"public"},{"id":"doc-3","tenant_id":"t1","data_scope":"docs","title":"E","content":"F"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(batch))
	req.Header.Set("Authorization", "Bearer test-secret-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if int(resp["count"].(float64)) != 3 {
		t.Fatalf("expected count=3, got %v", resp)
	}
	if emb.batchCalls != 1 || len(emb.lastBatch) != 2 {
		t.Fatalf("expected 1 batched embed call for 2 docs without explicit vectors, got calls=%d batch=%v", emb.batchCalls, emb.lastBatch)
	}
	if st.upserted[0].VectorLiteral == nil || *st.upserted[0].VectorLiteral != "[0.10000000,0.20000000]" {
		t.Fatalf("explicit vector should be preserved: %v", st.upserted[0].VectorLiteral)
	}
	if st.upserted[1].VectorLiteral == nil || *st.upserted[1].VectorLiteral != "[0.30000000,0.40000000]" {
		t.Fatalf("doc-2 batch vector mismatch: %v", st.upserted[1].VectorLiteral)
	}
	if st.upserted[2].VectorLiteral == nil || *st.upserted[2].VectorLiteral != "[0.50000000,0.60000000]" {
		t.Fatalf("doc-3 batch vector mismatch: %v", st.upserted[2].VectorLiteral)
	}

	// Invalid sensitivity rejected with 400.
	badSens := `{"id":"doc-3","tenant_id":"t1","data_scope":"docs","title":"A","content":"B","sensitivity":"secret"}`
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(badSens))
	reqBad.Header.Set("Authorization", "Bearer test-secret-key")
	wb := httptest.NewRecorder()
	router.ServeHTTP(wb, reqBad)
	if wb.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad sensitivity, got %d", wb.Code)
	}

	// Delete without tenant_id or blank tenant_id returns 400 without calling store.Delete.
	for _, target := range []string{"/v1/documents/doc-1", "/v1/documents/doc-1?tenant_id=", "/v1/documents/doc-1?tenant_id=%20%20"} {
		reqMissing := httptest.NewRequest(http.MethodDelete, target, nil)
		reqMissing.Header.Set("Authorization", "Bearer test-secret-key")
		wm := httptest.NewRecorder()
		router.ServeHTTP(wm, reqMissing)
		if wm.Code != http.StatusBadRequest || !strings.Contains(wm.Body.String(), "tenant_id_required") {
			t.Fatalf("expected 400 tenant_id_required for %s, got %d: %s", target, wm.Code, wm.Body.String())
		}
	}
	if st.deleteCalls != 0 {
		t.Fatalf("expected store.Delete not to be called on missing tenant_id, got %d calls", st.deleteCalls)
	}

	// Delete with wrong tenant_id returns 404 and preserves doc-1 for its owning tenant.
	reqWrongTenant := httptest.NewRequest(http.MethodDelete, "/v1/documents/doc-1?tenant_id=t-other", nil)
	reqWrongTenant.Header.Set("Authorization", "Bearer test-secret-key")
	wwt := httptest.NewRecorder()
	router.ServeHTTP(wwt, reqWrongTenant)
	if wwt.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on wrong tenant delete, got %d", wwt.Code)
	}

	// Delete existing with matching tenant_id returns 200, second delete returns 404.
	reqDel := httptest.NewRequest(http.MethodDelete, "/v1/documents/doc-1?tenant_id=t1", nil)
	reqDel.Header.Set("Authorization", "Bearer test-secret-key")
	wd := httptest.NewRecorder()
	router.ServeHTTP(wd, reqDel)
	if wd.Code != http.StatusOK || !strings.Contains(wd.Body.String(), `"tenant_id":"t1"`) {
		t.Fatalf("expected 200 with tenant_id on delete, got %d: %s", wd.Code, wd.Body.String())
	}

	reqDel2 := httptest.NewRequest(http.MethodDelete, "/v1/documents/doc-1?tenant_id=t1", nil)
	reqDel2.Header.Set("Authorization", "Bearer test-secret-key")
	wd2 := httptest.NewRecorder()
	router.ServeHTTP(wd2, reqDel2)
	if wd2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing doc delete, got %d", wd2.Code)
	}
}

func TestMetricsEndpointPrometheusFormatAndLowCardinality(t *testing.T) {
	st := &fakeStore{
		healthy: true,
		page:    store.RetrievalPage{Backend: "pgvector-search", IndexVersion: "pgvector-v1", Hits: []store.SearchHit{}},
		poolStats: store.PoolStatSnapshot{
			TotalConns:        5,
			AcquiredConns:     2,
			IdleConns:         3,
			MaxConns:          20,
			EmptyAcquireCount: 7,
		},
	}
	auditSt := &fakeAuditStore{
		healthy: true,
		poolStats: store.PoolStatSnapshot{
			TotalConns:        2,
			AcquiredConns:     1,
			IdleConns:         1,
			MaxConns:          4,
			EmptyAcquireCount: 1,
		},
	}
	cfg := testConfig()
	cfg.Audit = config.AuditConfig{
		APIKey:                "audit-secret-key",
		MaxConcurrency:        4,
		DBPoolMin:             1,
		DBPoolMax:             4,
		SQLStatementTimeoutMs: 2000,
	}
	ctrl := server.NewRouterController(
		cfg,
		st,
		auditSt,
		&fakeEmbedder{enabled: true, err: errors.New("embed unavailable")},
		discardLogger(),
	)

	// Trigger a query with embedding fallback and an unmatched adversarial path.
	reqQ := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(`{"query":"rust","tenant_id":"t1","data_scopes":["docs"]}`))
	reqQ.Header.Set("Authorization", "Bearer test-secret-key")
	ctrl.Engine.ServeHTTP(httptest.NewRecorder(), reqQ)
	ctrl.Engine.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/adversarial-random-path-98765", nil))

	wm := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wm, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if wm.Code != http.StatusOK {
		t.Fatalf("expected /metrics 200, got %d", wm.Code)
	}
	if ct := wm.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	body := wm.Body.String()
	for _, want := range []string{
		`search_gateway_http_requests_total{route="query",status_class="2xx"} 1`,
		`search_gateway_http_requests_total{route="other",status_class="4xx"} 1`,
		`search_gateway_http_request_duration_ms_sum `,
		`search_gateway_http_request_duration_ms_count 2`,
		`search_gateway_in_flight_requests{pool="search"} 0`,
		`search_gateway_in_flight_requests{pool="audit"} 0`,
		`search_gateway_embedding_fallbacks_total 1`,
		`search_gateway_db_pool_total_conns{pool="search"} 5`,
		`search_gateway_db_pool_total_conns{pool="audit"} 2`,
		`search_gateway_db_pool_acquired_conns{pool="search"} 2`,
		`search_gateway_db_pool_acquired_conns{pool="audit"} 1`,
		`search_gateway_db_pool_idle_conns{pool="search"} 3`,
		`search_gateway_db_pool_idle_conns{pool="audit"} 1`,
		`search_gateway_db_pool_max_conns{pool="search"} 20`,
		`search_gateway_db_pool_max_conns{pool="audit"} 4`,
		`search_gateway_db_pool_empty_acquire_total{pool="search"} 7`,
		`search_gateway_db_pool_empty_acquire_total{pool="audit"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in /metrics output:\n%s", want, body)
		}
	}
	if strings.Contains(body, "adversarial-random-path-98765") {
		t.Fatalf("raw untrusted URL path leaked into /metrics labels:\n%s", body)
	}
}

func TestInternalAuditEndpointAuthValidationIdempotencyAndIsolation(t *testing.T) {
	// 1. Disabled [audit] -> 404.
	disabledRouter := server.NewRouter(testConfig(), &fakeStore{healthy: true}, &fakeEmbedder{}, discardLogger())
	w404 := httptest.NewRecorder()
	disabledRouter.ServeHTTP(w404, httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(`{}`)))
	if w404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when [audit] disabled, got %d", w404.Code)
	}

	// 2. Enabled [audit] with isolated auth & semaphore.
	st := &fakeStore{
		healthy:      true,
		queryStarted: make(chan struct{}),
		releaseQuery: make(chan struct{}),
		page:         store.RetrievalPage{Backend: "pgvector-search", IndexVersion: "pgvector-v1", Hits: []store.SearchHit{}},
	}
	auditSt := &fakeAuditStore{healthy: true}
	cfg := testConfig()
	cfg.MaxConcurrency = 1
	cfg.Audit = config.AuditConfig{
		APIKey:                "audit-only-secret-key",
		MaxConcurrency:        2,
		DBPoolMin:             1,
		DBPoolMax:             4,
		SQLStatementTimeoutMs: 2000,
	}
	ctrl := server.NewRouterController(cfg, st, auditSt, &fakeEmbedder{}, discardLogger())

	validAuditJSON := `{"event_id":"evt-1","kind":"authorization","outcome":"allowed","request_id":"req-1","trace_id":"trace-1","tenant_fingerprint":"a1b2c3","subject_fingerprint":"d4e5f6","policy_version":"v1","operation":"search","reason":"policy_allowed","related_event_id":null}`

	// Auth failures: missing token, wrong token, and search API key must all return 401.
	for _, authHeader := range []string{"", "Bearer wrong", "Bearer " + cfg.SearchAPIKey} {
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(validAuditJSON))
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		w := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for auth %q, got %d", authHeader, w.Code)
		}
	}

	// Audit key must NOT authenticate against /v1/query.
	reqCross := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(`{"query":"rust","tenant_id":"t1","data_scopes":["docs"]}`))
	reqCross.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
	wCross := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wCross, reqCross)
	if wCross.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using audit key on /v1/query, got %d", wCross.Code)
	}

	// Valid audit event succeeds (200) and duplicate event_id is idempotent (200).
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(validAuditJSON))
		req.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
		w := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"event_id":"evt-1"`) {
			t.Fatalf("attempt %d: expected 200 recorded, got %d: %s", i, w.Code, w.Body.String())
		}
	}
	if len(auditSt.events) != 1 {
		t.Fatalf("expected idempotent storage of 1 unique event, got %d", len(auditSt.events))
	}

	// Invalid payloads return 400.
	oversized := strings.Repeat("x", 257)
	badPayloads := []string{
		`{"event_id":"evt-2","kind":"authorization","outcome":"allowed","request_id":"req-1","trace_id":"trace-1","operation":"search","reason":"ok","unknown_field":"nope"}`,
		validAuditJSON + `{"trailing":true}`,
		`{"event_id":"","kind":"authorization","outcome":"allowed","request_id":"req-1","trace_id":"trace-1","operation":"search","reason":"ok"}`,
		`{"event_id":"evt-3","kind":"bogus","outcome":"allowed","request_id":"req-1","trace_id":"trace-1","operation":"search","reason":"ok"}`,
		`{"event_id":"evt-4","kind":"authorization","outcome":"maybe","request_id":"req-1","trace_id":"trace-1","operation":"search","reason":"ok"}`,
		`{"event_id":"evt-5","kind":"authorization","outcome":"allowed","request_id":"req-1","trace_id":"trace-1","operation":"search\ninjected","reason":"ok"}`,
		`{"event_id":"evt-6","kind":"authorization","outcome":"allowed","request_id":"req-1","trace_id":"trace-1","operation":"search","reason":"` + oversized + `"}`,
	}
	for _, payload := range badPayloads {
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
		w := httptest.NewRecorder()
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for payload %s, got %d: %s", payload, w.Code, w.Body.String())
		}
	}

	// Saturate /v1/query semaphore and verify /internal/v1/audit still succeeds (independent semaphore).
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(`{"query":"rust","tenant_id":"t1","data_scopes":["docs"]}`))
		req.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
		ctrl.Engine.ServeHTTP(httptest.NewRecorder(), req)
	}()
	<-st.queryStarted

	reqAuditUnderLoad := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(`{"event_id":"evt-load","kind":"mutation","outcome":"succeeded","request_id":"req-2","trace_id":"trace-2","operation":"session.revoke","reason":"user_logout"}`))
	reqAuditUnderLoad.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
	wAuditLoad := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wAuditLoad, reqAuditUnderLoad)
	if wAuditLoad.Code != http.StatusOK {
		t.Fatalf("expected /internal/v1/audit 200 while /v1 saturated, got %d: %s", wAuditLoad.Code, wAuditLoad.Body.String())
	}
	close(st.releaseQuery)
	wg.Wait()

	// Audit store failure returns 503.
	auditSt.mu.Lock()
	auditSt.insertErr = errors.New("postgres write failed")
	auditSt.mu.Unlock()
	reqErr := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(validAuditJSON))
	reqErr.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
	wErr := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wErr, reqErr)
	if wErr.Code != http.StatusServiceUnavailable || !strings.Contains(wErr.Body.String(), "audit_store_unavailable") {
		t.Fatalf("expected 503 audit_store_unavailable, got %d: %s", wErr.Code, wErr.Body.String())
	}
}

func TestInternalAuditSemaphoreReturns503WhenAuditPoolSaturated(t *testing.T) {
	st := &fakeStore{healthy: true}
	auditSt := &fakeAuditStore{
		healthy:       true,
		insertStarted: make(chan struct{}),
		releaseInsert: make(chan struct{}),
	}
	cfg := testConfig()
	cfg.Audit = config.AuditConfig{
		APIKey:                "audit-only-secret-key",
		MaxConcurrency:        1,
		DBPoolMin:             1,
		DBPoolMax:             2,
		SQLStatementTimeoutMs: 2000,
	}
	ctrl := server.NewRouterController(cfg, st, auditSt, &fakeEmbedder{}, discardLogger())
	payload := `{"event_id":"evt-busy","kind":"denial","outcome":"denied","request_id":"req-1","trace_id":"trace-1","operation":"search","reason":"acl_denied"}`

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
		ctrl.Engine.ServeHTTP(httptest.NewRecorder(), req)
	}()
	<-auditSt.insertStarted

	reqBusy := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(payload))
	reqBusy.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
	wBusy := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wBusy, reqBusy)
	if wBusy.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when audit semaphore saturated, got %d", wBusy.Code)
	}

	close(auditSt.releaseInsert)
	wg.Wait()
}

func TestCertReloaderHotReloadAndCorruptedFallback(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	var logBuf lockedBuffer
	reloaderLogger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	// Missing files must fail fast at startup.
	if _, err := server.NewCertReloader(certPath, keyPath, discardLogger()); err == nil {
		t.Fatal("expected NewCertReloader to fail on missing cert/key files")
	}

	cert1PEM, key1PEM := generateSelfSignedCertPEM(t, 1001)
	writeAtomicFile(t, certPath, cert1PEM)
	writeAtomicFile(t, keyPath, key1PEM)

	reloader, err := server.NewCertReloaderWithInterval(certPath, keyPath, 0, reloaderLogger)
	if err != nil {
		t.Fatalf("NewCertReloaderWithInterval: %v", err)
	}

	ctrl := server.NewRouterController(testConfig(), &fakeStore{healthy: true}, nil, &fakeEmbedder{}, discardLogger())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:     ctrl.Engine,
		ConnContext: server.WithConnStartTime,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		},
	}
	go func() {
		_ = srv.ServeTLS(ln, "", "")
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	baseURL := "https://" + ln.Addr().String()

	fetchPeerSerial := func() int64 {
		t.Helper()
		client := &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			},
		}
		resp, err := client.Get(baseURL + "/healthz")
		if err != nil {
			t.Fatalf("HTTPS GET /healthz failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatal("missing peer certificate in TLS response")
		}
		return resp.TLS.PeerCertificates[0].SerialNumber.Int64()
	}

	if got := fetchPeerSerial(); got != 1001 {
		t.Fatalf("expected initial cert serial 1001, got %d", got)
	}

	// Atomically rotate certificate and key pair -> next handshake serves serial 2002.
	cert2PEM, key2PEM := generateSelfSignedCertPEM(t, 2002)
	writeAtomicFile(t, certPath, cert2PEM)
	writeAtomicFile(t, keyPath, key2PEM)
	if got := fetchPeerSerial(); got != 2002 {
		t.Fatalf("expected reloaded cert serial 2002, got %d", got)
	}

	// Corrupt PEM on disk -> reloader logs error and keeps serving previous valid cert (2002).
	writeAtomicFile(t, certPath, []byte("-----BEGIN CERTIFICATE-----\ncorrupted\n"))
	if got := fetchPeerSerial(); got != 2002 {
		t.Fatalf("expected fallback to previous cert serial 2002 on corrupt PEM, got %d", got)
	}

	// Exercise concurrent GetCertificate calls under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cert, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
			if err != nil || cert == nil {
				t.Errorf("concurrent GetCertificate failed: cert=%v err=%v", cert, err)
			}
		}()
	}
	wg.Wait()

	logs := logBuf.String()
	if !strings.Contains(logs, "tls_cert_reload_failed") {
		t.Fatalf("expected tls_cert_reload_failed log entry, got:\n%s", logs)
	}
	for _, forbidden := range []string{"BEGIN CERTIFICATE", "BEGIN EC PRIVATE KEY", "BEGIN PRIVATE KEY"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("PEM header %q leaked into reloader logs:\n%s", forbidden, logs)
		}
	}
}

func TestPanicRecoveryLogsMetricsAndReleasesSemaphore(t *testing.T) {
	st := &fakeStore{
		healthy:    true,
		queryPanic: "unexpected store panic",
		page:       store.RetrievalPage{Backend: "pgvector-search", IndexVersion: "pgvector-v1", Hits: []store.SearchHit{}},
	}
	cfg := testConfig()
	cfg.MaxConcurrency = 1
	var logBuf lockedBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	ctrl := server.NewRouterController(cfg, st, nil, &fakeEmbedder{}, logger)

	body := `{"query":"rust","tenant_id":"t1","data_scopes":["docs"]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	w := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on recovered panic, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"internal_error"`) || strings.Contains(w.Body.String(), "unexpected store panic") {
		t.Fatalf("unexpected panic response body: %s", w.Body.String())
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"msg":"http_request"`) || !strings.Contains(logs, `"path":"/v1/query"`) || !strings.Contains(logs, `"status":500`) {
		t.Fatalf("expected http_request access log with status 500, got:\n%s", logs)
	}

	wm := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wm, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if wm.Code != http.StatusOK {
		t.Fatalf("expected /metrics 200, got %d", wm.Code)
	}
	metricsBody := wm.Body.String()
	for _, want := range []string{
		`search_gateway_http_requests_total{route="query",status_class="5xx"} 1`,
		`search_gateway_in_flight_requests{pool="search"} 0`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Fatalf("missing %q in /metrics after recovered panic:\n%s", want, metricsBody)
		}
	}

	// Semaphore permit must be released so a subsequent /v1/query succeeds with MaxConcurrency=1.
	st.mu.Lock()
	st.queryPanic = nil
	st.mu.Unlock()
	reqOK := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(body))
	reqOK.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wOK := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wOK, reqOK)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 after semaphore released from panic, got %d: %s", wOK.Code, wOK.Body.String())
	}

	// Defensive nil guards on /metrics handler and Metrics.RenderPrometheus.
	ctrlNilStore := server.NewRouterController(cfg, nil, nil, nil, discardLogger())
	wNil := httptest.NewRecorder()
	ctrlNilStore.Engine.ServeHTTP(wNil, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if wNil.Code != http.StatusOK {
		t.Fatalf("expected /metrics 200 with nil store, got %d", wNil.Code)
	}
	var nilMetrics *server.Metrics
	if got := nilMetrics.RenderPrometheus(store.PoolStatSnapshot{}, nil); got != "" {
		t.Fatalf("expected empty output from nil Metrics.RenderPrometheus, got %q", got)
	}
}

func TestInternalAuditRejectsBodyExceedingMaxAuditBodyBytes(t *testing.T) {
	st := &fakeStore{healthy: true}
	auditSt := &fakeAuditStore{healthy: true}
	cfg := testConfig()
	cfg.MaxBodyBytes = 128 * 1024 // larger than 64 KiB maxAuditBodyBytes
	cfg.Audit = config.AuditConfig{
		APIKey:                "audit-only-secret-key",
		MaxConcurrency:        2,
		DBPoolMin:             1,
		DBPoolMax:             4,
		SQLStatementTimeoutMs: 2000,
	}
	ctrl := server.NewRouterController(cfg, st, auditSt, &fakeEmbedder{}, discardLogger())

	oversizedBody := `{"event_id":"evt-big","kind":"authorization","outcome":"allowed","request_id":"req-1","trace_id":"trace-1","operation":"search","reason":"` + strings.Repeat("a", 65*1024) + `"}`
	if int64(len(oversizedBody)) <= 64*1024 || int64(len(oversizedBody)) >= cfg.MaxBodyBytes {
		t.Fatalf("test setup error: body length %d must be between 64KiB and %d", len(oversizedBody), cfg.MaxBodyBytes)
	}

	req := httptest.NewRequest(http.MethodPost, "/internal/v1/audit", strings.NewReader(oversizedBody))
	req.Header.Set("Authorization", "Bearer "+cfg.Audit.APIKey)
	w := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), `"payload_too_large"`) {
		t.Fatalf("expected 413 payload_too_large for >64KiB audit body, got %d: %s", w.Code, w.Body.String())
	}
	if auditSt.insertCalls != 0 {
		t.Fatalf("expected audit store not to be called for oversized body, got %d calls", auditSt.insertCalls)
	}
}

func TestMaxConnectionAgeSetsConnectionCloseHeader(t *testing.T) {
	cfg := testConfig()
	cfg.MaxConnectionAge = 5 * time.Second
	ctrl := server.NewRouterController(cfg, &fakeStore{healthy: true}, nil, &fakeEmbedder{}, discardLogger())

	// Verify WithConnStartTime helper attaches a valid timestamp.
	ctxNow := server.WithConnStartTime(context.Background(), nil)
	if _, ok := server.ConnStartTime(ctxNow); !ok {
		t.Fatal("expected ConnStartTime to return true for WithConnStartTime context")
	}

	// Fresh connection: no Connection: close header.
	reqFresh := httptest.NewRequest(http.MethodGet, "/healthz", nil).WithContext(
		server.WithConnStartTimeAt(context.Background(), time.Now()),
	)
	wFresh := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wFresh, reqFresh)
	if got := wFresh.Header().Get("Connection"); got != "" {
		t.Fatalf("expected no Connection header on fresh conn, got %q", got)
	}

	// Aged connection (>= MaxConnectionAge): must set Connection: close.
	reqOld := httptest.NewRequest(http.MethodGet, "/healthz", nil).WithContext(
		server.WithConnStartTimeAt(context.Background(), time.Now().Add(-6*time.Second)),
	)
	wOld := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wOld, reqOld)
	if got := wOld.Header().Get("Connection"); got != "close" {
		t.Fatalf("expected Connection: close on aged conn, got %q", got)
	}

	// Disabled (MaxConnectionAge == 0): never sets Connection: close.
	cfgDisabled := testConfig()
	cfgDisabled.MaxConnectionAge = 0
	ctrlDisabled := server.NewRouterController(cfgDisabled, &fakeStore{healthy: true}, nil, &fakeEmbedder{}, discardLogger())
	reqOldDisabled := httptest.NewRequest(http.MethodGet, "/healthz", nil).WithContext(
		server.WithConnStartTimeAt(context.Background(), time.Now().Add(-time.Hour)),
	)
	wDisabled := httptest.NewRecorder()
	ctrlDisabled.Engine.ServeHTTP(wDisabled, reqOldDisabled)
	if got := wDisabled.Header().Get("Connection"); got != "" {
		t.Fatalf("expected no Connection header when MaxConnectionAge is 0, got %q", got)
	}
}

func generateSelfSignedCertPEM(t *testing.T, serial int64) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeAtomicFile(t *testing.T, dest string, data []byte) {
	t.Helper()
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatalf("write temp file %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, dest); err != nil {
		t.Fatalf("rename %s -> %s: %v", tmp, dest, err)
	}
}

func TestHelpersEscapeLikeFormatVectorAndConfigValidation(t *testing.T) {
	if got := store.EscapeLike(`100%_test\path`); got != `100\%\_test\\path` {
		t.Fatalf("unexpected EscapeLike: %q", got)
	}
	if vec, err := embedding.FormatVector([]float64{0.25, -0.5}); err != nil || vec != "[0.25000000,-0.50000000]" {
		t.Fatalf("unexpected FormatVector: %q err=%v", vec, err)
	}
	if _, err := embedding.FormatVector(nil); err == nil {
		t.Fatal("expected error for empty vector")
	}
	if _, err := embedding.FormatVector([]float64{math.NaN()}); err == nil {
		t.Fatal("expected error for NaN vector")
	}
	if _, err := embedding.FormatVector([]float64{math.Inf(1)}); err == nil {
		t.Fatal("expected error for Inf vector")
	}

	cfg := testConfig()
	cfg.Embedding = config.EmbeddingConfig{
		Endpoint: "http://insecure.example.com/v1/embeddings",
		APIKey:   "key",
		Model:    "text-embedding-3-small",
		Timeout:  5 * time.Second,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected http:// embedding endpoint to fail validation")
	}

	partial := testConfig()
	partial.Embedding = config.EmbeddingConfig{
		Endpoint: "https://api.openai.com/v1/embeddings",
		APIKey:   "key",
		Model:    "",
		Timeout:  5 * time.Second,
	}
	if err := partial.Validate(); err == nil {
		t.Fatal("expected partial embedding config to fail validation")
	}
}

func TestUpsertDocumentsCrossTenantConflictAndDuplicateID(t *testing.T) {
	st := &fakeStore{
		healthy: true,
		deleted: map[string]string{"doc-owned": "tenant-alpha"},
	}
	emb := &fakeEmbedder{
		enabled:   true,
		batchVecs: []string{"[0.10000000,0.20000000]"},
	}
	cfg := testConfig()
	cfg.Vector.EmbeddingDims = 2
	router := server.NewRouter(cfg, st, emb, discardLogger())

	// Duplicate document IDs in the same batch must be rejected with 400 before calling embedder or store.
	dupBody := `{"documents":[{"id":"doc-dup","tenant_id":"tenant-beta","data_scope":"docs","title":"A","content":"B"},{"id":"doc-dup","tenant_id":"tenant-beta","data_scope":"docs","title":"C","content":"D"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(dupBody))
	req.Header.Set("Authorization", "Bearer test-secret-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate document ID, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "duplicate_document_id") {
		t.Fatalf("expected duplicate_document_id error code, got %s", w.Body.String())
	}
	if emb.batchCalls != 0 {
		t.Fatalf("duplicate batch must not invoke embedder, got %d calls", emb.batchCalls)
	}
	if len(st.upserted) != 0 {
		t.Fatalf("duplicate batch must not call store, got %d upserted", len(st.upserted))
	}

	// Cross-tenant ID conflict must return 409 document_id_conflict without leaking the owning tenant,
	// and must not commit any other document from the same batch.
	conflictBody := `{"documents":[{"id":"doc-new","tenant_id":"tenant-beta","data_scope":"docs","title":"New","content":"Body","embedding":[0.1,0.2]},{"id":"doc-owned","tenant_id":"tenant-beta","data_scope":"docs","title":"Hijack","content":"Body","embedding":[0.3,0.4]}]}`
	req2 := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(conflictBody))
	req2.Header.Set("Authorization", "Bearer test-secret-key")
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)
	if w2.Code != http.StatusConflict {
		t.Fatalf("expected 409 on cross-tenant conflict, got %d: %s", w2.Code, w2.Body.String())
	}
	if !strings.Contains(w2.Body.String(), "document_id_conflict") {
		t.Fatalf("expected neutral document_id_conflict error code, got %s", w2.Body.String())
	}
	if strings.Contains(w2.Body.String(), "tenant-alpha") {
		t.Fatalf("409 response must not leak owning tenant ID, got %s", w2.Body.String())
	}
	if owner := st.deleted["doc-owned"]; owner != "tenant-alpha" {
		t.Fatalf("existing owner must remain tenant-alpha, got %q", owner)
	}
	if _, exists := st.deleted["doc-new"]; exists {
		t.Fatal("non-conflicting doc in conflicting batch must be rolled back")
	}
}

func TestReadOnlyDocumentAndIsolatedAuditQueryEndpoints(t *testing.T) {
	now := time.Now().UTC()
	tfAlpha := "h:alpha"
	tfBeta := "h:beta"
	st := &fakeStore{
		healthy:      true,
		queryStarted: make(chan struct{}),
		releaseQuery: make(chan struct{}),
		docsByID: map[string]store.DocumentDetail{
			"doc-a1": {
				ID:            "doc-a1",
				TenantID:      "tenant-a",
				DataScope:     "docs",
				Title:         "Alpha Doc",
				Content:       "Body A",
				Sensitivity:   "internal",
				Metadata:      map[string]string{"source": "kb"},
				IndexVersion:  "pgvector-v1",
				HasEmbedding:  true,
				EmbeddingDims: 1536,
				CreatedAt:     now,
				UpdatedAt:     now,
			},
			"doc-b1": {
				ID:          "doc-b1",
				TenantID:    "tenant-b",
				DataScope:   "wiki",
				Title:       "Beta Secret",
				Content:     "Body B",
				Sensitivity: "confidential",
				CreatedAt:   now,
				UpdatedAt:   now,
			},
		},
	}
	auditSt := &fakeAuditStore{
		healthy: true,
		events: map[string]store.AuditEventRecord{
			"evt-a": {
				EventID:           "evt-a",
				Kind:              "mutation",
				Outcome:           "succeeded",
				RequestID:         "req-a",
				TraceID:           "trace-a",
				TenantFingerprint: &tfAlpha,
				Operation:         "kb.documents.upsert",
				Reason:            "upserted",
			},
			"evt-b": {
				EventID:           "evt-b",
				Kind:              "authorization",
				Outcome:           "allowed",
				RequestID:         "req-b",
				TraceID:           "trace-b",
				TenantFingerprint: &tfBeta,
				Operation:         "oauth.callback",
				Reason:            "session_issued",
			},
		},
	}

	cfg := testConfig()
	cfg.MaxConcurrency = 1
	cfg.Audit = config.AuditConfig{
		APIKey:                "dedicated-audit-key",
		MaxConcurrency:        2,
		DBPoolMin:             1,
		DBPoolMax:             2,
		SQLStatementTimeoutMs: 2000,
	}
	ctrl := server.NewRouterController(cfg, st, auditSt, &fakeEmbedder{}, discardLogger())

	// 1. Missing tenant_id must fail closed with 400.
	for _, path := range []string{"/v1/documents", "/v1/documents/doc-a1", "/v1/document-stats"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer test-secret-key")
		ctrl.Engine.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s without tenant_id: expected 400, got %d", path, w.Code)
		}
	}

	// 2. Document list, detail, and stats enforce tenant isolation and never emit raw embedding floats.
	wList := httptest.NewRecorder()
	reqList := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&limit=10", nil)
	reqList.Header.Set("Authorization", "Bearer test-secret-key")
	ctrl.Engine.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), "doc-a1") || strings.Contains(wList.Body.String(), "doc-b1") {
		t.Fatalf("unexpected document list: %d %s", wList.Code, wList.Body.String())
	}
	if strings.Contains(wList.Body.String(), `"embedding":`) {
		t.Fatalf("list response must never expose raw embedding array: %s", wList.Body.String())
	}

	wCross := httptest.NewRecorder()
	reqCross := httptest.NewRequest(http.MethodGet, "/v1/documents/doc-b1?tenant_id=tenant-a", nil)
	reqCross.Header.Set("Authorization", "Bearer test-secret-key")
	ctrl.Engine.ServeHTTP(wCross, reqCross)
	if wCross.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant doc detail, got %d", wCross.Code)
	}

	wStats := httptest.NewRecorder()
	reqStats := httptest.NewRequest(http.MethodGet, "/v1/document-stats?tenant_id=tenant-a", nil)
	reqStats.Header.Set("Authorization", "Bearer test-secret-key")
	ctrl.Engine.ServeHTTP(wStats, reqStats)
	if wStats.Code != http.StatusOK || !strings.Contains(wStats.Body.String(), `"total_documents":1`) || !strings.Contains(wStats.Body.String(), `"embedded_documents":1`) {
		t.Fatalf("unexpected document stats: %d %s", wStats.Code, wStats.Body.String())
	}

	// 3. Audit query rejects search API key with 401 and rejects >31d window with 400.
	wWrongKey := httptest.NewRecorder()
	reqWrongKey := httptest.NewRequest(http.MethodGet, "/internal/v1/audit/events", nil)
	reqWrongKey.Header.Set("Authorization", "Bearer test-secret-key")
	ctrl.Engine.ServeHTTP(wWrongKey, reqWrongKey)
	if wWrongKey.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for search key on audit query, got %d", wWrongKey.Code)
	}

	wBadWin := httptest.NewRecorder()
	reqBadWin := httptest.NewRequest(http.MethodGet, "/internal/v1/audit/events?from=2025-01-01T00:00:00Z&to=2025-03-01T00:00:00Z", nil)
	reqBadWin.Header.Set("Authorization", "Bearer dedicated-audit-key")
	ctrl.Engine.ServeHTTP(wBadWin, reqBadWin)
	if wBadWin.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >31d audit window, got %d", wBadWin.Code)
	}

	// 4. Saturate search semaphore and verify isolated audit query still succeeds with 200.
	queryDone := make(chan struct{})
	go func() {
		defer close(queryDone)
		wQ := httptest.NewRecorder()
		reqQ := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(`{"query":"hello","tenant_id":"tenant-a","data_scopes":["docs"]}`))
		reqQ.Header.Set("Authorization", "Bearer test-secret-key")
		ctrl.Engine.ServeHTTP(wQ, reqQ)
	}()
	<-st.queryStarted

	wAudit := httptest.NewRecorder()
	reqAudit := httptest.NewRequest(http.MethodGet, "/internal/v1/audit/events?tenant_fingerprint=h:alpha", nil)
	reqAudit.Header.Set("Authorization", "Bearer dedicated-audit-key")
	ctrl.Engine.ServeHTTP(wAudit, reqAudit)
	close(st.releaseQuery)
	<-queryDone

	if wAudit.Code != http.StatusOK || !strings.Contains(wAudit.Body.String(), "evt-a") || strings.Contains(wAudit.Body.String(), "evt-b") {
		t.Fatalf("expected isolated audit query to return only evt-a, got %d %s", wAudit.Code, wAudit.Body.String())
	}

	// 5. Prometheus /metrics must include the new low-cardinality route labels.
	wMetrics := httptest.NewRecorder()
	ctrl.Engine.ServeHTTP(wMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	metricsBody := wMetrics.Body.String()
	for _, label := range []string{`route="documents_list"`, `route="documents_stats"`, `route="internal_audit_list"`} {
		if !strings.Contains(metricsBody, label) {
			t.Fatalf("expected /metrics to contain %s", label)
		}
	}
}

func TestWithinTenantDataScopesPushdown(t *testing.T) {
	now := time.Now().UTC()
	st := &fakeStore{
		docsByID: map[string]store.DocumentDetail{
			"doc-public": {
				ID: "doc-public", TenantID: "tenant-a", DataScope: "docs",
				Title: "Public Doc", Content: "public body", Sensitivity: "internal",
				HasEmbedding: true, EmbeddingDims: 3, CreatedAt: now, UpdatedAt: now,
			},
			"doc-secret": {
				ID: "doc-secret", TenantID: "tenant-a", DataScope: "finance-restricted",
				Title: "Secret Doc", Content: "restricted body", Sensitivity: "confidential",
				HasEmbedding: false, CreatedAt: now, UpdatedAt: now,
			},
		},
	}
	router := server.NewRouter(testConfig(), st, nil, nil)

	// 1. Explicit empty data_scopes fails closed with 400.
	wEmpty := httptest.NewRecorder()
	reqEmpty := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&data_scopes=", nil)
	reqEmpty.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wEmpty, reqEmpty)
	if wEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty data_scopes, got %d %s", wEmpty.Code, wEmpty.Body.String())
	}

	// 2. List with data_scopes=docs excludes finance-restricted within same tenant.
	wList := httptest.NewRecorder()
	reqList := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&data_scopes=docs", nil)
	reqList.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), "doc-public") || strings.Contains(wList.Body.String(), "doc-secret") {
		t.Fatalf("expected only doc-public in scoped list, got %d %s", wList.Code, wList.Body.String())
	}

	// 3. List asking for data_scope outside data_scopes returns 403.
	wForbList := httptest.NewRecorder()
	reqForbList := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&data_scopes=docs&data_scope=finance-restricted", nil)
	reqForbList.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wForbList, reqForbList)
	if wForbList.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope filter, got %d %s", wForbList.Code, wForbList.Body.String())
	}

	// 4. Detail and stats respect data_scopes pushdown.
	wGet := httptest.NewRecorder()
	reqGet := httptest.NewRequest(http.MethodGet, "/v1/documents/doc-secret?tenant_id=tenant-a&data_scopes=docs", nil)
	reqGet.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wGet, reqGet)
	if wGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for out-of-scope detail, got %d %s", wGet.Code, wGet.Body.String())
	}

	wStats := httptest.NewRecorder()
	reqStats := httptest.NewRequest(http.MethodGet, "/v1/document-stats?tenant_id=tenant-a&data_scopes=docs", nil)
	reqStats.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wStats, reqStats)
	if wStats.Code != http.StatusOK || !strings.Contains(wStats.Body.String(), `"total_documents":1`) || strings.Contains(wStats.Body.String(), "finance-restricted") {
		t.Fatalf("expected scoped stats to count only docs scope, got %d %s", wStats.Code, wStats.Body.String())
	}

	// 5. Upsert targeting an existing out-of-scope doc ID returns 409 conflict instead of overwriting it.
	wConflict := httptest.NewRecorder()
	reqConflict := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(`{
		"allowed_data_scopes": ["docs"],
		"documents": [{"id":"doc-secret","tenant_id":"tenant-a","data_scope":"docs","title":"Hijack","content":"overwrite"}]
	}`))
	reqConflict.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wConflict, reqConflict)
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict when overwriting out-of-scope doc id, got %d %s", wConflict.Code, wConflict.Body.String())
	}

	// 6. Upsert with doc.data_scope outside allowed_data_scopes returns 403.
	wForbUpsert := httptest.NewRecorder()
	reqForbUpsert := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(`{
		"allowed_data_scopes": ["docs"],
		"documents": [{"id":"doc-new","tenant_id":"tenant-a","data_scope":"finance-restricted","title":"Bad","content":"nope"}]
	}`))
	reqForbUpsert.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wForbUpsert, reqForbUpsert)
	if wForbUpsert.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope upsert, got %d %s", wForbUpsert.Code, wForbUpsert.Body.String())
	}

	// 7. Delete with data_scopes=docs cannot delete finance-restricted doc, but can delete docs doc.
	wDelOut := httptest.NewRecorder()
	reqDelOut := httptest.NewRequest(http.MethodDelete, "/v1/documents/doc-secret?tenant_id=tenant-a&data_scopes=docs", nil)
	reqDelOut.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wDelOut, reqDelOut)
	if wDelOut.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting out-of-scope doc, got %d %s", wDelOut.Code, wDelOut.Body.String())
	}

	wDelOK := httptest.NewRecorder()
	reqDelOK := httptest.NewRequest(http.MethodDelete, "/v1/documents/doc-public?tenant_id=tenant-a&data_scopes=docs", nil)
	reqDelOK.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wDelOK, reqDelOK)
	if wDelOK.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting in-scope doc, got %d %s", wDelOK.Code, wDelOK.Body.String())
	}
}

func TestOffsetPaginationValidationAndTotal(t *testing.T) {
	st := &fakeStore{healthy: true, docsByID: make(map[string]store.DocumentDetail)}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("doc-%02d", i)
		st.docsByID[id] = store.DocumentDetail{
			ID:        id,
			TenantID:  "tenant-a",
			DataScope: "docs",
			Title:     "Title " + id,
			Content:   "Content",
		}
	}
	auditSt := &fakeAuditStore{healthy: true, events: make(map[string]store.AuditEventRecord)}
	tfp := "h:tenant-a"
	for i := 1; i <= 4; i++ {
		eid := fmt.Sprintf("evt-%02d", i)
		auditSt.events[eid] = store.AuditEventRecord{
			EventID:           eid,
			Kind:              "mutation",
			Outcome:           "succeeded",
			RequestID:         "req-1",
			TraceID:           "4bf92f3577b34da6a3ce929d0e0e4736",
			TenantFingerprint: &tfp,
			Operation:         "kb.upsert",
			Reason:            "ok",
		}
	}

	cfg := testConfig()
	cfg.Audit = config.AuditConfig{
		APIKey:                "audit-key",
		DBPoolMin:             1,
		DBPoolMax:             2,
		MaxConcurrency:        2,
		SQLStatementTimeoutMs: 1000,
	}
	router := server.NewRouterController(cfg, st, auditSt, nil, nil).Engine

	// Valid offset pagination on /v1/documents returns slice + full total.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&limit=2&offset=2", nil)
	req.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for offset docs, got %d %s", w.Code, w.Body.String())
	}
	var docPage store.DocumentPage
	if err := json.Unmarshal(w.Body.Bytes(), &docPage); err != nil {
		t.Fatalf("unmarshal doc page: %v", err)
	}
	if docPage.Total == nil || *docPage.Total != 5 || len(docPage.Items) != 2 || docPage.Items[0].ID != "doc-03" {
		t.Fatalf("unexpected doc page: total=%v items=%+v", docPage.Total, docPage.Items)
	}

	// Legacy cursor/limit call without offset omits total to avoid unnecessary count scans.
	wCurOnly := httptest.NewRecorder()
	reqCurOnly := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&limit=2", nil)
	reqCurOnly.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wCurOnly, reqCurOnly)
	if wCurOnly.Code != http.StatusOK || strings.Contains(wCurOnly.Body.String(), `"total"`) {
		t.Fatalf("expected cursor-only response without total, got %d %s", wCurOnly.Code, wCurOnly.Body.String())
	}

	// Negative and oversized offsets are rejected with 400.
	for _, bad := range []string{"-1", "abc", "100001"} {
		wBad := httptest.NewRecorder()
		reqBad := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&offset="+bad, nil)
		reqBad.Header.Set("Authorization", "Bearer test-secret-key")
		router.ServeHTTP(wBad, reqBad)
		if wBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for offset=%s, got %d %s", bad, wBad.Code, wBad.Body.String())
		}
	}

	// Providing both cursor and offset returns 400 conflict.
	cur := store.EncodeTimeIDCursor(time.Now().UTC(), "doc-01")
	wBoth := httptest.NewRecorder()
	reqBoth := httptest.NewRequest(http.MethodGet, "/v1/documents?tenant_id=tenant-a&cursor="+cur+"&offset=2", nil)
	reqBoth.Header.Set("Authorization", "Bearer test-secret-key")
	router.ServeHTTP(wBoth, reqBoth)
	if wBoth.Code != http.StatusBadRequest || !strings.Contains(wBoth.Body.String(), "cursor_and_offset_conflict") {
		t.Fatalf("expected 400 cursor_and_offset_conflict, got %d %s", wBoth.Code, wBoth.Body.String())
	}

	// Valid offset pagination on /internal/v1/audit/events returns slice + total.
	wAud := httptest.NewRecorder()
	reqAud := httptest.NewRequest(http.MethodGet, "/internal/v1/audit/events?limit=2&offset=2", nil)
	reqAud.Header.Set("Authorization", "Bearer audit-key")
	router.ServeHTTP(wAud, reqAud)
	if wAud.Code != http.StatusOK {
		t.Fatalf("expected 200 for offset audit, got %d %s", wAud.Code, wAud.Body.String())
	}
	var audPage store.AuditEventPage
	if err := json.Unmarshal(wAud.Body.Bytes(), &audPage); err != nil {
		t.Fatalf("unmarshal audit page: %v", err)
	}
	if audPage.Total == nil || *audPage.Total != 4 || len(audPage.Items) != 2 {
		t.Fatalf("unexpected audit page: total=%v len=%d", audPage.Total, len(audPage.Items))
	}

	// Invalid audit offset and cursor+offset conflict return 400.
	wAudBad := httptest.NewRecorder()
	reqAudBad := httptest.NewRequest(http.MethodGet, "/internal/v1/audit/events?offset=100001", nil)
	reqAudBad.Header.Set("Authorization", "Bearer audit-key")
	router.ServeHTTP(wAudBad, reqAudBad)
	if wAudBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized audit offset, got %d", wAudBad.Code)
	}
	wAudBoth := httptest.NewRecorder()
	reqAudBoth := httptest.NewRequest(http.MethodGet, "/internal/v1/audit/events?cursor="+cur+"&offset=1", nil)
	reqAudBoth.Header.Set("Authorization", "Bearer audit-key")
	router.ServeHTTP(wAudBoth, reqAudBoth)
	if wAudBoth.Code != http.StatusBadRequest || !strings.Contains(wAudBoth.Body.String(), "cursor_and_offset_conflict") {
		t.Fatalf("expected 400 cursor_and_offset_conflict on audit, got %d %s", wAudBoth.Code, wAudBoth.Body.String())
	}
}

func buildMultipartUploadRequest(
	t *testing.T,
	targetURL string,
	filename string,
	fileBody []byte,
	fields map[string]string,
) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("write field %s: %v", k, err)
		}
	}
	if filename != "" {
		part, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		if _, err := part.Write(fileBody); err != nil {
			t.Fatalf("write form file: %v", err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, targetURL, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer test-secret-key")
	return req
}

func buildRouterTestDOCX(t *testing.T, xmlBody string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(xmlBody)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUploadDocumentSuccessFormatsAndContentHashSkip(t *testing.T) {
	st := &fakeStore{healthy: true}
	emb := &fakeEmbedder{enabled: true, vec: "[" + strings.Repeat("0.1,", 63) + "0.1]"}
	cfg := testConfig()
	cfg.Vector.EmbeddingDims = 64
	router := server.NewRouter(cfg, st, emb, discardLogger())

	mdContent := []byte("# 退款对账手册\n\n## 排查步骤\n\n核对异步回调与对账单状态。")
	req1 := buildMultipartUploadRequest(t, "/v1/documents/upload?data_scopes=docs,wiki", "guide.md", mdContent, map[string]string{
		"id":          "doc-md-1",
		"tenant_id":   "tenant-a",
		"data_scope":  "docs",
		"sensitivity": "internal",
		"metadata":    `{"source":"console"}`,
	})
	w1 := httptest.NewRecorder()
	router.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200 for markdown upload, got %d %s", w1.Code, w1.Body.String())
	}
	var res1 store.UploadResult
	if err := json.Unmarshal(w1.Body.Bytes(), &res1); err != nil {
		t.Fatalf("unmarshal upload result: %v", err)
	}
	if res1.DocumentID != "doc-md-1" || res1.ChunkCount < 1 || res1.Skipped || len(res1.ContentHash) != 64 {
		t.Fatalf("unexpected upload result: %+v", res1)
	}
	stored := st.uploadedDocs["doc-md-1"]
	if stored.doc.SourceFormat != "md" || len(stored.chunks) != res1.ChunkCount {
		t.Fatalf("unexpected stored doc: %+v", stored)
	}
	if !strings.Contains(stored.chunks[0].TokenizedText, "退款") {
		t.Fatalf("expected CJK bigram in chunk tokenized text, got %q", stored.chunks[0].TokenizedText)
	}
	if stored.chunks[0].VectorLiteral == nil {
		t.Fatalf("expected 64-dim embedding vector attached to chunk")
	}
	if stored.doc.VectorLiteral == nil || *stored.doc.VectorLiteral != *stored.chunks[0].VectorLiteral {
		t.Fatalf("expected parent doc VectorLiteral synced from chunk 0, got doc=%v chunk0=%v", stored.doc.VectorLiteral, stored.chunks[0].VectorLiteral)
	}
	embedCallsAfterFirst := emb.batchCalls

	// Re-uploading identical content_hash must skip rewriting and skip re-embedding.
	req2 := buildMultipartUploadRequest(t, "/v1/documents/upload?data_scopes=docs,wiki", "guide.md", mdContent, map[string]string{
		"id":         "doc-md-1",
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 on duplicate upload, got %d %s", w2.Code, w2.Body.String())
	}
	var res2 store.UploadResult
	if err := json.Unmarshal(w2.Body.Bytes(), &res2); err != nil {
		t.Fatalf("unmarshal duplicate upload result: %v", err)
	}
	if !res2.Skipped || res2.ContentHash != res1.ContentHash || res2.ChunkCount != res1.ChunkCount {
		t.Fatalf("expected skipped=true with same hash/count, got %+v", res2)
	}
	if emb.batchCalls != embedCallsAfterFirst {
		t.Fatalf("expected duplicate content_hash upload to skip embedder calls (%d -> %d)", embedCallsAfterFirst, emb.batchCalls)
	}

	// Upload HTML, TXT, DOCX, and native PDF cleanly.
	docxBytes := buildRouterTestDOCX(t, `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>DOCX body text</w:t></w:r></w:p></w:body></w:document>`)
	nativePDF := []byte("%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nendobj\n2 0 obj\n<< /Length 26 >>\nstream\nBT (Hello native PDF) Tj ET\nendstream\nendobj\n%%EOF\n")
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"page.html", []byte("<html><body><h1>Title</h1><p>HTML body</p><script>bad()</script></body></html>")},
		{"note.txt", []byte("Plain text knowledge document.")},
		{"spec.docx", docxBytes},
		{"native.pdf", nativePDF},
	} {
		req := buildMultipartUploadRequest(t, "/v1/documents/upload", tc.name, tc.body, map[string]string{
			"tenant_id":  "tenant-a",
			"data_scope": "docs",
		})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d %s", tc.name, w.Code, w.Body.String())
		}
	}
}

func TestUploadDocumentSetsParentVectorFromFirstEmbeddedChunk(t *testing.T) {
	vecChunk0 := "[" + strings.Repeat("0.1,", 63) + "0.1]"
	vecChunk1 := "[" + strings.Repeat("0.2,", 63) + "0.2]"

	t.Run("prefers chunk 0 vector when multiple chunks are embedded", func(t *testing.T) {
		st := &fakeStore{healthy: true}
		emb := &fakeEmbedder{enabled: true, batchVecs: []string{vecChunk0, vecChunk1}}
		cfg := testConfig()
		cfg.Vector.EmbeddingDims = 64
		cfg.Ingest.ChunkMaxChars = 80
		cfg.Ingest.ChunkOverlapChars = 10
		router := server.NewRouter(cfg, st, emb, discardLogger())

		body := []byte("# Title\n\nFirst section short body.\n\n## Section 2\n\nSecond section body text that splits into chunk 1.")
		req := buildMultipartUploadRequest(t, "/v1/documents/upload", "multi.md", body, map[string]string{
			"id":         "doc-multi-0",
			"tenant_id":  "tenant-a",
			"data_scope": "docs",
		})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", w.Code, w.Body.String())
		}
		stored := st.uploadedDocs["doc-multi-0"]
		if len(stored.chunks) != 2 {
			t.Fatalf("expected 2 chunks, got %d", len(stored.chunks))
		}
		if stored.chunks[0].VectorLiteral == nil || *stored.chunks[0].VectorLiteral != vecChunk0 {
			t.Fatalf("expected chunk 0 vector %q, got %v", vecChunk0, stored.chunks[0].VectorLiteral)
		}
		if stored.doc.VectorLiteral == nil || *stored.doc.VectorLiteral != vecChunk0 {
			t.Fatalf("expected parent doc VectorLiteral to match chunk 0 (%q), got %v", vecChunk0, stored.doc.VectorLiteral)
		}
	})

	t.Run("falls back to first non-nil chunk vector when chunk 0 vector is empty", func(t *testing.T) {
		st := &fakeStore{healthy: true}
		emb := &fakeEmbedder{enabled: true, batchVecs: []string{"", vecChunk1}}
		cfg := testConfig()
		cfg.Vector.EmbeddingDims = 64
		cfg.Ingest.ChunkMaxChars = 80
		cfg.Ingest.ChunkOverlapChars = 10
		router := server.NewRouter(cfg, st, emb, discardLogger())

		body := []byte("# Title\n\nFirst section short body.\n\n## Section 2\n\nSecond section body text that splits into chunk 1.")
		req := buildMultipartUploadRequest(t, "/v1/documents/upload", "fallback.md", body, map[string]string{
			"id":         "doc-multi-fallback",
			"tenant_id":  "tenant-a",
			"data_scope": "docs",
		})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", w.Code, w.Body.String())
		}
		stored := st.uploadedDocs["doc-multi-fallback"]
		if len(stored.chunks) != 2 {
			t.Fatalf("expected 2 chunks, got %d", len(stored.chunks))
		}
		if stored.chunks[0].VectorLiteral != nil {
			t.Fatalf("expected chunk 0 vector to be nil, got %v", *stored.chunks[0].VectorLiteral)
		}
		if stored.doc.VectorLiteral == nil || *stored.doc.VectorLiteral != vecChunk1 {
			t.Fatalf("expected parent doc VectorLiteral to fall back to chunk 1 %q, got %v", vecChunk1, stored.doc.VectorLiteral)
		}
	})
}

func TestUploadDocumentNegativeCases(t *testing.T) {
	st := &fakeStore{
		healthy: true,
		deleted: map[string]string{"doc-owned-by-b": "tenant-b"},
	}
	cfg := testConfig()
	cfg.Ingest.MaxFileBytes = 2048
	cfg.Ingest.MaxZipExpandRatio = 10
	router := server.NewRouter(cfg, st, nil, discardLogger())

	// 1. Unauthorized without Bearer token.
	reqUnauth := buildMultipartUploadRequest(t, "/v1/documents/upload", "a.txt", []byte("hello"), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	reqUnauth.Header.Del("Authorization")
	wUnauth := httptest.NewRecorder()
	router.ServeHTTP(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", wUnauth.Code)
	}

	// 2. Scanned PDF -> 422 ocr_not_supported.
	reqScan := buildMultipartUploadRequest(t, "/v1/documents/upload", "scan.pdf", []byte("%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF"), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	wScan := httptest.NewRecorder()
	router.ServeHTTP(wScan, reqScan)
	if wScan.Code != http.StatusUnprocessableEntity || !strings.Contains(wScan.Body.String(), `"ocr_not_supported"`) {
		t.Fatalf("expected 422 ocr_not_supported, got %d %s", wScan.Code, wScan.Body.String())
	}

	// 3. Oversized file -> 413 file_too_large.
	reqBig := buildMultipartUploadRequest(t, "/v1/documents/upload", "big.txt", bytes.Repeat([]byte("x"), 3000), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	wBig := httptest.NewRecorder()
	router.ServeHTTP(wBig, reqBig)
	if wBig.Code != http.StatusRequestEntityTooLarge || !strings.Contains(wBig.Body.String(), `"file_too_large"`) {
		t.Fatalf("expected 413 file_too_large, got %d %s", wBig.Code, wBig.Body.String())
	}

	// 4. Zip bomb DOCX -> 413 file_too_large.
	bombXML := `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>` +
		strings.Repeat("Z", 64*1024) + `</w:t></w:r></w:p></w:body></w:document>`
	bombBytes := buildRouterTestDOCX(t, bombXML)
	reqBomb := buildMultipartUploadRequest(t, "/v1/documents/upload", "bomb.docx", bombBytes, map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	wBomb := httptest.NewRecorder()
	router.ServeHTTP(wBomb, reqBomb)
	if wBomb.Code != http.StatusRequestEntityTooLarge || !strings.Contains(wBomb.Body.String(), `"file_too_large"`) {
		t.Fatalf("expected 413 file_too_large for zip bomb, got %d %s", wBomb.Code, wBomb.Body.String())
	}

	// 5. Unsupported format -> 400.
	reqExt := buildMultipartUploadRequest(t, "/v1/documents/upload", "payload.exe", []byte("MZ"), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	wExt := httptest.NewRecorder()
	router.ServeHTTP(wExt, reqExt)
	if wExt.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported format, got %d %s", wExt.Code, wExt.Body.String())
	}

	// 6. Malformed PDF -> 400.
	reqBadPDF := buildMultipartUploadRequest(t, "/v1/documents/upload", "bad.pdf", []byte("not a pdf"), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	wBadPDF := httptest.NewRecorder()
	router.ServeHTTP(wBadPDF, reqBadPDF)
	if wBadPDF.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed pdf, got %d %s", wBadPDF.Code, wBadPDF.Body.String())
	}

	// 7. Out-of-scope upload -> 403 data_scope_forbidden.
	reqScope := buildMultipartUploadRequest(t, "/v1/documents/upload?data_scopes=docs", "ok.txt", []byte("secret"), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "finance",
	})
	wScope := httptest.NewRecorder()
	router.ServeHTTP(wScope, reqScope)
	if wScope.Code != http.StatusForbidden || !strings.Contains(wScope.Body.String(), `"data_scope_forbidden"`) {
		t.Fatalf("expected 403 data_scope_forbidden, got %d %s", wScope.Code, wScope.Body.String())
	}

	// 8. Cross-tenant document ID conflict -> 409.
	reqConflict := buildMultipartUploadRequest(t, "/v1/documents/upload", "ok.txt", []byte("hijack"), map[string]string{
		"id":         "doc-owned-by-b",
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	wConflict := httptest.NewRecorder()
	router.ServeHTTP(wConflict, reqConflict)
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 on cross-tenant upload conflict, got %d %s", wConflict.Code, wConflict.Body.String())
	}

	// 9. Form field allowed_data_scopes JSON array rejects out-of-scope upload -> 403.
	reqFormScope := buildMultipartUploadRequest(t, "/v1/documents/upload", "ok.txt", []byte("body"), map[string]string{
		"tenant_id":           "tenant-a",
		"data_scope":          "hr",
		"allowed_data_scopes": `["docs","wiki"]`,
	})
	wFormScope := httptest.NewRecorder()
	router.ServeHTTP(wFormScope, reqFormScope)
	if wFormScope.Code != http.StatusForbidden || !strings.Contains(wFormScope.Body.String(), `"data_scope_forbidden"`) {
		t.Fatalf("expected 403 for form allowed_data_scopes mismatch, got %d %s", wFormScope.Code, wFormScope.Body.String())
	}

	// 10. Invalid sensitivity and invalid metadata -> 400.
	reqBadSens := buildMultipartUploadRequest(t, "/v1/documents/upload", "ok.txt", []byte("body"), map[string]string{
		"tenant_id":   "tenant-a",
		"data_scope":  "docs",
		"sensitivity": "top-secret",
	})
	wBadSens := httptest.NewRecorder()
	router.ServeHTTP(wBadSens, reqBadSens)
	if wBadSens.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid sensitivity, got %d %s", wBadSens.Code, wBadSens.Body.String())
	}

	reqBadMeta := buildMultipartUploadRequest(t, "/v1/documents/upload", "ok.txt", []byte("body"), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
		"metadata":   "not-json",
	})
	wBadMeta := httptest.NewRecorder()
	router.ServeHTTP(wBadMeta, reqBadMeta)
	if wBadMeta.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid metadata, got %d %s", wBadMeta.Code, wBadMeta.Body.String())
	}
}

func TestUploadDocumentIngestSemaphoreIsolatedFromSearchQuery(t *testing.T) {
	st := &fakeStore{
		healthy:       true,
		uploadStarted: make(chan struct{}),
		releaseUpload: make(chan struct{}),
		page: store.RetrievalPage{
			Backend:      "pgvector-search",
			IndexVersion: "pgvector-v1",
			Hits:         []store.SearchHit{},
		},
	}
	cfg := testConfig()
	cfg.MaxConcurrency = 1
	cfg.Ingest.MaxConcurrency = 1
	router := server.NewRouter(cfg, st, nil, discardLogger())

	// Start one upload that occupies the single ingestSem slot.
	uploadDone := make(chan int, 1)
	go func() {
		req := buildMultipartUploadRequest(t, "/v1/documents/upload", "slow.txt", []byte("blocking upload body"), map[string]string{
			"tenant_id":  "tenant-a",
			"data_scope": "docs",
		})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		uploadDone <- w.Code
	}()

	select {
	case <-st.uploadStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for upload to occupy ingestSem")
	}

	// A second concurrent upload must be rejected with 503 because ingestSem is full.
	reqSecondUpload := buildMultipartUploadRequest(t, "/v1/documents/upload", "second.txt", []byte("second"), map[string]string{
		"tenant_id":  "tenant-a",
		"data_scope": "docs",
	})
	wSecondUpload := httptest.NewRecorder()
	router.ServeHTTP(wSecondUpload, reqSecondUpload)
	if wSecondUpload.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ingestSem is saturated, got %d %s", wSecondUpload.Code, wSecondUpload.Body.String())
	}

	// Crucially, /v1/query uses searchSem and MUST NOT be blocked by saturated ingestSem!
	qReq := httptest.NewRequest(http.MethodPost, "/v1/query", strings.NewReader(`{"query":"hello","tenant_id":"tenant-a","data_scopes":["docs"]}`))
	qReq.Header.Set("Authorization", "Bearer test-secret-key")
	wQuery := httptest.NewRecorder()
	router.ServeHTTP(wQuery, qReq)
	if wQuery.Code != http.StatusOK {
		t.Fatalf("expected /v1/query 200 while ingestSem is full, got %d %s", wQuery.Code, wQuery.Body.String())
	}

	// Release blocked upload and verify completion + metrics exposure.
	close(st.releaseUpload)
	if code := <-uploadDone; code != http.StatusOK {
		t.Fatalf("expected blocked upload to finish 200, got %d", code)
	}

	wMetrics := httptest.NewRecorder()
	router.ServeHTTP(wMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	metricsBody := wMetrics.Body.String()
	if !strings.Contains(metricsBody, `route="documents_upload"`) || !strings.Contains(metricsBody, `pool="ingest"`) {
		t.Fatalf("expected documents_upload route and ingest pool in /metrics, got:\n%s", metricsBody)
	}
}

func TestUpsertDocumentsEmbeddingDimensionMismatchAndFallback(t *testing.T) {
	// 1. Explicit wrong-dimension embedding on POST /v1/documents returns 400 embedding_dimension_mismatch
	//    without calling embedder or store.
	st := &fakeStore{healthy: true}
	emb := &fakeEmbedder{enabled: true, batchVecs: []string{"[0.1,0.2,0.3]"}}
	cfg := testConfig()
	cfg.Vector.EmbeddingDims = 64
	router := server.NewRouter(cfg, st, emb, discardLogger())

	badBody := `{"documents":[{"id":"doc-bad-dim","tenant_id":"t1","data_scope":"docs","title":"Bad","content":"Body","embedding":[0.1,0.2,0.3]}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(badBody))
	req.Header.Set("Authorization", "Bearer test-secret-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong-dimension embedding, got %d: %s", w.Code, w.Body.String())
	}
	var errResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if errResp["error"] != "embedding_dimension_mismatch" {
		t.Fatalf("expected error=embedding_dimension_mismatch, got %q (%s)", errResp["error"], w.Body.String())
	}
	if emb.batchCalls != 0 || len(st.upserted) != 0 {
		t.Fatalf("wrong-dimension batch must not invoke embedder (%d) or store (%d)", emb.batchCalls, len(st.upserted))
	}

	// 2. Embedder returning wrong-dimension vector logs warning, increments embedding fallback metric,
	//    and omits the mismatched vector instead of attaching it.
	var logBuf lockedBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	st2 := &fakeStore{healthy: true}
	emb2 := &fakeEmbedder{enabled: true, batchVecs: []string{"[0.1,0.2,0.3]"}}
	router2 := server.NewRouter(cfg, st2, emb2, logger)

	noEmbBody := `{"documents":[{"id":"doc-fallback","tenant_id":"t1","data_scope":"docs","title":"Fallback","content":"Body"}]}`
	req2 := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(noEmbBody))
	req2.Header.Set("Authorization", "Bearer test-secret-key")
	w2 := httptest.NewRecorder()
	router2.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 with embedding fallback, got %d: %s", w2.Code, w2.Body.String())
	}
	if len(st2.upserted) != 1 || st2.upserted[0].VectorLiteral != nil {
		t.Fatalf("expected mismatched embedder vector not to be attached, got %+v", st2.upserted)
	}
	if !strings.Contains(logBuf.String(), "upsert_batch_embedding_dim_mismatch") {
		t.Fatalf("expected warning log for embedder dim mismatch, got %q", logBuf.String())
	}
	wMetrics := httptest.NewRecorder()
	router2.ServeHTTP(wMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(wMetrics.Body.String(), "search_gateway_embedding_fallbacks_total 1") {
		t.Fatalf("expected search_gateway_embedding_fallbacks_total 1, got:\n%s", wMetrics.Body.String())
	}

	// 3. Store-level ErrEmbeddingDimensionMismatch maps to HTTP 400 embedding_dimension_mismatch.
	st3 := &fakeStore{healthy: true, upsertErr: store.ErrEmbeddingDimensionMismatch}
	router3 := server.NewRouter(cfg, st3, &fakeEmbedder{}, discardLogger())
	req3 := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(noEmbBody))
	req3.Header.Set("Authorization", "Bearer test-secret-key")
	w3 := httptest.NewRecorder()
	router3.ServeHTTP(w3, req3)
	if w3.Code != http.StatusBadRequest || !strings.Contains(w3.Body.String(), `"embedding_dimension_mismatch"`) {
		t.Fatalf("expected 400 embedding_dimension_mismatch from store error, got %d: %s", w3.Code, w3.Body.String())
	}
}

func TestUpsertDocumentsChunkLimitReturns413(t *testing.T) {
	st := &fakeStore{healthy: true, upsertErr: ingest.ErrPayloadLimitExceeded}
	router := server.NewRouter(testConfig(), st, &fakeEmbedder{}, discardLogger())

	body := `{"documents":[{"id":"doc-too-many-chunks","tenant_id":"t1","data_scope":"docs","title":"Huge","content":"Body"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/documents", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-secret-key")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for chunk limit exceeded, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"payload_too_large"`) {
		t.Fatalf("expected payload_too_large error body, got %s", w.Body.String())
	}
}

func TestUploadDocumentEdgeCasesAndEmbedderFallbacks(t *testing.T) {
	st := &fakeStore{healthy: true}
	cfg := testConfig()
	cfg.Vector.EmbeddingDims = 64
	router := server.NewRouter(cfg, st, nil, discardLogger())

	// 1. Empty and malformed form allowed_data_scopes -> 400 invalid_data_scopes.
	for _, rawScopes := range []string{"", "   ", "[]", "[not-json"} {
		req := buildMultipartUploadRequest(t, "/v1/documents/upload", "ok.txt", []byte("body"), map[string]string{
			"tenant_id":           "tenant-a",
			"data_scope":          "docs",
			"allowed_data_scopes": rawScopes,
		})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_data_scopes"`) {
			t.Fatalf("allowed_data_scopes=%q: expected 400 invalid_data_scopes, got %d %s", rawScopes, w.Code, w.Body.String())
		}
	}

	// 2. Disjoint query data_scopes and form allowed_data_scopes -> 403 data_scope_forbidden.
	reqDisjoint := buildMultipartUploadRequest(t, "/v1/documents/upload?data_scopes=docs", "ok.txt", []byte("body"), map[string]string{
		"tenant_id":           "tenant-a",
		"data_scope":          "docs",
		"allowed_data_scopes": "wiki",
	})
	wDisjoint := httptest.NewRecorder()
	router.ServeHTTP(wDisjoint, reqDisjoint)
	if wDisjoint.Code != http.StatusForbidden || !strings.Contains(wDisjoint.Body.String(), `"data_scope_forbidden"`) {
		t.Fatalf("expected 403 data_scope_forbidden for disjoint scopes, got %d %s", wDisjoint.Code, wDisjoint.Body.String())
	}

	// 3. Multiple file parts -> 400 multiple_files_not_supported.
	{
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("tenant_id", "tenant-a")
		_ = mw.WriteField("data_scope", "docs")
		fw1, err := mw.CreateFormFile("file", "a.txt")
		if err != nil {
			t.Fatalf("create first file part: %v", err)
		}
		_, _ = fw1.Write([]byte("first"))
		fw2, err := mw.CreateFormFile("file", "b.txt")
		if err != nil {
			t.Fatalf("create second file part: %v", err)
		}
		_, _ = fw2.Write([]byte("second"))
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "/v1/documents/upload", &buf)
		req.Header.Set("Authorization", "Bearer test-secret-key")
		req.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"multiple_files_not_supported"`) {
			t.Fatalf("expected 400 multiple_files_not_supported, got %d %s", w.Code, w.Body.String())
		}
	}

	// 4. Too many form parts (> 32) -> 400 too_many_form_parts.
	{
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for i := 0; i < 34; i++ {
			_ = mw.WriteField(fmt.Sprintf("extra_%d", i), "v")
		}
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "/v1/documents/upload", &buf)
		req.Header.Set("Authorization", "Bearer test-secret-key")
		req.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"too_many_form_parts"`) {
			t.Fatalf("expected 400 too_many_form_parts, got %d %s", w.Code, w.Body.String())
		}
	}

	// 5. Upload embedder dimension mismatch logs warning, increments fallback metric, and stores chunk with nil vector.
	{
		var logBuf lockedBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		stDim := &fakeStore{healthy: true}
		embDim := &fakeEmbedder{enabled: true, vec: "[0.1,0.2,0.3]"}
		rDim := server.NewRouter(cfg, stDim, embDim, logger)

		req := buildMultipartUploadRequest(t, "/v1/documents/upload", "dim.txt", []byte("chunk body"), map[string]string{
			"id":         "doc-upload-dim",
			"tenant_id":  "tenant-a",
			"data_scope": "docs",
		})
		w := httptest.NewRecorder()
		rDim.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 on upload embedder dim mismatch fallback, got %d %s", w.Code, w.Body.String())
		}
		stored := stDim.uploadedDocs["doc-upload-dim"]
		if len(stored.chunks) != 1 || stored.chunks[0].VectorLiteral != nil {
			t.Fatalf("expected mismatched chunk vector omitted, got %+v", stored.chunks)
		}
		if !strings.Contains(logBuf.String(), "upload_chunk_embedding_dim_mismatch") {
			t.Fatalf("expected upload_chunk_embedding_dim_mismatch warning log, got %q", logBuf.String())
		}
		wM := httptest.NewRecorder()
		rDim.ServeHTTP(wM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if !strings.Contains(wM.Body.String(), "search_gateway_embedding_fallbacks_total 1") {
			t.Fatalf("expected embedding fallback metric 1, got:\n%s", wM.Body.String())
		}
	}

	// 6. Upload embedder batch error falls back gracefully to FTS-only chunks.
	{
		var logBuf lockedBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		stErr := &fakeStore{healthy: true}
		embErr := &fakeEmbedder{enabled: true, err: errors.New("embedding 503")}
		rErr := server.NewRouter(cfg, stErr, embErr, logger)

		req := buildMultipartUploadRequest(t, "/v1/documents/upload", "err.txt", []byte("chunk body"), map[string]string{
			"id":         "doc-upload-err",
			"tenant_id":  "tenant-a",
			"data_scope": "docs",
		})
		w := httptest.NewRecorder()
		rErr.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 on upload embedder batch failure fallback, got %d %s", w.Code, w.Body.String())
		}
		stored := stErr.uploadedDocs["doc-upload-err"]
		if len(stored.chunks) != 1 || stored.chunks[0].VectorLiteral != nil {
			t.Fatalf("expected nil chunk vector after batch error fallback, got %+v", stored.chunks)
		}
		if !strings.Contains(logBuf.String(), "upload_chunk_embedding_skipped") {
			t.Fatalf("expected upload_chunk_embedding_skipped warning log, got %q", logBuf.String())
		}
	}

	// 7. Upload embedder vector count mismatch logs warning and falls back cleanly.
	{
		var logBuf lockedBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		stCount := &fakeStore{healthy: true}
		embCount := &fakeEmbedder{enabled: true, batchVecs: []string{}, forceBatchVecs: true}
		rCount := server.NewRouter(cfg, stCount, embCount, logger)

		req := buildMultipartUploadRequest(t, "/v1/documents/upload", "count.txt", []byte("chunk body"), map[string]string{
			"id":         "doc-upload-count",
			"tenant_id":  "tenant-a",
			"data_scope": "docs",
		})
		w := httptest.NewRecorder()
		rCount.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 on upload embedder count mismatch fallback, got %d %s", w.Code, w.Body.String())
		}
		if !strings.Contains(logBuf.String(), "upload_chunk_embedding_count_mismatch") {
			t.Fatalf("expected upload_chunk_embedding_count_mismatch warning log, got %q", logBuf.String())
		}
	}
}

func TestListDocumentChunks(t *testing.T) {
	cfg := testConfig()
	st := &fakeStore{
		healthy: true,
		chunksByDoc: map[string][]store.DocumentChunkView{
			"tenant-a/doc-1": {
				{ID: "doc-1#0", ChunkIndex: 0, HeadingPath: "Intro", Content: "First chunk", CharCount: 11, HasEmbedding: true},
				{ID: "doc-1#1", ChunkIndex: 1, HeadingPath: "Details", Content: "Second chunk", CharCount: 12, HasEmbedding: false},
				{ID: "doc-1#2", ChunkIndex: 2, HeadingPath: "Summary", Content: "Third chunk", CharCount: 11, HasEmbedding: true},
			},
		},
	}
	r := server.NewRouter(cfg, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. Valid paginated query.
	req := httptest.NewRequest(http.MethodGet, "/v1/documents/doc-1/chunks?tenant_id=tenant-a&data_scopes=docs&limit=2&offset=0", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid chunks query, got %d %s", w.Code, w.Body.String())
	}
	var page store.DocumentChunksPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatalf("unmarshal chunks page: %v", err)
	}
	if page.DocumentID != "doc-1" || page.Total != 3 || page.EmbeddedCount != 2 || len(page.Chunks) != 2 {
		t.Fatalf("unexpected chunks page: %+v", page)
	}
	if page.Chunks[0].ChunkIndex != 0 || !page.Chunks[0].HasEmbedding || page.Chunks[1].HasEmbedding {
		t.Fatalf("unexpected chunk items: %+v", page.Chunks)
	}

	// 2. Missing or unauthorized document returns 404.
	reqMissing := httptest.NewRequest(http.MethodGet, "/v1/documents/doc-missing/chunks?tenant_id=tenant-a&data_scopes=docs", nil)
	reqMissing.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
	wMissing := httptest.NewRecorder()
	r.ServeHTTP(wMissing, reqMissing)
	if wMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing doc chunks, got %d", wMissing.Code)
	}

	// 3. Invalid pagination bounds return 400.
	for _, badQuery := range []string{"limit=0", "limit=101", "offset=-1", "limit=abc"} {
		reqBad := httptest.NewRequest(http.MethodGet, "/v1/documents/doc-1/chunks?tenant_id=tenant-a&"+badQuery, nil)
		reqBad.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
		wBad := httptest.NewRecorder()
		r.ServeHTTP(wBad, reqBad)
		if wBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", badQuery, wBad.Code)
		}
	}
}

func TestUploadDocumentChunkingOverrides(t *testing.T) {
	cp := newFakeCPStore()
	cfg := testConfig()
	rc := server.NewRouterController(cfg, cp, nil, nil, nil)
	r := rc.Engine

	buildUpload := func(extraFields map[string]string, content string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("tenant_id", "tenant-a")
		_ = mw.WriteField("data_scope", "docs")
		_ = mw.WriteField("allowed_data_scopes", "docs")
		for k, v := range extraFields {
			_ = mw.WriteField(k, v)
		}
		fw, _ := mw.CreateFormFile("file", "guide.md")
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/v1/documents/upload", &buf)
		req.Header.Set("Authorization", "Bearer "+cfg.SearchAPIKey)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	longDoc := strings.Repeat("Aginix hybrid search paragraph. ", 30)

	// 1. Valid explicit override splits into smaller chunks.
	wOK := buildUpload(map[string]string{"chunk_max_chars": "200", "chunk_overlap_chars": "40"}, longDoc)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid chunk overrides, got %d %s", wOK.Code, wOK.Body.String())
	}

	// 1b. Setting chunk_max_chars <= default overlap (150) without explicit overlap must clamp default overlap instead of 400.
	wSmall := buildUpload(map[string]string{"chunk_max_chars": "120"}, longDoc)
	if wSmall.Code != http.StatusOK {
		t.Fatalf("expected 200 when chunk_max_chars=120 without explicit overlap, got %d %s", wSmall.Code, wSmall.Body.String())
	}

	// 2. Out-of-bounds or overlap >= max_chars returns 400.
	for _, bad := range []map[string]string{
		{"chunk_max_chars": "50"},
		{"chunk_max_chars": "5000"},
		{"chunk_overlap_chars": "-1"},
		{"chunk_max_chars": "200", "chunk_overlap_chars": "200"},
	} {
		wBad := buildUpload(bad, longDoc)
		if wBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad chunk override %v, got %d %s", bad, wBad.Code, wBad.Body.String())
		}
	}
}
