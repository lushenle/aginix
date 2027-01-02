package embedding_test

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/embedding"
	"aginix/search-gateway/internal/store"
)

type fakeDurableJobStore struct {
	mu                   sync.Mutex
	jobs                 map[string]*store.EmbeddingJobRecord
	chunks               []store.EmbeddingChunkItem
	embedded             map[string]string
	embedCounts          map[string]int
	parentVec            map[string]string
	claimHistory         []string
	renewCount           int
	renewErr             error
	completeErrRemaining int
	completeErr          error
}

func newFakeDurableJobStore() *fakeDurableJobStore {
	return &fakeDurableJobStore{
		jobs:        make(map[string]*store.EmbeddingJobRecord),
		embedded:    make(map[string]string),
		embedCounts: make(map[string]int),
		parentVec:   make(map[string]string),
	}
}

func (s *fakeDurableJobStore) seedChunks(tenantID, docID string, count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < count; i++ {
		s.chunks = append(s.chunks, store.EmbeddingChunkItem{
			ChunkID:     fmt.Sprintf("%s#%03d", docID, i),
			DocumentID:  docID,
			ChunkIndex:  i,
			HeadingPath: fmt.Sprintf("Section %d", i),
			Title:       "Doc " + docID,
			Content:     fmt.Sprintf("chunk body %s-%d", docID, i),
		})
	}
	sort.Slice(s.chunks, func(i, j int) bool { return s.chunks[i].ChunkID < s.chunks[j].ChunkID })
}

func (s *fakeDurableJobStore) seedJob(job store.EmbeddingJobRecord) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if job.JobID == "" {
		job.JobID = fmt.Sprintf("emb-%d", len(s.jobs)+1)
	}
	if job.MaxAttempts <= 0 {
		job.MaxAttempts = 5
	}
	now := time.Now().UTC()
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	if job.UpdatedAt.IsZero() {
		job.UpdatedAt = now
	}
	if job.NextRunAt.IsZero() {
		job.NextRunAt = now
	}
	cp := job
	s.jobs[job.JobID] = &cp
	return job.JobID
}

// Unused ControlPlaneStore methods for job scheduler tests.
func (s *fakeDurableJobStore) GetControlPlaneSnapshot(context.Context, int64) (*store.ControlPlaneSnapshot, bool, error) {
	return nil, false, nil
}
func (s *fakeDurableJobStore) ListTenants(context.Context) ([]store.TenantRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) UpsertTenant(context.Context, store.TenantRecord, *int64, store.ControlPlaneActor) (store.TenantRecord, int64, error) {
	return store.TenantRecord{}, 0, nil
}
func (s *fakeDurableJobStore) ListOrgMappings(context.Context) ([]store.OrgTenantMapping, int64, error) {
	return nil, 0, nil
}
func (s *fakeDurableJobStore) ReplaceOrgMappings(context.Context, []store.OrgTenantMapping, *int64, store.ControlPlaneActor) ([]store.OrgTenantMapping, int64, error) {
	return nil, 0, nil
}
func (s *fakeDurableJobStore) GetTenantPolicy(context.Context, string) (*store.TenantPolicyRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) UpsertTenantPolicy(context.Context, store.TenantPolicyRecord, *int64, store.ControlPlaneActor) (store.TenantPolicyRecord, int64, error) {
	return store.TenantPolicyRecord{}, 0, nil
}
func (s *fakeDurableJobStore) ListPromptProfiles(context.Context) ([]store.PromptProfileRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) UpsertPromptProfile(context.Context, store.PromptProfileRecord, *int64, store.ControlPlaneActor) (store.PromptProfileRecord, int64, error) {
	return store.PromptProfileRecord{}, 0, nil
}
func (s *fakeDurableJobStore) DeletePromptProfile(context.Context, string, store.ControlPlaneActor) (int64, error) {
	return 0, nil
}
func (s *fakeDurableJobStore) ListModelPricing(context.Context) ([]store.ModelPricingRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) UpsertModelPricing(context.Context, store.ModelPricingRecord, store.ControlPlaneActor) (store.ModelPricingRecord, int64, error) {
	return store.ModelPricingRecord{}, 0, nil
}
func (s *fakeDurableJobStore) GetObservabilitySettings(context.Context) (store.RuntimeObservabilitySettings, error) {
	return store.RuntimeObservabilitySettings{TraceSampleRatio: 1.0, SlowQueryThresholdMs: 1000, Revision: 1}, nil
}
func (s *fakeDurableJobStore) UpsertObservabilitySettings(context.Context, store.RuntimeObservabilitySettings, *int64, store.ControlPlaneActor) (store.RuntimeObservabilitySettings, int64, error) {
	return store.RuntimeObservabilitySettings{}, 0, nil
}
func (s *fakeDurableJobStore) ListDynamicModelProviders(context.Context, bool) ([]store.DynamicModelProviderRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) UpsertDynamicModelProvider(context.Context, store.DynamicModelProviderRecord, *int64, store.ControlPlaneActor) (store.DynamicModelProviderRecord, int64, error) {
	return store.DynamicModelProviderRecord{}, 0, nil
}
func (s *fakeDurableJobStore) DeleteDynamicModelProvider(context.Context, string, store.ControlPlaneActor) (int64, error) {
	return 0, nil
}
func (s *fakeDurableJobStore) ListDynamicOidcProviders(context.Context, bool) ([]store.DynamicOidcProviderRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) UpsertDynamicOidcProvider(context.Context, store.DynamicOidcProviderRecord, *int64, store.ControlPlaneActor) (store.DynamicOidcProviderRecord, int64, error) {
	return store.DynamicOidcProviderRecord{}, 0, nil
}
func (s *fakeDurableJobStore) DeleteDynamicOidcProvider(context.Context, string, store.ControlPlaneActor) (int64, error) {
	return 0, nil
}
func (s *fakeDurableJobStore) ListAPIKeys(context.Context, string) ([]store.TenantAPIKeyRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) GetAPIKey(context.Context, string) (*store.TenantAPIKeyRecord, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) CreateAPIKey(context.Context, store.TenantAPIKeyRecord, store.ControlPlaneActor) (store.TenantAPIKeyRecord, int64, error) {
	return store.TenantAPIKeyRecord{}, 0, nil
}
func (s *fakeDurableJobStore) RotateAPIKey(context.Context, string, string, store.TenantAPIKeyRecord, *int64, store.ControlPlaneActor) (store.TenantAPIKeyRecord, store.TenantAPIKeyRecord, int64, error) {
	return store.TenantAPIKeyRecord{}, store.TenantAPIKeyRecord{}, 0, nil
}
func (s *fakeDurableJobStore) RevokeAPIKey(context.Context, string, string, *int64, store.ControlPlaneActor) (store.TenantAPIKeyRecord, int64, error) {
	return store.TenantAPIKeyRecord{}, 0, nil
}
func (s *fakeDurableJobStore) GetRevision(context.Context, int64) (*store.ControlPlaneRevision, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) ListRevisions(context.Context, string, string, int) ([]store.ControlPlaneRevision, error) {
	return nil, nil
}
func (s *fakeDurableJobStore) RollbackRevision(context.Context, int64, store.ControlPlaneActor) (store.ControlPlaneRevision, error) {
	return store.ControlPlaneRevision{}, nil
}
func (s *fakeDurableJobStore) RecoverInterruptedEmbeddingJobs(context.Context) (int64, error) {
	return 0, nil
}

func (s *fakeDurableJobStore) CreateEmbeddingJob(_ context.Context, job store.EmbeddingJobRecord) (store.EmbeddingJobRecord, error) {
	id := s.seedJob(job)
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.jobs[id], nil
}

func (s *fakeDurableJobStore) GetEmbeddingJob(_ context.Context, jobID string) (*store.EmbeddingJobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return nil, nil
	}
	cp := *j
	return &cp, nil
}

func (s *fakeDurableJobStore) ListEmbeddingJobs(_ context.Context, tenantID string, _ int) ([]store.EmbeddingJobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.EmbeddingJobRecord, 0, len(s.jobs))
	for _, j := range s.jobs {
		if tenantID == "" || j.TenantID == tenantID {
			out = append(out, *j)
		}
	}
	return out, nil
}

func (s *fakeDurableJobStore) CancelEmbeddingJob(_ context.Context, jobID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return nil
	}
	if j.Status != "queued" && j.Status != "running" {
		return nil
	}
	now := time.Now().UTC()
	j.Status = "cancelled"
	j.LeaseOwner = nil
	j.LeaseExpiresAt = nil
	j.UpdatedAt = now
	j.FinishedAt = &now
	return nil
}

func (s *fakeDurableJobStore) ClaimNextEmbeddingJob(_ context.Context, workerID string, leaseTTL time.Duration) (*store.EmbeddingJobRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for _, j := range s.jobs {
		if j.Status == "running" && (j.LeaseExpiresAt == nil || j.LeaseExpiresAt.Before(now)) && j.Attempt >= j.MaxAttempts {
			j.Status = "failed"
			j.LeaseOwner = nil
			j.LeaseExpiresAt = nil
			if j.LastErrorCode == nil || *j.LastErrorCode == "" {
				code := "lease_expired_max_attempts"
				j.LastErrorCode = &code
			}
			finished := now
			j.FinishedAt = &finished
			j.UpdatedAt = now
		}
	}
	var candidates []*store.EmbeddingJobRecord
	for _, j := range s.jobs {
		if j.Attempt >= j.MaxAttempts {
			continue
		}
		eligibleQueued := j.Status == "queued" && !j.NextRunAt.After(now)
		eligibleExpired := j.Status == "running" && (j.LeaseExpiresAt == nil || j.LeaseExpiresAt.Before(now))
		if eligibleQueued || eligibleExpired {
			candidates = append(candidates, j)
		}
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].CreatedAt.Equal(candidates[j].CreatedAt) {
			return candidates[i].CreatedAt.Before(candidates[j].CreatedAt)
		}
		return candidates[i].JobID < candidates[j].JobID
	})
	chosen := candidates[0]
	chosen.Status = "running"
	owner := workerID
	exp := now.Add(leaseTTL)
	chosen.LeaseOwner = &owner
	chosen.LeaseExpiresAt = &exp
	chosen.Attempt++
	chosen.UpdatedAt = now
	s.claimHistory = append(s.claimHistory, workerID+":"+chosen.JobID)
	cp := *chosen
	return &cp, nil
}

func (s *fakeDurableJobStore) hasActiveLeaseLocked(j *store.EmbeddingJobRecord, workerID string, attempt int, now time.Time) bool {
	return j != nil &&
		j.Status == "running" &&
		j.LeaseOwner != nil &&
		*j.LeaseOwner == workerID &&
		j.Attempt == attempt &&
		j.LeaseExpiresAt != nil &&
		j.LeaseExpiresAt.After(now)
}

func (s *fakeDurableJobStore) RenewEmbeddingJobLease(_ context.Context, jobID, workerID string, attempt int, leaseTTL time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.renewErr != nil {
		return false, s.renewErr
	}
	now := time.Now().UTC()
	j, ok := s.jobs[jobID]
	if !ok || !s.hasActiveLeaseLocked(j, workerID, attempt, now) {
		return false, nil
	}
	exp := now.Add(leaseTTL)
	j.LeaseExpiresAt = &exp
	j.UpdatedAt = now
	s.renewCount++
	return true, nil
}

func (s *fakeDurableJobStore) CountChunksForEmbedding(_ context.Context, _, _, mode string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, ch := range s.chunks {
		if mode == "reindex_all" {
			count++
		} else if _, done := s.embedded[ch.ChunkID]; !done {
			count++
		}
	}
	return count, nil
}

func (s *fakeDurableJobStore) ListChunksForEmbeddingBatch(_ context.Context, _, _, mode, cursorChunkID string, batchSize int) ([]store.EmbeddingChunkItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.EmbeddingChunkItem, 0, batchSize)
	for _, ch := range s.chunks {
		if ch.ChunkID <= cursorChunkID {
			continue
		}
		if mode != "reindex_all" {
			if _, done := s.embedded[ch.ChunkID]; done {
				continue
			}
		}
		out = append(out, ch)
		if len(out) >= batchSize {
			break
		}
	}
	return out, nil
}

func (s *fakeDurableJobStore) CommitEmbeddingBatchAndAdvance(
	_ context.Context,
	jobID, workerID string,
	attempt int,
	updates []store.ChunkEmbeddingUpdate,
	processedDelta, failedDelta int,
	nextCursor string,
	lastErrCode *string,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	j, ok := s.jobs[jobID]
	if !ok || !s.hasActiveLeaseLocked(j, workerID, attempt, now) {
		return store.ErrJobLeaseLost
	}
	for _, u := range updates {
		if u.ChunkIndex == 0 {
			s.parentVec[u.DocumentID] = u.VectorLiteral
		}
	}
	for _, u := range updates {
		s.embedded[u.ChunkID] = u.VectorLiteral
		s.embedCounts[u.ChunkID]++
	}
	j.ProcessedDocs += processedDelta
	j.FailedDocs += failedDelta
	if j.ProcessedDocs+j.FailedDocs > j.TotalDocs {
		j.TotalDocs = j.ProcessedDocs + j.FailedDocs
	}
	j.CursorChunkID = nextCursor
	if lastErrCode != nil {
		j.LastErrorCode = lastErrCode
	}
	j.UpdatedAt = now
	return nil
}

func (s *fakeDurableJobStore) CompleteEmbeddingJob(_ context.Context, jobID, workerID string, attempt int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.completeErrRemaining > 0 {
		s.completeErrRemaining--
		return false, s.completeErr
	}
	now := time.Now().UTC()
	j, ok := s.jobs[jobID]
	if !ok || !s.hasActiveLeaseLocked(j, workerID, attempt, now) {
		return false, nil
	}
	if j.FailedDocs > 0 && j.ProcessedDocs == 0 {
		j.Status = "failed"
	} else {
		j.Status = "completed"
	}
	j.LeaseOwner = nil
	j.LeaseExpiresAt = nil
	j.UpdatedAt = now
	j.FinishedAt = &now
	return true, nil
}

func (s *fakeDurableJobStore) RescheduleOrFailEmbeddingJob(_ context.Context, jobID, workerID string, attempt int, lastErrCode string, backoff time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	j, ok := s.jobs[jobID]
	if !ok || !s.hasActiveLeaseLocked(j, workerID, attempt, now) {
		return false, nil
	}
	code := lastErrCode
	j.LastErrorCode = &code
	j.LeaseOwner = nil
	j.LeaseExpiresAt = nil
	j.UpdatedAt = now
	if j.Attempt >= j.MaxAttempts {
		j.Status = "failed"
		j.FinishedAt = &now
	} else {
		j.Status = "queued"
		j.NextRunAt = now.Add(backoff)
	}
	return true, nil
}

type testEmbedder struct {
	vec     string
	err     error
	delay   time.Duration
	calls   atomic.Int64
	onBatch func(ctx context.Context, texts []string) ([]string, error)
}

func (e *testEmbedder) Enabled() bool { return true }
func (e *testEmbedder) Embed(context.Context, string) (string, error) {
	return e.vec, e.err
}
func (e *testEmbedder) EmbedBatch(ctx context.Context, texts []string) ([]string, error) {
	e.calls.Add(1)
	if e.onBatch != nil {
		return e.onBatch(ctx, texts)
	}
	if e.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(e.delay):
		}
	}
	if e.err != nil {
		return nil, e.err
	}
	out := make([]string, len(texts))
	for i := range texts {
		out[i] = e.vec
	}
	return out, nil
}

func testEmbCfg() config.EmbeddingConfig {
	return config.EmbeddingConfig{
		Endpoint: "https://api.example.com/v1/embeddings",
		APIKey:   "secret",
		Model:    "text-embedding-3-small",
		Timeout:  5 * time.Second,
	}
}

func waitForJobStatus(t *testing.T, st *fakeDurableJobStore, jobID, want string, timeout time.Duration) store.EmbeddingJobRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		j, err := st.GetEmbeddingJob(context.Background(), jobID)
		if err != nil {
			t.Fatalf("GetEmbeddingJob(%s): %v", jobID, err)
		}
		if j != nil && j.Status == want {
			return *j
		}
		time.Sleep(10 * time.Millisecond)
	}
	j, _ := st.GetEmbeddingJob(context.Background(), jobID)
	t.Fatalf("timed out waiting for job %s status %q, got %+v", jobID, want, j)
	return store.EmbeddingJobRecord{}
}

func TestDurableJobSchedulerConcurrentWorkersNeverDoubleProcess(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-1", 4)
	st.seedChunks("tenant-a", "doc-2", 4)

	job1 := st.seedJob(store.EmbeddingJobRecord{
		JobID:       "job-1",
		TenantID:    "tenant-a",
		Mode:        "missing_only",
		TargetModel: "text-embedding-3-small",
		Status:      "queued",
		TotalDocs:   8,
		MaxAttempts: 5,
	})
	job2 := st.seedJob(store.EmbeddingJobRecord{
		JobID:       "job-2",
		TenantID:    "tenant-a",
		Mode:        "reindex_all",
		TargetModel: "text-embedding-3-small",
		Status:      "queued",
		TotalDocs:   8,
		MaxAttempts: 5,
	})

	emb := &testEmbedder{vec: "[0.1,0.2,0.3,0.4]", delay: 15 * time.Millisecond}
	opts1 := embedding.JobManagerOptions{
		WorkerID:       "pod-1",
		PollInterval:   15 * time.Millisecond,
		LeaseTTL:       500 * time.Millisecond,
		RenewInterval:  50 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		ExpectedDims:   4,
	}
	opts2 := opts1
	opts2.WorkerID = "pod-2"

	m1 := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, opts1)
	m2 := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, opts2)
	defer m1.Close()
	defer m2.Close()

	r1 := waitForJobStatus(t, st, job1, "completed", 3*time.Second)
	r2 := waitForJobStatus(t, st, job2, "completed", 3*time.Second)
	if r1.Attempt != 1 || r2.Attempt != 1 {
		t.Fatalf("expected each job claimed exactly once across two concurrent workers, got attempts %d and %d", r1.Attempt, r2.Attempt)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.claimHistory) != 2 {
		t.Fatalf("expected exactly 2 claims total, got %v", st.claimHistory)
	}
	if st.parentVec["doc-1"] != "[0.1,0.2,0.3,0.4]" || st.parentVec["doc-2"] != "[0.1,0.2,0.3,0.4]" {
		t.Fatalf("expected chunk 0 backfill to update parent document embeddings too, got %+v", st.parentVec)
	}
}

func TestDurableJobSchedulerReclaimsExpiredLeaseAcrossWorkers(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-stale", 4)
	// Simulate dead pod having already processed chunk 0 and 1 before crashing with expired lease.
	st.embedded["doc-stale#000"] = "[0.1,0.2,0.3,0.4]"
	st.embedCounts["doc-stale#000"] = 1
	st.embedded["doc-stale#001"] = "[0.1,0.2,0.3,0.4]"
	st.embedCounts["doc-stale#001"] = 1
	deadOwner := "dead-pod-1"
	expired := time.Now().UTC().Add(-2 * time.Minute)
	jobID := st.seedJob(store.EmbeddingJobRecord{
		JobID:          "job-stale",
		TenantID:       "tenant-a",
		Mode:           "missing_only",
		TargetModel:    "text-embedding-3-small",
		Status:         "running",
		TotalDocs:      4,
		ProcessedDocs:  2,
		LeaseOwner:     &deadOwner,
		LeaseExpiresAt: &expired,
		Attempt:        1,
		MaxAttempts:    5,
		CursorChunkID:  "doc-stale#001",
	})

	emb := &testEmbedder{vec: "[0.5,0.6,0.7,0.8]"}
	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "alive-pod-2",
		PollInterval:   15 * time.Millisecond,
		LeaseTTL:       200 * time.Millisecond,
		RenewInterval:  50 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	done := waitForJobStatus(t, st, jobID, "completed", 3*time.Second)
	if done.Attempt != 2 || done.ProcessedDocs != 4 {
		t.Fatalf("expected reclaimed job attempt=2 processed=4, got %+v", done)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	// Already-processed chunks before cursor_chunk_id must NOT be rewritten.
	if st.embedCounts["doc-stale#000"] != 1 || st.embedCounts["doc-stale#001"] != 1 {
		t.Fatalf("already-completed chunks must not be reprocessed: %+v", st.embedCounts)
	}
	if st.embedCounts["doc-stale#002"] != 1 || st.embedCounts["doc-stale#003"] != 1 {
		t.Fatalf("remaining chunks must be embedded exactly once: %+v", st.embedCounts)
	}
}

func TestDurableJobSchedulerCancelsRunningJobAndStopsProcessing(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-cancel", 8)

	firstBatchStarted := make(chan struct{})
	var once sync.Once
	emb := &testEmbedder{
		vec: "[0.1,0.2,0.3,0.4]",
		onBatch: func(ctx context.Context, texts []string) ([]string, error) {
			once.Do(func() { close(firstBatchStarted) })
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				out := make([]string, len(texts))
				for i := range out {
					out[i] = "[0.1,0.2,0.3,0.4]"
				}
				return out, nil
			}
		},
	}

	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "pod-cancel",
		PollInterval:   15 * time.Millisecond,
		LeaseTTL:       500 * time.Millisecond,
		RenewInterval:  50 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	job, err := mgr.StartJob(context.Background(), "tenant-a", "", "missing_only", "actor-fp")
	if err != nil {
		t.Fatalf("StartJob failed: %v", err)
	}
	select {
	case <-firstBatchStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for job batch to start")
	}

	if err := mgr.CancelJob(context.Background(), job.JobID, "tenant-a"); err != nil {
		t.Fatalf("CancelJob failed: %v", err)
	}
	cancelled := waitForJobStatus(t, st, job.JobID, "cancelled", 2*time.Second)
	if cancelled.FinishedAt == nil {
		t.Fatalf("expected finished_at set on cancelled job")
	}
	// Wait briefly and verify no further batches are executed.
	callsAfterCancel := emb.calls.Load()
	time.Sleep(80 * time.Millisecond)
	if emb.calls.Load() != callsAfterCancel {
		t.Fatalf("expected worker to stop after cancel, calls grew from %d to %d", callsAfterCancel, emb.calls.Load())
	}
}

func TestDurableJobSchedulerExhaustsMaxAttemptsAndMarksFailed(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-fail", 2)
	jobID := st.seedJob(store.EmbeddingJobRecord{
		JobID:       "job-fail",
		TenantID:    "tenant-a",
		Mode:        "missing_only",
		TargetModel: "text-embedding-3-small",
		Status:      "queued",
		TotalDocs:   2,
		MaxAttempts: 3,
	})

	emb := &testEmbedder{err: errors.New("upstream 503")}
	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "pod-retry",
		PollInterval:   10 * time.Millisecond,
		LeaseTTL:       500 * time.Millisecond,
		RenewInterval:  50 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		BaseBackoff:    5 * time.Millisecond,
		MaxBackoff:     20 * time.Millisecond,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	failed := waitForJobStatus(t, st, jobID, "failed", 3*time.Second)
	if failed.Attempt != 3 {
		t.Fatalf("expected job to retry until attempt==max_attempts (3), got %d", failed.Attempt)
	}
	if failed.LastErrorCode == nil || *failed.LastErrorCode != "embedding_batch_failed" {
		t.Fatalf("expected last_error_code=embedding_batch_failed, got %v", failed.LastErrorCode)
	}
	if failed.FinishedAt == nil {
		t.Fatalf("expected finished_at set on permanently failed job")
	}
}

func TestDurableJobSchedulerMidBatchLeaseLossBlocksChunkWritesAtomically(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-fence", 4)

	var batchCalls atomic.Int32
	cancelCommitted := make(chan struct{})
	emb := &testEmbedder{
		vec: "[0.1,0.2,0.3,0.4]",
		onBatch: func(_ context.Context, texts []string) ([]string, error) {
			if batchCalls.Add(1) == 1 {
				// Simulate remote replica cancelling the job while this worker is mid-batch,
				// BEFORE CommitEmbeddingBatchAndAdvance runs.
				if err := st.CancelEmbeddingJob(context.Background(), "job-fence"); err != nil {
					return nil, err
				}
				close(cancelCommitted)
			}
			out := make([]string, len(texts))
			for i := range out {
				out[i] = "[0.1,0.2,0.3,0.4]"
			}
			return out, nil
		},
	}

	st.seedJob(store.EmbeddingJobRecord{
		JobID:       "job-fence",
		TenantID:    "tenant-a",
		Mode:        "missing_only",
		TargetModel: "text-embedding-3-small",
		Status:      "queued",
		TotalDocs:   4,
		MaxAttempts: 5,
	})

	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "pod-stale",
		PollInterval:   10 * time.Millisecond,
		LeaseTTL:       500 * time.Millisecond,
		RenewInterval:  200 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	select {
	case <-cancelCommitted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mid-batch remote cancel")
	}
	time.Sleep(60 * time.Millisecond)

	j, err := st.GetEmbeddingJob(context.Background(), "job-fence")
	if err != nil || j == nil {
		t.Fatalf("GetEmbeddingJob failed: %v", err)
	}
	if j.Status != "cancelled" || j.TotalDocs != 4 || j.ProcessedDocs != 0 {
		t.Fatalf("expected cancelled job with preserved total=4 and processed=0, got %+v", j)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.embedded) != 0 || len(st.parentVec) != 0 {
		t.Fatalf("mid-batch lease loss must write 0 chunks and 0 parent vectors, got chunks=%v parents=%v", st.embedded, st.parentVec)
	}
}

func TestDurableJobSchedulerExpiredLeaseAtMaxAttemptsTransitionsToFailed(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-expired-max", 2)
	deadOwner := "crashed-pod"
	expired := time.Now().UTC().Add(-1 * time.Minute)
	jobID := st.seedJob(store.EmbeddingJobRecord{
		JobID:          "job-expired-max",
		TenantID:       "tenant-a",
		Mode:           "missing_only",
		TargetModel:    "text-embedding-3-small",
		Status:         "running",
		TotalDocs:      2,
		LeaseOwner:     &deadOwner,
		LeaseExpiresAt: &expired,
		Attempt:        3,
		MaxAttempts:    3,
	})

	emb := &testEmbedder{vec: "[0.1,0.2,0.3,0.4]"}
	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "pod-reaper",
		PollInterval:   15 * time.Millisecond,
		LeaseTTL:       200 * time.Millisecond,
		RenewInterval:  50 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	failed := waitForJobStatus(t, st, jobID, "failed", 2*time.Second)
	if failed.Attempt != 3 {
		t.Fatalf("expired job at max_attempts must not be re-claimed or increment attempt, got attempt=%d", failed.Attempt)
	}
	if failed.LastErrorCode == nil || *failed.LastErrorCode != "lease_expired_max_attempts" {
		t.Fatalf("expected last_error_code=lease_expired_max_attempts, got %v", failed.LastErrorCode)
	}
	if failed.LeaseOwner != nil || failed.LeaseExpiresAt != nil || failed.FinishedAt == nil {
		t.Fatalf("expected lease cleared and finished_at set on failed job, got %+v", failed)
	}
	if emb.calls.Load() != 0 {
		t.Fatalf("expected 0 embedding calls for exhausted expired job, got %d", emb.calls.Load())
	}
}

func TestDurableJobSchedulerDimensionMismatchReschedulesAndFails(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-dim", 2)
	jobID := st.seedJob(store.EmbeddingJobRecord{
		JobID:       "job-dim-mismatch",
		TenantID:    "tenant-a",
		Mode:        "missing_only",
		TargetModel: "text-embedding-3-small",
		Status:      "queued",
		TotalDocs:   2,
		MaxAttempts: 2,
	})

	// Embedder returns 2-dim vectors while JobManager expects 4 dims.
	emb := &testEmbedder{vec: "[0.1,0.2]"}
	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "pod-dim",
		PollInterval:   10 * time.Millisecond,
		LeaseTTL:       300 * time.Millisecond,
		RenewInterval:  50 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		BaseBackoff:    5 * time.Millisecond,
		MaxBackoff:     10 * time.Millisecond,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	failed := waitForJobStatus(t, st, jobID, "failed", 2*time.Second)
	if failed.Attempt != 2 {
		t.Fatalf("expected 2 attempts before terminal failure, got %d", failed.Attempt)
	}
	if failed.LastErrorCode == nil || *failed.LastErrorCode != "embedding_dimension_mismatch" {
		t.Fatalf("expected last_error_code=embedding_dimension_mismatch, got %v", failed.LastErrorCode)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.embedded) != 0 {
		t.Fatalf("dimension mismatch must not persist any chunk vectors, got %v", st.embedded)
	}
}

func TestDurableJobSchedulerCancelsWorkerWhenRenewalFailsPastLeaseTTL(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-renew-fail", 2)
	st.renewErr = errors.New("temporary db partition")
	st.seedJob(store.EmbeddingJobRecord{
		JobID:       "job-renew-fail",
		TenantID:    "tenant-a",
		Mode:        "missing_only",
		TargetModel: "text-embedding-3-small",
		Status:      "queued",
		TotalDocs:   2,
		MaxAttempts: 5,
	})

	ctxCanceled := make(chan struct{})
	var once sync.Once
	emb := &testEmbedder{
		vec: "[0.1,0.2,0.3,0.4]",
		onBatch: func(ctx context.Context, _ []string) ([]string, error) {
			select {
			case <-ctx.Done():
				once.Do(func() { close(ctxCanceled) })
				return nil, ctx.Err()
			case <-time.After(3 * time.Second):
				return nil, errors.New("expected jobCtx cancellation after leaseTTL")
			}
		},
	}

	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "pod-partitioned",
		PollInterval:   10 * time.Millisecond,
		LeaseTTL:       80 * time.Millisecond,
		RenewInterval:  20 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	select {
	case <-ctxCanceled:
	case <-time.After(1 * time.Second):
		t.Fatal("expected jobCtx to cancel once transient renewal failures persisted past leaseTTL")
	}
}

func TestDurableJobSchedulerReschedulesOnCompleteTransientError(t *testing.T) {
	st := newFakeDurableJobStore()
	st.seedChunks("tenant-a", "doc-complete-err", 2)
	st.completeErr = errors.New("transient commit error")
	// Fail initial CompleteEmbeddingJob + 1 retry, then succeed on the rescheduled attempt.
	st.completeErrRemaining = 2
	jobID := st.seedJob(store.EmbeddingJobRecord{
		JobID:       "job-complete-err",
		TenantID:    "tenant-a",
		Mode:        "missing_only",
		TargetModel: "text-embedding-3-small",
		Status:      "queued",
		TotalDocs:   2,
		MaxAttempts: 3,
	})

	emb := &testEmbedder{vec: "[0.1,0.2,0.3,0.4]"}
	mgr := embedding.NewJobManagerWithOptions(testEmbCfg(), emb, st, nil, embedding.JobManagerOptions{
		WorkerID:       "pod-complete",
		PollInterval:   10 * time.Millisecond,
		LeaseTTL:       500 * time.Millisecond,
		RenewInterval:  50 * time.Millisecond,
		BatchSize:      2,
		BatchPaceDelay: -1,
		BaseBackoff:    5 * time.Millisecond,
		MaxBackoff:     15 * time.Millisecond,
		ExpectedDims:   4,
	})
	defer mgr.Close()

	done := waitForJobStatus(t, st, jobID, "completed", 2*time.Second)
	if done.Attempt != 2 {
		t.Fatalf("expected job to reschedule on CompleteEmbeddingJob error and complete on attempt 2, got %+v", done)
	}
}
