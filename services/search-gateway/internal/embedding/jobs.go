package embedding

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aginix/search-gateway/internal/config"
	"aginix/search-gateway/internal/store"
)

const (
	defaultEmbeddingJobBatchSize   = 16
	defaultEmbeddingPollInterval   = 2 * time.Second
	defaultEmbeddingLeaseTTL       = 30 * time.Second
	defaultEmbeddingBatchPaceDelay = 50 * time.Millisecond
	defaultEmbeddingBaseBackoff    = 2 * time.Second
	defaultEmbeddingMaxBackoff     = 300 * time.Second
	defaultEmbeddingMaxAttempts    = 5
	embeddingProbeTimeout          = 5 * time.Second
)

// JobManagerOptions customizes durable PostgreSQL job scheduling parameters.
// Zero values fall back to safe production defaults. Set BatchPaceDelay < 0 to disable pacing.
type JobManagerOptions struct {
	WorkerID       string
	PollInterval   time.Duration
	LeaseTTL       time.Duration
	RenewInterval  time.Duration
	BatchSize      int
	BatchPaceDelay time.Duration
	BaseBackoff    time.Duration
	MaxBackoff     time.Duration
	ExpectedDims   int
}

// StatusProjection exposes redacted embedding runtime status for admin dashboards.
type StatusProjection struct {
	Configured   bool   `json:"configured"`
	Enabled      bool   `json:"enabled"`
	Model        string `json:"model,omitempty"`
	TimeoutSecs  int    `json:"timeout_secs"`
	SecretSource string `json:"secret_source,omitempty"`
}

// ProbeResult captures the outcome of a bounded live embedding health check.
type ProbeResult struct {
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	Model      string `json:"model,omitempty"`
	OK         bool   `json:"ok"`
	Dims       int    `json:"dims,omitempty"`
	LatencyMs  int64  `json:"latency_ms"`
	ErrorCode  string `json:"error_code,omitempty"`
}

// JobManager orchestrates durable multi-replica asynchronous chunk vector backfill / re-index jobs
// backed by PostgreSQL FOR UPDATE SKIP LOCKED leases.
type JobManager struct {
	cfg      config.EmbeddingConfig
	embedder Provider
	store    store.ControlPlaneStore
	logger   *slog.Logger

	workerID       string
	pollInterval   time.Duration
	leaseTTL       time.Duration
	renewInterval  time.Duration
	batchSize      int
	batchPaceDelay time.Duration
	baseBackoff    time.Duration
	maxBackoff     time.Duration
	expectedDims   int

	wakeCh  chan struct{}
	baseCtx context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	mu         sync.Mutex
	jobCancels map[string]context.CancelFunc
}

// NewJobManager creates and starts a durable PostgreSQL-backed embedding job manager with default options.
func NewJobManager(cfg config.EmbeddingConfig, embedder Provider, st store.ControlPlaneStore, logger *slog.Logger) *JobManager {
	return NewJobManagerWithOptions(cfg, embedder, st, logger, JobManagerOptions{})
}

// NewJobManagerWithOptions creates and starts a durable PostgreSQL-backed embedding job manager.
func NewJobManagerWithOptions(
	cfg config.EmbeddingConfig,
	embedder Provider,
	st store.ControlPlaneStore,
	logger *slog.Logger,
	opts JobManagerOptions,
) *JobManager {
	workerID := strings.TrimSpace(opts.WorkerID)
	if workerID == "" {
		workerID = generateWorkerID()
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultEmbeddingPollInterval
	}
	leaseTTL := opts.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultEmbeddingLeaseTTL
	}
	renewInterval := opts.RenewInterval
	if renewInterval <= 0 {
		renewInterval = leaseTTL / 3
		if renewInterval < 10*time.Millisecond {
			renewInterval = 10 * time.Millisecond
		}
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 || batchSize > 64 {
		batchSize = defaultEmbeddingJobBatchSize
	}
	paceDelay := opts.BatchPaceDelay
	if paceDelay == 0 {
		paceDelay = defaultEmbeddingBatchPaceDelay
	} else if paceDelay < 0 {
		paceDelay = 0
	}
	baseBackoff := opts.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultEmbeddingBaseBackoff
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultEmbeddingMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := &JobManager{
		cfg:            cfg,
		embedder:       embedder,
		store:          st,
		logger:         logger,
		workerID:       workerID,
		pollInterval:   pollInterval,
		leaseTTL:       leaseTTL,
		renewInterval:  renewInterval,
		batchSize:      batchSize,
		batchPaceDelay: paceDelay,
		baseBackoff:    baseBackoff,
		maxBackoff:     maxBackoff,
		expectedDims:   opts.ExpectedDims,
		wakeCh:         make(chan struct{}, 1),
		baseCtx:        ctx,
		cancel:         cancel,
		jobCancels:     make(map[string]context.CancelFunc),
	}
	if st != nil {
		m.wg.Add(1)
		go m.runWorker()
	}
	return m
}

func generateWorkerID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "gateway"
	}
	if len(host) > 32 {
		host = host[:32]
	}
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	return "worker-" + host + "-" + hex.EncodeToString(raw[:])
}

// Close stops the background worker cleanly during graceful shutdown.
func (m *JobManager) Close() {
	if m == nil {
		return
	}
	m.cancel()
	m.wg.Wait()
}

// Status returns redacted embedding provider status.
func (m *JobManager) Status() StatusProjection {
	enabled := m != nil && m.embedder != nil && m.embedder.Enabled()
	configured := m != nil && (m.cfg.Enabled() || m.cfg.Endpoint != "" || m.cfg.Model != "")
	secretSrc := ""
	if enabled {
		secretSrc = "configured:<redacted>"
	}
	timeoutSecs := 0
	if m != nil && m.cfg.Timeout > 0 {
		timeoutSecs = int(m.cfg.Timeout / time.Second)
	}
	model := ""
	if m != nil {
		model = m.cfg.Model
	}
	return StatusProjection{
		Configured:   configured,
		Enabled:      enabled,
		Model:        model,
		TimeoutSecs:  timeoutSecs,
		SecretSource: secretSrc,
	}
}

// Probe executes a bounded 5-second live embedding health check without leaking credentials.
func (m *JobManager) Probe(ctx context.Context) ProbeResult {
	st := m.Status()
	if !st.Enabled {
		return ProbeResult{
			Configured: st.Configured,
			Enabled:    false,
			Model:      st.Model,
			OK:         false,
			ErrorCode:  "embedding_not_configured",
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, embeddingProbeTimeout)
	defer cancel()
	start := time.Now()
	vec, err := m.embedder.Embed(probeCtx, "aginix embedding healthcheck")
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		code := "upstream_error"
		if errors.Is(err, context.DeadlineExceeded) {
			code = "timeout"
		}
		return ProbeResult{
			Configured: true,
			Enabled:    true,
			Model:      st.Model,
			OK:         false,
			LatencyMs:  latencyMs,
			ErrorCode:  code,
		}
	}
	dims := countVectorDims(vec)
	return ProbeResult{
		Configured: true,
		Enabled:    true,
		Model:      st.Model,
		OK:         dims > 0,
		Dims:       dims,
		LatencyMs:  latencyMs,
	}
}

func countVectorDims(literal string) int {
	trimmed := strings.TrimSpace(literal)
	if len(trimmed) < 2 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return 0
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	if inner == "" {
		return 0
	}
	return strings.Count(inner, ",") + 1
}

// StartJob persists a new background embedding backfill/reindex job into PostgreSQL
// and wakes the local worker loop.
func (m *JobManager) StartJob(ctx context.Context, tenantID, dataScope, mode, actorFP string) (store.EmbeddingJobRecord, error) {
	if m == nil || m.store == nil {
		return store.EmbeddingJobRecord{}, errors.New("embedding job manager unavailable")
	}
	if m.embedder == nil || !m.embedder.Enabled() {
		return store.EmbeddingJobRecord{}, errors.New("embedding_not_configured")
	}
	tenantID = strings.TrimSpace(tenantID)
	dataScope = strings.TrimSpace(dataScope)
	if tenantID == "" {
		return store.EmbeddingJobRecord{}, store.ErrInvalidControlPlaneInput
	}
	if mode == "" {
		mode = "missing_only"
	}
	if mode != "missing_only" && mode != "reindex_all" {
		return store.EmbeddingJobRecord{}, store.ErrInvalidControlPlaneInput
	}
	total, err := m.store.CountChunksForEmbedding(ctx, tenantID, dataScope, mode)
	if err != nil {
		return store.EmbeddingJobRecord{}, err
	}
	var scopePtr *string
	if dataScope != "" {
		scopePtr = &dataScope
	}
	model := m.cfg.Model
	if model == "" {
		model = "configured-embedding"
	}
	job, err := m.store.CreateEmbeddingJob(ctx, store.EmbeddingJobRecord{
		TenantID:    tenantID,
		DataScope:   scopePtr,
		Mode:        mode,
		TargetModel: model,
		Status:      "queued",
		TotalDocs:   total,
		MaxAttempts: defaultEmbeddingMaxAttempts,
		CreatedByFP: actorFP,
	})
	if err != nil {
		return store.EmbeddingJobRecord{}, err
	}
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
	return job, nil
}

// CancelJob cancels a running or queued job cleanly.
// When requiredTenantID is non-empty, jobs belonging to a different tenant are rejected as not found.
func (m *JobManager) CancelJob(ctx context.Context, jobID, requiredTenantID string) error {
	if m == nil || m.store == nil {
		return store.ErrControlPlaneNotFound
	}
	job, err := m.store.GetEmbeddingJob(ctx, jobID)
	if err != nil {
		return err
	}
	if job == nil {
		return store.ErrControlPlaneNotFound
	}
	requiredTenantID = strings.TrimSpace(requiredTenantID)
	if requiredTenantID != "" && job.TenantID != requiredTenantID {
		return store.ErrControlPlaneNotFound
	}
	// Persist cancellation first so any active worker (local or remote replica) fails its lease fence.
	if job.Status == "queued" || job.Status == "running" {
		if err := m.store.CancelEmbeddingJob(ctx, jobID); err != nil {
			return err
		}
	}
	m.mu.Lock()
	cancelFn, running := m.jobCancels[jobID]
	m.mu.Unlock()
	if running {
		cancelFn()
	}
	return nil
}

func (m *JobManager) runWorker() {
	defer m.wg.Done()
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()
	for {
		if m.baseCtx.Err() != nil {
			return
		}
		for {
			if m.baseCtx.Err() != nil {
				return
			}
			claimed, err := m.claimAndExecuteOne()
			if err != nil {
				if m.logger != nil && m.baseCtx.Err() == nil {
					m.logger.Warn("embedding_job_claim_error", "worker_id", m.workerID, "error", err.Error())
				}
				break
			}
			if !claimed {
				break
			}
		}
		select {
		case <-m.baseCtx.Done():
			return
		case <-m.wakeCh:
		case <-ticker.C:
		}
	}
}

func (m *JobManager) claimAndExecuteOne() (bool, error) {
	job, err := m.store.ClaimNextEmbeddingJob(m.baseCtx, m.workerID, m.leaseTTL)
	if err != nil || job == nil {
		return false, err
	}
	m.executeClaimedJob(job)
	return true, nil
}

func (m *JobManager) computeBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 30 {
		shift = 30
	}
	backoff := m.baseBackoff
	for i := 0; i < shift; i++ {
		if backoff > m.maxBackoff/2 {
			return m.maxBackoff
		}
		backoff *= 2
	}
	if backoff > m.maxBackoff || backoff <= 0 {
		backoff = m.maxBackoff
	}
	return backoff
}

func (m *JobManager) rescheduleOrFail(job *store.EmbeddingJobRecord, errCode string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	backoff := m.computeBackoff(job.Attempt)
	ok, err := m.store.RescheduleOrFailEmbeddingJob(ctx, job.JobID, m.workerID, job.Attempt, errCode, backoff)
	if err != nil && m.logger != nil {
		m.logger.Warn("embedding_job_reschedule_error", "job_id", job.JobID, "worker_id", m.workerID, "error", err.Error())
		return
	}
	if ok && m.logger != nil {
		m.logger.Warn(
			"embedding_job_attempt_failed",
			"job_id", job.JobID,
			"worker_id", m.workerID,
			"attempt", job.Attempt,
			"max_attempts", job.MaxAttempts,
			"error_code", errCode,
			"backoff_ms", backoff.Milliseconds(),
		)
	}
}

func (m *JobManager) executeClaimedJob(job *store.EmbeddingJobRecord) {
	jobCtx, cancel := context.WithCancel(m.baseCtx)
	m.mu.Lock()
	m.jobCancels[job.JobID] = cancel
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.jobCancels, job.JobID)
		m.mu.Unlock()
	}()

	var leaseLost atomic.Bool
	var renewWg sync.WaitGroup
	renewCtx, stopRenew := context.WithCancel(jobCtx)
	renewWg.Add(1)
	go func() {
		defer renewWg.Done()
		t := time.NewTicker(m.renewInterval)
		defer t.Stop()
		lastRenewedAt := time.Now()
		for {
			select {
			case <-renewCtx.Done():
				return
			case <-t.C:
				renewStart := time.Now()
				remaining := m.leaseTTL - renewStart.Sub(lastRenewedAt)
				if remaining <= 0 {
					leaseLost.Store(true)
					cancel()
					return
				}
				callCtx, callCancel := context.WithTimeout(renewCtx, remaining)
				ok, err := m.store.RenewEmbeddingJobLease(callCtx, job.JobID, m.workerID, job.Attempt, m.leaseTTL)
				callCancel()
				if err != nil {
					if renewCtx.Err() == nil && m.logger != nil {
						m.logger.Warn("embedding_job_lease_renew_error", "job_id", job.JobID, "worker_id", m.workerID, "attempt", job.Attempt, "error", err.Error())
					}
					if time.Since(lastRenewedAt) >= m.leaseTTL {
						leaseLost.Store(true)
						cancel()
						return
					}
					continue
				}
				if !ok {
					leaseLost.Store(true)
					cancel()
					return
				}
				lastRenewedAt = renewStart
			}
		}
	}()
	defer func() {
		stopRenew()
		renewWg.Wait()
	}()

	scope := ""
	if job.DataScope != nil {
		scope = *job.DataScope
	}
	cursor := job.CursorChunkID

	for {
		if jobCtx.Err() != nil || leaseLost.Load() {
			return
		}
		batch, err := m.store.ListChunksForEmbeddingBatch(jobCtx, job.TenantID, scope, job.Mode, cursor, m.batchSize)
		if err != nil {
			if jobCtx.Err() != nil || leaseLost.Load() {
				return
			}
			m.rescheduleOrFail(job, "store_read_error")
			return
		}
		if len(batch) == 0 {
			break
		}
		if m.embedder == nil || !m.embedder.Enabled() {
			m.rescheduleOrFail(job, "embedding_not_configured")
			return
		}

		texts := make([]string, len(batch))
		for i, ch := range batch {
			parts := make([]string, 0, 3)
			if t := strings.TrimSpace(ch.Title); t != "" {
				parts = append(parts, t)
			}
			if hp := strings.TrimSpace(ch.HeadingPath); hp != "" {
				parts = append(parts, hp)
			}
			if body := strings.TrimSpace(ch.Content); body != "" {
				parts = append(parts, body)
			}
			texts[i] = strings.Join(parts, "\n")
		}

		vectors, err := m.embedder.EmbedBatch(jobCtx, texts)
		if err != nil || len(vectors) != len(batch) {
			if jobCtx.Err() != nil || leaseLost.Load() {
				return
			}
			m.rescheduleOrFail(job, "embedding_batch_failed")
			return
		}

		updates := make([]store.ChunkEmbeddingUpdate, len(batch))
		for i, ch := range batch {
			if m.expectedDims > 0 {
				if dimErr := store.ValidateVectorDims(vectors[i], m.expectedDims); dimErr != nil {
					m.rescheduleOrFail(job, "embedding_dimension_mismatch")
					return
				}
			}
			updates[i] = store.ChunkEmbeddingUpdate{
				TenantID:      job.TenantID,
				ChunkID:       ch.ChunkID,
				DocumentID:    ch.DocumentID,
				ChunkIndex:    ch.ChunkIndex,
				VectorLiteral: vectors[i],
			}
		}
		nextCursor := batch[len(batch)-1].ChunkID
		if err := m.store.CommitEmbeddingBatchAndAdvance(jobCtx, job.JobID, m.workerID, job.Attempt, updates, len(batch), 0, nextCursor, nil); err != nil {
			if errors.Is(err, store.ErrJobLeaseLost) {
				leaseLost.Store(true)
				cancel()
				return
			}
			if jobCtx.Err() != nil || leaseLost.Load() {
				return
			}
			if errors.Is(err, store.ErrEmbeddingDimensionMismatch) {
				m.rescheduleOrFail(job, "embedding_dimension_mismatch")
				return
			}
			m.rescheduleOrFail(job, "store_write_error")
			return
		}
		cursor = nextCursor

		if m.batchPaceDelay > 0 {
			select {
			case <-jobCtx.Done():
				return
			case <-time.After(m.batchPaceDelay):
			}
		}
	}

	if jobCtx.Err() != nil || leaseLost.Load() {
		return
	}
	ctx, cancelComplete := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelComplete()
	ok, err := m.store.CompleteEmbeddingJob(ctx, job.JobID, m.workerID, job.Attempt)
	if err != nil {
		if m.logger != nil {
			m.logger.Warn("embedding_job_complete_error", "job_id", job.JobID, "worker_id", m.workerID, "attempt", job.Attempt, "error", err.Error())
		}
		if errors.Is(err, store.ErrJobLeaseLost) {
			return
		}
		retryCtx, cancelRetry := context.WithTimeout(context.Background(), 5*time.Second)
		ok, err = m.store.CompleteEmbeddingJob(retryCtx, job.JobID, m.workerID, job.Attempt)
		cancelRetry()
		if err != nil {
			if !errors.Is(err, store.ErrJobLeaseLost) {
				m.rescheduleOrFail(job, "store_complete_error")
			}
			return
		}
	}
	if ok && m.logger != nil {
		m.logger.Info("embedding_job_finished", "job_id", job.JobID, "worker_id", m.workerID, "attempt", job.Attempt, "status", "completed")
	}
}
