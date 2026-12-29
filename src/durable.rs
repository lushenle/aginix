use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Durable task lifecycle. State transitions never move a task back to an earlier state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// The request has been durably accepted but not assigned to a worker.
    Accepted,
    /// A worker owns the current attempt.
    Running,
    /// The task completed with a complete result.
    Succeeded,
    /// The task completed with a bounded partial result.
    Partial,
    /// The task was cancelled before a successful terminal result.
    Cancelled,
    /// The task failed and may be retried according to its retry policy.
    Failed,
    /// The task exhausted its retry policy and requires manual recovery.
    DeadLettered,
}

impl TaskState {
    fn blocks_new_attempt(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Partial | Self::Cancelled | Self::DeadLettered
        )
    }

    fn is_terminal_result(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Partial | Self::Cancelled | Self::Failed | Self::DeadLettered
        )
    }
}

/// Stable, safe failures returned by a task or idempotency store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStoreError {
    /// A required identifier, TTL, or limit is invalid.
    InvalidRequest,
    /// The task or outbox record does not exist.
    NotFound,
    /// The idempotency key is already bound to a different request fingerprint.
    IdempotencyConflict,
    /// The requested state transition is not allowed.
    InvalidTransition,
    /// A different worker currently owns a live lease.
    LeaseBusy,
    /// The supplied lease has expired or has been fenced by a newer attempt.
    LeaseLost,
    /// The task already has a terminal result.
    AlreadyTerminal,
    /// The durable storage could not be opened or synchronously committed.
    Unavailable,
}

/// Input used to atomically create a task or resolve an existing idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskCreateRequest {
    request_id: String,
    tenant_id: String,
    idempotency_key: String,
    request_fingerprint: String,
    policy_version: String,
    created_at: Instant,
    created_at_unix_ms: u128,
}

impl TaskCreateRequest {
    /// Creates a bounded task request. request_fingerprint must be a one-way digest, not raw
    /// query or payload content.
    pub fn new(
        request_id: impl Into<String>,
        tenant_id: impl Into<String>,
        idempotency_key: impl Into<String>,
        request_fingerprint: impl Into<String>,
        policy_version: impl Into<String>,
        created_at: Instant,
    ) -> Result<Self, TaskStoreError> {
        let request = Self {
            request_id: request_id.into(),
            tenant_id: tenant_id.into(),
            idempotency_key: idempotency_key.into(),
            request_fingerprint: request_fingerprint.into(),
            policy_version: policy_version.into(),
            created_at,
            created_at_unix_ms: unix_millis(),
        };
        if [
            (&request.request_id, 256),
            (&request.tenant_id, 256),
            (&request.idempotency_key, 256),
            (&request.request_fingerprint, 256),
            (&request.policy_version, 256),
        ]
        .into_iter()
        .any(|(value, max_bytes)| invalid_identifier(value, max_bytes))
        {
            return Err(TaskStoreError::InvalidRequest);
        }
        Ok(request)
    }
}

/// Read-only task state returned to callers and persistence adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSnapshot {
    task_id: String,
    request_id: String,
    tenant_id: String,
    idempotency_key: String,
    request_fingerprint: String,
    policy_version: String,
    state: TaskState,
    attempt: u32,
    fencing_token: u64,
    created_at: Instant,
    updated_at: Instant,
    created_at_unix_ms: u128,
    updated_at_unix_ms: u128,
    result_reference: Option<String>,
}

impl TaskSnapshot {
    /// Returns the stable task identifier.
    pub fn task_id(&self) -> &str {
        &self.task_id
    }

    /// Returns the request identifier used for support correlation.
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Returns the tenant identifier.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Returns the idempotency key without retaining credentials or payloads.
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// Returns the one-way request fingerprint.
    pub fn request_fingerprint(&self) -> &str {
        &self.request_fingerprint
    }

    /// Returns the policy version captured at acceptance.
    pub fn policy_version(&self) -> &str {
        &self.policy_version
    }

    /// Returns the current lifecycle state.
    pub fn state(&self) -> TaskState {
        self.state
    }

    /// Returns the current attempt number.
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Returns the fencing token for the current attempt.
    pub fn fencing_token(&self) -> u64 {
        self.fencing_token
    }

    /// Returns the task creation timestamp.
    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    /// Returns the last state or lease update timestamp.
    pub fn updated_at(&self) -> Instant {
        self.updated_at
    }

    /// Returns the persisted creation timestamp in Unix milliseconds.
    pub fn created_at_unix_ms(&self) -> u128 {
        self.created_at_unix_ms
    }

    /// Returns the persisted last-update timestamp in Unix milliseconds.
    pub fn updated_at_unix_ms(&self) -> u128 {
        self.updated_at_unix_ms
    }

    /// Returns a bounded reference to the externally stored terminal result, if present.
    pub fn result_reference(&self) -> Option<&str> {
        self.result_reference.as_deref()
    }
}

/// Result of an atomic idempotency lookup and task creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyDecision {
    /// A new task record was created and durably accepted.
    Created(TaskSnapshot),
    /// The key was already bound to this same request fingerprint.
    Existing(TaskSnapshot),
}

/// Evidence that a worker owns a specific task attempt.
///
/// The store must validate all fields on every heartbeat and terminal update. A worker must not
/// treat this value as a transferable authorization token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskLease {
    /// Task covered by this lease.
    pub task_id: String,
    /// Worker owner identifier.
    pub owner_id: String,
    /// Monotonically increasing attempt fencing token.
    pub fencing_token: u64,
    /// Attempt number associated with the lease.
    pub attempt: u32,
    /// Local lease expiry used by the adapter contract.
    pub expires_at: Instant,
}

/// Append-only state transition record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTransition {
    /// Monotonic sequence within the local store.
    pub sequence: u64,
    /// Task being transitioned.
    pub task_id: String,
    /// State before the transition.
    pub from: Option<TaskState>,
    /// State after the transition.
    pub to: TaskState,
    /// Attempt that produced the transition.
    pub attempt: u32,
    /// Fencing token associated with the transition.
    pub fencing_token: u64,
    /// Worker owner, if a worker caused the transition.
    pub owner_id: Option<String>,
    /// Logical event time.
    pub occurred_at: Instant,
    /// Persisted wall-clock event time in Unix milliseconds.
    pub occurred_at_unix_ms: u128,
}

/// Durable event emitted after a task state mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxEventKind {
    /// A task was accepted and can be dispatched.
    TaskAccepted,
    /// A worker acquired or recovered a task attempt.
    TaskStarted,
    /// A terminal task result was persisted.
    TaskCompleted,
}

/// Outbox event metadata. Payloads and credentials are intentionally absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {
    /// Stable event identifier.
    pub event_id: String,
    /// Task associated with the event.
    pub task_id: String,
    /// Event classification.
    pub kind: OutboxEventKind,
    /// Fencing token associated with the event.
    pub fencing_token: u64,
    /// Whether a downstream publisher acknowledged the event.
    pub published: bool,
}

/// Evidence that a publisher owns an outbox event claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxLease {
    /// Outbox event being claimed.
    pub event_id: String,
    /// Publisher owner identifier.
    pub owner_id: String,
    /// Monotonically increasing claim fencing token.
    pub fencing_token: u64,
    /// Claim expiry.
    pub expires_at: Instant,
}

/// Storage contract for task, idempotency, lease and outbox state.
pub trait DurableTaskStore: Send + Sync {
    /// Atomically creates a task or resolves an existing idempotency key.
    fn create_or_get(
        &self,
        request: TaskCreateRequest,
    ) -> Result<IdempotencyDecision, TaskStoreError>;

    /// Reads a task snapshot without exposing its payload.
    fn get(&self, task_id: &str) -> Result<TaskSnapshot, TaskStoreError>;

    /// Acquires a new or expired worker lease and moves Accepted tasks to Running.
    fn acquire_lease(
        &self,
        task_id: &str,
        owner_id: &str,
        now: Instant,
        ttl: Duration,
    ) -> Result<TaskLease, TaskStoreError>;

    /// Extends a live lease if its fencing token still owns the task.
    fn heartbeat(
        &self,
        lease: &TaskLease,
        now: Instant,
        ttl: Duration,
    ) -> Result<TaskLease, TaskStoreError>;

    /// Persists a terminal state after validating the worker lease.
    fn complete(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        now: Instant,
    ) -> Result<TaskSnapshot, TaskStoreError>;

    /// Persists a terminal state and an approved external result reference.
    fn complete_with_result(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        result_reference: Option<String>,
        now: Instant,
    ) -> Result<TaskSnapshot, TaskStoreError> {
        if result_reference.is_some() {
            return Err(TaskStoreError::InvalidRequest);
        }
        self.complete(lease, terminal_state, now)
    }

    /// Claims unpublished outbox events for at-least-once delivery.
    fn claim_outbox(
        &self,
        owner_id: &str,
        now: Instant,
        ttl: Duration,
        limit: usize,
    ) -> Result<Vec<OutboxLease>, TaskStoreError>;

    /// Acknowledges an outbox event after downstream publication.
    fn ack_outbox(&self, lease: &OutboxLease, now: Instant) -> Result<(), TaskStoreError>;
}

#[derive(Debug, Clone)]
struct TaskEntry {
    snapshot: TaskSnapshot,
    lease: Option<TaskLease>,
}

#[derive(Debug, Clone)]
struct OutboxEntry {
    record: OutboxRecord,
    lease: Option<OutboxLease>,
}

#[derive(Debug, Default)]
struct StoreState {
    next_task_id: u64,
    next_sequence: u64,
    next_event_id: u64,
    tasks: BTreeMap<String, TaskEntry>,
    idempotency: BTreeMap<(String, String), String>,
    transitions: Vec<TaskTransition>,
    outbox: BTreeMap<String, OutboxEntry>,
}

/// Single-process durable-state contract fake.
///
/// This implementation models the atomic operations required by a real database-backed store.
/// It is not a restart-durable or distributed backend and must not be used as a production
/// persistence substitute.
#[derive(Clone)]
pub struct InMemoryTaskStore {
    state: Arc<Mutex<StoreState>>,
}

impl fmt::Debug for InMemoryTaskStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InMemoryTaskStore")
            .field("state", &"<redacted>")
            .finish()
    }
}

impl Default for InMemoryTaskStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryTaskStore {
    /// Creates an empty local store.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(StoreState::default())),
        }
    }

    /// Returns append-only transitions for audit and recovery contract tests.
    pub fn transitions(&self, task_id: &str) -> Vec<TaskTransition> {
        let state = self.state.lock().expect("task store mutex is not poisoned");
        state
            .transitions
            .iter()
            .filter(|transition| transition.task_id == task_id)
            .cloned()
            .collect()
    }

    /// Returns all outbox records without exposing task payloads.
    pub fn outbox(&self) -> Vec<OutboxRecord> {
        let state = self.state.lock().expect("task store mutex is not poisoned");
        state
            .outbox
            .values()
            .map(|entry| entry.record.clone())
            .collect()
    }

    fn append_transition(
        state: &mut StoreState,
        task: &TaskSnapshot,
        from: Option<TaskState>,
        owner_id: Option<String>,
        occurred_at: Instant,
    ) {
        Self::append_transition_at(state, task, from, owner_id, occurred_at, unix_millis());
    }

    fn append_transition_at(
        state: &mut StoreState,
        task: &TaskSnapshot,
        from: Option<TaskState>,
        owner_id: Option<String>,
        occurred_at: Instant,
        occurred_at_unix_ms: u128,
    ) {
        state.next_sequence += 1;
        state.transitions.push(TaskTransition {
            sequence: state.next_sequence,
            task_id: task.task_id.clone(),
            from,
            to: task.state,
            attempt: task.attempt,
            fencing_token: task.fencing_token,
            owner_id,
            occurred_at,
            occurred_at_unix_ms,
        });
    }

    fn append_outbox(state: &mut StoreState, task: &TaskSnapshot, kind: OutboxEventKind) {
        state.next_event_id += 1;
        let event_id = format!("event-{:016}", state.next_event_id);
        state.outbox.insert(
            event_id.clone(),
            OutboxEntry {
                record: OutboxRecord {
                    event_id,
                    task_id: task.task_id.clone(),
                    kind,
                    fencing_token: task.fencing_token,
                    published: false,
                },
                lease: None,
            },
        );
    }

    fn complete_internal(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        result_reference: Option<String>,
        now: Instant,
        updated_at_unix_ms: u128,
    ) -> Result<TaskSnapshot, TaskStoreError> {
        if !terminal_state.is_terminal_result() {
            return Err(TaskStoreError::InvalidTransition);
        }
        if result_reference
            .as_deref()
            .is_some_and(|value| invalid_identifier(value, 512))
        {
            return Err(TaskStoreError::InvalidRequest);
        }
        let mut state = self.state.lock().expect("task store mutex is not poisoned");
        let task = state
            .tasks
            .get_mut(&lease.task_id)
            .ok_or(TaskStoreError::NotFound)?;
        if !Self::lease_matches(task, lease, now) {
            return Err(TaskStoreError::LeaseLost);
        }
        let previous_state = task.snapshot.state;
        task.snapshot.state = terminal_state;
        task.snapshot.updated_at = now;
        task.snapshot.updated_at_unix_ms = updated_at_unix_ms;
        task.snapshot.result_reference = result_reference;
        task.lease = None;
        let task_snapshot = task.snapshot.clone();
        Self::append_transition(
            &mut state,
            &task_snapshot,
            Some(previous_state),
            Some(lease.owner_id.clone()),
            now,
        );
        Self::append_outbox(&mut state, &task_snapshot, OutboxEventKind::TaskCompleted);
        Ok(task_snapshot)
    }

    fn complete_with_result_at(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        result_reference: Option<String>,
        now: Instant,
        updated_at_unix_ms: u128,
    ) -> Result<TaskSnapshot, TaskStoreError> {
        self.complete_internal(
            lease,
            terminal_state,
            result_reference,
            now,
            updated_at_unix_ms,
        )
    }

    fn lease_matches(task: &TaskEntry, lease: &TaskLease, now: Instant) -> bool {
        task.snapshot.state == TaskState::Running
            && task.lease.as_ref() == Some(lease)
            && now < lease.expires_at
    }
}

impl DurableTaskStore for InMemoryTaskStore {
    fn create_or_get(
        &self,
        request: TaskCreateRequest,
    ) -> Result<IdempotencyDecision, TaskStoreError> {
        let mut state = self.state.lock().expect("task store mutex is not poisoned");
        let key = (request.tenant_id.clone(), request.idempotency_key.clone());
        if let Some(task_id) = state.idempotency.get(&key) {
            let task = state.tasks.get(task_id).ok_or(TaskStoreError::NotFound)?;
            if task.snapshot.request_fingerprint != request.request_fingerprint {
                return Err(TaskStoreError::IdempotencyConflict);
            }
            return Ok(IdempotencyDecision::Existing(task.snapshot.clone()));
        }

        state.next_task_id += 1;
        let task_id = format!("task-{:016}", state.next_task_id);
        let snapshot = TaskSnapshot {
            task_id: task_id.clone(),
            request_id: request.request_id,
            tenant_id: request.tenant_id,
            idempotency_key: request.idempotency_key,
            request_fingerprint: request.request_fingerprint,
            policy_version: request.policy_version,
            state: TaskState::Accepted,
            attempt: 0,
            fencing_token: 0,
            created_at: request.created_at,
            updated_at: request.created_at,
            created_at_unix_ms: request.created_at_unix_ms,
            updated_at_unix_ms: request.created_at_unix_ms,
            result_reference: None,
        };
        Self::append_transition(&mut state, &snapshot, None, None, request.created_at);
        Self::append_outbox(&mut state, &snapshot, OutboxEventKind::TaskAccepted);
        state.idempotency.insert(key, task_id.clone());
        state.tasks.insert(
            task_id,
            TaskEntry {
                snapshot: snapshot.clone(),
                lease: None,
            },
        );
        Ok(IdempotencyDecision::Created(snapshot))
    }

    fn get(&self, task_id: &str) -> Result<TaskSnapshot, TaskStoreError> {
        let state = self.state.lock().expect("task store mutex is not poisoned");
        state
            .tasks
            .get(task_id)
            .map(|task| task.snapshot.clone())
            .ok_or(TaskStoreError::NotFound)
    }

    fn acquire_lease(
        &self,
        task_id: &str,
        owner_id: &str,
        now: Instant,
        ttl: Duration,
    ) -> Result<TaskLease, TaskStoreError> {
        if invalid_identifier(owner_id, 256) || ttl.is_zero() {
            return Err(TaskStoreError::InvalidRequest);
        }
        let expires_at = now.checked_add(ttl).ok_or(TaskStoreError::InvalidRequest)?;
        let mut state = self.state.lock().expect("task store mutex is not poisoned");
        let task = state
            .tasks
            .get_mut(task_id)
            .ok_or(TaskStoreError::NotFound)?;
        let previous_state = task.snapshot.state;
        if previous_state.blocks_new_attempt() {
            return Err(TaskStoreError::AlreadyTerminal);
        }
        if task
            .lease
            .as_ref()
            .is_some_and(|lease| now < lease.expires_at)
        {
            return Err(TaskStoreError::LeaseBusy);
        }
        let attempt = task
            .snapshot
            .attempt
            .checked_add(1)
            .ok_or(TaskStoreError::InvalidRequest)?;
        let fencing_token = task
            .snapshot
            .fencing_token
            .checked_add(1)
            .ok_or(TaskStoreError::InvalidRequest)?;
        task.snapshot.state = TaskState::Running;
        task.snapshot.attempt = attempt;
        task.snapshot.fencing_token = fencing_token;
        task.snapshot.updated_at = now;
        task.snapshot.updated_at_unix_ms = unix_millis();
        let lease = TaskLease {
            task_id: task.snapshot.task_id.clone(),
            owner_id: owner_id.to_owned(),
            fencing_token: task.snapshot.fencing_token,
            attempt: task.snapshot.attempt,
            expires_at,
        };
        task.lease = Some(lease.clone());
        let task_snapshot = task.snapshot.clone();
        Self::append_transition(
            &mut state,
            &task_snapshot,
            Some(previous_state),
            Some(owner_id.to_owned()),
            now,
        );
        Self::append_outbox(&mut state, &task_snapshot, OutboxEventKind::TaskStarted);
        Ok(lease)
    }

    fn heartbeat(
        &self,
        lease: &TaskLease,
        now: Instant,
        ttl: Duration,
    ) -> Result<TaskLease, TaskStoreError> {
        if ttl.is_zero() {
            return Err(TaskStoreError::InvalidRequest);
        }
        let expires_at = now.checked_add(ttl).ok_or(TaskStoreError::InvalidRequest)?;
        let mut state = self.state.lock().expect("task store mutex is not poisoned");
        let task = state
            .tasks
            .get_mut(&lease.task_id)
            .ok_or(TaskStoreError::NotFound)?;
        if !Self::lease_matches(task, lease, now) {
            return Err(TaskStoreError::LeaseLost);
        }
        let renewed = TaskLease {
            expires_at,
            ..lease.clone()
        };
        task.lease = Some(renewed.clone());
        task.snapshot.updated_at = now;
        task.snapshot.updated_at_unix_ms = unix_millis();
        Ok(renewed)
    }

    fn complete(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        now: Instant,
    ) -> Result<TaskSnapshot, TaskStoreError> {
        self.complete_internal(lease, terminal_state, None, now, unix_millis())
    }

    fn complete_with_result(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        result_reference: Option<String>,
        now: Instant,
    ) -> Result<TaskSnapshot, TaskStoreError> {
        self.complete_internal(lease, terminal_state, result_reference, now, unix_millis())
    }

    fn claim_outbox(
        &self,
        owner_id: &str,
        now: Instant,
        ttl: Duration,
        limit: usize,
    ) -> Result<Vec<OutboxLease>, TaskStoreError> {
        if invalid_identifier(owner_id, 256) || ttl.is_zero() || limit == 0 {
            return Err(TaskStoreError::InvalidRequest);
        }
        let expires_at = now.checked_add(ttl).ok_or(TaskStoreError::InvalidRequest)?;
        let mut state = self.state.lock().expect("task store mutex is not poisoned");
        let mut claims = Vec::new();
        for entry in state.outbox.values_mut() {
            if claims.len() >= limit || entry.record.published {
                continue;
            }
            if entry
                .lease
                .as_ref()
                .is_some_and(|lease| now < lease.expires_at)
            {
                continue;
            }
            let fencing_token = match entry.lease.as_ref() {
                Some(lease) => lease
                    .fencing_token
                    .checked_add(1)
                    .ok_or(TaskStoreError::InvalidRequest)?,
                None => 1,
            };
            let lease = OutboxLease {
                event_id: entry.record.event_id.clone(),
                owner_id: owner_id.to_owned(),
                fencing_token,
                expires_at,
            };
            entry.lease = Some(lease.clone());
            claims.push(lease);
        }
        Ok(claims)
    }

    fn ack_outbox(&self, lease: &OutboxLease, now: Instant) -> Result<(), TaskStoreError> {
        let mut state = self.state.lock().expect("task store mutex is not poisoned");
        let entry = state
            .outbox
            .get_mut(&lease.event_id)
            .ok_or(TaskStoreError::NotFound)?;
        if entry.record.published {
            return Ok(());
        }
        if entry.lease.as_ref() != Some(lease) || now >= lease.expires_at {
            return Err(TaskStoreError::LeaseLost);
        }
        entry.record.published = true;
        entry.lease = None;
        Ok(())
    }
}

/// Restart-durable, append-only task store for a single process owner.
///
/// The journal is synchronously flushed before the in-memory state is changed and is replayed on
/// open. A lock sidecar prevents two live processes from sharing the same journal. This backend
/// provides local durability and crash recovery, but it is not a substitute for a distributed
/// database with cross-host transactions, replication, or a shared worker scheduler.
pub struct FileTaskStore {
    memory: InMemoryTaskStore,
    journal: Mutex<File>,
    operation: Mutex<()>,
    _lock: File,
    path: PathBuf,
    lock_path: PathBuf,
}

impl fmt::Debug for FileTaskStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileTaskStore")
            .field("path", &self.path)
            .field("lock_path", &self.lock_path)
            .finish_non_exhaustive()
    }
}

impl FileTaskStore {
    /// Opens or creates a task journal and replays all complete records.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TaskStoreError> {
        let path = path.as_ref().to_path_buf();
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let mut lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|_| TaskStoreError::Unavailable)?;
        if lock.write_all(b"aginix-task-store-lock-v1\n").is_err() || lock.sync_data().is_err() {
            let _ = fs::remove_file(&lock_path);
            return Err(TaskStoreError::Unavailable);
        }

        let cleanup_path = lock_path.clone();
        let result = Self::open_locked(path, lock_path, lock);
        if result.is_err() {
            // The lock is owned by the object only after successful construction.
            // Remove it on failed recovery so a transient bad journal does not strand startup.
            let _ = fs::remove_file(cleanup_path);
        }
        result
    }

    /// Recovers a journal after an operator has confirmed that its previous owner is stopped.
    ///
    /// The sidecar lock cannot be reclaimed automatically without risking concurrent writers on
    /// platforms where the standard library does not expose advisory file locking.
    pub fn recover_after_owner_stop(path: impl AsRef<Path>) -> Result<Self, TaskStoreError> {
        let lock_path = PathBuf::from(format!("{}.lock", path.as_ref().display()));
        if let Err(error) = fs::remove_file(&lock_path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(TaskStoreError::Unavailable);
            }
        }
        Self::open(path)
    }

    fn open_locked(path: PathBuf, lock_path: PathBuf, lock: File) -> Result<Self, TaskStoreError> {
        let mut journal_file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|_| TaskStoreError::Unavailable)?;
        let length = journal_file
            .metadata()
            .map_err(|_| TaskStoreError::Unavailable)?
            .len();
        if length == 0 {
            journal_file
                .write_all(b"aginix-task-store-v1\n")
                .and_then(|_| journal_file.sync_data())
                .map_err(|_| TaskStoreError::Unavailable)?;
        } else {
            let reader = BufReader::new(
                journal_file
                    .try_clone()
                    .map_err(|_| TaskStoreError::Unavailable)?,
            );
            let mut lines = reader.lines();
            if lines
                .next()
                .transpose()
                .map_err(|_| TaskStoreError::Unavailable)?
                != Some("aginix-task-store-v1".into())
            {
                return Err(TaskStoreError::Unavailable);
            }
            let mut state = StoreState::default();
            for line in lines {
                let line = line.map_err(|_| TaskStoreError::Unavailable)?;
                if line.trim().is_empty() {
                    continue;
                }
                replay_task_record(&mut state, &line)?;
            }
            return Ok(Self {
                memory: InMemoryTaskStore {
                    state: Arc::new(Mutex::new(state)),
                },
                journal: Mutex::new(journal_file),
                operation: Mutex::new(()),
                _lock: lock,
                path,
                lock_path,
            });
        }
        Ok(Self {
            memory: InMemoryTaskStore::new(),
            journal: Mutex::new(journal_file),
            operation: Mutex::new(()),
            _lock: lock,
            path,
            lock_path,
        })
    }

    fn append(&self, fields: &[String]) -> Result<(), TaskStoreError> {
        let line = fields
            .iter()
            .map(|field| hex_encode(field.as_bytes()))
            .collect::<Vec<_>>()
            .join("|");
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| TaskStoreError::Unavailable)?;
        journal
            .write_all(line.as_bytes())
            .and_then(|_| journal.write_all(b"\n"))
            .and_then(|_| journal.sync_data())
            .map_err(|_| TaskStoreError::Unavailable)
    }
}

impl Drop for FileTaskStore {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

impl DurableTaskStore for FileTaskStore {
    fn create_or_get(
        &self,
        request: TaskCreateRequest,
    ) -> Result<IdempotencyDecision, TaskStoreError> {
        let _guard = self
            .operation
            .lock()
            .map_err(|_| TaskStoreError::Unavailable)?;
        let key = (request.tenant_id.clone(), request.idempotency_key.clone());
        {
            let state = self
                .memory
                .state
                .lock()
                .map_err(|_| TaskStoreError::Unavailable)?;
            if let Some(task_id) = state.idempotency.get(&key) {
                let task = state.tasks.get(task_id).ok_or(TaskStoreError::NotFound)?;
                if task.snapshot.request_fingerprint != request.request_fingerprint {
                    return Err(TaskStoreError::IdempotencyConflict);
                }
                return Ok(IdempotencyDecision::Existing(task.snapshot.clone()));
            }
        }
        let task_id = {
            let state = self
                .memory
                .state
                .lock()
                .map_err(|_| TaskStoreError::Unavailable)?;
            format!("task-{:016}", state.next_task_id.saturating_add(1))
        };
        self.append(&[
            "C".into(),
            task_id,
            request.request_id.clone(),
            request.tenant_id.clone(),
            request.idempotency_key.clone(),
            request.request_fingerprint.clone(),
            request.policy_version.clone(),
            request.created_at_unix_ms.to_string(),
        ])?;
        self.memory.create_or_get(request)
    }

    fn get(&self, task_id: &str) -> Result<TaskSnapshot, TaskStoreError> {
        self.memory.get(task_id)
    }

    fn acquire_lease(
        &self,
        task_id: &str,
        owner_id: &str,
        now: Instant,
        ttl: Duration,
    ) -> Result<TaskLease, TaskStoreError> {
        let _guard = self
            .operation
            .lock()
            .map_err(|_| TaskStoreError::Unavailable)?;
        if invalid_identifier(owner_id, 256) || ttl.is_zero() || now.checked_add(ttl).is_none() {
            return Err(TaskStoreError::InvalidRequest);
        }
        let (attempt, fencing_token) = {
            let state = self
                .memory
                .state
                .lock()
                .map_err(|_| TaskStoreError::Unavailable)?;
            let task = state.tasks.get(task_id).ok_or(TaskStoreError::NotFound)?;
            if task.snapshot.state.blocks_new_attempt() {
                return Err(TaskStoreError::AlreadyTerminal);
            }
            if task
                .lease
                .as_ref()
                .is_some_and(|lease| now < lease.expires_at)
            {
                return Err(TaskStoreError::LeaseBusy);
            }
            (
                task.snapshot
                    .attempt
                    .checked_add(1)
                    .ok_or(TaskStoreError::InvalidRequest)?,
                task.snapshot
                    .fencing_token
                    .checked_add(1)
                    .ok_or(TaskStoreError::InvalidRequest)?,
            )
        };
        self.append(&[
            "L".into(),
            task_id.into(),
            owner_id.into(),
            unix_millis().to_string(),
        ])?;
        let lease = self.memory.acquire_lease(task_id, owner_id, now, ttl)?;
        debug_assert_eq!(lease.attempt, attempt);
        debug_assert_eq!(lease.fencing_token, fencing_token);
        Ok(lease)
    }

    fn heartbeat(
        &self,
        lease: &TaskLease,
        now: Instant,
        ttl: Duration,
    ) -> Result<TaskLease, TaskStoreError> {
        let _guard = self
            .operation
            .lock()
            .map_err(|_| TaskStoreError::Unavailable)?;
        if ttl.is_zero() || now.checked_add(ttl).is_none() {
            return Err(TaskStoreError::InvalidRequest);
        }
        {
            let state = self
                .memory
                .state
                .lock()
                .map_err(|_| TaskStoreError::Unavailable)?;
            let task = state
                .tasks
                .get(&lease.task_id)
                .ok_or(TaskStoreError::NotFound)?;
            if !InMemoryTaskStore::lease_matches(task, lease, now) {
                return Err(TaskStoreError::LeaseLost);
            }
        }
        self.append(&["H".into(), lease.task_id.clone(), unix_millis().to_string()])?;
        self.memory.heartbeat(lease, now, ttl)
    }

    fn complete(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        now: Instant,
    ) -> Result<TaskSnapshot, TaskStoreError> {
        self.complete_with_result(lease, terminal_state, None, now)
    }

    fn complete_with_result(
        &self,
        lease: &TaskLease,
        terminal_state: TaskState,
        result_reference: Option<String>,
        now: Instant,
    ) -> Result<TaskSnapshot, TaskStoreError> {
        let _guard = self
            .operation
            .lock()
            .map_err(|_| TaskStoreError::Unavailable)?;
        if !terminal_state.is_terminal_result()
            || result_reference
                .as_deref()
                .is_some_and(|value| invalid_identifier(value, 512))
        {
            return Err(if terminal_state.is_terminal_result() {
                TaskStoreError::InvalidRequest
            } else {
                TaskStoreError::InvalidTransition
            });
        }
        {
            let state = self
                .memory
                .state
                .lock()
                .map_err(|_| TaskStoreError::Unavailable)?;
            let task = state
                .tasks
                .get(&lease.task_id)
                .ok_or(TaskStoreError::NotFound)?;
            if !InMemoryTaskStore::lease_matches(task, lease, now) {
                return Err(TaskStoreError::LeaseLost);
            }
        }
        let updated_at_unix_ms = unix_millis();
        self.append(&[
            "X".into(),
            lease.task_id.clone(),
            lease.owner_id.clone(),
            task_state_code(terminal_state),
            result_reference.clone().unwrap_or_default(),
            updated_at_unix_ms.to_string(),
        ])?;
        self.memory.complete_with_result_at(
            lease,
            terminal_state,
            result_reference,
            now,
            updated_at_unix_ms,
        )
    }

    fn claim_outbox(
        &self,
        owner_id: &str,
        now: Instant,
        ttl: Duration,
        limit: usize,
    ) -> Result<Vec<OutboxLease>, TaskStoreError> {
        let _guard = self
            .operation
            .lock()
            .map_err(|_| TaskStoreError::Unavailable)?;
        self.memory.claim_outbox(owner_id, now, ttl, limit)
    }

    fn ack_outbox(&self, lease: &OutboxLease, now: Instant) -> Result<(), TaskStoreError> {
        let _guard = self
            .operation
            .lock()
            .map_err(|_| TaskStoreError::Unavailable)?;
        {
            let state = self
                .memory
                .state
                .lock()
                .map_err(|_| TaskStoreError::Unavailable)?;
            let entry = state
                .outbox
                .get(&lease.event_id)
                .ok_or(TaskStoreError::NotFound)?;
            if entry.record.published {
                return Ok(());
            }
            if entry.lease.as_ref() != Some(lease) || now >= lease.expires_at {
                return Err(TaskStoreError::LeaseLost);
            }
        }
        self.append(&["A".into(), lease.event_id.clone()])?;
        self.memory.ack_outbox(lease, now)
    }
}

fn replay_task_record(state: &mut StoreState, line: &str) -> Result<(), TaskStoreError> {
    let fields = line
        .split('|')
        .map(|field| hex_decode(field).ok_or(TaskStoreError::Unavailable))
        .collect::<Result<Vec<_>, _>>()?;
    let text = fields
        .iter()
        .map(|field| String::from_utf8(field.clone()).map_err(|_| TaskStoreError::Unavailable))
        .collect::<Result<Vec<_>, _>>()?;
    let now = Instant::now();
    match text.first().map(String::as_str) {
        Some("C") if text.len() == 7 || text.len() == 8 => {
            let task_id = text[1].clone();
            let created_at_unix_ms = text
                .get(7)
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(unix_millis);
            let snapshot = TaskSnapshot {
                task_id: task_id.clone(),
                request_id: text[2].clone(),
                tenant_id: text[3].clone(),
                idempotency_key: text[4].clone(),
                request_fingerprint: text[5].clone(),
                policy_version: text[6].clone(),
                state: TaskState::Accepted,
                attempt: 0,
                fencing_token: 0,
                created_at: now,
                updated_at: now,
                created_at_unix_ms,
                updated_at_unix_ms: created_at_unix_ms,
                result_reference: None,
            };
            state.next_task_id = state.next_task_id.max(parse_sequence(&task_id));
            InMemoryTaskStore::append_transition_at(
                state,
                &snapshot,
                None,
                None,
                now,
                created_at_unix_ms,
            );
            InMemoryTaskStore::append_outbox(state, &snapshot, OutboxEventKind::TaskAccepted);
            state.idempotency.insert(
                (snapshot.tenant_id.clone(), snapshot.idempotency_key.clone()),
                task_id.clone(),
            );
            state.tasks.insert(
                task_id,
                TaskEntry {
                    snapshot,
                    lease: None,
                },
            );
        }
        Some("L") if text.len() == 3 || text.len() == 4 => {
            let task = state
                .tasks
                .get_mut(&text[1])
                .ok_or(TaskStoreError::Unavailable)?;
            let previous = task.snapshot.state;
            task.snapshot.state = TaskState::Running;
            task.snapshot.attempt = task
                .snapshot
                .attempt
                .checked_add(1)
                .ok_or(TaskStoreError::Unavailable)?;
            task.snapshot.fencing_token = task
                .snapshot
                .fencing_token
                .checked_add(1)
                .ok_or(TaskStoreError::Unavailable)?;
            let updated_at_unix_ms = text
                .get(3)
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(unix_millis);
            task.snapshot.updated_at = now;
            task.snapshot.updated_at_unix_ms = updated_at_unix_ms;
            task.lease = None;
            let snapshot = task.snapshot.clone();
            InMemoryTaskStore::append_transition_at(
                state,
                &snapshot,
                Some(previous),
                Some(text[2].clone()),
                now,
                updated_at_unix_ms,
            );
            InMemoryTaskStore::append_outbox(state, &snapshot, OutboxEventKind::TaskStarted);
        }
        Some("H") if text.len() == 2 || text.len() == 3 => {
            let task = state
                .tasks
                .get_mut(&text[1])
                .ok_or(TaskStoreError::Unavailable)?;
            task.snapshot.updated_at = now;
            task.snapshot.updated_at_unix_ms = text
                .get(2)
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(unix_millis);
            task.lease = None;
        }
        Some("X") if text.len() == 4 || text.len() == 6 => {
            let terminal = parse_task_state(&text[3])?;
            if !terminal.is_terminal_result() {
                return Err(TaskStoreError::Unavailable);
            }
            let task = state
                .tasks
                .get_mut(&text[1])
                .ok_or(TaskStoreError::Unavailable)?;
            let previous = task.snapshot.state;
            task.snapshot.state = terminal;
            let updated_at_unix_ms = text
                .get(5)
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(unix_millis);
            let result_reference = match text.get(4).filter(|value| !value.is_empty()) {
                None => None,
                Some(value) if invalid_identifier(value, 512) => {
                    return Err(TaskStoreError::Unavailable);
                }
                Some(value) => Some(value.clone()),
            };
            task.snapshot.updated_at = now;
            task.snapshot.updated_at_unix_ms = updated_at_unix_ms;
            task.snapshot.result_reference = result_reference;
            task.lease = None;
            let snapshot = task.snapshot.clone();
            InMemoryTaskStore::append_transition_at(
                state,
                &snapshot,
                Some(previous),
                Some(text[2].clone()),
                now,
                updated_at_unix_ms,
            );
            InMemoryTaskStore::append_outbox(state, &snapshot, OutboxEventKind::TaskCompleted);
        }
        Some("A") if text.len() == 2 => {
            let entry = state
                .outbox
                .get_mut(&text[1])
                .ok_or(TaskStoreError::Unavailable)?;
            entry.record.published = true;
            entry.lease = None;
        }
        _ => return Err(TaskStoreError::Unavailable),
    }
    Ok(())
}

fn task_state_code(state: TaskState) -> String {
    match state {
        TaskState::Accepted => "0",
        TaskState::Running => "1",
        TaskState::Succeeded => "2",
        TaskState::Partial => "3",
        TaskState::Cancelled => "4",
        TaskState::Failed => "5",
        TaskState::DeadLettered => "6",
    }
    .into()
}

fn parse_task_state(value: &str) -> Result<TaskState, TaskStoreError> {
    match value {
        "0" => Ok(TaskState::Accepted),
        "1" => Ok(TaskState::Running),
        "2" => Ok(TaskState::Succeeded),
        "3" => Ok(TaskState::Partial),
        "4" => Ok(TaskState::Cancelled),
        "5" => Ok(TaskState::Failed),
        "6" => Ok(TaskState::DeadLettered),
        _ => Err(TaskStoreError::Unavailable),
    }
}

fn parse_sequence(value: &str) -> u64 {
    value
        .rsplit('-')
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn hex_encode(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)? as u8;
            let low = (pair[1] as char).to_digit(16)? as u8;
            Some((high << 4) | low)
        })
        .collect()
}

fn invalid_identifier(value: &str, max_bytes: usize) -> bool {
    value.is_empty()
        || value.len() > max_bytes
        || value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_request(now: Instant, fingerprint: &str) -> TaskCreateRequest {
        TaskCreateRequest::new(
            "request-1",
            "tenant-a",
            "idem-1",
            fingerprint,
            "policy-v1",
            now,
        )
        .expect("valid task request")
    }

    #[test]
    fn duplicate_idempotency_returns_existing_and_conflict_is_rejected() {
        let store = InMemoryTaskStore::new();
        let now = Instant::now();
        let first = store
            .create_or_get(create_request(now, "h:first"))
            .expect("task created");
        let duplicate = store
            .create_or_get(create_request(now, "h:first"))
            .expect("duplicate resolved");
        assert!(matches!(first, IdempotencyDecision::Created(_)));
        assert!(matches!(duplicate, IdempotencyDecision::Existing(_)));
        assert_eq!(
            store.create_or_get(create_request(now, "h:other")),
            Err(TaskStoreError::IdempotencyConflict)
        );
    }

    #[test]
    fn stale_worker_is_fenced_and_terminal_transition_is_monotonic() {
        let store = InMemoryTaskStore::new();
        let start = Instant::now();
        let task = match store
            .create_or_get(create_request(start, "h:first"))
            .expect("task created")
        {
            IdempotencyDecision::Created(snapshot) => snapshot,
            IdempotencyDecision::Existing(_) => panic!("expected new task"),
        };
        let first = store
            .acquire_lease(task.task_id(), "worker-a", start, Duration::from_secs(1))
            .expect("first lease");
        let second = store
            .acquire_lease(
                task.task_id(),
                "worker-b",
                start + Duration::from_secs(2),
                Duration::from_secs(1),
            )
            .expect("recovery lease");
        assert!(second.fencing_token > first.fencing_token);
        assert_eq!(
            store.complete(&first, TaskState::Succeeded, start + Duration::from_secs(2)),
            Err(TaskStoreError::LeaseLost)
        );
        let completed = store
            .complete(
                &second,
                TaskState::Succeeded,
                start + Duration::from_secs(2),
            )
            .expect("current worker completes");
        assert_eq!(completed.state(), TaskState::Succeeded);
        assert_eq!(
            store.acquire_lease(
                task.task_id(),
                "worker-c",
                start + Duration::from_secs(3),
                Duration::from_secs(1),
            ),
            Err(TaskStoreError::AlreadyTerminal)
        );
    }

    #[test]
    fn failed_task_can_retry_and_then_be_dead_lettered() {
        let store = InMemoryTaskStore::new();
        let start = Instant::now();
        let task = match store
            .create_or_get(create_request(start, "h:first"))
            .expect("task created")
        {
            IdempotencyDecision::Created(snapshot) => snapshot,
            IdempotencyDecision::Existing(_) => panic!("expected new task"),
        };
        let first = store
            .acquire_lease(task.task_id(), "worker-a", start, Duration::from_secs(1))
            .expect("first lease");
        let failed = store
            .complete(&first, TaskState::Failed, start + Duration::from_millis(1))
            .expect("failed attempt persisted");
        assert_eq!(failed.state(), TaskState::Failed);
        let second = store
            .acquire_lease(
                task.task_id(),
                "worker-b",
                start + Duration::from_secs(2),
                Duration::from_secs(1),
            )
            .expect("retry lease");
        assert_eq!(second.attempt, 2);
        let dead_lettered = store
            .complete(
                &second,
                TaskState::DeadLettered,
                start + Duration::from_secs(2),
            )
            .expect("dead letter persisted");
        assert_eq!(dead_lettered.state(), TaskState::DeadLettered);
    }

    #[test]
    fn outbox_claims_are_fenced_and_acknowledge_only_after_publish() {
        let store = InMemoryTaskStore::new();
        let start = Instant::now();
        let task = match store
            .create_or_get(create_request(start, "h:first"))
            .expect("task created")
        {
            IdempotencyDecision::Created(snapshot) => snapshot,
            IdempotencyDecision::Existing(_) => panic!("expected new task"),
        };
        let claims = store
            .claim_outbox("publisher-a", start, Duration::from_secs(1), 1)
            .expect("claim accepted");
        assert_eq!(claims.len(), 1);
        let stale = store
            .claim_outbox(
                "publisher-b",
                start + Duration::from_secs(2),
                Duration::from_secs(1),
                1,
            )
            .expect("expired claim recovered");
        assert_eq!(stale[0].event_id, claims[0].event_id);
        assert_eq!(
            store.ack_outbox(&claims[0], start + Duration::from_secs(2)),
            Err(TaskStoreError::LeaseLost)
        );
        store
            .ack_outbox(&stale[0], start + Duration::from_secs(2))
            .expect("current publisher acknowledges");
        assert!(store
            .outbox()
            .iter()
            .any(|event| { event.task_id == task.task_id() && event.published }));
    }

    #[test]
    fn transitions_and_snapshots_contain_no_payload_fields() {
        let store = InMemoryTaskStore::new();
        let now = Instant::now();
        let task = match store
            .create_or_get(create_request(now, "h:query"))
            .expect("task created")
        {
            IdempotencyDecision::Created(snapshot) => snapshot,
            IdempotencyDecision::Existing(_) => panic!("expected new task"),
        };
        let transitions = store.transitions(task.task_id());
        assert_eq!(transitions.len(), 1);
        assert_eq!(transitions[0].to, TaskState::Accepted);
        assert!(!format!("{task:?}").contains("raw query"));
    }

    #[test]
    fn file_store_recovers_idempotency_and_terminal_state_after_reopen() {
        let path = std::env::temp_dir().join(format!(
            "aginix-task-store-{}-{}.journal",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let now = Instant::now();
        let task_id;
        let created_at_unix_ms;
        let completed_at_unix_ms;
        {
            let store = FileTaskStore::open(&path).expect("journal opens");
            let task = match store
                .create_or_get(create_request(now, "h:file"))
                .expect("task accepted")
            {
                IdempotencyDecision::Created(snapshot) => snapshot,
                IdempotencyDecision::Existing(_) => panic!("expected created task"),
            };
            task_id = task.task_id().to_owned();
            created_at_unix_ms = task.created_at_unix_ms();
            let lease = store
                .acquire_lease(&task_id, "worker-a", now, Duration::from_secs(30))
                .expect("lease acquired");
            let completed = store
                .complete_with_result(
                    &lease,
                    TaskState::Succeeded,
                    Some("result/object-001".into()),
                    now + Duration::from_millis(1),
                )
                .expect("terminal state persisted");
            completed_at_unix_ms = completed.updated_at_unix_ms();
            assert_eq!(completed.result_reference(), Some("result/object-001"));
        }
        {
            let store = FileTaskStore::open(&path).expect("journal reopens");
            let recovered = store.get(&task_id).expect("task recovered");
            assert_eq!(recovered.state(), TaskState::Succeeded);
            assert_eq!(recovered.attempt(), 1);
            assert_eq!(recovered.result_reference(), Some("result/object-001"));
            assert_eq!(recovered.created_at_unix_ms(), created_at_unix_ms);
            assert_eq!(recovered.updated_at_unix_ms(), completed_at_unix_ms);
            assert!(matches!(
                store.create_or_get(create_request(now, "h:file")),
                Ok(IdempotencyDecision::Existing(_))
            ));
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn explicit_recovery_reclaims_an_orphaned_lock() {
        let path = std::env::temp_dir().join(format!(
            "aginix-task-recovery-{}-{}.journal",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let lock_path = format!("{}.lock", path.display());
        std::fs::write(&lock_path, b"orphaned owner").expect("orphan lock is created");
        let store = FileTaskStore::recover_after_owner_stop(&path).expect("lock is reclaimed");
        assert!(store.get("missing").is_err());
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(lock_path);
    }
}
