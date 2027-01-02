use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rand::RngCore;

use crate::{
    AdapterError, AdapterErrorKind, AginixError, BoxFuture, CancellationToken, DependencyOutcome,
    EncryptedSecretProtector, GitHubAccessToken, GitHubOAuthFlow, GitHubOAuthTransport,
    GitHubRevokeOutbox, GitHubSecretProvider, OAuthStateProtector, OAuthStateStore,
    OperationalMetrics, RedisCommandClient, RedisCommandRequest, RedisConnectionConfig, RedisValue,
    Result,
};

/// Maximum exact integer representable in Redis Lua 5.1 IEEE-754 double numbers (`2^53 - 1`).
const MAX_LUA_SAFE_INT: u64 = 9_007_199_254_740_991;
const MAX_KEY_PREFIX_BYTES: usize = 128;
const MAX_PENDING_LIMIT: usize = 1_000_000;
const MAX_INITIAL_GRACE: Duration = Duration::from_secs(300);
const MAX_LEASE_TTL: Duration = Duration::from_secs(3_600);
const MAX_RETRY_ATTEMPTS: u32 = 100;
const MAX_BACKOFF_SECS: u64 = 86_400;
const MAX_BACKOFF: Duration = Duration::from_secs(MAX_BACKOFF_SECS);
const MAX_DEAD_LETTER_TTL: Duration = Duration::from_secs(30 * 86_400);
const MAX_DEAD_LETTER_ITEMS: usize = 1_000_000;
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(3_600);
const MAX_BATCH_SIZE: usize = 64;
const OUTBOX_RECORD_VERSION: &str = "v2";
const MAX_BACKOFF_SHIFT: u32 = 20;

const ENQUEUE_SCRIPT: &str = r#"
redis.replicate_commands();
local due_key = KEYS[1]
local inflight_key = KEYS[2]
local data_key = KEYS[3]
local leases_key = KEYS[4]
local record_id = ARGV[1]
local payload = ARGV[2]
local due_ms = tonumber(ARGV[3])
local max_pending = tonumber(ARGV[4])
if not due_ms or not max_pending or max_pending < 1 then
  return redis.error_reply('ERR invalid enqueue arguments')
end
if redis.call('HLEN', data_key) >= max_pending then
  return 0
end
redis.call('HSET', data_key, record_id, payload)
redis.call('ZREM', inflight_key, record_id)
redis.call('HDEL', leases_key, record_id)
redis.call('ZADD', due_key, due_ms, record_id)
return 1
"#;

const ACK_SCRIPT: &str = r#"
redis.replicate_commands();
local due_key = KEYS[1]
local inflight_key = KEYS[2]
local data_key = KEYS[3]
local leases_key = KEYS[4]
local record_id = ARGV[1]
redis.call('ZREM', due_key, record_id)
redis.call('ZREM', inflight_key, record_id)
redis.call('HDEL', data_key, record_id)
redis.call('HDEL', leases_key, record_id)
return 1
"#;

const CLAIM_SCRIPT: &str = r#"
redis.replicate_commands();
local due_key = KEYS[1]
local inflight_key = KEYS[2]
local data_key = KEYS[3]
local dlq_key = KEYS[4]
local leases_key = KEYS[5]
local seq_key = KEYS[6]
local dlq_data_key = KEYS[7]
local now_ms = tonumber(ARGV[1])
local lease_expires_ms = tonumber(ARGV[2])
local batch_size = tonumber(ARGV[3])
local max_attempts = tonumber(ARGV[4])
local dlq_ttl_ms = tonumber(ARGV[5])
local dlq_max_items = tonumber(ARGV[6])
if not now_ms or not lease_expires_ms or not batch_size or batch_size < 1 or not max_attempts or max_attempts < 1 or not dlq_ttl_ms or dlq_ttl_ms < 1 or not dlq_max_items or dlq_max_items < 1 then
  return redis.error_reply('ERR invalid claim arguments')
end

local function move_to_dlq(id)
  local existing = redis.call('HGET', data_key, id)
  redis.call('ZREM', due_key, id)
  redis.call('ZREM', inflight_key, id)
  redis.call('HDEL', data_key, id)
  redis.call('HDEL', leases_key, id)
  redis.call('ZADD', dlq_key, now_ms, id)
  if existing then
    redis.call('HSET', dlq_data_key, id, existing)
  end
  local card = redis.call('ZCARD', dlq_key)
  if card > dlq_max_items then
    local evicted = redis.call('ZRANGE', dlq_key, 0, card - dlq_max_items - 1)
    for _, old_id in ipairs(evicted) do
      redis.call('HDEL', dlq_data_key, old_id)
    end
    redis.call('ZREMRANGEBYRANK', dlq_key, 0, card - dlq_max_items - 1)
  end
  redis.call('PEXPIRE', dlq_key, dlq_ttl_ms)
  redis.call('PEXPIRE', dlq_data_key, dlq_ttl_ms)
end

local claimed = {}
local count = 0
local reclaimed_dlq_count = 0
local seen = {}

local expired = redis.call('ZRANGEBYSCORE', inflight_key, '-inf', now_ms, 'LIMIT', 0, batch_size)
for _, id in ipairs(expired) do
  local payload = redis.call('HGET', data_key, id)
  if payload then
    local version, attempt_str, rest = string.match(payload, '^([^|]+)|(%d+)|(.*)$')
    local attempt = attempt_str and tonumber(attempt_str) or nil
    if version ~= 'v2' or not attempt then
      move_to_dlq(id)
      reclaimed_dlq_count = reclaimed_dlq_count + 1
    else
      local new_attempt = attempt + 1
      if new_attempt >= max_attempts then
        move_to_dlq(id)
        reclaimed_dlq_count = reclaimed_dlq_count + 1
      else
        local updated_payload = version .. '|' .. tostring(new_attempt) .. '|' .. rest
        redis.call('HSET', data_key, id, updated_payload)
        redis.call('ZREM', due_key, id)
        redis.call('ZADD', inflight_key, lease_expires_ms, id)
        local lease_token = tostring(redis.call('INCR', seq_key))
        redis.call('HSET', leases_key, id, lease_token)
        claimed[#claimed + 1] = id
        claimed[#claimed + 1] = updated_payload
        claimed[#claimed + 1] = lease_token
        seen[id] = true
        count = count + 1
      end
    end
  else
    redis.call('ZREM', due_key, id)
    redis.call('ZREM', inflight_key, id)
    redis.call('HDEL', leases_key, id)
  end
end

if count < batch_size then
  local remaining = batch_size - count
  local due = redis.call('ZRANGEBYSCORE', due_key, '-inf', now_ms, 'LIMIT', 0, remaining)
  for _, id in ipairs(due) do
    if not seen[id] then
      local payload = redis.call('HGET', data_key, id)
      if payload then
        redis.call('ZREM', due_key, id)
        redis.call('ZADD', inflight_key, lease_expires_ms, id)
        local lease_token = tostring(redis.call('INCR', seq_key))
        redis.call('HSET', leases_key, id, lease_token)
        claimed[#claimed + 1] = id
        claimed[#claimed + 1] = payload
        claimed[#claimed + 1] = lease_token
        seen[id] = true
        count = count + 1
      else
        redis.call('ZREM', due_key, id)
        redis.call('ZREM', inflight_key, id)
        redis.call('HDEL', leases_key, id)
      end
    end
  end
end

return {claimed, reclaimed_dlq_count}
"#;

const RESCHEDULE_SCRIPT: &str = r#"
redis.replicate_commands();
local due_key = KEYS[1]
local inflight_key = KEYS[2]
local data_key = KEYS[3]
local dlq_key = KEYS[4]
local leases_key = KEYS[5]
local dlq_data_key = KEYS[6]
local record_id = ARGV[1]
local lease_token = ARGV[2]
local updated_payload = ARGV[3]
local next_attempt = tonumber(ARGV[4])
local max_attempts = tonumber(ARGV[5])
local next_due_ms = tonumber(ARGV[6])
local now_ms = tonumber(ARGV[7])
local dlq_ttl_ms = tonumber(ARGV[8])
local dlq_max_items = tonumber(ARGV[9])
if not lease_token or lease_token == '' or not next_attempt or not max_attempts or not next_due_ms or not now_ms or not dlq_ttl_ms or not dlq_max_items or dlq_max_items < 1 then
  return redis.error_reply('ERR invalid reschedule arguments')
end
local current_lease = redis.call('HGET', leases_key, record_id)
if current_lease ~= lease_token then
  return 'stale_lease'
end
redis.call('HDEL', leases_key, record_id)
redis.call('ZREM', inflight_key, record_id)
redis.call('ZREM', due_key, record_id)
if redis.call('HEXISTS', data_key, record_id) == 0 then
  return 'missing'
end
if next_attempt >= max_attempts then
  local existing = redis.call('HGET', data_key, record_id)
  redis.call('HDEL', data_key, record_id)
  redis.call('ZADD', dlq_key, now_ms, record_id)
  if existing then
    local ver, _, rest = string.match(existing, '^([^|]+)|(%d+)|(.*)$')
    if ver == 'v2' and rest then
      redis.call('HSET', dlq_data_key, record_id, 'v2|' .. tostring(next_attempt) .. '|' .. rest)
    else
      redis.call('HSET', dlq_data_key, record_id, existing)
    end
  end
  local card = redis.call('ZCARD', dlq_key)
  if card > dlq_max_items then
    local evicted = redis.call('ZRANGE', dlq_key, 0, card - dlq_max_items - 1)
    for _, old_id in ipairs(evicted) do
      redis.call('HDEL', dlq_data_key, old_id)
    end
    redis.call('ZREMRANGEBYRANK', dlq_key, 0, card - dlq_max_items - 1)
  end
  redis.call('PEXPIRE', dlq_key, dlq_ttl_ms)
  redis.call('PEXPIRE', dlq_data_key, dlq_ttl_ms)
  return 'dead_letter'
else
  redis.call('HSET', data_key, record_id, updated_payload)
  redis.call('ZADD', due_key, next_due_ms, record_id)
  return 'rescheduled'
end
"#;

const LIST_DLQ_SCRIPT: &str = r#"
redis.replicate_commands();
local dlq_key = KEYS[1]
local dlq_data_key = KEYS[2]
local limit = tonumber(ARGV[1])
if not limit or limit < 1 then
  return redis.error_reply('ERR invalid dlq list limit')
end
local raw = redis.call('ZREVRANGE', dlq_key, 0, limit - 1, 'WITHSCORES')
local out = {}
for i = 1, #raw, 2 do
  local id = raw[i]
  local score = raw[i + 1]
  local payload = redis.call('HGET', dlq_data_key, id)
  local attempt = ''
  local enqueued = ''
  local replayable = '0'
  if payload then
    local version, attempt_str, enq_str = string.match(payload, '^([^|]+)|(%d+)|(%d+)|')
    if version == 'v2' and attempt_str and enq_str then
      attempt = attempt_str
      enqueued = enq_str
      replayable = '1'
    end
  end
  out[#out + 1] = id
  out[#out + 1] = score
  out[#out + 1] = attempt
  out[#out + 1] = enqueued
  out[#out + 1] = replayable
end
return out
"#;

const REPLAY_DLQ_SCRIPT: &str = r#"
redis.replicate_commands();
local due_key = KEYS[1]
local data_key = KEYS[2]
local dlq_key = KEYS[3]
local dlq_data_key = KEYS[4]
local record_id = ARGV[1]
local now_ms = tonumber(ARGV[2])
local max_pending = tonumber(ARGV[3])
if not record_id or record_id == '' or not now_ms or not max_pending or max_pending < 1 then
  return redis.error_reply('ERR invalid replay arguments')
end
local score = redis.call('ZSCORE', dlq_key, record_id)
if not score then
  return 'not_found'
end
local payload = redis.call('HGET', dlq_data_key, record_id)
if not payload then
  return 'no_payload'
end
local version, _, rest = string.match(payload, '^([^|]+)|(%d+)|(.*)$')
if version ~= 'v2' or not rest then
  return 'no_payload'
end
if redis.call('HLEN', data_key) >= max_pending then
  return 'full'
end
local reset_payload = 'v2|0|' .. rest
redis.call('HSET', data_key, record_id, reset_payload)
redis.call('ZADD', due_key, now_ms, record_id)
redis.call('ZREM', dlq_key, record_id)
redis.call('HDEL', dlq_data_key, record_id)
return 'replayed'
"#;

const PURGE_DLQ_SCRIPT: &str = r#"
redis.replicate_commands();
local dlq_key = KEYS[1]
local dlq_data_key = KEYS[2]
local record_id = ARGV[1]
if not record_id or record_id == '' then
  return redis.error_reply('ERR invalid purge arguments')
end
local removed = redis.call('ZREM', dlq_key, record_id)
redis.call('HDEL', dlq_data_key, record_id)
return removed
"#;

/// Bounded policy controlling [`RedisGitHubRevokeOutbox`] storage, leases, retries, and dead-letter
/// retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisRevokeOutboxPolicy {
    /// Redis key prefix embedded in the Cluster hash tag `{<key_prefix>:revoke}`.
    pub key_prefix: String,
    /// Maximum number of pending records allowed in the outbox before `enqueue` fails closed.
    pub max_pending: usize,
    /// Initial grace delay before background workers may claim a newly enqueued record, preventing
    /// multi-replica races with in-progress foreground logout revocation (`0..=300s`).
    pub initial_grace: Duration,
    /// Lease duration granted to a worker claiming a record before another replica may reclaim it.
    pub lease_ttl: Duration,
    /// Maximum number of failed attempts before moving a record to the dead-letter set.
    pub retry_max_attempts: u32,
    /// Base delay for exponential retry backoff.
    pub base_backoff: Duration,
    /// Upper bound for exponential retry backoff.
    pub max_backoff: Duration,
    /// Retention TTL applied to the dead-letter sorted set.
    pub dead_letter_ttl: Duration,
    /// Maximum number of dead-letter record IDs retained in Redis.
    pub dead_letter_max_items: usize,
    /// Polling interval used by [`GitHubRevokeWorker::spawn`].
    pub poll_interval: Duration,
    /// Maximum number of records claimed in one atomic Lua call.
    pub batch_size: usize,
}

impl RedisRevokeOutboxPolicy {
    /// Creates a policy with production-safe bounded defaults for `key_prefix`.
    pub fn new(key_prefix: impl Into<String>) -> Self {
        Self {
            key_prefix: key_prefix.into(),
            max_pending: 10_000,
            initial_grace: Duration::from_secs(5),
            lease_ttl: Duration::from_secs(30),
            retry_max_attempts: 10,
            base_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(300),
            dead_letter_ttl: Duration::from_secs(7 * 86_400),
            dead_letter_max_items: 10_000,
            poll_interval: Duration::from_secs(2),
            batch_size: 16,
        }
    }

    /// Sets the maximum number of pending records allowed before `enqueue` fails closed.
    pub fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    /// Sets the initial grace delay before background workers may claim a newly enqueued record.
    ///
    /// [`Duration::ZERO`] is valid and makes newly enqueued records immediately claimable.
    pub fn with_initial_grace(mut self, initial_grace: Duration) -> Self {
        self.initial_grace = initial_grace;
        self
    }

    /// Sets the worker claim lease TTL.
    pub fn with_lease_ttl(mut self, lease_ttl: Duration) -> Self {
        self.lease_ttl = lease_ttl;
        self
    }

    /// Sets the maximum number of failed attempts before moving a record to the dead-letter set.
    pub fn with_retry_max_attempts(mut self, retry_max_attempts: u32) -> Self {
        self.retry_max_attempts = retry_max_attempts;
        self
    }

    /// Sets both base and maximum exponential backoff durations.
    pub fn with_backoff(mut self, base_backoff: Duration, max_backoff: Duration) -> Self {
        self.base_backoff = base_backoff;
        self.max_backoff = max_backoff;
        self
    }

    /// Sets the base exponential backoff duration.
    pub fn with_base_backoff(mut self, base_backoff: Duration) -> Self {
        self.base_backoff = base_backoff;
        self
    }

    /// Sets the maximum exponential backoff duration.
    pub fn with_max_backoff(mut self, max_backoff: Duration) -> Self {
        self.max_backoff = max_backoff;
        self
    }

    /// Sets the dead-letter retention TTL.
    pub fn with_dead_letter_ttl(mut self, dead_letter_ttl: Duration) -> Self {
        self.dead_letter_ttl = dead_letter_ttl;
        self
    }

    /// Sets the maximum number of retained dead-letter record IDs.
    pub fn with_dead_letter_max_items(mut self, dead_letter_max_items: usize) -> Self {
        self.dead_letter_max_items = dead_letter_max_items;
        self
    }

    /// Sets the background worker polling interval.
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Sets the maximum number of records claimed per poll cycle.
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size;
        self
    }

    /// Validates all prefix characters, capacity bounds, and Lua millisecond safety limits.
    pub fn validate(&self) -> Result<()> {
        validate_key_prefix(&self.key_prefix)?;
        if self.max_pending == 0 || self.max_pending > MAX_PENDING_LIMIT {
            return Err(AginixError::InvalidRequest(format!(
                "revoke outbox max_pending must be within 1..={MAX_PENDING_LIMIT}"
            )));
        }
        if self.initial_grace > MAX_INITIAL_GRACE {
            return Err(AginixError::InvalidRequest(
                "revoke outbox initial_grace must not exceed 300s".into(),
            ));
        }
        if !self.initial_grace.is_zero() {
            let _ = duration_to_lua_ms(self.initial_grace, "revoke outbox initial_grace")?;
        }
        let _ = duration_to_lua_ms(self.lease_ttl, "revoke outbox lease_ttl")?;
        if self.lease_ttl > MAX_LEASE_TTL {
            return Err(AginixError::InvalidRequest(
                "revoke outbox lease_ttl must not exceed 3600s".into(),
            ));
        }
        if self.retry_max_attempts == 0 || self.retry_max_attempts > MAX_RETRY_ATTEMPTS {
            return Err(AginixError::InvalidRequest(format!(
                "revoke outbox retry_max_attempts must be within 1..={MAX_RETRY_ATTEMPTS}"
            )));
        }
        let base_ms = duration_to_lua_ms(self.base_backoff, "revoke outbox base_backoff")?;
        if self.base_backoff > MAX_BACKOFF {
            return Err(AginixError::InvalidRequest(format!(
                "revoke outbox base_backoff must not exceed {MAX_BACKOFF_SECS}s"
            )));
        }
        let max_ms = duration_to_lua_ms(self.max_backoff, "revoke outbox max_backoff")?;
        if self.max_backoff > MAX_BACKOFF {
            return Err(AginixError::InvalidRequest(format!(
                "revoke outbox max_backoff must not exceed {MAX_BACKOFF_SECS}s"
            )));
        }
        if max_ms < base_ms || self.max_backoff < self.base_backoff {
            return Err(AginixError::InvalidRequest(
                "revoke outbox max_backoff must be at least base_backoff".into(),
            ));
        }
        let _ = duration_to_lua_ms(self.dead_letter_ttl, "revoke outbox dead_letter_ttl")?;
        if self.dead_letter_ttl > MAX_DEAD_LETTER_TTL {
            return Err(AginixError::InvalidRequest(
                "revoke outbox dead_letter_ttl must not exceed 30 days".into(),
            ));
        }
        if self.dead_letter_max_items == 0 || self.dead_letter_max_items > MAX_DEAD_LETTER_ITEMS {
            return Err(AginixError::InvalidRequest(format!(
                "revoke outbox dead_letter_max_items must be within 1..={MAX_DEAD_LETTER_ITEMS}"
            )));
        }
        let _ = duration_to_lua_ms(self.poll_interval, "revoke outbox poll_interval")?;
        if self.poll_interval > MAX_POLL_INTERVAL {
            return Err(AginixError::InvalidRequest(
                "revoke outbox poll_interval must not exceed 3600s".into(),
            ));
        }
        if self.batch_size == 0 || self.batch_size > MAX_BATCH_SIZE {
            return Err(AginixError::InvalidRequest(format!(
                "revoke outbox batch_size must be within 1..={MAX_BATCH_SIZE}"
            )));
        }
        Ok(())
    }
}

/// One decrypted GitHub token revocation record claimed under a bounded, fenced Redis lease.
pub struct ClaimedRevokeRecord {
    record_id: String,
    attempt: u32,
    enqueued_at_unix_ms: u64,
    lease_token: String,
    token: GitHubAccessToken,
}

impl ClaimedRevokeRecord {
    /// Returns the opaque lowercase ASCII hex record identifier.
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// Returns the number of prior failed or expired-lease attempts recorded before this claim.
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Returns the original enqueue timestamp in Unix milliseconds, authenticated via AES-256-GCM
    /// AAD.
    pub fn enqueued_at_unix_ms(&self) -> u64 {
        self.enqueued_at_unix_ms
    }

    /// Returns the strictly monotonic Redis fencing token issued for this claim lease.
    pub fn lease_token(&self) -> &str {
        &self.lease_token
    }

    /// Returns the decrypted GitHub access token pending remote revocation.
    pub fn token(&self) -> &GitHubAccessToken {
        &self.token
    }
}

impl fmt::Debug for ClaimedRevokeRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClaimedRevokeRecord")
            .field("record_id", &self.record_id)
            .field("attempt", &self.attempt)
            .field("enqueued_at_unix_ms", &self.enqueued_at_unix_ms)
            .field("lease_token", &self.lease_token)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Outcome of rescheduling a failed revocation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeRetryOutcome {
    /// The record was returned to the due queue with an incremented attempt count and backoff.
    Rescheduled,
    /// The record reached `retry_max_attempts` and was moved to the bounded dead-letter set.
    DeadLettered,
    /// The worker's lease token no longer matched the active Redis lease, so no state was mutated.
    StaleLease,
}

struct RescheduleParams<'a> {
    record_id: &'a str,
    lease_token: &'a str,
    updated_payload: &'a str,
    next_attempt: u32,
    next_due_ms: u64,
    now_ms: u64,
    dlq_ttl_ms: u64,
}

/// Cluster-safe, AES-256-GCM encrypted Redis outbox for remote GitHub token revocation retries.
///
/// All Redis keys share the `{<key_prefix>:revoke}` hash tag so every multi-key Lua script runs
/// within a single Redis Cluster hash slot. Tokens are encrypted with domain-isolated AAD
/// `github-revoke-outbox-v2|<key_prefix>|<record_id>|<enqueued_ms>`.
pub struct RedisGitHubRevokeOutbox<C> {
    client: C,
    connection: RedisConnectionConfig,
    protector: EncryptedSecretProtector,
    policy: RedisRevokeOutboxPolicy,
    due_key: String,
    inflight_key: String,
    data_key: String,
    dlq_key: String,
    dlq_data_key: String,
    leases_key: String,
    seq_key: String,
}

impl<C> fmt::Debug for RedisGitHubRevokeOutbox<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisGitHubRevokeOutbox")
            .field("policy", &self.policy)
            .field("due_key", &self.due_key)
            .field("inflight_key", &self.inflight_key)
            .field("data_key", &self.data_key)
            .field("dlq_key", &self.dlq_key)
            .field("dlq_data_key", &self.dlq_data_key)
            .field("leases_key", &self.leases_key)
            .field("seq_key", &self.seq_key)
            .field("protector", &"<redacted>")
            .field("client", &"<redacted>")
            .finish()
    }
}

impl<C> RedisGitHubRevokeOutbox<C>
where
    C: RedisCommandClient,
{
    /// Creates a validated Redis-backed GitHub revoke outbox.
    pub fn new(
        client: C,
        connection: RedisConnectionConfig,
        protector: EncryptedSecretProtector,
        policy: RedisRevokeOutboxPolicy,
    ) -> Result<Self> {
        connection.validate()?;
        policy.validate()?;
        let tag = format!("{{{}:revoke}}", policy.key_prefix);
        Ok(Self {
            client,
            connection,
            protector,
            due_key: format!("{tag}:due"),
            inflight_key: format!("{tag}:inflight"),
            data_key: format!("{tag}:data"),
            dlq_key: format!("{tag}:dlq"),
            dlq_data_key: format!("{tag}:dlq_data"),
            leases_key: format!("{tag}:leases"),
            seq_key: format!("{tag}:seq"),
            policy,
        })
    }

    /// Returns the validated outbox policy.
    pub fn policy(&self) -> &RedisRevokeOutboxPolicy {
        &self.policy
    }

    /// Returns the Redis sorted-set key holding due record IDs.
    pub fn due_key(&self) -> &str {
        &self.due_key
    }

    /// Returns the Redis sorted-set key holding leased in-flight record IDs.
    pub fn inflight_key(&self) -> &str {
        &self.inflight_key
    }

    /// Returns the Redis hash key holding encrypted record payloads.
    pub fn data_key(&self) -> &str {
        &self.data_key
    }

    /// Returns the Redis sorted-set key holding bounded dead-letter record IDs.
    pub fn dlq_key(&self) -> &str {
        &self.dlq_key
    }

    /// Returns the Redis hash key holding bounded encrypted payloads for dead-lettered records.
    pub fn dlq_data_key(&self) -> &str {
        &self.dlq_data_key
    }

    /// Returns the Redis hash key holding active monotonic lease fencing tokens.
    pub fn leases_key(&self) -> &str {
        &self.leases_key
    }

    /// Returns the Redis counter key generating strictly monotonic lease fencing tokens.
    pub fn seq_key(&self) -> &str {
        &self.seq_key
    }

    /// Atomically claims up to `batch_size` expired in-flight or due records under a new fenced
    /// lease.
    ///
    /// Expired in-flight records that reach `retry_max_attempts` and corrupted or tampered records
    /// that fail AAD authentication or UTF-8 validation are isolated into the dead-letter set
    /// without panicking or blocking healthy records in the same batch.
    pub async fn claim_due(
        &self,
        now_ms: u64,
        batch_size: usize,
    ) -> Result<Vec<ClaimedRevokeRecord>> {
        self.claim_due_with_dead_letters(now_ms, batch_size)
            .await
            .map(|(records, _)| records)
    }

    /// Atomically claims up to `batch_size` expired in-flight or due records under a new fenced
    /// lease and returns `(claimed_records, dead_lettered_count)`.
    ///
    /// `dead_lettered_count` includes both expired in-flight records that exhausted
    /// `retry_max_attempts` during reclamation and records whose payloads failed decryption or
    /// format validation.
    pub async fn claim_due_with_dead_letters(
        &self,
        now_ms: u64,
        batch_size: usize,
    ) -> Result<(Vec<ClaimedRevokeRecord>, usize)> {
        let now_ms = validate_lua_ms(now_ms, "revoke outbox claim timestamp")?;
        if batch_size == 0 || batch_size > MAX_BATCH_SIZE {
            return Err(AginixError::InvalidRequest(format!(
                "revoke outbox batch_size must be within 1..={MAX_BATCH_SIZE}"
            )));
        }
        let lease_ms = duration_to_lua_ms(self.policy.lease_ttl, "revoke outbox lease_ttl")?;
        let lease_expires_ms = now_ms
            .checked_add(lease_ms)
            .ok_or_else(|| AginixError::InvalidRequest("revoke outbox lease overflow".into()))?;
        let lease_expires_ms =
            validate_lua_ms(lease_expires_ms, "revoke outbox lease expiry timestamp")?;
        let dlq_ttl_ms =
            duration_to_lua_ms(self.policy.dead_letter_ttl, "revoke outbox dead_letter_ttl")?;

        let request = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                CLAIM_SCRIPT.into(),
                "7".into(),
                self.due_key.clone(),
                self.inflight_key.clone(),
                self.data_key.clone(),
                self.dlq_key.clone(),
                self.leases_key.clone(),
                self.seq_key.clone(),
                self.dlq_data_key.clone(),
                now_ms.to_string(),
                lease_expires_ms.to_string(),
                batch_size.to_string(),
                self.policy.retry_max_attempts.to_string(),
                dlq_ttl_ms.to_string(),
                self.policy.dead_letter_max_items.to_string(),
            ],
            timeout: self.connection.timeout,
        };
        let response = self.client.execute(&request).await?;
        let RedisValue::Array(top) = response else {
            return Err(protocol_error(
                "revoke outbox claim script returned invalid response",
            ));
        };
        if top.len() != 2 {
            return Err(protocol_error(
                "revoke outbox claim script returned unexpected tuple length",
            ));
        }
        let mut top_iter = top.into_iter();
        let (Some(RedisValue::Array(items)), Some(RedisValue::Integer(reclaimed_dlq_raw))) =
            (top_iter.next(), top_iter.next())
        else {
            return Err(protocol_error(
                "revoke outbox claim script returned invalid tuple fields",
            ));
        };
        let reclaimed_dlq = usize::try_from(reclaimed_dlq_raw).map_err(|_| {
            protocol_error("revoke outbox claim script returned negative dead-letter count")
        })?;
        if items.len() % 3 != 0 {
            return Err(protocol_error(
                "revoke outbox claim script returned non-triple entry count",
            ));
        }

        let mut records = Vec::with_capacity(items.len() / 3);
        let mut dead_letters = reclaimed_dlq;
        for triple in items.chunks_exact(3) {
            let (
                RedisValue::String(record_id),
                RedisValue::String(payload),
                RedisValue::String(lease_token),
            ) = (&triple[0], &triple[1], &triple[2])
            else {
                return Err(protocol_error(
                    "revoke outbox claim entry contains non-string fields",
                ));
            };
            validate_record_id(record_id)?;
            validate_lease_token(lease_token)?;
            match self.decode_record(record_id, payload, lease_token) {
                Ok(record) => records.push(record),
                Err(_) => {
                    if matches!(
                        self.dead_letter_corrupt_record(record_id, lease_token, now_ms)
                            .await,
                        Ok(RevokeRetryOutcome::DeadLettered)
                    ) {
                        dead_letters = dead_letters.saturating_add(1);
                    }
                }
            }
        }
        Ok((records, dead_letters))
    }

    /// Atomically removes a completed revocation record from `due`, `inflight`, `data`, and `leases`.
    pub async fn complete(&self, record_id: &str) -> Result<()> {
        validate_record_id(record_id)?;
        let request = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                ACK_SCRIPT.into(),
                "4".into(),
                self.due_key.clone(),
                self.inflight_key.clone(),
                self.data_key.clone(),
                self.leases_key.clone(),
                record_id.to_owned(),
            ],
            timeout: self.connection.timeout,
        };
        match self.client.execute(&request).await? {
            RedisValue::Integer(_) => Ok(()),
            _ => Err(protocol_error(
                "revoke outbox acknowledge script returned invalid response",
            )),
        }
    }

    /// Reschedules a failed revocation attempt with bounded exponential backoff, or atomically
    /// moves it to the bounded dead-letter set once `retry_max_attempts` is reached.
    pub async fn reschedule_or_dead_letter(
        &self,
        record: &ClaimedRevokeRecord,
        now_ms: u64,
    ) -> Result<RevokeRetryOutcome> {
        validate_record_id(&record.record_id)?;
        validate_lease_token(&record.lease_token)?;
        let now_ms = validate_lua_ms(now_ms, "revoke outbox reschedule timestamp")?;
        let enqueued_ms = validate_lua_ms(
            record.enqueued_at_unix_ms,
            "revoke outbox enqueued timestamp",
        )?;
        let next_attempt = record.attempt.saturating_add(1);
        let backoff_ms = self.compute_backoff_ms(record.attempt)?;
        let next_due_ms = now_ms
            .checked_add(backoff_ms)
            .ok_or_else(|| AginixError::InvalidRequest("revoke outbox backoff overflow".into()))?;
        let next_due_ms = validate_lua_ms(next_due_ms, "revoke outbox next due timestamp")?;
        let dlq_ttl_ms =
            duration_to_lua_ms(self.policy.dead_letter_ttl, "revoke outbox dead_letter_ttl")?;
        let updated_payload = if next_attempt >= self.policy.retry_max_attempts {
            String::new()
        } else {
            self.encode_record(&record.record_id, next_attempt, enqueued_ms, &record.token)?
        };
        self.execute_reschedule(RescheduleParams {
            record_id: &record.record_id,
            lease_token: &record.lease_token,
            updated_payload: &updated_payload,
            next_attempt,
            next_due_ms,
            now_ms,
            dlq_ttl_ms,
        })
        .await
    }

    async fn dead_letter_corrupt_record(
        &self,
        record_id: &str,
        lease_token: &str,
        now_ms: u64,
    ) -> Result<RevokeRetryOutcome> {
        let dlq_ttl_ms =
            duration_to_lua_ms(self.policy.dead_letter_ttl, "revoke outbox dead_letter_ttl")?;
        self.execute_reschedule(RescheduleParams {
            record_id,
            lease_token,
            updated_payload: "",
            next_attempt: self.policy.retry_max_attempts,
            next_due_ms: now_ms,
            now_ms,
            dlq_ttl_ms,
        })
        .await
    }

    async fn execute_reschedule(&self, params: RescheduleParams<'_>) -> Result<RevokeRetryOutcome> {
        let request = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                RESCHEDULE_SCRIPT.into(),
                "6".into(),
                self.due_key.clone(),
                self.inflight_key.clone(),
                self.data_key.clone(),
                self.dlq_key.clone(),
                self.leases_key.clone(),
                self.dlq_data_key.clone(),
                params.record_id.to_owned(),
                params.lease_token.to_owned(),
                params.updated_payload.to_owned(),
                params.next_attempt.to_string(),
                self.policy.retry_max_attempts.to_string(),
                params.next_due_ms.to_string(),
                params.now_ms.to_string(),
                params.dlq_ttl_ms.to_string(),
                self.policy.dead_letter_max_items.to_string(),
            ],
            timeout: self.connection.timeout,
        };
        match self.client.execute(&request).await? {
            RedisValue::String(status) if status == "rescheduled" => {
                Ok(RevokeRetryOutcome::Rescheduled)
            }
            RedisValue::String(status) if status == "dead_letter" => {
                Ok(RevokeRetryOutcome::DeadLettered)
            }
            RedisValue::String(status) if status == "stale_lease" => {
                Ok(RevokeRetryOutcome::StaleLease)
            }
            RedisValue::String(status) if status == "missing" => {
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::NotFound,
                    "revoke outbox record no longer exists",
                )))
            }
            _ => Err(protocol_error(
                "revoke outbox reschedule script returned invalid response",
            )),
        }
    }

    /// Returns up to `limit` (clamped to `1..=100`) most recently dead-lettered revocation records
    /// with redacted metadata only (never decrypts or returns token material).
    pub async fn list_dead_letters(&self, limit: usize) -> Result<Vec<RevokeDeadLetterSummary>> {
        let bounded = limit.clamp(1, 100);
        let request = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                LIST_DLQ_SCRIPT.into(),
                "2".into(),
                self.dlq_key.clone(),
                self.dlq_data_key.clone(),
                bounded.to_string(),
            ],
            timeout: self.connection.timeout,
        };
        let RedisValue::Array(items) = self.client.execute(&request).await? else {
            return Err(protocol_error(
                "revoke outbox list dead letters returned invalid response",
            ));
        };
        if items.len() % 5 != 0 {
            return Err(protocol_error(
                "revoke outbox list dead letters returned misaligned tuple",
            ));
        }
        let mut out = Vec::with_capacity(items.len() / 5);
        for chunk in items.chunks_exact(5) {
            let (
                RedisValue::String(record_id),
                RedisValue::String(score_str),
                RedisValue::String(attempt_str),
                RedisValue::String(enqueued_str),
                RedisValue::String(replayable_str),
            ) = (&chunk[0], &chunk[1], &chunk[2], &chunk[3], &chunk[4])
            else {
                return Err(protocol_error(
                    "revoke outbox list dead letters returned non-string entry",
                ));
            };
            let dead_lettered_at_unix_ms = score_str
                .parse::<u64>()
                .or_else(|_| score_str.parse::<f64>().map(|v| v.max(0.0) as u64))
                .unwrap_or(0);
            out.push(RevokeDeadLetterSummary {
                record_id: record_id.clone(),
                attempt: attempt_str.parse::<u32>().ok(),
                enqueued_at_unix_ms: enqueued_str.parse::<u64>().ok(),
                dead_lettered_at_unix_ms,
                replayable: replayable_str == "1",
            });
        }
        Ok(out)
    }

    /// Atomically moves a dead-lettered record back to the due queue with attempt reset to `0`.
    pub async fn replay_dead_letter(
        &self,
        record_id: &str,
        now_ms: u64,
    ) -> Result<DeadLetterReplayOutcome> {
        validate_record_id(record_id)?;
        let now_ms = validate_lua_ms(now_ms, "revoke outbox replay timestamp")?;
        let request = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                REPLAY_DLQ_SCRIPT.into(),
                "4".into(),
                self.due_key.clone(),
                self.data_key.clone(),
                self.dlq_key.clone(),
                self.dlq_data_key.clone(),
                record_id.to_owned(),
                now_ms.to_string(),
                self.policy.max_pending.to_string(),
            ],
            timeout: self.connection.timeout,
        };
        match self.client.execute(&request).await? {
            RedisValue::String(status) if status == "replayed" => {
                Ok(DeadLetterReplayOutcome::Replayed)
            }
            RedisValue::String(status) if status == "not_found" => {
                Ok(DeadLetterReplayOutcome::NotFound)
            }
            RedisValue::String(status) if status == "no_payload" => {
                Ok(DeadLetterReplayOutcome::PayloadNotRetained)
            }
            RedisValue::String(status) if status == "full" => Err(AginixError::BudgetExceeded),
            _ => Err(protocol_error(
                "revoke outbox replay dead letter script returned invalid response",
            )),
        }
    }

    /// Atomically removes a record from the dead-letter queue and its retained payload hash.
    /// Returns `Ok(true)` if the record existed and was removed, or `Ok(false)` if not found.
    pub async fn purge_dead_letter(&self, record_id: &str) -> Result<bool> {
        validate_record_id(record_id)?;
        let request = RedisCommandRequest {
            command: "EVAL".into(),
            args: vec![
                PURGE_DLQ_SCRIPT.into(),
                "2".into(),
                self.dlq_key.clone(),
                self.dlq_data_key.clone(),
                record_id.to_owned(),
            ],
            timeout: self.connection.timeout,
        };
        match self.client.execute(&request).await? {
            RedisValue::Integer(removed) => Ok(removed > 0),
            _ => Err(protocol_error(
                "revoke outbox purge dead letter script returned invalid response",
            )),
        }
    }

    fn compute_backoff_ms(&self, attempt: u32) -> Result<u64> {
        let base_ms = duration_to_lua_ms(self.policy.base_backoff, "revoke outbox base_backoff")?;
        let max_ms = duration_to_lua_ms(self.policy.max_backoff, "revoke outbox max_backoff")?;
        let shift = attempt.min(MAX_BACKOFF_SHIFT);
        let multiplier = 1u64 << shift;
        Ok(base_ms.saturating_mul(multiplier).min(max_ms).max(1))
    }

    fn record_aad(&self, record_id: &str, enqueued_ms: u64) -> String {
        format!(
            "github-revoke-outbox-v2|{}|{}|{}",
            self.policy.key_prefix, record_id, enqueued_ms
        )
    }

    fn encode_record(
        &self,
        record_id: &str,
        attempt: u32,
        enqueued_ms: u64,
        token: &GitHubAccessToken,
    ) -> Result<String> {
        let aad = self.record_aad(record_id, enqueued_ms);
        let ciphertext = self
            .protector
            .seal_with_aad(token.as_str().as_bytes(), aad.as_bytes())?;
        Ok(format!(
            "{OUTBOX_RECORD_VERSION}|{attempt}|{enqueued_ms}|{ciphertext}"
        ))
    }

    fn decode_record(
        &self,
        record_id: &str,
        payload: &str,
        lease_token: &str,
    ) -> Result<ClaimedRevokeRecord> {
        validate_record_id(record_id)?;
        validate_lease_token(lease_token)?;
        let mut parts = payload.splitn(4, '|');
        let (Some(version), Some(attempt_raw), Some(enqueued_raw), Some(ciphertext)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(protocol_error("revoke outbox payload format is invalid"));
        };
        if version != OUTBOX_RECORD_VERSION || ciphertext.is_empty() || ciphertext.contains('|') {
            return Err(protocol_error("revoke outbox payload header is invalid"));
        }
        let attempt = attempt_raw
            .parse::<u32>()
            .map_err(|_| protocol_error("revoke outbox attempt counter is invalid"))?;
        let enqueued_at_unix_ms = enqueued_raw
            .parse::<u64>()
            .map_err(|_| protocol_error("revoke outbox enqueue timestamp is invalid"))?;
        let enqueued_at_unix_ms =
            validate_lua_ms(enqueued_at_unix_ms, "revoke outbox enqueue timestamp")?;

        let aad = self.record_aad(record_id, enqueued_at_unix_ms);
        let plaintext = self.protector.open_with_aad(ciphertext, aad.as_bytes())?;
        let token_str = String::from_utf8(plaintext)
            .map_err(|_| protocol_error("revoke outbox decrypted token is not UTF-8"))?;
        let token = GitHubAccessToken::from_verified_transport(token_str)?;
        Ok(ClaimedRevokeRecord {
            record_id: record_id.to_owned(),
            attempt,
            enqueued_at_unix_ms,
            lease_token: lease_token.to_owned(),
            token,
        })
    }
}

impl<C> GitHubRevokeOutbox for RedisGitHubRevokeOutbox<C>
where
    C: RedisCommandClient,
{
    fn enqueue<'a>(&'a self, token: &'a GitHubAccessToken) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            let now_ms = current_unix_ms()?;
            let initial_grace_ms =
                u64::try_from(self.policy.initial_grace.as_millis()).map_err(|_| {
                    AginixError::InvalidRequest(
                        "revoke outbox initial_grace exceeds Redis Lua safe integer range".into(),
                    )
                })?;
            let due_ms = validate_lua_ms(
                now_ms.saturating_add(initial_grace_ms),
                "revoke outbox due timestamp",
            )?;
            let record_id = generate_record_id();
            let payload = self.encode_record(&record_id, 0, now_ms, token)?;
            let request = RedisCommandRequest {
                command: "EVAL".into(),
                args: vec![
                    ENQUEUE_SCRIPT.into(),
                    "4".into(),
                    self.due_key.clone(),
                    self.inflight_key.clone(),
                    self.data_key.clone(),
                    self.leases_key.clone(),
                    record_id.clone(),
                    payload,
                    due_ms.to_string(),
                    self.policy.max_pending.to_string(),
                ],
                timeout: self.connection.timeout,
            };
            match self.client.execute(&request).await? {
                RedisValue::Integer(1) => Ok(record_id),
                RedisValue::Integer(0) => Err(AginixError::BudgetExceeded),
                _ => Err(protocol_error(
                    "revoke outbox enqueue script returned invalid response",
                )),
            }
        })
    }

    fn acknowledge<'a>(&'a self, record_id: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.complete(record_id).await })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.client.ping(&self.connection)
    }
}

/// Remote GitHub token revocation boundary invoked by [`GitHubRevokeWorker`].
pub trait GitHubTokenRevoker: Send + Sync {
    /// Attempts to revoke a decrypted GitHub access token remotely.
    fn revoke_token<'a>(&'a self, token: &'a GitHubAccessToken) -> BoxFuture<'a, Result<()>>;
}

impl<R> GitHubTokenRevoker for Arc<R>
where
    R: GitHubTokenRevoker + ?Sized,
{
    fn revoke_token<'a>(&'a self, token: &'a GitHubAccessToken) -> BoxFuture<'a, Result<()>> {
        (**self).revoke_token(token)
    }
}

impl<T, S, St, P> GitHubTokenRevoker for GitHubOAuthFlow<T, S, St, P>
where
    T: GitHubOAuthTransport,
    S: GitHubSecretProvider,
    St: OAuthStateStore,
    P: OAuthStateProtector,
{
    fn revoke_token<'a>(&'a self, token: &'a GitHubAccessToken) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { GitHubOAuthFlow::revoke_token(self, token).await })
    }
}

/// Distributed background worker that claims due or expired-lease GitHub revocation records from
/// [`RedisGitHubRevokeOutbox`], executes remote revocation, and manages retries and dead-lettering.
pub struct GitHubRevokeWorker<C, R> {
    outbox: Arc<RedisGitHubRevokeOutbox<C>>,
    revoker: R,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl<C, R> fmt::Debug for GitHubRevokeWorker<C, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitHubRevokeWorker")
            .field("outbox", &self.outbox)
            .field("revoker", &"<redacted>")
            .field("metrics_attached", &self.metrics.is_some())
            .finish()
    }
}

impl<C, R> GitHubRevokeWorker<C, R>
where
    C: RedisCommandClient + 'static,
    R: GitHubTokenRevoker + 'static,
{
    /// Creates a new revoke retry worker bound to `outbox`, `revoker`, and optional metrics.
    pub fn new(
        outbox: Arc<RedisGitHubRevokeOutbox<C>>,
        revoker: R,
        metrics: Option<Arc<OperationalMetrics>>,
    ) -> Self {
        Self {
            outbox,
            revoker,
            metrics,
        }
    }

    /// Runs one bounded claim-and-revoke batch at `now_ms`, advancing the timestamp by elapsed
    /// execution time before rescheduling failed records, and returns the number of healthy
    /// claimed records processed.
    pub async fn run_once(&self, now_ms: u64) -> usize {
        let started = tokio::time::Instant::now();
        self.run_once_with_clock_inner(
            move || {
                let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                now_ms.checked_add(elapsed_ms).ok_or_else(|| {
                    AginixError::InvalidRequest("revoke outbox clock overflow".into())
                })
            },
            None,
        )
        .await
    }

    /// Runs one bounded claim-and-revoke batch using `clock` to sample a fresh Unix millisecond
    /// timestamp before claiming and before rescheduling each failed record.
    pub async fn run_once_with_clock<F>(&self, clock: F) -> usize
    where
        F: FnMut() -> Result<u64>,
    {
        self.run_once_with_clock_inner(clock, None).await
    }

    /// Spawns the worker on the current Tokio runtime and returns a managed lifecycle handle.
    pub fn spawn(self) -> GitHubRevokeWorkerHandle {
        let shutdown = CancellationToken::new();
        let worker_shutdown = shutdown.clone();
        let poll_interval = self.outbox.policy().poll_interval;
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = worker_shutdown.cancelled() => break,
                    _ = tokio::time::sleep(poll_interval) => {}
                }
                if worker_shutdown.is_cancelled() {
                    break;
                }
                let _ = self
                    .run_once_with_clock_inner(current_unix_ms, Some(&worker_shutdown))
                    .await;
            }
        });
        GitHubRevokeWorkerHandle {
            shutdown,
            handle: Mutex::new(Some(handle)),
        }
    }

    fn observe_dependency_failure(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_dependency(DependencyOutcome::Failure);
        }
    }

    async fn run_once_with_clock_inner<F>(
        &self,
        mut clock: F,
        shutdown: Option<&CancellationToken>,
    ) -> usize
    where
        F: FnMut() -> Result<u64>,
    {
        let Ok(claim_now_ms) = clock() else {
            return 0;
        };
        let batch_size = self.outbox.policy().batch_size;
        let claim_result = match shutdown {
            Some(token) => tokio::select! {
                biased;
                _ = token.cancelled() => return 0,
                result = self.outbox.claim_due_with_dead_letters(claim_now_ms, batch_size) => result,
            },
            None => {
                self.outbox
                    .claim_due_with_dead_letters(claim_now_ms, batch_size)
                    .await
            }
        };
        let (records, dead_letters) = match claim_result {
            Ok(claimed) => claimed,
            Err(_) => {
                self.observe_dependency_failure();
                return 0;
            }
        };
        if let Some(metrics) = &self.metrics {
            for _ in 0..dead_letters {
                metrics.observe_revoke_dead_letter();
            }
        }

        let mut processed = 0usize;
        for record in records {
            if shutdown.is_some_and(CancellationToken::is_cancelled) {
                break;
            }
            let revoke_result = match shutdown {
                Some(token) => tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    result = self.revoker.revoke_token(record.token()) => result,
                },
                None => self.revoker.revoke_token(record.token()).await,
            };
            match revoke_result {
                Ok(()) => {
                    if self.outbox.complete(record.record_id()).await.is_err() {
                        self.observe_dependency_failure();
                    }
                }
                Err(_) => {
                    let Ok(reschedule_now_ms) = clock() else {
                        self.observe_dependency_failure();
                        processed = processed.saturating_add(1);
                        continue;
                    };
                    match self
                        .outbox
                        .reschedule_or_dead_letter(&record, reschedule_now_ms)
                        .await
                    {
                        Ok(RevokeRetryOutcome::DeadLettered) => {
                            if let Some(metrics) = &self.metrics {
                                metrics.observe_revoke_dead_letter();
                            }
                        }
                        Ok(RevokeRetryOutcome::Rescheduled | RevokeRetryOutcome::StaleLease) => {}
                        Err(_) => {
                            self.observe_dependency_failure();
                        }
                    }
                }
            }
            processed = processed.saturating_add(1);
        }
        processed
    }
}

/// Managed lifecycle handle for a spawned [`GitHubRevokeWorker`].
///
/// Dropping this handle cancels the shutdown signal and aborts any remaining background task so
/// server shutdown or early drops cannot leak background tasks.
pub struct GitHubRevokeWorkerHandle {
    shutdown: CancellationToken,
    handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl fmt::Debug for GitHubRevokeWorkerHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let finished = self.is_finished();
        formatter
            .debug_struct("GitHubRevokeWorkerHandle")
            .field("shutdown_requested", &self.shutdown.is_cancelled())
            .field("finished", &finished)
            .finish()
    }
}

impl GitHubRevokeWorkerHandle {
    /// Signals the background worker loop to exit cooperatively.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Returns a clone of the cooperative shutdown token for lifecycle wiring.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Returns whether the spawned worker task has already exited or been joined.
    pub fn is_finished(&self) -> bool {
        match self.handle.lock() {
            Ok(guard) => guard
                .as_ref()
                .map_or(true, tokio::task::JoinHandle::is_finished),
            Err(_) => true,
        }
    }

    /// Signals shutdown and awaits deterministic termination of the background worker task.
    ///
    /// If this future is cancelled or times out before the worker exits, the underlying Tokio task
    /// is aborted rather than detached.
    pub async fn join(self) {
        struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                if let Some(handle) = self.0.take() {
                    handle.abort();
                }
            }
        }

        self.shutdown.cancel();
        let handle = self.handle.lock().ok().and_then(|mut guard| guard.take());
        if let Some(handle) = handle {
            let mut guard = AbortOnDrop(Some(handle));
            if let Some(handle) = guard.0.as_mut() {
                let _ = handle.await;
            }
            guard.0 = None;
        }
    }
}

impl Drop for GitHubRevokeWorkerHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Ok(mut guard) = self.handle.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

fn validate_key_prefix(prefix: &str) -> Result<()> {
    if prefix.is_empty()
        || prefix.len() > MAX_KEY_PREFIX_BYTES
        || !prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'))
    {
        return Err(AginixError::InvalidRequest(
            "revoke outbox key_prefix must be 1..=128 ASCII characters from [A-Za-z0-9:_-]".into(),
        ));
    }
    Ok(())
}

fn validate_record_id(record_id: &str) -> Result<()> {
    if record_id.is_empty()
        || record_id.len() > 128
        || !record_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(AginixError::InvalidRequest(
            "revoke outbox record_id must be 1..=128 lowercase ASCII hex characters".into(),
        ));
    }
    Ok(())
}

fn validate_lease_token(lease_token: &str) -> Result<()> {
    if lease_token.is_empty()
        || lease_token.len() > 20
        || !lease_token.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(AginixError::InvalidRequest(
            "revoke outbox lease_token must be a positive ASCII integer".into(),
        ));
    }
    let parsed = lease_token.parse::<u64>().map_err(|_| {
        AginixError::InvalidRequest(
            "revoke outbox lease_token must fit in an unsigned 64-bit integer".into(),
        )
    })?;
    if parsed == 0 {
        return Err(AginixError::InvalidRequest(
            "revoke outbox lease_token must be greater than zero".into(),
        ));
    }
    Ok(())
}

fn duration_to_lua_ms(duration: Duration, label: &str) -> Result<u64> {
    if duration < Duration::from_millis(1) {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must be at least 1ms"
        )));
    }
    let millis = duration.as_millis();
    if millis == 0 || millis > u128::from(MAX_LUA_SAFE_INT) {
        return Err(AginixError::InvalidRequest(format!(
            "{label} exceeds Redis Lua safe integer range"
        )));
    }
    Ok(millis as u64)
}

fn validate_lua_ms(value: u64, label: &str) -> Result<u64> {
    if value == 0 || value > MAX_LUA_SAFE_INT {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must be within 1..={MAX_LUA_SAFE_INT}"
        )));
    }
    Ok(value)
}

fn current_unix_ms() -> Result<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AginixError::InvalidRequest("system clock is before Unix epoch".into()))?
        .as_millis();
    if millis == 0 || millis > u128::from(MAX_LUA_SAFE_INT) {
        return Err(AginixError::InvalidRequest(
            "system clock milliseconds exceed Redis Lua safe integer range".into(),
        ));
    }
    Ok(millis as u64)
}

fn generate_record_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut encoded = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

fn protocol_error(message: &str) -> AginixError {
    AginixError::AdapterFailure(AdapterError::new(AdapterErrorKind::Protocol, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use crate::{
        GitHubClaims, GitHubOAuthConfig, GitHubTokenRequest, InMemoryOAuthStateStore,
        Sha256OAuthStateProtector,
    };

    #[derive(Default)]
    struct FakeRedisState {
        zsets: BTreeMap<String, BTreeMap<String, u64>>,
        hashes: BTreeMap<String, BTreeMap<String, String>>,
        counters: BTreeMap<String, u64>,
        ttls_ms: BTreeMap<String, u64>,
    }

    struct FakeOutboxRedis {
        available: AtomicBool,
        state: Mutex<FakeRedisState>,
    }

    impl Default for FakeOutboxRedis {
        fn default() -> Self {
            Self {
                available: AtomicBool::new(true),
                state: Mutex::new(FakeRedisState::default()),
            }
        }
    }

    impl FakeOutboxRedis {
        fn set_available(&self, available: bool) {
            self.available.store(available, Ordering::Release);
        }

        fn all_keys(&self) -> Vec<String> {
            let guard = self.state.lock().expect("fake redis lock");
            let mut keys = Vec::new();
            keys.extend(guard.zsets.keys().cloned());
            keys.extend(guard.hashes.keys().cloned());
            keys.extend(guard.counters.keys().cloned());
            keys.sort();
            keys.dedup();
            keys
        }

        fn hash_value(&self, key: &str, field: &str) -> Option<String> {
            self.state
                .lock()
                .expect("fake redis lock")
                .hashes
                .get(key)
                .and_then(|hash| hash.get(field))
                .cloned()
        }

        fn set_hash_value(&self, key: &str, field: &str, value: impl Into<String>) {
            self.state
                .lock()
                .expect("fake redis lock")
                .hashes
                .entry(key.to_owned())
                .or_default()
                .insert(field.to_owned(), value.into());
        }

        fn insert_zset_member(&self, key: &str, member: impl Into<String>, score: u64) {
            self.state
                .lock()
                .expect("fake redis lock")
                .zsets
                .entry(key.to_owned())
                .or_default()
                .insert(member.into(), score);
        }

        fn zset_members(&self, key: &str) -> Vec<(String, u64)> {
            let guard = self.state.lock().expect("fake redis lock");
            let mut items: Vec<(String, u64)> = guard
                .zsets
                .get(key)
                .map(|zset| zset.iter().map(|(m, s)| (m.clone(), *s)).collect())
                .unwrap_or_default();
            items.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            items
        }

        fn ttl_ms(&self, key: &str) -> Option<u64> {
            self.state
                .lock()
                .expect("fake redis lock")
                .ttls_ms
                .get(key)
                .copied()
        }

        fn extract_hash_tag(key: &str) -> Option<&str> {
            let start = key.find('{')?;
            let rest = &key[start + 1..];
            let end = rest.find('}')?;
            if end == 0 {
                None
            } else {
                Some(&rest[..end])
            }
        }

        fn verify_cluster_keys(keys: &[String]) -> Result<()> {
            let first_tag = keys.first().and_then(|k| Self::extract_hash_tag(k));
            if first_tag.is_none()
                || keys
                    .iter()
                    .any(|key| Self::extract_hash_tag(key) != first_tag)
            {
                return Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::InvalidRequest,
                    "CROSSSLOT Keys in request don't hash to the same slot",
                )));
            }
            Ok(())
        }
    }

    impl RedisCommandClient for FakeOutboxRedis {
        fn execute<'a>(
            &'a self,
            request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, Result<RedisValue>> {
            Box::pin(async move {
                if !self.available.load(Ordering::Acquire) {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "fake redis unavailable",
                    )));
                }
                if request.command != "EVAL" {
                    return Err(protocol_error("unexpected non-EVAL command in fake redis"));
                }
                let script = request
                    .args
                    .first()
                    .ok_or_else(|| protocol_error("missing lua script"))?;
                assert!(
                    script
                        .trim_start()
                        .starts_with("redis.replicate_commands();"),
                    "all write Lua scripts must start with redis.replicate_commands()"
                );
                let num_keys: usize = request
                    .args
                    .get(1)
                    .ok_or_else(|| protocol_error("missing numkeys"))?
                    .parse()
                    .map_err(|_| protocol_error("invalid numkeys"))?;
                let keys = &request.args[2..2 + num_keys];
                let argv = &request.args[2 + num_keys..];
                Self::verify_cluster_keys(keys)?;

                let mut state = self.state.lock().expect("fake redis lock");
                if script == ENQUEUE_SCRIPT {
                    let due_key = &keys[0];
                    let inflight_key = &keys[1];
                    let data_key = &keys[2];
                    let leases_key = &keys[3];
                    let record_id = &argv[0];
                    let payload = &argv[1];
                    let now_ms: u64 = argv[2].parse().expect("now_ms");
                    let max_pending: usize = argv[3].parse().expect("max_pending");

                    let hlen = state.hashes.get(data_key).map_or(0, BTreeMap::len);
                    if hlen >= max_pending {
                        return Ok(RedisValue::Integer(0));
                    }
                    state
                        .hashes
                        .entry(data_key.clone())
                        .or_default()
                        .insert(record_id.clone(), payload.clone());
                    if let Some(inflight) = state.zsets.get_mut(inflight_key) {
                        inflight.remove(record_id);
                    }
                    if let Some(leases) = state.hashes.get_mut(leases_key) {
                        leases.remove(record_id);
                    }
                    state
                        .zsets
                        .entry(due_key.clone())
                        .or_default()
                        .insert(record_id.clone(), now_ms);
                    return Ok(RedisValue::Integer(1));
                }

                if script == ACK_SCRIPT {
                    let due_key = &keys[0];
                    let inflight_key = &keys[1];
                    let data_key = &keys[2];
                    let leases_key = &keys[3];
                    let record_id = &argv[0];
                    if let Some(due) = state.zsets.get_mut(due_key) {
                        due.remove(record_id);
                    }
                    if let Some(inflight) = state.zsets.get_mut(inflight_key) {
                        inflight.remove(record_id);
                    }
                    if let Some(data) = state.hashes.get_mut(data_key) {
                        data.remove(record_id);
                    }
                    if let Some(leases) = state.hashes.get_mut(leases_key) {
                        leases.remove(record_id);
                    }
                    return Ok(RedisValue::Integer(1));
                }

                if script == CLAIM_SCRIPT {
                    let due_key = &keys[0];
                    let inflight_key = &keys[1];
                    let data_key = &keys[2];
                    let dlq_key = &keys[3];
                    let leases_key = &keys[4];
                    let seq_key = &keys[5];
                    let dlq_data_key = &keys[6];
                    let now_ms: u64 = argv[0].parse().expect("now_ms");
                    let lease_expires_ms: u64 = argv[1].parse().expect("lease_expires_ms");
                    let batch_size: usize = argv[2].parse().expect("batch_size");
                    let max_attempts: u32 = argv[3].parse().expect("max_attempts");
                    let dlq_ttl_ms: u64 = argv[4].parse().expect("dlq_ttl_ms");
                    let dlq_max_items: usize = argv[5].parse().expect("dlq_max_items");

                    let move_to_dlq = |state: &mut FakeRedisState, id: &str| {
                        let existing = state
                            .hashes
                            .get(data_key)
                            .and_then(|hash| hash.get(id))
                            .cloned();
                        if let Some(due) = state.zsets.get_mut(due_key) {
                            due.remove(id);
                        }
                        if let Some(inflight) = state.zsets.get_mut(inflight_key) {
                            inflight.remove(id);
                        }
                        if let Some(data) = state.hashes.get_mut(data_key) {
                            data.remove(id);
                        }
                        if let Some(leases) = state.hashes.get_mut(leases_key) {
                            leases.remove(id);
                        }
                        let dlq = state.zsets.entry(dlq_key.clone()).or_default();
                        dlq.insert(id.to_owned(), now_ms);
                        if let Some(raw) = existing {
                            state
                                .hashes
                                .entry(dlq_data_key.clone())
                                .or_default()
                                .insert(id.to_owned(), raw);
                        }
                        if dlq.len() > dlq_max_items {
                            let mut ordered: Vec<(String, u64)> =
                                dlq.iter().map(|(m, s)| (m.clone(), *s)).collect();
                            ordered.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                            let remove_count = ordered.len() - dlq_max_items;
                            let mut evicted = Vec::new();
                            for (old_id, _) in ordered.into_iter().take(remove_count) {
                                dlq.remove(&old_id);
                                evicted.push(old_id);
                            }
                            if let Some(dlq_data) = state.hashes.get_mut(dlq_data_key) {
                                for old_id in evicted {
                                    dlq_data.remove(&old_id);
                                }
                            }
                        }
                        state.ttls_ms.insert(dlq_key.clone(), dlq_ttl_ms);
                        state.ttls_ms.insert(dlq_data_key.clone(), dlq_ttl_ms);
                    };

                    let mut claimed = Vec::new();
                    let mut count = 0usize;
                    let mut reclaimed_dlq_count = 0i64;
                    let mut seen = std::collections::BTreeSet::new();

                    let mut expired: Vec<(String, u64)> = state
                        .zsets
                        .get(inflight_key)
                        .map(|zset| {
                            zset.iter()
                                .filter(|(_, score)| **score <= now_ms)
                                .map(|(m, s)| (m.clone(), *s))
                                .collect()
                        })
                        .unwrap_or_default();
                    expired.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                    expired.truncate(batch_size);

                    for (id, _) in expired {
                        let payload = state
                            .hashes
                            .get(data_key)
                            .and_then(|hash| hash.get(&id))
                            .cloned();
                        if let Some(payload) = payload {
                            let mut parts = payload.splitn(3, '|');
                            let parsed_header = match (parts.next(), parts.next(), parts.next()) {
                                (Some(ver), Some(attempt_str), Some(rest))
                                    if ver == OUTBOX_RECORD_VERSION
                                        && !attempt_str.is_empty()
                                        && attempt_str.bytes().all(|b| b.is_ascii_digit()) =>
                                {
                                    attempt_str.parse::<u32>().ok().map(|a| (ver, a, rest))
                                }
                                _ => None,
                            };
                            match parsed_header {
                                None => {
                                    move_to_dlq(&mut state, &id);
                                    reclaimed_dlq_count += 1;
                                }
                                Some((ver, attempt, rest)) => {
                                    let new_attempt = attempt.saturating_add(1);
                                    if new_attempt >= max_attempts {
                                        move_to_dlq(&mut state, &id);
                                        reclaimed_dlq_count += 1;
                                    } else {
                                        let updated_payload = format!("{ver}|{new_attempt}|{rest}");
                                        state
                                            .hashes
                                            .entry(data_key.clone())
                                            .or_default()
                                            .insert(id.clone(), updated_payload.clone());
                                        if let Some(due) = state.zsets.get_mut(due_key) {
                                            due.remove(&id);
                                        }
                                        state
                                            .zsets
                                            .entry(inflight_key.clone())
                                            .or_default()
                                            .insert(id.clone(), lease_expires_ms);
                                        let seq =
                                            state.counters.entry(seq_key.clone()).or_insert(0);
                                        *seq += 1;
                                        let lease_token = seq.to_string();
                                        state
                                            .hashes
                                            .entry(leases_key.clone())
                                            .or_default()
                                            .insert(id.clone(), lease_token.clone());
                                        claimed.push(RedisValue::String(id.clone()));
                                        claimed.push(RedisValue::String(updated_payload));
                                        claimed.push(RedisValue::String(lease_token));
                                        seen.insert(id);
                                        count += 1;
                                    }
                                }
                            }
                        } else {
                            if let Some(due) = state.zsets.get_mut(due_key) {
                                due.remove(&id);
                            }
                            if let Some(inflight) = state.zsets.get_mut(inflight_key) {
                                inflight.remove(&id);
                            }
                            if let Some(leases) = state.hashes.get_mut(leases_key) {
                                leases.remove(&id);
                            }
                        }
                    }

                    if count < batch_size {
                        let remaining = batch_size - count;
                        let mut due_candidates: Vec<(String, u64)> = state
                            .zsets
                            .get(due_key)
                            .map(|zset| {
                                zset.iter()
                                    .filter(|(_, score)| **score <= now_ms)
                                    .map(|(m, s)| (m.clone(), *s))
                                    .collect()
                            })
                            .unwrap_or_default();
                        due_candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                        due_candidates.truncate(remaining);

                        for (id, _) in due_candidates {
                            if seen.contains(&id) {
                                continue;
                            }
                            let payload = state
                                .hashes
                                .get(data_key)
                                .and_then(|hash| hash.get(&id))
                                .cloned();
                            if let Some(payload) = payload {
                                if let Some(due) = state.zsets.get_mut(due_key) {
                                    due.remove(&id);
                                }
                                state
                                    .zsets
                                    .entry(inflight_key.clone())
                                    .or_default()
                                    .insert(id.clone(), lease_expires_ms);
                                let seq = state.counters.entry(seq_key.clone()).or_insert(0);
                                *seq += 1;
                                let lease_token = seq.to_string();
                                state
                                    .hashes
                                    .entry(leases_key.clone())
                                    .or_default()
                                    .insert(id.clone(), lease_token.clone());
                                claimed.push(RedisValue::String(id.clone()));
                                claimed.push(RedisValue::String(payload));
                                claimed.push(RedisValue::String(lease_token));
                                seen.insert(id);
                            } else {
                                if let Some(due) = state.zsets.get_mut(due_key) {
                                    due.remove(&id);
                                }
                                if let Some(inflight) = state.zsets.get_mut(inflight_key) {
                                    inflight.remove(&id);
                                }
                                if let Some(leases) = state.hashes.get_mut(leases_key) {
                                    leases.remove(&id);
                                }
                            }
                        }
                    }

                    return Ok(RedisValue::Array(vec![
                        RedisValue::Array(claimed),
                        RedisValue::Integer(reclaimed_dlq_count),
                    ]));
                }

                if script == RESCHEDULE_SCRIPT {
                    let due_key = &keys[0];
                    let inflight_key = &keys[1];
                    let data_key = &keys[2];
                    let dlq_key = &keys[3];
                    let leases_key = &keys[4];
                    let dlq_data_key = &keys[5];
                    let record_id = &argv[0];
                    let lease_token = &argv[1];
                    let updated_payload = &argv[2];
                    let next_attempt: u32 = argv[3].parse().expect("next_attempt");
                    let max_attempts: u32 = argv[4].parse().expect("max_attempts");
                    let next_due_ms: u64 = argv[5].parse().expect("next_due_ms");
                    let now_ms: u64 = argv[6].parse().expect("now_ms");
                    let dlq_ttl_ms: u64 = argv[7].parse().expect("dlq_ttl_ms");
                    let dlq_max_items: usize = argv[8].parse().expect("dlq_max_items");

                    let current_lease = state
                        .hashes
                        .get(leases_key)
                        .and_then(|hash| hash.get(record_id))
                        .map(String::as_str);
                    if current_lease != Some(lease_token.as_str()) {
                        return Ok(RedisValue::String("stale_lease".into()));
                    }
                    if let Some(leases) = state.hashes.get_mut(leases_key) {
                        leases.remove(record_id);
                    }

                    if let Some(inflight) = state.zsets.get_mut(inflight_key) {
                        inflight.remove(record_id);
                    }
                    if let Some(due) = state.zsets.get_mut(due_key) {
                        due.remove(record_id);
                    }
                    let exists = state
                        .hashes
                        .get(data_key)
                        .is_some_and(|hash| hash.contains_key(record_id));
                    if !exists {
                        return Ok(RedisValue::String("missing".into()));
                    }
                    if next_attempt >= max_attempts {
                        let existing = state
                            .hashes
                            .get_mut(data_key)
                            .and_then(|data| data.remove(record_id));
                        if let Some(raw) = existing {
                            let stored = {
                                let mut parts = raw.splitn(3, '|');
                                match (parts.next(), parts.next(), parts.next()) {
                                    (Some("v2"), Some(_), Some(rest)) => {
                                        format!("v2|{next_attempt}|{rest}")
                                    }
                                    _ => raw,
                                }
                            };
                            state
                                .hashes
                                .entry(dlq_data_key.clone())
                                .or_default()
                                .insert(record_id.clone(), stored);
                        }
                        let dlq = state.zsets.entry(dlq_key.clone()).or_default();
                        dlq.insert(record_id.clone(), now_ms);
                        if dlq.len() > dlq_max_items {
                            let mut ordered: Vec<(String, u64)> =
                                dlq.iter().map(|(m, s)| (m.clone(), *s)).collect();
                            ordered.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                            let remove_count = ordered.len() - dlq_max_items;
                            let mut evicted = Vec::new();
                            for (old_id, _) in ordered.into_iter().take(remove_count) {
                                dlq.remove(&old_id);
                                evicted.push(old_id);
                            }
                            if let Some(dlq_data) = state.hashes.get_mut(dlq_data_key) {
                                for old_id in evicted {
                                    dlq_data.remove(&old_id);
                                }
                            }
                        }
                        state.ttls_ms.insert(dlq_key.clone(), dlq_ttl_ms);
                        state.ttls_ms.insert(dlq_data_key.clone(), dlq_ttl_ms);
                        return Ok(RedisValue::String("dead_letter".into()));
                    } else {
                        state
                            .hashes
                            .entry(data_key.clone())
                            .or_default()
                            .insert(record_id.clone(), updated_payload.clone());
                        state
                            .zsets
                            .entry(due_key.clone())
                            .or_default()
                            .insert(record_id.clone(), next_due_ms);
                        return Ok(RedisValue::String("rescheduled".into()));
                    }
                }

                if script == LIST_DLQ_SCRIPT {
                    let dlq_key = &keys[0];
                    let dlq_data_key = &keys[1];
                    let limit: usize = argv[0].parse().expect("limit");
                    let mut ordered: Vec<(String, u64)> = state
                        .zsets
                        .get(dlq_key)
                        .map(|z| z.iter().map(|(m, s)| (m.clone(), *s)).collect())
                        .unwrap_or_default();
                    ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
                    ordered.truncate(limit);
                    let mut out = Vec::with_capacity(ordered.len() * 5);
                    for (id, score) in ordered {
                        let payload = state
                            .hashes
                            .get(dlq_data_key)
                            .and_then(|h| h.get(&id))
                            .cloned();
                        let (attempt, enqueued, replayable) = payload
                            .as_deref()
                            .and_then(|raw| {
                                let mut parts = raw.splitn(4, '|');
                                let ver = parts.next()?;
                                let att = parts.next()?;
                                let enq = parts.next()?;
                                if ver == "v2" {
                                    Some((att.to_owned(), enq.to_owned(), "1".to_owned()))
                                } else {
                                    None
                                }
                            })
                            .unwrap_or_else(|| (String::new(), String::new(), "0".to_owned()));
                        out.push(RedisValue::String(id));
                        out.push(RedisValue::String(score.to_string()));
                        out.push(RedisValue::String(attempt));
                        out.push(RedisValue::String(enqueued));
                        out.push(RedisValue::String(replayable));
                    }
                    return Ok(RedisValue::Array(out));
                }

                if script == REPLAY_DLQ_SCRIPT {
                    let due_key = &keys[0];
                    let data_key = &keys[1];
                    let dlq_key = &keys[2];
                    let dlq_data_key = &keys[3];
                    let record_id = &argv[0];
                    let now_ms: u64 = argv[1].parse().expect("now_ms");
                    let max_pending: usize = argv[2].parse().expect("max_pending");
                    let in_dlq = state
                        .zsets
                        .get(dlq_key)
                        .is_some_and(|z| z.contains_key(record_id));
                    if !in_dlq {
                        return Ok(RedisValue::String("not_found".into()));
                    }
                    let Some(payload) = state
                        .hashes
                        .get(dlq_data_key)
                        .and_then(|h| h.get(record_id))
                        .cloned()
                    else {
                        return Ok(RedisValue::String("no_payload".into()));
                    };
                    let mut parts = payload.splitn(3, '|');
                    let ver = parts.next().unwrap_or("");
                    let _old_attempt = parts.next();
                    let Some(rest) = parts.next() else {
                        return Ok(RedisValue::String("no_payload".into()));
                    };
                    if ver != "v2" {
                        return Ok(RedisValue::String("no_payload".into()));
                    }
                    if state.hashes.get(data_key).map_or(0, BTreeMap::len) >= max_pending {
                        return Ok(RedisValue::String("full".into()));
                    }
                    state
                        .hashes
                        .entry(data_key.clone())
                        .or_default()
                        .insert(record_id.clone(), format!("v2|0|{rest}"));
                    state
                        .zsets
                        .entry(due_key.clone())
                        .or_default()
                        .insert(record_id.clone(), now_ms);
                    if let Some(z) = state.zsets.get_mut(dlq_key) {
                        z.remove(record_id);
                    }
                    if let Some(h) = state.hashes.get_mut(dlq_data_key) {
                        h.remove(record_id);
                    }
                    return Ok(RedisValue::String("replayed".into()));
                }

                if script == PURGE_DLQ_SCRIPT {
                    let dlq_key = &keys[0];
                    let dlq_data_key = &keys[1];
                    let record_id = &argv[0];
                    let removed = state
                        .zsets
                        .get_mut(dlq_key)
                        .and_then(|z| z.remove(record_id))
                        .is_some();
                    if let Some(h) = state.hashes.get_mut(dlq_data_key) {
                        h.remove(record_id);
                    }
                    return Ok(RedisValue::Integer(if removed { 1 } else { 0 }));
                }

                Err(protocol_error("unknown lua script in fake redis"))
            })
        }

        fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            Box::pin(async move { self.available.load(Ordering::Acquire) })
        }
    }

    struct FakeRevoker {
        fail_remaining: AtomicUsize,
        revoked: Mutex<Vec<String>>,
        delay: Duration,
        entered: Option<Arc<tokio::sync::Notify>>,
        completed: Option<Arc<tokio::sync::Notify>>,
    }

    impl FakeRevoker {
        fn new(fail_times: usize) -> Self {
            Self {
                fail_remaining: AtomicUsize::new(fail_times),
                revoked: Mutex::new(Vec::new()),
                delay: Duration::ZERO,
                entered: None,
                completed: None,
            }
        }

        fn with_delay(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }

        fn with_entered_notify(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
            self.entered = Some(notify);
            self
        }

        fn with_completed_notify(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
            self.completed = Some(notify);
            self
        }

        fn revoked_tokens(&self) -> Vec<String> {
            self.revoked.lock().expect("revoked lock").clone()
        }
    }

    impl GitHubTokenRevoker for FakeRevoker {
        fn revoke_token<'a>(&'a self, token: &'a GitHubAccessToken) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                if let Some(notify) = &self.entered {
                    notify.notify_one();
                }
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
                let remaining = self.fail_remaining.load(Ordering::Acquire);
                if remaining > 0
                    && self
                        .fail_remaining
                        .compare_exchange(
                            remaining,
                            remaining - 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "simulated github outage",
                    )));
                }
                self.revoked
                    .lock()
                    .expect("revoked lock")
                    .push(token.as_str().to_owned());
                if let Some(notify) = &self.completed {
                    notify.notify_one();
                }
                Ok(())
            })
        }
    }

    struct StaticReplyRedis {
        reply: Mutex<Option<Result<RedisValue>>>,
    }

    impl StaticReplyRedis {
        fn new(reply: Result<RedisValue>) -> Self {
            Self {
                reply: Mutex::new(Some(reply)),
            }
        }
    }

    impl RedisCommandClient for StaticReplyRedis {
        fn execute<'a>(
            &'a self,
            _request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, Result<RedisValue>> {
            Box::pin(async move {
                self.reply
                    .lock()
                    .expect("static reply lock")
                    .take()
                    .unwrap_or_else(|| Err(protocol_error("unexpected extra redis call")))
            })
        }

        fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            Box::pin(async { true })
        }
    }

    struct ScriptFaultRedis {
        inner: Arc<FakeOutboxRedis>,
        fail_script: Mutex<Option<&'static str>>,
    }

    impl ScriptFaultRedis {
        fn new(inner: Arc<FakeOutboxRedis>) -> Self {
            Self {
                inner,
                fail_script: Mutex::new(None),
            }
        }

        fn set_fail_script(&self, script: Option<&'static str>) {
            *self.fail_script.lock().expect("fault lock") = script;
        }
    }

    impl RedisCommandClient for ScriptFaultRedis {
        fn execute<'a>(
            &'a self,
            request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, Result<RedisValue>> {
            Box::pin(async move {
                let should_fail = self
                    .fail_script
                    .lock()
                    .expect("fault lock")
                    .is_some_and(|target| request.args.first().map(String::as_str) == Some(target));
                if should_fail {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "injected redis script error",
                    )));
                }
                self.inner.execute(request).await
            })
        }

        fn ping<'a>(&'a self, config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            self.inner.ping(config)
        }
    }

    struct DummyTransport {
        revoked: Arc<Mutex<Vec<String>>>,
    }

    impl GitHubOAuthTransport for DummyTransport {
        fn exchange_code<'a>(
            &'a self,
            _request: &'a GitHubTokenRequest,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<GitHubAccessToken>> {
            Box::pin(async { Err(AginixError::Unauthorized) })
        }

        fn fetch_claims<'a>(
            &'a self,
            _token: &'a GitHubAccessToken,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<GitHubClaims>> {
            Box::pin(async { Err(AginixError::Unauthorized) })
        }

        fn revoke_token<'a>(
            &'a self,
            _client_id: &'a str,
            _client_secret: &'a str,
            token: &'a GitHubAccessToken,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.revoked
                    .lock()
                    .expect("transport lock")
                    .push(token.as_str().to_owned());
                Ok(())
            })
        }
    }

    struct DummySecretProvider;

    impl GitHubSecretProvider for DummySecretProvider {
        fn resolve(&self, _secret_ref: &str) -> Result<String> {
            Ok("test-github-client-secret".into())
        }
    }

    fn test_connection() -> RedisConnectionConfig {
        RedisConnectionConfig::cluster(vec!["rediss://node-a.example.test:6379".into()])
    }

    fn current_unix_ms_for_test() -> u64 {
        current_unix_ms().expect("current unix ms")
    }

    #[test]
    fn policy_validation_enforces_prefix_and_bounds() {
        assert!(RedisRevokeOutboxPolicy::new("aginix:k8s:oauth_1-a")
            .validate()
            .is_ok());

        for bad_prefix in [
            "",
            "bad{tag}",
            "bad}tag",
            "bad prefix",
            "bad\nprefix",
            "bad|prefix",
            "bad/prefix",
            &"a".repeat(129),
        ] {
            assert!(
                RedisRevokeOutboxPolicy::new(bad_prefix).validate().is_err(),
                "expected invalid prefix {bad_prefix:?} to fail validation"
            );
        }

        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_max_pending(0)
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_max_pending(MAX_PENDING_LIMIT + 1)
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_initial_grace(Duration::ZERO)
            .validate()
            .is_ok());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_initial_grace(Duration::from_secs(300))
            .validate()
            .is_ok());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_initial_grace(Duration::from_secs(301))
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_initial_grace(Duration::from_nanos(500))
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_lease_ttl(Duration::from_nanos(500))
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_lease_ttl(Duration::from_secs(3_601))
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_retry_max_attempts(0)
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_retry_max_attempts(101)
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_backoff(Duration::from_secs(10), Duration::from_secs(5))
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_backoff(
                Duration::from_secs(MAX_BACKOFF_SECS),
                Duration::from_secs(MAX_BACKOFF_SECS),
            )
            .validate()
            .is_ok());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_backoff(
                Duration::from_secs(MAX_BACKOFF_SECS + 1),
                Duration::from_secs(MAX_BACKOFF_SECS + 1),
            )
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_backoff(
                Duration::from_secs(1),
                Duration::from_secs(MAX_BACKOFF_SECS + 1),
            )
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_dead_letter_ttl(Duration::ZERO)
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_dead_letter_ttl(Duration::from_secs(31 * 86_400))
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_dead_letter_max_items(0)
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_poll_interval(Duration::from_secs(3_601))
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_batch_size(0)
            .validate()
            .is_err());
        assert!(RedisRevokeOutboxPolicy::new("ok")
            .with_batch_size(65)
            .validate()
            .is_err());
    }

    #[tokio::test]
    async fn redis_outbox_initial_grace_prevents_immediate_worker_race_and_recovers_after_grace() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:grace");
        assert_eq!(policy.initial_grace, Duration::from_secs(5));
        let outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis),
            test_connection(),
            EncryptedSecretProtector::new([0x45; 32]),
            policy,
        )
        .expect("outbox");

        let token = GitHubAccessToken::from_verified_transport("gho_grace_token_1").unwrap();
        let record_id = outbox.enqueue(&token).await.expect("enqueue");
        let now_ms = current_unix_ms_for_test();

        // Peer background worker polling immediately must NOT steal the foreground logout record.
        assert!(outbox
            .claim_due(now_ms, 4)
            .await
            .expect("claim during grace")
            .is_empty());

        // Once the 5s initial grace elapses, crash recovery claims the record with original
        // AAD-authenticated enqueued_ms preserved.
        let due_members = redis.zset_members(outbox.due_key());
        assert_eq!(due_members.len(), 1);
        let due_score = due_members[0].1;
        assert!(due_score >= now_ms);
        let claimed = outbox
            .claim_due(now_ms + 5_000, 4)
            .await
            .expect("claim after grace");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].record_id(), record_id);
        assert_eq!(claimed[0].enqueued_at_unix_ms() + 5_000, due_score);
        assert_eq!(claimed[0].token().as_str(), "gho_grace_token_1");

        // Normal foreground logout completes & acknowledges during the grace window, so a peer
        // worker never claims it even after the grace expires.
        let id2 = outbox.enqueue(&token).await.expect("enqueue 2");
        let now2_ms = current_unix_ms_for_test();
        outbox.acknowledge(&id2).await.expect("foreground ack");
        assert!(outbox
            .claim_due(now2_ms + 5_000, 4)
            .await
            .expect("claim after foreground ack")
            .is_empty());
    }

    #[tokio::test]
    async fn redis_outbox_hash_tags_aad_isolation_and_redacted_debug() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy =
            RedisRevokeOutboxPolicy::new("aginix:k8s:oauth").with_initial_grace(Duration::ZERO);
        let outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis),
            test_connection(),
            EncryptedSecretProtector::new([0x44; 32]),
            policy,
        )
        .expect("outbox");

        let token =
            GitHubAccessToken::from_verified_transport("gho_canary_secret_token_999").unwrap();
        let record_id = outbox.enqueue(&token).await.expect("enqueue succeeds");

        for key in [
            outbox.due_key(),
            outbox.inflight_key(),
            outbox.data_key(),
            outbox.dlq_key(),
            outbox.leases_key(),
            outbox.seq_key(),
        ] {
            assert!(key.starts_with("{aginix:k8s:oauth:revoke}:"));
        }
        assert!(redis
            .all_keys()
            .iter()
            .all(|k| k.contains("{aginix:k8s:oauth:revoke}")));

        let raw_payload = redis
            .hash_value(outbox.data_key(), &record_id)
            .expect("stored payload");
        assert!(!raw_payload.contains("gho_canary_secret_token_999"));

        // Different key prefix changes the AAD domain and must reject decryption.
        let wrong_prefix_outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis),
            test_connection(),
            EncryptedSecretProtector::new([0x44; 32]),
            RedisRevokeOutboxPolicy::new("aginix:other:oauth"),
        )
        .expect("other outbox");
        assert!(wrong_prefix_outbox
            .decode_record(&record_id, &raw_payload, "1")
            .is_err());

        // Different record_id changes AAD and must reject decryption.
        assert!(outbox
            .decode_record("0123456789abcdef0123456789abcdef", &raw_payload, "1")
            .is_err());

        // Tampered ciphertext must be rejected.
        let mut tampered = raw_payload.clone();
        let replacement = if tampered.ends_with('A') { 'B' } else { 'A' };
        tampered.pop();
        tampered.push(replacement);
        assert!(outbox.decode_record(&record_id, &tampered, "1").is_err());

        // Debug output must never leak tokens or keys.
        let now_ms = current_unix_ms_for_test();
        let claimed = outbox.claim_due(now_ms, 4).await.expect("claim");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].record_id(), record_id);
        assert_eq!(claimed[0].attempt(), 0);
        assert_eq!(claimed[0].lease_token(), "1");
        assert!(claimed[0].enqueued_at_unix_ms() > 0);
        assert_eq!(claimed[0].token().as_str(), "gho_canary_secret_token_999");
        assert!(!format!("{outbox:?}").contains("gho_canary_secret_token_999"));
        assert!(!format!("{:?}", claimed[0]).contains("gho_canary_secret_token_999"));
        assert!(format!("{:?}", claimed[0]).contains("<redacted>"));
    }

    #[tokio::test]
    async fn redis_outbox_fails_closed_when_full_or_unavailable_and_rejects_bad_inputs() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:cap").with_max_pending(2);
        let outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis),
            test_connection(),
            EncryptedSecretProtector::new([0x11; 32]),
            policy,
        )
        .expect("outbox");
        let token = GitHubAccessToken::from_verified_transport("gho_cap_token").unwrap();

        let id1 = outbox.enqueue(&token).await.expect("first enqueue");
        let _id2 = outbox.enqueue(&token).await.expect("second enqueue");
        assert_eq!(
            outbox.enqueue(&token).await.unwrap_err(),
            AginixError::BudgetExceeded
        );

        // Invalid record IDs rejected before touching Redis.
        assert!(outbox.acknowledge("NOT_HEX!").await.is_err());
        assert!(outbox.acknowledge("").await.is_err());

        // Timestamp outside Lua safe integer range is rejected.
        assert!(outbox.claim_due(0, 4).await.is_err());
        assert!(outbox.claim_due(MAX_LUA_SAFE_INT + 1, 4).await.is_err());
        assert!(outbox.claim_due(MAX_LUA_SAFE_INT, 4).await.is_err());

        // Acknowledging frees a slot.
        outbox.acknowledge(&id1).await.expect("ack");
        let _id3 = outbox.enqueue(&token).await.expect("slot freed");

        // Redis outage fails readiness and enqueue closed.
        assert!(outbox.readiness().await);
        redis.set_available(false);
        assert!(!outbox.readiness().await);
        assert!(outbox.enqueue(&token).await.is_err());
    }

    #[tokio::test]
    async fn redis_outbox_concurrent_claim_lease_recovery_and_dead_letter() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:k8s:oauth")
            .with_max_pending(8)
            .with_initial_grace(Duration::ZERO)
            .with_lease_ttl(Duration::from_millis(80))
            .with_retry_max_attempts(2)
            .with_backoff(Duration::from_millis(20), Duration::from_millis(50))
            .with_dead_letter_ttl(Duration::from_secs(3_600))
            .with_dead_letter_max_items(2);
        let outbox = Arc::new(
            RedisGitHubRevokeOutbox::new(
                Arc::clone(&redis),
                test_connection(),
                EncryptedSecretProtector::new([0x44; 32]),
                policy,
            )
            .expect("redis outbox"),
        );

        let token =
            GitHubAccessToken::from_verified_transport("gho_canary_secret_token_999").unwrap();
        let record_id = outbox.enqueue(&token).await.expect("enqueue succeeds");

        // Concurrent claim lets only one worker claim the record.
        let now_ms = current_unix_ms_for_test();
        let (c1, c2) = tokio::join!(outbox.claim_due(now_ms, 4), outbox.claim_due(now_ms, 4));
        let claimed = c1.unwrap().len() + c2.unwrap().len();
        assert_eq!(claimed, 1);

        // Before lease expiry, another worker gets nothing.
        assert!(outbox
            .claim_due(now_ms + 40, 4)
            .await
            .expect("no double claim")
            .is_empty());

        // After lease expiry, another replica reclaims and completes via worker + GitHubOAuthFlow.
        let revoked = Arc::new(Mutex::new(Vec::new()));
        let transport = DummyTransport {
            revoked: Arc::clone(&revoked),
        };
        let oauth_config = GitHubOAuthConfig::github(
            "client-id",
            "env:GITHUB_CLIENT_SECRET",
            "https://aginix.example.test/auth/github/callback",
        );
        let flow = Arc::new(
            GitHubOAuthFlow::new(
                oauth_config,
                transport,
                DummySecretProvider,
                InMemoryOAuthStateStore::default(),
                Sha256OAuthStateProtector::new([0x55; 32]),
                Duration::from_secs(5),
            )
            .expect("oauth flow"),
        );
        let metrics = Arc::new(OperationalMetrics::default());
        let worker = GitHubRevokeWorker::new(
            Arc::clone(&outbox),
            Arc::clone(&flow),
            Some(Arc::clone(&metrics)),
        );
        let processed = worker.run_once(now_ms + 200).await;
        assert_eq!(processed, 1);
        assert_eq!(
            revoked.lock().expect("lock").as_slice(),
            ["gho_canary_secret_token_999"]
        );
        assert!(redis.hash_value(outbox.data_key(), &record_id).is_none());
        assert!(redis.zset_members(outbox.due_key()).is_empty());
        assert!(redis.zset_members(outbox.inflight_key()).is_empty());

        // Repeated failures up to retry_max_attempts move record to bounded DLQ with TTL & metric.
        let failing_revoker = Arc::new(FakeRevoker::new(100));
        let failing_worker = GitHubRevokeWorker::new(
            Arc::clone(&outbox),
            Arc::clone(&failing_revoker),
            Some(Arc::clone(&metrics)),
        );
        let dlq_id_1 = outbox.enqueue(&token).await.expect("enqueue 1");
        let t0 = current_unix_ms_for_test();
        assert_eq!(failing_worker.run_once(t0).await, 1);
        // Backoff is 20ms, so at t0 + 10ms it is not due yet.
        assert_eq!(failing_worker.run_once(t0 + 10).await, 0);
        // At t0 + 40ms, second failure reaches retry_max_attempts=2 -> dead-lettered.
        assert_eq!(failing_worker.run_once(t0 + 40).await, 1);
        assert!(redis.hash_value(outbox.data_key(), &dlq_id_1).is_none());
        assert_eq!(redis.zset_members(outbox.dlq_key()).len(), 1);
        assert_eq!(redis.ttl_ms(outbox.dlq_key()), Some(3_600_000));
        assert_eq!(metrics.snapshot().revoke_dead_letters, 1);
        assert!(metrics
            .prometheus_text()
            .contains("aginix_revoke_outbox_dead_letters_total 1\n"));

        // Verify DLQ max_items (2) trims oldest records when 2 more records dead-letter.
        let dlq_id_2 = outbox.enqueue(&token).await.expect("enqueue 2");
        let t1 = current_unix_ms_for_test().max(t0 + 100);
        assert_eq!(failing_worker.run_once(t1).await, 1);
        assert_eq!(failing_worker.run_once(t1 + 30).await, 1);
        let dlq_id_3 = outbox.enqueue(&token).await.expect("enqueue 3");
        let t2 = current_unix_ms_for_test().max(t1 + 100);
        assert_eq!(failing_worker.run_once(t2).await, 1);
        assert_eq!(failing_worker.run_once(t2 + 30).await, 1);

        let dlq_members: Vec<String> = redis
            .zset_members(outbox.dlq_key())
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(dlq_members.len(), 2);
        assert!(!dlq_members.contains(&dlq_id_1));
        assert!(dlq_members.contains(&dlq_id_2));
        assert!(dlq_members.contains(&dlq_id_3));
        assert_eq!(metrics.snapshot().revoke_dead_letters, 3);
    }

    #[tokio::test]
    async fn corrupted_payload_is_isolated_without_blocking_healthy_records() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:corrupt")
            .with_initial_grace(Duration::ZERO)
            .with_retry_max_attempts(3)
            .with_dead_letter_ttl(Duration::from_secs(600));
        let outbox = Arc::new(
            RedisGitHubRevokeOutbox::new(
                Arc::clone(&redis),
                test_connection(),
                EncryptedSecretProtector::new([0x77; 32]),
                policy,
            )
            .expect("outbox"),
        );

        let bad_token = GitHubAccessToken::from_verified_transport("gho_bad_record").unwrap();
        let good_token = GitHubAccessToken::from_verified_transport("gho_good_record").unwrap();
        let bad_id = outbox.enqueue(&bad_token).await.expect("enqueue bad");
        let good_id = outbox.enqueue(&good_token).await.expect("enqueue good");

        // Corrupt the stored payload for bad_id in Redis.
        redis.set_hash_value(
            outbox.data_key(),
            &bad_id,
            "v2|0|1700000000000|not_valid_gcm",
        );

        let revoker = Arc::new(FakeRevoker::new(0));
        let metrics = Arc::new(OperationalMetrics::default());
        let worker = GitHubRevokeWorker::new(
            Arc::clone(&outbox),
            Arc::clone(&revoker),
            Some(Arc::clone(&metrics)),
        );
        let now_ms = current_unix_ms_for_test();
        let processed = worker.run_once(now_ms).await;

        assert_eq!(processed, 1);
        assert_eq!(revoker.revoked_tokens(), vec!["gho_good_record"]);
        assert!(redis.hash_value(outbox.data_key(), &good_id).is_none());
        assert!(redis.hash_value(outbox.data_key(), &bad_id).is_none());
        assert_eq!(
            redis
                .zset_members(outbox.dlq_key())
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec![bad_id]
        );
        assert_eq!(metrics.snapshot().revoke_dead_letters, 1);
    }

    #[tokio::test]
    async fn worker_handle_shutdown_join_and_drop_terminate_promptly() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:lifecycle")
            .with_initial_grace(Duration::ZERO)
            .with_poll_interval(Duration::from_millis(15));
        let outbox = Arc::new(
            RedisGitHubRevokeOutbox::new(
                Arc::clone(&redis),
                test_connection(),
                EncryptedSecretProtector::new([0x33; 32]),
                policy,
            )
            .expect("outbox"),
        );

        let token = GitHubAccessToken::from_verified_transport("gho_bg_worker_token").unwrap();
        let _record_id = outbox.enqueue(&token).await.expect("enqueue");

        // 1. Background loop processes queued record and exits cleanly on shutdown + join.
        let first_completed = Arc::new(tokio::sync::Notify::new());
        let first_completed_wait = first_completed.notified();
        let revoker =
            Arc::new(FakeRevoker::new(0).with_completed_notify(Arc::clone(&first_completed)));
        let worker = GitHubRevokeWorker::new(Arc::clone(&outbox), Arc::clone(&revoker), None);
        assert!(!format!("{worker:?}").contains("gho_bg_worker_token"));
        let handle = worker.spawn();
        assert!(format!("{handle:?}").contains("GitHubRevokeWorkerHandle"));

        tokio::time::timeout(Duration::from_secs(1), first_completed_wait)
            .await
            .expect("worker processed queued record within 1s");
        assert_eq!(revoker.revoked_tokens(), vec!["gho_bg_worker_token"]);

        handle.shutdown();
        tokio::time::timeout(Duration::from_secs(1), handle.join())
            .await
            .expect("worker handle joined within 1s");

        // 2. Dropping the handle cancels and aborts even a slow in-flight revoke task promptly.
        let _slow_record_id = outbox.enqueue(&token).await.expect("enqueue slow");
        let slow_entered = Arc::new(tokio::sync::Notify::new());
        let slow_entered_wait = slow_entered.notified();
        let slow_revoker = Arc::new(
            FakeRevoker::new(0)
                .with_delay(Duration::from_secs(30))
                .with_entered_notify(Arc::clone(&slow_entered)),
        );
        let slow_worker =
            GitHubRevokeWorker::new(Arc::clone(&outbox), Arc::clone(&slow_revoker), None);
        let slow_handle = slow_worker.spawn();
        let shutdown_token = slow_handle.shutdown_token();
        tokio::time::timeout(Duration::from_secs(1), slow_entered_wait)
            .await
            .expect("worker entered slow revoke_token within 1s");
        drop(slow_handle);
        assert!(shutdown_token.is_cancelled());
        tokio::task::yield_now().await;
        assert!(slow_revoker.revoked_tokens().is_empty());
    }

    #[tokio::test]
    async fn worker_join_timeout_aborts_stuck_task_instead_of_detaching() {
        struct DropSignalGuard {
            dropped: Arc<AtomicBool>,
            notify: Arc<tokio::sync::Notify>,
        }

        impl Drop for DropSignalGuard {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
                self.notify.notify_waiters();
            }
        }

        struct BlockingCompleteRedis {
            inner: FakeOutboxRedis,
            entered_complete: Arc<tokio::sync::Notify>,
            dropped: Arc<AtomicBool>,
            dropped_notify: Arc<tokio::sync::Notify>,
        }

        impl RedisCommandClient for BlockingCompleteRedis {
            fn execute<'a>(
                &'a self,
                request: &'a RedisCommandRequest,
            ) -> BoxFuture<'a, Result<RedisValue>> {
                if request.command == "EVAL"
                    && request.args.first().map(String::as_str) == Some(ACK_SCRIPT)
                {
                    let entered = Arc::clone(&self.entered_complete);
                    let dropped = Arc::clone(&self.dropped);
                    let dropped_notify = Arc::clone(&self.dropped_notify);
                    return Box::pin(async move {
                        let _drop_guard = DropSignalGuard {
                            dropped,
                            notify: dropped_notify,
                        };
                        entered.notify_one();
                        std::future::pending::<()>().await;
                        Ok(RedisValue::Integer(1))
                    });
                }
                self.inner.execute(request)
            }

            fn ping<'a>(&'a self, config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
                self.inner.ping(config)
            }
        }

        let entered_complete = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_notify = Arc::new(tokio::sync::Notify::new());
        let redis = Arc::new(BlockingCompleteRedis {
            inner: FakeOutboxRedis::default(),
            entered_complete: Arc::clone(&entered_complete),
            dropped: Arc::clone(&dropped),
            dropped_notify: Arc::clone(&dropped_notify),
        });
        let policy = RedisRevokeOutboxPolicy::new("aginix:join-abort")
            .with_initial_grace(Duration::ZERO)
            .with_poll_interval(Duration::from_millis(10));
        let outbox = Arc::new(
            RedisGitHubRevokeOutbox::new(
                Arc::clone(&redis),
                test_connection(),
                EncryptedSecretProtector::new([0x34; 32]),
                policy,
            )
            .expect("outbox"),
        );

        let token = GitHubAccessToken::from_verified_transport("gho_stuck_complete_token").unwrap();
        let _record_id = outbox.enqueue(&token).await.expect("enqueue");

        let revoker = Arc::new(FakeRevoker::new(0));
        let worker = GitHubRevokeWorker::new(Arc::clone(&outbox), revoker, None);
        let handle = worker.spawn();

        tokio::time::timeout(Duration::from_secs(1), entered_complete.notified())
            .await
            .expect("worker entered complete() within 1s");

        let join_result = tokio::time::timeout(Duration::from_millis(40), handle.join()).await;
        assert!(
            join_result.is_err(),
            "join() should time out while complete() is stuck"
        );

        tokio::time::timeout(Duration::from_secs(1), dropped_notify.notified())
            .await
            .expect("timed-out join() must abort the stuck worker task rather than detaching it");
        assert!(dropped.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn stale_worker_reschedule_after_lease_expiry_does_not_clobber_reclaimed_lease() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:fence")
            .with_initial_grace(Duration::ZERO)
            .with_lease_ttl(Duration::from_millis(100))
            .with_retry_max_attempts(4)
            .with_backoff(Duration::from_millis(50), Duration::from_millis(200));
        let outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis),
            test_connection(),
            EncryptedSecretProtector::new([0x21; 32]),
            policy,
        )
        .expect("outbox");

        let token = GitHubAccessToken::from_verified_transport("gho_fenced_token").unwrap();
        let record_id = outbox.enqueue(&token).await.expect("enqueue");

        let t0 = current_unix_ms_for_test();
        let claimed_a = outbox.claim_due(t0, 4).await.expect("worker A claim");
        assert_eq!(claimed_a.len(), 1);
        let record_a = &claimed_a[0];
        assert_eq!(record_a.attempt(), 0);
        assert_eq!(record_a.lease_token(), "1");

        // Lease expires; Worker B reclaims and receives strictly higher lease token and attempt=1.
        let t1 = t0 + 150;
        let claimed_b = outbox.claim_due(t1, 4).await.expect("worker B reclaim");
        assert_eq!(claimed_b.len(), 1);
        let record_b = &claimed_b[0];
        assert_eq!(record_b.attempt(), 1);
        assert_eq!(record_b.lease_token(), "2");
        let payload_before_stale = redis
            .hash_value(outbox.data_key(), &record_id)
            .expect("payload");
        let inflight_before_stale = redis.zset_members(outbox.inflight_key());

        // Stale Worker A tries to reschedule: must return StaleLease and leave Redis untouched.
        let stale_outcome = outbox
            .reschedule_or_dead_letter(record_a, t1 + 10)
            .await
            .expect("stale reschedule returns StaleLease");
        assert_eq!(stale_outcome, RevokeRetryOutcome::StaleLease);
        assert_eq!(
            redis.hash_value(outbox.leases_key(), &record_id).as_deref(),
            Some("2")
        );
        assert_eq!(
            redis.hash_value(outbox.data_key(), &record_id),
            Some(payload_before_stale)
        );
        assert_eq!(
            redis.zset_members(outbox.inflight_key()),
            inflight_before_stale
        );
        assert!(redis.zset_members(outbox.due_key()).is_empty());
        assert!(redis.zset_members(outbox.dlq_key()).is_empty());

        // Active Worker B reschedules with its valid lease token and succeeds.
        let active_outcome = outbox
            .reschedule_or_dead_letter(record_b, t1 + 20)
            .await
            .expect("worker B reschedule");
        assert_eq!(active_outcome, RevokeRetryOutcome::Rescheduled);
        assert!(redis.hash_value(outbox.leases_key(), &record_id).is_none());
        assert!(redis.zset_members(outbox.inflight_key()).is_empty());
        assert_eq!(
            redis.zset_members(outbox.due_key()),
            vec![(record_id.clone(), t1 + 20 + 100)]
        );

        // Re-attempting reschedule with Worker B's now-consumed lease also returns StaleLease.
        assert_eq!(
            outbox
                .reschedule_or_dead_letter(record_b, t1 + 30)
                .await
                .expect("consumed lease"),
            RevokeRetryOutcome::StaleLease
        );

        // Completing a record clears its lease so a stale reschedule returns StaleLease.
        let claimed_c = outbox.claim_due(t1 + 200, 4).await.expect("claim c");
        assert_eq!(claimed_c.len(), 1);
        assert_eq!(claimed_c[0].attempt(), 2);
        assert_eq!(claimed_c[0].lease_token(), "3");
        outbox.complete(&record_id).await.expect("complete");
        assert!(redis.hash_value(outbox.leases_key(), &record_id).is_none());
        assert_eq!(
            outbox
                .reschedule_or_dead_letter(&claimed_c[0], t1 + 210)
                .await
                .expect("post-complete reschedule"),
            RevokeRetryOutcome::StaleLease
        );
    }

    #[tokio::test]
    async fn expired_inflight_poison_pill_increments_attempt_dead_letters_and_unblocks_due() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:poison")
            .with_initial_grace(Duration::ZERO)
            .with_lease_ttl(Duration::from_millis(50))
            .with_retry_max_attempts(3)
            .with_dead_letter_ttl(Duration::from_secs(600))
            .with_batch_size(1);
        let outbox = Arc::new(
            RedisGitHubRevokeOutbox::new(
                Arc::clone(&redis),
                test_connection(),
                EncryptedSecretProtector::new([0x66; 32]),
                policy,
            )
            .expect("outbox"),
        );

        let poison_token = GitHubAccessToken::from_verified_transport("gho_poison_pill").unwrap();
        let healthy_token =
            GitHubAccessToken::from_verified_transport("gho_healthy_after_poison").unwrap();
        let poison_id = outbox.enqueue(&poison_token).await.expect("enqueue poison");
        // Ensure poison_id is strictly earlier in due_key than healthy_id.
        let t0 = current_unix_ms_for_test() + 100;
        redis.insert_zset_member(outbox.due_key(), &poison_id, t0 - 10);
        let healthy_id = outbox
            .enqueue(&healthy_token)
            .await
            .expect("enqueue healthy");
        redis.insert_zset_member(outbox.due_key(), &healthy_id, t0);

        // Attempt 0: initial claim from due_key, then simulate worker crash (never ack/reschedule).
        let (batch1, dlq1) = outbox
            .claim_due_with_dead_letters(t0, 1)
            .await
            .expect("claim 1");
        assert_eq!(dlq1, 0);
        assert_eq!(batch1.len(), 1);
        assert_eq!(batch1[0].record_id(), poison_id);
        assert_eq!(batch1[0].attempt(), 0);

        // Attempt 1: lease expires, reclaimed with attempt=1.
        let (batch2, dlq2) = outbox
            .claim_due_with_dead_letters(t0 + 100, 1)
            .await
            .expect("claim 2");
        assert_eq!(dlq2, 0);
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].record_id(), poison_id);
        assert_eq!(batch2[0].attempt(), 1);

        // Attempt 2: lease expires again, reclaimed with attempt=2.
        let (batch3, dlq3) = outbox
            .claim_due_with_dead_letters(t0 + 200, 1)
            .await
            .expect("claim 3");
        assert_eq!(dlq3, 0);
        assert_eq!(batch3.len(), 1);
        assert_eq!(batch3[0].record_id(), poison_id);
        assert_eq!(batch3[0].attempt(), 2);

        // Attempt 3 == retry_max_attempts: worker reclaims -> poison pill moves atomically to DLQ
        // AND healthy record in due_key is immediately unblocked and revoked in the same poll!
        let revoker = Arc::new(FakeRevoker::new(0));
        let metrics = Arc::new(OperationalMetrics::default());
        let worker = GitHubRevokeWorker::new(
            Arc::clone(&outbox),
            Arc::clone(&revoker),
            Some(Arc::clone(&metrics)),
        );
        let processed = worker.run_once(t0 + 300).await;
        assert_eq!(processed, 1);
        assert_eq!(revoker.revoked_tokens(), vec!["gho_healthy_after_poison"]);
        assert!(redis.hash_value(outbox.data_key(), &poison_id).is_none());
        assert!(redis.hash_value(outbox.leases_key(), &poison_id).is_none());
        assert_eq!(
            redis.zset_members(outbox.dlq_key()),
            vec![(poison_id, t0 + 300)]
        );
        assert_eq!(redis.ttl_ms(outbox.dlq_key()), Some(600_000));
        assert_eq!(metrics.snapshot().revoke_dead_letters, 1);
    }

    #[tokio::test]
    async fn worker_resamples_fresh_now_ms_per_record_after_slow_revoke() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:freshclock")
            .with_initial_grace(Duration::ZERO)
            .with_retry_max_attempts(5)
            .with_backoff(Duration::from_millis(50), Duration::from_millis(500));
        let outbox = Arc::new(
            RedisGitHubRevokeOutbox::new(
                Arc::clone(&redis),
                test_connection(),
                EncryptedSecretProtector::new([0x29; 32]),
                policy,
            )
            .expect("outbox"),
        );

        let token = GitHubAccessToken::from_verified_transport("gho_slow_fail_token").unwrap();
        let id1 = outbox.enqueue(&token).await.expect("enqueue 1");

        // 1. Deterministic advancing clock in run_once_with_clock: claim at T, fail at T+2_000.
        let t_claim = current_unix_ms_for_test() + 1_000;
        let t_reschedule = t_claim + 2_000;
        let mut ticks = vec![t_claim, t_reschedule].into_iter();
        let failing_revoker = Arc::new(FakeRevoker::new(10));
        let worker =
            GitHubRevokeWorker::new(Arc::clone(&outbox), Arc::clone(&failing_revoker), None);
        assert_eq!(
            worker
                .run_once_with_clock(|| Ok(ticks.next().expect("clock tick")))
                .await,
            1
        );
        assert_eq!(
            redis.zset_members(outbox.due_key()),
            vec![(id1.clone(), t_reschedule + 50)]
        );

        // 2. Slow revoke_token in run_once advances timestamp by elapsed time before rescheduling.
        outbox.complete(&id1).await.expect("clear id1");
        let id2 = outbox.enqueue(&token).await.expect("enqueue 2");
        let slow_failing = Arc::new(FakeRevoker::new(10).with_delay(Duration::from_millis(35)));
        let slow_worker =
            GitHubRevokeWorker::new(Arc::clone(&outbox), Arc::clone(&slow_failing), None);
        let base_ts = current_unix_ms_for_test() + 5_000;
        assert_eq!(slow_worker.run_once(base_ts).await, 1);
        let due = redis.zset_members(outbox.due_key());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, id2);
        assert!(
            due[0].1 >= base_ts + 30 + 50,
            "expected next_due_ms ({}) to include slow revoke duration beyond base_ts+backoff ({})",
            due[0].1,
            base_ts + 50
        );
    }

    #[tokio::test]
    async fn malformed_redis_eval_replies_and_missing_status_are_rejected() {
        let now_ms = current_unix_ms_for_test();
        let make_outbox = |reply: Result<RedisValue>| {
            RedisGitHubRevokeOutbox::new(
                StaticReplyRedis::new(reply),
                test_connection(),
                EncryptedSecretProtector::new([0x51; 32]),
                RedisRevokeOutboxPolicy::new("aginix:malformed"),
            )
            .expect("outbox")
        };

        // Malformed CLAIM_SCRIPT replies.
        let bad_claim_replies = vec![
            RedisValue::String("not-an-array".into()),
            RedisValue::Array(vec![RedisValue::Array(vec![])]),
            RedisValue::Array(vec![
                RedisValue::String("not-claimed-array".into()),
                RedisValue::Integer(0),
            ]),
            RedisValue::Array(vec![
                RedisValue::Array(vec![]),
                RedisValue::String("not-an-int".into()),
            ]),
            RedisValue::Array(vec![RedisValue::Array(vec![]), RedisValue::Integer(-1)]),
            // Non-triple (odd / length 2 and length 4) arrays.
            RedisValue::Array(vec![
                RedisValue::Array(vec![
                    RedisValue::String("0123456789abcdef".into()),
                    RedisValue::String("payload".into()),
                ]),
                RedisValue::Integer(0),
            ]),
            RedisValue::Array(vec![
                RedisValue::Array(vec![
                    RedisValue::String("0123456789abcdef".into()),
                    RedisValue::String("payload".into()),
                    RedisValue::String("1".into()),
                    RedisValue::String("extra".into()),
                ]),
                RedisValue::Integer(0),
            ]),
            // Non-string entry in triple.
            RedisValue::Array(vec![
                RedisValue::Array(vec![
                    RedisValue::String("0123456789abcdef".into()),
                    RedisValue::Integer(42),
                    RedisValue::String("1".into()),
                ]),
                RedisValue::Integer(0),
            ]),
            // Invalid lease token in triple.
            RedisValue::Array(vec![
                RedisValue::Array(vec![
                    RedisValue::String("0123456789abcdef".into()),
                    RedisValue::String("v2|0|1700000000000|abc".into()),
                    RedisValue::String("0".into()),
                ]),
                RedisValue::Integer(0),
            ]),
        ];
        for reply in bad_claim_replies {
            let outbox = make_outbox(Ok(reply));
            assert!(outbox.claim_due(now_ms, 4).await.is_err());
        }

        // Unexpected return variant for enqueue and complete.
        let token = GitHubAccessToken::from_verified_transport("gho_reply_test").unwrap();
        assert!(make_outbox(Ok(RedisValue::String("OK".into())))
            .enqueue(&token)
            .await
            .is_err());
        assert!(make_outbox(Ok(RedisValue::String("OK".into())))
            .complete("0123456789abcdef")
            .await
            .is_err());

        // Construct a genuine ClaimedRevokeRecord via FakeOutboxRedis for reschedule reply tests.
        let real_redis = Arc::new(FakeOutboxRedis::default());
        let real_outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&real_redis),
            test_connection(),
            EncryptedSecretProtector::new([0x51; 32]),
            RedisRevokeOutboxPolicy::new("aginix:malformed").with_initial_grace(Duration::ZERO),
        )
        .expect("real outbox");
        real_outbox.enqueue(&token).await.expect("enqueue");
        let claim_now_ms = current_unix_ms_for_test();
        let claimed = real_outbox
            .claim_due(claim_now_ms + 10, 1)
            .await
            .expect("claim");
        let record = &claimed[0];

        // 'missing' status maps to AdapterErrorKind::NotFound.
        let missing_err = make_outbox(Ok(RedisValue::String("missing".into())))
            .reschedule_or_dead_letter(record, claim_now_ms + 20)
            .await
            .unwrap_err();
        assert!(matches!(
            missing_err,
            AginixError::AdapterFailure(ref err) if err.kind() == AdapterErrorKind::NotFound
        ));

        // Unexpected reschedule return variants fail with Protocol error.
        for bad_reply in [
            RedisValue::Integer(1),
            RedisValue::String("unexpected_status".into()),
            RedisValue::Nil,
        ] {
            let err = make_outbox(Ok(bad_reply))
                .reschedule_or_dead_letter(record, claim_now_ms + 20)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                AginixError::AdapterFailure(ref adapter)
                    if adapter.kind() == AdapterErrorKind::Protocol
            ));
        }
    }

    #[tokio::test]
    async fn worker_observes_dependency_failures_on_partial_redis_errors() {
        let backing = Arc::new(FakeOutboxRedis::default());
        let faulty = Arc::new(ScriptFaultRedis::new(Arc::clone(&backing)));
        let policy = RedisRevokeOutboxPolicy::new("aginix:depfail")
            .with_initial_grace(Duration::ZERO)
            .with_lease_ttl(Duration::from_millis(50))
            .with_retry_max_attempts(5);
        let outbox = Arc::new(
            RedisGitHubRevokeOutbox::new(
                Arc::clone(&faulty),
                test_connection(),
                EncryptedSecretProtector::new([0x82; 32]),
                policy,
            )
            .expect("outbox"),
        );
        let metrics = Arc::new(OperationalMetrics::default());
        let token = GitHubAccessToken::from_verified_transport("gho_partial_fail").unwrap();
        outbox.enqueue(&token).await.expect("enqueue");

        let t0 = current_unix_ms_for_test();

        // 1. Redis failure during claim increments dependency_call_failures.
        faulty.set_fail_script(Some(CLAIM_SCRIPT));
        let ok_worker = GitHubRevokeWorker::new(
            Arc::clone(&outbox),
            Arc::new(FakeRevoker::new(0)),
            Some(Arc::clone(&metrics)),
        );
        assert_eq!(ok_worker.run_once(t0).await, 0);
        assert_eq!(metrics.snapshot().dependency_call_failures, 1);

        // 2. Redis failure during complete increments dependency_call_failures.
        faulty.set_fail_script(Some(ACK_SCRIPT));
        assert_eq!(ok_worker.run_once(t0).await, 1);
        assert_eq!(metrics.snapshot().dependency_call_failures, 2);

        // 3. Redis failure during reschedule increments dependency_call_failures.
        faulty.set_fail_script(Some(RESCHEDULE_SCRIPT));
        let fail_worker = GitHubRevokeWorker::new(
            Arc::clone(&outbox),
            Arc::new(FakeRevoker::new(10)),
            Some(Arc::clone(&metrics)),
        );
        assert_eq!(fail_worker.run_once(t0 + 100).await, 1);
        assert_eq!(metrics.snapshot().dependency_call_failures, 3);
    }

    #[tokio::test]
    async fn orphaned_due_and_inflight_ids_are_cleaned_without_blocking_healthy_records() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis),
            test_connection(),
            EncryptedSecretProtector::new([0x93; 32]),
            RedisRevokeOutboxPolicy::new("aginix:orphans").with_initial_grace(Duration::ZERO),
        )
        .expect("outbox");

        let token = GitHubAccessToken::from_verified_transport("gho_healthy_with_orphans").unwrap();
        let healthy_id = outbox.enqueue(&token).await.expect("enqueue healthy");
        let now_ms = current_unix_ms_for_test() + 50;

        // Inject an expired inflight orphan and a due orphan with stale leases and no data entry.
        let inflight_orphan = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let due_orphan = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        redis.insert_zset_member(outbox.inflight_key(), inflight_orphan, now_ms - 10);
        redis.set_hash_value(outbox.leases_key(), inflight_orphan, "99");
        redis.insert_zset_member(outbox.due_key(), due_orphan, now_ms - 10);
        redis.set_hash_value(outbox.leases_key(), due_orphan, "100");

        let (claimed, dead_letters) = outbox
            .claim_due_with_dead_letters(now_ms, 4)
            .await
            .expect("claim cleans orphans");
        assert_eq!(dead_letters, 0);
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].record_id(), healthy_id);

        // Both orphans must be scrubbed from due, inflight, and leases.
        assert!(redis.zset_members(outbox.due_key()).is_empty());
        assert_eq!(
            redis
                .zset_members(outbox.inflight_key())
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec![healthy_id.clone()]
        );
        assert!(redis
            .hash_value(outbox.leases_key(), inflight_orphan)
            .is_none());
        assert!(redis.hash_value(outbox.leases_key(), due_orphan).is_none());
        assert!(redis.hash_value(outbox.leases_key(), &healthy_id).is_some());
    }

    #[tokio::test]
    async fn dead_letter_list_replay_and_purge() {
        let redis = Arc::new(FakeOutboxRedis::default());
        let policy = RedisRevokeOutboxPolicy::new("aginix:test")
            .with_initial_grace(Duration::ZERO)
            .with_retry_max_attempts(1);
        let outbox = RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis),
            test_connection(),
            EncryptedSecretProtector::new([0x45; 32]),
            policy,
        )
        .expect("outbox");

        let token = GitHubAccessToken::from_verified_transport("gho_secret_dlq_token").unwrap();
        let id = outbox.enqueue(&token).await.expect("enqueue");
        let now_ms = current_unix_ms_for_test() + 1_000;
        let claimed = outbox.claim_due(now_ms, 10).await.expect("claim");
        assert_eq!(claimed.len(), 1);
        let outcome = outbox
            .reschedule_or_dead_letter(&claimed[0], now_ms + 10)
            .await
            .expect("dead letter");
        assert_eq!(outcome, RevokeRetryOutcome::DeadLettered);

        // Inject a legacy DLQ entry without retained payload.
        let legacy_id = "deadbeef00000001";
        let missing_id = "deadbeef00000002";
        {
            let mut st = redis.state.lock().expect("lock");
            st.zsets
                .entry(outbox.dlq_key().to_owned())
                .or_default()
                .insert(legacy_id.into(), 1_699_999_999_000);
        }

        let listed = outbox.list_dead_letters(20).await.expect("list dlq");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].record_id, id);
        assert_eq!(listed[0].attempt, Some(1));
        assert!(listed[0].replayable);
        assert_eq!(listed[1].record_id, legacy_id);
        assert!(!listed[1].replayable);
        assert!(!format!("{:?}", listed[0]).contains("gho_secret_dlq_token"));

        // Non-hex record IDs are rejected with InvalidRequest.
        assert!(outbox
            .replay_dead_letter("bad-non-hex!", now_ms + 5_000)
            .await
            .is_err());

        // Replaying legacy entry returns PayloadNotRetained; missing returns NotFound.
        assert_eq!(
            outbox
                .replay_dead_letter(legacy_id, now_ms + 5_000)
                .await
                .expect("replay legacy"),
            DeadLetterReplayOutcome::PayloadNotRetained
        );
        assert_eq!(
            outbox
                .replay_dead_letter(missing_id, now_ms + 5_000)
                .await
                .expect("replay missing"),
            DeadLetterReplayOutcome::NotFound
        );

        // Replaying valid entry moves it back to due queue and removes from DLQ.
        assert_eq!(
            outbox
                .replay_dead_letter(&id, now_ms + 5_000)
                .await
                .expect("replay valid"),
            DeadLetterReplayOutcome::Replayed
        );
        let reclaimed = outbox.claim_due(now_ms + 5_001, 10).await.expect("reclaim");
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].record_id(), id);
        assert_eq!(reclaimed[0].attempt(), 0);

        // Purging legacy entry removes it cleanly; second purge returns false.
        assert!(outbox.purge_dead_letter(legacy_id).await.expect("purge"));
        assert!(!outbox
            .purge_dead_letter(legacy_id)
            .await
            .expect("purge again"));
    }
}
/// Redacted metadata for a dead-lettered GitHub OAuth revocation intent.
/// Never carries ciphertext or plaintext OAuth tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct RevokeDeadLetterSummary {
    /// Opaque outbox record identifier.
    pub record_id: String,
    /// Recorded retry attempt count when dead-lettered (`None` for legacy records without retained payload).
    pub attempt: Option<u32>,
    /// Original enqueue timestamp in Unix milliseconds (`None` for legacy records without retained payload).
    pub enqueued_at_unix_ms: Option<u64>,
    /// Timestamp in Unix milliseconds when the record entered the dead-letter queue.
    pub dead_lettered_at_unix_ms: u64,
    /// Whether an encrypted payload is retained and eligible for atomic replay.
    pub replayable: bool,
}

impl fmt::Debug for RevokeDeadLetterSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RevokeDeadLetterSummary")
            .field("record_id", &self.record_id)
            .field("attempt", &self.attempt)
            .field("enqueued_at_unix_ms", &self.enqueued_at_unix_ms)
            .field("dead_lettered_at_unix_ms", &self.dead_lettered_at_unix_ms)
            .field("replayable", &self.replayable)
            .finish()
    }
}

/// Outcome of attempting to atomically replay one dead-lettered revocation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadLetterReplayOutcome {
    /// Record was moved back to the due queue with attempt counter reset to `0`.
    Replayed,
    /// Record ID was not present in the dead-letter queue.
    NotFound,
    /// Record exists in the dead-letter ZSet but has no retained encrypted payload (legacy entry).
    PayloadNotRetained,
}
