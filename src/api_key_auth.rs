//! Tenant API key authentication, instant Redis revocation blacklist, and multi-source Bearer
//! identity provider composition (`agx_` API Key + v2 Session).

use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hmac::{Hmac, Mac as _};
use sha2::Sha256;

use crate::{
    AdapterError, AdapterErrorKind, AginixError, AuthenticatedIdentity, AuthenticationRequest,
    BoxFuture, DynamicPolicyStore, IdentityProvider, RedisCommandClient, RedisCommandRequest,
    RedisConnectionConfig, RedisValue, Result,
};

/// Required prefix identifying tenant API key Bearer credentials.
pub const API_KEY_BEARER_PREFIX: &str = "agx_";

/// Default revocation blacklist TTL (30 days) when an API key has no explicit expiration timestamp.
pub const DEFAULT_API_KEY_REVOCATION_TTL_SECS: u64 = 30 * 86_400;

/// Safety margin added past `expires_at` when calculating Redis revocation TTLs.
pub const API_KEY_REVOCATION_TTL_GRACE_SECS: u64 = 60;

const MAX_REDIS_PREFIX_BYTES: usize = 128;
const MAX_KEY_ID_BYTES: usize = 128;
const API_KEY_TOTAL_LEN: usize = 4 + 8 + 1 + 32; // agx_<8hex>_<32hex>

/// Returns `true` if `credential` carries the `agx_` tenant API key prefix.
pub fn is_api_key_credential(credential: &str) -> bool {
    credential.starts_with(API_KEY_BEARER_PREFIX)
}

/// Validates that `plaintext` strictly matches `agx_<8-lowercase-hex>_<32-lowercase-hex>`.
pub fn validate_api_key_format(plaintext: &str) -> bool {
    let bytes = plaintext.as_bytes();
    if bytes.len() != API_KEY_TOTAL_LEN || !plaintext.starts_with(API_KEY_BEARER_PREFIX) {
        return false;
    }
    if bytes[12] != b'_' {
        return false;
    }
    bytes[4..12].iter().all(is_lower_hex) && bytes[13..].iter().all(is_lower_hex)
}

fn is_lower_hex(byte: &u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
}

/// Computes the canonical 64-character lowercase hex keyed `HMAC-SHA256(key, plaintext)`.
///
/// Produces byte-for-byte identical output to Go's `store.ComputeAPIKeyHMAC`.
pub fn compute_api_key_hmac_hex(key: &[u8; 32], plaintext: &str) -> String {
    type HmacSha256 = Hmac<Sha256>;
    // HMAC accepts any key length; 32-byte key initialization is infallible.
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => unreachable!("HMAC-SHA256 accepts 32-byte keys"),
    };
    mac.update(plaintext.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Computes a bounded revocation TTL covering `expires_at_unix_secs` plus a grace window,
/// or [`DEFAULT_API_KEY_REVOCATION_TTL_SECS`] when the key has no expiration.
pub fn revocation_ttl_for_expiry(expires_at_unix_secs: Option<u64>, now: SystemTime) -> Duration {
    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let secs = match expires_at_unix_secs {
        Some(exp) => exp
            .saturating_sub(now_secs)
            .saturating_add(API_KEY_REVOCATION_TTL_GRACE_SECS)
            .clamp(
                API_KEY_REVOCATION_TTL_GRACE_SECS,
                DEFAULT_API_KEY_REVOCATION_TTL_SECS,
            ),
        None => DEFAULT_API_KEY_REVOCATION_TTL_SECS,
    };
    Duration::from_secs(secs)
}

/// Shared store boundary for cluster-wide instant tenant API key revocation (< 1s invalidation).
///
/// Implementations MUST fail closed (return `Err(AginixError::AdapterFailure(_))`) when the
/// underlying revocation store is unreachable or returns malformed responses.
pub trait ApiKeyRevocationStore: Send + Sync + fmt::Debug {
    /// Records `key_id` as revoked for at least `ttl`.
    fn revoke<'a>(&'a self, key_id: &'a str, ttl: Duration) -> BoxFuture<'a, Result<()>>;

    /// Checks whether `key_id` is currently in the revocation blacklist.
    fn is_revoked<'a>(&'a self, key_id: &'a str) -> BoxFuture<'a, Result<bool>>;

    /// Reports whether the revocation store is healthy.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

/// Local in-memory [`ApiKeyRevocationStore`] for offline unit and integration tests.
#[derive(Default)]
pub struct InMemoryApiKeyRevocationStore {
    entries: Mutex<BTreeMap<String, SystemTime>>,
}

impl fmt::Debug for InMemoryApiKeyRevocationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemoryApiKeyRevocationStore")
            .field("revoked_count", &count)
            .finish()
    }
}

impl InMemoryApiKeyRevocationStore {
    /// Creates an empty in-memory revocation store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl ApiKeyRevocationStore for InMemoryApiKeyRevocationStore {
    fn revoke<'a>(&'a self, key_id: &'a str, ttl: Duration) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            validate_key_id(key_id)?;
            let ttl = ttl.max(Duration::from_secs(1));
            let expires_at = SystemTime::now()
                .checked_add(ttl)
                .unwrap_or(SystemTime::now());
            let mut guard = self.entries.lock().map_err(|_| {
                AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Server,
                    "API key revocation store lock poisoned",
                ))
            })?;
            guard.insert(key_id.to_owned(), expires_at);
            Ok(())
        })
    }

    fn is_revoked<'a>(&'a self, key_id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            validate_key_id(key_id)?;
            let now = SystemTime::now();
            let mut guard = self.entries.lock().map_err(|_| {
                AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Server,
                    "API key revocation store lock poisoned",
                ))
            })?;
            if let Some(&exp) = guard.get(key_id) {
                if exp > now {
                    return Ok(true);
                }
                guard.remove(key_id);
            }
            Ok(false)
        })
    }
}

/// Redis-backed cluster-wide instant API key revocation blacklist.
///
/// Keys use Redis Cluster hash-tag scoping `{<key_prefix>:apikey:revoked}:<key_id>` with explicit
/// TTLs. Any Redis transport or protocol error fails closed (`AdapterFailure` -> HTTP `503`).
pub struct RedisApiKeyRevocationStore<C> {
    client: C,
    key_prefix: String,
    config: RedisConnectionConfig,
    timeout: Duration,
}

impl<C> fmt::Debug for RedisApiKeyRevocationStore<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisApiKeyRevocationStore")
            .field("key_prefix", &self.key_prefix)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl<C> RedisApiKeyRevocationStore<C>
where
    C: RedisCommandClient,
{
    /// Builds a validated Redis API key revocation blacklist store.
    pub fn new(
        client: C,
        key_prefix: impl Into<String>,
        config: RedisConnectionConfig,
        timeout: Duration,
    ) -> Result<Self> {
        let key_prefix = validate_redis_prefix(key_prefix.into())?;
        if timeout.is_zero() {
            return Err(AginixError::InvalidRequest(
                "API key revocation Redis timeout must be positive".into(),
            ));
        }
        Ok(Self {
            client,
            key_prefix,
            config,
            timeout,
        })
    }

    /// Formats the canonical Redis Cluster hash-tagged revocation key for `key_id`.
    pub fn revocation_key(&self, key_id: &str) -> String {
        format!("{{{}:apikey:revoked}}:{key_id}", self.key_prefix)
    }
}

impl<C> ApiKeyRevocationStore for RedisApiKeyRevocationStore<C>
where
    C: RedisCommandClient,
{
    fn revoke<'a>(&'a self, key_id: &'a str, ttl: Duration) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            validate_key_id(key_id)?;
            let ttl_secs = ttl.as_secs().max(1);
            let request = RedisCommandRequest {
                command: "SET".into(),
                args: vec![
                    self.revocation_key(key_id),
                    "1".into(),
                    "EX".into(),
                    ttl_secs.to_string(),
                ],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            match response {
                RedisValue::String(value) if value.eq_ignore_ascii_case("OK") => Ok(()),
                _ => Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "API key revocation Redis SET response is invalid",
                ))),
            }
        })
    }

    fn is_revoked<'a>(&'a self, key_id: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            validate_key_id(key_id)?;
            let request = RedisCommandRequest {
                command: "EXISTS".into(),
                args: vec![self.revocation_key(key_id)],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            match response {
                RedisValue::Integer(0) => Ok(false),
                RedisValue::Integer(n) if n > 0 => Ok(true),
                RedisValue::String(ref s) if s == "0" => Ok(false),
                RedisValue::String(ref s) if s == "1" => Ok(true),
                _ => Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "API key revocation Redis EXISTS response is invalid",
                ))),
            }
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.client.ping(&self.config)
    }
}

/// Authenticates `agx_` tenant API keys using a shared 32-byte HMAC-SHA256 key, the synced
/// [`DynamicPolicyStore`] snapshot, and a fail-closed [`ApiKeyRevocationStore`].
pub struct TenantApiKeyAuthenticator<R> {
    hmac_key: [u8; 32],
    policy_store: Arc<DynamicPolicyStore>,
    revocation_store: Arc<R>,
}

impl<R> fmt::Debug for TenantApiKeyAuthenticator<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantApiKeyAuthenticator")
            .field("hmac_key", &"<redacted>")
            .field("policy_store", &self.policy_store)
            .field("revocation_store", &"<configured>")
            .finish()
    }
}

impl<R> TenantApiKeyAuthenticator<R>
where
    R: ApiKeyRevocationStore,
{
    /// Creates a tenant API key authenticator bound to the shared 32-byte HMAC key,
    /// dynamic control-plane store, and instant revocation blacklist.
    pub fn new(
        hmac_key: [u8; 32],
        policy_store: Arc<DynamicPolicyStore>,
        revocation_store: Arc<R>,
    ) -> Self {
        Self {
            hmac_key,
            policy_store,
            revocation_store,
        }
    }
}

impl<R> IdentityProvider for TenantApiKeyAuthenticator<R>
where
    R: ApiKeyRevocationStore + 'static,
{
    fn authenticate<'a>(
        &'a self,
        request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, Result<AuthenticatedIdentity>> {
        Box::pin(async move {
            let (identity, _) = self.authenticate_with_expiry(request).await?;
            Ok(identity)
        })
    }

    fn authenticate_with_expiry<'a>(
        &'a self,
        request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, Result<(AuthenticatedIdentity, Option<SystemTime>)>> {
        Box::pin(async move {
            if !validate_api_key_format(request.credential) {
                return Err(AginixError::Unauthorized);
            }
            let digest_hex = compute_api_key_hmac_hex(&self.hmac_key, request.credential);
            let Some(record) = self.policy_store.lookup_api_key_by_hash(&digest_hex) else {
                return Err(AginixError::Unauthorized);
            };
            if record.status != "active" {
                return Err(AginixError::Unauthorized);
            }
            if self.policy_store.is_tenant_suspended(&record.tenant_id) {
                return Err(AginixError::Unauthorized);
            }
            let expires_at = if let Some(exp_secs) = record.expires_at_unix_secs {
                if exp_secs > crate::control_plane::MAX_API_KEY_EXPIRES_AT_UNIX_SECS {
                    return Err(AginixError::Unauthorized);
                }
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if now_secs >= exp_secs {
                    return Err(AginixError::Unauthorized);
                }
                let Some(exp_time) = UNIX_EPOCH.checked_add(Duration::from_secs(exp_secs)) else {
                    return Err(AginixError::Unauthorized);
                };
                Some(exp_time)
            } else {
                None
            };
            // Fail-closed: any error from the revocation store propagates as AdapterFailure (HTTP 503).
            if self.revocation_store.is_revoked(&record.key_id).await? {
                return Err(AginixError::Unauthorized);
            }
            let policy_version = self.policy_store.policy_version_for_revision();
            let identity = AuthenticatedIdentity::new(
                format!("apikey:{}", record.key_id),
                record.tenant_id,
                record.permissions,
                record.data_scopes,
                "api_key",
                policy_version,
            )?;
            Ok((identity, expires_at))
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.revocation_store.readiness()
    }
}

/// Multi-source Bearer [`IdentityProvider`] dispatching `agx_` credentials to the tenant API key
/// authenticator and all other Bearer tokens to the existing v2 Session identity provider.
pub struct CompositeIdentityProvider<S, A> {
    session_provider: S,
    api_key_provider: Option<A>,
}

impl<S, A> fmt::Debug for CompositeIdentityProvider<S, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeIdentityProvider")
            .field("session_provider", &"<redacted>")
            .field("api_key_enabled", &self.api_key_provider.is_some())
            .finish()
    }
}

impl<S, A> CompositeIdentityProvider<S, A> {
    /// Creates a composite provider combining v2 Session auth with optional `agx_` API key auth.
    pub fn new(session_provider: S, api_key_provider: Option<A>) -> Self {
        Self {
            session_provider,
            api_key_provider,
        }
    }
}

impl<S, A> IdentityProvider for CompositeIdentityProvider<S, A>
where
    S: IdentityProvider,
    A: IdentityProvider,
{
    fn authenticate<'a>(
        &'a self,
        request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, Result<AuthenticatedIdentity>> {
        if is_api_key_credential(request.credential) {
            match &self.api_key_provider {
                Some(provider) => provider.authenticate(request),
                None => Box::pin(async { Err(AginixError::Unauthorized) }),
            }
        } else {
            self.session_provider.authenticate(request)
        }
    }

    fn authenticate_with_expiry<'a>(
        &'a self,
        request: &'a AuthenticationRequest<'a>,
    ) -> BoxFuture<'a, Result<(AuthenticatedIdentity, Option<SystemTime>)>> {
        if is_api_key_credential(request.credential) {
            match &self.api_key_provider {
                Some(provider) => provider.authenticate_with_expiry(request),
                None => Box::pin(async { Err(AginixError::Unauthorized) }),
            }
        } else {
            self.session_provider.authenticate_with_expiry(request)
        }
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let session_ok = self.session_provider.readiness().await;
            let api_key_ok = match &self.api_key_provider {
                Some(provider) => provider.readiness().await,
                None => true,
            };
            session_ok && api_key_ok
        })
    }
}

fn validate_redis_prefix(prefix: String) -> Result<String> {
    if prefix.is_empty()
        || prefix.len() > MAX_REDIS_PREFIX_BYTES
        || prefix
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b <= 0x1f || b == 0x7f || b == b'{' || b == b'}')
    {
        return Err(AginixError::InvalidRequest(
            "API key revocation Redis key_prefix is invalid".into(),
        ));
    }
    Ok(prefix)
}

fn validate_key_id(key_id: &str) -> Result<()> {
    if key_id.is_empty()
        || key_id.len() > MAX_KEY_ID_BYTES
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AginixError::InvalidRequest("invalid API key_id".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DynamicPolicySnapshot, DynamicTenant, DynamicTenantApiKey, GitHubClaimMapper,
        GitHubOrganizationMapping, GlobalHardCeilings, RedisTopology,
    };
    use std::collections::BTreeMap;

    fn test_hmac_key() -> [u8; 32] {
        core::array::from_fn(|idx| (idx + 1) as u8)
    }

    fn test_store(
        keys: Vec<DynamicTenantApiKey>,
        tenants: Vec<DynamicTenant>,
    ) -> Arc<DynamicPolicyStore> {
        let ceilings = GlobalHardCeilings {
            max_iterations: 4,
            max_tasks: 16,
            max_candidates: 100,
            max_limit: 50,
            quota_window_secs: 60,
            quota_max_requests: 600,
            quota_max_active: 32,
            require_grounding: true,
        };
        let mapper = GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "seed".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .unwrap();
        let store = Arc::new(DynamicPolicyStore::new(
            ceilings,
            BTreeMap::new(),
            mapper,
            "policy-v1",
        ));
        store
            .apply_snapshot(DynamicPolicySnapshot {
                revision: 5,
                tenants,
                api_keys: keys,
                ..Default::default()
            })
            .expect("apply snapshot");
        store
    }

    #[derive(Debug)]
    struct FailingRevocationStore;

    impl ApiKeyRevocationStore for FailingRevocationStore {
        fn revoke<'a>(&'a self, _key_id: &'a str, _ttl: Duration) -> BoxFuture<'a, Result<()>> {
            Box::pin(async {
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Transport,
                    "redis down",
                )))
            })
        }

        fn is_revoked<'a>(&'a self, _key_id: &'a str) -> BoxFuture<'a, Result<bool>> {
            Box::pin(async {
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Transport,
                    "redis down",
                )))
            })
        }

        fn readiness(&self) -> BoxFuture<'_, bool> {
            Box::pin(async { false })
        }
    }

    #[derive(Debug)]
    struct StaticSessionProvider;

    impl IdentityProvider for StaticSessionProvider {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, Result<AuthenticatedIdentity>> {
            Box::pin(async move {
                if request.credential == "session-token-v2" {
                    AuthenticatedIdentity::new(
                        "gh:42",
                        "tenant-session",
                        vec!["search:read".into()],
                        vec!["wiki".into()],
                        "github_session",
                        "policy-v1",
                    )
                } else {
                    Err(AginixError::Unauthorized)
                }
            })
        }
    }

    #[derive(Debug, Default)]
    struct FakeRedisClient {
        keys: Mutex<BTreeMap<String, String>>,
        fail: Mutex<bool>,
    }

    impl RedisCommandClient for FakeRedisClient {
        fn execute<'a>(
            &'a self,
            request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, Result<RedisValue>> {
            Box::pin(async move {
                if *self.fail.lock().unwrap() {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "simulated redis outage",
                    )));
                }
                let mut map = self.keys.lock().unwrap();
                match request.command.as_str() {
                    "SET" => {
                        map.insert(request.args[0].clone(), request.args[1].clone());
                        Ok(RedisValue::String("OK".into()))
                    }
                    "EXISTS" => {
                        let present = i64::from(map.contains_key(&request.args[0]));
                        Ok(RedisValue::Integer(present))
                    }
                    _ => Ok(RedisValue::Nil),
                }
            })
        }

        fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            Box::pin(async move { !*self.fail.lock().unwrap() })
        }
    }

    #[test]
    fn cross_language_hmac_sha256_test_vector_matches_go_gateway() {
        let key = test_hmac_key();
        let plaintext = "agx_1234abcd_00112233445566778899aabbccddeeff";
        assert!(validate_api_key_format(plaintext));
        assert_eq!(
            compute_api_key_hmac_hex(&key, plaintext),
            "7fa24918bf5726e1681beb464d73e566b6fef6d0b82527e4c2e021c1c2777d88"
        );
        assert!(!validate_api_key_format(
            "agx_1234ABCD_00112233445566778899aabbccddeeff"
        ));
        assert!(!validate_api_key_format("agx_short"));
        assert!(!validate_api_key_format("session_token"));
    }

    #[tokio::test]
    async fn api_key_authenticator_enforces_hmac_expiry_suspension_revocation_and_fail_closed_redis(
    ) {
        let key = test_hmac_key();
        let plaintext = "agx_1234abcd_00112233445566778899aabbccddeeff";
        let hash = compute_api_key_hmac_hex(&key, plaintext);
        let future_exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let past_exp = 1_600_000_000;

        let expired_plain = "agx_deadbeef_00112233445566778899aabbccddeeff";
        let suspended_plain = "agx_55556666_00112233445566778899aabbccddeeff";
        let revoked_snap_plain = "agx_77778888_00112233445566778899aabbccddeeff";

        let policy_store = test_store(
            vec![
                DynamicTenantApiKey {
                    key_id: "key-active".into(),
                    tenant_id: "tenant-a".into(),
                    name: "active".into(),
                    key_prefix: "agx_1234abcd".into(),
                    key_hash: hash,
                    permissions: vec!["search:read".into(), "documents:write".into()],
                    data_scopes: vec!["docs".into(), "kb".into()],
                    status: "active".into(),
                    expires_at_unix_secs: Some(future_exp),
                    revision: 1,
                },
                DynamicTenantApiKey {
                    key_id: "key-expired".into(),
                    tenant_id: "tenant-a".into(),
                    name: "expired".into(),
                    key_prefix: "agx_deadbeef".into(),
                    key_hash: compute_api_key_hmac_hex(&key, expired_plain),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["docs".into()],
                    status: "active".into(),
                    expires_at_unix_secs: Some(past_exp),
                    revision: 1,
                },
                DynamicTenantApiKey {
                    key_id: "key-suspended".into(),
                    tenant_id: "tenant-suspended".into(),
                    name: "susp".into(),
                    key_prefix: "agx_55556666".into(),
                    key_hash: compute_api_key_hmac_hex(&key, suspended_plain),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["docs".into()],
                    status: "active".into(),
                    expires_at_unix_secs: None,
                    revision: 1,
                },
                DynamicTenantApiKey {
                    key_id: "key-revoked-snap".into(),
                    tenant_id: "tenant-a".into(),
                    name: "rev".into(),
                    key_prefix: "agx_77778888".into(),
                    key_hash: compute_api_key_hmac_hex(&key, revoked_snap_plain),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["docs".into()],
                    status: "revoked".into(),
                    expires_at_unix_secs: None,
                    revision: 2,
                },
            ],
            vec![
                DynamicTenant {
                    tenant_id: "tenant-a".into(),
                    display_name: "A".into(),
                    status: "active".into(),
                    revision: 1,
                },
                DynamicTenant {
                    tenant_id: "tenant-suspended".into(),
                    display_name: "Susp".into(),
                    status: "suspended".into(),
                    revision: 1,
                },
            ],
        );

        let fake_redis = Arc::new(FakeRedisClient::default());
        let redis_cfg = RedisConnectionConfig {
            topology: RedisTopology::Standalone {
                endpoint: "127.0.0.1:6379".into(),
            },
            tls: false,
            username: None,
            password_ref: None,
            database: Some(0),
            timeout: Duration::from_secs(2),
        };
        let revocations = Arc::new(
            RedisApiKeyRevocationStore::new(
                Arc::clone(&fake_redis),
                "aginix:test",
                redis_cfg,
                Duration::from_secs(2),
            )
            .unwrap(),
        );
        assert_eq!(
            revocations.revocation_key("key-active"),
            "{aginix:test:apikey:revoked}:key-active"
        );

        let auth = TenantApiKeyAuthenticator::new(
            key,
            Arc::clone(&policy_store),
            Arc::clone(&revocations),
        );
        assert!(!format!("{auth:?}").contains("010203"));

        // 1. Valid active key authenticates cleanly.
        let req = AuthenticationRequest {
            credential: plaintext,
            request_id: "req-1",
            trace_id: "0123456789abcdef0123456789abcdef",
        };
        let (id, exp) = auth
            .authenticate_with_expiry(&req)
            .await
            .expect("valid api key");
        assert_eq!(id.subject_id(), "apikey:key-active");
        assert_eq!(id.tenant_id(), "tenant-a");
        assert_eq!(id.authentication_source(), "api_key");
        assert_eq!(id.permissions(), &["search:read", "documents:write"]);
        assert_eq!(id.data_scopes(), &["docs", "kb"]);
        assert_eq!(id.policy_version(), "policy-v1-r5");
        assert!(exp.is_some());

        // 2. Expired, suspended-tenant, snapshot-revoked, and wrong keys fail with Unauthorized.
        for bad_cred in [
            expired_plain,
            suspended_plain,
            revoked_snap_plain,
            "agx_00000000_00112233445566778899aabbccddeeff",
            "not-an-api-key",
        ] {
            let bad_req = AuthenticationRequest {
                credential: bad_cred,
                request_id: "req-bad",
                trace_id: "0123456789abcdef0123456789abcdef",
            };
            assert_eq!(
                auth.authenticate(&bad_req).await,
                Err(AginixError::Unauthorized),
                "expected Unauthorized for {bad_cred}"
            );
        }

        // 3. Instant Redis revocation immediately rejects active key even with stale snapshot.
        revocations
            .revoke("key-active", Duration::from_secs(300))
            .await
            .expect("revoke in redis");
        assert_eq!(
            auth.authenticate(&req).await,
            Err(AginixError::Unauthorized)
        );

        // 4. Redis outage MUST fail closed with AdapterFailure (never allow!).
        *fake_redis.fail.lock().unwrap() = true;
        let outage_err = auth.authenticate(&req).await.expect_err("must fail closed");
        assert!(matches!(outage_err, AginixError::AdapterFailure(_)));
        assert!(!auth.readiness().await);

        // FailingRevocationStore also fails closed.
        let failing_auth = TenantApiKeyAuthenticator::new(
            key,
            Arc::clone(&policy_store),
            Arc::new(FailingRevocationStore),
        );
        assert!(matches!(
            failing_auth.authenticate(&req).await,
            Err(AginixError::AdapterFailure(_))
        ));

        // 5. CompositeIdentityProvider routes agx_ to API key provider and others to session provider.
        *fake_redis.fail.lock().unwrap() = false;
        fake_redis.keys.lock().unwrap().clear();
        let composite = CompositeIdentityProvider::new(StaticSessionProvider, Some(auth));
        let session_req = AuthenticationRequest {
            credential: "session-token-v2",
            request_id: "req-s",
            trace_id: "0123456789abcdef0123456789abcdef",
        };
        let session_id = composite
            .authenticate(&session_req)
            .await
            .expect("session auth");
        assert_eq!(session_id.tenant_id(), "tenant-session");
        let api_id = composite.authenticate(&req).await.expect("api key auth");
        assert_eq!(api_id.tenant_id(), "tenant-a");

        // Composite without API key provider rejects agx_ credentials fail-closed.
        let session_only: CompositeIdentityProvider<
            StaticSessionProvider,
            TenantApiKeyAuthenticator<InMemoryApiKeyRevocationStore>,
        > = CompositeIdentityProvider::new(StaticSessionProvider, None);
        assert_eq!(
            session_only.authenticate(&req).await,
            Err(AginixError::Unauthorized)
        );
    }

    #[tokio::test]
    async fn api_key_auth_rejects_u64_max_expiry_fail_closed_without_panic() {
        let key: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        let plaintext = "agx_1234abcd_00112233445566778899aabbccddeeff";
        let hash = compute_api_key_hmac_hex(&key, plaintext);
        let policy_store = test_store(Vec::new(), Vec::new());

        // Directly verify UNIX_EPOCH.checked_add overflow fails closed (no panic) and that
        // applying an overflow snapshot is rejected at the policy boundary too.
        assert!(UNIX_EPOCH
            .checked_add(Duration::from_secs(u64::MAX))
            .is_none());

        let bad_snap = DynamicPolicySnapshot {
            revision: 6,
            tenants: vec![DynamicTenant {
                tenant_id: "tenant-a".into(),
                display_name: "Tenant A".into(),
                status: "active".into(),
                revision: 1,
            }],
            api_keys: vec![DynamicTenantApiKey {
                key_id: "key-overflow".into(),
                tenant_id: "tenant-a".into(),
                name: "overflow".into(),
                key_prefix: "agx_1234abcd".into(),
                key_hash: hash,
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
                status: "active".into(),
                expires_at_unix_secs: Some(u64::MAX),
                revision: 1,
            }],
            ..Default::default()
        };
        assert!(policy_store.apply_snapshot(bad_snap).is_err());

        let auth = TenantApiKeyAuthenticator::new(
            key,
            Arc::clone(&policy_store),
            Arc::new(InMemoryApiKeyRevocationStore::default()),
        );
        let req = AuthenticationRequest {
            credential: plaintext,
            request_id: "req-max",
            trace_id: "0123456789abcdef0123456789abcdef",
        };
        assert_eq!(
            auth.authenticate(&req).await,
            Err(AginixError::Unauthorized)
        );
    }

    #[tokio::test]
    async fn redis_revocation_store_fails_closed_on_nil_exists_reply() {
        #[derive(Debug)]
        struct NilExistsRedisClient;

        impl RedisCommandClient for NilExistsRedisClient {
            fn execute<'a>(
                &'a self,
                _request: &'a RedisCommandRequest,
            ) -> BoxFuture<'a, Result<RedisValue>> {
                Box::pin(async { Ok(RedisValue::Nil) })
            }

            fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
                Box::pin(async { true })
            }
        }

        let config = RedisConnectionConfig::standalone("rediss://redis.example.com:6379");
        let store = RedisApiKeyRevocationStore::new(
            NilExistsRedisClient,
            "aginix:test:api_key_revoked",
            config,
            Duration::from_secs(2),
        )
        .unwrap();
        let err = store
            .is_revoked("key-active")
            .await
            .expect_err("unexpected Nil from EXISTS must fail closed");
        assert!(matches!(
            err,
            AginixError::AdapterFailure(ref e) if e.kind() == AdapterErrorKind::Protocol
        ));
    }
}
