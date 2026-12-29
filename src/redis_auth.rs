use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;

use crate::{
    oidc_auth::{
        constant_time_eq_bytes, validate_oidc_provider_id, OidcStateRecord, OidcStateStore,
    },
    AuthenticatedIdentity, BoxFuture, EncryptedSecretProtector, GitHubAccessToken,
    GitHubSessionCredential, GitHubSessionStore, OAuthStateRecord, OAuthStateStore,
    PendingTenantSelection, RedisCommandClient, RedisCommandRequest, RedisConnectionConfig,
    RedisValue, Result, SessionTokenProtector,
};

const TENANT_SELECTION_CONSUME_SCRIPT: &str = r#"
local value = redis.call('GET', KEYS[1])
if not value then return {'missing'} end
redis.call('DEL', KEYS[1])
return {'ok', value}
"#;

const OIDC_STATE_CONSUME_SCRIPT: &str = r#"
redis.replicate_commands()
local value = redis.call('GET', KEYS[1])
if not value then return {'missing'} end
redis.call('DEL', KEYS[1])
return {'ok', value}
"#;

const STATE_CONSUME_SCRIPT: &str = r#"
local value = redis.call('GET', KEYS[1])
if not value then return {'missing'} end
local binding, expires, encrypted = string.match(value, '^v2|([^|]+)|(%d+)|(.+)$')
if not binding or not expires or not encrypted then return {'invalid'} end
if binding ~= ARGV[1] then return {'mismatch'} end
if tonumber(expires) <= tonumber(ARGV[2]) then
  redis.call('DEL', KEYS[1])
  return {'expired'}
end
redis.call('DEL', KEYS[1])
return {'ok', encrypted, expires}
"#;

/// Redis-backed, atomically consumable OAuth state store for multi-instance deployments.
pub struct RedisOAuthStateStore<C> {
    client: C,
    prefix: String,
    protector: EncryptedSecretProtector,
    config: RedisConnectionConfig,
    timeout: Duration,
}

impl<C> std::fmt::Debug for RedisOAuthStateStore<C> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisOAuthStateStore")
            .field("prefix", &self.prefix)
            .field("protector", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl<C> RedisOAuthStateStore<C>
where
    C: RedisCommandClient,
{
    /// Creates a shared OAuth state store.
    pub fn new(
        client: C,
        prefix: impl Into<String>,
        protector: EncryptedSecretProtector,
        config: RedisConnectionConfig,
        timeout: Duration,
    ) -> Result<Self> {
        let prefix = validate_prefix(prefix.into(), "OAuth state")?;
        if timeout.is_zero() {
            return Err(crate::AginixError::InvalidRequest(
                "OAuth state Redis timeout must be positive".into(),
            ));
        }
        Ok(Self {
            client,
            prefix,
            protector,
            config,
            timeout,
        })
    }

    fn key(&self, state_key: [u8; 32]) -> String {
        format!("{}:oauth:{}", self.prefix, hex(&state_key))
    }
}

impl<C> OAuthStateStore for RedisOAuthStateStore<C>
where
    C: RedisCommandClient,
{
    fn create(&self, record: OAuthStateRecord) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let expires = unix_seconds(record.expires_at())?;
            let now = unix_seconds(SystemTime::now())?;
            let ttl = expires.saturating_sub(now);
            if ttl == 0 {
                return Err(crate::AginixError::Unauthorized);
            }
            let key = self.key(record.state_key());
            let binding = hex(&record.session_binding_key());
            let expires_text = expires.to_string();
            let aad = format!("oauth|{key}|{binding}|{expires_text}");
            let encrypted = self
                .protector
                .seal_with_aad(record.code_verifier().as_bytes(), aad.as_bytes())?;
            let value = format!("v2|{}|{}|{}", binding, expires_text, encrypted);
            let request = RedisCommandRequest {
                command: "SET".into(),
                args: vec![key, value, "NX".into(), "EX".into(), ttl.to_string()],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            match response {
                RedisValue::String(value) if value.eq_ignore_ascii_case("OK") => Ok(()),
                RedisValue::Nil => Err(crate::AginixError::InvalidRequest(
                    "OAuth state already exists".into(),
                )),
                _ => Err(crate::AginixError::AdapterFailure(
                    crate::AdapterError::new(
                        crate::AdapterErrorKind::Protocol,
                        "OAuth state Redis response is invalid",
                    ),
                )),
            }
        })
    }

    fn consume(
        &self,
        state_key: [u8; 32],
        session_binding_key: [u8; 32],
        now: SystemTime,
    ) -> BoxFuture<'_, Result<OAuthStateRecord>> {
        Box::pin(async move {
            let request = RedisCommandRequest {
                command: "EVAL".into(),
                args: vec![
                    STATE_CONSUME_SCRIPT.into(),
                    "1".into(),
                    self.key(state_key),
                    hex(&session_binding_key),
                    unix_seconds(now)?.to_string(),
                ],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            let RedisValue::Array(values) = response else {
                return Err(protocol_error(
                    "OAuth state Redis script response is invalid",
                ));
            };
            match values.first() {
                Some(RedisValue::String(status)) if status == "ok" => {
                    let encrypted = string_at(&values, 1)?;
                    let expires = string_at(&values, 2)?
                        .parse::<u64>()
                        .map_err(|_| protocol_error("OAuth state expiry is invalid"))?;
                    let key = self.key(state_key);
                    let binding = hex(&session_binding_key);
                    let aad = format!("oauth|{key}|{binding}|{expires}");
                    let verifier = String::from_utf8(
                        self.protector
                            .open_with_aad(encrypted, aad.as_bytes())
                            .map_err(|_| crate::AginixError::Unauthorized)?,
                    )
                    .map_err(|_| protocol_error("OAuth state verifier encoding is invalid"))?;
                    Ok(OAuthStateRecord::new(
                        state_key,
                        session_binding_key,
                        verifier,
                        UNIX_EPOCH + Duration::from_secs(expires),
                    ))
                }
                Some(RedisValue::String(status))
                    if matches!(
                        status.as_str(),
                        "missing" | "mismatch" | "expired" | "invalid"
                    ) =>
                {
                    Err(crate::AginixError::Unauthorized)
                }
                _ => Err(protocol_error("OAuth state is invalid")),
            }
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.client.ping(&self.config)
    }
}

/// Isolated Redis-backed, atomically consumable OIDC login state store.
///
/// Keys use the dedicated Redis Cluster hash-tag namespace `{<prefix>:oidc_state}:<state_hash>`
/// (completely isolated from GitHub OAuth's `<prefix>:oauth:<state_hash>`) and bind
/// `provider_id`, `state_hash`, and `expires_unix` into AES-256-GCM AAD so states cannot be
/// replayed across GitHub OAuth or across different OIDC providers.
pub struct RedisOidcStateStore<C> {
    client: C,
    prefix: String,
    protector: EncryptedSecretProtector,
    config: RedisConnectionConfig,
    timeout: Duration,
}

impl<C> fmt::Debug for RedisOidcStateStore<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisOidcStateStore")
            .field("prefix", &self.prefix)
            .field("protector", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl<C> RedisOidcStateStore<C>
where
    C: RedisCommandClient,
{
    /// Creates a shared isolated OIDC state store.
    pub fn new(
        client: C,
        prefix: impl Into<String>,
        protector: EncryptedSecretProtector,
        config: RedisConnectionConfig,
        timeout: Duration,
    ) -> Result<Self> {
        let prefix = validate_prefix(prefix.into(), "OIDC state")?;
        if timeout.is_zero() {
            return Err(crate::AginixError::InvalidRequest(
                "OIDC state Redis timeout must be positive".into(),
            ));
        }
        Ok(Self {
            client,
            prefix,
            protector,
            config,
            timeout,
        })
    }

    fn key(&self, state_key: [u8; 32]) -> String {
        format!("{{{}:oidc_state}}:{}", self.prefix, hex(&state_key))
    }

    fn aad(&self, provider_id: &str, state_hash: &str, expires_unix: u64) -> String {
        format!(
            "oidc-state-v1|{}|{}|{}|{}",
            self.prefix, provider_id, state_hash, expires_unix
        )
    }
}

impl<C> OidcStateStore for RedisOidcStateStore<C>
where
    C: RedisCommandClient,
{
    fn create(&self, record: OidcStateRecord) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            validate_oidc_provider_id(record.provider_id())?;
            let expires = unix_seconds(record.expires_at())?;
            let now = unix_seconds(SystemTime::now())?;
            let ttl = expires.saturating_sub(now);
            if ttl == 0 {
                return Err(crate::AginixError::Unauthorized);
            }
            let state_hash = hex(&record.state_key());
            let key = self.key(record.state_key());
            let aad = self.aad(record.provider_id(), &state_hash, expires);
            let payload = format!(
                "v1|{}|{}|{}",
                hex(&record.session_binding_key()),
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(record.code_verifier().as_bytes()),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(record.nonce().as_bytes()),
            );
            let encrypted = self
                .protector
                .seal_with_aad(payload.as_bytes(), aad.as_bytes())?;
            let value = format!("v1|{expires}|{encrypted}");
            let request = RedisCommandRequest {
                command: "SET".into(),
                args: vec![key, value, "NX".into(), "EX".into(), ttl.to_string()],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            match response {
                RedisValue::String(value) if value.eq_ignore_ascii_case("OK") => Ok(()),
                RedisValue::Nil => Err(crate::AginixError::InvalidRequest(
                    "OIDC state already exists".into(),
                )),
                _ => Err(protocol_error("OIDC state Redis response is invalid")),
            }
        })
    }

    fn consume<'a>(
        &'a self,
        provider_id: &'a str,
        state_key: [u8; 32],
        session_binding_key: [u8; 32],
        now: SystemTime,
    ) -> BoxFuture<'a, Result<OidcStateRecord>> {
        Box::pin(async move {
            if validate_oidc_provider_id(provider_id).is_err() {
                return Err(crate::AginixError::Unauthorized);
            }
            let state_hash = hex(&state_key);
            let key = self.key(state_key);
            let request = RedisCommandRequest {
                command: "EVAL".into(),
                args: vec![OIDC_STATE_CONSUME_SCRIPT.into(), "1".into(), key],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            let RedisValue::Array(values) = response else {
                return Err(protocol_error(
                    "OIDC state Redis script response is invalid",
                ));
            };
            match values.first() {
                Some(RedisValue::String(status)) if status == "ok" => {
                    let raw = string_at(&values, 1)?;
                    let mut parts = raw.splitn(3, '|');
                    let (Some(version), Some(expires_str), Some(encrypted)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        return Err(crate::AginixError::Unauthorized);
                    };
                    if version != "v1" || encrypted.is_empty() {
                        return Err(crate::AginixError::Unauthorized);
                    }
                    let expires = expires_str
                        .parse::<u64>()
                        .map_err(|_| crate::AginixError::Unauthorized)?;
                    let aad = self.aad(provider_id, &state_hash, expires);
                    let plaintext = String::from_utf8(
                        self.protector
                            .open_with_aad(encrypted, aad.as_bytes())
                            .map_err(|_| crate::AginixError::Unauthorized)?,
                    )
                    .map_err(|_| protocol_error("OIDC state payload encoding is invalid"))?;
                    if expires <= unix_seconds(now)? {
                        return Err(crate::AginixError::Unauthorized);
                    }
                    let mut fields = plaintext.splitn(4, '|');
                    let (
                        Some(p_ver),
                        Some(stored_binding_hex),
                        Some(verifier_b64),
                        Some(nonce_b64),
                    ) = (fields.next(), fields.next(), fields.next(), fields.next())
                    else {
                        return Err(crate::AginixError::Unauthorized);
                    };
                    if p_ver != "v1" {
                        return Err(crate::AginixError::Unauthorized);
                    }
                    let expected_binding_hex = hex(&session_binding_key);
                    if !constant_time_eq_bytes(
                        stored_binding_hex.as_bytes(),
                        expected_binding_hex.as_bytes(),
                    ) {
                        return Err(crate::AginixError::Unauthorized);
                    }
                    let verifier = String::from_utf8(
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(verifier_b64)
                            .map_err(|_| protocol_error("OIDC verifier encoding is invalid"))?,
                    )
                    .map_err(|_| protocol_error("OIDC verifier is not UTF-8"))?;
                    let nonce = String::from_utf8(
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(nonce_b64)
                            .map_err(|_| protocol_error("OIDC nonce encoding is invalid"))?,
                    )
                    .map_err(|_| protocol_error("OIDC nonce is not UTF-8"))?;
                    Ok(OidcStateRecord::new(
                        provider_id.to_owned(),
                        state_key,
                        session_binding_key,
                        verifier,
                        nonce,
                        UNIX_EPOCH + Duration::from_secs(expires),
                    ))
                }
                Some(RedisValue::String(status)) if status == "missing" => {
                    Err(crate::AginixError::Unauthorized)
                }
                _ => Err(protocol_error("OIDC state status is invalid")),
            }
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.client.ping(&self.config)
    }
}

#[derive(Default)]
struct InMemoryOidcStateInner {
    records: BTreeMap<[u8; 32], OidcStateRecord>,
}

/// Single-process in-memory OIDC state store for offline unit and integration tests.
#[derive(Clone, Default)]
pub struct InMemoryOidcStateStore {
    inner: Arc<Mutex<InMemoryOidcStateInner>>,
}

impl fmt::Debug for InMemoryOidcStateStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InMemoryOidcStateStore")
            .field("inner", &"<redacted>")
            .finish()
    }
}

impl OidcStateStore for InMemoryOidcStateStore {
    fn create(&self, record: OidcStateRecord) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            validate_oidc_provider_id(record.provider_id())?;
            if record.expires_at() <= SystemTime::now() {
                return Err(crate::AginixError::InvalidRequest(
                    "OIDC state expiry must be in the future".into(),
                ));
            }
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.records.contains_key(&record.state_key()) {
                return Err(crate::AginixError::InvalidRequest(
                    "OIDC state already exists".into(),
                ));
            }
            guard.records.insert(record.state_key(), record);
            Ok(())
        })
    }

    fn consume<'a>(
        &'a self,
        provider_id: &'a str,
        state_key: [u8; 32],
        session_binding_key: [u8; 32],
        now: SystemTime,
    ) -> BoxFuture<'a, Result<OidcStateRecord>> {
        Box::pin(async move {
            if validate_oidc_provider_id(provider_id).is_err() {
                return Err(crate::AginixError::Unauthorized);
            }
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(record) = guard.records.remove(&state_key) else {
                return Err(crate::AginixError::Unauthorized);
            };
            if record.provider_id() != provider_id
                || !constant_time_eq_bytes(&record.session_binding_key(), &session_binding_key)
                || record.expires_at() <= now
            {
                return Err(crate::AginixError::Unauthorized);
            }
            Ok(record)
        })
    }
}

/// Redis-backed Aginix session store with encrypted GitHub token material.
pub struct RedisGitHubSessionStore<C, P> {
    client: C,
    prefix: String,
    token_protector: P,
    secret_protector: EncryptedSecretProtector,
    config: RedisConnectionConfig,
    ttl: Duration,
    timeout: Duration,
}

impl<C, P> std::fmt::Debug for RedisGitHubSessionStore<C, P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisGitHubSessionStore")
            .field("prefix", &self.prefix)
            .field("token_protector", &"<redacted>")
            .field("secret_protector", &"<redacted>")
            .field("ttl", &self.ttl)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl<C, P> RedisGitHubSessionStore<C, P>
where
    C: RedisCommandClient,
    P: SessionTokenProtector,
{
    /// Creates a shared session store.
    pub fn new(
        client: C,
        prefix: impl Into<String>,
        token_protector: P,
        secret_protector: EncryptedSecretProtector,
        config: RedisConnectionConfig,
        ttl: Duration,
        timeout: Duration,
    ) -> Result<Self> {
        let prefix = validate_prefix(prefix.into(), "GitHub session")?;
        if ttl.as_secs() == 0 || timeout.is_zero() {
            return Err(crate::AginixError::InvalidRequest(
                "GitHub session TTL and Redis timeout must be positive".into(),
            ));
        }
        Ok(Self {
            client,
            prefix,
            token_protector,
            secret_protector,
            config,
            ttl,
            timeout,
        })
    }

    fn key(&self, credential: &str) -> String {
        format!(
            "{}:session:{}",
            self.prefix,
            hex(&self.token_protector.key(credential))
        )
    }

    fn selection_key(&self, selection_token: &str) -> String {
        format!(
            "{}:tenant-select:{}",
            self.prefix,
            hex(&self.token_protector.key(selection_token))
        )
    }
}

impl<C, P> GitHubSessionStore for RedisGitHubSessionStore<C, P>
where
    C: RedisCommandClient,
    P: SessionTokenProtector,
{
    fn issue(
        &self,
        github_token: GitHubAccessToken,
        identity: AuthenticatedIdentity,
        now: SystemTime,
    ) -> BoxFuture<'_, Result<GitHubSessionCredential>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(self.token_protector.issue()?)?;
            let expires = now.checked_add(self.ttl).ok_or_else(|| {
                crate::AginixError::InvalidRequest("session expiry is out of range".into())
            })?;
            let key = self.key(credential.as_str());
            let value = serialize_session(
                &self.secret_protector,
                &key,
                github_token.as_str(),
                expires,
                &identity,
            )?;
            let request = RedisCommandRequest {
                command: "SET".into(),
                args: vec![
                    key,
                    value,
                    "NX".into(),
                    "EX".into(),
                    self.ttl.as_secs().to_string(),
                ],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            match response {
                RedisValue::String(value) if value.eq_ignore_ascii_case("OK") => Ok(credential),
                RedisValue::Nil => Err(crate::AginixError::Component(
                    "session credential collision".into(),
                )),
                _ => Err(protocol_error("GitHub session Redis response is invalid")),
            }
        })
    }

    fn authenticate<'a>(
        &'a self,
        credential: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, Result<AuthenticatedIdentity>> {
        Box::pin(async move {
            let (identity, _) = self.authenticate_with_expiry(credential, now).await?;
            Ok(identity)
        })
    }

    fn authenticate_with_expiry<'a>(
        &'a self,
        credential: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, Result<(AuthenticatedIdentity, Option<SystemTime>)>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(credential.to_owned())?;
            let key = self.key(credential.as_str());
            let request = RedisCommandRequest {
                command: "GET".into(),
                args: vec![key.clone()],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            let RedisValue::String(value) = response else {
                return Err(crate::AginixError::Unauthorized);
            };
            let (expires, _token, identity) =
                deserialize_session(&value, &self.secret_protector, &key)?;
            if expires <= unix_seconds(now)? {
                let del_request = RedisCommandRequest {
                    command: "DEL".into(),
                    args: vec![key],
                    timeout: self.timeout,
                };
                let _ = self.client.execute(&del_request).await;
                return Err(crate::AginixError::Unauthorized);
            }
            Ok((identity, Some(UNIX_EPOCH + Duration::from_secs(expires))))
        })
    }

    fn github_token<'a>(
        &'a self,
        credential: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, Result<GitHubAccessToken>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(credential.to_owned())?;
            let key = self.key(credential.as_str());
            let request = RedisCommandRequest {
                command: "GET".into(),
                args: vec![key.clone()],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            let RedisValue::String(value) = response else {
                return Err(crate::AginixError::Unauthorized);
            };
            let (expires, token, _) = deserialize_session(&value, &self.secret_protector, &key)?;
            if expires <= unix_seconds(now)? {
                return Err(crate::AginixError::Unauthorized);
            }
            GitHubAccessToken::from_verified_transport(token)
        })
    }

    fn replace_identity<'a>(
        &'a self,
        credential: &'a str,
        identity: AuthenticatedIdentity,
        now: SystemTime,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(credential.to_owned())?;
            let key = self.key(credential.as_str());
            let get_request = RedisCommandRequest {
                command: "GET".into(),
                args: vec![key.clone()],
                timeout: self.timeout,
            };
            let response = self.client.execute(&get_request).await?;
            let RedisValue::String(value) = response else {
                return Err(crate::AginixError::Unauthorized);
            };
            let (expires, token, _) = deserialize_session(&value, &self.secret_protector, &key)?;
            if expires <= unix_seconds(now)? {
                return Err(crate::AginixError::Unauthorized);
            }
            let updated = serialize_session(
                &self.secret_protector,
                &key,
                &token,
                UNIX_EPOCH + Duration::from_secs(expires),
                &identity,
            )?;
            let set_request = RedisCommandRequest {
                command: "SET".into(),
                args: vec![
                    key,
                    updated,
                    "XX".into(),
                    "EXAT".into(),
                    expires.to_string(),
                ],
                timeout: self.timeout,
            };
            let response = self.client.execute(&set_request).await?;
            match response {
                RedisValue::String(value) if value.eq_ignore_ascii_case("OK") => Ok(()),
                _ => Err(crate::AginixError::Unauthorized),
            }
        })
    }

    fn revoke<'a>(&'a self, credential: &'a str, _now: SystemTime) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(credential.to_owned())?;
            let request = RedisCommandRequest {
                command: "DEL".into(),
                args: vec![self.key(credential.as_str())],
                timeout: self.timeout,
            };
            self.client.execute(&request).await?;
            Ok(())
        })
    }

    fn issue_tenant_selection(
        &self,
        github_token: GitHubAccessToken,
        candidates: Vec<AuthenticatedIdentity>,
        ttl: Duration,
        now: SystemTime,
    ) -> BoxFuture<'_, Result<String>> {
        Box::pin(async move {
            if ttl.is_zero() {
                return Err(crate::AginixError::InvalidRequest(
                    "tenant selection TTL must be positive".into(),
                ));
            }
            let expires = now.checked_add(ttl).ok_or_else(|| {
                crate::AginixError::InvalidRequest("tenant selection TTL is out of range".into())
            })?;
            let pending = PendingTenantSelection::new(github_token, candidates, expires)?;
            let token = self.token_protector.issue()?;
            let key = self.selection_key(&token);
            let (github_token, candidates, expires) = pending.into_parts();
            let value = serialize_tenant_selection(
                &self.secret_protector,
                &key,
                github_token.as_str(),
                expires,
                &candidates,
            )?;
            let request = RedisCommandRequest {
                command: "SET".into(),
                args: vec![
                    key,
                    value,
                    "NX".into(),
                    "EX".into(),
                    ttl.as_secs().max(1).to_string(),
                ],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            match response {
                RedisValue::String(value) if value.eq_ignore_ascii_case("OK") => Ok(token),
                RedisValue::Nil => Err(crate::AginixError::Component(
                    "tenant selection token collision".into(),
                )),
                _ => Err(protocol_error(
                    "GitHub tenant selection Redis response is invalid",
                )),
            }
        })
    }

    fn consume_tenant_selection<'a>(
        &'a self,
        selection_token: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, Result<PendingTenantSelection>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(selection_token.to_owned())?;
            let key = self.selection_key(credential.as_str());
            let request = RedisCommandRequest {
                command: "EVAL".into(),
                args: vec![
                    TENANT_SELECTION_CONSUME_SCRIPT.into(),
                    "1".into(),
                    key.clone(),
                ],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            let RedisValue::Array(values) = response else {
                return Err(protocol_error(
                    "GitHub tenant selection consume response is invalid",
                ));
            };
            match string_at(&values, 0)? {
                "ok" => {
                    let raw = string_at(&values, 1)?;
                    let (expires, pending) =
                        deserialize_tenant_selection(raw, &self.secret_protector, &key)?;
                    if expires <= unix_seconds(now)? {
                        return Err(crate::AginixError::Unauthorized);
                    }
                    Ok(pending)
                }
                "missing" => Err(crate::AginixError::Unauthorized),
                _ => Err(protocol_error(
                    "GitHub tenant selection consume status is invalid",
                )),
            }
        })
    }

    fn peek_tenant_selection<'a>(
        &'a self,
        selection_token: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<AuthenticatedIdentity>>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(selection_token.to_owned())?;
            let key = self.selection_key(credential.as_str());
            let request = RedisCommandRequest {
                command: "GET".into(),
                args: vec![key.clone()],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            let RedisValue::String(raw) = response else {
                return Err(crate::AginixError::Unauthorized);
            };
            let (expires, pending) =
                deserialize_tenant_selection(&raw, &self.secret_protector, &key)?;
            if expires <= unix_seconds(now)? {
                let del_request = RedisCommandRequest {
                    command: "DEL".into(),
                    args: vec![key],
                    timeout: self.timeout,
                };
                let _ = self.client.execute(&del_request).await;
                return Err(crate::AginixError::Unauthorized);
            }
            Ok(pending.candidates().to_vec())
        })
    }

    fn peek_tenant_selection_is_oidc<'a>(
        &'a self,
        selection_token: &'a str,
        now: SystemTime,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let credential = GitHubSessionCredential::new(selection_token.to_owned())?;
            let key = self.selection_key(credential.as_str());
            let request = RedisCommandRequest {
                command: "GET".into(),
                args: vec![key.clone()],
                timeout: self.timeout,
            };
            let response = self.client.execute(&request).await?;
            let RedisValue::String(raw) = response else {
                return Err(crate::AginixError::Unauthorized);
            };
            let (expires, pending) =
                deserialize_tenant_selection(&raw, &self.secret_protector, &key)?;
            if expires <= unix_seconds(now)? {
                let del_request = RedisCommandRequest {
                    command: "DEL".into(),
                    args: vec![key],
                    timeout: self.timeout,
                };
                let _ = self.client.execute(&del_request).await;
                return Err(crate::AginixError::Unauthorized);
            }
            Ok(crate::oidc_auth::is_oidc_session_token(
                pending.github_token().as_str(),
            ))
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.client.ping(&self.config)
    }
}

fn serialize_session(
    protector: &EncryptedSecretProtector,
    key: &str,
    token: &str,
    expires: SystemTime,
    identity: &AuthenticatedIdentity,
) -> Result<String> {
    let fields = [
        identity.subject_id(),
        identity.tenant_id(),
        identity.authentication_source(),
        identity.policy_version(),
    ];
    let expires = unix_seconds(expires)?;
    let payload = format!(
        "v2|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        expires,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token.as_bytes()),
        encode_fields(&[fields[0].to_owned()]),
        encode_fields(&[fields[1].to_owned()]),
        encode_fields(identity.permissions()),
        encode_fields(identity.data_scopes()),
        encode_fields(&[fields[2].to_owned()]),
        encode_fields(&[fields[3].to_owned()]),
        encode_fields(identity.available_tenants())
    );
    let aad = format!("session|{key}|{expires}");
    Ok(format!(
        "v2|{expires}|{}",
        protector.seal_with_aad(payload.as_bytes(), aad.as_bytes())?
    ))
}

fn deserialize_session(
    value: &str,
    protector: &EncryptedSecretProtector,
    key: &str,
) -> Result<(u64, String, AuthenticatedIdentity)> {
    let fields = value.split('|').collect::<Vec<_>>();
    if fields.len() != 3 || fields[0] != "v2" {
        // v1 kept tenant, permissions and scopes as plaintext; reject it so the caller
        // re-authenticates instead of trusting unauthenticated metadata.
        return Err(crate::AginixError::Unauthorized);
    }
    let expires = fields[1]
        .parse::<u64>()
        .map_err(|_| crate::AginixError::Unauthorized)?;
    let aad = format!("session|{key}|{expires}");
    let payload = String::from_utf8(
        protector
            .open_with_aad(fields[2], aad.as_bytes())
            .map_err(|_| crate::AginixError::Unauthorized)?,
    )
    .map_err(|_| protocol_error("GitHub session payload encoding is invalid"))?;
    let payload = payload.split('|').collect::<Vec<_>>();
    if (payload.len() != 9 && payload.len() != 10) || payload[0] != "v2" || payload[1] != fields[1]
    {
        return Err(protocol_error("GitHub session payload is invalid"));
    }
    let token = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload[2])
            .map_err(|_| protocol_error("GitHub token encoding is invalid"))?,
    )
    .map_err(|_| protocol_error("GitHub token encoding is invalid"))?;
    let subject = decode_one(payload[3])?;
    let tenant = decode_one(payload[4])?;
    let permissions = decode_fields(payload[5])?;
    let scopes = decode_fields(payload[6])?;
    let source = decode_one(payload[7])?;
    let policy = decode_one(payload[8])?;
    let mut identity =
        AuthenticatedIdentity::new(subject, tenant, permissions, scopes, source, policy)?;
    if let Some(raw_tenants) = payload.get(9) {
        let available_tenants = decode_fields(raw_tenants)?;
        identity = identity.with_available_tenants(available_tenants)?;
    }
    Ok((expires, token, identity))
}

fn serialize_tenant_selection(
    protector: &EncryptedSecretProtector,
    key: &str,
    token: &str,
    expires: SystemTime,
    candidates: &[AuthenticatedIdentity],
) -> Result<String> {
    let Some(first) = candidates.first() else {
        return Err(crate::AginixError::InvalidRequest(
            "tenant selection requires at least two tenant candidates".into(),
        ));
    };
    let expires = unix_seconds(expires)?;
    let mut encoded_candidates = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        encoded_candidates.push(format!(
            "{}:{}:{}",
            encode_fields(&[candidate.tenant_id().to_owned()]),
            encode_fields(candidate.permissions()),
            encode_fields(candidate.data_scopes()),
        ));
    }
    let payload = format!(
        "v2|{}|{}|{}|{}|{}|{}",
        expires,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token.as_bytes()),
        encode_fields(&[first.subject_id().to_owned()]),
        encode_fields(&[first.authentication_source().to_owned()]),
        encode_fields(&[first.policy_version().to_owned()]),
        encoded_candidates.join(";"),
    );
    let aad = format!("tenant-selection|{key}|{expires}");
    Ok(format!(
        "v2|{expires}|{}",
        protector.seal_with_aad(payload.as_bytes(), aad.as_bytes())?
    ))
}

fn deserialize_tenant_selection(
    value: &str,
    protector: &EncryptedSecretProtector,
    key: &str,
) -> Result<(u64, PendingTenantSelection)> {
    let fields = value.split('|').collect::<Vec<_>>();
    if fields.len() != 3 || fields[0] != "v2" {
        return Err(crate::AginixError::Unauthorized);
    }
    let expires = fields[1]
        .parse::<u64>()
        .map_err(|_| crate::AginixError::Unauthorized)?;
    let aad = format!("tenant-selection|{key}|{expires}");
    let payload = String::from_utf8(
        protector
            .open_with_aad(fields[2], aad.as_bytes())
            .map_err(|_| crate::AginixError::Unauthorized)?,
    )
    .map_err(|_| protocol_error("GitHub tenant selection payload encoding is invalid"))?;
    let payload = payload.split('|').collect::<Vec<_>>();
    if payload.len() != 7 || payload[0] != "v2" || payload[1] != fields[1] {
        return Err(protocol_error("GitHub tenant selection payload is invalid"));
    }
    let token = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload[2])
            .map_err(|_| protocol_error("GitHub token encoding is invalid"))?,
    )
    .map_err(|_| protocol_error("GitHub token encoding is invalid"))?;
    let subject = decode_one(payload[3])?;
    let source = decode_one(payload[4])?;
    let policy = decode_one(payload[5])?;
    let raw_candidates = payload[6].split(';').collect::<Vec<_>>();
    if raw_candidates.len() < 2 {
        return Err(protocol_error(
            "GitHub tenant selection candidate list is invalid",
        ));
    }
    let mut parsed = Vec::with_capacity(raw_candidates.len());
    let mut all_tenants = Vec::with_capacity(raw_candidates.len());
    for item in raw_candidates {
        let parts = item.split(':').collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(protocol_error(
                "GitHub tenant selection candidate entry is invalid",
            ));
        }
        let tenant = decode_one(parts[0])?;
        let permissions = decode_fields(parts[1])?;
        let scopes = decode_fields(parts[2])?;
        all_tenants.push(tenant.clone());
        parsed.push((tenant, permissions, scopes));
    }
    let mut identities = Vec::with_capacity(parsed.len());
    for (tenant, permissions, scopes) in parsed {
        let identity = AuthenticatedIdentity::new(
            subject.clone(),
            tenant,
            permissions,
            scopes,
            source.clone(),
            policy.clone(),
        )?
        .with_available_tenants(all_tenants.clone())?;
        identities.push(identity);
    }
    let github_token = GitHubAccessToken::from_verified_transport(token)?;
    let pending = PendingTenantSelection::new(
        github_token,
        identities,
        UNIX_EPOCH + Duration::from_secs(expires),
    )?;
    Ok((expires, pending))
}

fn encode_fields(values: &[String]) -> String {
    values
        .iter()
        .map(|value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value))
        .collect::<Vec<_>>()
        .join(".")
}

fn decode_fields(value: &str) -> Result<Vec<String>> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split('.')
        .map(|part| {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .map_err(|_| protocol_error("GitHub session field encoding is invalid"))?;
            String::from_utf8(bytes)
                .map_err(|_| protocol_error("GitHub session field is not UTF-8"))
        })
        .collect()
}

fn decode_one(value: &str) -> Result<String> {
    let mut values = decode_fields(value)?;
    if values.len() != 1 {
        return Err(protocol_error("GitHub session field count is invalid"));
    }
    Ok(values.remove(0))
}

fn validate_prefix(prefix: String, label: &str) -> Result<String> {
    if prefix.trim().is_empty()
        || prefix.len() > 128
        || prefix.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte.is_ascii_whitespace()
                || matches!(byte, b'|' | b'{' | b'}')
        })
    {
        return Err(crate::AginixError::InvalidRequest(format!(
            "{label} Redis key prefix is invalid"
        )));
    }
    Ok(prefix)
}

fn unix_seconds(value: SystemTime) -> Result<u64> {
    value
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| crate::AginixError::InvalidRequest("system clock is before Unix epoch".into()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn string_at(values: &[RedisValue], index: usize) -> Result<&str> {
    match values.get(index) {
        Some(RedisValue::String(value)) => Ok(value),
        _ => Err(protocol_error("Redis script field is invalid")),
    }
}

fn protocol_error(message: &str) -> crate::AginixError {
    crate::AginixError::AdapterFailure(crate::AdapterError::new(
        crate::AdapterErrorKind::Protocol,
        message,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct FakeRedis {
        values: Arc<Mutex<BTreeMap<String, String>>>,
    }

    impl FakeRedis {
        fn get(&self, key: &str) -> Option<String> {
            self.values
                .lock()
                .expect("fake Redis lock")
                .get(key)
                .cloned()
        }

        fn insert(&self, key: impl Into<String>, value: impl Into<String>) {
            self.values
                .lock()
                .expect("fake Redis lock")
                .insert(key.into(), value.into());
        }

        fn remove(&self, key: &str) {
            self.values.lock().expect("fake Redis lock").remove(key);
        }
    }

    impl RedisCommandClient for FakeRedis {
        fn execute<'a>(
            &'a self,
            request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, Result<RedisValue>> {
            Box::pin(async move {
                match request.command.as_str() {
                    "SET" => {
                        let key = request
                            .args
                            .first()
                            .ok_or_else(|| protocol_error("missing fake Redis key"))?;
                        let value = request
                            .args
                            .get(1)
                            .ok_or_else(|| protocol_error("missing fake Redis value"))?;
                        if request.args.get(2).is_some_and(|arg| arg == "NX")
                            && self.get(key).is_some()
                        {
                            Ok(RedisValue::Nil)
                        } else {
                            self.insert(key, value);
                            Ok(RedisValue::String("OK".into()))
                        }
                    }
                    "GET" => {
                        let key = request
                            .args
                            .first()
                            .ok_or_else(|| protocol_error("missing fake Redis key"))?;
                        Ok(self.get(key).map_or(RedisValue::Nil, RedisValue::String))
                    }
                    "DEL" => {
                        let key = request
                            .args
                            .first()
                            .ok_or_else(|| protocol_error("missing fake Redis key"))?;
                        self.remove(key);
                        Ok(RedisValue::Integer(1))
                    }
                    "EVAL" => {
                        let script = request
                            .args
                            .first()
                            .ok_or_else(|| protocol_error("missing fake Lua script"))?;
                        if script == TENANT_SELECTION_CONSUME_SCRIPT
                            || script == OIDC_STATE_CONSUME_SCRIPT
                        {
                            let key = request
                                .args
                                .get(2)
                                .ok_or_else(|| protocol_error("missing fake Redis key"))?;
                            if let Some(value) = self.get(key) {
                                self.remove(key);
                                return Ok(RedisValue::Array(vec![
                                    RedisValue::String("ok".into()),
                                    RedisValue::String(value),
                                ]));
                            }
                            return Ok(RedisValue::Array(vec![RedisValue::String(
                                "missing".into(),
                            )]));
                        }
                        let key = request
                            .args
                            .get(2)
                            .ok_or_else(|| protocol_error("missing fake Redis key"))?;
                        let binding = request
                            .args
                            .get(3)
                            .ok_or_else(|| protocol_error("missing fake OAuth binding"))?;
                        let now = request
                            .args
                            .get(4)
                            .and_then(|value| value.parse::<u64>().ok())
                            .ok_or_else(|| protocol_error("invalid fake OAuth time"))?;
                        if let Some(value) = self.get(key) {
                            let mut fields = value.splitn(4, '|');
                            if let (
                                Some(version),
                                Some(stored_binding),
                                Some(expires),
                                Some(encrypted),
                            ) = (fields.next(), fields.next(), fields.next(), fields.next())
                            {
                                if version != "v2" {
                                    Ok(RedisValue::Array(vec![RedisValue::String(
                                        "invalid".into(),
                                    )]))
                                } else if stored_binding != binding {
                                    Ok(RedisValue::Array(vec![RedisValue::String(
                                        "mismatch".into(),
                                    )]))
                                } else if let Ok(expires) = expires.parse::<u64>() {
                                    if expires <= now {
                                        self.remove(key);
                                        Ok(RedisValue::Array(vec![RedisValue::String(
                                            "expired".into(),
                                        )]))
                                    } else {
                                        self.remove(key);
                                        Ok(RedisValue::Array(vec![
                                            RedisValue::String("ok".into()),
                                            RedisValue::String(encrypted.to_owned()),
                                            RedisValue::String(expires.to_string()),
                                        ]))
                                    }
                                } else {
                                    Ok(RedisValue::Array(vec![RedisValue::String(
                                        "invalid".into(),
                                    )]))
                                }
                            } else {
                                Ok(RedisValue::Array(vec![RedisValue::String(
                                    "invalid".into(),
                                )]))
                            }
                        } else {
                            Ok(RedisValue::Array(vec![RedisValue::String(
                                "missing".into(),
                            )]))
                        }
                    }
                    _ => Err(protocol_error("unexpected fake Redis command")),
                }
            })
        }

        fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            Box::pin(async { true })
        }
    }

    #[test]
    fn session_record_round_trip_keeps_token_encrypted_and_identity_bounded() {
        let protector = EncryptedSecretProtector::new([11; 32]);
        let identity = AuthenticatedIdentity::new(
            "github:42",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "github-oauth",
            "policy-v1",
        )
        .unwrap();
        let value = serialize_session(
            &protector,
            "session-key",
            "github-token",
            UNIX_EPOCH + Duration::from_secs(2_000_000_000),
            &identity,
        )
        .unwrap();
        assert!(value.starts_with("v2|"));
        assert!(!value.contains("tenant-a"));
        assert!(!value.contains("search:read"));
        assert!(!value.contains("github-token"));
        let (expires, token, restored) =
            deserialize_session(&value, &protector, "session-key").unwrap();
        assert_eq!(expires, 2_000_000_000);
        assert_eq!(token, "github-token");
        assert_eq!(restored, identity);
    }

    #[test]
    fn session_record_rejects_tampered_expiry_and_cross_key_reuse() {
        let protector = EncryptedSecretProtector::new([11; 32]);
        let identity = AuthenticatedIdentity::new(
            "github:42",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "github-oauth",
            "policy-v1",
        )
        .unwrap();
        let value = serialize_session(
            &protector,
            "session-key",
            "github-token",
            UNIX_EPOCH + Duration::from_secs(2_000_000_000),
            &identity,
        )
        .unwrap();
        let fields = value.split('|').collect::<Vec<_>>();
        let tampered = format!("v2|{}|{}", fields[1].parse::<u64>().unwrap() + 1, fields[2]);

        assert_eq!(
            deserialize_session(&tampered, &protector, "session-key").unwrap_err(),
            crate::AginixError::Unauthorized
        );
        assert_eq!(
            deserialize_session(&value, &protector, "other-session-key").unwrap_err(),
            crate::AginixError::Unauthorized
        );
    }

    #[test]
    fn session_record_rejects_legacy_plaintext_metadata() {
        let protector = EncryptedSecretProtector::new([11; 32]);
        let legacy =
            "v1|2000000000|ciphertext|c3ViamVjdA|dGVuYW50|cGVybWlzc2lvbg|c2NvcGU|c291cmNl|cG9saWN5";

        assert_eq!(
            deserialize_session(legacy, &protector, "session-key").unwrap_err(),
            crate::AginixError::Unauthorized
        );
    }

    #[tokio::test]
    async fn session_store_reencrypts_replaced_identity_and_rejects_tampering() {
        let client = FakeRedis::default();
        let protector = EncryptedSecretProtector::new([12; 32]);
        let store = RedisGitHubSessionStore::new(
            client.clone(),
            "test",
            crate::HmacSessionTokenProtector::new([4; 32]),
            protector,
            RedisConnectionConfig::standalone("rediss://redis.test"),
            Duration::from_secs(3600),
            Duration::from_secs(2),
        )
        .unwrap();
        let identity = AuthenticatedIdentity::new(
            "github:42",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "github-oauth",
            "policy-v1",
        )
        .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let credential = store
            .issue(
                GitHubAccessToken::from_verified_transport("github-token").unwrap(),
                identity,
                now,
            )
            .await
            .unwrap();
        let key = store.key(credential.as_str());
        assert!(!key.contains("{session}"));
        let stored = client.get(&key).unwrap();
        assert!(stored.starts_with("v2|"));
        assert!(!stored.contains("tenant-a"));
        let (authed, expires_at) = store
            .authenticate_with_expiry(credential.as_str(), now)
            .await
            .unwrap();
        assert_eq!(authed.tenant_id(), "tenant-a");
        assert_eq!(expires_at, Some(now + Duration::from_secs(3600)));
        assert!(!stored.contains("search:read"));

        let replacement = AuthenticatedIdentity::new(
            "github:42",
            "tenant-b",
            vec!["search:write".into()],
            vec!["documents".into()],
            "github-oauth",
            "policy-v2",
        )
        .unwrap();
        store
            .replace_identity(credential.as_str(), replacement.clone(), now)
            .await
            .unwrap();
        let updated = client.get(&key).unwrap();
        assert!(!updated.contains("tenant-b"));
        assert!(!updated.contains("search:write"));
        assert_eq!(
            store.authenticate(credential.as_str(), now).await.unwrap(),
            replacement
        );

        let mut fields = updated.splitn(3, '|');
        let version = fields.next().unwrap();
        let expires = fields.next().unwrap();
        let ciphertext = fields.next().unwrap();
        let tampered = format!(
            "{version}|{}|{ciphertext}",
            expires.parse::<u64>().unwrap() + 1
        );
        client.insert(key, tampered);

        assert_eq!(
            store
                .authenticate(credential.as_str(), now)
                .await
                .unwrap_err(),
            crate::AginixError::Unauthorized
        );
    }

    #[tokio::test]
    async fn oauth_state_binds_ciphertext_to_key_binding_and_expiry() {
        let client = FakeRedis::default();
        let store = RedisOAuthStateStore::new(
            client.clone(),
            "test",
            EncryptedSecretProtector::new([5; 32]),
            RedisConnectionConfig::standalone("rediss://redis.test"),
            Duration::from_secs(2),
        )
        .unwrap();
        let state_key = [1u8; 32];
        let binding = [2u8; 32];
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let expires = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
        store
            .create(OAuthStateRecord::new(
                state_key, binding, "verifier", expires,
            ))
            .await
            .unwrap();

        let key = store.key(state_key);
        assert!(!key.contains("{oauth}"));
        let stored = client.get(&key).unwrap();
        assert!(stored.starts_with("v2|"));
        assert!(!stored.contains("verifier"));
        let consumed = store.consume(state_key, binding, now).await.unwrap();
        assert_eq!(consumed.code_verifier(), "verifier");
        assert!(client.get(&key).is_none());

        store
            .create(OAuthStateRecord::new(
                state_key, binding, "verifier", expires,
            ))
            .await
            .unwrap();
        let stored = client.get(&key).unwrap();
        let other_key = store.key([3u8; 32]);
        client.insert(other_key, stored);
        assert_eq!(
            store.consume([3u8; 32], binding, now).await.unwrap_err(),
            crate::AginixError::Unauthorized
        );

        client.remove(&key);
        store
            .create(OAuthStateRecord::new(
                state_key, binding, "verifier", expires,
            ))
            .await
            .unwrap();
        let stored = client.get(&key).unwrap();
        let mut fields = stored.splitn(4, '|');
        let version = fields.next().unwrap();
        let stored_binding = fields.next().unwrap();
        let stored_expires = fields.next().unwrap();
        let encrypted = fields.next().unwrap();
        let tampered = format!(
            "{version}|{stored_binding}|{}|{encrypted}",
            stored_expires.parse::<u64>().unwrap() + 1
        );
        client.insert(key.clone(), tampered);
        assert_eq!(
            store.consume(state_key, binding, now).await.unwrap_err(),
            crate::AginixError::Unauthorized
        );

        let legacy = format!("v1|{}|{}|ciphertext", hex(&binding), 2_000_000_000u64);
        client.insert(key, legacy);
        assert_eq!(
            store.consume(state_key, binding, now).await.unwrap_err(),
            crate::AginixError::Unauthorized
        );
    }

    #[test]
    fn oauth_consume_script_expects_v2_records() {
        assert!(STATE_CONSUME_SCRIPT.contains("^v2|([^|]+)|(%d+)|(.+)$"));
    }

    #[tokio::test]
    async fn redis_tenant_selection_roundtrip_is_one_time_encrypted_and_isolated_from_sessions() {
        let client = FakeRedis::default();
        let store = RedisGitHubSessionStore::new(
            client.clone(),
            "aginix:auth",
            crate::HmacSessionTokenProtector::new([0x31; 32]),
            EncryptedSecretProtector::new([0x41; 32]),
            RedisConnectionConfig::standalone("rediss://redis.example.test:6379"),
            Duration::from_secs(3600),
            Duration::from_secs(5),
        )
        .unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let cand_a = AuthenticatedIdentity::new(
            "github:42",
            "tenant-a",
            vec!["search:read".into()],
            vec!["docs".into()],
            "github-oauth",
            "policy-v1",
        )
        .unwrap()
        .with_available_tenants(vec!["tenant-a".into(), "tenant-b".into()])
        .unwrap();
        let cand_b = AuthenticatedIdentity::new(
            "github:42",
            "tenant-b",
            vec!["ops:read".into()],
            vec!["runbooks".into()],
            "github-oauth",
            "policy-v1",
        )
        .unwrap()
        .with_available_tenants(vec!["tenant-a".into(), "tenant-b".into()])
        .unwrap();

        let sel_token = store
            .issue_tenant_selection(
                GitHubAccessToken::from_verified_transport("gho_secret_multi").unwrap(),
                vec![cand_a.clone(), cand_b.clone()],
                Duration::from_secs(300),
                now,
            )
            .await
            .unwrap();

        // Selection token must NOT authenticate as a business session.
        assert_eq!(
            store.authenticate(&sel_token, now).await.unwrap_err(),
            crate::AginixError::Unauthorized
        );

        // Stored Redis value must never leak raw token or tenant names in plaintext.
        let sel_key = store.selection_key(&sel_token);
        let stored = client.get(&sel_key).unwrap();
        assert!(stored.starts_with("v2|"));
        assert!(!stored.contains("gho_secret_multi"));
        assert!(!stored.contains("tenant-a"));

        // Read-only peek returns both candidates without consuming the token.
        let peeked = store.peek_tenant_selection(&sel_token, now).await.unwrap();
        assert_eq!(peeked.len(), 2);
        assert_eq!(peeked[0].tenant_id(), "tenant-a");
        assert_eq!(peeked[1].tenant_id(), "tenant-b");

        // Valid one-time consume returns both candidates; replay fails closed.
        let pending = store
            .consume_tenant_selection(&sel_token, now)
            .await
            .unwrap();
        assert_eq!(pending.candidates().len(), 2);
        assert_eq!(pending.candidates()[0].tenant_id(), "tenant-a");
        assert_eq!(pending.candidates()[1].tenant_id(), "tenant-b");
        assert_eq!(
            store
                .consume_tenant_selection(&sel_token, now)
                .await
                .unwrap_err(),
            crate::AginixError::Unauthorized
        );

        // Issued session preserves available_tenants across Redis serialization.
        let sess_cred = store
            .issue(
                GitHubAccessToken::from_verified_transport("gho_secret_multi").unwrap(),
                cand_a,
                now,
            )
            .await
            .unwrap();
        let authed = store.authenticate(sess_cred.as_str(), now).await.unwrap();
        assert_eq!(authed.available_tenants(), &["tenant-a", "tenant-b"]);
    }

    #[tokio::test]
    async fn redis_oidc_state_store_isolates_namespace_and_blocks_cross_provider_replay() {
        let client = FakeRedis::default();
        let config = RedisConnectionConfig::standalone("rediss://redis.internal:6379");
        let github_store = RedisOAuthStateStore::new(
            client.clone(),
            "aginix:auth",
            EncryptedSecretProtector::new([11u8; 32]),
            config.clone(),
            Duration::from_secs(2),
        )
        .unwrap();
        let oidc_store = RedisOidcStateStore::new(
            client.clone(),
            "aginix:auth",
            EncryptedSecretProtector::new([11u8; 32]),
            config,
            Duration::from_secs(2),
        )
        .unwrap();

        let now = SystemTime::now();
        let state_key = [3u8; 32];
        let binding_key = [4u8; 32];

        // Mint an OIDC state for provider "okta".
        oidc_store
            .create(OidcStateRecord::new(
                "okta",
                state_key,
                binding_key,
                "pkce-verifier-secret",
                "nonce-secret-123",
                now + Duration::from_secs(300),
            ))
            .await
            .unwrap();

        // Verify isolated Redis key namespace `{<prefix>:oidc_state}:<hash>` and no plaintext secrets.
        let oidc_key = oidc_store.key(state_key);
        assert!(oidc_key.starts_with("{aginix:auth:oidc_state}:"));
        let raw_value = client
            .get(&oidc_key)
            .expect("stored in isolated oidc namespace");
        assert!(!raw_value.contains("pkce-verifier-secret"));
        assert!(!raw_value.contains("nonce-secret-123"));

        // Replaying OIDC state against GitHub OAuth store MUST fail closed.
        assert_eq!(
            github_store
                .consume(state_key, binding_key, now)
                .await
                .unwrap_err(),
            crate::AginixError::Unauthorized
        );

        // Replaying "okta" state against provider "keycloak" MUST fail AAD authentication!
        assert_eq!(
            oidc_store
                .consume("keycloak", state_key, binding_key, now)
                .await
                .unwrap_err(),
            crate::AginixError::Unauthorized
        );
        // Single-use atomic consume deleted the key on failed cross-provider replay too.
        assert!(client.get(&oidc_key).is_none());

        // Mint fresh state and verify valid consume succeeds once and replay fails.
        let state_key_2 = [5u8; 32];
        oidc_store
            .create(OidcStateRecord::new(
                "okta",
                state_key_2,
                binding_key,
                "verifier-2",
                "nonce-2",
                now + Duration::from_secs(300),
            ))
            .await
            .unwrap();
        let consumed = oidc_store
            .consume("okta", state_key_2, binding_key, now)
            .await
            .expect("valid okta consume must succeed");
        assert_eq!(consumed.provider_id(), "okta");
        assert_eq!(consumed.code_verifier(), "verifier-2");
        assert_eq!(consumed.nonce(), "nonce-2");
        assert_eq!(
            oidc_store
                .consume("okta", state_key_2, binding_key, now)
                .await
                .unwrap_err(),
            crate::AginixError::Unauthorized
        );
    }

    #[test]
    fn validate_prefix_rejects_cluster_hash_tag_braces() {
        for bad in ["aginix:{tag}:oauth", "aginix:tag}:oauth", "aginix:{tag"] {
            assert!(
                matches!(
                    validate_prefix(bad.into(), "OAuth state"),
                    Err(crate::AginixError::InvalidRequest(_))
                ),
                "prefix '{bad}' must be rejected to preserve Redis Cluster hash tags"
            );
        }
        assert!(validate_prefix("aginix:prod:oauth".into(), "OAuth state").is_ok());
    }
}
