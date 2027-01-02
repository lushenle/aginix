//! GitHub OAuth HTTP route handler and encrypted file revoke outbox.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{BufRead as _, BufReader, Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock, TryLockError,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::{rngs::OsRng, RngCore as _};

use crate::{
    control_plane::DynamicPolicyStore,
    observability::AuditDecision,
    oidc_auth::{
        decode_oidc_session_token, encode_oidc_session_token, is_oidc_session_token, OidcAuthFlow,
        OidcCallback, OidcCallbackOutcome, OidcStateStore, OidcTransport,
    },
    wire::{json_escape, parse_json, JsonValue},
    AginixError, AsyncAuditSink, AuditEvent, AuditEventKind, AuditOutcome, AuditSink,
    AuthenticatedIdentity, BoxFuture, EncryptedSecretProtector, EnvFileSecretProvider,
    GitHubAccessToken, GitHubCallback, GitHubCallbackOutcome, GitHubIdentityMapper,
    GitHubOAuthFlow, GitHubOAuthTransport, GitHubRevokeDisposition, GitHubRevokeOutbox,
    GitHubSecretProvider, GitHubSessionStore, HttpRequest, HttpResponse, OAuthStateProtector,
    OAuthStateStore, PublicError, PublicErrorCode, PublicOidcProviderInfo, Result,
    SyncAuditSinkAdapter, TraceContext,
};

const OAUTH_BINDING_COOKIE: &str = "aginix_oauth_binding";
const OIDC_BINDING_COOKIE: &str = "aginix_oidc_binding";
const OUTBOX_RECORD_VERSION: &str = "v1";
const OUTBOX_ACK_PREFIX: &str = "ack";
const OUTBOX_AAD_PREFIX: &str = "github-revoke-outbox-v1";
const OUTBOX_LOCK_MAGIC: &[u8] = b"aginix-revoke-outbox-lock-v1\n";
const MAX_OUTBOX_RECORD_ID_BYTES: usize = 128;

const MAX_QUERY_BYTES: usize = 4096;
const MAX_QUERY_PARAMS: usize = 32;
const MAX_COOKIE_HEADER_BYTES: usize = 4096;
const MAX_COOKIE_PAIRS: usize = 64;
const MAX_BINDING_COOKIE_BYTES: usize = 256;
const MAX_BEARER_TOKEN_BYTES: usize = 16 * 1024;
const MAX_OUTBOX_PATH_BYTES: usize = 4096;
const MAX_OUTBOX_LOAD_RECORDS: usize = 10_000;
const MAX_OUTBOX_LOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Decrypted pending GitHub token revocation record loaded from [`EncryptedFileRevokeOutbox`].
pub struct PendingRevokeRecord {
    /// Random 128-bit hex identifier bound into the record AAD.
    pub record_id: String,
    /// Unix timestamp in seconds when the record was enqueued (bound into AAD).
    pub created_at_unix_secs: u64,
    /// Decrypted GitHub access token awaiting remote revocation replay.
    pub token: GitHubAccessToken,
}

impl fmt::Debug for PendingRevokeRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingRevokeRecord")
            .field("record_id", &self.record_id)
            .field("created_at_unix_secs", &self.created_at_unix_secs)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Single-writer encrypted file outbox for durable GitHub token revocation retries.
///
/// Each enqueued token is sealed with AES-256-GCM using an authenticated additional data (AAD)
/// envelope binding the record purpose, random 128-bit record identifier, and creation timestamp.
/// Plaintext GitHub tokens are never written to disk or included in diagnostics.
pub struct EncryptedFileRevokeOutbox {
    path: PathBuf,
    lock_path: PathBuf,
    _lock: File,
    file: Arc<Mutex<File>>,
    protector: EncryptedSecretProtector,
    healthy: Arc<AtomicBool>,
}

impl fmt::Debug for EncryptedFileRevokeOutbox {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedFileRevokeOutbox")
            .field("path", &self.path)
            .field("lock_path", &self.lock_path)
            .field("protector", &"<redacted>")
            .field("healthy", &self.healthy.load(Ordering::Acquire))
            .finish()
    }
}

impl EncryptedFileRevokeOutbox {
    /// Opens or creates an encrypted revoke outbox file guarded by an exclusive `<path>.lock`
    /// sidecar lock file.
    pub fn open(path: impl Into<PathBuf>, protector: EncryptedSecretProtector) -> Result<Self> {
        let path = path.into();
        validate_outbox_path(&path)?;
        ensure_parent_dir_exists(&path)?;

        let lock_path = sidecar_lock_path(&path);
        let mut lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|_| {
                AginixError::Component("revoke outbox lock is already held or unavailable".into())
            })?;
        if lock
            .write_all(OUTBOX_LOCK_MAGIC)
            .and_then(|_| lock.flush())
            .and_then(|_| lock.sync_data())
            .is_err()
        {
            let _ = fs::remove_file(&lock_path);
            return Err(AginixError::Component(
                "revoke outbox lock initialization failed".into(),
            ));
        }

        let file = match OpenOptions::new().create(true).append(true).open(&path) {
            Ok(file) => file,
            Err(_) => {
                let _ = fs::remove_file(&lock_path);
                return Err(AginixError::Component(
                    "revoke outbox file cannot be opened".into(),
                ));
            }
        };

        Ok(Self {
            path,
            lock_path,
            _lock: lock,
            file: Arc::new(Mutex::new(file)),
            protector,
            healthy: Arc::new(AtomicBool::new(true)),
        })
    }

    /// Removes a stale `<path>.lock` sidecar after an operator has confirmed that the previous
    /// writer process is stopped.
    ///
    /// Automatic lock reclamation is intentionally avoided so two processes cannot concurrently
    /// append to the same outbox file.
    pub fn recover_after_owner_stop(path: &Path) -> Result<()> {
        validate_outbox_path(path)?;
        let lock_path = sidecar_lock_path(path);
        if let Err(error) = fs::remove_file(&lock_path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(AginixError::Component(
                    "revoke outbox lock recovery failed".into(),
                ));
            }
        }
        Ok(())
    }

    /// Loads and authenticates all pending encrypted revocation records from the outbox file.
    pub fn load_pending(&self) -> Result<Vec<PendingRevokeRecord>> {
        let _guard = self.file.lock().map_err(|_| {
            self.healthy.store(false, Ordering::Release);
            AginixError::Component("revoke outbox writer lock is poisoned".into())
        })?;
        let file = File::open(&self.path)
            .map_err(|_| AginixError::Component("revoke outbox file cannot be read".into()))?;
        let metadata = file
            .metadata()
            .map_err(|_| AginixError::Component("revoke outbox file cannot be inspected".into()))?;
        if metadata.len() > MAX_OUTBOX_LOAD_BYTES {
            return Err(AginixError::BudgetExceeded);
        }
        let mut reader = BufReader::new(file.take(MAX_OUTBOX_LOAD_BYTES + 1));
        let mut pending: BTreeMap<String, (u64, PendingRevokeRecord)> = BTreeMap::new();
        let mut acked_ids = BTreeSet::new();
        let mut next_seq: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut raw_line = String::new();
        loop {
            raw_line.clear();
            let read = reader
                .read_line(&mut raw_line)
                .map_err(|_| AginixError::Component("revoke outbox record read failed".into()))?;
            if read == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(read as u64);
            if total_bytes > MAX_OUTBOX_LOAD_BYTES {
                return Err(AginixError::BudgetExceeded);
            }
            let line = raw_line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                continue;
            }
            if let Some(acked_id) = line
                .strip_prefix(OUTBOX_ACK_PREFIX)
                .and_then(|rest| rest.strip_prefix('|'))
            {
                if validate_outbox_record_id(acked_id).is_err() {
                    return Err(AginixError::Component(
                        "revoke outbox acknowledgement record is invalid".into(),
                    ));
                }
                pending.remove(acked_id);
                acked_ids.insert(acked_id.to_owned());
                continue;
            }
            let mut parts = line.splitn(4, '|');
            let (Some(version), Some(record_id), Some(created_raw), Some(ciphertext)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(AginixError::Component(
                    "revoke outbox record format is corrupted".into(),
                ));
            };
            if version != OUTBOX_RECORD_VERSION
                || validate_outbox_record_id(record_id).is_err()
                || ciphertext.is_empty()
            {
                return Err(AginixError::Component(
                    "revoke outbox record header is invalid".into(),
                ));
            }
            let created_at_unix_secs = created_raw.parse::<u64>().map_err(|_| {
                AginixError::Component("revoke outbox record timestamp is invalid".into())
            })?;
            let already_acked = acked_ids.contains(record_id);
            if !already_acked
                && !pending.contains_key(record_id)
                && pending.len() >= MAX_OUTBOX_LOAD_RECORDS
            {
                return Err(AginixError::BudgetExceeded);
            }
            let aad = outbox_record_aad(record_id, created_at_unix_secs);
            let plaintext = self.protector.open_with_aad(ciphertext, aad.as_bytes())?;
            let token_str = String::from_utf8(plaintext).map_err(|_| {
                AginixError::Component("revoke outbox decrypted token is not valid UTF-8".into())
            })?;
            let token = GitHubAccessToken::from_verified_transport(token_str)?;
            if !already_acked {
                let seq = next_seq;
                next_seq = next_seq.saturating_add(1);
                pending.insert(
                    record_id.to_owned(),
                    (
                        seq,
                        PendingRevokeRecord {
                            record_id: record_id.to_owned(),
                            created_at_unix_secs,
                            token,
                        },
                    ),
                );
            }
        }
        let mut ordered: Vec<(u64, PendingRevokeRecord)> = pending.into_values().collect();
        ordered.sort_by_key(|(seq, _)| *seq);
        Ok(ordered.into_iter().map(|(_, record)| record).collect())
    }

    async fn append_durable_line(&self, line: String) -> Result<()> {
        let file = Arc::clone(&self.file);
        let healthy = Arc::clone(&self.healthy);
        tokio::task::spawn_blocking(move || {
            let mut guard = file.lock().map_err(|_| {
                healthy.store(false, Ordering::Release);
                AginixError::Component("revoke outbox writer lock is poisoned".into())
            })?;
            if guard
                .write_all(line.as_bytes())
                .and_then(|_| guard.flush())
                .and_then(|_| guard.sync_data())
                .is_err()
            {
                healthy.store(false, Ordering::Release);
                return Err(AginixError::Component(
                    "revoke outbox durable write failed".into(),
                ));
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            self.healthy.store(false, Ordering::Release);
            AginixError::Component("revoke outbox writer task failed".into())
        })?
    }
}

impl Drop for EncryptedFileRevokeOutbox {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

impl GitHubRevokeOutbox for EncryptedFileRevokeOutbox {
    fn enqueue<'a>(&'a self, token: &'a GitHubAccessToken) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            let mut id_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut id_bytes);
            let record_id = hex_encode(&id_bytes);
            let created_at = current_unix_secs()?;
            let aad = outbox_record_aad(&record_id, created_at);
            let ciphertext = self
                .protector
                .seal_with_aad(token.as_str().as_bytes(), aad.as_bytes())?;
            let line = format!("{OUTBOX_RECORD_VERSION}|{record_id}|{created_at}|{ciphertext}\n");
            self.append_durable_line(line).await?;
            Ok(record_id)
        })
    }

    fn acknowledge<'a>(&'a self, record_id: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            validate_outbox_record_id(record_id)?;
            let line = format!("{OUTBOX_ACK_PREFIX}|{record_id}\n");
            self.append_durable_line(line).await
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            if !self.healthy.load(Ordering::Acquire) {
                return false;
            }
            let lock_path = self.lock_path.clone();
            let file = Arc::clone(&self.file);
            tokio::task::spawn_blocking(move || {
                if !lock_path.exists() {
                    return false;
                }
                match file.try_lock() {
                    Ok(file) => file.metadata().is_ok(),
                    Err(TryLockError::WouldBlock) => true,
                    Err(TryLockError::Poisoned(_)) => false,
                }
            })
            .await
            .unwrap_or(false)
        })
    }
}

/// Composable HTTP route handler for OAuth login, callback, and logout endpoints.
pub trait OAuthRouteHandler: Send + Sync {
    /// Handles one OAuth HTTP request and returns a redacted HTTP response.
    fn handle_oauth(&self, request: HttpRequest) -> BoxFuture<'_, HttpResponse>;

    /// Reports whether the underlying OAuth handler dependencies are ready.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }

    /// Returns live public non-secret OIDC provider descriptors served by this handler.
    fn public_oidc_providers(&self) -> Vec<PublicOidcProviderInfo> {
        Vec::new()
    }
}

impl<H> OAuthRouteHandler for Arc<H>
where
    H: OAuthRouteHandler + ?Sized,
{
    fn handle_oauth(&self, request: HttpRequest) -> BoxFuture<'_, HttpResponse> {
        (**self).handle_oauth(request)
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        (**self).readiness()
    }

    fn public_oidc_providers(&self) -> Vec<PublicOidcProviderInfo> {
        (**self).public_oidc_providers()
    }
}

/// Secret provider that resolves dynamic control-plane secrets from an in-memory map before
/// falling back to a static [`GitHubSecretProvider`] (such as [`EnvFileSecretProvider`]).
///
/// Dynamic secrets are never written to process environment variables or disk and are always
/// redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct LayeredSecretProvider<S = EnvFileSecretProvider> {
    fallback: S,
    dynamic_secrets: Arc<RwLock<BTreeMap<String, String>>>,
}

impl<S> fmt::Debug for LayeredSecretProvider<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dynamic_count = match self.dynamic_secrets.read() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        };
        formatter
            .debug_struct("LayeredSecretProvider")
            .field("dynamic_secret_count", &dynamic_count)
            .field("fallback", &"<redacted>")
            .finish()
    }
}

impl<S> LayeredSecretProvider<S> {
    /// Creates a new layered secret provider wrapping `fallback`.
    pub fn new(fallback: S) -> Self {
        Self {
            fallback,
            dynamic_secrets: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    /// Atomically replaces the in-memory dynamic secret map.
    pub fn replace_dynamic_secrets(&self, secrets: BTreeMap<String, String>) {
        match self.dynamic_secrets.write() {
            Ok(mut guard) => *guard = secrets,
            Err(poisoned) => *poisoned.into_inner() = secrets,
        }
    }
}

impl<S> GitHubSecretProvider for LayeredSecretProvider<S>
where
    S: GitHubSecretProvider,
{
    fn resolve(&self, secret_ref: &str) -> Result<String> {
        let found = {
            let guard = match self.dynamic_secrets.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.get(secret_ref).cloned()
        };
        if let Some(secret) = found {
            return Ok(secret);
        }
        self.fallback.resolve(secret_ref)
    }
}

/// HTTP handler implementing the GitHub OAuth login, callback, and logout lifecycle.
///
/// Serves:
/// - `GET /auth/github/start`
/// - `GET /auth/github/callback`
/// - `POST /auth/github/logout`
pub struct GitHubOAuthHttpHandler<T, S, St, C, M, SS, O> {
    flow: Arc<GitHubOAuthFlow<T, S, St, C>>,
    mapper: Arc<M>,
    sessions: Arc<SS>,
    outbox: Arc<O>,
    audit_sink: Option<Arc<dyn AsyncAuditSink>>,
    state_ttl: Duration,
    session_ttl: Duration,
}

impl<T, S, St, C, M, SS, O> fmt::Debug for GitHubOAuthHttpHandler<T, S, St, C, M, SS, O> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitHubOAuthHttpHandler")
            .field("flow", &"<redacted>")
            .field("mapper", &"<redacted>")
            .field("sessions", &"<redacted>")
            .field("outbox", &"<redacted>")
            .field("audit_enabled", &self.audit_sink.is_some())
            .field("state_ttl", &self.state_ttl)
            .field("session_ttl", &self.session_ttl)
            .finish()
    }
}

impl<T, S, St, C, M, SS, O> GitHubOAuthHttpHandler<T, S, St, C, M, SS, O>
where
    T: GitHubOAuthTransport,
    S: GitHubSecretProvider,
    St: OAuthStateStore,
    C: OAuthStateProtector,
    M: GitHubIdentityMapper,
    SS: GitHubSessionStore,
    O: GitHubRevokeOutbox,
{
    /// Creates a validated GitHub OAuth HTTP handler.
    pub fn new(
        flow: Arc<GitHubOAuthFlow<T, S, St, C>>,
        mapper: Arc<M>,
        sessions: Arc<SS>,
        outbox: Arc<O>,
        state_ttl: Duration,
        session_ttl: Duration,
    ) -> Result<Self> {
        if state_ttl.is_zero() || session_ttl.is_zero() {
            return Err(AginixError::InvalidRequest(
                "OAuth state TTL and session TTL must be positive".into(),
            ));
        }
        Ok(Self {
            flow,
            mapper,
            sessions,
            outbox,
            audit_sink: None,
            state_ttl,
            session_ttl,
        })
    }

    /// Attaches a durable [`AuditSink`] to record OAuth callback and logout decisions.
    pub fn with_audit_sink(mut self, audit_sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(Arc::new(SyncAuditSinkAdapter::new(audit_sink)));
        self
    }

    /// Attaches an asynchronous [`AsyncAuditSink`] to record OAuth callback and logout decisions.
    pub fn with_async_audit_sink(mut self, audit_sink: Arc<dyn AsyncAuditSink>) -> Self {
        self.audit_sink = Some(audit_sink);
        self
    }

    /// Reports whether the flow, claim mapper, session store, and revoke outbox are ready.
    pub async fn readiness(&self) -> bool {
        if !self.mapper.readiness() || !self.outbox.readiness().await {
            return false;
        }
        if let Some(sink) = &self.audit_sink {
            if !sink.readiness().await {
                return false;
            }
        }
        self.flow.readiness().await && self.sessions.readiness().await
    }

    /// Dispatches one bounded HTTP request to the GitHub OAuth routes.
    pub async fn handle_oauth(&self, request: HttpRequest) -> HttpResponse {
        if request.cancellation.is_cancelled() {
            return oauth_error_response(&AginixError::Cancelled);
        }
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/auth/github/start") => self.handle_start().await,
            ("GET", "/auth/github/callback") => self.handle_callback(&request).await,
            ("POST", "/auth/github/logout") => self.handle_logout(&request).await,
            ("POST", "/auth/github/tenant-selection") => {
                self.handle_peek_tenant_selection(&request).await
            }
            ("POST", "/auth/github/select-tenant") => self.handle_select_tenant(&request).await,
            ("POST", "/auth/github/switch-tenant") => self.handle_switch_tenant(&request).await,
            (_, "/auth/github/start" | "/auth/github/callback") => {
                method_not_allowed_response("GET")
            }
            (
                _,
                "/auth/github/logout"
                | "/auth/github/tenant-selection"
                | "/auth/github/select-tenant"
                | "/auth/github/switch-tenant",
            ) => method_not_allowed_response("POST"),
            _ => not_found_response(),
        }
    }

    async fn handle_start(&self) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let state = generate_urlsafe_token();
        let code_verifier = generate_urlsafe_token();
        let session_binding = generate_urlsafe_token();

        let authorization_url = match self
            .flow
            .start_login(&state, &code_verifier, &session_binding, now)
            .await
        {
            Ok(url) => url,
            Err(error) => return oauth_error_response(&error),
        };
        if authorization_url
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte.is_ascii_control())
        {
            return oauth_error_response(&AginixError::Component(
                "authorization URL contains invalid characters".into(),
            ));
        }

        let set_cookie = format!(
            "{OAUTH_BINDING_COOKIE}={session_binding}; HttpOnly; Secure; SameSite=Lax; Path=/auth/github/callback; Max-Age={}",
            self.state_ttl.as_secs()
        );
        HttpResponse {
            status: 302,
            headers: vec![
                ("location".into(), authorization_url),
                ("cache-control".into(), "no-store".into()),
                ("set-cookie".into(), set_cookie),
            ],
            body: Vec::new(),
        }
    }

    async fn handle_callback(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let (code, state) = match parse_callback_query(request.query.as_deref()) {
            Ok(values) => values,
            Err(error) => return oauth_error_response(&error),
        };
        let session_binding = match extract_binding_cookie(&request.headers) {
            Ok(binding) => binding,
            Err(error) => return oauth_error_response(&error),
        };
        let callback = GitHubCallback {
            state,
            session_binding,
            code,
        };
        let outcome = match self
            .flow
            .exchange_callback_with_tenant_selection(
                &callback,
                self.mapper.as_ref(),
                self.sessions.as_ref(),
                now,
            )
            .await
        {
            Ok(issued) => issued,
            Err(error) => {
                let _ = self
                    .record_oauth_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.github.callback",
                        "callback_exchange_failed",
                        None,
                    )
                    .await;
                return oauth_error_response(&error);
            }
        };
        let body = match outcome {
            GitHubCallbackOutcome::Session {
                credential,
                identity,
            } => {
                if let Err(error) = self
                    .record_oauth_audit(
                        AuditEventKind::Authorization,
                        AuditOutcome::Allowed,
                        "oauth.github.callback",
                        "session_issued",
                        Some(&identity),
                    )
                    .await
                {
                    let _ = self
                        .flow
                        .revoke_session(
                            credential.as_str(),
                            self.sessions.as_ref(),
                            self.outbox.as_ref(),
                            now,
                        )
                        .await;
                    return oauth_error_response(&error);
                }
                format!(
                    "{{\"session_token\":{},\"expires_in_secs\":{}}}",
                    json_escape(credential.as_str()),
                    self.session_ttl.as_secs()
                )
            }
            GitHubCallbackOutcome::TenantSelectionRequired {
                selection_token,
                candidates,
                expires_in_secs,
            } => {
                if let Err(error) = self
                    .record_oauth_audit(
                        AuditEventKind::Authorization,
                        AuditOutcome::Allowed,
                        "oauth.github.callback",
                        "tenant_selection_required",
                        None,
                    )
                    .await
                {
                    if let Ok(pending) = self
                        .sessions
                        .consume_tenant_selection(&selection_token, now)
                        .await
                    {
                        let (github_token, _, _) = pending.into_parts();
                        self.flow
                            .revoke_github_token_with_outbox(&github_token, self.outbox.as_ref())
                            .await;
                    }
                    return oauth_error_response(&error);
                }
                serialize_tenant_selection_response(&selection_token, expires_in_secs, &candidates)
            }
        };
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
                (
                    "set-cookie".into(),
                    format!(
                        "{OAUTH_BINDING_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/auth/github/callback; Max-Age=0"
                    ),
                ),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_peek_tenant_selection(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let selection_token = match parse_peek_tenant_selection_body(&request.body) {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        let candidates = match self
            .flow
            .peek_tenant_selection(&selection_token, self.sessions.as_ref(), now)
            .await
        {
            Ok(candidates) => candidates,
            Err(error) => return oauth_error_response(&error),
        };
        let body = serialize_tenant_candidates_only(&candidates);
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_select_tenant(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let (selection_token, target_tenant_id) = match parse_select_tenant_body(&request.body) {
            Ok(parsed) => parsed,
            Err(error) => return oauth_error_response(&error),
        };
        let (credential, identity) = match self
            .flow
            .complete_tenant_selection(
                &selection_token,
                &target_tenant_id,
                self.sessions.as_ref(),
                self.outbox.as_ref(),
                now,
            )
            .await
        {
            Ok(issued) => issued,
            Err(error) => {
                let _ = self
                    .record_oauth_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.github.select_tenant",
                        "tenant_selection_failed",
                        None,
                    )
                    .await;
                return oauth_error_response(&error);
            }
        };
        if let Err(error) = self
            .record_oauth_audit(
                AuditEventKind::Authorization,
                AuditOutcome::Allowed,
                "oauth.github.select_tenant",
                "session_issued",
                Some(&identity),
            )
            .await
        {
            let _ = self
                .flow
                .revoke_session(
                    credential.as_str(),
                    self.sessions.as_ref(),
                    self.outbox.as_ref(),
                    now,
                )
                .await;
            return oauth_error_response(&error);
        }
        let body = format!(
            "{{\"session_token\":{},\"expires_in_secs\":{},\"tenant_id\":{}}}",
            json_escape(credential.as_str()),
            self.session_ttl.as_secs(),
            json_escape(identity.tenant_id()),
        );
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_switch_tenant(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let session = match extract_bearer_token(&request.headers) {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        let target_tenant_id = match parse_switch_tenant_body(&request.body) {
            Ok(tenant) => tenant,
            Err(error) => return oauth_error_response(&error),
        };
        let current_identity = self.sessions.authenticate(session, now).await.ok();
        let (new_credential, new_identity) = match self
            .flow
            .prepare_switch_session_tenant(
                session,
                &target_tenant_id,
                self.mapper.as_ref(),
                self.sessions.as_ref(),
                now,
            )
            .await
        {
            Ok(switched) => switched,
            Err(error) => {
                let _ = self
                    .record_oauth_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.github.switch_tenant",
                        "tenant_switch_failed",
                        current_identity.as_ref(),
                    )
                    .await;
                return oauth_error_response(&error);
            }
        };
        if let Err(error) = self
            .record_oauth_audit(
                AuditEventKind::Authorization,
                AuditOutcome::Allowed,
                "oauth.github.switch_tenant",
                "tenant_switched",
                Some(&new_identity),
            )
            .await
        {
            // Roll back only the newly issued session; the caller's original session remains intact.
            let _ = self.sessions.revoke(new_credential.as_str(), now).await;
            return oauth_error_response(&error);
        }
        // Commit rotation: invalidate old session now that audit succeeded (keep GitHub token alive).
        let _ = self.sessions.revoke(session, now).await;
        let body = format!(
            "{{\"session_token\":{},\"expires_in_secs\":{},\"tenant_id\":{}}}",
            json_escape(new_credential.as_str()),
            self.session_ttl.as_secs(),
            json_escape(new_identity.tenant_id()),
        );
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_logout(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let session = match extract_bearer_token(&request.headers) {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        let identity = self.sessions.authenticate(session, now).await.ok();
        let disposition = match self
            .flow
            .revoke_session(session, self.sessions.as_ref(), self.outbox.as_ref(), now)
            .await
        {
            Ok(disposition) => disposition,
            Err(error) => {
                let _ = self
                    .record_oauth_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.github.logout",
                        "logout_failed",
                        identity.as_ref(),
                    )
                    .await;
                return oauth_error_response(&error);
            }
        };
        let disposition_label = match disposition {
            GitHubRevokeDisposition::RemoteCompleted => "remote_completed",
            GitHubRevokeDisposition::QueuedForRetry => "queued_for_retry",
        };
        if let Err(error) = self
            .record_oauth_audit(
                AuditEventKind::Release,
                AuditOutcome::Allowed,
                "oauth.github.logout",
                disposition_label,
                identity.as_ref(),
            )
            .await
        {
            return oauth_error_response(&error);
        }
        let body = format!(
            "{{\"status\":\"revoked\",\"disposition\":{}}}",
            json_escape(disposition_label)
        );
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
        }
    }

    async fn record_oauth_audit(
        &self,
        kind: AuditEventKind,
        outcome: AuditOutcome,
        operation: &str,
        reason: &str,
        identity: Option<&AuthenticatedIdentity>,
    ) -> Result<()> {
        let Some(sink) = &self.audit_sink else {
            return Ok(());
        };
        let request_id = format!("oauth-{}", generate_urlsafe_token());
        let trace_id = format!("trace-{}", generate_urlsafe_token());
        let context = TraceContext::new(request_id, trace_id)?;
        let event = AuditEvent::tool_decision(
            &context,
            AuditDecision {
                kind,
                outcome,
                subject_id: identity.map(AuthenticatedIdentity::subject_id),
                tenant_id: identity.map(AuthenticatedIdentity::tenant_id),
                policy_version: identity.map(AuthenticatedIdentity::policy_version),
                operation,
                reason,
                related_event_id: None,
            },
        );
        sink.record(event)
            .await
            .map_err(|_| AginixError::Component("durable audit sink unavailable".into()))
    }
}

impl<T, S, St, C, M, SS, O> OAuthRouteHandler for GitHubOAuthHttpHandler<T, S, St, C, M, SS, O>
where
    T: GitHubOAuthTransport,
    S: GitHubSecretProvider,
    St: OAuthStateStore,
    C: OAuthStateProtector,
    M: GitHubIdentityMapper,
    SS: GitHubSessionStore,
    O: GitHubRevokeOutbox,
{
    fn handle_oauth(&self, request: HttpRequest) -> BoxFuture<'_, HttpResponse> {
        Box::pin(GitHubOAuthHttpHandler::handle_oauth(self, request))
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(GitHubOAuthHttpHandler::readiness(self))
    }
}

type OidcFlowMap<T, S, St, C> = BTreeMap<String, Arc<OidcAuthFlow<T, S, St, C>>>;

/// HTTP route handler serving standard OIDC SSO login, callback, multi-tenant selection,
/// tenant switching, and logout across one or more configured OIDC providers.
///
/// Serves:
/// - `GET /auth/oidc/:provider/start`
/// - `GET /auth/oidc/:provider/callback`
/// - `POST /auth/oidc/tenant-selection`
/// - `POST /auth/oidc/select-tenant`
/// - `POST /auth/oidc/switch-tenant`
/// - `POST /auth/oidc/logout`
pub struct OidcHttpHandler<T, S, St, C, SS> {
    static_providers: OidcFlowMap<T, S, St, C>,
    dynamic_providers: RwLock<OidcFlowMap<T, S, St, C>>,
    policy_store: Arc<DynamicPolicyStore>,
    sessions: Arc<SS>,
    audit_sink: Option<Arc<dyn AsyncAuditSink>>,
    state_ttl: Duration,
    session_ttl: Duration,
}

impl<T, S, St, C, SS> fmt::Debug for OidcHttpHandler<T, S, St, C, SS> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dynamic_keys: Vec<String> = match self.dynamic_providers.read() {
            Ok(guard) => guard.keys().cloned().collect(),
            Err(poisoned) => poisoned.into_inner().keys().cloned().collect(),
        };
        formatter
            .debug_struct("OidcHttpHandler")
            .field(
                "static_providers",
                &self.static_providers.keys().collect::<Vec<_>>(),
            )
            .field("dynamic_providers", &dynamic_keys)
            .field("sessions", &"<redacted>")
            .field("audit_enabled", &self.audit_sink.is_some())
            .field("state_ttl", &self.state_ttl)
            .field("session_ttl", &self.session_ttl)
            .finish()
    }
}

impl<T, S, St, C, SS> OidcHttpHandler<T, S, St, C, SS>
where
    T: OidcTransport,
    S: GitHubSecretProvider,
    St: OidcStateStore,
    C: OAuthStateProtector,
    SS: GitHubSessionStore,
{
    /// Creates a validated multi-provider OIDC HTTP handler sharing the v2 encrypted session store.
    pub fn new(
        providers: Vec<Arc<OidcAuthFlow<T, S, St, C>>>,
        policy_store: Arc<DynamicPolicyStore>,
        sessions: Arc<SS>,
        state_ttl: Duration,
        session_ttl: Duration,
    ) -> Result<Self> {
        if state_ttl.is_zero() || session_ttl.is_zero() {
            return Err(AginixError::InvalidRequest(
                "OIDC state TTL and session TTL must be positive".into(),
            ));
        }
        let mut map = BTreeMap::new();
        for flow in providers {
            let id = flow.config().provider_id.clone();
            if map.insert(id, flow).is_some() {
                return Err(AginixError::InvalidRequest(
                    "duplicate OIDC provider_id in OidcHttpHandler".into(),
                ));
            }
        }
        Ok(Self {
            static_providers: map,
            dynamic_providers: RwLock::new(BTreeMap::new()),
            policy_store,
            sessions,
            audit_sink: None,
            state_ttl,
            session_ttl,
        })
    }

    /// Reports whether `provider_id` is part of the immutable startup static baseline.
    pub fn is_static_provider(&self, provider_id: &str) -> bool {
        self.static_providers.contains_key(provider_id)
    }

    /// Atomically replaces the hot-reloaded dynamic OIDC flows.
    ///
    /// Any entry whose `provider_id` collides with an immutable static startup provider is ignored
    /// so control-plane updates can never shadow or override static baseline OIDC providers.
    pub fn replace_dynamic_providers(&self, dynamic: Vec<Arc<OidcAuthFlow<T, S, St, C>>>) {
        let mut next = BTreeMap::new();
        for flow in dynamic {
            let id = flow.config().provider_id.clone();
            if self.static_providers.contains_key(&id) || id.eq_ignore_ascii_case("github") {
                continue;
            }
            next.insert(id, flow);
        }
        match self.dynamic_providers.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }

    /// Returns the merged public OIDC provider metadata (static baseline + dynamic providers).
    pub fn list_public_providers(&self) -> Vec<PublicOidcProviderInfo> {
        let mut merged: BTreeMap<String, PublicOidcProviderInfo> = BTreeMap::new();
        {
            let guard = match self.dynamic_providers.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            for (id, flow) in guard.iter() {
                let cfg = flow.config();
                merged.insert(
                    id.clone(),
                    PublicOidcProviderInfo {
                        provider_id: cfg.provider_id.clone(),
                        display_name: cfg.display_name.clone(),
                    },
                );
            }
        }
        for (id, flow) in &self.static_providers {
            let cfg = flow.config();
            merged.insert(
                id.clone(),
                PublicOidcProviderInfo {
                    provider_id: cfg.provider_id.clone(),
                    display_name: cfg.display_name.clone(),
                },
            );
        }
        merged.into_values().collect()
    }

    fn get_provider(&self, provider_id: &str) -> Option<Arc<OidcAuthFlow<T, S, St, C>>> {
        if let Some(static_flow) = self.static_providers.get(provider_id) {
            return Some(Arc::clone(static_flow));
        }
        let guard = match self.dynamic_providers.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(provider_id).cloned()
    }

    /// Attaches an asynchronous [`AsyncAuditSink`] to record OIDC login and logout decisions.
    pub fn with_async_audit_sink(mut self, audit_sink: Arc<dyn AsyncAuditSink>) -> Self {
        self.audit_sink = Some(audit_sink);
        self
    }

    /// Reports whether all configured OIDC flows, the session store, and optional audit sink are ready.
    pub async fn readiness(&self) -> bool {
        if let Some(sink) = &self.audit_sink {
            if !sink.readiness().await {
                return false;
            }
        }
        if !self.sessions.readiness().await {
            return false;
        }
        for flow in self.static_providers.values() {
            if !flow.readiness().await {
                return false;
            }
        }
        true
    }

    /// Dispatches one bounded HTTP request to the OIDC routes.
    pub async fn handle_oidc(&self, request: HttpRequest) -> HttpResponse {
        if request.cancellation.is_cancelled() {
            return oauth_error_response(&AginixError::Cancelled);
        }
        match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/auth/oidc/tenant-selection") => {
                return self.handle_peek_tenant_selection(&request).await;
            }
            ("POST", "/auth/oidc/select-tenant") => {
                return self.handle_select_tenant(&request).await;
            }
            ("POST", "/auth/oidc/switch-tenant") => {
                return self.handle_switch_tenant(&request).await;
            }
            ("POST", "/auth/oidc/logout") => {
                return self.handle_logout(&request).await;
            }
            (
                _,
                "/auth/oidc/tenant-selection"
                | "/auth/oidc/select-tenant"
                | "/auth/oidc/switch-tenant"
                | "/auth/oidc/logout",
            ) => {
                return method_not_allowed_response("POST");
            }
            _ => {}
        }

        let Some(rest) = request.path.strip_prefix("/auth/oidc/") else {
            return not_found_response();
        };
        let Some((provider_id, action)) = rest.split_once('/') else {
            return not_found_response();
        };
        if action.contains('/') {
            return not_found_response();
        }
        let Some(flow) = self.get_provider(provider_id) else {
            return not_found_response();
        };
        match (request.method.as_str(), action) {
            ("GET", "start") => self.handle_start(provider_id, &flow).await,
            ("GET", "callback") => self.handle_callback(provider_id, &flow, &request).await,
            (_, "start" | "callback") => method_not_allowed_response("GET"),
            _ => not_found_response(),
        }
    }

    async fn handle_start(
        &self,
        provider_id: &str,
        flow: &OidcAuthFlow<T, S, St, C>,
    ) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let state = generate_urlsafe_token();
        let code_verifier = generate_urlsafe_token();
        let nonce = generate_urlsafe_token();
        let session_binding = generate_urlsafe_token();

        let authorization_url = match flow
            .start_login(&state, &code_verifier, &nonce, &session_binding, now)
            .await
        {
            Ok(url) => url,
            Err(error) => return oauth_error_response(&error),
        };
        if authorization_url
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte.is_ascii_control())
        {
            return oauth_error_response(&AginixError::Component(
                "OIDC authorization URL contains invalid characters".into(),
            ));
        }

        let set_cookie = format!(
            "{OIDC_BINDING_COOKIE}={session_binding}; HttpOnly; Secure; SameSite=Lax; Path=/auth/oidc/{provider_id}/callback; Max-Age={}",
            self.state_ttl.as_secs()
        );
        HttpResponse {
            status: 302,
            headers: vec![
                ("location".into(), authorization_url),
                ("cache-control".into(), "no-store".into()),
                ("set-cookie".into(), set_cookie),
            ],
            body: Vec::new(),
        }
    }

    async fn handle_callback(
        &self,
        provider_id: &str,
        flow: &OidcAuthFlow<T, S, St, C>,
        request: &HttpRequest,
    ) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let (code, state) = match parse_callback_query(request.query.as_deref()) {
            Ok(values) => values,
            Err(error) => return oauth_error_response(&error),
        };
        let session_binding = match extract_cookie_value(&request.headers, OIDC_BINDING_COOKIE) {
            Ok(binding) => binding,
            Err(error) => return oauth_error_response(&error),
        };
        let callback = OidcCallback {
            provider_id: provider_id.to_owned(),
            state,
            session_binding,
            code,
        };
        let verified = match flow.authenticate_callback(&callback, now).await {
            Ok(verified) => verified,
            Err(error) => {
                let _ = self
                    .record_oidc_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.oidc.callback",
                        "callback_verification_failed",
                        None,
                    )
                    .await;
                return oauth_error_response(&error);
            }
        };

        let outcome = match flow
            .issue_from_verified(&verified, &self.policy_store, self.sessions.as_ref(), now)
            .await
        {
            Ok(outcome) => outcome,
            Err(AginixError::Unauthorized) => {
                let _ = self
                    .record_oidc_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.oidc.callback",
                        "unmapped_groups_forbidden",
                        None,
                    )
                    .await;
                return redacted_json_error(
                    403,
                    PublicError {
                        code: PublicErrorCode::Unauthorized,
                        retryable: false,
                    },
                    None,
                );
            }
            Err(error) => {
                let _ = self
                    .record_oidc_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.oidc.callback",
                        "session_issuance_failed",
                        None,
                    )
                    .await;
                return oauth_error_response(&error);
            }
        };

        let body = match outcome {
            OidcCallbackOutcome::Session {
                credential,
                identity,
            } => {
                if let Err(error) = self
                    .record_oidc_audit(
                        AuditEventKind::Authorization,
                        AuditOutcome::Allowed,
                        "oauth.oidc.callback",
                        "session_issued",
                        Some(&identity),
                    )
                    .await
                {
                    let _ = self.sessions.revoke(credential.as_str(), now).await;
                    return oauth_error_response(&error);
                }
                format!(
                    "{{\"session_token\":{},\"expires_in_secs\":{}}}",
                    json_escape(credential.as_str()),
                    self.session_ttl.as_secs()
                )
            }
            OidcCallbackOutcome::TenantSelectionRequired {
                selection_token,
                candidates,
                expires_in_secs,
            } => {
                if let Err(error) = self
                    .record_oidc_audit(
                        AuditEventKind::Authorization,
                        AuditOutcome::Allowed,
                        "oauth.oidc.callback",
                        "tenant_selection_required",
                        None,
                    )
                    .await
                {
                    let _ = self
                        .sessions
                        .consume_tenant_selection(&selection_token, now)
                        .await;
                    return oauth_error_response(&error);
                }
                serialize_tenant_selection_response(&selection_token, expires_in_secs, &candidates)
            }
        };

        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
                (
                    "set-cookie".into(),
                    format!(
                        "{OIDC_BINDING_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/auth/oidc/{provider_id}/callback; Max-Age=0"
                    ),
                ),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_peek_tenant_selection(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let selection_token = match parse_peek_tenant_selection_body(&request.body) {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        match self
            .sessions
            .peek_tenant_selection_is_oidc(&selection_token, now)
            .await
        {
            Ok(true) => {}
            Ok(false) => return oauth_error_response(&AginixError::Unauthorized),
            Err(error) => return oauth_error_response(&error),
        }
        let candidates = match self
            .sessions
            .peek_tenant_selection(&selection_token, now)
            .await
        {
            Ok(candidates) => candidates,
            Err(error) => return oauth_error_response(&error),
        };
        let body = serialize_tenant_candidates_only(&candidates);
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_select_tenant(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let (selection_token, target_tenant_id) = match parse_select_tenant_body(&request.body) {
            Ok(parsed) => parsed,
            Err(error) => return oauth_error_response(&error),
        };
        match self
            .sessions
            .peek_tenant_selection_is_oidc(&selection_token, now)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                let _ = self
                    .record_oidc_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.oidc.select_tenant",
                        "tenant_selection_cross_protocol_denied",
                        None,
                    )
                    .await;
                return oauth_error_response(&AginixError::Unauthorized);
            }
            Err(error) => {
                let _ = self
                    .record_oidc_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.oidc.select_tenant",
                        "tenant_selection_failed",
                        None,
                    )
                    .await;
                return oauth_error_response(&error);
            }
        }
        let pending = match self
            .sessions
            .consume_tenant_selection(&selection_token, now)
            .await
        {
            Ok(pending) => pending,
            Err(error) => {
                let _ = self
                    .record_oidc_audit(
                        AuditEventKind::Denial,
                        AuditOutcome::Denied,
                        "oauth.oidc.select_tenant",
                        "tenant_selection_failed",
                        None,
                    )
                    .await;
                return oauth_error_response(&error);
            }
        };
        let (token, candidates, _expires) = pending.into_parts();
        if !is_oidc_session_token(token.as_str()) {
            let _ = self
                .record_oidc_audit(
                    AuditEventKind::Denial,
                    AuditOutcome::Denied,
                    "oauth.oidc.select_tenant",
                    "tenant_selection_cross_protocol_denied",
                    None,
                )
                .await;
            return oauth_error_response(&AginixError::Unauthorized);
        }
        let Some(selected) = candidates.into_iter().find(|c| {
            c.tenant_id() == target_tenant_id
                && !self.policy_store.is_tenant_suspended(c.tenant_id())
        }) else {
            let _ = self
                .record_oidc_audit(
                    AuditEventKind::Denial,
                    AuditOutcome::Denied,
                    "oauth.oidc.select_tenant",
                    "tenant_selection_unauthorized",
                    None,
                )
                .await;
            return oauth_error_response(&AginixError::Unauthorized);
        };
        let credential = match self.sessions.issue(token, selected.clone(), now).await {
            Ok(cred) => cred,
            Err(error) => return oauth_error_response(&error),
        };
        if let Err(error) = self
            .record_oidc_audit(
                AuditEventKind::Authorization,
                AuditOutcome::Allowed,
                "oauth.oidc.select_tenant",
                "session_issued",
                Some(&selected),
            )
            .await
        {
            let _ = self.sessions.revoke(credential.as_str(), now).await;
            return oauth_error_response(&error);
        }
        let body = format!(
            "{{\"session_token\":{},\"expires_in_secs\":{},\"tenant_id\":{}}}",
            json_escape(credential.as_str()),
            self.session_ttl.as_secs(),
            json_escape(selected.tenant_id()),
        );
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_switch_tenant(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let session = match extract_bearer_token(&request.headers) {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        let target_tenant_id = match parse_switch_tenant_body(&request.body) {
            Ok(tenant) => tenant,
            Err(error) => return oauth_error_response(&error),
        };
        let current_identity = match self.sessions.authenticate(session, now).await {
            Ok(id) => id,
            Err(error) => return oauth_error_response(&error),
        };
        let raw_marker = match self.sessions.github_token(session, now).await {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        let (provider_id, groups) = match decode_oidc_session_token(raw_marker.as_str()) {
            Ok(parts) => parts,
            Err(error) => return oauth_error_response(&error),
        };
        if self.get_provider(&provider_id).is_none() {
            return oauth_error_response(&AginixError::Unauthorized);
        }
        let (candidates, matched_groups) = match self.policy_store.map_provider_groups_with_matched(
            &provider_id,
            current_identity.subject_id(),
            &groups,
        ) {
            Ok(mapped) => mapped,
            Err(error) => return oauth_error_response(&error),
        };
        let Some(new_identity) = candidates
            .into_iter()
            .find(|c| c.tenant_id() == target_tenant_id)
        else {
            return oauth_error_response(&AginixError::Unauthorized);
        };
        let marker = match encode_oidc_session_token(&provider_id, &matched_groups) {
            Ok(marker) => marker,
            Err(error) => return oauth_error_response(&error),
        };
        let new_credential = match self.sessions.issue(marker, new_identity.clone(), now).await {
            Ok(cred) => cred,
            Err(error) => return oauth_error_response(&error),
        };
        if let Err(error) = self
            .record_oidc_audit(
                AuditEventKind::Authorization,
                AuditOutcome::Allowed,
                "oauth.oidc.switch_tenant",
                "tenant_switched",
                Some(&new_identity),
            )
            .await
        {
            let _ = self.sessions.revoke(new_credential.as_str(), now).await;
            return oauth_error_response(&error);
        }
        let _ = self.sessions.revoke(session, now).await;
        let body = format!(
            "{{\"session_token\":{},\"expires_in_secs\":{},\"tenant_id\":{}}}",
            json_escape(new_credential.as_str()),
            self.session_ttl.as_secs(),
            json_escape(new_identity.tenant_id()),
        );
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into_bytes(),
        }
    }

    async fn handle_logout(&self, request: &HttpRequest) -> HttpResponse {
        let now = match current_system_time() {
            Ok(now) => now,
            Err(error) => return oauth_error_response(&error),
        };
        let session = match extract_bearer_token(&request.headers) {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        let identity = match self.sessions.authenticate(session, now).await {
            Ok(id) => id,
            Err(error) => return oauth_error_response(&error),
        };
        let stored_token = match self.sessions.github_token(session, now).await {
            Ok(token) => token,
            Err(error) => return oauth_error_response(&error),
        };
        if !is_oidc_session_token(stored_token.as_str()) {
            return oauth_error_response(&AginixError::Unauthorized);
        }
        if let Err(error) = self.sessions.revoke(session, now).await {
            return oauth_error_response(&error);
        }
        if let Err(error) = self
            .record_oidc_audit(
                AuditEventKind::Release,
                AuditOutcome::Allowed,
                "oauth.oidc.logout",
                "remote_completed",
                Some(&identity),
            )
            .await
        {
            return oauth_error_response(&error);
        }
        HttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: b"{\"status\":\"revoked\",\"disposition\":\"remote_completed\"}".to_vec(),
        }
    }

    async fn record_oidc_audit(
        &self,
        kind: AuditEventKind,
        outcome: AuditOutcome,
        operation: &str,
        reason: &str,
        identity: Option<&AuthenticatedIdentity>,
    ) -> Result<()> {
        let Some(sink) = &self.audit_sink else {
            return Ok(());
        };
        let request_id = format!("oidc-{}", generate_urlsafe_token());
        let trace_id = format!("trace-{}", generate_urlsafe_token());
        let context = TraceContext::new(request_id, trace_id)?;
        let event = AuditEvent::tool_decision(
            &context,
            AuditDecision {
                kind,
                outcome,
                subject_id: identity.map(AuthenticatedIdentity::subject_id),
                tenant_id: identity.map(AuthenticatedIdentity::tenant_id),
                policy_version: identity.map(AuthenticatedIdentity::policy_version),
                operation,
                reason,
                related_event_id: None,
            },
        );
        sink.record(event)
            .await
            .map_err(|_| AginixError::Component("durable audit sink unavailable".into()))
    }
}

impl<T, S, St, C, SS> OAuthRouteHandler for OidcHttpHandler<T, S, St, C, SS>
where
    T: OidcTransport,
    S: GitHubSecretProvider,
    St: OidcStateStore,
    C: OAuthStateProtector,
    SS: GitHubSessionStore,
{
    fn handle_oauth(&self, request: HttpRequest) -> BoxFuture<'_, HttpResponse> {
        Box::pin(OidcHttpHandler::handle_oidc(self, request))
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(OidcHttpHandler::readiness(self))
    }

    fn public_oidc_providers(&self) -> Vec<PublicOidcProviderInfo> {
        self.list_public_providers()
    }
}
fn validate_outbox_path(path: &Path) -> Result<()> {
    let encoded = path.as_os_str().as_encoded_bytes();
    if encoded.is_empty()
        || encoded.len() > MAX_OUTBOX_PATH_BYTES
        || encoded
            .iter()
            .any(|&byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(AginixError::InvalidRequest(
            "revoke outbox path is invalid".into(),
        ));
    }
    if let Some(text) = path.to_str() {
        if text.trim().is_empty() {
            return Err(AginixError::InvalidRequest(
                "revoke outbox path is blank".into(),
            ));
        }
    }
    if path.file_name().is_none() {
        return Err(AginixError::InvalidRequest(
            "revoke outbox path must name a file".into(),
        ));
    }
    Ok(())
}

fn validate_outbox_record_id(record_id: &str) -> Result<()> {
    if record_id.is_empty()
        || record_id.len() > MAX_OUTBOX_RECORD_ID_BYTES
        || !record_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(AginixError::InvalidRequest(
            "revoke outbox record id is invalid".into(),
        ));
    }
    Ok(())
}

fn ensure_parent_dir_exists(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(AginixError::Component(
                "revoke outbox parent directory does not exist".into(),
            ));
        }
    }
    Ok(())
}

fn sidecar_lock_path(path: &Path) -> PathBuf {
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    PathBuf::from(lock)
}

fn outbox_record_aad(record_id: &str, created_at: u64) -> String {
    format!("{OUTBOX_AAD_PREFIX}|{record_id}|{created_at}")
}

fn current_system_time() -> Result<SystemTime> {
    let now = SystemTime::now();
    now.duration_since(UNIX_EPOCH)
        .map_err(|_| AginixError::Component("system clock is before UNIX_EPOCH".into()))?;
    Ok(now)
}

fn current_unix_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AginixError::Component("system clock is before UNIX_EPOCH".into()))
}

fn generate_urlsafe_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0');
        let low = char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0');
        output.push(high);
        output.push(low);
    }
    output
}

fn parse_callback_query(query: Option<&str>) -> Result<(String, String)> {
    let query = query.ok_or_else(|| {
        AginixError::InvalidRequest("OAuth callback query string is missing".into())
    })?;
    if query.is_empty() || query.len() > MAX_QUERY_BYTES {
        return Err(AginixError::InvalidRequest(
            "OAuth callback query string is invalid".into(),
        ));
    }

    let mut params = BTreeMap::new();
    for (count, segment) in query.split('&').enumerate() {
        if count >= MAX_QUERY_PARAMS || segment.is_empty() {
            return Err(AginixError::InvalidRequest(
                "OAuth callback query string is malformed".into(),
            ));
        }
        let (raw_key, raw_value) = segment.split_once('=').ok_or_else(|| {
            AginixError::InvalidRequest("OAuth callback query pair is malformed".into())
        })?;
        if raw_key.is_empty() || raw_value.is_empty() {
            return Err(AginixError::InvalidRequest(
                "OAuth callback query parameter is empty".into(),
            ));
        }
        let key = percent_decode(raw_key)?;
        let value = percent_decode(raw_value)?;
        if key.is_empty() || value.is_empty() {
            return Err(AginixError::InvalidRequest(
                "OAuth callback query parameter is empty".into(),
            ));
        }
        if params.insert(key, value).is_some() {
            return Err(AginixError::InvalidRequest(
                "duplicate OAuth callback query parameter".into(),
            ));
        }
    }

    let code = params
        .remove("code")
        .ok_or_else(|| AginixError::InvalidRequest("OAuth callback code is missing".into()))?;
    let state = params
        .remove("state")
        .ok_or_else(|| AginixError::InvalidRequest("OAuth callback state is missing".into()))?;
    Ok((code, state))
}

fn percent_decode(input: &str) -> Result<String> {
    let mut bytes = input.as_bytes().iter().copied();
    let mut decoded = Vec::with_capacity(input.len());
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes
                .next()
                .and_then(hex_nibble)
                .ok_or_else(|| AginixError::InvalidRequest("malformed percent-encoding".into()))?;
            let low = bytes
                .next()
                .and_then(hex_nibble)
                .ok_or_else(|| AginixError::InvalidRequest("malformed percent-encoding".into()))?;
            decoded.push((high << 4) | low);
        } else {
            decoded.push(byte);
        }
    }
    let text = String::from_utf8(decoded)
        .map_err(|_| AginixError::InvalidRequest("query parameter is not valid UTF-8".into()))?;
    if text.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(AginixError::InvalidRequest(
            "query parameter contains control characters".into(),
        ));
    }
    Ok(text)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn extract_binding_cookie(headers: &BTreeMap<String, String>) -> Result<String> {
    extract_cookie_value(headers, OAUTH_BINDING_COOKIE)
}

fn extract_cookie_value(headers: &BTreeMap<String, String>, target_name: &str) -> Result<String> {
    let raw_cookie = headers.get("cookie").ok_or(AginixError::Unauthorized)?;
    if raw_cookie.is_empty() || raw_cookie.len() > MAX_COOKIE_HEADER_BYTES {
        return Err(AginixError::InvalidRequest(
            "cookie header is invalid".into(),
        ));
    }

    let mut binding: Option<String> = None;
    for (count, pair) in raw_cookie.split(';').enumerate() {
        if count >= MAX_COOKIE_PAIRS {
            return Err(AginixError::InvalidRequest(
                "cookie header has too many entries".into(),
            ));
        }
        let pair = pair.trim();
        if pair.is_empty() {
            return Err(AginixError::InvalidRequest(
                "cookie header contains empty entry".into(),
            ));
        }
        let (name, value) = pair
            .split_once('=')
            .ok_or_else(|| AginixError::InvalidRequest("cookie header is malformed".into()))?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() {
            return Err(AginixError::InvalidRequest(
                "cookie name must not be empty".into(),
            ));
        }
        if name == target_name {
            if value.is_empty()
                || value.len() > MAX_BINDING_COOKIE_BYTES
                || value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            {
                return Err(AginixError::InvalidRequest(
                    "OAuth binding cookie is invalid".into(),
                ));
            }
            if binding.replace(value.to_owned()).is_some() {
                return Err(AginixError::InvalidRequest(
                    "duplicate OAuth binding cookie".into(),
                ));
            }
        }
    }

    binding.ok_or(AginixError::Unauthorized)
}

fn extract_bearer_token(headers: &BTreeMap<String, String>) -> Result<&str> {
    let raw = headers
        .get("authorization")
        .ok_or(AginixError::Unauthorized)?;
    let token = raw
        .strip_prefix("Bearer ")
        .ok_or(AginixError::Unauthorized)?;
    if token.is_empty()
        || token.len() > MAX_BEARER_TOKEN_BYTES
        || token
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(AginixError::Unauthorized);
    }
    Ok(token)
}

fn oauth_error_response(error: &AginixError) -> HttpResponse {
    let public = error.public_error();
    let status = oauth_error_status(public.code);
    redacted_json_error(status, public, None)
}

fn method_not_allowed_response(allow: &str) -> HttpResponse {
    redacted_json_error(
        405,
        PublicError {
            code: PublicErrorCode::InvalidRequest,
            retryable: false,
        },
        Some(allow),
    )
}

fn not_found_response() -> HttpResponse {
    redacted_json_error(
        404,
        PublicError {
            code: PublicErrorCode::InvalidRequest,
            retryable: false,
        },
        None,
    )
}

fn parse_peek_tenant_selection_body(body: &[u8]) -> Result<String> {
    const MAX_FIELD_BYTES: usize = 256;
    let object = match parse_json(body, 4)? {
        JsonValue::Object(map) => map,
        _ => {
            return Err(AginixError::InvalidRequest(
                "tenant-selection request body must be a JSON object".into(),
            ))
        }
    };
    match object.get("selection_token") {
        Some(JsonValue::String(s))
            if !s.trim().is_empty()
                && s.len() <= MAX_FIELD_BYTES
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) =>
        {
            Ok(s.clone())
        }
        _ => Err(AginixError::InvalidRequest(
            "selection_token must be a bounded non-empty string".into(),
        )),
    }
}

fn parse_select_tenant_body(body: &[u8]) -> Result<(String, String)> {
    const MAX_FIELD_BYTES: usize = 256;
    let object = match parse_json(body, 4)? {
        JsonValue::Object(map) => map,
        _ => {
            return Err(AginixError::InvalidRequest(
                "select-tenant request body must be a JSON object".into(),
            ))
        }
    };
    let selection_token = match object.get("selection_token") {
        Some(JsonValue::String(s))
            if !s.trim().is_empty()
                && s.len() <= MAX_FIELD_BYTES
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) =>
        {
            s.clone()
        }
        _ => {
            return Err(AginixError::InvalidRequest(
                "selection_token must be a bounded non-empty string".into(),
            ))
        }
    };
    let tenant_id = match object.get("tenant_id") {
        Some(JsonValue::String(s))
            if !s.trim().is_empty()
                && s.len() <= MAX_FIELD_BYTES
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) =>
        {
            s.clone()
        }
        _ => {
            return Err(AginixError::InvalidRequest(
                "tenant_id must be a bounded non-empty string".into(),
            ))
        }
    };
    Ok((selection_token, tenant_id))
}

fn parse_switch_tenant_body(body: &[u8]) -> Result<String> {
    const MAX_FIELD_BYTES: usize = 256;
    let object = match parse_json(body, 4)? {
        JsonValue::Object(map) => map,
        _ => {
            return Err(AginixError::InvalidRequest(
                "switch-tenant request body must be a JSON object".into(),
            ))
        }
    };
    match object.get("tenant_id") {
        Some(JsonValue::String(s))
            if !s.trim().is_empty()
                && s.len() <= MAX_FIELD_BYTES
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) =>
        {
            Ok(s.clone())
        }
        _ => Err(AginixError::InvalidRequest(
            "tenant_id must be a bounded non-empty string".into(),
        )),
    }
}

fn serialize_tenant_candidates_only(candidates: &[AuthenticatedIdentity]) -> String {
    let mut json = String::with_capacity(256);
    json.push_str("{\"tenants\":[");
    for (index, candidate) in candidates.iter().enumerate() {
        if index > 0 {
            json.push(',');
        }
        json.push_str("{\"tenant_id\":");
        json.push_str(&json_escape(candidate.tenant_id()));
        json.push_str(",\"permissions\":[");
        for (p_idx, perm) in candidate.permissions().iter().enumerate() {
            if p_idx > 0 {
                json.push(',');
            }
            json.push_str(&json_escape(perm));
        }
        json.push_str("],\"data_scopes\":[");
        for (s_idx, scope) in candidate.data_scopes().iter().enumerate() {
            if s_idx > 0 {
                json.push(',');
            }
            json.push_str(&json_escape(scope));
        }
        json.push_str("]}");
    }
    json.push_str("]}");
    json
}

fn serialize_tenant_selection_response(
    selection_token: &str,
    expires_in_secs: u64,
    candidates: &[AuthenticatedIdentity],
) -> String {
    let mut json = String::with_capacity(256);
    json.push_str("{\"status\":\"tenant_selection_required\",\"selection_token\":");
    json.push_str(&json_escape(selection_token));
    json.push_str(",\"expires_in_secs\":");
    json.push_str(&expires_in_secs.to_string());
    json.push_str(",\"tenants\":[");
    for (index, candidate) in candidates.iter().enumerate() {
        if index > 0 {
            json.push(',');
        }
        json.push_str("{\"tenant_id\":");
        json.push_str(&json_escape(candidate.tenant_id()));
        json.push_str(",\"permissions\":[");
        for (p_idx, perm) in candidate.permissions().iter().enumerate() {
            if p_idx > 0 {
                json.push(',');
            }
            json.push_str(&json_escape(perm));
        }
        json.push_str("],\"data_scopes\":[");
        for (s_idx, scope) in candidate.data_scopes().iter().enumerate() {
            if s_idx > 0 {
                json.push(',');
            }
            json.push_str(&json_escape(scope));
        }
        json.push_str("]}");
    }
    json.push_str("]}");
    json
}

fn redacted_json_error(status: u16, error: PublicError, allow: Option<&str>) -> HttpResponse {
    let mut response = HttpResponse::json(status, public_error_json(error));
    response
        .headers
        .push(("cache-control".into(), "no-store".into()));
    if let Some(allow_value) = allow {
        response.headers.push(("allow".into(), allow_value.into()));
    }
    response
}

fn oauth_error_status(code: PublicErrorCode) -> u16 {
    match code {
        PublicErrorCode::InvalidRequest | PublicErrorCode::InvalidToolCall => 400,
        PublicErrorCode::Unauthorized => 401,
        PublicErrorCode::Cancelled => 499,
        PublicErrorCode::Timeout => 504,
        PublicErrorCode::BudgetExceeded => 429,
        PublicErrorCode::DependencyFailure => 503,
        PublicErrorCode::InternalFailure => 500,
    }
}

fn public_error_json(error: PublicError) -> String {
    format!(
        "{{\"error\":{{\"code\":{},\"retryable\":{}}}}}",
        json_escape(public_error_code(error.code)),
        error.retryable
    )
}

fn public_error_code(code: PublicErrorCode) -> &'static str {
    match code {
        PublicErrorCode::InvalidRequest => "invalid_request",
        PublicErrorCode::Unauthorized => "unauthorized",
        PublicErrorCode::Cancelled => "cancelled",
        PublicErrorCode::Timeout => "timeout",
        PublicErrorCode::BudgetExceeded => "budget_exceeded",
        PublicErrorCode::InvalidToolCall => "invalid_tool_call",
        PublicErrorCode::DependencyFailure => "dependency_failure",
        PublicErrorCode::InternalFailure => "internal_failure",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    use crate::{
        wire::{parse_json, JsonValue},
        AdapterError, AdapterErrorKind, CancellationToken, GitHubClaimMapper, GitHubClaims,
        GitHubOAuthConfig, GitHubOrganizationMapping, GitHubTokenRequest,
        HmacSessionTokenProtector, InMemoryGitHubSessionStore, InMemoryOAuthStateStore,
        Sha256OAuthStateProtector,
    };

    const FAKE_GITHUB_TOKEN: &str = "gho_super_secret_github_token_999";
    const FAKE_CLIENT_SECRET: &str = "ghs_super_secret_client_secret_777";
    static TEST_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let seq = TEST_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aginix-oauth-http-test-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn file(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Clone)]
    struct FakeTransport {
        exchange_count: Arc<Mutex<usize>>,
        last_verifier: Arc<Mutex<Option<String>>>,
        revoke_fail: Arc<AtomicBool>,
    }

    impl Default for FakeTransport {
        fn default() -> Self {
            Self {
                exchange_count: Arc::new(Mutex::new(0)),
                last_verifier: Arc::new(Mutex::new(None)),
                revoke_fail: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl GitHubOAuthTransport for FakeTransport {
        fn exchange_code<'a>(
            &'a self,
            request: &'a GitHubTokenRequest,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<GitHubAccessToken>> {
            *self.exchange_count.lock().expect("exchange count lock") += 1;
            *self.last_verifier.lock().expect("verifier lock") =
                Some(request.code_verifier.clone());
            Box::pin(async { GitHubAccessToken::from_verified_transport(FAKE_GITHUB_TOKEN) })
        }

        fn fetch_claims<'a>(
            &'a self,
            token: &'a GitHubAccessToken,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<GitHubClaims>> {
            assert_eq!(token.as_str(), FAKE_GITHUB_TOKEN);
            Box::pin(async {
                Ok(GitHubClaims {
                    user_id: "42".into(),
                    login: "alice".into(),
                    organizations: vec!["finance-search".into()],
                    teams: vec!["finance-search:core".into()],
                })
            })
        }

        fn revoke_token<'a>(
            &'a self,
            client_id: &'a str,
            client_secret: &'a str,
            token: &'a GitHubAccessToken,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            assert_eq!(client_id, "client-123");
            assert_eq!(client_secret, FAKE_CLIENT_SECRET);
            assert_eq!(token.as_str(), FAKE_GITHUB_TOKEN);
            let fail = self.revoke_fail.load(Ordering::Acquire);
            Box::pin(async move {
                if fail {
                    Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "simulated remote GitHub revoke outage",
                    )))
                } else {
                    Ok(())
                }
            })
        }
    }

    struct FakeSecrets;

    impl GitHubSecretProvider for FakeSecrets {
        fn resolve(&self, secret_ref: &str) -> Result<String> {
            assert_eq!(secret_ref, "env:GITHUB_CLIENT_SECRET");
            Ok(FAKE_CLIENT_SECRET.into())
        }
    }

    type TestHandler = GitHubOAuthHttpHandler<
        FakeTransport,
        FakeSecrets,
        InMemoryOAuthStateStore,
        Sha256OAuthStateProtector,
        GitHubClaimMapper,
        InMemoryGitHubSessionStore<HmacSessionTokenProtector>,
        EncryptedFileRevokeOutbox,
    >;

    struct TestFixture {
        _dir: TestDir,
        outbox_path: PathBuf,
        protector: EncryptedSecretProtector,
        state_protector: Sha256OAuthStateProtector,
        transport: FakeTransport,
        sessions: Arc<InMemoryGitHubSessionStore<HmacSessionTokenProtector>>,
        outbox: Arc<EncryptedFileRevokeOutbox>,
        handler: TestHandler,
    }

    fn build_fixture(label: &str) -> TestFixture {
        let dir = TestDir::new(label);
        let outbox_path = dir.file("revoke-outbox.log");
        let protector = EncryptedSecretProtector::new([0x42; 32]);
        let state_protector = Sha256OAuthStateProtector::new([0x11; 32]);
        let session_protector = HmacSessionTokenProtector::new([0x22; 32]);
        let transport = FakeTransport::default();

        let state_ttl = Duration::from_secs(300);
        let session_ttl = Duration::from_secs(3600);
        let config = GitHubOAuthConfig::github(
            "client-123",
            "env:GITHUB_CLIENT_SECRET",
            "https://app.example.test/auth/github/callback",
        );
        let flow = Arc::new(
            GitHubOAuthFlow::new(
                config,
                transport.clone(),
                FakeSecrets,
                InMemoryOAuthStateStore::default(),
                state_protector.clone(),
                Duration::from_secs(5),
            )
            .expect("flow")
            .with_state_ttl(state_ttl)
            .expect("state ttl"),
        );
        let mapper = Arc::new(
            GitHubClaimMapper::new(
                vec![GitHubOrganizationMapping {
                    organization: "finance-search".into(),
                    tenant_id: "tenant-fin".into(),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["public".into()],
                }],
                "v1",
            )
            .expect("mapper"),
        );
        let sessions = Arc::new(
            InMemoryGitHubSessionStore::new(session_protector, session_ttl).expect("sessions"),
        );
        let outbox = Arc::new(
            EncryptedFileRevokeOutbox::open(&outbox_path, protector.clone()).expect("outbox"),
        );
        let handler = GitHubOAuthHttpHandler::new(
            flow,
            mapper,
            Arc::clone(&sessions),
            Arc::clone(&outbox),
            state_ttl,
            session_ttl,
        )
        .expect("handler");

        TestFixture {
            _dir: dir,
            outbox_path,
            protector,
            state_protector,
            transport,
            sessions,
            outbox,
            handler,
        }
    }

    fn make_request(
        method: &str,
        path: &str,
        query: Option<&str>,
        headers: &[(&str, &str)],
    ) -> HttpRequest {
        let mut map = BTreeMap::new();
        for (name, value) in headers {
            map.insert((*name).to_owned(), (*value).to_owned());
        }
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query: query.map(str::to_owned),
            headers: map,
            body: Vec::new(),
            scheme: "https".into(),
            peer_addr: None,
            cancellation: CancellationToken::new(),
        }
    }

    fn find_header<'a>(response: &'a HttpResponse, name: &str) -> Option<&'a str> {
        response
            .headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }

    fn extract_query_param(url: &str, key: &str) -> Option<String> {
        let (_, query) = url.split_once('?')?;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return Some(v.to_owned());
                }
            }
        }
        None
    }

    fn extract_set_cookie_binding(set_cookie: &str) -> String {
        let prefix = format!("{OAUTH_BINDING_COOKIE}=");
        let rest = set_cookie
            .strip_prefix(&prefix)
            .expect("set-cookie starts with binding name");
        let (value, _) = rest.split_once(';').expect("cookie attributes");
        value.to_owned()
    }

    async fn complete_login(fixture: &TestFixture) -> String {
        let start = fixture
            .handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;
        assert_eq!(start.status, 302);
        let location = find_header(&start, "location").expect("location header");
        let state = extract_query_param(location, "state").expect("state param");
        let set_cookie = find_header(&start, "set-cookie").expect("set-cookie header");
        let binding = extract_set_cookie_binding(set_cookie);

        let query = format!("code=gh_code_abc&state={state}");
        let cookie = format!("{OAUTH_BINDING_COOKIE}={binding}");
        let callback = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&query),
                &[("cookie", &cookie)],
            ))
            .await;
        assert_eq!(callback.status, 200);
        let parsed = parse_json(&callback.body, 4).expect("callback json");
        parsed
            .as_object()
            .and_then(|obj| obj.get("session_token"))
            .and_then(JsonValue::as_string)
            .expect("session_token string")
            .to_owned()
    }

    #[tokio::test]
    async fn start_login_returns_302_with_secure_cookie_and_without_verifier() {
        let fixture = build_fixture("start");
        let response = fixture
            .handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;

        assert_eq!(response.status, 302);
        assert!(response.body.is_empty());
        assert_eq!(find_header(&response, "cache-control"), Some("no-store"));

        let location = find_header(&response, "location").expect("location");
        assert!(location.starts_with("https://github.com/login/oauth/authorize?"));
        assert!(location.contains("code_challenge_method=S256"));
        let state = extract_query_param(location, "state").expect("state");
        let challenge = extract_query_param(location, "code_challenge").expect("challenge");
        assert_eq!(state.len(), 43);
        assert!(!challenge.is_empty());

        let set_cookie = find_header(&response, "set-cookie").expect("set-cookie");
        let binding = extract_set_cookie_binding(set_cookie);
        assert_eq!(binding.len(), 43);
        assert_ne!(state, binding);
        assert_eq!(
            set_cookie,
            format!(
                "{OAUTH_BINDING_COOKIE}={binding}; HttpOnly; Secure; SameSite=Lax; Path=/auth/github/callback; Max-Age=300"
            )
        );

        // Complete callback so FakeTransport captures the persisted code_verifier and prove it
        // never appeared in the /start response and hashes to the advertised PKCE challenge.
        let query = format!("code=gh_code_1&state={state}");
        let cookie = format!("{OAUTH_BINDING_COOKIE}={binding}");
        let callback = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&query),
                &[("cookie", &cookie)],
            ))
            .await;
        assert_eq!(callback.status, 200);
        let verifier = fixture
            .transport
            .last_verifier
            .lock()
            .expect("verifier lock")
            .clone()
            .expect("verifier captured");
        assert_eq!(verifier.len(), 43);
        assert_ne!(verifier, state);
        assert_ne!(verifier, binding);
        assert!(!location.contains(&verifier));
        assert!(!set_cookie.contains(&verifier));
        assert_eq!(fixture.state_protector.pkce_challenge(&verifier), challenge);

        // Second start request generates fresh independent state and binding tokens.
        let second = fixture
            .handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;
        assert_eq!(second.status, 302);
        let state2 = extract_query_param(
            find_header(&second, "location").expect("location 2"),
            "state",
        )
        .expect("state 2");
        let binding2 =
            extract_set_cookie_binding(find_header(&second, "set-cookie").expect("cookie 2"));
        assert_ne!(state, state2);
        assert_ne!(binding, binding2);
    }

    #[tokio::test]
    async fn callback_issues_aginix_session_clears_cookie_and_hides_github_token() {
        let fixture = build_fixture("callback");
        let start = fixture
            .handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;
        let location = find_header(&start, "location").expect("location");
        let state = extract_query_param(location, "state").expect("state");
        let binding =
            extract_set_cookie_binding(find_header(&start, "set-cookie").expect("set-cookie"));

        // Negative cases BEFORE consuming the valid state:
        // 1. Missing cookie header -> 401
        let missing_cookie = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=gh_code&state={state}")),
                &[],
            ))
            .await;
        assert_eq!(missing_cookie.status, 401);
        assert_eq!(
            find_header(&missing_cookie, "cache-control"),
            Some("no-store")
        );

        // 2. Mismatched binding cookie -> 401
        let wrong_cookie = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=gh_code&state={state}")),
                &[("cookie", "aginix_oauth_binding=wrong_binding_value")],
            ))
            .await;
        assert_eq!(wrong_cookie.status, 401);

        // 3. Duplicate binding cookie -> 400
        let dup_cookie = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=gh_code&state={state}")),
                &[(
                    "cookie",
                    &format!("{OAUTH_BINDING_COOKIE}={binding}; {OAUTH_BINDING_COOKIE}={binding}"),
                )],
            ))
            .await;
        assert_eq!(dup_cookie.status, 400);

        // 4. Empty binding cookie -> 400
        let empty_cookie = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=gh_code&state={state}")),
                &[("cookie", "aginix_oauth_binding=")],
            ))
            .await;
        assert_eq!(empty_cookie.status, 400);

        // 5. Duplicate query param (raw and percent-encoded key) -> 400
        let dup_query = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=a&code=b&state={state}")),
                &[("cookie", &format!("{OAUTH_BINDING_COOKIE}={binding}"))],
            ))
            .await;
        assert_eq!(dup_query.status, 400);

        let dup_encoded_query = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=a&%63ode=b&state={state}")),
                &[("cookie", &format!("{OAUTH_BINDING_COOKIE}={binding}"))],
            ))
            .await;
        assert_eq!(dup_encoded_query.status, 400);

        // 6. Malformed percent-encoding -> 400
        for bad_query in [
            format!("code=abc%&state={state}"),
            format!("code=abc%2&state={state}"),
            format!("code=abc%ZZ&state={state}"),
            format!("code=%FF%FE&state={state}"),
            format!("code=abc%00&state={state}"),
            format!("state={state}"),
        ] {
            let resp = fixture
                .handler
                .handle_oauth(make_request(
                    "GET",
                    "/auth/github/callback",
                    Some(&bad_query),
                    &[("cookie", &format!("{OAUTH_BINDING_COOKIE}={binding}"))],
                ))
                .await;
            assert_eq!(resp.status, 400, "expected 400 for query `{bad_query}`");
        }

        // Valid callback with percent-encoded code and sibling cookies succeeds.
        let valid_cookie = format!("theme=dark; {OAUTH_BINDING_COOKIE}={binding}; locale=en");
        let valid_query = format!("code=gh%5Fcode%5F123&state={state}");
        let ok = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&valid_query),
                &[("cookie", &valid_cookie)],
            ))
            .await;
        assert_eq!(ok.status, 200);
        assert_eq!(find_header(&ok, "content-type"), Some("application/json"));
        assert_eq!(find_header(&ok, "cache-control"), Some("no-store"));
        assert_eq!(
            find_header(&ok, "set-cookie"),
            Some(
                "aginix_oauth_binding=; HttpOnly; Secure; SameSite=Lax; Path=/auth/github/callback; Max-Age=0"
            )
        );

        let body_text = String::from_utf8(ok.body.clone()).expect("utf8 json");
        assert!(!body_text.contains(FAKE_GITHUB_TOKEN));
        assert!(!body_text.contains(FAKE_CLIENT_SECRET));
        for (_, header_val) in &ok.headers {
            assert!(!header_val.contains(FAKE_GITHUB_TOKEN));
            assert!(!header_val.contains(FAKE_CLIENT_SECRET));
        }

        let parsed = parse_json(&ok.body, 4).expect("json");
        let object = parsed.as_object().expect("json object");
        let session_token = object
            .get("session_token")
            .and_then(JsonValue::as_string)
            .expect("session_token");
        assert!(!session_token.is_empty());
        assert_ne!(session_token, FAKE_GITHUB_TOKEN);
        assert_eq!(
            object.get("expires_in_secs").and_then(JsonValue::as_u64),
            Some(3600)
        );

        let identity = fixture
            .sessions
            .authenticate(session_token, SystemTime::now())
            .await
            .expect("session authenticates");
        assert_eq!(identity.tenant_id(), "tenant-fin");

        // Replay of the exact same callback must fail with 401 and must not call GitHub again.
        let replay = fixture
            .handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&valid_query),
                &[("cookie", &valid_cookie)],
            ))
            .await;
        assert_eq!(replay.status, 401);
        assert_eq!(
            *fixture
                .transport
                .exchange_count
                .lock()
                .expect("exchange count"),
            1
        );
    }

    #[tokio::test]
    async fn logout_revokes_session_and_encrypts_outbox_on_remote_failure() {
        let fixture = build_fixture("logout");

        // Missing / malformed bearer tokens fail with 401.
        for headers in [
            vec![],
            vec![("authorization", "Basic dXNlcjpwYXNz")],
            vec![("authorization", "Bearer ")],
            vec![("authorization", "Bearer token with spaces")],
        ] {
            let resp = fixture
                .handler
                .handle_oauth(make_request("POST", "/auth/github/logout", None, &headers))
                .await;
            assert_eq!(resp.status, 401);
            assert_eq!(find_header(&resp, "cache-control"), Some("no-store"));
        }

        // Case 1: Remote revoke succeeds -> disposition = remote_completed, intent acknowledged.
        let session_a = complete_login(&fixture).await;
        assert!(fixture
            .sessions
            .authenticate(&session_a, SystemTime::now())
            .await
            .is_ok());

        let auth_a = format!("Bearer {session_a}");
        let logout_a = fixture
            .handler
            .handle_oauth(make_request(
                "POST",
                "/auth/github/logout",
                None,
                &[("authorization", &auth_a)],
            ))
            .await;
        assert_eq!(logout_a.status, 200);
        assert_eq!(find_header(&logout_a, "cache-control"), Some("no-store"));
        assert_eq!(
            String::from_utf8(logout_a.body).expect("utf8"),
            "{\"status\":\"revoked\",\"disposition\":\"remote_completed\"}"
        );
        assert_eq!(
            fixture
                .sessions
                .authenticate(&session_a, SystemTime::now())
                .await,
            Err(AginixError::Unauthorized)
        );
        let second_logout_a = fixture
            .handler
            .handle_oauth(make_request(
                "POST",
                "/auth/github/logout",
                None,
                &[("authorization", &auth_a)],
            ))
            .await;
        assert_eq!(second_logout_a.status, 401);
        let persisted_a = fs::read_to_string(&fixture.outbox_path).expect("read outbox");
        assert!(!persisted_a.contains(FAKE_GITHUB_TOKEN));
        let lines_a: Vec<&str> = persisted_a.lines().collect();
        assert_eq!(lines_a.len(), 2);
        let fields_a: Vec<&str> = lines_a[0].split('|').collect();
        assert_eq!(fields_a.len(), 4);
        assert_eq!(fields_a[0], "v1");
        assert_eq!(lines_a[1], format!("ack|{}", fields_a[1]));
        assert!(fixture
            .outbox
            .load_pending()
            .expect("pending after remote revoke")
            .is_empty());

        // Case 2: Remote revoke fails -> session still revoked immediately, token encrypted to outbox.
        fixture.transport.revoke_fail.store(true, Ordering::Release);
        let session_b = complete_login(&fixture).await;
        let auth_b = format!("Bearer {session_b}");
        let logout_b = fixture
            .handler
            .handle_oauth(make_request(
                "POST",
                "/auth/github/logout",
                None,
                &[("authorization", &auth_b)],
            ))
            .await;
        assert_eq!(logout_b.status, 200);
        assert_eq!(find_header(&logout_b, "cache-control"), Some("no-store"));
        let logout_b_body = String::from_utf8(logout_b.body).expect("utf8");
        assert_eq!(
            logout_b_body,
            "{\"status\":\"revoked\",\"disposition\":\"queued_for_retry\"}"
        );
        assert!(!logout_b_body.contains(FAKE_GITHUB_TOKEN));

        // Session is immediately unusable after logout even though remote revoke failed.
        assert_eq!(
            fixture
                .sessions
                .authenticate(&session_b, SystemTime::now())
                .await,
            Err(AginixError::Unauthorized)
        );

        // Outbox remains healthy and ready after durable encrypted write.
        assert!(fixture.outbox.readiness().await);

        // Outbox file must contain zero plaintext GitHub token and must decrypt with exact AAD.
        let persisted = fs::read_to_string(&fixture.outbox_path).expect("read outbox");
        assert!(!persisted.contains(FAKE_GITHUB_TOKEN));
        let lines: Vec<&str> = persisted.lines().collect();
        assert_eq!(lines.len(), 3);
        let fields: Vec<&str> = lines[2].split('|').collect();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0], "v1");
        let record_id = fields[1];
        assert_eq!(record_id.len(), 32);
        assert!(record_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let created_at: u64 = fields[2].parse().expect("valid unix seconds");
        assert!(created_at > 0);
        let ciphertext = fields[3];
        let pending = fixture.outbox.load_pending().expect("pending after retry");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].record_id, record_id);
        assert_eq!(pending[0].token.as_str(), FAKE_GITHUB_TOKEN);

        let exact_aad = format!("github-revoke-outbox-v1|{record_id}|{created_at}");
        let decrypted = fixture
            .protector
            .open_with_aad(ciphertext, exact_aad.as_bytes())
            .expect("decrypt with exact AAD");
        assert_eq!(
            String::from_utf8(decrypted).expect("utf8 token"),
            FAKE_GITHUB_TOKEN
        );

        // Tampered AAD must fail authentication.
        let wrong_aad = format!("github-revoke-outbox-v1|{record_id}|{}", created_at + 1);
        assert!(fixture
            .protector
            .open_with_aad(ciphertext, wrong_aad.as_bytes())
            .is_err());
    }

    #[tokio::test]
    async fn rejects_wrong_http_methods_and_unknown_oauth_paths() {
        let fixture = build_fixture("routing");
        let trait_handler: Box<dyn OAuthRouteHandler> = Box::new(fixture.handler);
        assert!(trait_handler.readiness().await);

        for (method, path, expected_allow) in [
            ("POST", "/auth/github/start", "GET"),
            ("DELETE", "/auth/github/start", "GET"),
            ("POST", "/auth/github/callback", "GET"),
            ("GET", "/auth/github/logout", "POST"),
            ("PUT", "/auth/github/logout", "POST"),
        ] {
            let resp = trait_handler
                .handle_oauth(make_request(method, path, None, &[]))
                .await;
            assert_eq!(resp.status, 405, "{method} {path} must return 405");
            assert_eq!(find_header(&resp, "cache-control"), Some("no-store"));
            assert_eq!(find_header(&resp, "allow"), Some(expected_allow));
            assert_eq!(
                String::from_utf8(resp.body).expect("utf8"),
                "{\"error\":{\"code\":\"invalid_request\",\"retryable\":false}}"
            );
        }

        for (method, path) in [
            ("GET", "/auth/github/unknown"),
            ("POST", "/auth/github/refresh"),
            ("GET", "/other"),
        ] {
            let resp = trait_handler
                .handle_oauth(make_request(method, path, None, &[]))
                .await;
            assert_eq!(resp.status, 404, "{method} {path} must return 404");
            assert_eq!(find_header(&resp, "cache-control"), Some("no-store"));
            assert_eq!(
                String::from_utf8(resp.body).expect("utf8"),
                "{\"error\":{\"code\":\"invalid_request\",\"retryable\":false}}"
            );
        }

        // Constructor rejects zero TTLs.
        let fixture2 = build_fixture("zero-ttl");
        let flow = Arc::clone(&fixture2.handler.flow);
        let mapper = Arc::clone(&fixture2.handler.mapper);
        let sessions = Arc::clone(&fixture2.handler.sessions);
        let outbox = Arc::clone(&fixture2.handler.outbox);
        assert!(GitHubOAuthHttpHandler::new(
            Arc::clone(&flow),
            Arc::clone(&mapper),
            Arc::clone(&sessions),
            Arc::clone(&outbox),
            Duration::ZERO,
            Duration::from_secs(60),
        )
        .is_err());
        assert!(GitHubOAuthHttpHandler::new(
            flow,
            mapper,
            sessions,
            outbox,
            Duration::from_secs(60),
            Duration::ZERO,
        )
        .is_err());
    }

    #[tokio::test]
    async fn encrypted_outbox_enforces_exclusive_lock_and_debug_redaction() {
        let dir = TestDir::new("lock");
        let path = dir.file("outbox.enc");
        let lock_path = sidecar_lock_path(&path);
        let protector = EncryptedSecretProtector::new([0x5a; 32]);

        // Invalid paths fail closed.
        assert!(EncryptedFileRevokeOutbox::open("", protector.clone()).is_err());
        assert!(EncryptedFileRevokeOutbox::open("   ", protector.clone()).is_err());
        assert!(EncryptedFileRevokeOutbox::open("bad\npath", protector.clone()).is_err());
        assert!(EncryptedFileRevokeOutbox::open("bad\0path", protector.clone()).is_err());
        assert!(EncryptedFileRevokeOutbox::open(
            dir.path.join("missing-parent").join("outbox.enc"),
            protector.clone()
        )
        .is_err());

        // First writer acquires exclusive lock; second writer is rejected.
        let outbox = EncryptedFileRevokeOutbox::open(&path, protector.clone()).expect("open 1");
        assert!(outbox.readiness().await);
        assert!(lock_path.exists());
        assert!(EncryptedFileRevokeOutbox::open(&path, protector.clone()).is_err());

        // Debug formatting redacts secrets and internal protector.
        let outbox_debug = format!("{outbox:?}");
        assert!(outbox_debug.contains("EncryptedFileRevokeOutbox"));
        assert!(outbox_debug.contains("<redacted>"));

        let fixture = build_fixture("debug");
        let handler_debug = format!("{:?}", fixture.handler);
        assert!(handler_debug.contains("GitHubOAuthHttpHandler"));
        assert!(handler_debug.contains("<redacted>"));
        assert!(!handler_debug.contains(FAKE_CLIENT_SECRET));
        assert!(!handler_debug.contains(FAKE_GITHUB_TOKEN));
        drop(fixture);

        // Dropping releases the sidecar lock so another writer can open cleanly.
        drop(outbox);
        assert!(!lock_path.exists());
        let reopened = EncryptedFileRevokeOutbox::open(&path, protector.clone()).expect("reopen");
        assert!(reopened.readiness().await);
        drop(reopened);

        // Simulated orphaned lock file blocks open until explicit operator recovery.
        fs::write(&lock_path, b"orphaned-lock").expect("write orphan lock");
        assert!(EncryptedFileRevokeOutbox::open(&path, protector.clone()).is_err());
        EncryptedFileRevokeOutbox::recover_after_owner_stop(&path).expect("recover lock");
        assert!(!lock_path.exists());
        let recovered = EncryptedFileRevokeOutbox::open(&path, protector).expect("open recovered");
        assert!(recovered.readiness().await);
    }

    #[tokio::test]
    async fn encrypted_outbox_load_pending_roundtrips_and_rejects_tampered_aad() {
        let dir = TestDir::new("outbox-load");
        let path = dir.file("revoke-outbox.log");
        let protector = EncryptedSecretProtector::new([0x5a; 32]);
        let outbox = EncryptedFileRevokeOutbox::open(&path, protector.clone()).expect("open");

        let token = GitHubAccessToken::from_verified_transport(FAKE_GITHUB_TOKEN).expect("token");
        let record_id = outbox.enqueue(&token).await.expect("enqueue");

        let pending = outbox.load_pending().expect("load pending records");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].record_id, record_id);
        assert_eq!(pending[0].token.as_str(), FAKE_GITHUB_TOKEN);
        let record_debug = format!("{:?}", pending[0]);
        assert!(!record_debug.contains(FAKE_GITHUB_TOKEN));
        assert!(record_debug.contains("<redacted>"));

        // Tampering with the authenticated created_at field must fail AAD verification.
        let original = fs::read_to_string(&path).expect("read outbox");
        let mut parts = original.trim_end().splitn(4, '|');
        let version = parts.next().unwrap();
        let record_id = parts.next().unwrap();
        let created_at: u64 = parts.next().unwrap().parse().unwrap();
        let ciphertext = parts.next().unwrap();
        let tampered = format!("{version}|{record_id}|{}|{ciphertext}\n", created_at + 1);
        fs::write(&path, tampered).expect("write tampered outbox");
        assert!(outbox.load_pending().is_err());
    }

    #[tokio::test]
    async fn encrypted_outbox_acknowledge_filters_pending_and_rejects_malformed_record_ids() {
        let dir = TestDir::new("outbox-ack");
        let path = dir.file("revoke-outbox.log");
        let protector = EncryptedSecretProtector::new([0x5a; 32]);
        let outbox = EncryptedFileRevokeOutbox::open(&path, protector).expect("open");

        let token_a =
            GitHubAccessToken::from_verified_transport("gho_ack_token_a_1234567890").expect("a");
        let token_b =
            GitHubAccessToken::from_verified_transport("gho_ack_token_b_1234567890").expect("b");
        let id_a = outbox.enqueue(&token_a).await.expect("enqueue a");
        let id_b = outbox.enqueue(&token_b).await.expect("enqueue b");

        // Malformed record IDs must fail closed before appending to the journal.
        let oversized = "a".repeat(129);
        for invalid_id in [
            "",
            "abc\ndef",
            "abc\rdef",
            "abc|def",
            "not-hex-id",
            "AbCdEf",
            "0123456789ABCDEF0123456789ABCDEF",
            oversized.as_str(),
        ] {
            assert!(
                outbox.acknowledge(invalid_id).await.is_err(),
                "acknowledge must reject invalid record id: {invalid_id:?}"
            );
        }

        // Unknown valid hex ID is accepted and ignored cleanly by load_pending().
        outbox
            .acknowledge("0123456789abcdef0123456789abcdef")
            .await
            .expect("unknown valid hex ack");
        let pending = outbox.load_pending().expect("pending after unknown ack");
        assert_eq!(pending.len(), 2);

        // Acknowledging id_a removes only id_a from pending records.
        outbox.acknowledge(&id_a).await.expect("ack a");
        let pending = outbox.load_pending().expect("pending after ack a");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].record_id, id_b);
        assert_eq!(pending[0].token.as_str(), token_b.as_str());

        // Acknowledging id_b leaves pending empty.
        outbox.acknowledge(&id_b).await.expect("ack b");
        assert!(outbox
            .load_pending()
            .expect("pending after ack b")
            .is_empty());

        // Corrupted ack line in the journal must fail load_pending().
        let clean_journal = fs::read_to_string(&path).expect("read journal");
        let mut uppercase_ack = clean_journal.clone();
        uppercase_ack.push_str("ack|0123456789ABCDEF0123456789ABCDEF\n");
        fs::write(&path, uppercase_ack).expect("write uppercase ack journal");
        assert!(outbox.load_pending().is_err());

        let mut corrupted = clean_journal;
        corrupted.push_str("ack|invalid-non-hex\n");
        fs::write(&path, corrupted).expect("write corrupted journal");
        assert!(outbox.load_pending().is_err());
    }

    #[tokio::test]
    async fn encrypted_outbox_load_pending_bounds_only_unacked_records() {
        let dir = TestDir::new("outbox-pending-bound");
        let path = dir.file("revoke-outbox.log");
        let protector = EncryptedSecretProtector::new([0x5a; 32]);
        let outbox = EncryptedFileRevokeOutbox::open(&path, protector.clone()).expect("open");

        // Write more than MAX_OUTBOX_LOAD_RECORDS total lines (5_005 v1 + 5_005 ack = 10_010 lines)
        // plus one out-of-order ack and two unacknowledged pending records.
        let mut journal = String::with_capacity(1024 * 1024);
        let created_at = 1_700_000_000u64;
        for index in 0u64..5_005 {
            let record_id = format!("{index:032x}");
            let aad = outbox_record_aad(&record_id, created_at);
            let ciphertext = protector
                .seal_with_aad(FAKE_GITHUB_TOKEN.as_bytes(), aad.as_bytes())
                .expect("seal acked record");
            journal.push_str(&format!(
                "{OUTBOX_RECORD_VERSION}|{record_id}|{created_at}|{ciphertext}\n"
            ));
            journal.push_str(&format!("{OUTBOX_ACK_PREFIX}|{record_id}\n"));
        }

        // Out-of-order ack before v1 must also not count as pending.
        let out_of_order_id = format!("{:032x}", 99_999u64);
        let ooo_aad = outbox_record_aad(&out_of_order_id, created_at);
        let ooo_ct = protector
            .seal_with_aad(FAKE_GITHUB_TOKEN.as_bytes(), ooo_aad.as_bytes())
            .expect("seal ooo record");
        journal.push_str(&format!("{OUTBOX_ACK_PREFIX}|{out_of_order_id}\n"));
        journal.push_str(&format!(
            "{OUTBOX_RECORD_VERSION}|{out_of_order_id}|{created_at}|{ooo_ct}\n"
        ));

        let pending_id_1 = format!("{:032x}", 100_001u64);
        let pending_id_2 = format!("{:032x}", 100_002u64);
        for pending_id in [&pending_id_1, &pending_id_2] {
            let aad = outbox_record_aad(pending_id, created_at);
            let ciphertext = protector
                .seal_with_aad(FAKE_GITHUB_TOKEN.as_bytes(), aad.as_bytes())
                .expect("seal pending record");
            journal.push_str(&format!(
                "{OUTBOX_RECORD_VERSION}|{pending_id}|{created_at}|{ciphertext}\n"
            ));
        }
        fs::write(&path, &journal).expect("write historical acked journal");

        let pending = outbox
            .load_pending()
            .expect("historical acked pairs must not trigger BudgetExceeded");
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].record_id, pending_id_1);
        assert_eq!(pending[1].record_id, pending_id_2);

        // Exceeding MAX_OUTBOX_LOAD_RECORDS of unacknowledged records must return BudgetExceeded.
        let mut overflowing = String::with_capacity(2 * 1024 * 1024);
        for index in 0..=MAX_OUTBOX_LOAD_RECORDS {
            let record_id = format!("{index:032x}");
            let aad = outbox_record_aad(&record_id, created_at);
            let ciphertext = protector
                .seal_with_aad(FAKE_GITHUB_TOKEN.as_bytes(), aad.as_bytes())
                .expect("seal overflowing record");
            overflowing.push_str(&format!(
                "{OUTBOX_RECORD_VERSION}|{record_id}|{created_at}|{ciphertext}\n"
            ));
        }
        fs::write(&path, &overflowing).expect("write overflowing journal");
        assert!(matches!(
            outbox.load_pending(),
            Err(AginixError::BudgetExceeded)
        ));
    }

    #[tokio::test]
    async fn oauth_handler_records_durable_audit_events_and_fails_closed_on_audit_error() {
        let _key_guard = crate::observability::test_redaction_key_lock().read().await;
        use crate::{AuditError, BufferedAuditSink};

        let fixture = build_fixture("audit");
        let audit_sink = Arc::new(BufferedAuditSink::new(16).expect("audit buffer"));
        let handler = fixture
            .handler
            .with_audit_sink(Arc::clone(&audit_sink) as Arc<dyn AuditSink>);

        let start = handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;
        assert_eq!(start.status, 302);
        let location = find_header(&start, "location")
            .expect("location")
            .to_owned();
        let state = extract_query_param(&location, "state").expect("state");
        let cookie_pair = find_header(&start, "set-cookie")
            .expect("set-cookie")
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let cb_query = format!("code=gh-code-audit&state={state}");
        let cb = handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&cb_query),
                &[("cookie", &cookie_pair)],
            ))
            .await;
        assert_eq!(cb.status, 200);

        let events = audit_sink.drain(16);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind(), AuditEventKind::Authorization);
        assert_eq!(events[0].outcome(), AuditOutcome::Allowed);
        assert_eq!(events[0].policy_version(), Some("v1"));
        let issued_tenant_fp = events[0]
            .tenant_fingerprint()
            .expect("callback audit must include redacted tenant fingerprint")
            .to_owned();
        let issued_subject_fp = events[0]
            .subject_fingerprint()
            .expect("callback audit must include redacted subject fingerprint")
            .to_owned();
        assert!(issued_tenant_fp.starts_with("h:"));
        assert!(!issued_tenant_fp.contains("tenant-fin"));
        assert!(issued_subject_fp.starts_with("h:"));
        assert!(!issued_subject_fp.contains("42"));

        // Logout audit for a valid session must preserve the same redacted fingerprints.
        let parsed = parse_json(&cb.body, 4).expect("callback json");
        let session_token = parsed
            .as_object()
            .and_then(|obj| obj.get("session_token"))
            .and_then(JsonValue::as_string)
            .expect("session_token string")
            .to_owned();
        let auth_header = format!("Bearer {session_token}");
        let logout = handler
            .handle_oauth(make_request(
                "POST",
                "/auth/github/logout",
                None,
                &[("authorization", &auth_header)],
            ))
            .await;
        assert_eq!(logout.status, 200);
        let logout_events = audit_sink.drain(16);
        assert_eq!(logout_events.len(), 1);
        assert_eq!(logout_events[0].kind(), AuditEventKind::Release);
        assert_eq!(logout_events[0].outcome(), AuditOutcome::Allowed);
        assert_eq!(
            logout_events[0].tenant_fingerprint(),
            Some(issued_tenant_fp.as_str())
        );
        assert_eq!(
            logout_events[0].subject_fingerprint(),
            Some(issued_subject_fp.as_str())
        );
        assert_eq!(logout_events[0].policy_version(), Some("v1"));

        // Denied callback and denied logout for an unknown session keep identity fields empty.
        let bad_cb = handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some("code=bad&state=unknown"),
                &[("cookie", &cookie_pair)],
            ))
            .await;
        assert_eq!(bad_cb.status, 401);
        let bad_logout = handler
            .handle_oauth(make_request(
                "POST",
                "/auth/github/logout",
                None,
                &[("authorization", &auth_header)],
            ))
            .await;
        assert_eq!(bad_logout.status, 401);
        let denial_events = audit_sink.drain(16);
        assert_eq!(denial_events.len(), 2);
        for denied in &denial_events {
            assert_eq!(denied.kind(), AuditEventKind::Denial);
            assert_eq!(denied.outcome(), AuditOutcome::Denied);
            assert_eq!(denied.tenant_fingerprint(), None);
            assert_eq!(denied.subject_fingerprint(), None);
            assert_eq!(denied.policy_version(), None);
        }

        // Failing audit sink must fail closed on callback and not issue a usable session.
        #[derive(Debug)]
        struct FailingAudit;
        impl AuditSink for FailingAudit {
            fn record(&self, _event: AuditEvent) -> std::result::Result<(), AuditError> {
                Err(AuditError::Unavailable)
            }
            fn readiness(&self) -> bool {
                false
            }
        }

        let fixture2 = build_fixture("audit-fail");
        fixture2
            .transport
            .revoke_fail
            .store(true, Ordering::Release);
        let failing_handler = fixture2.handler.with_audit_sink(Arc::new(FailingAudit));
        assert!(!failing_handler.readiness().await);
        let start2 = failing_handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;
        let state2 =
            extract_query_param(find_header(&start2, "location").unwrap(), "state").unwrap();
        let cookie2 = find_header(&start2, "set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let cb2 = failing_handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=gh-code-fail&state={state2}")),
                &[("cookie", &cookie2)],
            ))
            .await;
        assert_eq!(cb2.status, 500);
        let pending = fixture2.outbox.load_pending().expect("load pending outbox");
        assert_eq!(
            pending.len(),
            1,
            "remote GitHub token must be revoked or queued to outbox when callback audit write fails"
        );
    }

    #[tokio::test]
    async fn oauth_handler_accepts_async_audit_sink_for_record_and_readiness() {
        use crate::{AsyncAuditSink, AuditDurability, AuditError};

        #[derive(Debug)]
        struct MockAsyncAudit {
            ready: AtomicBool,
            fail: AtomicBool,
            events: Mutex<Vec<AuditEvent>>,
        }

        impl AsyncAuditSink for MockAsyncAudit {
            fn record(
                &self,
                event: AuditEvent,
            ) -> BoxFuture<'_, std::result::Result<(), AuditError>> {
                let fail = self.fail.load(Ordering::Acquire);
                Box::pin(async move {
                    if fail {
                        return Err(AuditError::Unavailable);
                    }
                    self.events.lock().unwrap().push(event);
                    Ok(())
                })
            }

            fn durability(&self) -> AuditDurability {
                AuditDurability::Durable
            }

            fn readiness(&self) -> BoxFuture<'_, bool> {
                let ready = self.ready.load(Ordering::Acquire);
                Box::pin(async move { ready })
            }
        }

        let sink = Arc::new(MockAsyncAudit {
            ready: AtomicBool::new(true),
            fail: AtomicBool::new(false),
            events: Mutex::new(Vec::new()),
        });
        let fixture = build_fixture("async-audit");
        let handler = fixture
            .handler
            .with_async_audit_sink(Arc::clone(&sink) as Arc<dyn AsyncAuditSink>);

        assert!(handler.readiness().await);
        sink.ready.store(false, Ordering::Release);
        assert!(!handler.readiness().await);
        sink.ready.store(true, Ordering::Release);

        let start = handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;
        let state = extract_query_param(find_header(&start, "location").unwrap(), "state").unwrap();
        let cookie = find_header(&start, "set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let cb = handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=gh-code-async&state={state}")),
                &[("cookie", &cookie)],
            ))
            .await;
        assert_eq!(cb.status, 200);
        assert_eq!(sink.events.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn multi_tenant_selection_and_live_tenant_switch_rotate_session_and_reject_unauthorized()
    {
        #[derive(Clone)]
        struct MultiOrgTransport {
            orgs: Arc<Mutex<Vec<String>>>,
        }
        impl GitHubOAuthTransport for MultiOrgTransport {
            fn exchange_code<'a>(
                &'a self,
                _request: &'a crate::GitHubTokenRequest,
                _timeout: Duration,
            ) -> BoxFuture<'a, Result<GitHubAccessToken>> {
                Box::pin(async {
                    GitHubAccessToken::from_verified_transport("gho_multi_tenant_token")
                })
            }
            fn fetch_claims<'a>(
                &'a self,
                _token: &'a GitHubAccessToken,
                _timeout: Duration,
            ) -> BoxFuture<'a, Result<crate::GitHubClaims>> {
                let organizations = self.orgs.lock().unwrap().clone();
                Box::pin(async move {
                    Ok(crate::GitHubClaims {
                        user_id: "99".into(),
                        login: "multi-user".into(),
                        organizations,
                        teams: Vec::new(),
                    })
                })
            }
            fn revoke_token<'a>(
                &'a self,
                _client_id: &'a str,
                _client_secret: &'a str,
                _token: &'a GitHubAccessToken,
                _timeout: Duration,
            ) -> BoxFuture<'a, Result<()>> {
                Box::pin(async { Ok(()) })
            }
        }

        let orgs = Arc::new(Mutex::new(vec![
            "org-a-base".into(),
            "org-a-admin".into(),
            "org-b".into(),
        ]));
        let dir = TestDir::new("multi-tenant-flow");
        let config = crate::GitHubOAuthConfig::github(
            "client-id",
            "env:GITHUB_CLIENT_SECRET",
            "https://search.example.com/auth/github/callback",
        );
        let flow = Arc::new(
            GitHubOAuthFlow::new(
                config,
                MultiOrgTransport {
                    orgs: Arc::clone(&orgs),
                },
                FakeSecrets,
                crate::InMemoryOAuthStateStore::default(),
                crate::Sha256OAuthStateProtector::new([0x11; 32]),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let mapper = Arc::new(
            crate::GitHubClaimMapper::new(
                vec![
                    crate::GitHubOrganizationMapping {
                        organization: "org-a-base".into(),
                        tenant_id: "tenant-a".into(),
                        permissions: vec!["search:read".into()],
                        data_scopes: vec!["docs".into()],
                    },
                    crate::GitHubOrganizationMapping {
                        organization: "org-a-admin".into(),
                        tenant_id: "tenant-a".into(),
                        permissions: vec!["documents:write".into()],
                        data_scopes: vec!["wiki".into()],
                    },
                    crate::GitHubOrganizationMapping {
                        organization: "org-b".into(),
                        tenant_id: "tenant-b".into(),
                        permissions: vec!["ops:read".into()],
                        data_scopes: vec!["runbooks".into()],
                    },
                ],
                "policy-v1",
            )
            .unwrap(),
        );
        let sessions = Arc::new(
            crate::InMemoryGitHubSessionStore::new(
                crate::HmacSessionTokenProtector::new([0x22; 32]),
                Duration::from_secs(3600),
            )
            .unwrap(),
        );
        let outbox = Arc::new(
            EncryptedFileRevokeOutbox::open(
                dir.path.join("outbox.log"),
                EncryptedSecretProtector::new([0x33; 32]),
            )
            .unwrap(),
        );
        let handler = GitHubOAuthHttpHandler::new(
            flow,
            mapper,
            Arc::clone(&sessions),
            outbox,
            Duration::from_secs(300),
            Duration::from_secs(3600),
        )
        .unwrap();

        // 1. Callback returns tenant_selection_required with merged tenant-a + separate tenant-b.
        let start = handler
            .handle_oauth(make_request("GET", "/auth/github/start", None, &[]))
            .await;
        let state = extract_query_param(find_header(&start, "location").unwrap(), "state").unwrap();
        let cookie = find_header(&start, "set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let cb = handler
            .handle_oauth(make_request(
                "GET",
                "/auth/github/callback",
                Some(&format!("code=gh-multi&state={state}")),
                &[("cookie", &cookie)],
            ))
            .await;
        assert_eq!(cb.status, 200);
        let cb_body = String::from_utf8(cb.body).unwrap();
        assert!(cb_body.contains("\"status\":\"tenant_selection_required\""));
        assert!(cb_body.contains("\"tenant_id\":\"tenant-a\""));
        assert!(cb_body.contains("\"documents:write\""));
        assert!(cb_body.contains("\"tenant_id\":\"tenant-b\""));
        let JsonValue::Object(cb_obj) = parse_json(cb_body.as_bytes(), 8).unwrap() else {
            panic!("expected JSON object");
        };
        let JsonValue::String(sel_token) = cb_obj.get("selection_token").unwrap() else {
            panic!("missing selection_token");
        };

        // 1b. Read-only POST /auth/github/tenant-selection peeks candidates without consuming token.
        let mut peek_req = make_request("POST", "/auth/github/tenant-selection", None, &[]);
        peek_req.body = format!("{{\"selection_token\":{}}}", json_escape(sel_token)).into_bytes();
        let peek_resp = handler.handle_oauth(peek_req).await;
        assert_eq!(peek_resp.status, 200);
        let peek_body = String::from_utf8(peek_resp.body).unwrap();
        assert!(peek_body.contains("\"tenant-a\"") && peek_body.contains("\"tenant-b\""));
        assert!(!peek_body.contains(sel_token));

        // 2. Selecting tenant-a issues a single-tenant session; replaying selection_token fails 401.
        let select_body = format!(
            "{{\"selection_token\":{},\"tenant_id\":\"tenant-a\"}}",
            json_escape(sel_token)
        )
        .into_bytes();
        let mut select_req = make_request("POST", "/auth/github/select-tenant", None, &[]);
        select_req.body = select_body.clone();
        let selected = handler.handle_oauth(select_req).await;
        assert_eq!(selected.status, 200);
        let sel_body = String::from_utf8(selected.body).unwrap();
        let JsonValue::Object(sel_obj) = parse_json(sel_body.as_bytes(), 4).unwrap() else {
            panic!("expected JSON object");
        };
        let JsonValue::String(sess_a) = sel_obj.get("session_token").unwrap() else {
            panic!("missing session_token");
        };
        let mut replay_req = make_request("POST", "/auth/github/select-tenant", None, &[]);
        replay_req.body = select_body;
        let replay = handler.handle_oauth(replay_req).await;
        assert_eq!(replay.status, 401);

        // 3. Session A has merged tenant-a permissions/scopes + available_tenants=[tenant-a, tenant-b].
        let id_a = sessions
            .authenticate(sess_a, SystemTime::now())
            .await
            .unwrap();
        assert_eq!(id_a.tenant_id(), "tenant-a");
        assert_eq!(id_a.permissions(), &["search:read", "documents:write"]);
        assert_eq!(id_a.data_scopes(), &["docs", "wiki"]);
        assert_eq!(id_a.available_tenants(), &["tenant-a", "tenant-b"]);

        // 4. Switching to unauthorized tenant-c fails closed (401) without invalidating sess_a.
        let mut bad_switch = make_request(
            "POST",
            "/auth/github/switch-tenant",
            None,
            &[("authorization", &format!("Bearer {sess_a}"))],
        );
        bad_switch.body = br#"{"tenant_id":"tenant-c"}"#.to_vec();
        let bad_resp = handler.handle_oauth(bad_switch).await;
        assert_eq!(bad_resp.status, 401);
        assert!(sessions
            .authenticate(sess_a, SystemTime::now())
            .await
            .is_ok());

        // 5. Switching to authorized tenant-b rotates session token and invalidates sess_a.
        let mut ok_switch = make_request(
            "POST",
            "/auth/github/switch-tenant",
            None,
            &[("authorization", &format!("Bearer {sess_a}"))],
        );
        ok_switch.body = br#"{"tenant_id":"tenant-b"}"#.to_vec();
        let switched = handler.handle_oauth(ok_switch).await;
        assert_eq!(switched.status, 200);
        let sw_body = String::from_utf8(switched.body).unwrap();
        let JsonValue::Object(sw_obj) = parse_json(sw_body.as_bytes(), 4).unwrap() else {
            panic!("expected JSON object");
        };
        let JsonValue::String(sess_b) = sw_obj.get("session_token").unwrap() else {
            panic!("missing rotated session_token");
        };
        assert_ne!(sess_a, sess_b);
        assert!(sessions
            .authenticate(sess_a, SystemTime::now())
            .await
            .is_err());
        let id_b = sessions
            .authenticate(sess_b, SystemTime::now())
            .await
            .unwrap();
        assert_eq!(id_b.tenant_id(), "tenant-b");
        assert_eq!(id_b.permissions(), &["ops:read"]);

        // 6. If org-a membership is revoked on GitHub, switching back to tenant-a fails closed (401).
        *orgs.lock().unwrap() = vec!["org-b".into()];
        let mut revoked_switch = make_request(
            "POST",
            "/auth/github/switch-tenant",
            None,
            &[("authorization", &format!("Bearer {sess_b}"))],
        );
        revoked_switch.body = br#"{"tenant_id":"tenant-a"}"#.to_vec();
        let revoked_resp = handler.handle_oauth(revoked_switch).await;
        assert_eq!(revoked_resp.status, 401);

        // 7. Fail-closed audit error during switch-tenant preserves the caller's original session.
        *orgs.lock().unwrap() = vec!["org-a-base".into(), "org-b".into()];
        #[derive(Debug)]
        struct AlwaysFailAudit;
        impl AuditSink for AlwaysFailAudit {
            fn record(
                &self,
                _event: AuditEvent,
            ) -> std::result::Result<(), crate::observability::AuditError> {
                Err(crate::observability::AuditError::Unavailable)
            }
        }
        let failing_handler = handler.with_audit_sink(Arc::new(AlwaysFailAudit));
        let mut fail_switch = make_request(
            "POST",
            "/auth/github/switch-tenant",
            None,
            &[("authorization", &format!("Bearer {sess_b}"))],
        );
        fail_switch.body = br#"{"tenant_id":"tenant-a"}"#.to_vec();
        let fail_resp = failing_handler.handle_oauth(fail_switch).await;
        assert_eq!(fail_resp.status, 500);
        assert!(
            sessions
                .authenticate(sess_b, SystemTime::now())
                .await
                .is_ok(),
            "original session must survive an audited switch rollback"
        );
    }
}
