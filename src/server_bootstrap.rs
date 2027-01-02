//! Production server composition root, preflight checks, and CLI argument parsing.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::{
    configure_redaction_key, derive_redaction_key, open_provider_secret, AdapterPolicy,
    AginixError, ApiKeyRevocationStore, AsyncAgentRuntime, AsyncAuditSink, AsyncReranker,
    AxumServer, BoxFuture, CompositeIdentityProvider, CompositeServerRouter, ControlPlaneClient,
    ControlPlaneSyncTrigger, DefaultQueryPlanner, DefaultReranker, DeliveryEndpoint,
    DistributedQuota, DocumentProxyClient, DynChatProvider, DynamicGitHubClaimMapper,
    DynamicModelProviderRecord, DynamicOidcProviderRecord, DynamicPolicyStore,
    EffectiveModelProviderProjection, EncryptedFileRevokeOutbox, EncryptedSecretProtector,
    EnvFileSecretProvider, FallbackReranker, FileAuditSink, GitHubAccessToken, GitHubOAuthFlow,
    GitHubOAuthHttpHandler, GitHubRevokeOutbox, GitHubRevokeWorker, GitHubRevokeWorkerHandle,
    GitHubSessionIdentityProvider, GlobalHardCeilings, HmacSessionTokenProtector, HttpServerConfig,
    LayeredSecretProvider, ModelEndpointPolicy, ModelProviderCatalog, ObservabilityExporter,
    ObservabilityExporterConfig, OidcAuthFlow, OidcHttpHandler, OidcProviderConfig,
    OpenAiChatSynthesizer, OpenAiSecretWireTransport, OpenAiWireTransport, OperationalMetrics,
    OperationalMetricsAssembly, ProductionRetriever, PublicAuthProviders,
    RedisApiKeyRevocationStore, RedisCommandClient, RedisCommandClientAdapter,
    RedisGitHubRevokeOutbox, RedisGitHubSessionStore, RedisOAuthStateStore, RedisOidcStateStore,
    RedisQuotaBackend, RegisteredChatProvider, ReqwestDocumentProxyClient,
    ReqwestGitHubOAuthTransport, ReqwestHttpAuditSink, ReqwestOidcTransport,
    ReqwestOpenAiHttpSender, ReqwestRerankerClient, ReqwestSearchBackend, Result,
    RetrievalCapabilities, RoutingChatSynthesizer, ServerConfig, Sha256OAuthStateProtector,
    SpanSink, SwitchableSpanSink, SyncAuditSinkAdapter, SynthesisConfig, TenantApiKeyAuthenticator,
    TokenBudgetEnforcer, TokenUsageFlusher, TokenUsageFlusherConfig, TrustedProxyPolicy,
};

const MAX_CLI_PATH_BYTES: usize = 4096;

type SharedRedisClient = Arc<RedisCommandClientAdapter<EnvFileSecretProvider>>;

enum ProductionRevokeOutbox {
    File(EncryptedFileRevokeOutbox),
    Redis(Arc<RedisGitHubRevokeOutbox<SharedRedisClient>>),
}

impl GitHubRevokeOutbox for ProductionRevokeOutbox {
    fn enqueue<'a>(&'a self, token: &'a GitHubAccessToken) -> BoxFuture<'a, Result<String>> {
        match self {
            Self::File(outbox) => outbox.enqueue(token),
            Self::Redis(outbox) => outbox.enqueue(token),
        }
    }

    fn acknowledge<'a>(&'a self, record_id: &'a str) -> BoxFuture<'a, Result<()>> {
        match self {
            Self::File(outbox) => outbox.acknowledge(record_id),
            Self::Redis(outbox) => outbox.acknowledge(record_id),
        }
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        match self {
            Self::File(outbox) => outbox.readiness(),
            Self::Redis(outbox) => outbox.readiness(),
        }
    }
}

type ProductionSessionStore = RedisGitHubSessionStore<SharedRedisClient, HmacSessionTokenProtector>;
type ProductionSessionIdentityProvider = GitHubSessionIdentityProvider<Arc<ProductionSessionStore>>;
type ProductionApiKeyRevocationStore = RedisApiKeyRevocationStore<SharedRedisClient>;
type ProductionApiKeyAuthenticator = TenantApiKeyAuthenticator<ProductionApiKeyRevocationStore>;
type ProductionIdentityProvider =
    CompositeIdentityProvider<ProductionSessionIdentityProvider, ProductionApiKeyAuthenticator>;
type ProductionQuotaLimiter = DistributedQuota<RedisQuotaBackend<SharedRedisClient>>;
type ProductionOidcFlow = OidcAuthFlow<
    ReqwestOidcTransport,
    LayeredSecretProvider<EnvFileSecretProvider>,
    Arc<RedisOidcStateStore<SharedRedisClient>>,
    Sha256OAuthStateProtector,
>;
type ProductionDeliveryEndpoint =
    DeliveryEndpoint<ProductionIdentityProvider, ProductionQuotaLimiter>;
type ProductionOAuthFlow = GitHubOAuthFlow<
    ReqwestGitHubOAuthTransport,
    EnvFileSecretProvider,
    RedisOAuthStateStore<SharedRedisClient>,
    Sha256OAuthStateProtector,
>;
type ProductionOAuthHandler = GitHubOAuthHttpHandler<
    ReqwestGitHubOAuthTransport,
    EnvFileSecretProvider,
    RedisOAuthStateStore<SharedRedisClient>,
    Sha256OAuthStateProtector,
    DynamicGitHubClaimMapper,
    ProductionSessionStore,
    ProductionRevokeOutbox,
>;
type ProductionCompositeRouter = CompositeServerRouter<
    ProductionIdentityProvider,
    ProductionQuotaLimiter,
    ProductionOAuthHandler,
>;

/// Parsed command-line options for `aginix-server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    /// Path to the TOML server configuration file.
    pub config_path: PathBuf,
    /// When `true`, validate configuration and secrets without binding a TCP listener.
    pub check_only: bool,
}

/// Parses `aginix-server` CLI arguments with optional `AGINIX_CONFIG` environment fallback.
///
/// Supported flags:
/// - `--config <path>`
/// - `--config=<path>`
/// - `--check-config`
pub fn parse_cli_args<I, S>(args: I, env_config: Option<String>) -> Result<CliOptions>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut config_arg: Option<String> = None;
    let mut check_only = false;
    let mut iter = args.into_iter();

    while let Some(raw_arg) = iter.next() {
        let arg = raw_arg.as_ref();
        if arg == "--check-config" {
            check_only = true;
            continue;
        }
        if arg == "--config" {
            if config_arg.is_some() {
                return Err(AginixError::InvalidRequest(
                    "duplicate --config flag is not allowed".into(),
                ));
            }
            let Some(next) = iter.next() else {
                return Err(AginixError::InvalidRequest(
                    "missing configuration path after --config".into(),
                ));
            };
            let value = next.as_ref();
            if value.starts_with("--") {
                return Err(AginixError::InvalidRequest(
                    "missing configuration path after --config".into(),
                ));
            }
            config_arg = Some(validate_cli_config_path(value)?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            if config_arg.is_some() {
                return Err(AginixError::InvalidRequest(
                    "duplicate --config flag is not allowed".into(),
                ));
            }
            config_arg = Some(validate_cli_config_path(value)?);
            continue;
        }
        return Err(AginixError::InvalidRequest(
            "unsupported CLI argument".into(),
        ));
    }

    let config_path = match config_arg {
        Some(path) => PathBuf::from(path),
        None => match env_config {
            Some(raw_env) => PathBuf::from(validate_cli_config_path(&raw_env)?),
            None => {
                return Err(AginixError::InvalidRequest(
                    "configuration path must be provided via --config or AGINIX_CONFIG".into(),
                ));
            }
        },
    };

    Ok(CliOptions {
        config_path,
        check_only,
    })
}

/// Preflight report produced by [`ServerRuntimeAssembly::check_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCheckReport {
    /// Configured local HTTP listener socket address.
    pub bind_addr: SocketAddr,
    /// Number of configured exact reverse-proxy authorities.
    pub authority_count: usize,
    /// Whether optional OpenAI-compatible answer synthesis is configured.
    pub synthesis_enabled: bool,
    /// Whether optional durable audit journaling (local file or remote HTTP) is configured.
    pub audit_enabled: bool,
    /// Whether the Prometheus `/metrics` endpoint is enabled on the primary port.
    pub metrics_enabled: bool,
}

/// Fully assembled asynchronous production server ready to bind its local HTTP listener.
pub struct BuiltServer {
    http_config: HttpServerConfig,
    router: ProductionCompositeRouter,
    audit_sink: Option<Arc<dyn AsyncAuditSink>>,
    file_audit_sink: Option<Arc<FileAuditSink>>,
    redis_revoke_worker: Option<(
        Arc<RedisGitHubRevokeOutbox<SharedRedisClient>>,
        Arc<ProductionOAuthFlow>,
    )>,
    control_plane_client: Option<(Arc<ControlPlaneClient>, Duration)>,
    dynamic_policy: Arc<DynamicPolicyStore>,
    span_sink: Arc<SwitchableSpanSink>,
    observability_exporter_config: Option<ObservabilityExporterConfig>,
    token_budget: Arc<TokenBudgetEnforcer>,
    usage_flusher_config: Option<(TokenUsageFlusherConfig, EnvFileSecretProvider)>,
    metrics: Arc<OperationalMetrics>,
    synthesis_enabled: bool,
    metrics_enabled: bool,
}

impl fmt::Debug for BuiltServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BuiltServer")
            .field("bind_addr", &self.http_config.bind_addr)
            .field("synthesis_enabled", &self.synthesis_enabled)
            .field("audit_enabled", &self.audit_enabled())
            .field("revoke_outbox_is_redis", &self.revoke_outbox_is_redis())
            .field("metrics_enabled", &self.metrics_enabled)
            .field("router", &"<redacted>")
            .finish()
    }
}

impl BuiltServer {
    /// Consumes the assembled server and returns its validated [`HttpServerConfig`] and Axum
    /// [`axum::Router`] for custom host embedding.
    ///
    /// This method does not spawn the background Redis revoke retry worker. Embedders using
    /// `[github_oauth.revoke_outbox]` with `backend = "redis"` should use [`BuiltServer::bind`]
    /// or [`BuiltServer::into_router_with_worker`] instead.
    pub fn into_router(mut self) -> (HttpServerConfig, axum::Router) {
        self.router
            .set_max_connections(self.http_config.max_connections);
        (self.http_config, self.router.into_axum_router())
    }

    /// Consumes the assembled server and returns its validated [`HttpServerConfig`], Axum
    /// [`axum::Router`], and an optional spawned [`GitHubRevokeWorkerHandle`] when the Redis
    /// revoke outbox is configured.
    ///
    /// When `[github_oauth.revoke_outbox]` uses `backend = "redis"`, this spawns the managed
    /// [`GitHubRevokeWorker`] on the current Tokio runtime and returns its lifecycle handle so
    /// custom embedders can shut it down cleanly via [`GitHubRevokeWorkerHandle::join`].
    pub fn into_router_with_worker(
        mut self,
    ) -> (
        HttpServerConfig,
        axum::Router,
        Option<GitHubRevokeWorkerHandle>,
    ) {
        let worker = self.redis_revoke_worker.map(|(outbox, flow)| {
            GitHubRevokeWorker::new(outbox, flow, Some(Arc::clone(&self.metrics))).spawn()
        });
        self.router
            .set_max_connections(self.http_config.max_connections);
        (self.http_config, self.router.into_axum_router(), worker)
    }

    /// Binds the configured local TCP listener and returns the runnable [`AxumServer`].
    pub async fn bind(self) -> std::io::Result<AxumServer> {
        let pre_drain_router = self.router.clone();
        let drain_router = self.router.clone();
        let axum_router = self.router.into_axum_router();
        let mut server = AxumServer::bind(self.http_config, axum_router, move || {
            drain_router.begin_draining();
        })
        .await?
        .with_pre_drain_hook(move || {
            pre_drain_router.mark_unready();
        });
        if let Some((outbox, flow)) = self.redis_revoke_worker {
            let worker = GitHubRevokeWorker::new(outbox, flow, Some(Arc::clone(&self.metrics)));
            server = server.with_background_worker(worker.spawn());
        }
        if let Some((client, interval)) = self.control_plane_client {
            server = server.with_control_plane_syncer(client.spawn_background_syncer(interval));
        }
        if let Some(obs_cfg) = self.observability_exporter_config {
            match ObservabilityExporter::spawn(obs_cfg, Arc::clone(&self.metrics)) {
                Ok(exporter) => {
                    self.dynamic_policy
                        .install_observability_exporter(Arc::clone(&exporter));
                    server = server.with_shutdown_token(exporter.shutdown_token());
                    self.span_sink.install(exporter as Arc<dyn SpanSink>);
                }
                Err(err) => {
                    tracing::warn!(
                        target: "aginix::observability",
                        error = %err,
                        "failed to start observability exporter; continuing without trace export"
                    );
                }
            }
        }
        if let Some((flusher_cfg, secrets)) = self.usage_flusher_config {
            match TokenUsageFlusher::spawn_production(
                &flusher_cfg,
                secrets,
                Arc::clone(&self.metrics),
            ) {
                Ok(flusher) => {
                    let post_drain_flusher = Arc::clone(&flusher);
                    server = server.with_post_drain_hook(move || async move {
                        post_drain_flusher.shutdown_and_flush().await;
                    });
                    self.token_budget.install_flusher(flusher);
                }
                Err(err) => {
                    tracing::warn!(
                        target: "aginix::token_budget",
                        error = %err,
                        "failed to start token usage flusher; continuing without PostgreSQL ledger batching"
                    );
                }
            }
        }
        Ok(server)
    }

    /// Returns the shared [`DeliveryEndpoint`] wired into the server router.
    pub fn endpoint(&self) -> &ProductionDeliveryEndpoint {
        self.router.endpoint()
    }

    /// Returns the single shared [`OperationalMetrics`] collector wired across all boundaries.
    pub fn metrics(&self) -> &Arc<OperationalMetrics> {
        &self.metrics
    }

    /// Returns the configured local bind address.
    pub fn bind_addr(&self) -> SocketAddr {
        self.http_config.bind_addr
    }

    /// Reports whether optional OpenAI-compatible answer synthesis is enabled.
    pub fn synthesis_enabled(&self) -> bool {
        self.synthesis_enabled
    }

    /// Reports whether durable audit journaling (file or HTTP) is enabled.
    pub fn audit_enabled(&self) -> bool {
        self.audit_sink.is_some()
    }

    /// Reports whether the Prometheus `/metrics` endpoint is enabled on the primary port.
    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled
    }

    /// Reports whether the GitHub session revocation outbox is backed by Redis.
    pub fn revoke_outbox_is_redis(&self) -> bool {
        self.redis_revoke_worker.is_some()
    }

    /// Returns the configured asynchronous durable audit sink (HTTP or file-backed).
    pub fn audit_sink(&self) -> Option<&Arc<dyn AsyncAuditSink>> {
        self.audit_sink.as_ref()
    }

    /// Returns the opened local durable file audit sink when `[audit.file]` is configured.
    pub fn file_audit_sink(&self) -> Option<&Arc<FileAuditSink>> {
        self.file_audit_sink.as_ref()
    }
}

/// Production composition root assembling `aginix-server` from [`ServerConfig`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ServerRuntimeAssembly;

impl ServerRuntimeAssembly {
    /// Validates configuration, resolves all secrets and 32-byte keys, and verifies full
    /// in-memory component assembly without binding a TCP socket or acquiring `.lock` files.
    pub fn check_config(
        config: &ServerConfig,
        secrets: &EnvFileSecretProvider,
    ) -> Result<ServerCheckReport> {
        config.validate()?;
        validate_storage_paths(config)?;
        let core = assemble_core(config, secrets.clone())?;
        Ok(ServerCheckReport {
            bind_addr: core.http_config.bind_addr,
            authority_count: config
                .trusted_proxy
                .as_ref()
                .map_or(0, |proxy| proxy.allowed_authorities.len()),
            synthesis_enabled: core.synthesis_enabled,
            audit_enabled: config.audit.is_some(),
            metrics_enabled: core.metrics_enabled,
        })
    }

    /// Assembles the full production server, opening single-writer outbox and optional audit
    /// locks and sharing one [`OperationalMetrics`] collector across all boundaries.
    pub fn build(config: &ServerConfig, secrets: EnvFileSecretProvider) -> Result<BuiltServer> {
        config.validate()?;
        validate_storage_paths(config)?;
        let core = assemble_core(config, secrets)?;

        let (outbox, redis_worker_outbox) = match core.redis_outbox {
            Some(redis_outbox) => (
                ProductionRevokeOutbox::Redis(Arc::clone(&redis_outbox)),
                Some(redis_outbox),
            ),
            None => {
                let outbox_path = config.effective_file_revoke_outbox_path()?.ok_or_else(|| {
                    AginixError::InvalidRequest("file revoke outbox path is missing".into())
                })?;
                let file_outbox = EncryptedFileRevokeOutbox::open(
                    outbox_path,
                    EncryptedSecretProtector::new(core.session_aes_key),
                )?;
                (ProductionRevokeOutbox::File(file_outbox), None)
            }
        };

        let (audit_sink, file_audit_sink) = match core.http_audit_sink {
            Some(http_sink) => (Some(http_sink), None),
            None => match config.audit.as_ref().and_then(|audit| audit.file.as_ref()) {
                Some(file_audit) => {
                    let sink = FileAuditSink::open(&file_audit.path).map_err(|error| {
                        AginixError::Component(format!(
                            "failed to open durable file audit sink: {error:?}"
                        ))
                    })?;
                    let sink = Arc::new(sink);
                    let async_sink: Arc<dyn AsyncAuditSink> = Arc::new(SyncAuditSinkAdapter::new(
                        Arc::clone(&sink) as Arc<dyn crate::AuditSink>,
                    ));
                    (Some(async_sink), Some(sink))
                }
                None => (None, None),
            },
        };

        let redis_revoke_worker =
            redis_worker_outbox.map(|redis_outbox| (redis_outbox, Arc::clone(&core.flow)));
        let mut oauth_handler = GitHubOAuthHttpHandler::new(
            core.flow,
            core.claim_mapper,
            Arc::clone(&core.sessions),
            Arc::new(outbox),
            core.state_ttl,
            core.session_ttl,
        )?;
        if let Some(sink) = &audit_sink {
            oauth_handler = oauth_handler.with_async_audit_sink(Arc::clone(sink));
        }
        let oidc_handler = if core.oidc_flows.is_empty() && core.oidc_dynamic_runtime.is_none() {
            None
        } else {
            let mut handler = OidcHttpHandler::new(
                core.oidc_flows,
                Arc::clone(&core.dynamic_policy),
                core.sessions,
                core.oidc_state_ttl,
                core.session_ttl,
            )?;
            if let Some(sink) = &audit_sink {
                handler = handler.with_async_audit_sink(Arc::clone(sink));
            }
            let handler = Arc::new(handler);
            if let Some(dyn_rt) = core.oidc_dynamic_runtime {
                let handler_for_hook = Arc::clone(&handler);
                core.dynamic_policy
                    .install_oidc_provider_reload_hook(Arc::new(
                        move |records: &[DynamicOidcProviderRecord]| {
                            let mut next_secrets: BTreeMap<String, String> = BTreeMap::new();
                            let mut next_flows: Vec<Arc<ProductionOidcFlow>> = Vec::new();
                            for rec in records {
                                if !rec.enabled
                                    || handler_for_hook.is_static_provider(&rec.provider_id)
                                    || rec.provider_id.eq_ignore_ascii_case("github")
                                    || rec.allowed_hosts.is_empty()
                                    || !rec
                                        .allowed_hosts
                                        .iter()
                                        .all(|h| is_public_dynamic_provider_host(h))
                                {
                                    continue;
                                }
                                let Ok(client_secret) = open_provider_secret(
                                    &dyn_rt.aes_key,
                                    "oidc_provider",
                                    &rec.provider_id,
                                    &rec.client_secret_ciphertext,
                                ) else {
                                    continue;
                                };
                                let secret_ref = dynamic_oidc_secret_ref(&rec.provider_id);
                                let discovery_url = format!(
                                    "{}/.well-known/openid-configuration",
                                    rec.issuer.trim_end_matches('/')
                                );
                                let cfg = OidcProviderConfig {
                                    provider_id: rec.provider_id.clone(),
                                    display_name: rec.display_name.clone(),
                                    issuer: rec.issuer.clone(),
                                    discovery_url,
                                    allowed_hosts: rec.allowed_hosts.clone(),
                                    client_id: rec.client_id.clone(),
                                    client_secret_ref: secret_ref.clone(),
                                    redirect_uri: rec.redirect_uri.clone(),
                                    scopes: rec.scopes.clone(),
                                    groups_claim: rec.groups_claim.clone(),
                                    ca_cert_path: None,
                                    jwks_cache_ttl: Duration::from_secs(300),
                                    jwks_refresh_cooldown: Duration::from_secs(30),
                                    max_parameter_bytes: 512,
                                    clock_skew: Duration::from_secs(60),
                                };
                                let Ok(transport) = ReqwestOidcTransport::new(&cfg) else {
                                    continue;
                                };
                                let Ok(flow) = OidcAuthFlow::new(
                                    cfg,
                                    transport,
                                    dyn_rt.layered_secrets.clone(),
                                    Arc::clone(&dyn_rt.state_store),
                                    Sha256OAuthStateProtector::new(dyn_rt.state_hmac_key),
                                    dyn_rt.timeout,
                                ) else {
                                    continue;
                                };
                                let Ok(flow) = flow.with_state_ttl(dyn_rt.state_ttl) else {
                                    continue;
                                };
                                next_secrets.insert(secret_ref, client_secret);
                                next_flows.push(Arc::new(flow));
                            }
                            dyn_rt.layered_secrets.replace_dynamic_secrets(next_secrets);
                            handler_for_hook.replace_dynamic_providers(next_flows);
                        },
                    ));
            }
            Some(handler)
        };
        let mut router = CompositeServerRouter::new(
            core.endpoint,
            oauth_handler,
            core.http_config.max_body_bytes,
            core.trusted_proxy,
        )?
        .with_read_timeout(core.http_config.read_timeout)?
        .with_effective_config(config.effective_projection())
        .with_dynamic_policy(Arc::clone(&core.dynamic_policy))
        .with_model_catalog(Arc::clone(&core.model_catalog))
        .with_auth_providers(core.auth_providers)
        .with_api_key_revocation_store(
            Arc::clone(&core.api_key_revocations) as Arc<dyn ApiKeyRevocationStore>
        )
        .with_document_proxy(core.document_proxy)
        .with_span_sink(Arc::clone(&core.span_sink) as Arc<dyn SpanSink>);
        if let Some(oidc) = oidc_handler {
            router = router.with_oidc_handler(oidc);
        }
        if let Some((client, _)) = &core.control_plane_client {
            router = router
                .with_control_plane_sync(Arc::clone(client) as Arc<dyn ControlPlaneSyncTrigger>);
        }
        if let Some(probe) = core.reranker_probe {
            router = router.with_reranker_probe(probe);
        }
        if let Some((outbox, _)) = &redis_revoke_worker {
            router = router
                .with_revoke_outbox_admin(Arc::clone(outbox) as Arc<dyn crate::RevokeOutboxAdmin>);
        }
        if let Some(sink) = &audit_sink {
            router = router.with_async_audit_sink(Arc::clone(sink));
            core.token_budget.install_audit_sink(Arc::clone(sink));
        }
        configure_redaction_key(core.redaction_hmac_key);
        Ok(BuiltServer {
            http_config: core.http_config,
            router,
            audit_sink,
            file_audit_sink,
            redis_revoke_worker,
            control_plane_client: core.control_plane_client,
            dynamic_policy: core.dynamic_policy,
            span_sink: core.span_sink,
            observability_exporter_config: core.observability_exporter_config,
            token_budget: core.token_budget,
            usage_flusher_config: core.usage_flusher_config,
            metrics: core.metrics,
            synthesis_enabled: core.synthesis_enabled,
            metrics_enabled: core.metrics_enabled,
        })
    }
}

struct DynamicOidcRuntime {
    aes_key: [u8; 32],
    layered_secrets: LayeredSecretProvider<EnvFileSecretProvider>,
    state_store: Arc<RedisOidcStateStore<SharedRedisClient>>,
    state_hmac_key: [u8; 32],
    timeout: Duration,
    state_ttl: Duration,
}

fn dynamic_oidc_secret_ref(provider_id: &str) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(provider_id.len() * 2);
    for byte in provider_id.as_bytes() {
        let _ = write!(&mut hex, "{byte:02X}");
    }
    format!("env:AGINIX_DYNAMIC_OIDC_SECRET_{hex}")
}

struct CoreAssembly {
    http_config: HttpServerConfig,
    trusted_proxy: Option<TrustedProxyPolicy>,
    endpoint: Arc<ProductionDeliveryEndpoint>,
    flow: Arc<ProductionOAuthFlow>,
    oidc_flows: Vec<Arc<ProductionOidcFlow>>,
    oidc_dynamic_runtime: Option<DynamicOidcRuntime>,
    oidc_state_ttl: Duration,
    auth_providers: PublicAuthProviders,
    claim_mapper: Arc<DynamicGitHubClaimMapper>,
    dynamic_policy: Arc<DynamicPolicyStore>,
    model_catalog: Arc<ModelProviderCatalog>,
    reranker_probe: Option<Arc<dyn crate::RerankerProbe>>,
    control_plane_client: Option<(Arc<ControlPlaneClient>, Duration)>,
    api_key_revocations: Arc<ProductionApiKeyRevocationStore>,
    document_proxy: Arc<dyn DocumentProxyClient>,
    span_sink: Arc<SwitchableSpanSink>,
    observability_exporter_config: Option<ObservabilityExporterConfig>,
    token_budget: Arc<TokenBudgetEnforcer>,
    usage_flusher_config: Option<(TokenUsageFlusherConfig, EnvFileSecretProvider)>,
    sessions: Arc<ProductionSessionStore>,
    redis_outbox: Option<Arc<RedisGitHubRevokeOutbox<SharedRedisClient>>>,
    http_audit_sink: Option<Arc<dyn AsyncAuditSink>>,
    state_ttl: Duration,
    session_ttl: Duration,
    session_aes_key: [u8; 32],
    redaction_hmac_key: [u8; 32],
    metrics: Arc<OperationalMetrics>,
    synthesis_enabled: bool,
    metrics_enabled: bool,
}

fn assemble_core(config: &ServerConfig, secrets: EnvFileSecretProvider) -> Result<CoreAssembly> {
    config.validate()?;

    let key_refs = config.symmetric_key_refs()?;
    let redaction_key_ref = config.redaction_hmac_key_ref()?;
    let api_key_hmac_key_ref = config.api_key_hmac_key_ref()?;
    let provider_secrets_aes_key_ref = config.provider_secrets_aes_key_ref()?;
    for secret_ref in config.all_secret_refs()? {
        if !key_refs.contains(&secret_ref)
            && redaction_key_ref.as_ref() != Some(&secret_ref)
            && api_key_hmac_key_ref.as_ref() != Some(&secret_ref)
            && provider_secrets_aes_key_ref.as_ref() != Some(&secret_ref)
        {
            let _ = secrets.resolve(&secret_ref)?;
        }
    }
    let state_hmac_key = secrets.resolve_key_32(&key_refs[0])?;
    let state_aes_key = secrets.resolve_key_32(&key_refs[1])?;
    let session_hmac_key = secrets.resolve_key_32(&key_refs[2])?;
    let session_aes_key = secrets.resolve_key_32(&key_refs[3])?;
    let oauth_keys = [
        state_hmac_key,
        state_aes_key,
        session_hmac_key,
        session_aes_key,
    ];
    validate_distinct_symmetric_keys(&oauth_keys)?;
    let redaction_hmac_key = match &redaction_key_ref {
        Some(key_ref) => {
            let key = secrets.resolve_key_32(key_ref)?;
            if oauth_keys.contains(&key) {
                return Err(AginixError::InvalidRequest(
                    "audit redaction HMAC key must be distinct from GitHub OAuth symmetric keys"
                        .into(),
                ));
            }
            key
        }
        None => derive_redaction_key(&session_hmac_key),
    };
    let api_key_hmac_key = match &api_key_hmac_key_ref {
        Some(key_ref) => {
            let key = secrets.resolve_key_32(key_ref)?;
            if oauth_keys.contains(&key) || key == redaction_hmac_key {
                return Err(AginixError::InvalidRequest(
                    "API key HMAC key must be distinct from OAuth symmetric keys and audit redaction HMAC key"
                        .into(),
                ));
            }
            Some(key)
        }
        None => None,
    };
    let provider_secrets_aes_key = match &provider_secrets_aes_key_ref {
        Some(key_ref) => {
            let key = secrets.resolve_key_32(key_ref)?;
            if oauth_keys.contains(&key)
                || key == redaction_hmac_key
                || api_key_hmac_key == Some(key)
            {
                return Err(AginixError::InvalidRequest(
                    "provider secrets AES key must be distinct from OAuth symmetric keys, audit redaction HMAC key, and API key HMAC key"
                        .into(),
                ));
            }
            Some(key)
        }
        None => None,
    };

    let http_config = config.http_server_config()?;
    let trusted_proxy = config.trusted_proxy_policy()?;
    let transport_security = config.transport_security_policy()?;
    let metrics_access = config.metrics_access_policy()?;
    let metrics_enabled = metrics_access.enabled;
    let service_policy = config.service_policy_config()?;
    let search_policy = config.search_backend_policy()?;
    let search_pool = config.search_http_pool_config()?;
    let redis_config = config.redis_connection_config()?;
    let quota_policy = config.redis_quota_policy()?;
    let github_config = config.github_oauth_config()?;
    let seed_mapper = config.github_claim_mapper()?;
    let effective_proj = config.effective_projection();
    let allowed_providers: BTreeMap<String, BTreeSet<String>> = effective_proj
        .synthesis_providers
        .iter()
        .map(|p| {
            (
                p.provider_id.clone(),
                p.allowed_models.iter().cloned().collect(),
            )
        })
        .collect();
    let ceilings = GlobalHardCeilings {
        max_iterations: config.policy.max_iterations,
        max_tasks: config.policy.max_tasks,
        max_candidates: config.policy.max_candidates,
        max_limit: config.policy.max_limit,
        quota_window_secs: config.redis.quota.window_secs,
        quota_max_requests: config.redis.quota.max_requests,
        quota_max_active: config.redis.quota.max_active,
        require_grounding: config.policy.require_grounding,
    };
    let dynamic_policy = Arc::new(
        DynamicPolicyStore::new(
            ceilings,
            allowed_providers,
            seed_mapper,
            config.github_oauth.policy_version.clone(),
        )
        .with_fallback_provider_mappings(config.seed_provider_mappings()),
    );
    let claim_mapper = Arc::new(DynamicGitHubClaimMapper::new(Arc::clone(&dynamic_policy)));
    let assembly = OperationalMetricsAssembly::default();
    let metrics = Arc::clone(assembly.metrics());
    let control_plane_client = match &config.control_plane {
        Some(cp) => Some((
            Arc::new(
                ControlPlaneClient::new_production(
                    &cp.endpoint,
                    &cp.allowed_hosts,
                    &cp.api_key_ref,
                    secrets.clone(),
                    Arc::clone(&dynamic_policy),
                    Duration::from_secs(cp.timeout_secs),
                    cp.ca_cert_path.as_deref(),
                )?
                .with_operational_metrics(Arc::clone(&metrics)),
            ),
            Duration::from_secs(cp.sync_interval_secs),
        )),
        None => None,
    };

    let span_sink = Arc::new(SwitchableSpanSink::default());
    let observability_exporter_config = build_observability_exporter_config(config, &secrets)?;

    let search_backend = ReqwestSearchBackend::new_production_with_options(
        config.search.endpoint.clone(),
        config.search.backend_name.clone(),
        config.search.allowed_hosts.clone(),
        config.search.secret_ref.clone(),
        secrets.clone(),
        search_policy,
        config.search.ca_cert_path.as_deref(),
        search_pool,
    )?;
    let document_proxy: Arc<dyn DocumentProxyClient> =
        Arc::new(ReqwestDocumentProxyClient::new_production_with_options(
            &config.search.endpoint,
            config.search.allowed_hosts.clone(),
            config.search.secret_ref.clone(),
            secrets.clone(),
            search_policy.timeout,
            search_policy.max_response_bytes,
            config.search.ca_cert_path.as_deref(),
            search_pool,
        )?);
    let search_backend = assembly.search(search_backend);
    let capabilities = RetrievalCapabilities {
        tenant_filter_pushdown: true,
        data_scope_filter_pushdown: true,
        bounded_pagination: true,
        bounded_response: true,
        provenance: true,
        max_page_items: search_policy.max_page_items,
        max_response_bytes: search_policy.max_response_bytes,
    };
    let retriever = ProductionRetriever::new(
        search_backend,
        config.search.backend_name.clone(),
        capabilities,
    )?;

    let (reranker, reranker_probe): (
        Arc<dyn AsyncReranker>,
        Option<Arc<dyn crate::RerankerProbe>>,
    ) = match (&config.reranker, config.reranker_policy()?) {
        (Some(reranker_cfg), Some(policy)) => {
            let client = Arc::new(
                ReqwestRerankerClient::new_production_with_ca_cert(
                    reranker_cfg.endpoint.clone(),
                    reranker_cfg.allowed_hosts.clone(),
                    reranker_cfg.api_key_ref.clone(),
                    reranker_cfg.model.clone(),
                    secrets.clone(),
                    policy,
                    reranker_cfg.ca_cert_path.as_deref(),
                )?
                .with_operational_metrics(Arc::clone(&metrics)),
            );
            let probe_handle: Arc<dyn crate::RerankerProbe> =
                Arc::clone(&client) as Arc<dyn crate::RerankerProbe>;
            let primary: Arc<dyn AsyncReranker> = Arc::new(FallbackReranker::new(
                client,
                DefaultReranker,
                Arc::clone(&metrics),
            ));
            (
                Arc::new(crate::PolicyAwareReranker::new(
                    primary,
                    Arc::new(DefaultReranker),
                    Arc::clone(&dynamic_policy),
                )),
                Some(probe_handle),
            )
        }
        _ => (Arc::new(DefaultReranker), None),
    };

    let mut runtime = service_policy
        .apply_async_runtime(AsyncAgentRuntime::new(
            DefaultQueryPlanner,
            retriever,
            reranker,
        ))?
        .with_span_sink(Arc::clone(&span_sink) as Arc<dyn SpanSink>)
        .with_operational_metrics(Arc::clone(&metrics));
    let synthesis_enabled = config.synthesis.is_some() || provider_secrets_aes_key.is_some();
    let mut registered_providers: BTreeMap<String, Arc<dyn DynChatProvider>> = BTreeMap::new();
    if let Some(synthesis) = &config.synthesis {
        for (provider_id, openai) in synthesis.effective_providers() {
            let sender = ReqwestOpenAiHttpSender::new_production_with_ca_cert(
                openai.allowed_hosts.clone(),
                openai.ca_cert_path.as_deref(),
            )?;
            let sender = assembly.openai(sender);
            let endpoint_policy = ModelEndpointPolicy::production(openai.allowed_hosts.clone());
            let transport = OpenAiSecretWireTransport::new_production(
                sender,
                openai.endpoint.clone(),
                openai.api_key_ref.clone(),
                secrets.clone(),
                &endpoint_policy,
            )?;
            let max_request_chars = config
                .policy
                .max_query_bytes
                .saturating_add(SynthesisConfig::default().max_context_chars)
                .saturating_add(4_096)
                .max(AdapterPolicy::default().max_request_chars);
            let adapter_policy = AdapterPolicy::new(
                openai.max_attempts,
                max_request_chars,
                openai.max_response_bytes,
            )
            .with_timeout(Duration::from_secs(openai.timeout_secs));
            let synthesizer = OpenAiChatSynthesizer::new_production(
                transport,
                openai.model.clone(),
                adapter_policy,
            )?;
            let proj = effective_proj
                .synthesis_providers
                .iter()
                .find(|p| p.provider_id == provider_id)
                .cloned()
                .ok_or_else(|| {
                    AginixError::InvalidRequest("synthesis provider projection missing".into())
                })?;
            registered_providers.insert(
                provider_id,
                Arc::new(RegisteredChatProvider::new(proj, synthesizer)),
            );
        }
    }
    let model_catalog = Arc::new(
        ModelProviderCatalog::new(registered_providers, Some(Arc::clone(&dynamic_policy)))
            .with_operational_metrics(Arc::clone(&metrics)),
    );
    if let Some(aes_key) = provider_secrets_aes_key {
        let catalog_for_hook = Arc::clone(&model_catalog);
        let assembly_for_hook = assembly.clone();
        let max_query_bytes = config.policy.max_query_bytes;
        dynamic_policy.install_model_provider_reload_hook(Arc::new(
            move |records: &[DynamicModelProviderRecord]| {
                let mut built: BTreeMap<String, Arc<dyn DynChatProvider>> = BTreeMap::new();
                for rec in records {
                    if !rec.enabled || catalog_for_hook.is_static_provider(&rec.provider_id) {
                        continue;
                    }
                    if rec.allowed_hosts.is_empty()
                        || !rec
                            .allowed_hosts
                            .iter()
                            .all(|h| is_public_dynamic_provider_host(h))
                    {
                        continue;
                    }
                    let Ok(api_key) = open_provider_secret(
                        &aes_key,
                        "model_provider",
                        &rec.provider_id,
                        &rec.api_key_ciphertext,
                    ) else {
                        continue;
                    };
                    let Ok(sender) =
                        ReqwestOpenAiHttpSender::new_production(rec.allowed_hosts.clone())
                    else {
                        continue;
                    };
                    let sender = assembly_for_hook.openai(sender);
                    let endpoint_policy =
                        ModelEndpointPolicy::production(rec.allowed_hosts.clone());
                    let Ok(transport) = OpenAiWireTransport::new_production(
                        sender,
                        rec.endpoint.clone(),
                        Some(api_key),
                        &endpoint_policy,
                    ) else {
                        continue;
                    };
                    let max_request_chars = max_query_bytes
                        .saturating_add(SynthesisConfig::default().max_context_chars)
                        .saturating_add(4_096)
                        .max(AdapterPolicy::default().max_request_chars);
                    let adapter_policy = AdapterPolicy::new(2, max_request_chars, 256 * 1024)
                        .with_timeout(Duration::from_secs(rec.timeout_secs.clamp(1, 120)));
                    let Ok(synthesizer) = OpenAiChatSynthesizer::new_production(
                        transport,
                        rec.default_model.clone(),
                        adapter_policy,
                    ) else {
                        continue;
                    };
                    let mut allowed_models = rec.allowed_models.clone();
                    if !allowed_models.iter().any(|m| m == &rec.default_model) {
                        allowed_models.insert(0, rec.default_model.clone());
                    }
                    let proj = EffectiveModelProviderProjection {
                        provider_id: rec.provider_id.clone(),
                        display_name: rec.display_name.clone(),
                        default_model: rec.default_model.clone(),
                        allowed_models,
                        secret_source: "control_plane:<encrypted>".into(),
                        timeout_secs: rec.timeout_secs.clamp(1, 120),
                    };
                    built.insert(
                        rec.provider_id.clone(),
                        Arc::new(RegisteredChatProvider::new(proj, synthesizer)),
                    );
                }
                catalog_for_hook.replace_dynamic_providers(built);
            },
        ));
    }
    if synthesis_enabled {
        runtime = runtime.with_synthesizer(RoutingChatSynthesizer::new(Arc::clone(&model_catalog)));
    }
    let runtime = runtime.require_production_retriever()?;

    let redis_client = Arc::new(RedisCommandClientAdapter::new(
        redis_config.clone(),
        secrets.clone(),
    )?);
    let quota_backend = RedisQuotaBackend::new(
        Arc::clone(&redis_client),
        redis_config.clone(),
        quota_policy,
        config.redis.quota.key_prefix.clone(),
    )?;
    let quota = DistributedQuota::new(quota_backend);
    let token_budget = Arc::new(TokenBudgetEnforcer::new(
        Arc::clone(&redis_client) as Arc<dyn RedisCommandClient>,
        redis_config.clone(),
        config.redis.quota.key_prefix.clone(),
        Arc::clone(&metrics),
    )?);
    let usage_flusher_config = build_usage_flusher_config(config, &secrets)?;

    let state_ttl = Duration::from_secs(config.github_oauth.state_ttl_secs);
    let session_ttl = Duration::from_secs(config.github_oauth.session_ttl_secs);
    let github_timeout = Duration::from_secs(config.github_oauth.timeout_secs);
    let redis_timeout = redis_config.timeout;

    let state_store = RedisOAuthStateStore::new(
        Arc::clone(&redis_client),
        config.github_oauth.state_prefix.clone(),
        EncryptedSecretProtector::new(state_aes_key),
        redis_config.clone(),
        redis_timeout,
    )?;
    let redis_outbox = match config.redis_revoke_outbox_policy()? {
        Some(policy) => Some(Arc::new(RedisGitHubRevokeOutbox::new(
            Arc::clone(&redis_client),
            redis_config.clone(),
            EncryptedSecretProtector::new(session_aes_key),
            policy,
        )?)),
        None => None,
    };
    let http_audit_sink = match (&config.audit, config.http_audit_policy()?) {
        (Some(audit), Some(policy)) => {
            let http = audit.http.as_ref().ok_or_else(|| {
                AginixError::InvalidRequest("HTTP audit configuration is missing".into())
            })?;
            let sink = ReqwestHttpAuditSink::new_production_with_ca_cert(
                http.endpoint.clone(),
                http.allowed_hosts.clone(),
                http.api_key_ref.clone(),
                secrets.clone(),
                policy,
                http.ca_cert_path.as_deref(),
            )?
            .with_operational_metrics(Arc::clone(&metrics));
            Some(Arc::new(sink) as Arc<dyn AsyncAuditSink>)
        }
        _ => None,
    };
    let sessions = Arc::new(RedisGitHubSessionStore::new(
        Arc::clone(&redis_client),
        config.github_oauth.session_prefix.clone(),
        HmacSessionTokenProtector::new(session_hmac_key),
        EncryptedSecretProtector::new(session_aes_key),
        redis_config.clone(),
        session_ttl,
        redis_timeout,
    )?);
    let api_key_revocations = Arc::new(RedisApiKeyRevocationStore::new(
        Arc::clone(&redis_client),
        config.github_oauth.session_prefix.clone(),
        redis_config.clone(),
        redis_timeout,
    )?);
    let api_key_auth = api_key_hmac_key.map(|hmac_key| {
        TenantApiKeyAuthenticator::new(
            hmac_key,
            Arc::clone(&dynamic_policy),
            Arc::clone(&api_key_revocations),
        )
    });
    let identity = CompositeIdentityProvider::new(
        GitHubSessionIdentityProvider::new(Arc::clone(&sessions)),
        api_key_auth,
    );
    let github_transport = assembly.github(ReqwestGitHubOAuthTransport::new(&github_config)?);
    let flow = Arc::new(
        GitHubOAuthFlow::new(
            github_config,
            github_transport,
            secrets.clone(),
            state_store,
            Sha256OAuthStateProtector::new(state_hmac_key),
            github_timeout,
        )?
        .with_state_ttl(state_ttl)?,
    );

    let oidc_provider_configs = config.oidc_provider_configs()?;
    let oidc_state_ttl = Duration::from_secs(
        config
            .oidc
            .as_ref()
            .and_then(|o| o.state_ttl_secs)
            .unwrap_or(config.github_oauth.state_ttl_secs),
    );
    let oidc_timeout = Duration::from_secs(config.oidc.as_ref().map_or(10, |o| o.timeout_secs));
    let mut oidc_flows = Vec::with_capacity(oidc_provider_configs.len());
    let layered_oidc_secrets = LayeredSecretProvider::new(secrets.clone());
    let mut oidc_dynamic_runtime = None;
    if !oidc_provider_configs.is_empty() || provider_secrets_aes_key.is_some() {
        let oidc_state_prefix = config
            .oidc
            .as_ref()
            .and_then(|o| o.state_prefix.clone())
            .unwrap_or_else(|| config.github_oauth.state_prefix.clone());
        let oidc_state_store = Arc::new(RedisOidcStateStore::new(
            Arc::clone(&redis_client),
            oidc_state_prefix,
            EncryptedSecretProtector::new(state_aes_key),
            redis_config,
            redis_timeout,
        )?);
        for provider_cfg in oidc_provider_configs {
            let transport = ReqwestOidcTransport::new(&provider_cfg)?;
            let oidc_flow = Arc::new(
                OidcAuthFlow::new(
                    provider_cfg,
                    transport,
                    layered_oidc_secrets.clone(),
                    Arc::clone(&oidc_state_store),
                    Sha256OAuthStateProtector::new(state_hmac_key),
                    oidc_timeout,
                )?
                .with_state_ttl(oidc_state_ttl)?,
            );
            oidc_flows.push(oidc_flow);
        }
        if let Some(aes_key) = provider_secrets_aes_key {
            oidc_dynamic_runtime = Some(DynamicOidcRuntime {
                aes_key,
                layered_secrets: layered_oidc_secrets,
                state_store: oidc_state_store,
                state_hmac_key,
                timeout: oidc_timeout,
                state_ttl: oidc_state_ttl,
            });
        }
    }
    let auth_providers = config.public_auth_providers();

    let service = assembly
        .delivery(runtime, identity, quota, service_policy.delivery().clone())?
        .with_dynamic_policy(Arc::clone(&dynamic_policy))
        .with_model_catalog(Arc::clone(&model_catalog))
        .with_token_budget(Arc::clone(&token_budget))
        .with_span_sink(Arc::clone(&span_sink) as Arc<dyn SpanSink>);
    let endpoint = Arc::new(
        DeliveryEndpoint::new(service, transport_security)?.with_metrics_access(metrics_access)?,
    );

    Ok(CoreAssembly {
        http_config,
        trusted_proxy,
        endpoint,
        flow,
        oidc_flows,
        oidc_dynamic_runtime,
        oidc_state_ttl,
        auth_providers,
        claim_mapper,
        dynamic_policy,
        model_catalog,
        reranker_probe,
        control_plane_client,
        api_key_revocations,
        document_proxy,
        span_sink,
        observability_exporter_config,
        token_budget,
        usage_flusher_config,
        sessions,
        redis_outbox,
        http_audit_sink,
        state_ttl,
        session_ttl,
        session_aes_key,
        redaction_hmac_key,
        metrics,
        synthesis_enabled,
        metrics_enabled,
    })
}

fn build_usage_flusher_config(
    config: &ServerConfig,
    secrets: &EnvFileSecretProvider,
) -> Result<Option<(TokenUsageFlusherConfig, EnvFileSecretProvider)>> {
    let Some(cp) = &config.control_plane else {
        return Ok(None);
    };
    let Some(base) = cp
        .endpoint
        .strip_suffix("/internal/v1/control-plane/snapshot")
    else {
        return Ok(None);
    };
    let flusher_cfg = TokenUsageFlusherConfig {
        endpoint: format!("{base}/internal/v1/usage/batch"),
        allowed_hosts: cp.allowed_hosts.clone(),
        api_key_ref: cp.api_key_ref.clone(),
        timeout: Duration::from_secs(cp.timeout_secs.max(1)),
        ca_cert_path: cp.ca_cert_path.clone(),
    };
    // Validate endpoint, allowlist, CA cert, and secret reference eagerly during preflight checks.
    let _ = crate::ReqwestUsageBatchTransport::new_production(&flusher_cfg, secrets.clone())?;
    Ok(Some((flusher_cfg, secrets.clone())))
}

fn build_observability_exporter_config(
    config: &ServerConfig,
    secrets: &EnvFileSecretProvider,
) -> Result<Option<ObservabilityExporterConfig>> {
    let obs = config.observability.as_ref();
    let internal_enabled = obs.map_or(true, |o| o.internal_trace_enabled);
    let otlp_endpoint = obs
        .and_then(|o| o.otlp_endpoint.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ep) = &otlp_endpoint {
        let parsed = reqwest::Url::parse(ep).map_err(|_| {
            AginixError::InvalidRequest("observability.otlp_endpoint must be a valid URL".into())
        })?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || parsed.fragment().is_some()
            || ep.bytes().any(|b| b <= 0x1f || b == 0x7f)
        {
            return Err(AginixError::InvalidRequest(
                "observability.otlp_endpoint must be an http:// or https:// URL without fragments or control characters".into(),
            ));
        }
    }
    let sample_percent = obs.map_or(100, |o| o.sample_percent);
    if sample_percent > 100 {
        return Err(AginixError::InvalidRequest(
            "observability.sample_percent must be in 0..=100".into(),
        ));
    }
    let sample_ratio = f64::from(sample_percent) / 100.0;
    let slow_request_ms = obs.map_or(1000, |o| o.slow_request_ms);

    let mut internal_endpoint = None;
    let mut internal_api_key = None;
    let mut internal_ca_pem = None;

    if internal_enabled {
        if let Some(cp) = &config.control_plane {
            if let Some(base) = cp
                .endpoint
                .strip_suffix("/internal/v1/control-plane/snapshot")
            {
                internal_endpoint = Some(format!("{base}/internal/v1/traces/batch"));
                let secret_ref = crate::SecretRef::parse(&cp.api_key_ref)?;
                internal_api_key = Some(secrets.resolve(&secret_ref)?);
                if let Some(ca_path) = &cp.ca_cert_path {
                    internal_ca_pem = Some(std::fs::read(ca_path).map_err(|err| {
                        AginixError::Component(format!(
                            "failed to read control-plane CA cert for trace export: {err}"
                        ))
                    })?);
                }
            }
        } else if let Some(audit_http) = config.audit.as_ref().and_then(|a| a.http.as_ref()) {
            if let Some(base) = audit_http.endpoint.strip_suffix("/internal/v1/audit") {
                internal_endpoint = Some(format!("{base}/internal/v1/traces/batch"));
                let secret_ref = crate::SecretRef::parse(&audit_http.api_key_ref)?;
                internal_api_key = Some(secrets.resolve(&secret_ref)?);
                if let Some(ca_path) = &audit_http.ca_cert_path {
                    internal_ca_pem = Some(std::fs::read(ca_path).map_err(|err| {
                        AginixError::Component(format!(
                            "failed to read audit CA cert for trace export: {err}"
                        ))
                    })?);
                }
            }
        }
    }

    if internal_endpoint.is_none() && otlp_endpoint.is_none() {
        return Ok(None);
    }

    Ok(Some(ObservabilityExporterConfig {
        service_name: "aginix".into(),
        internal_endpoint,
        internal_api_key,
        internal_ca_pem,
        otlp_endpoint,
        sample_ratio,
        slow_request_ms,
    }))
}

fn validate_cli_config_path(raw: &str) -> Result<String> {
    if raw.bytes().any(|byte| byte <= 0x1f || byte == 0x7f) {
        return Err(AginixError::InvalidRequest(
            "configuration path must not contain control characters".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CLI_PATH_BYTES {
        return Err(AginixError::InvalidRequest(
            "configuration path must be non-empty and within length bounds".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_distinct_symmetric_keys(keys: &[[u8; 32]; 4]) -> Result<()> {
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            if keys[i] == keys[j] {
                return Err(AginixError::InvalidRequest(
                    "GitHub OAuth symmetric keys must be distinct".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_storage_paths(config: &ServerConfig) -> Result<()> {
    let outbox_path = match config.effective_file_revoke_outbox_path()? {
        Some(path) => Some(canonicalize_storage_file_path(
            path,
            "GitHub revoke outbox path",
        )?),
        None => None,
    };
    let audit_path = match config.audit.as_ref().and_then(|audit| audit.file.as_ref()) {
        Some(file) => Some(canonicalize_storage_file_path(
            &file.path,
            "audit file path",
        )?),
        None => None,
    };
    if let (Some(outbox_path), Some(audit_path)) = (outbox_path, audit_path) {
        let outbox_lock = sidecar_lock_path(&outbox_path);
        let audit_lock = sidecar_lock_path(&audit_path);
        if outbox_path == audit_path || outbox_path == audit_lock || audit_path == outbox_lock {
            return Err(AginixError::InvalidRequest(
                "audit file path must be distinct from GitHub revoke outbox path and its .lock sidecar"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn canonicalize_storage_file_path(raw: &str, label: &str) -> Result<PathBuf> {
    if raw.ends_with('/') || raw.ends_with(std::path::MAIN_SEPARATOR) {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must not end with a directory separator"
        )));
    }
    if matches!(raw, "." | "..")
        || raw
            .strip_suffix('.')
            .is_some_and(|prefix| prefix.ends_with(['/', std::path::MAIN_SEPARATOR]))
        || raw
            .strip_suffix("..")
            .is_some_and(|prefix| prefix.ends_with(['/', std::path::MAIN_SEPARATOR]))
    {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must name a file"
        )));
    }
    let path = Path::new(raw);
    let Some(file_name) = path.file_name() else {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must name a file"
        )));
    };
    if file_name.is_empty() {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must name a file"
        )));
    }
    if path.exists() && path.is_dir() {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must not refer to a directory"
        )));
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(AginixError::Component(format!(
            "{label} parent directory does not exist"
        )));
    }
    let canonical_parent = std::fs::canonicalize(parent)
        .map_err(|_| AginixError::Component(format!("{label} parent directory does not exist")))?;
    let canonical_target = canonical_parent.join(file_name);
    if canonical_target.exists() && canonical_target.is_dir() {
        return Err(AginixError::InvalidRequest(format!(
            "{label} must not refer to a directory"
        )));
    }
    Ok(canonical_target)
}

fn sidecar_lock_path(path: &Path) -> PathBuf {
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    PathBuf::from(lock)
}

fn is_public_dynamic_provider_host(raw: &str) -> bool {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let unwrapped = h.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unwrapped.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
                let is_reserved = octets[0] >= 240 || octets[0] == 0;
                !(v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
                    || is_cgnat
                    || is_reserved)
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return is_public_dynamic_provider_host(&mapped.to_string());
                }
                let seg0 = v6.segments()[0];
                let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                !(v6.is_loopback()
                    || v6.is_multicast()
                    || v6.is_unspecified()
                    || is_unique_local
                    || is_link_local)
            }
        };
    }
    if matches!(
        h.as_str(),
        "localhost" | "localhost.localdomain" | "metadata.google.internal" | "metadata.goog"
    ) {
        return false;
    }
    if [
        ".local",
        ".internal",
        ".localhost",
        ".svc",
        ".cluster.local",
    ]
    .iter()
    .any(|suffix| h.ends_with(suffix))
    {
        return false;
    }
    h.contains('.')
}

#[cfg(test)]
mod tests {
    #[test]
    fn dynamic_provider_host_filter_blocks_private_loopback_and_metadata_targets() {
        for blocked in [
            "127.0.0.1",
            "::1",
            "[::1]",
            "169.254.169.254",
            "10.0.0.5",
            "192.168.1.1",
            "100.64.0.1",
            "localhost",
            "metadata.google.internal",
            "search-gateway",
            "api.aginix.svc.cluster.local",
        ] {
            assert!(
                !super::is_public_dynamic_provider_host(blocked),
                "expected {blocked} to be blocked"
            );
        }
        assert!(super::is_public_dynamic_provider_host("api.deepseek.com"));
        assert!(super::is_public_dynamic_provider_host("api.openai.com"));
    }

    use super::*;

    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aginix-bootstrap-test-{}-{label}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn hex_key(seed: u8) -> String {
        (0u8..32)
            .map(|offset| format!("{:02x}", seed.wrapping_add(offset)))
            .collect()
    }

    fn test_secrets() -> EnvFileSecretProvider {
        EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-canary-secret-101".to_owned()),
            ("TEST_REDIS_PASS", "redis-canary-secret-202".to_owned()),
            ("TEST_GITHUB_SECRET", "github-canary-secret-303".to_owned()),
            ("TEST_OPENAI_KEY", "openai-canary-secret-404".to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
        ])
    }

    fn build_test_config(
        bind_addr: &str,
        outbox_path: &Path,
        audit_path: Option<&Path>,
        with_synthesis: bool,
        with_metrics: bool,
    ) -> ServerConfig {
        let mut toml = format!(
            r#"
[server]
bind_addr = "{bind_addr}"

[trusted_proxy]
allowed_networks = ["10.0.0.0/8", "127.0.0.1/32"]
require_mtls = false
allowed_authorities = ["search.example.com", "api.example.com"]

[policy]
required_permission = "search:read"
max_iterations = 3
target_hits = 10
max_tasks = 16
max_candidates = 100
max_cost_units = 5000
max_input_tokens = 16384
max_output_tokens = 4096
max_concurrency = 4
max_query_bytes = 8192
max_limit = 50
max_response_bytes = 524288
max_timeout_secs = 20
require_grounding = true

[search]
endpoint = "https://search-backend.example.com/v1/query"
backend_name = "primary-search"
allowed_hosts = ["search-backend.example.com"]
secret_ref = "env:TEST_SEARCH_KEY"
max_page_items = 25
max_response_bytes = 524288
timeout_secs = 5
max_attempts = 3

[redis]
topology = "standalone"
endpoints = ["rediss://redis.example.com:6379"]
tls = true
database = 0
username = "aginix"
password_secret_ref = "env:TEST_REDIS_PASS"
timeout_secs = 2

[redis.quota]
window_secs = 60
max_requests = 600
max_active = 32
reservation_ttl_secs = 120
key_prefix = "aginix:prod:quota"

[github_oauth]
client_id = "Iv1.abcdef123456"
client_secret_ref = "env:TEST_GITHUB_SECRET"
redirect_uri = "https://search.example.com/auth/github/callback"
scopes = ["read:user", "read:org"]
state_ttl_secs = 300
session_ttl_secs = 3600
timeout_secs = 5
state_prefix = "aginix:oauth:state"
session_prefix = "aginix:oauth:session"
state_hmac_key_ref = "env:TEST_STATE_HMAC_KEY"
state_aes_key_ref = "env:TEST_STATE_AES_KEY"
session_hmac_key_ref = "env:TEST_SESSION_HMAC_KEY"
session_aes_key_ref = "env:TEST_SESSION_AES_KEY"
revoke_outbox_path = "{}"
policy_version = "policy-v1"

[[github_oauth.organization_mappings]]
organization = "acme-eng"
tenant_id = "tenant-acme"
permissions = ["search:read"]
data_scopes = ["docs", "wiki"]
"#,
            outbox_path.display()
        );

        if with_metrics {
            toml.push_str(
                r#"
[metrics]
enabled = true
"#,
            );
        } else {
            toml.push_str(
                r#"
[metrics]
enabled = false
"#,
            );
        }

        if with_synthesis {
            toml.push_str(
                r#"
[synthesis.openai]
endpoint = "https://api.openai.com/v1/chat/completions"
allowed_hosts = ["api.openai.com"]
model = "gpt-4.1-mini"
api_key_ref = "env:TEST_OPENAI_KEY"
timeout_secs = 15
max_attempts = 2
max_response_bytes = 262144
"#,
            );
        }

        if let Some(audit_path) = audit_path {
            toml.push_str(&format!(
                r#"
[audit.file]
path = "{}"
"#,
                audit_path.display()
            ));
        }

        ServerConfig::from_toml_str(&toml).expect("valid test server config")
    }

    #[test]
    fn parse_cli_args_supports_config_flags_env_fallback_and_rejects_invalid_inputs() {
        let split =
            parse_cli_args(["--config", "/etc/aginix/server.toml"], None).expect("split --config");
        assert_eq!(split.config_path, PathBuf::from("/etc/aginix/server.toml"));
        assert!(!split.check_only);

        let equals = parse_cli_args(
            ["--config=/etc/aginix/server.toml", "--check-config"],
            Some("/ignored/env.toml".into()),
        )
        .expect("equals --config and --check-config");
        assert_eq!(equals.config_path, PathBuf::from("/etc/aginix/server.toml"));
        assert!(equals.check_only);

        let env_fallback = parse_cli_args(
            ["--check-config"],
            Some("  /var/lib/aginix/from-env.toml  ".into()),
        )
        .expect("env fallback");
        assert_eq!(
            env_fallback.config_path,
            PathBuf::from("/var/lib/aginix/from-env.toml")
        );
        assert!(env_fallback.check_only);

        // Unknown flags and unexpected positional args
        assert!(parse_cli_args(["--unknown"], Some("/a.toml".into())).is_err());
        assert!(parse_cli_args(["/a.toml"], None).is_err());

        // Duplicate --config
        assert!(parse_cli_args(["--config", "/a.toml", "--config", "/b.toml"], None).is_err());
        assert!(parse_cli_args(["--config=/a.toml", "--config=/b.toml"], None).is_err());
        assert!(parse_cli_args(["--config=/a.toml", "--config", "/b.toml"], None).is_err());

        // Missing or empty config value
        assert!(parse_cli_args(["--config"], None).is_err());
        assert!(parse_cli_args(["--config", "--check-config"], None).is_err());
        assert!(parse_cli_args(["--config="], None).is_err());
        assert!(parse_cli_args(["--config", "   "], None).is_err());
        assert!(parse_cli_args::<[&str; 0], &str>([], None).is_err());
        assert!(parse_cli_args::<[&str; 0], &str>([], Some("   ".into())).is_err());
        assert!(parse_cli_args(["--config", "/tmp/bad\npath.toml"], None).is_err());
    }

    #[test]
    fn check_config_succeeds_without_creating_lock_files_and_validates_all_secrets() {
        let dir = TempDir::new("check-config");
        let outbox_path = dir.join("revoke-outbox.log");
        let audit_path = dir.join("audit.log");
        let outbox_lock = dir.join("revoke-outbox.log.lock");
        let audit_lock = dir.join("audit.log.lock");

        let config = build_test_config(
            "127.0.0.1:8080",
            &outbox_path,
            Some(&audit_path),
            true,
            true,
        );
        let secrets = test_secrets();

        let report =
            ServerRuntimeAssembly::check_config(&config, &secrets).expect("check_config succeeds");
        assert_eq!(
            report,
            ServerCheckReport {
                bind_addr: "127.0.0.1:8080".parse().expect("socket addr"),
                authority_count: 2,
                synthesis_enabled: true,
                audit_enabled: true,
                metrics_enabled: true,
            }
        );
        assert!(!outbox_lock.exists(), "check_config must not lock outbox");
        assert!(!audit_lock.exists(), "check_config must not lock audit");

        // Running production locks on both files must NOT block --check-config.
        let session_aes_key = secrets
            .resolve_key_32_ref("env:TEST_SESSION_AES_KEY")
            .expect("session aes key");
        let _live_outbox = EncryptedFileRevokeOutbox::open(
            &outbox_path,
            EncryptedSecretProtector::new(session_aes_key),
        )
        .expect("live outbox lock");
        let _live_audit = FileAuditSink::open(&audit_path).expect("live audit lock");
        assert!(outbox_lock.exists());
        assert!(audit_lock.exists());

        let report_while_locked = ServerRuntimeAssembly::check_config(&config, &secrets)
            .expect("check_config succeeds while production server holds locks");
        assert_eq!(report_while_locked, report);

        // Missing OpenAI secret fails closed.
        let missing_openai = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-ok".to_owned()),
            ("TEST_REDIS_PASS", "redis-ok".to_owned()),
            ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
        ]);
        assert!(ServerRuntimeAssembly::check_config(&config, &missing_openai).is_err());

        // Malformed 32-byte symmetric key fails closed.
        let malformed_key = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-ok".to_owned()),
            ("TEST_REDIS_PASS", "redis-ok".to_owned()),
            ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
            ("TEST_OPENAI_KEY", "openai-ok".to_owned()),
            ("TEST_STATE_HMAC_KEY", "not-a-valid-32-byte-key!".to_owned()),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
        ]);
        assert!(ServerRuntimeAssembly::check_config(&config, &malformed_key).is_err());

        // Missing parent directory for outbox or audit fails closed.
        let bad_outbox_config = build_test_config(
            "127.0.0.1:8080",
            &dir.join("missing-subdir").join("outbox.log"),
            None,
            false,
            false,
        );
        assert!(ServerRuntimeAssembly::check_config(&bad_outbox_config, &secrets).is_err());

        let bad_audit_config = build_test_config(
            "127.0.0.1:8080",
            &outbox_path,
            Some(&dir.join("missing-audit-dir").join("audit.log")),
            false,
            false,
        );
        assert!(ServerRuntimeAssembly::check_config(&bad_audit_config, &secrets).is_err());

        // Colliding outbox and audit paths fail closed in preflight check.
        let colliding_paths_config = build_test_config(
            "127.0.0.1:8080",
            &outbox_path,
            Some(&outbox_path),
            false,
            false,
        );
        assert!(ServerRuntimeAssembly::check_config(&colliding_paths_config, &secrets).is_err());
    }

    #[tokio::test]
    async fn build_wires_single_shared_operational_metrics_with_pure_retrieval_mode() {
        let _key_guard = crate::observability::lock_redaction_key_write().await;
        let dir = TempDir::new("pure-retrieval");
        let outbox_path = dir.join("revoke-outbox.log");
        let outbox_lock = dir.join("revoke-outbox.log.lock");

        let config = build_test_config("127.0.0.1:0", &outbox_path, None, false, false);
        let built =
            ServerRuntimeAssembly::build(&config, test_secrets()).expect("build pure retrieval");

        assert!(!built.synthesis_enabled());
        assert!(!built.audit_enabled());
        assert!(!built.metrics_enabled());
        assert!(built.audit_sink().is_none());
        assert_eq!(built.bind_addr(), "127.0.0.1:0".parse().expect("bind addr"));
        assert!(
            Arc::ptr_eq(
                built.metrics(),
                built.endpoint().service().operational_metrics()
            ),
            "DeliveryService and BuiltServer must share the exact same OperationalMetrics Arc"
        );
        assert!(outbox_lock.exists(), "outbox lock should be acquired");

        let server = built.bind().await.expect("bind ephemeral port");
        let addr = server.local_addr();
        assert_ne!(addr.port(), 0);
        assert!(
            outbox_lock.exists(),
            "outbox lock must remain held while bound server is alive"
        );

        server.shutdown_handle().shutdown();
        drop(server);
        assert!(
            !outbox_lock.exists(),
            "outbox lock must be released when server drops"
        );
    }

    #[tokio::test]
    async fn build_wires_optional_openai_synthesizer_and_file_audit_sink() {
        let _key_guard = crate::observability::lock_redaction_key_write().await;
        let dir = TempDir::new("full-mode");
        let outbox_path = dir.join("revoke-outbox.log");
        let audit_path = dir.join("audit.log");
        let outbox_lock = dir.join("revoke-outbox.log.lock");
        let audit_lock = dir.join("audit.log.lock");

        let config = build_test_config("127.0.0.1:0", &outbox_path, Some(&audit_path), true, true);
        let built =
            ServerRuntimeAssembly::build(&config, test_secrets()).expect("build full server");

        assert!(built.synthesis_enabled());
        assert!(built.audit_enabled());
        assert!(built.metrics_enabled());
        assert!(built.audit_sink().is_some());
        assert!(Arc::ptr_eq(
            built.metrics(),
            built.endpoint().service().operational_metrics()
        ));

        let debug_built = format!("{built:?}");
        for canary in [
            "search-canary-secret-101",
            "redis-canary-secret-202",
            "github-canary-secret-303",
            "openai-canary-secret-404",
            &hex_key(0x11),
            &hex_key(0x22),
            &hex_key(0x33),
            &hex_key(0x44),
        ] {
            assert!(
                !debug_built.contains(canary),
                "BuiltServer Debug leaked secret"
            );
        }

        let server = built.bind().await.expect("bind ephemeral port");
        assert!(outbox_lock.exists());
        assert!(
            audit_lock.exists(),
            "audit lock must stay held after BuiltServer::bind"
        );

        server.shutdown_handle().shutdown();
        drop(server);
        assert!(!outbox_lock.exists());
        assert!(
            !audit_lock.exists(),
            "audit lock must be released when server drops"
        );

        // Fail-closed lock cleanup: if audit lock is already held, build fails and does NOT leak outbox lock.
        let _existing_audit = FileAuditSink::open(&audit_path).expect("hold audit lock");
        assert!(ServerRuntimeAssembly::build(&config, test_secrets()).is_err());
        assert!(
            !outbox_lock.exists(),
            "outbox lock must be cleaned up when subsequent audit sink open fails"
        );
    }

    #[test]
    fn validate_storage_paths_rejects_canonical_collisions_lock_collisions_and_trailing_slashes() {
        let _key_guard = crate::observability::lock_redaction_key_write_blocking();
        let dir = TempDir::new("storage-paths");
        let secrets = test_secrets();
        let outbox_path = dir.join("outbox.log");
        let outbox_lock = dir.join("outbox.log.lock");
        let audit_path = dir.join("audit.log");
        let audit_lock = dir.join("audit.log.lock");

        // 1. Relative ./outbox.log vs outbox.log collision (canonicalized against current dir).
        let rel_collision = build_test_config(
            "127.0.0.1:0",
            Path::new("./outbox.log"),
            Some(Path::new("outbox.log")),
            false,
            false,
        );
        assert!(matches!(
            ServerRuntimeAssembly::check_config(&rel_collision, &secrets),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(matches!(
            ServerRuntimeAssembly::build(&rel_collision, secrets.clone()),
            Err(AginixError::InvalidRequest(_))
        ));

        // 2. Canonical collision inside temp dir: <dir>/./outbox.log vs <dir>/outbox.log.
        let dot_outbox = dir.path.join(".").join("outbox.log");
        let dot_collision =
            build_test_config("127.0.0.1:0", &dot_outbox, Some(&outbox_path), false, false);
        assert!(matches!(
            ServerRuntimeAssembly::check_config(&dot_collision, &secrets),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(matches!(
            ServerRuntimeAssembly::build(&dot_collision, secrets.clone()),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(
            !outbox_lock.exists(),
            "build must reject colliding paths before creating outbox lock"
        );

        // 3. audit.file.path == <outbox>.lock collision.
        let audit_hits_outbox_lock = build_test_config(
            "127.0.0.1:0",
            &outbox_path,
            Some(&outbox_lock),
            false,
            false,
        );
        assert!(matches!(
            ServerRuntimeAssembly::check_config(&audit_hits_outbox_lock, &secrets),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(matches!(
            ServerRuntimeAssembly::build(&audit_hits_outbox_lock, secrets.clone()),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(
            !outbox_lock.exists(),
            "build must reject .lock collision before opening outbox"
        );

        // 4. revoke_outbox_path == <audit>.lock collision.
        let outbox_hits_audit_lock =
            build_test_config("127.0.0.1:0", &audit_lock, Some(&audit_path), false, false);
        assert!(matches!(
            ServerRuntimeAssembly::check_config(&outbox_hits_audit_lock, &secrets),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(matches!(
            ServerRuntimeAssembly::build(&outbox_hits_audit_lock, secrets.clone()),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(!audit_lock.exists());

        // 5. Trailing-slash directory path rejected for both outbox and audit.
        let trailing_dir = PathBuf::from(format!("{}/", dir.path.display()));
        let trailing_outbox = build_test_config("127.0.0.1:0", &trailing_dir, None, false, false);
        assert!(matches!(
            ServerRuntimeAssembly::check_config(&trailing_outbox, &secrets),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(matches!(
            ServerRuntimeAssembly::build(&trailing_outbox, secrets.clone()),
            Err(AginixError::InvalidRequest(_))
        ));

        let trailing_audit = build_test_config(
            "127.0.0.1:0",
            &outbox_path,
            Some(&trailing_dir),
            false,
            false,
        );
        assert!(matches!(
            ServerRuntimeAssembly::check_config(&trailing_audit, &secrets),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(matches!(
            ServerRuntimeAssembly::build(&trailing_audit, secrets),
            Err(AginixError::InvalidRequest(_))
        ));
        assert!(
            !outbox_lock.exists(),
            "build must reject trailing-slash audit path before opening outbox"
        );
    }

    #[test]
    fn built_server_into_router_returns_validated_config_and_keeps_locks_alive() {
        let _key_guard = crate::observability::lock_redaction_key_write_blocking();
        let dir = TempDir::new("into-handler");
        let outbox_path = dir.join("revoke-outbox.log");
        let audit_path = dir.join("audit.log");
        let outbox_lock = dir.join("revoke-outbox.log.lock");
        let audit_lock = dir.join("audit.log.lock");

        let config = build_test_config("127.0.0.1:0", &outbox_path, Some(&audit_path), false, true);
        let built = ServerRuntimeAssembly::build(&config, test_secrets()).expect("build server");

        let (http_config, router) = built.into_router();
        assert_eq!(
            http_config.bind_addr,
            "127.0.0.1:0".parse().expect("bind addr")
        );
        assert!(
            outbox_lock.exists(),
            "outbox lock must remain held while extracted router is alive"
        );
        assert!(
            audit_lock.exists(),
            "audit lock must remain held while extracted router is alive"
        );
        drop(router);
        assert!(
            !outbox_lock.exists(),
            "outbox lock must be released when extracted router drops"
        );
        assert!(
            !audit_lock.exists(),
            "audit lock must be released when extracted router drops"
        );
    }

    #[test]
    fn duplicate_symmetric_keys_fail_closed_in_check_config_and_build() {
        let _key_guard = crate::observability::lock_redaction_key_write_blocking();
        let dir = TempDir::new("duplicate-keys");
        let outbox_path = dir.join("revoke-outbox.log");
        let outbox_lock = dir.join("revoke-outbox.log.lock");
        let config = build_test_config("127.0.0.1:0", &outbox_path, None, false, false);

        let duplicate_cases = [
            // state_hmac == state_aes
            (hex_key(0x11), hex_key(0x11), hex_key(0x33), hex_key(0x44)),
            // session_hmac == session_aes
            (hex_key(0x11), hex_key(0x22), hex_key(0x33), hex_key(0x33)),
            // state_hmac == session_aes
            (hex_key(0x11), hex_key(0x22), hex_key(0x33), hex_key(0x11)),
        ];

        for (state_hmac, state_aes, session_hmac, session_aes) in duplicate_cases {
            let dup_secrets = EnvFileSecretProvider::with_env_overrides([
                ("TEST_SEARCH_KEY", "search-ok".to_owned()),
                ("TEST_REDIS_PASS", "redis-ok".to_owned()),
                ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
                ("TEST_STATE_HMAC_KEY", state_hmac),
                ("TEST_STATE_AES_KEY", state_aes),
                ("TEST_SESSION_HMAC_KEY", session_hmac),
                ("TEST_SESSION_AES_KEY", session_aes),
            ]);

            let check_err = ServerRuntimeAssembly::check_config(&config, &dup_secrets)
                .expect_err("duplicate symmetric keys must fail check_config");
            assert!(
                matches!(
                    check_err,
                    AginixError::InvalidRequest(ref msg)
                        if msg == "GitHub OAuth symmetric keys must be distinct"
                ),
                "unexpected check_config error: {check_err:?}"
            );

            let build_err = ServerRuntimeAssembly::build(&config, dup_secrets)
                .expect_err("duplicate symmetric keys must fail build");
            assert!(
                matches!(
                    build_err,
                    AginixError::InvalidRequest(ref msg)
                        if msg == "GitHub OAuth symmetric keys must be distinct"
                ),
                "unexpected build error: {build_err:?}"
            );
            assert!(
                !outbox_lock.exists(),
                "build must fail duplicate symmetric keys before creating outbox lock"
            );
        }
    }

    #[tokio::test]
    async fn stateless_k8s_config_passes_check_config_and_build_without_lock_files() {
        let _key_guard = crate::observability::lock_redaction_key_write().await;
        let dir = TempDir::new("stateless-k8s");
        let toml = r#"
[server]
bind_addr = "127.0.0.1:0"
pre_drain_delay_secs = 5
drain_timeout_secs = 2
force_stop_timeout_secs = 1

[metrics]
enabled = true

[policy]
required_permission = "search:read"
max_iterations = 3
target_hits = 10
max_tasks = 16
max_candidates = 100
max_cost_units = 5000
max_input_tokens = 16384
max_output_tokens = 4096
max_concurrency = 4
max_query_bytes = 8192
max_limit = 50
max_response_bytes = 524288
max_timeout_secs = 20
require_grounding = true

[search]
endpoint = "https://search-backend.example.com/v1/query"
backend_name = "primary-search"
allowed_hosts = ["search-backend.example.com"]
secret_ref = "env:TEST_SEARCH_KEY"
max_page_items = 25
max_response_bytes = 524288
timeout_secs = 5
max_attempts = 3
http1_only = true
pool_idle_timeout_secs = 30

[redis]
topology = "cluster"
endpoints = ["rediss://redis-0.example.com:6379", "rediss://redis-1.example.com:6379"]
tls = true
username = "aginix"
password_secret_ref = "env:TEST_REDIS_PASS"
timeout_secs = 2

[redis.quota]
window_secs = 60
max_requests = 600
max_active = 32
reservation_ttl_secs = 120
key_prefix = "aginix:k8s:quota"

[github_oauth]
client_id = "Iv1.abcdef123456"
client_secret_ref = "env:TEST_GITHUB_SECRET"
redirect_uri = "https://search.example.com/auth/github/callback"
scopes = ["read:user", "read:org"]
state_ttl_secs = 300
session_ttl_secs = 3600
timeout_secs = 5
state_prefix = "aginix:oauth:state"
session_prefix = "aginix:oauth:session"
state_hmac_key_ref = "env:TEST_STATE_HMAC_KEY"
state_aes_key_ref = "env:TEST_STATE_AES_KEY"
session_hmac_key_ref = "env:TEST_SESSION_HMAC_KEY"
session_aes_key_ref = "env:TEST_SESSION_AES_KEY"
policy_version = "policy-v1"

[github_oauth.revoke_outbox]
backend = "redis"
key_prefix = "aginix:k8s:oauth"
poll_interval_ms = 500
batch_size = 8

[[github_oauth.organization_mappings]]
organization = "acme-eng"
tenant_id = "tenant-acme"
permissions = ["search:read"]
data_scopes = ["docs", "wiki"]

[audit]
redaction_hmac_key_ref = "env:TEST_REDACTION_HMAC_KEY"

[audit.http]
endpoint = "https://search-gateway.example.com/internal/v1/audit"
allowed_hosts = ["search-gateway.example.com"]
api_key_ref = "env:TEST_AUDIT_API_KEY"
timeout_secs = 5
max_response_bytes = 65536
http1_only = true
pool_idle_timeout_secs = 45
"#;

        let config = ServerConfig::from_toml_str(toml).expect("valid stateless K8s config");
        let audit_canary = "audit-canary-secret-505";
        let redaction_canary = hex_key(0x55);
        let secrets = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-canary-secret-101".to_owned()),
            ("TEST_REDIS_PASS", "redis-canary-secret-202".to_owned()),
            ("TEST_GITHUB_SECRET", "github-canary-secret-303".to_owned()),
            ("TEST_AUDIT_API_KEY", audit_canary.to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
            ("TEST_REDACTION_HMAC_KEY", redaction_canary.clone()),
        ]);

        // 1. Offline check_config passes without network or lock files.
        let report =
            ServerRuntimeAssembly::check_config(&config, &secrets).expect("offline check_config");
        assert!(report.audit_enabled);
        assert!(report.metrics_enabled);
        assert!(!report.synthesis_enabled);
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);

        // 2. Missing audit API key or malformed redaction HMAC key fails closed in check_config.
        let missing_audit_key = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-ok".to_owned()),
            ("TEST_REDIS_PASS", "redis-ok".to_owned()),
            ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
            ("TEST_REDACTION_HMAC_KEY", hex_key(0x55)),
        ]);
        assert!(ServerRuntimeAssembly::check_config(&config, &missing_audit_key).is_err());

        let bad_redaction_key = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-ok".to_owned()),
            ("TEST_REDIS_PASS", "redis-ok".to_owned()),
            ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
            ("TEST_AUDIT_API_KEY", audit_canary.to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
            ("TEST_REDACTION_HMAC_KEY", "not-32-bytes".to_owned()),
        ]);
        assert!(ServerRuntimeAssembly::check_config(&config, &bad_redaction_key).is_err());

        // Missing CA cert file for [audit.http] fails closed offline in check_config.
        let bad_ca_toml = toml.replace(
            "timeout_secs = 5\nmax_response_bytes = 65536",
            &format!(
                "ca_cert_path = \"{}\"\ntimeout_secs = 5\nmax_response_bytes = 65536",
                dir.join("missing-ca.pem").display()
            ),
        );
        let bad_ca_config = ServerConfig::from_toml_str(&bad_ca_toml).unwrap();
        assert!(ServerRuntimeAssembly::check_config(&bad_ca_config, &secrets).is_err());

        // 3. Build + bind spawns managed Redis revoke worker and shuts down/drops cleanly with zero locks.
        let built = ServerRuntimeAssembly::build(&config, secrets).expect("build stateless server");
        assert!(built.revoke_outbox_is_redis());
        assert!(built.audit_enabled());
        assert!(built.audit_sink().is_some());
        assert!(built.file_audit_sink().is_none());

        let debug_built = format!("{built:?}");
        assert!(!debug_built.contains(audit_canary));
        assert!(!debug_built.contains(&redaction_canary));
        assert!(debug_built.contains("revoke_outbox_is_redis: true"));

        let server = built.bind().await.expect("bind stateless server");
        assert!(format!("{server:?}").contains("background_worker_attached: true"));
        server.shutdown_handle().shutdown();
        drop(server);
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn into_router_with_worker_spawns_worker_for_redis_and_returns_none_for_file() {
        let _key_guard = crate::observability::lock_redaction_key_write().await;
        let dir = TempDir::new("into-router-worker");
        let outbox_path = dir.join("revoke-outbox.log");
        let file_config = build_test_config("127.0.0.1:0", &outbox_path, None, false, true);
        let file_built =
            ServerRuntimeAssembly::build(&file_config, test_secrets()).expect("build file server");
        let (_http_cfg, file_router, file_worker) = file_built.into_router_with_worker();
        assert!(
            file_worker.is_none(),
            "file outbox mode must not spawn a Redis revoke worker"
        );
        drop(file_router);

        let redis_toml = r#"
[server]
bind_addr = "127.0.0.1:0"

[policy]
required_permission = "search:read"

[search]
endpoint = "https://search-backend.example.com/v1/query"
backend_name = "primary-search"
allowed_hosts = ["search-backend.example.com"]
secret_ref = "env:TEST_SEARCH_KEY"

[redis]
topology = "standalone"
endpoints = ["rediss://redis.example.com:6379"]
tls = true
password_secret_ref = "env:TEST_REDIS_PASS"

[redis.quota]
window_secs = 60
max_requests = 600
max_active = 32
reservation_ttl_secs = 120
key_prefix = "aginix:k8s:quota"

[github_oauth]
client_id = "Iv1.abcdef123456"
client_secret_ref = "env:TEST_GITHUB_SECRET"
redirect_uri = "https://search.example.com/auth/github/callback"
state_hmac_key_ref = "env:TEST_STATE_HMAC_KEY"
state_aes_key_ref = "env:TEST_STATE_AES_KEY"
session_hmac_key_ref = "env:TEST_SESSION_HMAC_KEY"
session_aes_key_ref = "env:TEST_SESSION_AES_KEY"
policy_version = "policy-v1"

[github_oauth.revoke_outbox]
backend = "redis"
key_prefix = "aginix:embed:oauth"
poll_interval_ms = 500

[[github_oauth.organization_mappings]]
organization = "acme-eng"
tenant_id = "tenant-acme"
permissions = ["search:read"]
data_scopes = ["docs"]
"#;
        let redis_config = ServerConfig::from_toml_str(redis_toml).expect("valid redis config");
        let redis_built = ServerRuntimeAssembly::build(&redis_config, test_secrets())
            .expect("build redis server");
        let (http_cfg, redis_router, redis_worker) = redis_built.into_router_with_worker();
        assert_eq!(
            http_cfg.bind_addr,
            "127.0.0.1:0".parse().expect("bind addr")
        );
        let worker = redis_worker.expect("redis outbox mode must return spawned worker handle");
        let shutdown_token = worker.shutdown_token();
        assert!(!shutdown_token.is_cancelled());
        drop(worker);
        assert!(
            shutdown_token.is_cancelled(),
            "dropping returned worker handle must cancel the background worker cleanly"
        );
        drop(redis_router);
    }

    #[test]
    fn explicit_redaction_hmac_key_matching_oauth_key_fails_closed_in_check_config_and_build() {
        let _key_guard = crate::observability::lock_redaction_key_write_blocking();
        let dir = TempDir::new("dup-redaction-key");
        let outbox_path = dir.join("revoke-outbox.log");
        let audit_path = dir.join("audit.log");
        let outbox_lock = dir.join("revoke-outbox.log.lock");

        let mut config =
            build_test_config("127.0.0.1:0", &outbox_path, Some(&audit_path), false, false);
        config
            .audit
            .as_mut()
            .expect("audit section")
            .redaction_hmac_key_ref = Some("env:TEST_DUP_REDACTION_KEY".into());

        for reused_oauth_key in [hex_key(0x11), hex_key(0x22), hex_key(0x33), hex_key(0x44)] {
            let secrets = EnvFileSecretProvider::with_env_overrides([
                ("TEST_SEARCH_KEY", "search-ok".to_owned()),
                ("TEST_REDIS_PASS", "redis-ok".to_owned()),
                ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
                ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
                ("TEST_STATE_AES_KEY", hex_key(0x22)),
                ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
                ("TEST_SESSION_AES_KEY", hex_key(0x44)),
                ("TEST_DUP_REDACTION_KEY", reused_oauth_key),
            ]);

            let check_err = ServerRuntimeAssembly::check_config(&config, &secrets)
                .expect_err("reused OAuth key for redaction must fail check_config");
            assert!(matches!(
                check_err,
                AginixError::InvalidRequest(ref msg)
                    if msg == "audit redaction HMAC key must be distinct from GitHub OAuth symmetric keys"
            ));

            let build_err = ServerRuntimeAssembly::build(&config, secrets)
                .expect_err("reused OAuth key for redaction must fail build");
            assert!(matches!(
                build_err,
                AginixError::InvalidRequest(ref msg)
                    if msg == "audit redaction HMAC key must be distinct from GitHub OAuth symmetric keys"
            ));
            assert!(
                !outbox_lock.exists(),
                "build must fail before acquiring outbox lock"
            );
        }
    }

    #[test]
    fn failed_build_does_not_mutate_process_redaction_key() {
        let _key_guard = crate::observability::lock_redaction_key_write_blocking();
        let dir = TempDir::new("atomic-redaction-key");
        let outbox_path = dir.join("revoke-outbox.log");
        let audit_path = dir.join("audit.log");
        let outbox_lock = dir.join("revoke-outbox.log.lock");

        let mut config =
            build_test_config("127.0.0.1:0", &outbox_path, Some(&audit_path), false, false);
        config
            .audit
            .as_mut()
            .expect("audit section")
            .redaction_hmac_key_ref = Some("env:TEST_FAILED_BUILD_REDACTION_KEY".into());

        // Use a unique redaction key not used by any other test in the crate.
        let failed_key_hex = hex_key(0x9a);
        let secrets = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-ok".to_owned()),
            ("TEST_REDIS_PASS", "redis-ok".to_owned()),
            ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
            ("TEST_FAILED_BUILD_REDACTION_KEY", failed_key_hex),
        ]);
        let failed_key_bytes = secrets
            .resolve_key_32_ref("env:TEST_FAILED_BUILD_REDACTION_KEY")
            .expect("resolve failed key");

        // Hold the audit lock so build() fails after assemble_core succeeds.
        let _existing_audit = FileAuditSink::open(&audit_path).expect("hold audit lock");
        assert!(ServerRuntimeAssembly::build(&config, secrets).is_err());
        assert!(
            !outbox_lock.exists(),
            "outbox lock must be released on failed build"
        );
        assert_ne!(
            crate::observability::redact_identifier("failed-build-canary"),
            crate::observability::redact_identifier_with_key(
                "failed-build-canary",
                &failed_key_bytes
            ),
            "failed build must never mutate the process-global redaction HMAC key"
        );
    }

    #[test]
    fn api_key_hmac_key_matching_oauth_or_redaction_key_fails_closed_in_check_config_and_build() {
        let _key_guard = crate::observability::lock_redaction_key_write_blocking();
        let dir = TempDir::new("dup-api-key-hmac");
        let outbox_path = dir.join("revoke-outbox.log");
        let audit_path = dir.join("audit.log");

        let mut config =
            build_test_config("127.0.0.1:0", &outbox_path, Some(&audit_path), false, false);
        config
            .audit
            .as_mut()
            .expect("audit section")
            .redaction_hmac_key_ref = Some("env:TEST_REDACTION_KEY".into());
        config.control_plane = Some(crate::ControlPlaneSectionConfig {
            endpoint: "https://search-gateway.example.com/internal/v1/control-plane/snapshot"
                .into(),
            allowed_hosts: vec!["search-gateway.example.com".into()],
            api_key_ref: "env:TEST_CP_KEY".into(),
            api_key_hmac_key_ref: Some("env:TEST_API_KEY_HMAC".into()),
            provider_secrets_aes_key_ref: None,
            sync_interval_secs: 5,
            timeout_secs: 5,
            ca_cert_path: None,
        });

        // Colliding with any of the 4 OAuth keys or the redaction key must fail closed.
        for reused in [
            hex_key(0x11),
            hex_key(0x22),
            hex_key(0x33),
            hex_key(0x44),
            hex_key(0x55),
        ] {
            let secrets = EnvFileSecretProvider::with_env_overrides([
                ("TEST_SEARCH_KEY", "search-ok".to_owned()),
                ("TEST_REDIS_PASS", "redis-ok".to_owned()),
                ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
                ("TEST_CP_KEY", "cp-ok".to_owned()),
                ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
                ("TEST_STATE_AES_KEY", hex_key(0x22)),
                ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
                ("TEST_SESSION_AES_KEY", hex_key(0x44)),
                ("TEST_REDACTION_KEY", hex_key(0x55)),
                ("TEST_API_KEY_HMAC", reused),
            ]);
            let check_err = ServerRuntimeAssembly::check_config(&config, &secrets)
                .expect_err("duplicate API key HMAC material must fail check_config");
            assert!(matches!(
                check_err,
                AginixError::InvalidRequest(ref msg)
                    if msg == "API key HMAC key must be distinct from OAuth symmetric keys and audit redaction HMAC key"
            ));
            assert!(ServerRuntimeAssembly::build(&config, secrets).is_err());
        }

        // Distinct 32-byte key passes check_config and build cleanly.
        let distinct_secrets = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-ok".to_owned()),
            ("TEST_REDIS_PASS", "redis-ok".to_owned()),
            ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
            ("TEST_CP_KEY", "cp-ok".to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
            ("TEST_REDACTION_KEY", hex_key(0x55)),
            ("TEST_API_KEY_HMAC", hex_key(0x66)),
        ]);
        ServerRuntimeAssembly::check_config(&config, &distinct_secrets)
            .expect("distinct API key HMAC must pass check_config");

        // provider_secrets_aes_key_ref must be distinct from all OAuth, redaction, and API key HMAC keys.
        config
            .control_plane
            .as_mut()
            .expect("control plane")
            .provider_secrets_aes_key_ref = Some("env:TEST_PROVIDER_AES".into());
        for reused in [
            hex_key(0x11),
            hex_key(0x22),
            hex_key(0x33),
            hex_key(0x44),
            hex_key(0x55),
            hex_key(0x66),
        ] {
            let secrets = EnvFileSecretProvider::with_env_overrides([
                ("TEST_SEARCH_KEY", "search-ok".to_owned()),
                ("TEST_REDIS_PASS", "redis-ok".to_owned()),
                ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
                ("TEST_CP_KEY", "cp-ok".to_owned()),
                ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
                ("TEST_STATE_AES_KEY", hex_key(0x22)),
                ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
                ("TEST_SESSION_AES_KEY", hex_key(0x44)),
                ("TEST_REDACTION_KEY", hex_key(0x55)),
                ("TEST_API_KEY_HMAC", hex_key(0x66)),
                ("TEST_PROVIDER_AES", reused),
            ]);
            assert!(
                ServerRuntimeAssembly::check_config(&config, &secrets).is_err(),
                "duplicate provider_secrets_aes_key_ref must fail closed"
            );
        }
        let distinct_with_aes = EnvFileSecretProvider::with_env_overrides([
            ("TEST_SEARCH_KEY", "search-ok".to_owned()),
            ("TEST_REDIS_PASS", "redis-ok".to_owned()),
            ("TEST_GITHUB_SECRET", "github-ok".to_owned()),
            ("TEST_CP_KEY", "cp-ok".to_owned()),
            ("TEST_STATE_HMAC_KEY", hex_key(0x11)),
            ("TEST_STATE_AES_KEY", hex_key(0x22)),
            ("TEST_SESSION_HMAC_KEY", hex_key(0x33)),
            ("TEST_SESSION_AES_KEY", hex_key(0x44)),
            ("TEST_REDACTION_KEY", hex_key(0x55)),
            ("TEST_API_KEY_HMAC", hex_key(0x66)),
            ("TEST_PROVIDER_AES", hex_key(0x77)),
        ]);
        ServerRuntimeAssembly::check_config(&config, &distinct_with_aes)
            .expect("distinct provider_secrets_aes_key_ref must pass check_config");
    }

    #[test]
    fn dynamic_oidc_secret_ref_is_collision_free_and_valid_secret_ref() {
        let dash = dynamic_oidc_secret_ref("acme-sso");
        let under = dynamic_oidc_secret_ref("acme_sso");
        let upper = dynamic_oidc_secret_ref("ACME-SSO");
        assert_ne!(dash, under);
        assert_ne!(dash, upper);
        assert_ne!(under, upper);
        assert!(crate::SecretRef::parse(&dash).is_ok());
        assert!(crate::SecretRef::parse(&under).is_ok());
        assert!(crate::SecretRef::parse(&dynamic_oidc_secret_ref(&"a".repeat(64))).is_ok());
    }
}
