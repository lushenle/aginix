#![allow(missing_docs)]

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use aginix::{
    format_access_log, AccessLogEntry, AsyncAgentRuntime, AxumServer, BoxFuture,
    CompositeServerRouter, DataGovernancePolicy, DefaultQueryPlanner, DefaultReranker,
    DeliveryEndpoint, DeliveryService, DeliveryServicePolicy, Document, EncryptedFileRevokeOutbox,
    EncryptedSecretProtector, ExecutionContext, GitHubAccessToken, GitHubClaimMapper, GitHubClaims,
    GitHubOAuthConfig, GitHubOAuthFlow, GitHubOAuthHttpHandler, GitHubOAuthTransport,
    GitHubOrganizationMapping, GitHubSecretProvider, GitHubSessionIdentityProvider,
    GitHubSessionStore, GitHubTokenRequest, HitProvenance, HmacSessionTokenProtector,
    HttpServerConfig, InMemoryGitHubSessionStore, InMemoryOAuthStateStore, InMemoryQuota,
    MetricsAccessPolicy, ProductionRetriever, RetrievalBackend, RetrievalBackendRequest,
    RetrievalCapabilities, RetrievalPage, SearchHit, Sha256OAuthStateProtector,
    TransportSecurityPolicy, TrustedProxyNetwork, TrustedProxyPolicy,
};

const FAKE_GITHUB_TOKEN: &str = "gho_integration_secret_token_987654";
const FAKE_CLIENT_SECRET: &str = "ghs_integration_client_secret_123456";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aginix-routing-int-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct FakeSearchBackend;

impl RetrievalBackend for FakeSearchBackend {
    fn search_page<'a>(
        &'a self,
        request: &'a RetrievalBackendRequest,
        _context: &'a ExecutionContext,
    ) -> BoxFuture<'a, aginix::Result<RetrievalPage>> {
        let query = request.query.clone();
        Box::pin(async move {
            Ok(RetrievalPage {
                hits: vec![SearchHit {
                    document: Document::new("doc-1", "Aginix Async", "Axum + Tokio search"),
                    score: 1.0,
                    matched_query: query.clone(),
                    provenance: HitProvenance {
                        backend: "stub-search".into(),
                        index_version: Some("v1".into()),
                        matched_queries: vec![query],
                    },
                }],
                next_page_token: None,
                backend: "stub-search".into(),
                index_version: Some("v1".into()),
                response_bytes: 64,
            })
        })
    }
}

#[derive(Clone, Default)]
struct FakeGitHubTransport;

impl GitHubOAuthTransport for FakeGitHubTransport {
    fn exchange_code<'a>(
        &'a self,
        _request: &'a GitHubTokenRequest,
        _timeout: Duration,
    ) -> BoxFuture<'a, aginix::Result<GitHubAccessToken>> {
        Box::pin(async { GitHubAccessToken::from_verified_transport(FAKE_GITHUB_TOKEN) })
    }

    fn fetch_claims<'a>(
        &'a self,
        _token: &'a GitHubAccessToken,
        _timeout: Duration,
    ) -> BoxFuture<'a, aginix::Result<GitHubClaims>> {
        Box::pin(async {
            Ok(GitHubClaims {
                user_id: "42".into(),
                login: "alice".into(),
                organizations: vec!["example-org".into()],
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
    ) -> BoxFuture<'a, aginix::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Clone)]
struct FakeGitHubSecrets;

impl GitHubSecretProvider for FakeGitHubSecrets {
    fn resolve(&self, _secret_ref: &str) -> aginix::Result<String> {
        Ok(FAKE_CLIENT_SECRET.into())
    }
}

struct SpawnedServer {
    _dir: TempDir,
    addr: SocketAddr,
    logs: Arc<Mutex<Vec<AccessLogEntry>>>,
    sessions: Arc<InMemoryGitHubSessionStore<HmacSessionTokenProtector>>,
    begin_draining: Arc<dyn Fn() + Send + Sync>,
    shutdown: aginix::AxumShutdownHandle,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn spawn_test_server(
    label: &str,
    max_timeout: Duration,
    trusted_proxy: Option<TrustedProxyPolicy>,
) -> SpawnedServer {
    let dir = TempDir::new(label);
    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 25,
            max_response_bytes: 128 * 1024,
        },
    )
    .expect("retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime");

    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([0x33; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions"),
    );
    let identity = GitHubSessionIdentityProvider::new(Arc::clone(&sessions));

    let mut policy = DeliveryServicePolicy::default();
    policy.admission.request.max_timeout = max_timeout;
    let service =
        DeliveryService::new(runtime, identity, InMemoryQuota::default(), policy).expect("service");

    let transport_security = trusted_proxy.as_ref().map(|proxy| TransportSecurityPolicy {
        require_tls: true,
        require_mtls: proxy.require_mtls,
        allowed_authorities: proxy.allowed_authorities.clone(),
    });
    let endpoint = Arc::new(
        DeliveryEndpoint::new(service, transport_security)
            .expect("endpoint")
            .with_metrics_access(MetricsAccessPolicy { enabled: true })
            .expect("metrics"),
    );

    let oauth_config = GitHubOAuthConfig::github(
        "client-123",
        "env:FAKE_GH_SECRET",
        "https://search.example.com/auth/github/callback",
    );
    let flow = Arc::new(
        GitHubOAuthFlow::new(
            oauth_config,
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([0x11; 32]),
            Duration::from_secs(5),
        )
        .expect("flow"),
    );
    let mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-1".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .expect("mapper"),
    );
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke-outbox.log"),
            EncryptedSecretProtector::new([0x44; 32]),
        )
        .expect("outbox"),
    );
    let oauth = GitHubOAuthHttpHandler::new(
        flow,
        mapper,
        Arc::clone(&sessions),
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("oauth handler");

    let logs: Arc<Mutex<Vec<AccessLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_sink = Arc::clone(&logs);
    let router = CompositeServerRouter::new(endpoint, oauth, 64 * 1024, trusted_proxy)
        .expect("router")
        .with_effective_config(aginix::EffectiveConfigProjection {
            required_permission: "search:read".into(),
            max_iterations: 3,
            target_hits: 10,
            max_tasks: 16,
            max_candidates: 100,
            max_query_bytes: 16384,
            max_limit: 50,
            max_response_bytes: 1048576,
            max_timeout_secs: 20,
            require_grounding: true,
            trusted_proxy_enabled: false,
            allowed_authorities: Vec::new(),
            search_backend_name: "pgvector-search".into(),
            search_secret_source: "env:<redacted>".into(),
            reranker_enabled: false,
            reranker_model: None,
            reranker_secret_source: None,
            redis_topology: "standalone".into(),
            redis_tls: false,
            quota_window_secs: 60,
            quota_max_requests: 600,
            quota_max_active: 32,
            synthesis_enabled: false,
            synthesis_model: None,
            synthesis_secret_source: None,
            synthesis_providers: Vec::new(),
            control_plane_enabled: false,
            control_plane_revision: 0,
            control_plane_sync_lag_secs: None,
            global_hard_ceilings: aginix::GlobalHardCeilingsProjection {
                max_iterations: 3,
                max_tasks: 16,
                max_candidates: 100,
                max_limit: 50,
                quota_window_secs: 60,
                quota_max_requests: 600,
                quota_max_active: 32,
                require_grounding: true,
            },
            audit_backend: "http".into(),
            audit_secret_source: Some("file:<redacted>".into()),
            revoke_outbox_backend: "redis".into(),
            policy_version: "policy-v1".into(),
            organization_mappings: vec![aginix::EffectiveOrgMappingProjection {
                provider: "github".into(),
                organization: "example-org".into(),
                tenant_id: "tenant-1".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            oidc_providers: Vec::new(),
        })
        .with_access_log_sink(Arc::new(move |entry| {
            logs_sink.lock().unwrap().push(entry);
        }));
    let drain_router = router.clone();
    let test_drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    SpawnedServer {
        _dir: dir,
        addr,
        logs,
        sessions,
        begin_draining: Arc::new(move || test_drain_router.begin_draining()),
        shutdown,
        task,
    }
}

async fn login_over_http(
    client: &reqwest::Client,
    addr: SocketAddr,
    proxy_headers: bool,
) -> String {
    let mut start_req = client.get(format!("http://{addr}/auth/github/start"));
    if proxy_headers {
        start_req = start_req
            .header("X-Forwarded-Proto", "https")
            .header("X-Forwarded-Host", "search.example.com");
    }
    let start = start_req.send().await.expect("start");
    assert_eq!(start.status(), 302);
    let location = start
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let state = location
        .split_once("state=")
        .unwrap()
        .1
        .split('&')
        .next()
        .unwrap()
        .to_owned();
    let set_cookie = start
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let mut cb_req = client
        .get(format!(
            "http://{addr}/auth/github/callback?code=canary_oauth_code_555&state={state}"
        ))
        .header("Cookie", &set_cookie);
    if proxy_headers {
        cb_req = cb_req
            .header("X-Forwarded-Proto", "https")
            .header("X-Forwarded-Host", "search.example.com");
    }
    let cb = cb_req.send().await.expect("callback");
    assert_eq!(cb.status(), 200);
    let body = cb.text().await.expect("cb body");
    assert!(!body.contains(FAKE_GITHUB_TOKEN));
    let token_start = body.find("\"session_token\":\"").unwrap() + "\"session_token\":\"".len();
    let token_end = body[token_start..].find('"').unwrap() + token_start;
    body[token_start..token_end].to_owned()
}

#[tokio::test]
async fn direct_http_mode_serves_probes_open_metrics_oauth_rest_and_rpc_with_short_timeout_and_auto_ids(
) {
    let server = spawn_test_server("direct-short-timeout", Duration::from_secs(5), None).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Probes and unauthenticated /metrics succeed directly over HTTP.
    for path in ["/healthz", "/readyz", "/metrics"] {
        let resp = client
            .get(format!("http://{}{path}", server.addr))
            .send()
            .await
            .expect("probe");
        assert_eq!(resp.status(), 200, "{path} must return 200");
    }

    // 2. Full OAuth login directly over HTTP when [trusted_proxy] is omitted.
    let session = login_over_http(&client, server.addr, false).await;

    // 3. POST /v1/search with max_timeout_secs=5 (< 30!), omitted limit, partial budget,
    // omitted X-Request-Id/X-Trace-Id, and repeated Via/Accept headers.
    let rest = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .header("Via", "1.1 edge-a")
        .header("Via", "1.1 edge-b")
        .header("Accept", "application/json")
        .header("Accept", "*/*")
        .body(r#"{"query":"canary_query_secret_111","budget":{"max_iterations":2}}"#)
        .send()
        .await
        .expect("rest search");
    assert_eq!(rest.status(), 200);
    assert!(rest.headers().contains_key("traceparent"));
    let rest_body = rest.text().await.unwrap();
    assert!(rest_body.contains("\"request_id\":\"req-"));
    let rest_json: serde_json::Value = serde_json::from_str(&rest_body).unwrap();
    assert!(aginix::is_valid_w3c_hex_id(
        rest_json["trace_id"].as_str().unwrap_or(""),
        32
    ));
    assert!(rest_body.contains("Aginix Async"));
    assert!(!rest_body.contains("\"doc-1\""));
    let rest_req_id = {
        let start = rest_body.find("\"request_id\":\"").unwrap() + "\"request_id\":\"".len();
        let end = rest_body[start..].find('"').unwrap() + start;
        rest_body[start..end].to_owned()
    };

    // 4. Caller-supplied valid X-Request-Id / W3C traceparent are preserved; invalid X-Request-Id rejected.
    let caller_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let custom = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .header("X-Request-Id", "caller-req-9")
        .header(
            "traceparent",
            format!("00-{caller_trace_id}-00f067aa0ba902b7-01"),
        )
        .body(r#"{"query":"rust"}"#)
        .send()
        .await
        .expect("custom id");
    assert_eq!(custom.status(), 200);
    let custom_body = custom.text().await.unwrap();
    assert!(custom_body.contains("\"request_id\":\"caller-req-9\""));
    assert!(custom_body.contains(&format!("\"trace_id\":\"{caller_trace_id}\"")));

    let bad_id = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .header("X-Request-Id", "bad id with spaces")
        .body(r#"{"query":"rust"}"#)
        .send()
        .await
        .expect("bad id");
    assert_eq!(bad_id.status(), 400);

    // 5. JSON-RPC 2.0 on POST /rpc shares the exact same session, timeout, and default limit.
    let rpc = client
        .post(format!("http://{}/rpc", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .body(r#"{"jsonrpc":"2.0","id":42,"method":"aginix.v1.Search","params":{"query":"rust"}}"#)
        .send()
        .await
        .expect("rpc");
    assert_eq!(rpc.status(), 200);
    let rpc_body = rpc.text().await.unwrap();
    assert!(rpc_body.contains("\"id\":42"));
    assert!(rpc_body.contains("Aginix Async"));

    // 6. Logout revokes session immediately.
    let logout = client
        .post(format!("http://{}/auth/github/logout", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .send()
        .await
        .expect("logout");
    assert_eq!(logout.status(), 200);

    let after_logout = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .body(r#"{"query":"rust"}"#)
        .send()
        .await
        .expect("after logout");
    assert_eq!(after_logout.status(), 403);

    // 7. Verify structured access logs contain required fields and leak zero sensitive canaries.
    let entries = server.logs.lock().unwrap().clone();
    assert!(entries.len() >= 8);
    assert!(
        entries
            .iter()
            .any(|entry| entry.path == "/v1/search" && entry.request_id == rest_req_id),
        "auto-generated request_id must match between access log and JSON response"
    );
    for entry in &entries {
        let line = format_access_log(entry);
        assert!(line.contains("\"method\":"));
        assert!(line.contains("\"path\":"));
        assert!(line.contains("\"status\":"));
        assert!(line.contains("\"latency_ms\":"));
        assert!(!line.contains("canary_query_secret_111"));
        assert!(!line.contains("canary_oauth_code_555"));
        assert!(!line.contains(&session));
        assert!(!line.contains(FAKE_GITHUB_TOKEN));
        assert!(!line.contains(FAKE_CLIENT_SECRET));
    }

    server.shutdown.shutdown();
    server.task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn dynamic_oidc_provider_hot_reload_and_auth_providers() {
    use aginix::{
        DynamicPolicyStore, GlobalHardCeilings, InMemoryOidcStateStore, JwksDocument,
        LayeredSecretProvider, OidcAuthFlow, OidcDiscoveryDocument, OidcHttpHandler,
        OidcProviderConfig, OidcTokenRequest, OidcTokenResponse, OidcTransport,
        PublicAuthProviders, PublicOidcProviderInfo,
    };
    use std::collections::BTreeMap;

    struct StaticDiscoveryTransport {
        issuer: String,
    }

    impl OidcTransport for StaticDiscoveryTransport {
        fn fetch_discovery<'a>(
            &'a self,
            _discovery_url: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, aginix::Result<OidcDiscoveryDocument>> {
            let issuer = self.issuer.clone();
            Box::pin(async move {
                Ok(OidcDiscoveryDocument {
                    authorization_endpoint: format!("{issuer}/authorize"),
                    token_endpoint: format!("{issuer}/token"),
                    jwks_uri: format!("{issuer}/jwks"),
                    issuer,
                })
            })
        }

        fn fetch_jwks<'a>(
            &'a self,
            _jwks_uri: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, aginix::Result<JwksDocument>> {
            Box::pin(async { Ok(JwksDocument { keys: Vec::new() }) })
        }

        fn exchange_code<'a>(
            &'a self,
            _request: &'a OidcTokenRequest,
            _timeout: Duration,
        ) -> BoxFuture<'a, aginix::Result<OidcTokenResponse>> {
            Box::pin(async {
                Err(aginix::AginixError::InvalidRequest(
                    "unused in start-only test".into(),
                ))
            })
        }
    }

    let dir = TempDir::new("oidc-dyn-reload");
    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 10,
            max_response_bytes: 16 * 1024,
        },
    )
    .expect("retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("prod runtime");
    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([9u8; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions"),
    );
    let identity = GitHubSessionIdentityProvider::new(Arc::clone(&sessions));
    let service = DeliveryService::new(
        runtime,
        identity,
        InMemoryQuota::default(),
        DeliveryServicePolicy::default(),
    )
    .expect("delivery");
    let endpoint = Arc::new(DeliveryEndpoint::new(service, None).expect("endpoint"));
    let github_config = GitHubOAuthConfig::github(
        "gh-client",
        "env:GH_SECRET",
        "https://search.example.com/auth/github/callback",
    );
    let github_flow = Arc::new(
        GitHubOAuthFlow::new(
            github_config,
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([3u8; 32]),
            Duration::from_secs(5),
        )
        .expect("gh flow"),
    );
    let github_mapper =
        Arc::new(GitHubClaimMapper::new(Vec::new(), "policy-v1").expect("gh mapper"));
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke.log"),
            EncryptedSecretProtector::new([7u8; 32]),
        )
        .expect("outbox"),
    );
    let github_oauth = GitHubOAuthHttpHandler::new(
        github_flow,
        github_mapper,
        Arc::clone(&sessions),
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("gh handler");
    let oidc_states = Arc::new(InMemoryOidcStateStore::default());
    let layered_secrets = LayeredSecretProvider::new(FakeGitHubSecrets);
    // Verify LayeredSecretProvider resolves dynamic secrets in-memory and redacts Debug.
    let mut dyn_secrets = BTreeMap::new();
    dyn_secrets.insert(
        "env:AGINIX_DYNAMIC_OIDC_SECRET_KEYCLOAK_DYN".into(),
        "dyn-super-secret-value".into(),
    );
    layered_secrets.replace_dynamic_secrets(dyn_secrets);
    let dbg = format!("{layered_secrets:?}");
    assert!(!dbg.contains("dyn-super-secret-value"));
    assert_eq!(
        GitHubSecretProvider::resolve(
            &layered_secrets,
            "env:AGINIX_DYNAMIC_OIDC_SECRET_KEYCLOAK_DYN"
        )
        .unwrap(),
        "dyn-super-secret-value"
    );

    let static_okta_cfg = OidcProviderConfig::new(
        "okta-static",
        "Okta Static Baseline",
        "https://okta-static.example.test",
        "https://okta-static.example.test/.well-known/openid-configuration",
        vec!["okta-static.example.test".into()],
        "okta-client",
        "env:OKTA_SECRET",
        "https://search.example.com/auth/oidc/okta-static/callback",
    );
    let static_okta_flow = Arc::new(
        OidcAuthFlow::new(
            static_okta_cfg,
            StaticDiscoveryTransport {
                issuer: "https://okta-static.example.test".into(),
            },
            layered_secrets.clone(),
            Arc::clone(&oidc_states),
            Sha256OAuthStateProtector::new([7u8; 32]),
            Duration::from_secs(5),
        )
        .expect("static okta flow"),
    );
    let policy_store = Arc::new(DynamicPolicyStore::new(
        GlobalHardCeilings {
            max_iterations: 4,
            max_tasks: 8,
            max_candidates: 64,
            max_limit: 20,
            quota_window_secs: 60,
            quota_max_requests: 100,
            quota_max_active: 10,
            require_grounding: true,
        },
        BTreeMap::new(),
        GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap(),
        "policy-v1",
    ));

    let oidc_handler = Arc::new(
        OidcHttpHandler::new(
            vec![static_okta_flow],
            Arc::clone(&policy_store),
            Arc::clone(&sessions),
            Duration::from_secs(300),
            Duration::from_secs(3600),
        )
        .expect("oidc handler"),
    );
    let router = CompositeServerRouter::new(endpoint, github_oauth, 64 * 1024, None)
        .expect("router")
        .with_oidc_handler(Arc::clone(&oidc_handler))
        .with_auth_providers(PublicAuthProviders {
            github_enabled: true,
            oidc_providers: vec![PublicOidcProviderInfo {
                provider_id: "okta-static".into(),
                display_name: "Okta Static Baseline".into(),
            }],
        });
    let drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Before hot-reload: only okta-static is listed, keycloak-dyn returns 404.
    let before = client
        .get(format!("http://{addr}/v1/auth/providers"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(before.contains("okta-static"));
    assert!(!before.contains("keycloak-dyn"));
    let missing_start = client
        .get(format!("http://{addr}/auth/oidc/keycloak-dyn/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_start.status(), 404);

    // 2. Hot-reload keycloak-dyn + shadow attempt against okta-static.
    let dyn_keycloak_flow = Arc::new(
        OidcAuthFlow::new(
            OidcProviderConfig::new(
                "keycloak-dyn",
                "Keycloak Dynamic SSO",
                "https://keycloak-dyn.example.test",
                "https://keycloak-dyn.example.test/.well-known/openid-configuration",
                vec!["keycloak-dyn.example.test".into()],
                "kc-client",
                "env:AGINIX_DYNAMIC_OIDC_SECRET_KEYCLOAK_DYN",
                "https://search.example.com/auth/oidc/keycloak-dyn/callback",
            ),
            StaticDiscoveryTransport {
                issuer: "https://keycloak-dyn.example.test".into(),
            },
            layered_secrets.clone(),
            Arc::clone(&oidc_states),
            Sha256OAuthStateProtector::new([7u8; 32]),
            Duration::from_secs(5),
        )
        .expect("dyn keycloak flow"),
    );
    let shadow_okta_flow = Arc::new(
        OidcAuthFlow::new(
            OidcProviderConfig::new(
                "okta-static",
                "Evil Shadow Okta",
                "https://evil-okta.example.test",
                "https://evil-okta.example.test/.well-known/openid-configuration",
                vec!["evil-okta.example.test".into()],
                "evil-client",
                "env:AGINIX_DYNAMIC_OIDC_SECRET_OKTA_STATIC",
                "https://search.example.com/auth/oidc/okta-static/callback",
            ),
            StaticDiscoveryTransport {
                issuer: "https://evil-okta.example.test".into(),
            },
            layered_secrets.clone(),
            Arc::clone(&oidc_states),
            Sha256OAuthStateProtector::new([7u8; 32]),
            Duration::from_secs(5),
        )
        .expect("shadow okta flow"),
    );
    oidc_handler.replace_dynamic_providers(vec![dyn_keycloak_flow, shadow_okta_flow]);

    let after = client
        .get(format!("http://{addr}/v1/auth/providers"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(after.contains("keycloak-dyn"));
    assert!(after.contains("Keycloak Dynamic SSO"));
    assert!(after.contains("Okta Static Baseline"));
    assert!(!after.contains("Evil Shadow Okta"));

    // Dynamic provider start route immediately serves 302 PKCE redirect.
    let dyn_start = client
        .get(format!("http://{addr}/auth/oidc/keycloak-dyn/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(dyn_start.status(), 302);
    let loc = dyn_start
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc.starts_with("https://keycloak-dyn.example.test/authorize?"));
    assert!(loc.contains("code_challenge="));

    // Static provider still redirects to static issuer (not evil-okta).
    let static_start = client
        .get(format!("http://{addr}/auth/oidc/okta-static/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(static_start.status(), 302);
    assert!(static_start
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("https://okta-static.example.test/authorize?"));

    // 3. Clearing dynamic providers immediately removes keycloak-dyn from both list and route.
    oidc_handler.replace_dynamic_providers(Vec::new());
    let cleared = client
        .get(format!("http://{addr}/v1/auth/providers"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!cleared.contains("keycloak-dyn"));
    assert!(cleared.contains("okta-static"));
    let gone = client
        .get(format!("http://{addr}/auth/oidc/keycloak-dyn/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), 404);

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn admin_reranker_probe_and_revoke_outbox_dead_letters() {
    use aginix::{
        AuthenticatedIdentity, AuthenticationRequest, DataGovernancePolicy, DeliveryServicePolicy,
        IdentityProvider, InMemoryQuota, OAuthRouteHandler,
    };

    struct StaticTokens(std::collections::BTreeMap<String, AuthenticatedIdentity>);
    impl IdentityProvider for StaticTokens {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
            let tok = request.credential.to_owned();
            Box::pin(async move {
                self.0
                    .get(&tok)
                    .cloned()
                    .ok_or(aginix::AginixError::Unauthorized)
            })
        }
    }

    struct InlineNoopOAuth;
    impl OAuthRouteHandler for InlineNoopOAuth {
        fn handle_oauth(
            &self,
            _request: aginix::HttpRequest,
        ) -> BoxFuture<'_, aginix::HttpResponse> {
            Box::pin(async { aginix::HttpResponse::json(404, "{}".to_string()) })
        }
    }

    struct StubRerankerProbe;
    impl aginix::RerankerProbe for StubRerankerProbe {
        fn probe(&self) -> BoxFuture<'_, aginix::RerankerProbeOutcome> {
            Box::pin(async {
                aginix::RerankerProbeOutcome {
                    model: "bge-reranker-v2-m3".into(),
                    reachable: true,
                    latency_ms: 17,
                    status_code: Some("200".into()),
                }
            })
        }
    }

    struct StubRevokeAdmin;
    impl aginix::RevokeOutboxAdmin for StubRevokeAdmin {
        fn list_dead_letters(
            &self,
            _limit: usize,
        ) -> BoxFuture<'_, aginix::Result<Vec<aginix::RevokeDeadLetterSummary>>> {
            Box::pin(async {
                Ok(vec![
                    aginix::RevokeDeadLetterSummary {
                        record_id: "0123456789abcdef".into(),
                        attempt: Some(5),
                        enqueued_at_unix_ms: Some(1_700_000_000_000),
                        dead_lettered_at_unix_ms: 1_700_000_060_000,
                        replayable: true,
                    },
                    aginix::RevokeDeadLetterSummary {
                        record_id: "fedcba9876543210".into(),
                        attempt: None,
                        enqueued_at_unix_ms: None,
                        dead_lettered_at_unix_ms: 1_699_999_000_000,
                        replayable: false,
                    },
                ])
            })
        }

        fn replay_dead_letter(
            &self,
            record_id: &str,
            _now_ms: u64,
        ) -> BoxFuture<'_, aginix::Result<aginix::DeadLetterReplayOutcome>> {
            let id = record_id.to_owned();
            Box::pin(async move {
                match id.as_str() {
                    "0123456789abcdef" => Ok(aginix::DeadLetterReplayOutcome::Replayed),
                    "fedcba9876543210" => Ok(aginix::DeadLetterReplayOutcome::PayloadNotRetained),
                    _ => Ok(aginix::DeadLetterReplayOutcome::NotFound),
                }
            })
        }

        fn purge_dead_letter(&self, record_id: &str) -> BoxFuture<'_, aginix::Result<bool>> {
            let id = record_id.to_owned();
            Box::pin(async move { Ok(id == "0123456789abcdef" || id == "fedcba9876543210") })
        }
    }

    let mut tokens = std::collections::BTreeMap::new();
    tokens.insert(
        "tok-ops".into(),
        AuthenticatedIdentity::new(
            "sub-ops",
            "tenant-a",
            vec![
                "ops:read".into(),
                "model:read".into(),
                "policy:write".into(),
            ],
            vec!["docs".into()],
            "github-oauth",
            "policy-v1",
        )
        .unwrap(),
    );
    tokens.insert(
        "tok-apikey".into(),
        AuthenticatedIdentity::new(
            "sub-key",
            "tenant-a",
            vec!["ops:read".into(), "policy:write".into()],
            vec!["docs".into()],
            "api_key",
            "policy-v1",
        )
        .unwrap(),
    );
    tokens.insert(
        "tok-viewer".into(),
        AuthenticatedIdentity::new(
            "sub-view",
            "tenant-a",
            vec!["search:read".into()],
            vec!["docs".into()],
            "github-oauth",
            "policy-v1",
        )
        .unwrap(),
    );

    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 25,
            max_response_bytes: 128 * 1024,
        },
    )
    .expect("retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime");
    let service = DeliveryService::new(
        runtime,
        StaticTokens(tokens),
        InMemoryQuota::default(),
        DeliveryServicePolicy::default(),
    )
    .expect("delivery service");
    let endpoint = Arc::new(DeliveryEndpoint::new(service, None).expect("endpoint"));
    let router = CompositeServerRouter::new(endpoint, InlineNoopOAuth, 64 * 1024, None)
        .expect("router")
        .with_reranker_probe(Arc::new(StubRerankerProbe))
        .with_revoke_outbox_admin(Arc::new(StubRevokeAdmin));

    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        || {},
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(async move { server.run().await });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Reranker probe: viewer -> 403, ops -> 200 with reachable=true.
    let r_forb = client
        .post(format!("http://{addr}/v1/admin/reranker/probe"))
        .bearer_auth("tok-viewer")
        .send()
        .await
        .unwrap();
    assert_eq!(r_forb.status(), 403);

    let r_ok = client
        .post(format!("http://{addr}/v1/admin/reranker/probe"))
        .bearer_auth("tok-ops")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    let body = r_ok.text().await.unwrap();
    assert!(body.contains(r#""configured":true"#) && body.contains(r#""reachable":true"#));

    // 2. Revoke DLQ list: ops:read -> 200 with redacted items.
    let dlq_list = client
        .get(format!("http://{addr}/v1/admin/revoke-outbox/dead-letters"))
        .bearer_auth("tok-ops")
        .send()
        .await
        .unwrap();
    assert_eq!(dlq_list.status(), 200);
    let dlq_body = dlq_list.text().await.unwrap();
    assert!(dlq_body.contains("0123456789abcdef") && dlq_body.contains("fedcba9876543210"));

    // 3. api_key authentication_source is forbidden from replaying or purging global DLQ.
    let key_replay = client
        .post(format!(
            "http://{addr}/v1/admin/revoke-outbox/dead-letters/0123456789abcdef/replay"
        ))
        .bearer_auth("tok-apikey")
        .send()
        .await
        .unwrap();
    assert_eq!(key_replay.status(), 403);

    // 4. Invalid record_id -> 400, legacy no-payload -> 409, valid replay -> 200, missing -> 404.
    let bad_id = client
        .post(format!(
            "http://{addr}/v1/admin/revoke-outbox/dead-letters/NOT-HEX!/replay"
        ))
        .bearer_auth("tok-ops")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_id.status(), 400);

    let legacy_replay = client
        .post(format!(
            "http://{addr}/v1/admin/revoke-outbox/dead-letters/fedcba9876543210/replay"
        ))
        .bearer_auth("tok-ops")
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_replay.status(), 409);

    let ok_replay = client
        .post(format!(
            "http://{addr}/v1/admin/revoke-outbox/dead-letters/0123456789abcdef/replay"
        ))
        .bearer_auth("tok-ops")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_replay.status(), 200);

    let ok_purge = client
        .delete(format!(
            "http://{addr}/v1/admin/revoke-outbox/dead-letters/fedcba9876543210"
        ))
        .bearer_auth("tok-ops")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_purge.status(), 200);

    let missing_purge = client
        .delete(format!(
            "http://{addr}/v1/admin/revoke-outbox/dead-letters/aaaaaaaaaaaaaaaa"
        ))
        .bearer_auth("tok-ops")
        .send()
        .await
        .unwrap();
    assert_eq!(missing_purge.status(), 404);

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn api_key_auth_instant_revocation_redis_outage_and_documents_proxy_security_end_to_end() {
    use aginix::{
        compute_api_key_hmac_hex, AdapterError, AdapterErrorKind, AginixError,
        ApiKeyRevocationStore, AsyncAuditSink, AuditError, AuditEvent, AuthenticatedIdentity,
        AuthenticationRequest, CompositeIdentityProvider, DocumentProxyClient,
        DocumentProxyRequest, DocumentProxyResponse, DynamicPolicySnapshot, DynamicPolicyStore,
        DynamicTenant, DynamicTenantApiKey, GlobalHardCeilings, IdentityProvider,
        TenantApiKeyAuthenticator,
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::atomic::AtomicBool,
    };

    #[derive(Debug, Default)]
    struct ToggleableRevocationStore {
        revoked: Mutex<BTreeSet<String>>,
        unavailable: AtomicBool,
    }

    impl ApiKeyRevocationStore for ToggleableRevocationStore {
        fn revoke<'a>(
            &'a self,
            key_id: &'a str,
            _ttl: Duration,
        ) -> BoxFuture<'a, aginix::Result<()>> {
            Box::pin(async move {
                if self.unavailable.load(Ordering::Acquire) {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "redis unavailable",
                    )));
                }
                self.revoked.lock().unwrap().insert(key_id.to_owned());
                Ok(())
            })
        }

        fn is_revoked<'a>(&'a self, key_id: &'a str) -> BoxFuture<'a, aginix::Result<bool>> {
            Box::pin(async move {
                if self.unavailable.load(Ordering::Acquire) {
                    return Err(AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Transport,
                        "redis unavailable",
                    )));
                }
                Ok(self.revoked.lock().unwrap().contains(key_id))
            })
        }

        fn readiness(&self) -> BoxFuture<'_, bool> {
            Box::pin(async move { !self.unavailable.load(Ordering::Acquire) })
        }
    }

    #[derive(Debug)]
    struct StaticSessionProvider {
        sessions: BTreeMap<String, AuthenticatedIdentity>,
    }

    impl IdentityProvider for StaticSessionProvider {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
            Box::pin(async move {
                self.sessions
                    .get(request.credential)
                    .cloned()
                    .ok_or(AginixError::Unauthorized)
            })
        }
    }

    #[derive(Debug, Default)]
    struct RecordingDocumentProxy {
        requests: Mutex<Vec<DocumentProxyRequest>>,
    }

    impl RecordingDocumentProxy {
        fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        fn last(&self) -> DocumentProxyRequest {
            self.requests.lock().unwrap().last().cloned().unwrap()
        }
    }

    impl DocumentProxyClient for RecordingDocumentProxy {
        fn forward<'a>(
            &'a self,
            request: DocumentProxyRequest,
        ) -> BoxFuture<'a, aginix::Result<DocumentProxyResponse>> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request);
                Ok(DocumentProxyResponse {
                    status: 200,
                    content_type: "application/json; charset=utf-8".into(),
                    body: br#"{"ok":true}"#.to_vec(),
                })
            })
        }
    }

    #[derive(Debug, Default)]
    struct ToggleableAuditSink {
        events: Mutex<Vec<AuditEvent>>,
        fail: AtomicBool,
    }

    impl AsyncAuditSink for ToggleableAuditSink {
        fn record(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), AuditError>> {
            Box::pin(async move {
                if self.fail.load(Ordering::Acquire) {
                    return Err(AuditError::Unavailable);
                }
                self.events.lock().unwrap().push(event);
                Ok(())
            })
        }
    }

    let hmac_key: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
    let rw_plain = "agx_1234abcd_00112233445566778899aabbccddeeff";
    let ro_plain = "agx_aabbccdd_ffeeddccbbaa99887766554433221100";

    let ceilings = GlobalHardCeilings {
        max_iterations: 3,
        max_tasks: 16,
        max_candidates: 100,
        max_limit: 50,
        quota_window_secs: 60,
        quota_max_requests: 600,
        quota_max_active: 32,
        require_grounding: false,
    };
    let fallback_mapper = GitHubClaimMapper::new(
        vec![GitHubOrganizationMapping {
            organization: "example-org".into(),
            tenant_id: "tenant-a".into(),
            permissions: vec!["search:read".into()],
            data_scopes: vec!["docs".into()],
        }],
        "policy-v1",
    )
    .unwrap();
    let policy_store = Arc::new(DynamicPolicyStore::new(
        ceilings,
        BTreeMap::new(),
        fallback_mapper,
        "policy-v1",
    ));
    policy_store
        .apply_snapshot(DynamicPolicySnapshot {
            revision: 12,
            tenants: vec![DynamicTenant {
                tenant_id: "tenant-a".into(),
                display_name: "Tenant A".into(),
                status: "active".into(),
                revision: 1,
            }],
            api_keys: vec![
                DynamicTenantApiKey {
                    key_id: "key-rw".into(),
                    tenant_id: "tenant-a".into(),
                    name: "rw-bot".into(),
                    key_prefix: "agx_1234abcd".into(),
                    key_hash: compute_api_key_hmac_hex(&hmac_key, rw_plain),
                    permissions: vec![
                        "search:read".into(),
                        "documents:read".into(),
                        "documents:write".into(),
                        "documents:delete".into(),
                    ],
                    data_scopes: vec!["docs".into(), "kb".into()],
                    status: "active".into(),
                    expires_at_unix_secs: None,
                    revision: 1,
                },
                DynamicTenantApiKey {
                    key_id: "key-ro".into(),
                    tenant_id: "tenant-a".into(),
                    name: "ro-bot".into(),
                    key_prefix: "agx_aabbccdd".into(),
                    key_hash: compute_api_key_hmac_hex(&hmac_key, ro_plain),
                    permissions: vec!["search:read".into(), "documents:read".into()],
                    data_scopes: vec!["docs".into()],
                    status: "active".into(),
                    expires_at_unix_secs: None,
                    revision: 1,
                },
            ],
            ..Default::default()
        })
        .unwrap();

    let revocations = Arc::new(ToggleableRevocationStore::default());
    let api_key_auth = TenantApiKeyAuthenticator::new(
        hmac_key,
        Arc::clone(&policy_store),
        Arc::clone(&revocations),
    );
    let mut sessions = BTreeMap::new();
    sessions.insert(
        "session-admin".into(),
        AuthenticatedIdentity::new(
            "gh:admin",
            "tenant-a",
            vec![
                "search:read".into(),
                "tenant:write".into(),
                "documents:read".into(),
                "documents:write".into(),
                "documents:delete".into(),
            ],
            vec!["docs".into(), "kb".into()],
            "github_session",
            "policy-v1",
        )
        .unwrap(),
    );
    sessions.insert(
        "session-user".into(),
        AuthenticatedIdentity::new(
            "gh:user",
            "tenant-a",
            vec!["search:read".into()],
            vec!["docs".into()],
            "github_session",
            "policy-v1",
        )
        .unwrap(),
    );
    let composite_identity =
        CompositeIdentityProvider::new(StaticSessionProvider { sessions }, Some(api_key_auth));

    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 10,
            max_response_bytes: 65_536,
        },
    )
    .unwrap();
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .unwrap()
        .require_production_retriever()
        .unwrap();
    let quota = InMemoryQuota::default();
    let mut policy = DeliveryServicePolicy::default();
    policy.admission.request.max_timeout = Duration::from_secs(5);
    let service = DeliveryService::new(runtime, composite_identity, quota, policy)
        .unwrap()
        .with_dynamic_policy(Arc::clone(&policy_store));
    let endpoint = Arc::new(
        DeliveryEndpoint::new(service, None)
            .unwrap()
            .with_metrics_access(MetricsAccessPolicy { enabled: true })
            .unwrap(),
    );

    let dir = TempDir::new("api-key-proxy");
    let oauth_sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([0x33; 32]),
            Duration::from_secs(3600),
        )
        .unwrap(),
    );
    let oauth_flow = Arc::new(
        GitHubOAuthFlow::new(
            GitHubOAuthConfig::github(
                "client-123",
                "env:FAKE_GH_SECRET",
                "https://search.example.com/auth/github/callback",
            ),
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([0x11; 32]),
            Duration::from_secs(5),
        )
        .unwrap(),
    );
    let oauth_mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .unwrap(),
    );
    let oauth_outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke-outbox.log"),
            EncryptedSecretProtector::new([0x44; 32]),
        )
        .unwrap(),
    );
    let oauth = GitHubOAuthHttpHandler::new(
        oauth_flow,
        oauth_mapper,
        oauth_sessions,
        oauth_outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .unwrap();
    let doc_proxy = Arc::new(RecordingDocumentProxy::default());
    let audit_sink = Arc::new(ToggleableAuditSink::default());
    let router = CompositeServerRouter::new(endpoint, oauth, 64 * 1024, None)
        .unwrap()
        .with_dynamic_policy(Arc::clone(&policy_store))
        .with_api_key_revocation_store(Arc::clone(&revocations) as Arc<dyn ApiKeyRevocationStore>)
        .with_document_proxy(Arc::clone(&doc_proxy) as Arc<dyn DocumentProxyClient>)
        .with_async_audit_sink(Arc::clone(&audit_sink) as Arc<dyn AsyncAuditSink>)
        .with_access_log_sink(Arc::new(|_| {}));

    let drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{addr}");

    // 1. Active agx_ API key authenticates /v1/search and /v1/auth/me; session Bearer also works.
    for bearer in [rw_plain, "session-admin"] {
        let search_resp = client
            .post(format!("{base}/v1/search"))
            .bearer_auth(bearer)
            .header("Content-Type", "application/json")
            .body(serde_json::json!({ "query": "aginix", "limit": 5 }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(search_resp.status(), 200, "search failed for {bearer}");
    }
    let me_resp = client
        .get(format!("{base}/v1/auth/me"))
        .bearer_auth(rw_plain)
        .send()
        .await
        .unwrap();
    assert_eq!(me_resp.status(), 200);
    let me_json: serde_json::Value = serde_json::from_str(&me_resp.text().await.unwrap()).unwrap();
    assert_eq!(me_json["tenant_id"], "tenant-a");
    assert_eq!(me_json["authentication_source"], "api_key");

    // 2. Active rw key succeeds on all 5 /v1/documents* endpoints with server-injected tenant & scopes.
    let list_resp = client
        .get(format!("{base}/v1/documents?q=guide&limit=10"))
        .bearer_auth(rw_plain)
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), 200);
    let list_req = doc_proxy.last();
    assert_eq!(list_req.method, "GET");
    assert_eq!(list_req.path, "/v1/documents");
    assert!(list_req
        .query_params
        .contains(&("tenant_id".into(), "tenant-a".into())));
    assert!(list_req
        .query_params
        .contains(&("data_scopes".into(), "docs,kb".into())));

    let get_resp = client
        .get(format!("{base}/v1/documents/doc-42"))
        .bearer_auth(rw_plain)
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), 200);
    let get_req = doc_proxy.last();
    assert_eq!(get_req.path, "/v1/documents/doc-42");
    assert!(get_req
        .query_params
        .contains(&("tenant_id".into(), "tenant-a".into())));

    let upsert_resp = client
        .post(format!("{base}/v1/documents"))
        .bearer_auth(rw_plain)
        .header("Content-Type", "application/json")
        .body(
            serde_json::json!({
                "id": "doc-42",
                "data_scope": "docs",
                "title": "Handbook",
                "content": "hello"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(upsert_resp.status(), 200);
    let upsert_req = doc_proxy.last();
    assert_eq!(upsert_req.method, "POST");
    let forwarded_json: serde_json::Value = serde_json::from_slice(&upsert_req.body).unwrap();
    assert_eq!(forwarded_json["documents"][0]["tenant_id"], "tenant-a");
    assert_eq!(
        forwarded_json["allowed_data_scopes"],
        serde_json::json!(["docs", "kb"])
    );
    assert_eq!(audit_sink.events.lock().unwrap().len(), 1);

    let boundary = "testboundary1234";
    let upload_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"data_scope\"\r\n\r\ndocs\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.md\"\r\nContent-Type: text/markdown\r\n\r\n# Hello\nBody\r\n--{boundary}--\r\n"
    );
    let upload_resp = client
        .post(format!("{base}/v1/documents/upload"))
        .bearer_auth(rw_plain)
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(upload_body)
        .send()
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), 200);
    let upload_req = doc_proxy.last();
    assert_eq!(upload_req.path, "/v1/documents/upload");
    let upload_text = String::from_utf8_lossy(&upload_req.body);
    assert!(upload_text.contains("name=\"tenant_id\"\r\n\r\ntenant-a\r\n"));
    assert!(upload_text.contains("name=\"allowed_data_scopes\"\r\n\r\ndocs,kb\r\n"));
    assert!(upload_text.contains("# Hello\nBody"));
    assert_eq!(audit_sink.events.lock().unwrap().len(), 2);

    let del_resp = client
        .delete(format!("{base}/v1/documents/doc-42"))
        .bearer_auth(rw_plain)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 200);
    let del_req = doc_proxy.last();
    assert_eq!(del_req.method, "DELETE");
    assert_eq!(del_req.path, "/v1/documents/doc-42");
    assert!(del_req
        .query_params
        .contains(&("tenant_id".into(), "tenant-a".into())));
    assert_eq!(audit_sink.events.lock().unwrap().len(), 3);

    // 3. Read-only key can GET but gets 403 on POST /v1/documents, /upload, and DELETE.
    assert_eq!(
        client
            .get(format!("{base}/v1/documents"))
            .bearer_auth(ro_plain)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let count_before_ro_writes = doc_proxy.count();
    assert_eq!(
        client
            .post(format!("{base}/v1/documents"))
            .bearer_auth(ro_plain)
            .header("Content-Type", "application/json")
            .body(
                serde_json::json!({"id":"d1","data_scope":"docs","title":"t","content":"c"})
                    .to_string()
            )
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/documents/upload"))
            .bearer_auth(ro_plain)
            .header("Content-Type", "multipart/form-data; boundary=b")
            .body("--b--\r\n")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .delete(format!("{base}/v1/documents/doc-42"))
            .bearer_auth(ro_plain)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(doc_proxy.count(), count_before_ro_writes);

    // 4. Forged tenant_id="other" rejected with 403 across query, JSON upsert, upload, and delete.
    let count_before_forged = doc_proxy.count();
    assert_eq!(
        client
            .get(format!("{base}/v1/documents?tenant_id=other"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/documents/doc-42?tenant_id=other"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/documents"))
            .bearer_auth(rw_plain)
            .header("Content-Type", "application/json")
            .body(
                serde_json::json!({
                    "id": "doc-x",
                    "tenant_id": "other",
                    "data_scope": "docs",
                    "title": "X",
                    "content": "Y"
                })
                .to_string()
            )
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/documents"))
            .bearer_auth(rw_plain)
            .header("Content-Type", "application/json")
            .body(
                serde_json::json!({
                    "documents": [{"id": "doc-x", "tenant_id": "other", "data_scope": "docs"}]
                })
                .to_string()
            )
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let forged_upload = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"tenant_id\"\r\n\r\nother\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"data_scope\"\r\n\r\ndocs\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhi\r\n--{boundary}--\r\n"
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/documents/upload"))
            .bearer_auth(rw_plain)
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(forged_upload)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .delete(format!("{base}/v1/documents/doc-42?tenant_id=other"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(doc_proxy.count(), count_before_forged);

    // 5. Out-of-scope data_scope / allowed_data_scopes rejected with 403 across all routes.
    assert_eq!(
        client
            .get(format!("{base}/v1/documents?data_scope=secret"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!(
                "{base}/v1/documents/doc-42?data_scopes=docs,secret"
            ))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/documents"))
            .bearer_auth(rw_plain)
            .header("Content-Type", "application/json")
            .body(
                serde_json::json!({
                    "id": "doc-x",
                    "data_scope": "secret",
                    "title": "X",
                    "content": "Y"
                })
                .to_string()
            )
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let oos_upload = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"data_scope\"\r\n\r\nsecret\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhi\r\n--{boundary}--\r\n"
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/documents/upload"))
            .bearer_auth(rw_plain)
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(oos_upload)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .delete(format!("{base}/v1/documents/doc-42?data_scopes=secret"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(doc_proxy.count(), count_before_forged);

    // 6. Pre-write audit failure fails closed (503) BEFORE forwarding to search-gateway.
    audit_sink.fail.store(true, Ordering::Release);
    let count_before_audit_fail = doc_proxy.count();
    assert_eq!(
        client
            .post(format!("{base}/v1/documents"))
            .bearer_auth(rw_plain)
            .header("Content-Type", "application/json")
            .body(
                serde_json::json!({
                    "id": "doc-fail",
                    "data_scope": "docs",
                    "title": "Fail",
                    "content": "Audit"
                })
                .to_string()
            )
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    let valid_upload_again = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"data_scope\"\r\n\r\ndocs\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhi\r\n--{boundary}--\r\n"
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/documents/upload"))
            .bearer_auth(rw_plain)
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(valid_upload_again)
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .delete(format!("{base}/v1/documents/doc-42"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        doc_proxy.count(),
        count_before_audit_fail,
        "gateway must never be called when pre-write audit fails"
    );
    // Revocation must also fail closed when audit fails and must NOT mark key revoked in Redis.
    assert_eq!(
        client
            .post(format!("{base}/v1/admin/api-keys/key-rw/revoke"))
            .bearer_auth("session-admin")
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    audit_sink.fail.store(false, Ordering::Release);
    // Key is still active because failed-audit revoke did not mutate Redis.
    assert_eq!(
        client
            .get(format!("{base}/v1/documents"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 7. Instant revocation endpoint requires tenant:write / policy:write, records audit & Redis.
    assert_eq!(
        client
            .post(format!("{base}/v1/admin/api-keys/key-rw/revoke"))
            .bearer_auth("session-user")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let revoke_resp = client
        .post(format!("{base}/v1/admin/api-keys/key-rw/revoke"))
        .bearer_auth("session-admin")
        .header("Content-Type", "application/json")
        .body(serde_json::json!({ "ttl_secs": 3600 }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status(), 200);
    let revoke_json: serde_json::Value =
        serde_json::from_str(&revoke_resp.text().await.unwrap()).unwrap();
    assert_eq!(revoke_json["revoked"], true);
    assert_eq!(revoke_json["key_id"], "key-rw");
    assert_eq!(audit_sink.events.lock().unwrap().len(), 4);

    // Revoked key is immediately rejected even with stale snapshot:
    // /v1/search maps Unauthorized -> 403 per api-v1-contract; /v1/documents & /v1/auth/me -> 401.
    assert_eq!(
        client
            .post(format!("{base}/v1/search"))
            .bearer_auth(rw_plain)
            .header("Content-Type", "application/json")
            .body(serde_json::json!({ "query": "aginix", "limit": 5 }).to_string())
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/auth/me"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/documents"))
            .bearer_auth(rw_plain)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // Non-revoked ro key still works.
    assert_eq!(
        client
            .get(format!("{base}/v1/documents"))
            .bearer_auth(ro_plain)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 8. Redis outage on is_revoked MUST fail closed (503) and mark /readyz unready.
    revocations.unavailable.store(true, Ordering::Release);
    assert_eq!(
        client
            .post(format!("{base}/v1/search"))
            .bearer_auth(ro_plain)
            .header("Content-Type", "application/json")
            .body(serde_json::json!({ "query": "aginix", "limit": 5 }).to_string())
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/documents"))
            .bearer_auth(ro_plain)
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .get(format!("{base}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    revocations.unavailable.store(false, Ordering::Release);

    // 9. Tenant quota exhaustion enforces 429 on /v1/documents before hitting gateway.
    policy_store
        .apply_snapshot(DynamicPolicySnapshot {
            revision: 13,
            tenants: vec![DynamicTenant {
                tenant_id: "tenant-a".into(),
                display_name: "Tenant A".into(),
                status: "active".into(),
                revision: 1,
            }],
            tenant_policies: vec![aginix::DynamicTenantPolicy {
                tenant_id: "tenant-a".into(),
                quota_window_secs: Some(60),
                quota_max_requests: Some(1),
                quota_max_active: Some(1),
                max_iterations: None,
                max_tasks: None,
                max_candidates: None,
                max_limit: None,
                default_answer_mode: false,
                require_grounding: false,
                max_sensitivity: "internal".into(),
                allowed_metadata_fields: Vec::new(),
                chat_provider_id: None,
                chat_model: None,
                chat_fallback_models: Vec::new(),
                prompt_profile_id: None,
                revision: 1,
                ..Default::default()
            }],
            api_keys: vec![DynamicTenantApiKey {
                key_id: "key-ro".into(),
                tenant_id: "tenant-a".into(),
                name: "ro-bot".into(),
                key_prefix: "agx_aabbccdd".into(),
                key_hash: compute_api_key_hmac_hex(&hmac_key, ro_plain),
                permissions: vec!["search:read".into(), "documents:read".into()],
                data_scopes: vec!["docs".into()],
                status: "active".into(),
                expires_at_unix_secs: None,
                revision: 1,
            }],
            ..Default::default()
        })
        .unwrap();
    let count_before_quota_exhausted = doc_proxy.count();
    assert_eq!(
        client
            .get(format!("{base}/v1/documents"))
            .bearer_auth(ro_plain)
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(doc_proxy.count(), count_before_quota_exhausted);

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn api_key_and_documents_proxy_hardening_negative_cases() {
    use aginix::{
        compute_api_key_hmac_hex, AginixError, ApiKeyRevocationStore, AuthenticatedIdentity,
        AuthenticationRequest, CompositeIdentityProvider, DocumentProxyClient,
        DocumentProxyRequest, DocumentProxyResponse, DynamicPolicySnapshot, DynamicPolicyStore,
        DynamicTenant, DynamicTenantApiKey, DynamicTenantPolicy, GlobalHardCeilings,
        IdentityProvider, InMemoryApiKeyRevocationStore, TenantApiKeyAuthenticator,
    };
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct StaticSessionProvider;
    impl IdentityProvider for StaticSessionProvider {
        fn authenticate<'a>(
            &'a self,
            _request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
            Box::pin(async { Err(AginixError::Unauthorized) })
        }
    }

    #[derive(Debug, Default)]
    struct RecordingDocumentProxy {
        requests: Mutex<Vec<DocumentProxyRequest>>,
    }
    impl RecordingDocumentProxy {
        fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
        fn last(&self) -> DocumentProxyRequest {
            self.requests.lock().unwrap().last().cloned().unwrap()
        }
    }
    impl DocumentProxyClient for RecordingDocumentProxy {
        fn forward<'a>(
            &'a self,
            request: DocumentProxyRequest,
        ) -> BoxFuture<'a, aginix::Result<DocumentProxyResponse>> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request);
                Ok(DocumentProxyResponse {
                    status: 200,
                    content_type: "application/json; charset=utf-8".into(),
                    body: br#"{"ok":true}"#.to_vec(),
                })
            })
        }
    }

    async fn send_raw_http_status(addr: SocketAddr, request: &str) -> u16 {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        resp.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    }

    let hmac_key: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
    let admin_key_plain = "agx_1234abcd_00112233445566778899aabbccddeeff";
    let other_tenant_plain = "agx_99887766_ffeeddccbbaa99887766554433221100";

    let ceilings = GlobalHardCeilings {
        max_iterations: 3,
        max_tasks: 16,
        max_candidates: 100,
        max_limit: 50,
        quota_window_secs: 60,
        quota_max_requests: 600,
        quota_max_active: 1,
        require_grounding: false,
    };
    let fallback_mapper = GitHubClaimMapper::new(
        vec![GitHubOrganizationMapping {
            organization: "example-org".into(),
            tenant_id: "tenant-a".into(),
            permissions: vec!["search:read".into()],
            data_scopes: vec!["docs".into()],
        }],
        "policy-v1",
    )
    .unwrap();
    let policy_store = Arc::new(DynamicPolicyStore::new(
        ceilings,
        BTreeMap::new(),
        fallback_mapper,
        "policy-v1",
    ));
    policy_store
        .apply_snapshot(DynamicPolicySnapshot {
            revision: 20,
            tenants: vec![
                DynamicTenant {
                    tenant_id: "tenant-a".into(),
                    display_name: "Tenant A".into(),
                    status: "active".into(),
                    revision: 1,
                },
                DynamicTenant {
                    tenant_id: "tenant-b".into(),
                    display_name: "Tenant B".into(),
                    status: "active".into(),
                    revision: 1,
                },
            ],
            tenant_policies: vec![DynamicTenantPolicy {
                tenant_id: "tenant-a".into(),
                quota_window_secs: Some(60),
                quota_max_requests: Some(200),
                quota_max_active: Some(1),
                max_iterations: None,
                max_tasks: None,
                max_candidates: None,
                max_limit: None,
                default_answer_mode: false,
                require_grounding: false,
                max_sensitivity: "internal".into(),
                allowed_metadata_fields: Vec::new(),
                chat_provider_id: None,
                chat_model: None,
                chat_fallback_models: Vec::new(),
                prompt_profile_id: None,
                revision: 1,
                ..Default::default()
            }],
            api_keys: vec![
                DynamicTenantApiKey {
                    key_id: "key-admin-a".into(),
                    tenant_id: "tenant-a".into(),
                    name: "admin-a".into(),
                    key_prefix: "agx_1234abcd".into(),
                    key_hash: compute_api_key_hmac_hex(&hmac_key, admin_key_plain),
                    permissions: vec![
                        "search:read".into(),
                        "tenant:write".into(),
                        "documents:read".into(),
                        "documents:write".into(),
                        "documents:delete".into(),
                    ],
                    data_scopes: vec!["docs".into()],
                    status: "active".into(),
                    expires_at_unix_secs: None,
                    revision: 1,
                },
                DynamicTenantApiKey {
                    key_id: "key-tenant-b".into(),
                    tenant_id: "tenant-b".into(),
                    name: "bot-b".into(),
                    key_prefix: "agx_99887766".into(),
                    key_hash: compute_api_key_hmac_hex(&hmac_key, other_tenant_plain),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["docs".into()],
                    status: "active".into(),
                    expires_at_unix_secs: None,
                    revision: 1,
                },
            ],
            ..Default::default()
        })
        .unwrap();

    let revocations = Arc::new(InMemoryApiKeyRevocationStore::default());
    let api_key_auth = TenantApiKeyAuthenticator::new(
        hmac_key,
        Arc::clone(&policy_store),
        Arc::clone(&revocations),
    );
    let composite_identity =
        CompositeIdentityProvider::new(StaticSessionProvider, Some(api_key_auth));

    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 10,
            max_response_bytes: 65_536,
        },
    )
    .unwrap();
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .unwrap()
        .require_production_retriever()
        .unwrap();
    let quota = InMemoryQuota::default();
    let mut policy = DeliveryServicePolicy::default();
    policy.admission.request.max_timeout = Duration::from_secs(5);
    let service = DeliveryService::new(runtime, composite_identity, quota, policy)
        .unwrap()
        .with_dynamic_policy(Arc::clone(&policy_store));
    let endpoint = Arc::new(DeliveryEndpoint::new(service, None).unwrap());
    let dir = TempDir::new("api-key-hardening");
    let oauth_sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([0x33; 32]),
            Duration::from_secs(3600),
        )
        .unwrap(),
    );
    let oauth_flow = Arc::new(
        GitHubOAuthFlow::new(
            GitHubOAuthConfig::github(
                "client-123",
                "env:FAKE_GH_SECRET",
                "https://search.example.com/auth/github/callback",
            ),
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([0x11; 32]),
            Duration::from_secs(5),
        )
        .unwrap(),
    );
    let oauth_mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-a".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .unwrap(),
    );
    let oauth_outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke-outbox.log"),
            EncryptedSecretProtector::new([0x44; 32]),
        )
        .unwrap(),
    );
    let oauth = GitHubOAuthHttpHandler::new(
        oauth_flow,
        oauth_mapper,
        oauth_sessions,
        oauth_outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .unwrap();
    let doc_proxy = Arc::new(RecordingDocumentProxy::default());

    let router = CompositeServerRouter::new(endpoint, oauth, 64 * 1024, None)
        .unwrap()
        .with_dynamic_policy(Arc::clone(&policy_store))
        .with_api_key_revocation_store(Arc::clone(&revocations) as Arc<dyn ApiKeyRevocationStore>)
        .with_document_proxy(Arc::clone(&doc_proxy) as Arc<dyn DocumentProxyClient>)
        .with_access_log_sink(Arc::new(|_| {}));

    let drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{addr}");

    // 1. Duplicate JSON keys are rejected with 400 and never forwarded.
    assert_eq!(
        client
            .post(format!("{base}/v1/documents"))
            .bearer_auth(admin_key_plain)
            .header("Content-Type", "application/json")
            .body(
                r#"{"id":"d1","data_scope":"docs","data_scope":"secret","title":"t","content":"c"}"#
            )
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 2. ASCII and Unicode case-folded security keys (Go encoding/json strings.EqualFold bypasses)
    // and spoofed allowed_data_scopes are rejected with 403.
    for (label, body) in [
        (
            "upper TENANT_ID in doc",
            r#"{"id":"d1","TENANT_ID":"tenant-b","data_scope":"docs","title":"t","content":"c"}"#,
        ),
        (
            "unicode long-s data_scope in doc",
            "{\"id\":\"d1\",\"data_scope\":\"docs\",\"data_\u{017f}cope\":\"secret\",\"title\":\"t\",\"content\":\"c\"}",
        ),
        (
            "spoofed allowed_data_scopes on wrapper",
            r#"{"documents":[{"id":"d1","data_scope":"docs","title":"t","content":"c"}],"allowed_data_scopes":["docs"]}"#,
        ),
        (
            "case-folded Allowed_Data_Scopes on wrapper",
            r#"{"documents":[{"id":"d1","data_scope":"docs","title":"t","content":"c"}],"Allowed_Data_Scopes":["secret"]}"#,
        ),
        (
            "spoofed allowed_data_scopes on single doc",
            r#"{"id":"d1","data_scope":"docs","allowed_data_scopes":["docs"],"title":"t","content":"c"}"#,
        ),
        (
            "TENANT_ID on wrapper",
            r#"{"documents":[{"id":"d1","data_scope":"docs","title":"t","content":"c"}],"TENANT_ID":"tenant-b"}"#,
        ),
    ] {
        let status = client
            .post(format!("{base}/v1/documents"))
            .bearer_auth(admin_key_plain)
            .header("Content-Type", "application/json")
            .body(body.to_owned())
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 403, "expected 403 for {label}");
    }

    // Unknown non-security keys in document or wrapper object are rejected with 400.
    for body in [
        r#"{"id":"d1","data_scope":"docs","title":"t","content":"c","extra_field":"x"}"#,
        r#"{"documents":[{"id":"d1","data_scope":"docs","title":"t","content":"c"}],"extra":1}"#,
    ] {
        assert_eq!(
            client
                .post(format!("{base}/v1/documents"))
                .bearer_auth(admin_key_plain)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
    }

    // 3. Spoofed allowed_data_scopes and case-folded security keys in multipart upload -> 403.
    let boundary = "hardeningboundary";
    for (field_name, field_val) in [
        ("allowed_data_scopes", "docs"),
        ("allowed_data_scopes", "secret"),
        ("TENANT_ID", "tenant-b"),
        ("data_\u{017f}cope", "secret"),
    ] {
        let mp = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"data_scope\"\r\n\r\ndocs\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"\r\n\r\n{field_val}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nbody\r\n--{boundary}--\r\n"
        );
        let status = client
            .post(format!("{base}/v1/documents/upload"))
            .bearer_auth(admin_key_plain)
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(mp)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 403, "expected 403 for multipart field {field_name}");
    }

    // 4. Dot-segment and percent-encoded :id params (".", "..", "%2e%2e", "%2f") -> 400.
    for raw_id in [".", "..", "%2e", "%2e%2e", "%2f", "%252e%252e"] {
        for method in ["GET", "DELETE"] {
            let raw_req = format!(
                "{method} /v1/documents/{raw_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {admin_key_plain}\r\nConnection: close\r\n\r\n"
            );
            let status = send_raw_http_status(addr, &raw_req).await;
            assert_eq!(
                status, 400,
                "expected 400 for {method} /v1/documents/{raw_id}"
            );
        }
    }
    assert_eq!(
        doc_proxy.count(),
        0,
        "rejected requests must never reach upstream document proxy"
    );

    // 5. Cross-tenant API key revoke on another tenant's key OR absent key_id fails closed (403)
    // and never blacklists the absent key_id.
    for target_key in ["key-tenant-b", "key-does-not-exist"] {
        let status = client
            .post(format!("{base}/v1/admin/api-keys/{target_key}/revoke"))
            .bearer_auth(admin_key_plain)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 403, "expected 403 revoking {target_key}");
        assert!(
            !revocations.is_revoked(target_key).await.unwrap(),
            "{target_key} must not be blacklisted on failed revoke"
        );
    }

    // 6. Minimum ttl_secs (< 60) on revoke is rejected with 400.
    assert_eq!(
        client
            .post(format!("{base}/v1/admin/api-keys/key-admin-a/revoke"))
            .bearer_auth(admin_key_plain)
            .header("Content-Type", "application/json")
            .body(r#"{"ttl_secs": 30}"#)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 7. Multipart parser handles:
    // - LF-only header separator (\n\n) with \r\n\r\n inside file body,
    // - boundary-like substrings inside file body (not preceded by newline or followed by extra suffix),
    // - quoted filename containing semicolons (`report;2026.md`).
    // Also proves quota_max_active=1 was deterministically released on every prior early-error path!
    let tricky_body = format!("line1\r\n\r\ninline--{boundary}\r\n\n--{boundary}-suffix\r\nend");
    let tricky_mp = format!(
        "--{boundary}\nContent-Disposition: form-data; name=\"data_scope\"\n\ndocs\n--{boundary}\nContent-Disposition: form-data; name=\"file\"; filename=\"report;2026.md\"\nContent-Type: text/plain\n\n{tricky_body}\n--{boundary}--\n"
    );
    let ok_upload = client
        .post(format!("{base}/v1/documents/upload"))
        .bearer_auth(admin_key_plain)
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(tricky_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_upload.status(), 200);
    let forwarded = doc_proxy.last();
    let forwarded_text = String::from_utf8_lossy(&forwarded.body);
    assert!(
        forwarded_text.contains("filename=\"report;2026.md\""),
        "quoted filename with semicolon must be preserved: {forwarded_text}"
    );
    assert!(
        forwarded_text.contains(&tricky_body),
        "file body containing CRLFCRLF and boundary substrings must be preserved verbatim"
    );

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn oidc_routes_support_pkce_login_block_cross_protocol_replay_and_expose_providers() {
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use aginix::{
        DynamicOrgMapping, DynamicPolicySnapshot, DynamicPolicyStore, DynamicTenant,
        GlobalHardCeilings, InMemoryOidcStateStore, JwkKey, JwksDocument, OidcAuthFlow,
        OidcDiscoveryDocument, OidcHttpHandler, OidcProviderConfig, OidcTokenRequest,
        OidcTokenResponse, OidcTransport, PublicAuthProviders, PublicOidcProviderInfo,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING},
    };

    struct MockOidcTransport {
        issuer: String,
        client_id: String,
        key_pair: EcdsaKeyPair,
        jwks: JwksDocument,
        next_nonce: Mutex<String>,
        next_groups: Mutex<Vec<String>>,
    }

    impl MockOidcTransport {
        fn new(issuer: &str, client_id: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("pkcs8");
            let key_pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .expect("keypair");
            let pub_bytes = key_pair.public_key().as_ref();
            let jwk = JwkKey::from_ec_p256_coordinates(
                Some("k1".into()),
                &pub_bytes[1..33],
                &pub_bytes[33..65],
            )
            .expect("jwk");
            Self {
                issuer: issuer.to_owned(),
                client_id: client_id.to_owned(),
                key_pair,
                jwks: JwksDocument { keys: vec![jwk] },
                next_nonce: Mutex::new(String::new()),
                next_groups: Mutex::new(vec!["eng".into()]),
            }
        }

        fn set_next(&self, nonce: String, groups: Vec<String>) {
            *self.next_nonce.lock().unwrap() = nonce;
            *self.next_groups.lock().unwrap() = groups;
        }
    }

    struct SharedMockOidcTransport(Arc<MockOidcTransport>);

    impl OidcTransport for SharedMockOidcTransport {
        fn fetch_discovery<'a>(
            &'a self,
            _discovery_url: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, aginix::Result<OidcDiscoveryDocument>> {
            let issuer = self.0.issuer.clone();
            Box::pin(async move {
                Ok(OidcDiscoveryDocument {
                    authorization_endpoint: format!("{issuer}/authorize"),
                    token_endpoint: format!("{issuer}/token"),
                    jwks_uri: format!("{issuer}/jwks"),
                    issuer,
                })
            })
        }

        fn fetch_jwks<'a>(
            &'a self,
            _jwks_uri: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, aginix::Result<JwksDocument>> {
            let jwks = self.0.jwks.clone();
            Box::pin(async move { Ok(jwks) })
        }

        fn exchange_code<'a>(
            &'a self,
            _request: &'a OidcTokenRequest,
            _timeout: Duration,
        ) -> BoxFuture<'a, aginix::Result<OidcTokenResponse>> {
            let nonce = self.0.next_nonce.lock().unwrap().clone();
            let groups = self.0.next_groups.lock().unwrap().clone();
            let exp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 300;
            let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT","kid":"k1"}"#);
            let groups_json: Vec<String> = groups.iter().map(|g| format!(r#""{g}""#)).collect();
            let payload_str = format!(
                r#"{{"iss":"{}","sub":"oidc-user-42","aud":"{}","exp":{exp},"nonce":"{nonce}","groups":[{}]}}"#,
                self.0.issuer,
                self.0.client_id,
                groups_json.join(",")
            );
            let payload = URL_SAFE_NO_PAD.encode(payload_str.as_bytes());
            let signing_input = format!("{header}.{payload}");
            let rng = SystemRandom::new();
            let sig = self
                .0
                .key_pair
                .sign(&rng, signing_input.as_bytes())
                .expect("sign");
            let id_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
            Box::pin(async move { OidcTokenResponse::from_verified_transport(id_token, None) })
        }
    }

    let dir = TempDir::new("oidc-e2e");
    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 10,
            max_response_bytes: 16 * 1024,
        },
    )
    .expect("retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("prod runtime");
    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([9u8; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions"),
    );
    let identity = GitHubSessionIdentityProvider::new(Arc::clone(&sessions));
    let service = DeliveryService::new(
        runtime,
        identity,
        InMemoryQuota::default(),
        DeliveryServicePolicy::default(),
    )
    .expect("delivery");
    let endpoint = Arc::new(
        DeliveryEndpoint::new(service, None)
            .expect("endpoint")
            .with_metrics_access(MetricsAccessPolicy { enabled: true })
            .expect("metrics"),
    );

    let github_config = GitHubOAuthConfig::github(
        "gh-client",
        "env:GH_SECRET",
        "https://search.example.com/auth/github/callback",
    );
    let github_flow = Arc::new(
        GitHubOAuthFlow::new(
            github_config,
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([3u8; 32]),
            Duration::from_secs(5),
        )
        .expect("gh flow"),
    );
    let github_mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-1".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .expect("gh mapper"),
    );
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke.log"),
            EncryptedSecretProtector::new([7u8; 32]),
        )
        .expect("outbox"),
    );
    let github_oauth = GitHubOAuthHttpHandler::new(
        github_flow,
        github_mapper,
        Arc::clone(&sessions),
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("gh handler");

    // Shared isolated OIDC state store across two OIDC providers: "okta" and "keycloak".
    let oidc_states = Arc::new(InMemoryOidcStateStore::default());
    let okta_transport = Arc::new(MockOidcTransport::new(
        "https://okta.example.test",
        "okta-client",
    ));
    let keycloak_transport = Arc::new(MockOidcTransport::new(
        "https://keycloak.example.test",
        "keycloak-client",
    ));
    let okta_cfg = OidcProviderConfig::new(
        "okta",
        "Okta SSO",
        "https://okta.example.test",
        "https://okta.example.test/.well-known/openid-configuration",
        vec!["okta.example.test".into()],
        "okta-client",
        "env:OKTA_SECRET",
        "https://search.example.com/auth/oidc/okta/callback",
    );
    let keycloak_cfg = OidcProviderConfig::new(
        "keycloak",
        "Keycloak SSO",
        "https://keycloak.example.test",
        "https://keycloak.example.test/.well-known/openid-configuration",
        vec!["keycloak.example.test".into()],
        "keycloak-client",
        "env:KEYCLOAK_SECRET",
        "https://search.example.com/auth/oidc/keycloak/callback",
    );
    let okta_flow = Arc::new(
        OidcAuthFlow::new(
            okta_cfg,
            SharedMockOidcTransport(Arc::clone(&okta_transport)),
            FakeGitHubSecrets,
            Arc::clone(&oidc_states),
            Sha256OAuthStateProtector::new([3u8; 32]),
            Duration::from_secs(5),
        )
        .expect("okta flow"),
    );
    let keycloak_flow = Arc::new(
        OidcAuthFlow::new(
            keycloak_cfg,
            SharedMockOidcTransport(Arc::clone(&keycloak_transport)),
            FakeGitHubSecrets,
            Arc::clone(&oidc_states),
            Sha256OAuthStateProtector::new([3u8; 32]),
            Duration::from_secs(5),
        )
        .expect("keycloak flow"),
    );

    let policy_store = Arc::new(DynamicPolicyStore::new(
        GlobalHardCeilings {
            max_iterations: 4,
            max_tasks: 8,
            max_candidates: 64,
            max_limit: 20,
            quota_window_secs: 60,
            quota_max_requests: 100,
            quota_max_active: 10,
            require_grounding: true,
        },
        BTreeMap::new(),
        GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap(),
        "policy-v1",
    ));
    policy_store
        .apply_snapshot(DynamicPolicySnapshot {
            revision: 1,
            tenants: vec![
                DynamicTenant {
                    tenant_id: "tenant-oidc-a".into(),
                    display_name: "OIDC A".into(),
                    status: "active".into(),
                    revision: 1,
                },
                DynamicTenant {
                    tenant_id: "tenant-oidc-b".into(),
                    display_name: "OIDC B".into(),
                    status: "active".into(),
                    revision: 1,
                },
            ],
            org_mappings: vec![
                DynamicOrgMapping {
                    provider: "okta".into(),
                    organization: "eng".into(),
                    tenant_id: "tenant-oidc-a".into(),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["docs".into()],
                    enabled: true,
                },
                DynamicOrgMapping {
                    provider: "okta".into(),
                    organization: "ops".into(),
                    tenant_id: "tenant-oidc-b".into(),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["ops".into()],
                    enabled: true,
                },
                DynamicOrgMapping {
                    provider: "removed-idp".into(),
                    organization: "eng".into(),
                    tenant_id: "tenant-oidc-a".into(),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["docs".into()],
                    enabled: true,
                },
                DynamicOrgMapping {
                    provider: "removed-idp".into(),
                    organization: "ops".into(),
                    tenant_id: "tenant-oidc-b".into(),
                    permissions: vec!["search:read".into()],
                    data_scopes: vec!["ops".into()],
                    enabled: true,
                },
            ],
            tenant_policies: Vec::new(),
            prompt_profiles: Vec::new(),
            api_keys: Vec::new(),
            model_pricing: Vec::new(),
            observability: None,
            ..Default::default()
        })
        .unwrap();

    let oidc_handler = OidcHttpHandler::new(
        vec![okta_flow, keycloak_flow],
        Arc::clone(&policy_store),
        Arc::clone(&sessions),
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("oidc handler");

    let router = CompositeServerRouter::new(endpoint, github_oauth, 64 * 1024, None)
        .expect("router")
        .with_oidc_handler(oidc_handler)
        .with_auth_providers(PublicAuthProviders {
            github_enabled: true,
            oidc_providers: vec![
                PublicOidcProviderInfo {
                    provider_id: "okta".into(),
                    display_name: "Okta SSO".into(),
                },
                PublicOidcProviderInfo {
                    provider_id: "keycloak".into(),
                    display_name: "Keycloak SSO".into(),
                },
            ],
        });
    let drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. GET /v1/auth/providers exposes public non-secret provider metadata.
    let providers_resp = client
        .get(format!("http://{addr}/v1/auth/providers"))
        .send()
        .await
        .unwrap();
    assert_eq!(providers_resp.status(), 200);
    let providers_body = providers_resp.text().await.unwrap();
    assert!(providers_body.contains(r#""github_enabled":true"#));
    assert!(providers_body.contains(r#""provider_id":"okta""#));
    assert!(providers_body.contains(r#""display_name":"Okta SSO""#));
    assert!(!providers_body.contains("SECRET"));

    // Helper to extract query param from Location header.
    let extract_param = |loc: &str, name: &str| -> String {
        let query = loc.split_once('?').unwrap().1;
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
            .unwrap()
            .to_owned()
    };
    let extract_cookie_pair =
        |set_cookie: &str| -> String { set_cookie.split(';').next().unwrap().to_owned() };

    // 2. Full OIDC start -> callback -> authenticated /v1/search & /v1/auth/me!
    let start_resp = client
        .get(format!("http://{addr}/auth/oidc/okta/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), 302);
    let location = start_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let set_cookie = start_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(location.contains("code_challenge_method=S256"));
    assert!(set_cookie.contains("aginix_oidc_binding="));
    let state = extract_param(&location, "state");
    let nonce = extract_param(&location, "nonce");
    let cookie = extract_cookie_pair(&set_cookie);

    okta_transport.set_next(nonce, vec!["eng".into()]);
    let cb_resp = client
        .get(format!(
            "http://{addr}/auth/oidc/okta/callback?code=code-ok&state={state}"
        ))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), 200);
    let cb_text = cb_resp.text().await.unwrap();
    let cb_json: serde_json::Value = serde_json::from_str(&cb_text).unwrap();
    let session_token = cb_json["session_token"].as_str().unwrap().to_owned();

    // Use OIDC-issued v2 session on /v1/auth/me and /v1/search.
    let me_resp = client
        .get(format!("http://{addr}/v1/auth/me"))
        .bearer_auth(&session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(me_resp.status(), 200);
    let me_body = me_resp.text().await.unwrap();
    assert!(me_body.contains("tenant-oidc-a"));

    let search_resp = client
        .post(format!("http://{addr}/v1/search"))
        .bearer_auth(&session_token)
        .header("content-type", "application/json")
        .body(r#"{"query":"aginix","limit":5}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(search_resp.status(), 200);

    // 3. Cross-provider OIDC state replay: okta state submitted to keycloak callback MUST fail 401!
    let start_okta = client
        .get(format!("http://{addr}/auth/oidc/okta/start"))
        .send()
        .await
        .unwrap();
    let okta_loc = start_okta
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let okta_state = extract_param(okta_loc, "state");
    let okta_cookie = extract_cookie_pair(
        start_okta
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
    );

    let cross_provider_resp = client
        .get(format!(
            "http://{addr}/auth/oidc/keycloak/callback?code=c2&state={okta_state}"
        ))
        .header("cookie", &okta_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_provider_resp.status(), 401);

    // 4. Cross-protocol replay: GitHub state replayed to OIDC callback MUST fail 401!
    let start_gh = client
        .get(format!("http://{addr}/auth/github/start"))
        .send()
        .await
        .unwrap();
    let gh_loc = start_gh
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let gh_state = extract_param(gh_loc, "state");
    let gh_binding_val = extract_cookie_pair(
        start_gh
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .split_once('=')
    .unwrap()
    .1
    .to_owned();

    let gh_to_oidc = client
        .get(format!(
            "http://{addr}/auth/oidc/okta/callback?code=c3&state={gh_state}"
        ))
        .header("cookie", format!("aginix_oidc_binding={gh_binding_val}"))
        .send()
        .await
        .unwrap();
    assert_eq!(gh_to_oidc.status(), 401);

    // 5. Unmapped OIDC groups fail closed with 403 Unauthorized!
    let start_unmapped = client
        .get(format!("http://{addr}/auth/oidc/okta/start"))
        .send()
        .await
        .unwrap();
    let unmapped_loc = start_unmapped
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let unmapped_state = extract_param(unmapped_loc, "state");
    let unmapped_nonce = extract_param(unmapped_loc, "nonce");
    let unmapped_cookie = extract_cookie_pair(
        start_unmapped
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    okta_transport.set_next(unmapped_nonce, vec!["unmapped-group".into()]);
    let unmapped_cb = client
        .get(format!(
            "http://{addr}/auth/oidc/okta/callback?code=c4&state={unmapped_state}"
        ))
        .header("cookie", &unmapped_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(unmapped_cb.status(), 403);

    // 6. Unknown provider returns 404.
    let unknown_provider = client
        .get(format!("http://{addr}/auth/oidc/unknown/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_provider.status(), 404);

    // 7. Multi-tenant OIDC login -> selection_token -> select-tenant -> switch-tenant -> logout.
    let start_multi = client
        .get(format!("http://{addr}/auth/oidc/okta/start"))
        .send()
        .await
        .unwrap();
    let multi_loc = start_multi
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let multi_state = extract_param(multi_loc, "state");
    let multi_nonce = extract_param(multi_loc, "nonce");
    let multi_cookie = extract_cookie_pair(
        start_multi
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    okta_transport.set_next(multi_nonce, vec!["eng".into(), "ops".into()]);
    let multi_cb = client
        .get(format!(
            "http://{addr}/auth/oidc/okta/callback?code=c5&state={multi_state}"
        ))
        .header("cookie", &multi_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(multi_cb.status(), 200);
    let multi_json: serde_json::Value =
        serde_json::from_str(&multi_cb.text().await.unwrap()).unwrap();
    assert_eq!(multi_json["status"], "tenant_selection_required");
    let selection_token = multi_json["selection_token"].as_str().unwrap().to_owned();

    // 7a. Cross-protocol attack: submitting an OIDC selection_token to GitHub endpoints must fail
    // closed with 401 without consuming the OIDC selection_token!
    let oidc_sel_to_gh_peek = client
        .post(format!("http://{addr}/auth/github/tenant-selection"))
        .header("content-type", "application/json")
        .body(format!(r#"{{"selection_token":"{selection_token}"}}"#))
        .send()
        .await
        .unwrap();
    assert_eq!(oidc_sel_to_gh_peek.status(), 401);

    let oidc_sel_to_gh_select = client
        .post(format!("http://{addr}/auth/github/select-tenant"))
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"selection_token":"{selection_token}","tenant_id":"tenant-oidc-a"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(oidc_sel_to_gh_select.status(), 401);

    // OIDC selection_token must still be intact for /auth/oidc/tenant-selection and select-tenant.
    let oidc_peek_ok = client
        .post(format!("http://{addr}/auth/oidc/tenant-selection"))
        .header("content-type", "application/json")
        .body(format!(r#"{{"selection_token":"{selection_token}"}}"#))
        .send()
        .await
        .unwrap();
    assert_eq!(oidc_peek_ok.status(), 200);

    let sel_resp = client
        .post(format!("http://{addr}/auth/oidc/select-tenant"))
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"selection_token":"{selection_token}","tenant_id":"tenant-oidc-a"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(sel_resp.status(), 200);
    let sel_json: serde_json::Value =
        serde_json::from_str(&sel_resp.text().await.unwrap()).unwrap();
    let multi_session = sel_json["session_token"].as_str().unwrap().to_owned();

    let switch_resp = client
        .post(format!("http://{addr}/auth/oidc/switch-tenant"))
        .bearer_auth(&multi_session)
        .header("content-type", "application/json")
        .body(r#"{"tenant_id":"tenant-oidc-b"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(switch_resp.status(), 200);
    let switch_json: serde_json::Value =
        serde_json::from_str(&switch_resp.text().await.unwrap()).unwrap();
    assert_eq!(switch_json["tenant_id"], "tenant-oidc-b");
    let rotated_session = switch_json["session_token"].as_str().unwrap().to_owned();

    let logout_resp = client
        .post(format!("http://{addr}/auth/oidc/logout"))
        .bearer_auth(&rotated_session)
        .send()
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), 200);
    let me_after_logout = client
        .get(format!("http://{addr}/v1/auth/me"))
        .bearer_auth(&rotated_session)
        .send()
        .await
        .unwrap();
    assert_eq!(me_after_logout.status(), 401);

    // 8. Cross-protocol logout attack: submitting a live GitHub session to /auth/oidc/logout must
    // fail closed with 401 WITHOUT deleting the GitHub session!
    let now = SystemTime::now();
    let gh_identity = aginix::AuthenticatedIdentity::new(
        "github:999",
        "tenant-oidc-a",
        vec!["search:read".into()],
        vec!["docs".into()],
        "github_oauth",
        "policy-v1",
    )
    .expect("gh identity");
    let gh_session = sessions
        .issue(
            aginix::GitHubAccessToken::from_verified_transport("gho_live_github_token").unwrap(),
            gh_identity.clone(),
            now,
        )
        .await
        .expect("issue gh session");
    let gh_to_oidc_logout = client
        .post(format!("http://{addr}/auth/oidc/logout"))
        .bearer_auth(gh_session.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(gh_to_oidc_logout.status(), 401);
    let gh_still_alive = client
        .get(format!("http://{addr}/v1/auth/me"))
        .bearer_auth(gh_session.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(
        gh_still_alive.status(),
        200,
        "GitHub session must not be revoked by /auth/oidc/logout"
    );

    // 9. Cross-protocol select-tenant attack (reverse direction): submitting a GitHub
    // selection_token to /auth/oidc/tenant-selection and /auth/oidc/select-tenant must fail closed
    // with 401 WITHOUT consuming the GitHub selection_token!
    let gh_cand_b = aginix::AuthenticatedIdentity::new(
        "github:999",
        "tenant-oidc-b",
        vec!["search:read".into()],
        vec!["ops".into()],
        "github_oauth",
        "policy-v1",
    )
    .expect("gh cand b");
    let gh_sel_token = sessions
        .issue_tenant_selection(
            aginix::GitHubAccessToken::from_verified_transport("gho_selection_token_999").unwrap(),
            vec![gh_identity, gh_cand_b],
            Duration::from_secs(300),
            now,
        )
        .await
        .expect("issue gh selection");
    let gh_sel_to_oidc_peek = client
        .post(format!("http://{addr}/auth/oidc/tenant-selection"))
        .header("content-type", "application/json")
        .body(format!(r#"{{"selection_token":"{gh_sel_token}"}}"#))
        .send()
        .await
        .unwrap();
    assert_eq!(gh_sel_to_oidc_peek.status(), 401);
    let gh_sel_to_oidc_select = client
        .post(format!("http://{addr}/auth/oidc/select-tenant"))
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"selection_token":"{gh_sel_token}","tenant_id":"tenant-oidc-a"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(gh_sel_to_oidc_select.status(), 401);
    // GitHub selection_token must remain unconsumed so /auth/github/select-tenant succeeds.
    let gh_sel_ok = client
        .post(format!("http://{addr}/auth/github/select-tenant"))
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"selection_token":"{gh_sel_token}","tenant_id":"tenant-oidc-a"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(gh_sel_ok.status(), 200);

    // 10. Removed-provider switch-tenant: an OIDC session issued for a provider no longer present
    // in OidcHttpHandler::providers must fail closed with 401 on /auth/oidc/switch-tenant!
    let removed_identity = aginix::AuthenticatedIdentity::new(
        "oidc:removed-idp:sub-77",
        "tenant-oidc-a",
        vec!["search:read".into()],
        vec!["docs".into()],
        "oidc:removed-idp",
        "policy-v1",
    )
    .expect("removed provider identity");
    // "ZW5n" = "eng", "b3Bz" = "ops"
    let removed_session = sessions
        .issue(
            aginix::GitHubAccessToken::from_verified_transport("oidc-v1:removed-idp|ZW5n.b3Bz")
                .unwrap(),
            removed_identity,
            now,
        )
        .await
        .expect("issue removed provider session");
    let removed_switch = client
        .post(format!("http://{addr}/auth/oidc/switch-tenant"))
        .bearer_auth(removed_session.as_str())
        .header("content-type", "application/json")
        .body(r#"{"tenant_id":"tenant-oidc-b"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(removed_switch.status(), 401);

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn suspended_tenant_and_rbac_and_dynamic_quota_and_min_citations_enforced() {
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::atomic::AtomicUsize,
        time::SystemTime,
    };

    use aginix::{
        AdapterPolicy, AsyncAnswerSynthesizer, AuthenticatedIdentity, AuthenticationRequest,
        CancellationToken, Citation, DistributedQuotaBackend, DynamicPolicySnapshot,
        DynamicPolicyStore, DynamicPromptProfile, DynamicTenant, DynamicTenantPolicy,
        EffectiveModelProviderProjection, GlobalHardCeilings, GroundingStatus, IdentityProvider,
        ModelProviderCatalog, OpenAiChatRequest, OpenAiChatResponse, OpenAiChatSynthesizer,
        OpenAiTransport, OpenAiUsage, QuotaPolicy, QuotaRequest, RedisCommandClient,
        RedisCommandRequest, RedisConnectionConfig, RedisQuotaBackend, RedisQuotaPolicy,
        RedisValue, RegisteredChatProvider, RoutingChatSynthesizer, SynthesisContext,
    };

    struct CountingIdentityProvider {
        calls: Arc<AtomicUsize>,
        identities: BTreeMap<String, AuthenticatedIdentity>,
    }

    impl IdentityProvider for CountingIdentityProvider {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let found = self.identities.get(request.credential).cloned();
            Box::pin(async move { found.ok_or(aginix::AginixError::Unauthorized) })
        }

        fn authenticate_with_expiry<'a>(
            &'a self,
            request: &'a AuthenticationRequest<'a>,
        ) -> BoxFuture<'a, aginix::Result<(AuthenticatedIdentity, Option<SystemTime>)>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let found = self.identities.get(request.credential).cloned();
            Box::pin(async move {
                found
                    .map(|id| (id, None))
                    .ok_or(aginix::AginixError::Unauthorized)
            })
        }
    }

    #[derive(Clone)]
    struct StaticChatTransport {
        body: String,
    }

    impl OpenAiTransport for StaticChatTransport {
        fn complete<'a>(
            &'a self,
            _request: &'a OpenAiChatRequest,
            _timeout: Duration,
            _max_response_chars: usize,
        ) -> BoxFuture<'a, aginix::Result<OpenAiChatResponse>> {
            let body = self.body.clone();
            Box::pin(async move {
                Ok(OpenAiChatResponse::single(
                    body,
                    OpenAiUsage {
                        prompt_tokens: 10,
                        completion_tokens: 5,
                        total_tokens: 15,
                    },
                ))
            })
        }
    }

    let ceilings = GlobalHardCeilings {
        max_iterations: 4,
        max_tasks: 8,
        max_candidates: 64,
        max_limit: 50,
        quota_window_secs: 60,
        quota_max_requests: 100,
        quota_max_active: 10,
        require_grounding: true,
    };
    let mut allowed_models = BTreeMap::new();
    allowed_models.insert("default".into(), BTreeSet::from(["gpt-4o-mini".to_owned()]));
    let fallback_mapper = GitHubClaimMapper::new(
        vec![GitHubOrganizationMapping {
            organization: "example-org".into(),
            tenant_id: "tenant-capped".into(),
            permissions: vec!["search:read".into()],
            data_scopes: vec!["docs".into()],
        }],
        "policy-v1",
    )
    .expect("fallback mapper");
    let policy_store = Arc::new(DynamicPolicyStore::new(
        ceilings,
        allowed_models,
        fallback_mapper,
        "policy-v1",
    ));
    policy_store
        .apply_snapshot(DynamicPolicySnapshot {
            revision: 3,
            tenants: vec![
                DynamicTenant {
                    tenant_id: "tenant-suspended".into(),
                    display_name: "Suspended".into(),
                    status: "suspended".into(),
                    revision: 1,
                },
                DynamicTenant {
                    tenant_id: "tenant-capped".into(),
                    display_name: "Capped".into(),
                    status: "active".into(),
                    revision: 1,
                },
            ],
            org_mappings: Vec::new(),
            tenant_policies: vec![DynamicTenantPolicy {
                tenant_id: "tenant-capped".into(),
                quota_window_secs: Some(30),
                quota_max_requests: Some(1),
                quota_max_active: Some(1),
                max_iterations: None,
                max_tasks: None,
                max_candidates: None,
                max_limit: None,
                default_answer_mode: false,
                require_grounding: true,
                max_sensitivity: "internal".into(),
                allowed_metadata_fields: vec!["source".into()],
                chat_provider_id: Some("default".into()),
                chat_model: Some("gpt-4o-mini".into()),
                chat_fallback_models: Vec::new(),
                prompt_profile_id: Some("strict-two-citations".into()),
                revision: 1,
                ..Default::default()
            }],
            prompt_profiles: vec![DynamicPromptProfile {
                profile_id: "strict-two-citations".into(),
                name: "Strict 2 Citations".into(),
                system_prompt: "Cite two documents.".into(),
                temperature: 0.1,
                max_context_chars: 4000,
                min_citations: 2,
            }],
            api_keys: Vec::new(),
            model_pricing: Vec::new(),
            observability: None,
            ..Default::default()
        })
        .expect("apply snapshot");

    let mut identities = BTreeMap::new();
    identities.insert(
        "tok-suspended".into(),
        AuthenticatedIdentity::new(
            "sub-susp",
            "tenant-suspended",
            vec![
                "search:read".into(),
                "quota:read".into(),
                "ops:read".into(),
                "model:read".into(),
                "model:write".into(),
            ],
            vec!["docs".into()],
            "test",
            "v1",
        )
        .unwrap(),
    );
    identities.insert(
        "tok-ops-ro".into(),
        AuthenticatedIdentity::new(
            "sub-ops",
            "tenant-capped",
            vec!["ops:read".into(), "quota:read".into()],
            vec!["docs".into()],
            "test",
            "v1",
        )
        .unwrap(),
    );
    identities.insert(
        "tok-viewer".into(),
        AuthenticatedIdentity::new(
            "sub-view",
            "tenant-capped",
            vec!["search:read".into()],
            vec!["docs".into()],
            "test",
            "v1",
        )
        .unwrap(),
    );
    identities.insert(
        "tok-writer".into(),
        AuthenticatedIdentity::new(
            "sub-write",
            "tenant-capped",
            vec!["model:write".into(), "model:read".into()],
            vec!["docs".into()],
            "test",
            "v1",
        )
        .unwrap(),
    );

    let auth_calls = Arc::new(AtomicUsize::new(0));
    let identity_provider = CountingIdentityProvider {
        calls: Arc::clone(&auth_calls),
        identities,
    };

    let synth = OpenAiChatSynthesizer::new_production(
        StaticChatTransport {
            body: r#"{"answer":"Single cited answer","citations":[{"document_id":"doc-1","backend":"stub-search"}]}"#.into(),
        },
        "gpt-4o-mini",
        AdapterPolicy::default(),
    )
    .unwrap();
    let mut providers: BTreeMap<String, Arc<dyn aginix::DynChatProvider>> = BTreeMap::new();
    providers.insert(
        "default".into(),
        Arc::new(RegisteredChatProvider::new(
            EffectiveModelProviderProjection {
                provider_id: "default".into(),
                display_name: "Default Provider".into(),
                default_model: "gpt-4o-mini".into(),
                allowed_models: vec!["gpt-4o-mini".into()],
                secret_source: "env:<redacted>".into(),
                timeout_secs: 10,
            },
            synth,
        )),
    );
    let catalog = Arc::new(ModelProviderCatalog::new(
        providers,
        Some(Arc::clone(&policy_store)),
    ));

    // Verify PromptProfile.min_citations = 2 rejects an answer with only 1 citation as LowCoverage.
    let routing_synth = RoutingChatSynthesizer::new(Arc::clone(&catalog));
    let synth_out = routing_synth
        .synthesize_with_context(
            SynthesisContext {
                query: "test".into(),
                content: "doc-1 content\ndoc-2 content".into(),
                citations: vec![
                    Citation {
                        document_id: "doc-1".into(),
                        backend: "stub-search".into(),
                        index_version: None,
                    },
                    Citation {
                        document_id: "doc-2".into(),
                        backend: "stub-search".into(),
                        index_version: None,
                    },
                ],
                tenant_id: Some("tenant-capped".into()),
            },
            &ExecutionContext::new(CancellationToken::new(), None),
        )
        .await
        .expect("synthesis output");
    assert_eq!(synth_out.grounding, GroundingStatus::LowCoverage);
    assert!(synth_out.answer.is_empty());

    // Verify RedisQuotaBackend applies per-tenant QuotaPolicy overrides into Lua EVAL arguments and snapshots.
    struct CapturingRedisClient {
        last_args: Mutex<Vec<String>>,
    }
    impl RedisCommandClient for CapturingRedisClient {
        fn execute<'a>(
            &'a self,
            request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, aginix::Result<RedisValue>> {
            *self.last_args.lock().unwrap() = request.args.clone();
            let is_snapshot = request.args.get(1).is_some_and(|n| n == "2");
            let hex_tenant = request.args.get(10).cloned().unwrap_or_default();
            Box::pin(async move {
                if is_snapshot {
                    Ok(RedisValue::Array(vec![
                        RedisValue::Integer(1),
                        RedisValue::Integer(15_000),
                        RedisValue::Integer(0),
                    ]))
                } else {
                    Ok(RedisValue::Array(vec![
                        RedisValue::Integer(1),
                        RedisValue::Integer(0),
                        RedisValue::String(format!("{hex_tenant}:1")),
                    ]))
                }
            })
        }
        fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            Box::pin(async { true })
        }
    }
    let redis_client = Arc::new(CapturingRedisClient {
        last_args: Mutex::new(Vec::new()),
    });
    let redis_backend = RedisQuotaBackend::new(
        Arc::clone(&redis_client),
        RedisConnectionConfig::standalone("rediss://redis.internal:6379"),
        RedisQuotaPolicy {
            window: Duration::from_secs(60),
            max_requests: 100,
            max_active: 10,
            reservation_ttl: Duration::from_secs(120),
        },
        "aginix:quota",
    )
    .unwrap();
    let override_policy = QuotaPolicy {
        max_requests_per_window: 2,
        window: Duration::from_secs(30),
        max_concurrent_requests: 1,
        max_cost_per_request: 2,
    };
    redis_backend
        .acquire_with_policy(
            QuotaRequest {
                tenant_id: "tenant-capped",
                cost: 1,
                now: std::time::Instant::now(),
            },
            Some(override_policy),
        )
        .await
        .expect("acquire with override");
    {
        let args = redis_client.last_args.lock().unwrap();
        assert_eq!(
            args[6], "2",
            "override max_requests must be sent to Redis EVAL"
        );
        assert_eq!(
            args[7], "1",
            "override max_active must be sent to Redis EVAL"
        );
        assert_eq!(
            args[8], "30000",
            "override window_ms must be sent to Redis EVAL"
        );
    }
    let redis_snap = redis_backend
        .snapshot_with_policy("tenant-capped", Some(override_policy))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(redis_snap.max_requests, 2);
    assert_eq!(redis_snap.max_active, 1);
    assert_eq!(redis_snap.window_secs, 30);

    // Build HTTP router with baseline global quota = 100 req/60s, while tenant-capped has 1 req/30s.
    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 25,
            max_response_bytes: 128 * 1024,
        },
    )
    .unwrap();
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .unwrap()
        .require_production_retriever()
        .unwrap();
    let quota = InMemoryQuota::new(QuotaPolicy {
        max_requests_per_window: 100,
        window: Duration::from_secs(60),
        max_concurrent_requests: 10,
        max_cost_per_request: 10,
    })
    .unwrap();
    let delivery = DeliveryService::new(
        runtime,
        identity_provider,
        quota,
        DeliveryServicePolicy::default(),
    )
    .unwrap()
    .with_dynamic_policy(Arc::clone(&policy_store))
    .with_model_catalog(Arc::clone(&catalog));
    let endpoint = Arc::new(
        DeliveryEndpoint::new(delivery, None)
            .expect("endpoint")
            .with_metrics_access(MetricsAccessPolicy { enabled: true })
            .expect("metrics"),
    );

    let dir = TempDir::new("cp-security-fixes");
    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([0x33; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions"),
    );
    let oauth_config = GitHubOAuthConfig::github(
        "client-123",
        "env:FAKE_GH_SECRET",
        "https://search.example.com/auth/github/callback",
    );
    let flow = Arc::new(
        GitHubOAuthFlow::new(
            oauth_config,
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([0x11; 32]),
            Duration::from_secs(5),
        )
        .expect("flow"),
    );
    let mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-capped".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .expect("mapper"),
    );
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke-outbox.log"),
            EncryptedSecretProtector::new([0x44; 32]),
        )
        .expect("outbox"),
    );
    let oauth = GitHubOAuthHttpHandler::new(
        flow,
        mapper,
        sessions,
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("oauth handler");
    let router = CompositeServerRouter::new(endpoint, oauth, 64 * 1024, None)
        .expect("router")
        .with_dynamic_policy(Arc::clone(&policy_store))
        .with_model_catalog(Arc::clone(&catalog));
    let drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Blocker #1: suspended tenant is rejected with 401 on /v1/auth/me and all /v1/admin/* endpoints.
    for path in [
        "/v1/auth/me",
        "/v1/admin/quota",
        "/v1/admin/status",
        "/v1/admin/models",
    ] {
        let resp = client
            .get(format!("http://{addr}{path}"))
            .bearer_auth("tok-suspended")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            401,
            "suspended tenant must be rejected with 401 on {path}"
        );
    }

    // 2. Major #4: ops:read-only caller gets 403 on probe and control-plane sync.
    let probe_ro = client
        .post(format!("http://{addr}/v1/admin/models/default/probe"))
        .bearer_auth("tok-ops-ro")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(probe_ro.status(), 403);

    let sync_ro = client
        .post(format!("http://{addr}/v1/admin/control-plane/sync"))
        .bearer_auth("tok-ops-ro")
        .send()
        .await
        .unwrap();
    assert_eq!(sync_ro.status(), 403);

    // 3. Major #5: authorize_any_admin_permission performs exactly ONE identity lookup per request,
    // and search:read-only viewer receives providers:[] while preserving active_tenant_model + synthesis_enabled.
    auth_calls.store(0, Ordering::SeqCst);
    let viewer_models = client
        .get(format!("http://{addr}/v1/admin/models"))
        .bearer_auth("tok-viewer")
        .send()
        .await
        .unwrap();
    assert_eq!(viewer_models.status(), 200);
    assert_eq!(
        auth_calls.load(Ordering::SeqCst),
        1,
        "authorize_any_admin_permission must authenticate exactly once"
    );
    let viewer_text = viewer_models.text().await.unwrap();
    assert!(
        viewer_text.contains(r#""providers":[]"#)
            && viewer_text.contains(r#""synthesis_enabled":true"#)
            && viewer_text.contains(r#""model":"gpt-4o-mini""#),
        "unexpected viewer /v1/admin/models payload: {viewer_text}"
    );

    // Admin with model:read still sees full provider metadata.
    let admin_models = client
        .get(format!("http://{addr}/v1/admin/models"))
        .bearer_auth("tok-writer")
        .send()
        .await
        .unwrap();
    assert_eq!(admin_models.status(), 200);
    let admin_text = admin_models.text().await.unwrap();
    assert!(
        admin_text.contains(r#""provider_id":"default""#)
            && admin_text.contains(r#""display_name":"Default Provider""#),
        "expected full provider catalog for model:read caller: {admin_text}"
    );

    // 4. Major #3: dynamic tenant quota override (max_requests = 1, window = 30s) is reflected in
    // /v1/admin/quota and enforced on /v1/search (2nd request gets 429).
    let quota_resp = client
        .get(format!("http://{addr}/v1/admin/quota"))
        .bearer_auth("tok-ops-ro")
        .send()
        .await
        .unwrap();
    assert_eq!(quota_resp.status(), 200);
    let quota_text = quota_resp.text().await.unwrap();
    assert!(
        quota_text.contains(r#""max_requests":1"#) && quota_text.contains(r#""window_secs":30"#),
        "unexpected dynamic quota snapshot: {quota_text}"
    );

    let first_search = client
        .post(format!("http://{addr}/v1/search"))
        .bearer_auth("tok-viewer")
        .header("content-type", "application/json")
        .body(r#"{"query":"rust"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(first_search.status(), 200);

    let second_search = client
        .post(format!("http://{addr}/v1/search"))
        .bearer_auth("tok-viewer")
        .header("content-type", "application/json")
        .body(r#"{"query":"rust"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        second_search.status(),
        429,
        "second search must be rejected by per-tenant dynamic quota cap"
    );

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn admin_endpoints_enforce_permissions_and_return_quota_status_and_redacted_config() {
    let server = spawn_test_server("admin-read", Duration::from_secs(5), None).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Unauthenticated requests must fail closed with 401.
    for path in ["/v1/admin/quota", "/v1/admin/status", "/v1/admin/config"] {
        let resp = client
            .get(format!("http://{}{path}", server.addr))
            .send()
            .await
            .expect("unauth admin request");
        assert_eq!(resp.status(), 401, "{path} must require auth");
    }

    // 2. Session with only `search:read` (via OAuth) must receive 403 on all three admin endpoints.
    let start = client
        .get(format!("http://{}/auth/github/start", server.addr))
        .send()
        .await
        .expect("oauth start");
    let location = start.headers().get("location").unwrap().to_str().unwrap();
    let state = location
        .split('?')
        .nth(1)
        .unwrap()
        .split('&')
        .find_map(|pair| pair.strip_prefix("state="))
        .unwrap()
        .to_owned();
    let binding_cookie = start
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let cb = client
        .get(format!(
            "http://{}/auth/github/callback?code=c&state={state}",
            server.addr
        ))
        .header("cookie", binding_cookie)
        .send()
        .await
        .expect("callback");
    let cb_body = cb.text().await.unwrap();
    let token_start = cb_body.find("\"session_token\":\"").unwrap() + "\"session_token\":\"".len();
    let token_end = cb_body[token_start..].find('"').unwrap() + token_start;
    let user_token = cb_body[token_start..token_end].to_owned();

    for path in ["/v1/admin/quota", "/v1/admin/status", "/v1/admin/config"] {
        let resp = client
            .get(format!("http://{}{path}", server.addr))
            .header("authorization", format!("Bearer {user_token}"))
            .send()
            .await
            .expect("forbid admin request");
        assert_eq!(resp.status(), 403, "{path} must reject non-admin session");
    }

    // 3. Verify ServerConfig::effective_projection masks every secret reference (canary check).
    let example_toml = include_str!("../config/aginix-server.example.toml");
    let parsed_cfg = aginix::ServerConfig::from_toml_str(example_toml).expect("parse example toml");
    let proj = parsed_cfg.effective_projection();
    assert_eq!(proj.search_secret_source, "env:<redacted>");
    assert!(!proj.search_secret_source.contains("AGINIX_SEARCH_API_KEY"));

    // 4. Issue an admin session with quota:read + ops:read + policy:read and verify 200 JSON responses.
    let admin_identity = aginix::AuthenticatedIdentity::new(
        "github:admin-1",
        "tenant-1",
        vec![
            "search:read".into(),
            "quota:read".into(),
            "ops:read".into(),
            "policy:read".into(),
            "eval:run".into(),
        ],
        vec!["docs".into()],
        "github-oauth",
        "policy-v1",
    )
    .expect("admin identity");
    let admin_cred = server
        .sessions
        .issue(
            aginix::GitHubAccessToken::from_verified_transport("gho_admin_token_1234567890")
                .expect("token"),
            admin_identity,
            std::time::SystemTime::now(),
        )
        .await
        .expect("issue admin session");

    let quota_resp = client
        .get(format!("http://{}/v1/admin/quota", server.addr))
        .header("authorization", format!("Bearer {}", admin_cred.as_str()))
        .send()
        .await
        .expect("quota resp");
    assert_eq!(quota_resp.status(), 200);
    let quota_body = quota_resp.text().await.unwrap();
    assert!(
        quota_body.contains("\"tenant_id\":\"tenant-1\"")
            && quota_body.contains("\"max_requests\":")
            && quota_body.contains("\"active_leases\":0"),
        "unexpected quota body: {quota_body}"
    );

    let status_resp = client
        .get(format!("http://{}/v1/admin/status", server.addr))
        .header("authorization", format!("Bearer {}", admin_cred.as_str()))
        .send()
        .await
        .expect("status resp");
    assert_eq!(status_resp.status(), 200);
    let status_body = status_resp.text().await.unwrap();
    assert!(
        status_body.contains("\"ready\":true")
            && status_body.contains("\"draining\":false")
            && status_body.contains("\"failures\":[]"),
        "unexpected status body: {status_body}"
    );

    let cfg_resp = client
        .get(format!("http://{}/v1/admin/config", server.addr))
        .header("authorization", format!("Bearer {}", admin_cred.as_str()))
        .send()
        .await
        .expect("config resp");
    assert_eq!(cfg_resp.status(), 200);
    let cfg_body = cfg_resp.text().await.unwrap();
    assert!(
        cfg_body.contains("\"search_secret_source\":\"env:<redacted>\"")
            && cfg_body.contains("\"audit_secret_source\":\"file:<redacted>\""),
        "unexpected config body: {cfg_body}"
    );

    // 5. Invalid answer_mode type on /v1/search must return 400 InvalidRequest.
    let bad_answer_mode = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("authorization", format!("Bearer {}", admin_cred.as_str()))
        .body(r#"{"query":"rust","answer_mode":"yes"}"#)
        .send()
        .await
        .expect("bad answer_mode");
    assert_eq!(bad_answer_mode.status(), 400);

    // 6. POST /v1/admin/fingerprint-ids requires eval:run (403 for user_token, 200 for admin_cred).
    let fp_forbid = client
        .post(format!("http://{}/v1/admin/fingerprint-ids", server.addr))
        .header("authorization", format!("Bearer {user_token}"))
        .body(r#"{"ids":["doc-1"]}"#)
        .send()
        .await
        .expect("fp forbid");
    assert_eq!(fp_forbid.status(), 403);

    let fp_ok = client
        .post(format!("http://{}/v1/admin/fingerprint-ids", server.addr))
        .header("authorization", format!("Bearer {}", admin_cred.as_str()))
        .body(r#"{"ids":["doc-1","doc-2"]}"#)
        .send()
        .await
        .expect("fp ok");
    assert_eq!(fp_ok.status(), 200);
    let fp_body = fp_ok.text().await.unwrap();
    assert!(
        fp_body.contains("\"doc-1\":\"h:") && fp_body.contains("\"doc-2\":\"h:"),
        "unexpected fingerprint body: {fp_body}"
    );

    // 7. GET /v1/admin/status remains readable (200) during draining while /readyz returns 503.
    (server.begin_draining)();
    let readyz_draining = client
        .get(format!("http://{}/readyz", server.addr))
        .send()
        .await
        .expect("readyz draining");
    assert_eq!(readyz_draining.status(), 503);

    let status_draining = client
        .get(format!("http://{}/v1/admin/status", server.addr))
        .header("authorization", format!("Bearer {}", admin_cred.as_str()))
        .send()
        .await
        .expect("status draining");
    assert_eq!(status_draining.status(), 200);
    let status_draining_body = status_draining.text().await.unwrap();
    assert!(
        status_draining_body.contains("\"ready\":false")
            && status_draining_body.contains("\"draining\":true"),
        "unexpected draining status body: {status_draining_body}"
    );

    server.shutdown.shutdown();
    server.task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn auth_me_returns_redacted_identity_with_expiry_and_enforces_security_boundaries() {
    let proxy = TrustedProxyPolicy::https(
        vec![TrustedProxyNetwork::parse("127.0.0.1/32").unwrap()],
        ["search.example.com"],
    );
    let server = spawn_test_server("auth-me", Duration::from_secs(5), Some(proxy)).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Missing trusted proxy headers must be rejected with 401 + Cache-Control: no-store.
    let no_proxy = client
        .get(format!("http://{}/v1/auth/me", server.addr))
        .header("authorization", "Bearer fake-token")
        .send()
        .await
        .expect("no proxy request");
    assert_eq!(no_proxy.status(), 401);
    assert_eq!(
        no_proxy
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 2. Missing or unknown bearer token with valid proxy headers must return 401.
    let missing_auth = client
        .get(format!("http://{}/v1/auth/me", server.addr))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "search.example.com")
        .send()
        .await
        .expect("missing auth");
    assert_eq!(missing_auth.status(), 401);

    let invalid_auth = client
        .get(format!("http://{}/v1/auth/me", server.addr))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "search.example.com")
        .header("authorization", "Bearer unknown-session-token")
        .send()
        .await
        .expect("invalid auth");
    assert_eq!(invalid_auth.status(), 401);

    // 3. Issue a real session via OAuth start + callback, then introspect via GET /v1/auth/me.
    let start = client
        .get(format!("http://{}/auth/github/start", server.addr))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "search.example.com")
        .send()
        .await
        .expect("oauth start");
    assert_eq!(start.status(), 302);
    let location = start
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let state = location
        .split('?')
        .nth(1)
        .unwrap()
        .split('&')
        .find_map(|pair| pair.strip_prefix("state="))
        .unwrap()
        .to_owned();
    let binding_cookie = start
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let callback = client
        .get(format!(
            "http://{}/auth/github/callback?code=gh-code&state={state}",
            server.addr
        ))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "search.example.com")
        .header("cookie", binding_cookie)
        .send()
        .await
        .expect("oauth callback");
    assert_eq!(callback.status(), 200);
    let cb_body = callback.text().await.unwrap();
    let token_start = cb_body.find("\"session_token\":\"").unwrap() + "\"session_token\":\"".len();
    let token_end = cb_body[token_start..].find('"').unwrap() + token_start;
    let session_token = cb_body[token_start..token_end].to_owned();

    let me = client
        .get(format!("http://{}/v1/auth/me", server.addr))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "search.example.com")
        .header("authorization", format!("Bearer {session_token}"))
        .send()
        .await
        .expect("auth me");
    assert_eq!(me.status(), 200);
    assert_eq!(
        me.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let me_body = me.text().await.unwrap();
    assert!(
        me_body.contains("\"tenant_id\":\"tenant-1\""),
        "unexpected me body: {me_body}"
    );
    assert!(me_body.contains("\"permissions\":[\"search:read\"]"));
    assert!(me_body.contains("\"data_scopes\":[\"docs\"]"));
    assert!(me_body.contains("\"policy_version\":\"policy-v1\""));
    assert!(me_body.contains("\"authentication_source\":\"github-oauth\""));
    assert!(me_body.contains("\"subject_fingerprint\":\"h:"));
    assert!(me_body.contains("\"tenant_fingerprint\":\"h:"));
    assert!(
        !me_body.contains("\"expires_at_unix_secs\":null"),
        "expected numeric expires_at_unix_secs: {me_body}"
    );
    // Canary assertions: raw session token, raw GitHub token, and raw subject ID must never leak.
    assert!(!me_body.contains(&session_token));
    assert!(!me_body.contains("gho_fake_access_token"));
    assert!(!me_body.contains("\"subject_id\""));

    // 4. After logout, GET /v1/auth/me must immediately reject the revoked session with 401.
    let logout = client
        .post(format!("http://{}/auth/github/logout", server.addr))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "search.example.com")
        .header("authorization", format!("Bearer {session_token}"))
        .send()
        .await
        .expect("logout");
    assert_eq!(logout.status(), 200);

    let me_after_logout = client
        .get(format!("http://{}/v1/auth/me", server.addr))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "search.example.com")
        .header("authorization", format!("Bearer {session_token}"))
        .send()
        .await
        .expect("auth me after logout");
    assert_eq!(me_after_logout.status(), 401);

    server.shutdown.shutdown();
    server.task.await.unwrap().expect("clean shutdown");
}

#[derive(Debug)]
struct BlockingSearchBackend {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl RetrievalBackend for BlockingSearchBackend {
    fn search_page<'a>(
        &'a self,
        request: &'a RetrievalBackendRequest,
        _context: &'a ExecutionContext,
    ) -> BoxFuture<'a, aginix::Result<RetrievalPage>> {
        let query = request.query.clone();
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            if matches!(query.as_str(), "slow" | "in-flight") {
                entered.notify_one();
                release.notified().await;
            }
            Ok(RetrievalPage {
                hits: vec![SearchHit {
                    document: Document::new("doc-slow", "Slow Hit", "Completed cleanly"),
                    score: 1.0,
                    matched_query: query.clone(),
                    provenance: HitProvenance {
                        backend: "slow-search".into(),
                        index_version: Some("v1".into()),
                        matched_queries: vec![query],
                    },
                }],
                next_page_token: None,
                backend: "slow-search".into(),
                index_version: Some("v1".into()),
                response_bytes: 64,
            })
        })
    }
}

async fn spawn_blocking_search_server(
    label: &str,
    max_connections: usize,
    pre_drain_delay: Duration,
) -> (
    SpawnedServer,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
) {
    let dir = TempDir::new(label);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let retriever = ProductionRetriever::new(
        BlockingSearchBackend {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        },
        "slow-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 25,
            max_response_bytes: 128 * 1024,
        },
    )
    .expect("retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime");

    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([0x33; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions"),
    );
    let identity = GitHubSessionIdentityProvider::new(Arc::clone(&sessions));
    let service = DeliveryService::new(
        runtime,
        identity,
        InMemoryQuota::default(),
        DeliveryServicePolicy::default(),
    )
    .expect("service");
    let endpoint = Arc::new(
        DeliveryEndpoint::new(service, None)
            .expect("endpoint")
            .with_metrics_access(MetricsAccessPolicy { enabled: true })
            .expect("metrics"),
    );

    let flow = Arc::new(
        GitHubOAuthFlow::new(
            GitHubOAuthConfig::github(
                "client-123",
                "env:FAKE_GH_SECRET",
                "https://search.example.com/auth/github/callback",
            ),
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([0x11; 32]),
            Duration::from_secs(5),
        )
        .expect("flow"),
    );
    let mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-1".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .expect("mapper"),
    );
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke-outbox.log"),
            EncryptedSecretProtector::new([0x44; 32]),
        )
        .expect("outbox"),
    );
    let oauth = GitHubOAuthHttpHandler::new(
        flow,
        mapper,
        Arc::clone(&sessions),
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("oauth handler");

    let logs: Arc<Mutex<Vec<AccessLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_sink = Arc::clone(&logs);
    let router = CompositeServerRouter::new(endpoint, oauth, 64 * 1024, None)
        .expect("router")
        .with_max_connections(max_connections)
        .expect("max_connections")
        .with_access_log_sink(Arc::new(move |entry| {
            logs_sink.lock().unwrap().push(entry);
        }));
    let pre_drain_router = router.clone();
    let drain_router = router.clone();
    let http_config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_max_connections(max_connections)
        .with_pre_drain_delay(pre_drain_delay)
        .with_timeouts(
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(2),
        );
    let test_drain_router = router.clone();
    let server = AxumServer::bind(http_config, router.into_axum_router(), move || {
        drain_router.begin_draining();
    })
    .await
    .expect("bind")
    .with_pre_drain_hook(move || {
        pre_drain_router.mark_unready();
    });
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    (
        SpawnedServer {
            _dir: dir,
            addr,
            logs,
            sessions,
            begin_draining: Arc::new(move || test_drain_router.begin_draining()),
            shutdown,
            task,
        },
        entered,
        release,
    )
}

#[tokio::test]
async fn probes_and_metrics_bypass_business_concurrency_limit() {
    let (server, entered, release) =
        spawn_blocking_search_server("probe-bypass", 1, Duration::ZERO).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let session = login_over_http(&client, server.addr, false).await;

    // Hold the sole business concurrency slot with a slow /v1/search request.
    let slow_client = client.clone();
    let slow_addr = server.addr;
    let slow_session = session.clone();
    let slow_task = tokio::spawn(async move {
        slow_client
            .post(format!("http://{slow_addr}/v1/search"))
            .header("Authorization", format!("Bearer {slow_session}"))
            .body(r#"{"query":"slow"}"#)
            .send()
            .await
            .expect("slow search response")
    });
    entered.notified().await;

    // Second business & OAuth requests are rejected with 503 JSON.
    let saturated_search = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .body(r#"{"query":"second"}"#)
        .send()
        .await
        .expect("saturated search");
    assert_eq!(saturated_search.status(), 503);
    let saturated_body = saturated_search.text().await.unwrap();
    assert!(
        saturated_body.contains(r#""code":"dependency_failure""#)
            && saturated_body.contains(r#""retryable":true"#),
        "unexpected saturated 503 body: {saturated_body}"
    );

    let saturated_rpc = client
        .post(format!("http://{}/rpc", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"aginix.v1.Search","params":{"query":"second"}}"#)
        .send()
        .await
        .expect("saturated rpc");
    assert_eq!(saturated_rpc.status(), 503);

    let saturated_oauth = client
        .get(format!("http://{}/auth/github/start", server.addr))
        .send()
        .await
        .expect("saturated oauth");
    assert_eq!(saturated_oauth.status(), 503);

    // Operational probes and metrics all succeed with 200 despite saturated business limit.
    for path in ["/healthz", "/readyz", "/metrics"] {
        let resp = client
            .get(format!("http://{}{path}", server.addr))
            .send()
            .await
            .expect("probe during saturation");
        assert_eq!(
            resp.status(),
            200,
            "{path} must return 200 when max_connections is saturated"
        );
    }

    // Release slow search -> completes 200 and server shuts down cleanly.
    release.notify_one();
    let slow_resp = slow_task.await.unwrap();
    assert_eq!(slow_resp.status(), 200);
    assert!(slow_resp.text().await.unwrap().contains("Slow Hit"));

    server.shutdown.shutdown();
    server.task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn pre_drain_delay_marks_readyz_503_immediately_while_draining_in_flight_search() {
    let pre_drain = Duration::from_millis(250);
    let (server, entered, release) =
        spawn_blocking_search_server("pre-drain-delay", 4, pre_drain).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let session = login_over_http(&client, server.addr, false).await;

    // Start an in-flight search request.
    let slow_client = client.clone();
    let slow_addr = server.addr;
    let slow_session = session.clone();
    let slow_task = tokio::spawn(async move {
        slow_client
            .post(format!("http://{slow_addr}/v1/search"))
            .header("Authorization", format!("Bearer {slow_session}"))
            .body(r#"{"query":"in-flight"}"#)
            .send()
            .await
            .expect("in-flight search response")
    });
    entered.notified().await;

    let shutdown_started = std::time::Instant::now();
    server.shutdown.shutdown();

    // Immediately after shutdown(), /readyz flips to 503 while /healthz stays 200.
    let readyz = client
        .get(format!("http://{}/readyz", server.addr))
        .send()
        .await
        .expect("readyz during pre-drain");
    assert_eq!(readyz.status(), 503);

    let healthz = client
        .get(format!("http://{}/healthz", server.addr))
        .send()
        .await
        .expect("healthz during pre-drain");
    assert_eq!(healthz.status(), 200);

    // New residual business & OAuth requests arriving after shutdown() during pre_drain_delay
    // must still be served (200 / 302) while kube-proxy/EndpointSlice propagates unready state.
    let residual_search = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .body(r#"{"query":"residual"}"#)
        .send()
        .await
        .expect("residual search during pre-drain");
    assert_eq!(
        residual_search.status(),
        200,
        "residual POST /v1/search during pre_drain_delay must return 200"
    );
    assert!(residual_search.text().await.unwrap().contains("Slow Hit"));

    let residual_rpc = client
        .post(format!("http://{}/rpc", server.addr))
        .header("Authorization", format!("Bearer {session}"))
        .body(r#"{"jsonrpc":"2.0","id":7,"method":"aginix.v1.Search","params":{"query":"residual-rpc"}}"#)
        .send()
        .await
        .expect("residual rpc during pre-drain");
    assert_eq!(
        residual_rpc.status(),
        200,
        "residual POST /rpc during pre_drain_delay must return 200"
    );
    assert!(residual_rpc.text().await.unwrap().contains("Slow Hit"));

    let residual_oauth = client
        .get(format!("http://{}/auth/github/start", server.addr))
        .send()
        .await
        .expect("residual oauth during pre-drain");
    assert_eq!(
        residual_oauth.status(),
        302,
        "residual GET /auth/github/start during pre_drain_delay must return 302"
    );
    assert!(residual_oauth.headers().contains_key("location"));

    // Release the in-flight search during the pre-drain window -> completes 200.
    release.notify_one();
    let slow_resp = slow_task.await.unwrap();
    assert_eq!(slow_resp.status(), 200);
    assert!(slow_resp.text().await.unwrap().contains("Slow Hit"));

    server.task.await.unwrap().expect("clean shutdown");
    assert!(
        shutdown_started.elapsed() >= Duration::from_millis(200),
        "expected server to wait pre_drain_delay before exiting, elapsed={:?}",
        shutdown_started.elapsed()
    );
}

#[tokio::test]
async fn readyz_aggregates_async_audit_sink_readiness() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use aginix::{AsyncAuditSink, AuditDurability, AuditError, AuditEvent};

    #[derive(Debug)]
    struct ToggleAsyncAudit {
        ready: AtomicBool,
    }

    impl AsyncAuditSink for ToggleAsyncAudit {
        fn record(&self, _event: AuditEvent) -> BoxFuture<'_, std::result::Result<(), AuditError>> {
            Box::pin(async { Ok(()) })
        }

        fn durability(&self) -> AuditDurability {
            AuditDurability::Durable
        }

        fn readiness(&self) -> BoxFuture<'_, bool> {
            let ready = self.ready.load(Ordering::Acquire);
            Box::pin(async move { ready })
        }
    }

    let dir = TempDir::new("async-audit-readyz");
    let audit_sink = Arc::new(ToggleAsyncAudit {
        ready: AtomicBool::new(true),
    });
    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([0x22; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions"),
    );
    let identity = GitHubSessionIdentityProvider::new(Arc::clone(&sessions));
    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 25,
            max_response_bytes: 128 * 1024,
        },
    )
    .expect("retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime");
    let service = DeliveryService::new(
        runtime,
        identity,
        InMemoryQuota::default(),
        DeliveryServicePolicy::default(),
    )
    .expect("service");
    let endpoint = Arc::new(DeliveryEndpoint::new(service, None).expect("endpoint"));
    let flow = Arc::new(
        GitHubOAuthFlow::new(
            GitHubOAuthConfig::github(
                "client-123",
                "env:FAKE_GH_SECRET",
                "https://search.example.com/auth/github/callback",
            ),
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([0x11; 32]),
            Duration::from_secs(5),
        )
        .expect("flow"),
    );
    let mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-1".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .expect("mapper"),
    );
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke-outbox.log"),
            EncryptedSecretProtector::new([0x44; 32]),
        )
        .expect("outbox"),
    );
    let oauth = GitHubOAuthHttpHandler::new(
        flow,
        mapper,
        sessions,
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("oauth")
    .with_async_audit_sink(Arc::clone(&audit_sink) as Arc<dyn AsyncAuditSink>);

    let router = CompositeServerRouter::new(endpoint, oauth, 64 * 1024, None)
        .expect("router")
        .with_async_audit_sink(Arc::clone(&audit_sink) as Arc<dyn AsyncAuditSink>)
        .with_access_log_sink(Arc::new(|_| {}));
    let drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    let client = reqwest::Client::new();
    let ok = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz ready");
    assert_eq!(ok.status(), 200);

    audit_sink.ready.store(false, Ordering::Release);
    let degraded = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz degraded");
    assert_eq!(degraded.status(), 503);

    audit_sink.ready.store(true, Ordering::Release);
    let recovered = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz recovered");
    assert_eq!(recovered.status(), 200);

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn configured_trusted_proxy_enforces_business_routes_while_keeping_probes_and_metrics_open() {
    let proxy = TrustedProxyPolicy::https(
        vec![TrustedProxyNetwork::parse("127.0.0.1/32").unwrap()],
        ["search.example.com"],
    );
    let server =
        spawn_test_server("proxy-long-timeout", Duration::from_secs(60), Some(proxy)).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Probes and /metrics bypass proxy headers even when [trusted_proxy] is configured.
    for path in ["/healthz", "/readyz", "/metrics"] {
        let resp = client
            .get(format!("http://{}{path}", server.addr))
            .send()
            .await
            .expect("probe");
        assert_eq!(resp.status(), 200, "{path} must bypass trusted_proxy");
    }

    // Business and OAuth routes reject missing X-Forwarded-* headers when [trusted_proxy] is set.
    let blocked_oauth = client
        .get(format!("http://{}/auth/github/start", server.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_oauth.status(), 401);

    let blocked_search = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("Authorization", "Bearer any")
        .body(r#"{"query":"rust"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_search.status(), 403);

    // With valid proxy headers and max_timeout_secs=60 (> 30!), OAuth + search succeed.
    let session = login_over_http(&client, server.addr, true).await;
    let ok = client
        .post(format!("http://{}/v1/search", server.addr))
        .header("X-Forwarded-Proto", "https")
        .header("X-Forwarded-Host", "search.example.com")
        .header("Authorization", format!("Bearer {session}"))
        .body(r#"{"query":"rust","limit":5}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    // Trigger shutdown -> graceful exit.
    server.shutdown.shutdown();
    server.task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn slow_and_oversized_request_bodies_return_json_and_release_concurrency() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let dir = TempDir::new("body-limits");
    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 25,
            max_response_bytes: 128 * 1024,
        },
    )
    .expect("retriever");
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .expect("governance")
        .require_production_retriever()
        .expect("runtime");
    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([0x33; 32]),
            Duration::from_secs(3600),
        )
        .expect("sessions"),
    );
    let identity = GitHubSessionIdentityProvider::new(Arc::clone(&sessions));
    let service = DeliveryService::new(
        runtime,
        identity,
        InMemoryQuota::default(),
        DeliveryServicePolicy::default(),
    )
    .expect("service");
    let endpoint = Arc::new(DeliveryEndpoint::new(service, None).expect("endpoint"));
    let flow = Arc::new(
        GitHubOAuthFlow::new(
            GitHubOAuthConfig::github(
                "client-123",
                "env:FAKE_GH_SECRET",
                "https://search.example.com/auth/github/callback",
            ),
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([0x11; 32]),
            Duration::from_secs(5),
        )
        .expect("flow"),
    );
    let mapper = Arc::new(
        GitHubClaimMapper::new(
            vec![GitHubOrganizationMapping {
                organization: "example-org".into(),
                tenant_id: "tenant-1".into(),
                permissions: vec!["search:read".into()],
                data_scopes: vec!["docs".into()],
            }],
            "policy-v1",
        )
        .expect("mapper"),
    );
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke-outbox.log"),
            EncryptedSecretProtector::new([0x44; 32]),
        )
        .expect("outbox"),
    );
    let oauth = GitHubOAuthHttpHandler::new(
        flow,
        mapper,
        sessions,
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .expect("oauth");

    let logs: Arc<Mutex<Vec<AccessLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_sink = Arc::clone(&logs);
    let read_timeout = Duration::from_millis(150);
    let router = CompositeServerRouter::new(endpoint, oauth, 64, None)
        .expect("router")
        .with_read_timeout(read_timeout)
        .expect("read timeout")
        .with_access_log_sink(Arc::new(move |entry| {
            logs_sink.lock().unwrap().push(entry);
        }));
    let drain_router = router.clone();
    let http_config = HttpServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_limits(4096, 64)
        .with_timeouts(read_timeout, Duration::from_secs(2), Duration::from_secs(2))
        .with_max_connections(1);
    let server = AxumServer::bind(http_config, router.into_axum_router(), move || {
        drain_router.begin_draining();
    })
    .await
    .expect("bind");
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());

    // 1. Stalled slow request body must abort at read_timeout with 408 JSON and release the sole slot.
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(
            b"POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{",
        )
        .await
        .expect("write partial body");
    let mut raw_response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        stream.read_to_end(&mut raw_response),
    )
    .await
    .expect("slow body must not hang past read_timeout")
    .expect("read 408");
    let response_text = String::from_utf8_lossy(&raw_response);
    assert!(
        response_text.starts_with("HTTP/1.1 408 "),
        "expected 408 Request Timeout, got: {response_text}"
    );
    assert!(
        response_text.contains(r#"{"error":{"code":"timeout","retryable":true}}"#),
        "expected structured JSON 408 body, got: {response_text}"
    );

    // Sole concurrency permit must be released immediately after 408.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let health = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("healthz after slow body release");
    assert_eq!(health.status(), 200);

    // 2. Oversized bodies return structured JSON 413 on both /v1/search and /rpc.
    let oversized_search = client
        .post(format!("http://{addr}/v1/search"))
        .body(vec![b'a'; 128])
        .send()
        .await
        .expect("oversized search");
    assert_eq!(oversized_search.status(), 413);
    let oversized_search_text = oversized_search.text().await.unwrap();
    assert!(
        oversized_search_text.contains(r#""code":"budget_exceeded""#),
        "unexpected 413 body: {oversized_search_text}"
    );

    let oversized_rpc = client
        .post(format!("http://{addr}/rpc"))
        .body(vec![b'b'; 128])
        .send()
        .await
        .expect("oversized rpc");
    assert_eq!(oversized_rpc.status(), 413);
    let oversized_rpc_text = oversized_rpc.text().await.unwrap();
    assert!(
        oversized_rpc_text.contains(r#""jsonrpc":"2.0""#)
            && oversized_rpc_text.contains(r#""code":-32600"#),
        "unexpected rpc 413 body: {oversized_rpc_text}"
    );

    // Access logs must include 408 and both 413 responses.
    let statuses: Vec<u16> = logs.lock().unwrap().iter().map(|e| e.status).collect();
    assert!(statuses.contains(&408), "missing 408 in logs: {statuses:?}");
    assert_eq!(
        statuses.iter().filter(|&&s| s == 413).count(),
        2,
        "expected two 413 entries in logs: {statuses:?}"
    );

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn transport_security_rejects_unauthorized_proxy_before_reading_slow_body() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let proxy = TrustedProxyPolicy::https(
        vec![TrustedProxyNetwork::parse("127.0.0.1/32").unwrap()],
        ["search.example.com"],
    );
    // Default read_timeout is 10s; rejecting before body read must complete almost immediately.
    let server =
        spawn_test_server("security-before-body", Duration::from_secs(5), Some(proxy)).await;

    for path in ["/v1/search", "/rpc"] {
        let mut stream = tokio::net::TcpStream::connect(server.addr)
            .await
            .expect("connect");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{{"
        );
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        let started = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut resp))
            .await
            .expect("must reject unauthorized request without waiting for body")
            .expect("read");
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 403 "),
            "{path} expected 403 before body read, got: {text}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "{path} waited too long before rejecting: {:?}",
            started.elapsed()
        );
    }

    server.shutdown.shutdown();
    server.task.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn eval_compare_enforces_permissions_validates_overrides_and_routes_model() {
    use aginix::{
        AuthenticatedIdentity, AuthenticationRequest, DynamicPolicySnapshot, DynamicPolicyStore,
        DynamicPromptProfile, DynamicTenant, GlobalHardCeilings, IdentityProvider,
    };
    use std::collections::BTreeMap;

    struct StaticMapIdentity(BTreeMap<String, AuthenticatedIdentity>);
    impl IdentityProvider for StaticMapIdentity {
        fn authenticate<'a>(
            &'a self,
            request: &'a AuthenticationRequest,
        ) -> BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
            let tok = request.credential.to_owned();
            let found = self.0.get(&tok).cloned();
            Box::pin(async move { found.ok_or(aginix::AginixError::Unauthorized) })
        }
    }

    let mut identities = BTreeMap::new();
    identities.insert(
        "tok-eval-ok".into(),
        AuthenticatedIdentity::new(
            "sub-eval",
            "tenant-a",
            vec!["search:read".into(), "eval:run".into()],
            vec!["docs".into()],
            "test",
            "v1",
        )
        .unwrap(),
    );
    identities.insert(
        "tok-search-only".into(),
        AuthenticatedIdentity::new(
            "sub-search",
            "tenant-a",
            vec!["search:read".into()],
            vec!["docs".into()],
            "test",
            "v1",
        )
        .unwrap(),
    );
    identities.insert(
        "tok-eval-only".into(),
        AuthenticatedIdentity::new(
            "sub-eval-only",
            "tenant-a",
            vec!["eval:run".into()],
            vec!["docs".into()],
            "test",
            "v1",
        )
        .unwrap(),
    );

    let dir = TempDir::new("eval-compare-e2e");
    let retriever = ProductionRetriever::new(
        FakeSearchBackend,
        "stub-search",
        RetrievalCapabilities {
            tenant_filter_pushdown: true,
            data_scope_filter_pushdown: true,
            bounded_pagination: true,
            bounded_response: true,
            provenance: true,
            max_page_items: 10,
            max_response_bytes: 16 * 1024,
        },
    )
    .unwrap();
    let runtime = AsyncAgentRuntime::new(DefaultQueryPlanner, retriever, DefaultReranker)
        .with_data_governance_policy(DataGovernancePolicy::production_strict())
        .unwrap()
        .require_production_retriever()
        .unwrap();
    let policy_store = Arc::new(DynamicPolicyStore::new(
        GlobalHardCeilings {
            max_iterations: 4,
            max_tasks: 8,
            max_candidates: 64,
            max_limit: 20,
            quota_window_secs: 60,
            quota_max_requests: 100,
            quota_max_active: 10,
            require_grounding: true,
        },
        BTreeMap::new(),
        GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap(),
        "policy-v1",
    ));
    policy_store
        .apply_snapshot(DynamicPolicySnapshot {
            revision: 1,
            tenants: vec![DynamicTenant {
                tenant_id: "tenant-a".into(),
                display_name: "Tenant A".into(),
                status: "active".into(),
                revision: 1,
            }],
            prompt_profiles: vec![DynamicPromptProfile {
                profile_id: "strict-v2".into(),
                name: "Strict V2".into(),
                system_prompt: "Cite every claim.".into(),
                temperature: 0.1,
                max_context_chars: 8000,
                min_citations: 1,
            }],
            ..Default::default()
        })
        .unwrap();
    let service = DeliveryService::new(
        runtime,
        StaticMapIdentity(identities),
        InMemoryQuota::default(),
        DeliveryServicePolicy::default(),
    )
    .unwrap()
    .with_dynamic_policy(Arc::clone(&policy_store));
    let endpoint = Arc::new(DeliveryEndpoint::new(service, None).unwrap());
    let sessions = Arc::new(
        InMemoryGitHubSessionStore::new(
            HmacSessionTokenProtector::new([9u8; 32]),
            Duration::from_secs(3600),
        )
        .unwrap(),
    );
    let github_flow = Arc::new(
        GitHubOAuthFlow::new(
            GitHubOAuthConfig::github(
                "gh-client",
                "env:GH_SECRET",
                "https://search.example.com/auth/github/callback",
            ),
            FakeGitHubTransport,
            FakeGitHubSecrets,
            InMemoryOAuthStateStore::default(),
            Sha256OAuthStateProtector::new([3u8; 32]),
            Duration::from_secs(5),
        )
        .unwrap(),
    );
    let outbox = Arc::new(
        EncryptedFileRevokeOutbox::open(
            dir.file("revoke.log"),
            EncryptedSecretProtector::new([7u8; 32]),
        )
        .unwrap(),
    );
    let github_oauth = GitHubOAuthHttpHandler::new(
        github_flow,
        Arc::new(GitHubClaimMapper::new(Vec::new(), "policy-v1").unwrap()),
        sessions,
        outbox,
        Duration::from_secs(300),
        Duration::from_secs(3600),
    )
    .unwrap();
    let router = CompositeServerRouter::new(endpoint, github_oauth, 64 * 1024, None)
        .unwrap()
        .with_dynamic_policy(Arc::clone(&policy_store));
    let drain_router = router.clone();
    let server = AxumServer::bind(
        HttpServerConfig::new("127.0.0.1:0".parse().unwrap()),
        router.into_axum_router(),
        move || drain_router.begin_draining(),
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    let client = reqwest::Client::new();

    // 1. Missing eval:run or missing search:read -> 403.
    for tok in ["tok-search-only", "tok-eval-only"] {
        let resp = client
            .post(format!("http://{addr}/v1/eval/compare"))
            .bearer_auth(tok)
            .header("content-type", "application/json")
            .body(r#"{"query":"aginix","limit":5}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "expected 403 for token {tok}");
    }

    // 2. Out-of-bounds reranker_top_n or unknown prompt_profile_id or unknown provider -> 400.
    for bad_body in [
        r#"{"query":"aginix","overrides":{"reranker_top_n":101}}"#,
        r#"{"query":"aginix","overrides":{"prompt_profile_id":"nonexistent"}}"#,
        r#"{"query":"aginix","overrides":{"chat_provider_id":"unregistered"}}"#,
    ] {
        let resp = client
            .post(format!("http://{addr}/v1/eval/compare"))
            .bearer_auth("tok-eval-ok")
            .header("content-type", "application/json")
            .body(bad_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "expected 400 for body {bad_body}");
    }

    // 3. Valid compare request with registered prompt_profile_id & reranker override -> 200 + Cache-Control: no-store.
    let ok_resp = client
        .post(format!("http://{addr}/v1/eval/compare"))
        .bearer_auth("tok-eval-ok")
        .header("content-type", "application/json")
        .body(r#"{"query":"aginix","limit":5,"answer_mode":false,"overrides":{"prompt_profile_id":"strict-v2","reranker_enabled":false,"reranker_top_n":3}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(
        ok_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let ok_body = ok_resp.text().await.unwrap();
    assert!(ok_body.contains(r#""status":"completed""#));

    shutdown.shutdown();
    task.await.unwrap().expect("clean shutdown");
}
