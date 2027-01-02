#![allow(missing_docs)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

use aginix::{
    authenticate, configure_redaction_key, derive_redaction_key, AuthenticatedIdentity,
    AuthenticationRequest, BufferedAuditSink, EnvFileSecretProvider, IdentityProvider,
    ServerConfig, ServerRuntimeAssembly, ToolCall, ToolDescriptor, ToolRegistry, TraceContext,
};

/// Serializes tests in this integration binary that mutate or inspect the process-wide
/// identifier redaction HMAC key via `ServerRuntimeAssembly::build` or `configure_redaction_key`.
fn redaction_key_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

const CANARY_SEARCH_KEY: &str = "canary-search-api-secret-918273";
const CANARY_REDIS_PASS: &str = "canary-redis-acl-password-827364";
const CANARY_GITHUB_SECRET: &str = "canary-github-client-secret-736455";
const CANARY_OPENAI_KEY: &str = "canary-openai-api-secret-645546";
const CANARY_MALFORMED_KEY: &str = "canary-malformed-32-byte-key-554637";
const CANARY_K8S_AUDIT_KEY: &str = "canary-k8s-audit-key-778899";
const CANARY_K8S_CP_KEY: &str = "canary-k8s-control-plane-key-991122";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aginix-bootstrap-contract-{}-{label}-{id}",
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

fn example_config_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("config/aginix-server.example.toml")
}

fn example_secret_env() -> Vec<(&'static str, String)> {
    vec![
        ("AGINIX_SEARCH_API_KEY", CANARY_SEARCH_KEY.to_owned()),
        ("AGINIX_REDIS_PASSWORD", CANARY_REDIS_PASS.to_owned()),
        (
            "AGINIX_GITHUB_CLIENT_SECRET",
            CANARY_GITHUB_SECRET.to_owned(),
        ),
        ("AGINIX_OAUTH_STATE_HMAC_KEY", hex_key(0x1a)),
        ("AGINIX_OAUTH_STATE_AES_KEY", hex_key(0x2b)),
        ("AGINIX_OAUTH_SESSION_HMAC_KEY", hex_key(0x3c)),
        ("AGINIX_OAUTH_SESSION_AES_KEY", hex_key(0x4d)),
    ]
}

fn assert_no_secrets_leaked(stdout: &str, stderr: &str, canaries: &[String]) {
    for canary in canaries {
        assert!(
            !stdout.contains(canary),
            "stdout leaked secret canary: {stdout}"
        );
        assert!(
            !stderr.contains(canary),
            "stderr leaked secret canary: {stderr}"
        );
    }
}

#[test]
fn example_config_parses_and_passes_check_config_via_binary() {
    let config_path = example_config_path();
    let parsed = ServerConfig::from_file(&config_path).expect("example config must parse cleanly");
    assert!(parsed.synthesis.is_none());
    assert!(parsed.audit.is_none());
    assert!(parsed.metrics.as_ref().is_some_and(|m| m.enabled));

    let envs = example_secret_env();
    let canaries: Vec<String> = envs.iter().map(|(_, value)| value.clone()).collect();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_aginix-server"));
    cmd.arg("--config")
        .arg(&config_path)
        .arg("--check-config")
        .env_remove("AGINIX_CONFIG");
    for (key, value) in &envs {
        cmd.env(key, value);
    }

    let output = cmd.output().expect("execute aginix-server --check-config");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "expected exit code 0, got {:?}; stdout={stdout:?}; stderr={stderr:?}",
        output.status.code()
    );
    assert!(
        stdout.contains("aginix-server config ok:"),
        "expected config ok summary on stdout, got: {stdout:?}"
    );
    assert!(
        stdout.contains("bind=127.0.0.1:8080"),
        "expected bind address summary on stdout, got: {stdout:?}"
    );
    assert!(
        stdout.contains("authorities=1"),
        "expected authority count on stdout, got: {stdout:?}"
    );
    assert!(
        stdout.contains("synthesis=false"),
        "expected synthesis=false on stdout, got: {stdout:?}"
    );
    assert!(
        stdout.contains("audit=false"),
        "expected audit=false on stdout, got: {stdout:?}"
    );
    assert!(
        stdout.contains("metrics=true"),
        "expected metrics=true on stdout, got: {stdout:?}"
    );
    assert_no_secrets_leaked(&stdout, &stderr, &canaries);
}

#[test]
fn binary_supports_aginix_config_env_fallback_and_rejects_missing_secret() {
    let config_path = example_config_path();
    let envs = example_secret_env();
    let mut canaries: Vec<String> = envs.iter().map(|(_, value)| value.clone()).collect();
    canaries.push(CANARY_MALFORMED_KEY.to_owned());

    // 1. AGINIX_CONFIG env fallback succeeds without --config flag.
    let mut ok_cmd = Command::new(env!("CARGO_BIN_EXE_aginix-server"));
    ok_cmd
        .arg("--check-config")
        .env("AGINIX_CONFIG", &config_path);
    for (key, value) in &envs {
        ok_cmd.env(key, value);
    }
    let ok_output = ok_cmd.output().expect("execute aginix-server via env");
    let ok_stdout = String::from_utf8_lossy(&ok_output.stdout);
    let ok_stderr = String::from_utf8_lossy(&ok_output.stderr);
    assert!(
        ok_output.status.success(),
        "expected env fallback success, got {:?}; stderr={ok_stderr:?}",
        ok_output.status.code()
    );
    assert!(
        ok_stdout.contains("aginix-server config ok:"),
        "expected config ok summary, got: {ok_stdout:?}"
    );
    assert_no_secrets_leaked(&ok_stdout, &ok_stderr, &canaries);

    // 2. Missing required secret fails closed without leaking other secrets.
    let mut missing_cmd = Command::new(env!("CARGO_BIN_EXE_aginix-server"));
    missing_cmd
        .arg("--check-config")
        .env("AGINIX_CONFIG", &config_path)
        .env_remove("AGINIX_GITHUB_CLIENT_SECRET");
    for (key, value) in &envs {
        if *key != "AGINIX_GITHUB_CLIENT_SECRET" {
            missing_cmd.env(key, value);
        }
    }
    let missing_output = missing_cmd
        .output()
        .expect("execute aginix-server with missing secret");
    let missing_stdout = String::from_utf8_lossy(&missing_output.stdout);
    let missing_stderr = String::from_utf8_lossy(&missing_output.stderr);
    assert!(
        !missing_output.status.success(),
        "expected non-zero exit when required secret is missing"
    );
    assert!(
        missing_stderr.contains("aginix-server:"),
        "expected error diagnostic on stderr, got: {missing_stderr:?}"
    );
    assert_no_secrets_leaked(&missing_stdout, &missing_stderr, &canaries);

    // 3. Malformed 32-byte key fails closed without leaking malformed key value.
    let mut bad_key_cmd = Command::new(env!("CARGO_BIN_EXE_aginix-server"));
    bad_key_cmd
        .arg("--check-config")
        .env("AGINIX_CONFIG", &config_path);
    for (key, value) in &envs {
        if *key == "AGINIX_OAUTH_STATE_HMAC_KEY" {
            bad_key_cmd.env(key, CANARY_MALFORMED_KEY);
        } else {
            bad_key_cmd.env(key, value);
        }
    }
    let bad_key_output = bad_key_cmd
        .output()
        .expect("execute aginix-server with malformed key");
    let bad_key_stdout = String::from_utf8_lossy(&bad_key_output.stdout);
    let bad_key_stderr = String::from_utf8_lossy(&bad_key_output.stderr);
    assert!(
        !bad_key_output.status.success(),
        "expected non-zero exit for malformed 32-byte key"
    );
    assert_no_secrets_leaked(&bad_key_stdout, &bad_key_stderr, &canaries);
}

#[test]
fn binary_rejects_unknown_flag_and_missing_config() {
    let unknown_output = Command::new(env!("CARGO_BIN_EXE_aginix-server"))
        .arg("--unknown")
        .env_remove("AGINIX_CONFIG")
        .output()
        .expect("execute aginix-server --unknown");
    assert!(
        !unknown_output.status.success(),
        "expected non-zero exit for unknown flag"
    );
    let unknown_stderr = String::from_utf8_lossy(&unknown_output.stderr);
    assert!(
        unknown_stderr.contains("aginix-server:"),
        "expected diagnostic on stderr, got: {unknown_stderr:?}"
    );

    let missing_config_output = Command::new(env!("CARGO_BIN_EXE_aginix-server"))
        .env_remove("AGINIX_CONFIG")
        .output()
        .expect("execute aginix-server with no config");
    assert!(
        !missing_config_output.status.success(),
        "expected non-zero exit when neither --config nor AGINIX_CONFIG is set"
    );
    let missing_stderr = String::from_utf8_lossy(&missing_config_output.stderr);
    assert!(
        missing_stderr.contains("aginix-server:"),
        "expected diagnostic on stderr, got: {missing_stderr:?}"
    );
}

#[tokio::test]
async fn built_server_with_optional_openai_and_file_audit_binds_and_shuts_down_cleanly() {
    let _guard = redaction_key_lock().lock().await;
    let dir = TempDir::new("full-runtime");
    let outbox_path = dir.join("github-revoke-outbox.log");
    let audit_path = dir.join("audit.log");

    let toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:0"
drain_timeout_secs = 2
force_stop_timeout_secs = 1

[trusted_proxy]
allowed_networks = ["127.0.0.1/32"]
require_mtls = false
allowed_authorities = ["search.example.com"]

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
secret_ref = "env:CONTRACT_SEARCH_KEY"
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
password_secret_ref = "env:CONTRACT_REDIS_PASS"
timeout_secs = 2

[redis.quota]
window_secs = 60
max_requests = 600
max_active = 32
reservation_ttl_secs = 120
key_prefix = "aginix:contract:quota"

[github_oauth]
client_id = "Iv1.contract123456"
client_secret_ref = "env:CONTRACT_GITHUB_SECRET"
redirect_uri = "https://search.example.com/auth/github/callback"
scopes = ["read:user", "read:org"]
state_ttl_secs = 300
session_ttl_secs = 3600
timeout_secs = 5
state_prefix = "aginix:oauth:state"
session_prefix = "aginix:oauth:session"
state_hmac_key_ref = "env:CONTRACT_STATE_HMAC_KEY"
state_aes_key_ref = "env:CONTRACT_STATE_AES_KEY"
session_hmac_key_ref = "env:CONTRACT_SESSION_HMAC_KEY"
session_aes_key_ref = "env:CONTRACT_SESSION_AES_KEY"
revoke_outbox_path = "{}"
policy_version = "policy-v1"

[[github_oauth.organization_mappings]]
organization = "acme-eng"
tenant_id = "tenant-acme"
permissions = ["search:read"]
data_scopes = ["docs", "wiki"]

[synthesis.openai]
endpoint = "https://api.openai.com/v1/chat/completions"
allowed_hosts = ["api.openai.com"]
model = "gpt-4.1-mini"
api_key_ref = "env:CONTRACT_OPENAI_KEY"
timeout_secs = 15
max_attempts = 2
max_response_bytes = 262144

[audit.file]
path = "{}"
"#,
        outbox_path.display(),
        audit_path.display()
    );

    let config = ServerConfig::from_toml_str(&toml).expect("parse contract server config");
    let secrets = EnvFileSecretProvider::with_env_overrides([
        ("CONTRACT_SEARCH_KEY", CANARY_SEARCH_KEY.to_owned()),
        ("CONTRACT_REDIS_PASS", CANARY_REDIS_PASS.to_owned()),
        ("CONTRACT_GITHUB_SECRET", CANARY_GITHUB_SECRET.to_owned()),
        ("CONTRACT_OPENAI_KEY", CANARY_OPENAI_KEY.to_owned()),
        ("CONTRACT_STATE_HMAC_KEY", hex_key(0x51)),
        ("CONTRACT_STATE_AES_KEY", hex_key(0x62)),
        ("CONTRACT_SESSION_HMAC_KEY", hex_key(0x73)),
        ("CONTRACT_SESSION_AES_KEY", hex_key(0x84)),
    ]);

    let built = ServerRuntimeAssembly::build(&config, secrets).expect("build server");
    assert!(built.synthesis_enabled());
    assert!(built.audit_enabled());
    assert!(built.metrics_enabled());

    let server = built
        .bind()
        .await
        .expect("bind ephemeral local TCP listener");
    let addr = server.local_addr();
    assert_ne!(addr.port(), 0);

    let shutdown = server.shutdown_handle();
    let server_task = tokio::spawn(server.run());
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");

    // Direct HTTP /healthz and unauthenticated /metrics must succeed without proxy headers or mTLS.
    let health = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .expect("healthz response");
    assert_eq!(health.status(), 200);

    let metrics = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .expect("metrics response");
    assert_eq!(metrics.status(), 200);
    assert!(metrics
        .text()
        .await
        .expect("metrics body")
        .contains("aginix_active_requests"));

    shutdown.shutdown();
    server_task
        .await
        .expect("server task did not panic")
        .expect("server exited cleanly after shutdown");
}

#[test]
fn existing_aginix_demo_binary_remains_functional() {
    let output = Command::new(env!("CARGO_BIN_EXE_aginix"))
        .arg("Rust retrieval")
        .output()
        .expect("execute aginix demo binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "expected aginix demo binary to succeed, got {:?}; stderr={stderr:?}",
        output.status.code()
    );
    assert!(
        stdout.contains("iterations:"),
        "expected iterations output from aginix demo binary, got: {stdout:?}"
    );
}

#[test]
fn standalone_binary_accepts_open_metrics_and_omitted_trusted_proxy() {
    let dir = TempDir::new("open-metrics-and-direct-http");
    let base_toml = fs::read_to_string(example_config_path()).expect("read example config");
    let envs = example_secret_env();

    let direct_toml = format!(
        "{}\n[metrics]\n{}",
        base_toml.split("\n[trusted_proxy]\n").next().unwrap(),
        base_toml.split("\n[metrics]\n").nth(1).unwrap()
    );
    let direct_path = dir.join("direct.toml");
    fs::write(&direct_path, direct_toml).expect("write direct config");

    let mut metrics_cmd = Command::new(env!("CARGO_BIN_EXE_aginix-server"));
    metrics_cmd
        .arg("--config")
        .arg(&direct_path)
        .arg("--check-config")
        .env_remove("AGINIX_CONFIG");
    for (key, value) in &envs {
        metrics_cmd.env(key, value);
    }
    let metrics_out = metrics_cmd
        .output()
        .expect("run aginix-server check-config");
    let stdout = String::from_utf8_lossy(&metrics_out.stdout);
    let stderr = String::from_utf8_lossy(&metrics_out.stderr);
    assert!(
        metrics_out.status.success(),
        "expected standalone binary to accept open /metrics and omitted trusted_proxy; stderr={stderr:?}"
    );
    assert!(stdout.contains("authorities=0"));
    assert!(stdout.contains("metrics=true"));
}

#[test]
fn docker_example_config_remains_backward_compatible() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let main_example_path = example_config_path();
    let docker_config_path = root.join("deploy/docker/server.example.toml");

    let main_raw = fs::read_to_string(&main_example_path).expect("read main example config");
    for documented_k8s_field in [
        "pre_drain_delay_secs",
        "http1_only",
        "pool_idle_timeout_secs",
        "[github_oauth.revoke_outbox]",
        "redaction_hmac_key_ref",
        "[audit.http]",
    ] {
        assert!(
            main_raw.contains(documented_k8s_field),
            "config/aginix-server.example.toml must document `{documented_k8s_field}`"
        );
    }

    let main_parsed =
        ServerConfig::from_file(&main_example_path).expect("main example config must parse");
    let parsed = ServerConfig::from_file(&docker_config_path)
        .expect("deploy/docker/server.example.toml must remain backward compatible");
    assert!(parsed.trusted_proxy.is_none());
    assert!(parsed
        .effective_file_revoke_outbox_path()
        .unwrap()
        .is_some());
    assert!(parsed.redis_revoke_outbox_policy().unwrap().is_none());
    assert!(parsed.audit.as_ref().is_some_and(|a| a.file.is_some()));
    assert!(parsed.http_audit_policy().unwrap().is_none());

    // Core runtime/delivery policy and metrics defaults stay aligned between both example templates.
    assert_eq!(parsed.policy, main_parsed.policy);
    assert_eq!(parsed.metrics, main_parsed.metrics);
    assert_eq!(
        parsed.search.max_page_items,
        main_parsed.search.max_page_items
    );
    assert_eq!(
        parsed.search.max_response_bytes,
        main_parsed.search.max_response_bytes
    );
    assert_eq!(
        parsed.redis.quota.window_secs,
        main_parsed.redis.quota.window_secs
    );
    assert_eq!(
        parsed.redis.quota.max_requests,
        main_parsed.redis.quota.max_requests
    );
    assert_eq!(
        parsed.redis.quota.max_active,
        main_parsed.redis.quota.max_active
    );
    assert_eq!(
        parsed.github_oauth.policy_version,
        main_parsed.github_oauth.policy_version
    );

    // Both example configs must pass offline `ServerRuntimeAssembly::check_config` cleanly.
    let secrets = EnvFileSecretProvider::with_env_overrides(example_secret_env());
    let main_report = ServerRuntimeAssembly::check_config(&main_parsed, &secrets)
        .expect("config/aginix-server.example.toml must pass offline check_config");
    assert!(main_report.metrics_enabled);
    assert!(!main_report.audit_enabled);

    let temp = TempDir::new("docker-example-check");
    let ca_path = temp.join("ca.pem");
    fs::write(&ca_path, TEST_OFFLINE_CA_PEM).expect("write temp CA cert");
    let docker_raw = fs::read_to_string(&docker_config_path).expect("read docker example config");
    let docker_rewritten = docker_raw
        .replace("/etc/aginix/certs/ca.pem", &ca_path.display().to_string())
        .replace(
            "/var/lib/aginix/github-revoke-outbox.log",
            &temp.join("github-revoke-outbox.log").display().to_string(),
        )
        .replace(
            "/var/lib/aginix/audit.log",
            &temp.join("audit.log").display().to_string(),
        );
    let docker_checked = ServerConfig::from_toml_str(&docker_rewritten)
        .expect("rewritten docker example config must parse");
    let docker_report = ServerRuntimeAssembly::check_config(&docker_checked, &secrets)
        .expect("deploy/docker/server.example.toml must pass offline check_config");
    assert!(docker_report.metrics_enabled);
    assert!(docker_report.audit_enabled);
}

#[tokio::test]
async fn stateless_k8s_config_check_and_build_install_shared_redaction_key_without_locks() {
    let _guard = redaction_key_lock().lock().await;
    let dir = TempDir::new("stateless-k8s-contract");
    let config_path = dir.join("k8s-server.toml");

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
endpoint = "https://search-gateway.default.svc:8443/v1/query"
backend_name = "pgvector-search"
allowed_hosts = ["search-gateway.default.svc"]
secret_ref = "env:K8S_SEARCH_KEY"
max_page_items = 25
max_response_bytes = 524288
timeout_secs = 5
max_attempts = 3
http1_only = true
pool_idle_timeout_secs = 30

[redis]
topology = "cluster"
endpoints = ["rediss://redis-0.default.svc:6379", "rediss://redis-1.default.svc:6379"]
tls = true
username = "aginix"
password_secret_ref = "env:K8S_REDIS_PASS"
timeout_secs = 2

[redis.quota]
window_secs = 60
max_requests = 600
max_active = 32
reservation_ttl_secs = 120
key_prefix = "aginix:k8s:quota"

[github_oauth]
client_id = "Iv1.k8s123456"
client_secret_ref = "env:K8S_GITHUB_SECRET"
redirect_uri = "https://search.example.com/auth/github/callback"
scopes = ["read:user", "read:org"]
state_ttl_secs = 300
session_ttl_secs = 3600
timeout_secs = 5
state_prefix = "aginix:k8s:oauth:state"
session_prefix = "aginix:k8s:oauth:session"
state_hmac_key_ref = "env:K8S_STATE_HMAC_KEY"
state_aes_key_ref = "env:K8S_STATE_AES_KEY"
session_hmac_key_ref = "env:K8S_SESSION_HMAC_KEY"
session_aes_key_ref = "env:K8S_SESSION_AES_KEY"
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
redaction_hmac_key_ref = "env:K8S_REDACTION_HMAC_KEY"

[audit.http]
endpoint = "https://search-gateway.default.svc:8443/internal/v1/audit"
allowed_hosts = ["search-gateway.default.svc"]
api_key_ref = "env:K8S_AUDIT_API_KEY"
timeout_secs = 5
max_response_bytes = 65536
http1_only = true
pool_idle_timeout_secs = 45
"#;
    fs::write(&config_path, toml).expect("write k8s config");

    let explicit_redaction_hex = hex_key(0x9a);
    let session_hmac_hex = hex_key(0x73);
    let env_pairs = vec![
        ("K8S_SEARCH_KEY", CANARY_SEARCH_KEY.to_owned()),
        ("K8S_REDIS_PASS", CANARY_REDIS_PASS.to_owned()),
        ("K8S_GITHUB_SECRET", CANARY_GITHUB_SECRET.to_owned()),
        (
            "K8S_AUDIT_API_KEY",
            "canary-audit-api-secret-999".to_owned(),
        ),
        ("K8S_STATE_HMAC_KEY", hex_key(0x51)),
        ("K8S_STATE_AES_KEY", hex_key(0x62)),
        ("K8S_SESSION_HMAC_KEY", session_hmac_hex.clone()),
        ("K8S_SESSION_AES_KEY", hex_key(0x84)),
        ("K8S_REDACTION_HMAC_KEY", explicit_redaction_hex.clone()),
    ];
    let canaries: Vec<String> = env_pairs.iter().map(|(_, v)| v.clone()).collect();

    // 1. Offline CLI --check-config passes without network or .lock files and leaks no secrets.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_aginix-server"));
    cmd.arg("--config")
        .arg(&config_path)
        .arg("--check-config")
        .env_remove("AGINIX_CONFIG");
    for (k, v) in &env_pairs {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("run --check-config");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected offline --check-config success; stderr={stderr:?}"
    );
    assert!(stdout.contains("audit=true"));
    assert_no_secrets_leaked(&stdout, &stderr, &canaries);

    // Helper to observe the active process redaction fingerprint for a tenant/subject pair.
    struct StaticIdentity;
    impl IdentityProvider for StaticIdentity {
        fn authenticate<'a>(
            &'a self,
            _request: &'a AuthenticationRequest<'a>,
        ) -> aginix::BoxFuture<'a, aginix::Result<AuthenticatedIdentity>> {
            Box::pin(async {
                AuthenticatedIdentity::new(
                    "user-alice",
                    "tenant-acme",
                    vec!["tool:read".into()],
                    vec!["docs".into()],
                    "test-idp",
                    "policy-v1",
                )
            })
        }
    }
    let sample_tenant_fingerprint = || async {
        let verified = authenticate(
            &StaticIdentity,
            &AuthenticationRequest {
                request_id: "req-1",
                trace_id: "trace-1",
                credential: "tok",
            },
        )
        .await
        .expect("verified context");
        let sink = Arc::new(BufferedAuditSink::new(8).expect("buffered sink"));
        let registry = ToolRegistry::new()
            .with_trace_context(TraceContext::new("req-1", "trace-1").unwrap())
            .with_audit_sink(Arc::clone(&sink) as Arc<dyn aginix::AuditSink>)
            .register(ToolDescriptor::read_only("read_doc", 1, vec!["tool:read"]));
        let _ = registry
            .authorize_verified(&verified, &ToolCall::new("read_doc", "{}"))
            .expect("authorize");
        let events = sink.drain(8);
        events[0]
            .tenant_fingerprint()
            .expect("tenant fingerprint")
            .to_owned()
    };

    // 2. Establish a known sentinel redaction key; check_config must NOT mutate it.
    configure_redaction_key([0x01; 32]);
    let before_check = sample_tenant_fingerprint().await;
    let config = ServerConfig::from_toml_str(toml).expect("parse k8s config");
    let secrets = EnvFileSecretProvider::with_env_overrides(env_pairs.clone());
    ServerRuntimeAssembly::check_config(&config, &secrets).expect("check_config ok");
    let after_check = sample_tenant_fingerprint().await;
    assert_eq!(
        before_check, after_check,
        "check_config must not mutate the process-wide redaction HMAC key"
    );

    // 3. build() with explicit redaction_hmac_key_ref installs that exact key.
    let expected_explicit_key = secrets
        .resolve_key_32_ref("env:K8S_REDACTION_HMAC_KEY")
        .expect("decode explicit key");
    let built = ServerRuntimeAssembly::build(&config, secrets.clone()).expect("build k8s server");
    let after_explicit_build = sample_tenant_fingerprint().await;
    configure_redaction_key(expected_explicit_key);
    let expected_explicit_fp = sample_tenant_fingerprint().await;
    assert_eq!(after_explicit_build, expected_explicit_fp);
    assert_ne!(after_explicit_build, before_check);

    // 4. Bind, signal shutdown, and drop cleanly (managed Redis revoke worker stops on Drop).
    let server = built.bind().await.expect("bind k8s server");
    server.shutdown_handle().shutdown();
    drop(server);

    // 5. build() WITHOUT explicit redaction_hmac_key_ref derives key from session_hmac_key,
    //    and pre_drain_delay_secs = 0 exits run() cleanly and promptly with zero .lock files.
    let derived_toml = toml
        .replace("pre_drain_delay_secs = 5", "pre_drain_delay_secs = 0")
        .replace(
            "redaction_hmac_key_ref = \"env:K8S_REDACTION_HMAC_KEY\"\n",
            "",
        );
    let derived_config = ServerConfig::from_toml_str(&derived_toml).expect("derived config");
    let derived_built =
        ServerRuntimeAssembly::build(&derived_config, secrets.clone()).expect("build derived");
    let after_derived_build = sample_tenant_fingerprint().await;
    let session_hmac_key = secrets
        .resolve_key_32_ref("env:K8S_SESSION_HMAC_KEY")
        .expect("session hmac key");
    configure_redaction_key(derive_redaction_key(&session_hmac_key));
    let expected_derived_fp = sample_tenant_fingerprint().await;
    assert_eq!(after_derived_build, expected_derived_fp);
    assert_ne!(after_derived_build, expected_explicit_fp);

    let derived_server = derived_built.bind().await.expect("bind derived server");
    let derived_shutdown = derived_server.shutdown_handle();
    let derived_task = tokio::spawn(derived_server.run());
    derived_shutdown.shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(2), derived_task)
        .await
        .expect("stateless server + Redis revoke worker must exit promptly on shutdown")
        .expect("server task did not panic")
        .expect("clean server exit");

    // Only the written config file exists in dir — zero .lock files created anywhere.
    let entries: Vec<String> = fs::read_dir(&dir.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["k8s-server.toml"]);
}

/// Self-signed dummy X.509 certificate (public cert only, discarded key) used solely
/// for offline `ca_cert_path` PEM/DER parsing validation in bootstrap contract tests.
const TEST_OFFLINE_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDIzCCAgugAwIBAgIUZtHdnLdZy2aDNt/KmCQSEOGeWjowDQYJKoZIhvcNAQEL\n\
BQAwITEfMB0GA1UEAwwWYWdpbml4LW9mZmxpbmUtdGVzdC1jYTAeFw0yNjEyMjQx\n\
MDA1NTlaFw0zNjEyMjExMDA1NTlaMCExHzAdBgNVBAMMFmFnaW5peC1vZmZsaW5l\n\
LXRlc3QtY2EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCzZ7/WMxu1\n\
eULcy63UeYyCbcvdTzZgghtk8MAexJAoXUggptJ6gyqU35HrbpaFE5P6EvEFmLcv\n\
Jc6GNXLNbcNlAj3sCIsWz/uOT2wrYH0dzaI3n/IxcSu4pa/wULOnHvay9DWo8gNI\n\
/MA/i5YvOAJgCooa9Qae1hbGxYdZsS7rzZ0Wss4MLambCDP2UJlzWx/V8XjYFK9R\n\
0P8j6NlTaRttnxEpAmE64eshT3qakysmQGLCCCvlBaMdOlLOjhGA8TD8z6rNyWRo\n\
D/sp8JX7zcD2jir+MxtOEff1uM1kQx8gMdewGM7vR7AKDCCbGoidUtzpzkhgK9C/\n\
WhTh9tC+bSz5AgMBAAGjUzBRMB0GA1UdDgQWBBTJTwAVU9/BXrbljdh+I+yKEMSe\n\
4jAfBgNVHSMEGDAWgBTJTwAVU9/BXrbljdh+I+yKEMSe4jAPBgNVHRMBAf8EBTAD\n\
AQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCD4wkVxVbZeUJm7f5Rcx0c+9npOY9tTboY\n\
zONMHcIHprBgvv+oIqJKsX0UA+0JbrFQqPBjosYjXsd/LAxQWSbMTypQZAxecRSf\n\
rrREnmUn/4JVuDeZG+RJwvAaFdFLOsos3rvdxE7keG3JwCgZYgUtMcD+ogY0k54T\n\
tOi8cn9K//yFAINDCd8gZ7h834Im+kBKXSu9WPuYsGnQvFmyunuljvMcWrIcL1a0\n\
5zSNWRxPTyItkH32trZU3ywFtmsRvFEIEMrMnJPYqVHCaoS8y7m/C635/afGtL6Y\n\
Ex1pEUqBIT2UY1hrrsRMCHwqKJiD8p6ZkIpAsOrP4pJeGCpaG8tk\n\
-----END CERTIFICATE-----\n";

fn extract_configmap_data_block(manifest: &str, key: &str) -> String {
    let marker = format!("  {key}: |");
    let mut lines = manifest.lines();
    while let Some(line) = lines.next() {
        if line.trim_end() == marker {
            let mut block = Vec::new();
            for content_line in lines {
                if let Some(stripped) = content_line.strip_prefix("    ") {
                    block.push(stripped);
                } else if content_line.trim().is_empty() {
                    block.push("");
                } else {
                    break;
                }
            }
            let extracted = block.join("\n");
            assert!(
                !extracted.trim().is_empty(),
                "ConfigMap key `{key}` block must not be empty"
            );
            return extracted;
        }
    }
    panic!("ConfigMap key `{key}` not found in manifest");
}

fn materialize_k8s_server_toml_secrets_and_ca(toml_text: &str, temp: &TempDir) -> String {
    let secrets_dir = temp.join("secrets");
    fs::create_dir_all(&secrets_dir).expect("create temp secrets dir");

    let secret_files = [
        ("aginix_search_api_key", CANARY_SEARCH_KEY.to_owned()),
        ("aginix_audit_api_key", CANARY_K8S_AUDIT_KEY.to_owned()),
        ("aginix_control_plane_api_key", CANARY_K8S_CP_KEY.to_owned()),
        ("aginix_api_key_hmac.key", hex_key(0x66)),
        ("aginix_redis_password", CANARY_REDIS_PASS.to_owned()),
        (
            "aginix_github_client_secret",
            CANARY_GITHUB_SECRET.to_owned(),
        ),
        ("oauth_state_hmac.key", hex_key(0x11)),
        ("oauth_state_aes.key", hex_key(0x22)),
        ("oauth_session_hmac.key", hex_key(0x33)),
        ("oauth_session_aes.key", hex_key(0x44)),
        ("audit_redaction_hmac.key", hex_key(0x55)),
    ];
    for (name, value) in &secret_files {
        fs::write(secrets_dir.join(name), value).expect("write temp secret file");
    }

    let ca_path = temp.join("ca.pem");
    fs::write(&ca_path, TEST_OFFLINE_CA_PEM).expect("write temp test CA cert");

    let secrets_prefix = format!("{}/", secrets_dir.display());
    toml_text
        .replace("/run/secrets/", &secrets_prefix)
        .replace("/etc/aginix/certs/ca.pem", &ca_path.display().to_string())
}

fn assert_no_lock_files_recursive(dir: &Path) {
    for entry in fs::read_dir(dir).expect("read temp dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            assert_no_lock_files_recursive(&path);
        } else {
            let name = entry.file_name();
            assert!(
                !name.to_string_lossy().ends_with(".lock"),
                "unexpected .lock file created during stateless check_config: {}",
                path.display()
            );
        }
    }
}

#[test]
fn k8s_base_server_toml_passes_offline_check_config() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifests = [
        "deploy/k8s/base/configmap-server.yaml",
        "deploy/k8s/overlays/staging/configmap-server-patch.yaml",
        "deploy/k8s/overlays/prod/configmap-server-patch.yaml",
    ];

    let secret_canaries = [
        CANARY_SEARCH_KEY.to_owned(),
        CANARY_K8S_AUDIT_KEY.to_owned(),
        CANARY_K8S_CP_KEY.to_owned(),
        CANARY_REDIS_PASS.to_owned(),
        CANARY_GITHUB_SECRET.to_owned(),
        hex_key(0x11),
        hex_key(0x22),
        hex_key(0x33),
        hex_key(0x44),
        hex_key(0x55),
        hex_key(0x66),
    ];

    for rel_path in manifests {
        let manifest = fs::read_to_string(root.join(rel_path))
            .unwrap_or_else(|err| panic!("failed to read {rel_path}: {err}"));
        let toml_text = extract_configmap_data_block(&manifest, "server.toml");
        let temp = TempDir::new("k8s-server-toml");
        let rewritten = materialize_k8s_server_toml_secrets_and_ca(&toml_text, &temp);

        let config = ServerConfig::from_toml_str(&rewritten)
            .unwrap_or_else(|err| panic!("{rel_path} server.toml failed to parse: {err}"));
        let http_server = config
            .http_server_config()
            .unwrap_or_else(|err| panic!("{rel_path} invalid http_server_config: {err}"));
        assert_eq!(
            http_server.pre_drain_delay,
            Duration::from_secs(5),
            "{rel_path} must configure pre_drain_delay == 5s"
        );
        assert_eq!(
            http_server.drain_timeout,
            Duration::from_secs(30),
            "{rel_path} must configure drain_timeout == 30s"
        );
        assert_eq!(
            http_server.force_stop_timeout,
            Duration::from_secs(5),
            "{rel_path} must configure force_stop_timeout == 5s"
        );

        let search_pool = config
            .search_http_pool_config()
            .unwrap_or_else(|err| panic!("{rel_path} invalid search_http_pool_config: {err}"));
        assert!(
            search_pool.http1_only,
            "{rel_path} must force HTTP/1.1 for L4 ClusterIP load balancing"
        );
        assert_eq!(
            search_pool.pool_idle_timeout,
            Some(Duration::from_secs(30)),
            "{rel_path} must configure search pool_idle_timeout == 30s"
        );
        assert!(
            config
                .effective_file_revoke_outbox_path()
                .expect("outbox path check")
                .is_none(),
            "{rel_path} must use Redis revoke outbox rather than local file outbox"
        );
        assert!(
            config
                .redis_revoke_outbox_policy()
                .expect("redis outbox policy")
                .is_some(),
            "{rel_path} must configure Redis revoke outbox"
        );
        assert!(
            config
                .http_audit_policy()
                .expect("http audit policy")
                .is_some(),
            "{rel_path} must configure HTTP durable audit sink"
        );
        assert!(
            config
                .api_key_hmac_key_ref()
                .expect("api_key_hmac_key_ref")
                .is_some(),
            "{rel_path} must configure shared control_plane.api_key_hmac_key_ref"
        );

        let report = ServerRuntimeAssembly::check_config(&config, &EnvFileSecretProvider::new())
            .unwrap_or_else(|err| panic!("{rel_path} failed offline check_config: {err}"));
        assert!(report.audit_enabled, "{rel_path} must enable audit");
        assert!(report.metrics_enabled, "{rel_path} must enable metrics");
        assert!(
            report.authority_count >= 1,
            "{rel_path} must configure at least one exact trusted_proxy authority"
        );

        let config_debug = format!("{config:?}");
        let report_debug = format!("{report:?}");
        for canary in &secret_canaries {
            assert!(
                !config_debug.contains(canary),
                "{rel_path} ServerConfig Debug output leaked secret canary"
            );
            assert!(
                !report_debug.contains(canary),
                "{rel_path} ConfigCheckReport Debug output leaked secret canary"
            );
        }
        assert_no_lock_files_recursive(&temp.path);
    }
}

#[test]
fn reranker_config_section_passes_offline_check_config_and_rejects_bad_ca_or_secret() {
    let temp = TempDir::new("reranker-check");
    let ca_path = temp.join("rerank-ca.pem");
    fs::write(&ca_path, TEST_OFFLINE_CA_PEM).expect("write test CA cert");

    let base_toml = fs::read_to_string(example_config_path()).expect("read example config");
    let rerank_canary = "canary-reranker-bootstrap-secret-445566";
    let with_reranker = format!(
        "{base_toml}\n[reranker]\nendpoint = \"https://rerank.example.internal/v1/rerank\"\nallowed_hosts = [\"rerank.example.internal\"]\napi_key_ref = \"env:AGINIX_RERANK_API_KEY\"\nmodel = \"bge-reranker-v2-m3\"\ntimeout_secs = 3\nmax_attempts = 2\nmax_response_bytes = 262144\ntop_n = 10\nca_cert_path = \"{}\"\n",
        ca_path.display()
    );
    let config = ServerConfig::from_toml_str(&with_reranker).expect("parse config with [reranker]");
    let proj = config.effective_projection();
    assert!(proj.reranker_enabled);
    assert_eq!(proj.reranker_model.as_deref(), Some("bge-reranker-v2-m3"));
    assert_eq!(
        proj.reranker_secret_source.as_deref(),
        Some("env:<redacted>")
    );

    let mut env_pairs = example_secret_env();
    env_pairs.push(("AGINIX_RERANK_API_KEY", rerank_canary.to_owned()));
    let secrets = EnvFileSecretProvider::with_env_overrides(env_pairs.clone());
    let report = ServerRuntimeAssembly::check_config(&config, &secrets)
        .expect("offline check_config with [reranker] must succeed");
    assert!(report.metrics_enabled);
    assert!(!format!("{config:?}").contains(rerank_canary));
    assert!(!format!("{report:?}").contains(rerank_canary));

    // Missing reranker secret fails closed
    let missing_secrets = EnvFileSecretProvider::with_env_overrides(example_secret_env());
    let err = ServerRuntimeAssembly::check_config(&config, &missing_secrets)
        .expect_err("missing reranker secret must fail check_config");
    assert!(!err.to_string().contains(rerank_canary));

    // Invalid CA PEM fails closed during offline check_config
    let bad_ca = temp.join("bad-ca.pem");
    fs::write(&bad_ca, b"not-a-pem").expect("write bad ca");
    let bad_ca_toml = with_reranker.replace(
        &ca_path.display().to_string(),
        &bad_ca.display().to_string(),
    );
    let bad_ca_config = ServerConfig::from_toml_str(&bad_ca_toml).expect("parse bad ca config");
    assert!(ServerRuntimeAssembly::check_config(&bad_ca_config, &secrets).is_err());
}

#[tokio::test]
async fn async_agent_runtime_loopback_https_reranker_emits_span_and_degrades_on_fault() {
    use aginix::{
        AsyncAgentRuntime, AsyncRetriever, BoxFuture, CancellationToken, DataSensitivity,
        DefaultQueryPlanner, DefaultReranker, Document, ExecutionContext, FallbackReranker,
        HitProvenance, OperationalMetrics, ReqwestRerankerClient, RerankerPolicy,
        RetrievalCapabilities, RetrievalPage, SearchHit, SearchRequest, SearchStatus,
        SpanAttrValue, SpanSink, TokioAsyncExecutor, TraceSpanRecord,
    };
    use std::{
        collections::BTreeMap,
        io::BufRead as _,
        process::{Command, Stdio},
        sync::Mutex,
    };

    struct StaticRetriever {
        hits: Vec<SearchHit>,
    }

    impl AsyncRetriever for StaticRetriever {
        fn capabilities(&self) -> RetrievalCapabilities {
            RetrievalCapabilities {
                tenant_filter_pushdown: true,
                data_scope_filter_pushdown: true,
                bounded_pagination: true,
                bounded_response: true,
                provenance: true,
                max_page_items: 10,
                max_response_bytes: 64 * 1024,
            }
        }

        fn search<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _token: &'a CancellationToken,
        ) -> BoxFuture<'a, aginix::Result<Vec<SearchHit>>> {
            let hits = self.hits.clone();
            Box::pin(async move { Ok(hits) })
        }

        fn search_page<'a>(
            &'a self,
            _request: &'a SearchRequest,
            _scope: &'a aginix::AccessScope,
            _context: &'a ExecutionContext,
            _page_size: usize,
        ) -> BoxFuture<'a, aginix::Result<RetrievalPage>> {
            let hits = self.hits.clone();
            Box::pin(async move {
                Ok(RetrievalPage {
                    hits,
                    next_page_token: None,
                    backend: "pgvector".into(),
                    index_version: Some("v2".into()),
                    response_bytes: 256,
                })
            })
        }
    }

    #[derive(Debug, Default)]
    struct RecordingSpanSink {
        spans: Mutex<Vec<TraceSpanRecord>>,
    }

    impl SpanSink for RecordingSpanSink {
        fn try_record(&self, span: TraceSpanRecord) -> bool {
            self.spans.lock().unwrap().push(span);
            true
        }
    }

    struct GuardedChild {
        child: std::process::Child,
    }
    impl Drop for GuardedChild {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    let temp = TempDir::new("e2e-rerank");
    let ca_key_path = temp.join("ca.key");
    let ca_cert_path = temp.join("ca.pem");
    let key_path = temp.join("server.key");
    let csr_path = temp.join("server.csr");
    let cert_path = temp.join("server.pem");
    let ext_path = temp.join("server.ext");
    fs::write(
        &ext_path,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .expect("write ext file");
    let ca_out = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            ca_key_path.to_str().unwrap(),
            "-out",
            ca_cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=aginix-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
        .expect("generate test CA");
    assert!(ca_out.status.success());
    let csr_out = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            csr_path.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ])
        .output()
        .expect("generate server CSR");
    assert!(csr_out.status.success());
    let sign_out = Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            csr_path.to_str().unwrap(),
            "-CA",
            ca_cert_path.to_str().unwrap(),
            "-CAkey",
            ca_key_path.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_path.to_str().unwrap(),
        ])
        .output()
        .expect("sign server cert");
    assert!(sign_out.status.success());

    let script = r#"
import http.server, json, ssl, sys
cert_path, key_path = sys.argv[1], sys.argv[2]
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        if self.path == "/v1/rerank":
            req = json.loads(raw.decode("utf-8"))
            docs = req.get("documents", [])
            # Reverse the candidate ranking so doc-2 beats doc-1
            results = [{"index": i, "relevance_score": float(i + 1) * 0.25} for i in range(len(docs))]
            body = json.dumps({"results": results}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b'{"error":"upstream_down"}'
            self.send_response(503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(httpd.server_address[1], flush=True)
httpd.serve_forever()
"#;
    let mut child = Command::new("python3")
        .args([
            "-c",
            script,
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn https rerank stub");
    let stdout = child.stdout.take().unwrap();
    let mut port_line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut port_line)
        .unwrap();
    let port: u16 = port_line.trim().parse().unwrap();
    let _server = GuardedChild { child };

    let hits = vec![
        SearchHit {
            document: Document {
                id: "doc-1".into(),
                title: "First RRF".into(),
                content: "RRF rank 1".into(),
                sensitivity: DataSensitivity::Internal,
                space_id: None,
                folder_id: None,
                source_url: None,
                metadata: BTreeMap::new(),
            },
            score: 0.9,
            matched_query: "refund".into(),
            provenance: HitProvenance {
                backend: "pgvector".into(),
                index_version: Some("v2".into()),
                matched_queries: vec!["refund".into()],
            },
        },
        SearchHit {
            document: Document {
                id: "doc-2".into(),
                title: "Second RRF".into(),
                content: "RRF rank 2".into(),
                sensitivity: DataSensitivity::Internal,
                space_id: None,
                folder_id: None,
                source_url: None,
                metadata: BTreeMap::new(),
            },
            score: 0.4,
            matched_query: "refund".into(),
            provenance: HitProvenance {
                backend: "pgvector".into(),
                index_version: Some("v2".into()),
                matched_queries: vec!["refund".into()],
            },
        },
    ];

    let secrets =
        EnvFileSecretProvider::with_env_overrides([("AGINIX_RERANK_API_KEY", "rerank-secret")]);
    let metrics = Arc::new(OperationalMetrics::default());
    let spans = Arc::new(RecordingSpanSink::default());
    let policy = RerankerPolicy::new(Duration::from_secs(3), 1, 64 * 1024, Some(2)).unwrap();

    let trace_ctx = aginix::ActiveTraceContext {
        trace_id: "0123456789abcdef0123456789abcdef".into(),
        span_id: "0123456789abcdef".into(),
        parent_span_id: None,
        trace_flags: 1,
        request_id: "req-0123456789abcdef".into(),
        tenant_fp: None,
    };

    // 1. Happy path end-to-end through AsyncAgentRuntime
    let ok_client = ReqwestRerankerClient::new_production_with_ca_cert(
        format!("https://127.0.0.1:{port}/v1/rerank"),
        ["127.0.0.1"],
        "env:AGINIX_RERANK_API_KEY",
        "bge-reranker-v2-m3",
        secrets.clone(),
        policy,
        Some(ca_cert_path.to_str().unwrap()),
    )
    .unwrap()
    .with_operational_metrics(Arc::clone(&metrics));
    let ok_runtime = AsyncAgentRuntime::new(
        DefaultQueryPlanner,
        StaticRetriever { hits: hits.clone() },
        FallbackReranker::new(ok_client, DefaultReranker, Arc::clone(&metrics)),
    )
    .with_operational_metrics(Arc::clone(&metrics))
    .with_span_sink(Arc::clone(&spans) as Arc<dyn SpanSink>);

    let resp_ok = aginix::with_active_trace_context(
        trace_ctx.clone(),
        ok_runtime.search_with_batch_executor(
            SearchRequest::new("refund").with_limit(2),
            CancellationToken::new(),
            TokioAsyncExecutor,
        ),
    )
    .await
    .expect("happy search succeeds");
    assert_eq!(resp_ok.status, SearchStatus::Completed);
    assert_eq!(resp_ok.hits[0].document.id, "doc-2");
    assert_eq!(resp_ok.hits[1].document.id, "doc-1");
    assert_eq!(metrics.snapshot().rerank_degraded, 0);
    {
        let recorded = spans.spans.lock().unwrap();
        let rerank_span = recorded
            .iter()
            .find(|s| s.operation_name == "aginix.reranker.rerank")
            .expect("rerank span emitted");
        assert_eq!(
            rerank_span.attributes.get("aginix.rerank.degraded"),
            Some(&SpanAttrValue::Bool(false))
        );
    }

    // 2. Degraded path end-to-end (503 upstream -> falls back to RRF doc-1 then doc-2)
    spans.spans.lock().unwrap().clear();
    let fail_client = ReqwestRerankerClient::new_production_with_ca_cert(
        format!("https://127.0.0.1:{port}/v1/fail"),
        ["127.0.0.1"],
        "env:AGINIX_RERANK_API_KEY",
        "bge-reranker-v2-m3",
        secrets,
        policy,
        Some(ca_cert_path.to_str().unwrap()),
    )
    .unwrap()
    .with_operational_metrics(Arc::clone(&metrics));
    let fail_runtime = AsyncAgentRuntime::new(
        DefaultQueryPlanner,
        StaticRetriever { hits },
        FallbackReranker::new(fail_client, DefaultReranker, Arc::clone(&metrics)),
    )
    .with_operational_metrics(Arc::clone(&metrics))
    .with_span_sink(Arc::clone(&spans) as Arc<dyn SpanSink>);

    let resp_degraded = aginix::with_active_trace_context(
        trace_ctx,
        fail_runtime.search_with_batch_executor(
            SearchRequest::new("refund").with_limit(2),
            CancellationToken::new(),
            TokioAsyncExecutor,
        ),
    )
    .await
    .expect("degraded search still completes with RRF order");
    assert_eq!(resp_degraded.status, SearchStatus::Completed);
    assert_eq!(resp_degraded.hits[0].document.id, "doc-1");
    assert_eq!(resp_degraded.hits[1].document.id, "doc-2");
    assert_eq!(metrics.snapshot().rerank_degraded, 1);
    assert!(metrics
        .prometheus_text()
        .contains("aginix_rerank_degraded_total 1\n"));
    {
        let recorded = spans.spans.lock().unwrap();
        let rerank_span = recorded
            .iter()
            .find(|s| s.operation_name == "aginix.reranker.rerank")
            .expect("rerank span emitted");
        assert_eq!(
            rerank_span.attributes.get("aginix.rerank.degraded"),
            Some(&SpanAttrValue::Bool(true))
        );
    }
}

#[test]
fn enterprise_example_configs_and_k8s_sse_annotations_stay_in_sync() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Reference server TOMLs document M1/M2/M3 sections consistently.
    for rel_path in [
        "config/aginix-server.example.toml",
        "deploy/docker/server.example.toml",
    ] {
        let raw = fs::read_to_string(root.join(rel_path))
            .unwrap_or_else(|err| panic!("failed to read {rel_path}: {err}"));
        for token in [
            "[reranker]",
            "[[oidc.providers]]",
            "[control_plane]",
            "api_key_hmac_key_ref",
        ] {
            assert!(raw.contains(token), "{rel_path} must document `{token}`");
        }
    }

    let docker_env = fs::read_to_string(root.join("deploy/docker/env.example"))
        .expect("read deploy/docker/env.example");
    assert!(
        docker_env.contains("AGINIX_API_KEY_HMAC_KEY="),
        "deploy/docker/env.example must define AGINIX_API_KEY_HMAC_KEY"
    );

    // 2. K8s Ingress disables proxy buffering and extends read timeout for SSE stream routes,
    // and routes OIDC + document/file upload endpoints cleanly.
    let base_ingress = fs::read_to_string(root.join("deploy/k8s/base/ingress.yaml"))
        .expect("read deploy/k8s/base/ingress.yaml");
    for required in [
        "nginx.ingress.kubernetes.io/proxy-buffering: \"off\"",
        "nginx.ingress.kubernetes.io/proxy-read-timeout: \"180\"",
        "path: /v1/search/stream",
        "path: /api/search/stream",
        "path: /api/v1/search/stream",
        "path: /auth/oidc",
        "path: /v1/documents",
        "path: /v1/documents/upload",
        "path: /api/kb/upload",
        "path: /api/v1/kb/upload",
    ] {
        assert!(
            base_ingress.contains(required),
            "deploy/k8s/base/ingress.yaml must contain `{required}`"
        );
    }

    let staging_stream_patch =
        fs::read_to_string(root.join("deploy/k8s/overlays/staging/ingress-stream-patch.yaml"))
            .expect("read deploy/k8s/overlays/staging/ingress-stream-patch.yaml");
    for required in [
        "nginx.ingress.kubernetes.io/proxy-buffering: \"off\"",
        "nginx.ingress.kubernetes.io/proxy-read-timeout: \"180\"",
        "path: /v1/search/stream",
        "path: /api/search/stream",
        "path: /api/v1/search/stream",
    ] {
        assert!(
            staging_stream_patch.contains(required),
            "deploy/k8s/overlays/staging/ingress-stream-patch.yaml must contain `{required}`"
        );
    }

    // 3. K8s DB migration Job lives in standalone deploy/k8s/jobs/db-migrate (never inside base/kustomization.yaml
    //    so repeated `kubectl apply -k` on overlays never fails on immutable Job.spec.template).
    let base_kustomization = fs::read_to_string(root.join("deploy/k8s/base/kustomization.yaml"))
        .expect("read deploy/k8s/base/kustomization.yaml");
    assert!(
        !base_kustomization.contains("job-db-migrate.yaml"),
        "deploy/k8s/base/kustomization.yaml must NOT include immutable job-db-migrate.yaml"
    );

    let migrate_kustomization =
        fs::read_to_string(root.join("deploy/k8s/jobs/db-migrate/kustomization.yaml"))
            .expect("read deploy/k8s/jobs/db-migrate/kustomization.yaml");
    assert!(
        migrate_kustomization.contains("job-db-migrate.yaml"),
        "deploy/k8s/jobs/db-migrate/kustomization.yaml must include job-db-migrate.yaml"
    );

    let migrate_job =
        fs::read_to_string(root.join("deploy/k8s/jobs/db-migrate/job-db-migrate.yaml"))
            .expect("read deploy/k8s/jobs/db-migrate/job-db-migrate.yaml");
    for required in [
        "kind: Job",
        "runAsNonRoot: true",
        "runAsUser: 10001",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "- ALL",
        "\"migrate\"",
        "\"--config\"",
        "\"/etc/aginix/gateway.toml\"",
        "pgbouncer_compat = false",
    ] {
        assert!(
            migrate_job.contains(required),
            "deploy/k8s/jobs/db-migrate/job-db-migrate.yaml must contain `{required}`"
        );
    }

    // 4. Both aginix-server and search-gateway mount the shared tenant API key HMAC secret.
    for rel_path in [
        "deploy/k8s/base/deployment-aginix-server.yaml",
        "deploy/k8s/base/deployment-search-gateway.yaml",
    ] {
        let raw = fs::read_to_string(root.join(rel_path))
            .unwrap_or_else(|err| panic!("failed to read {rel_path}: {err}"));
        for secret_key in ["aginix_control_plane_api_key", "aginix_api_key_hmac.key"] {
            assert!(
                raw.contains(secret_key),
                "{rel_path} must mount shared secret `{secret_key}`"
            );
        }
    }
}
