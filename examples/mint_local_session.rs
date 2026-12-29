//! Local development helper that issues one encrypted `v2` session into the configured Redis
//! instance for Docker Compose / local smoke testing without needing a live GitHub OAuth app.
//!
//! Usage:
//!   mint_local_session --config <path> [--subject <id>] [--org <name>]

use std::{
    env,
    process::ExitCode,
    sync::Arc,
    time::{Duration, SystemTime},
};

use aginix::{
    AuthenticatedIdentity, EncryptedSecretProtector, EnvFileSecretProvider, GitHubAccessToken,
    GitHubSessionStore, HmacSessionTokenProtector, RedisCommandClientAdapter,
    RedisGitHubSessionStore, SecretRef, ServerConfig,
};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(token) => {
            println!("{token}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("mint_local_session: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<String, String> {
    let mut config_path: Option<String> = None;
    let mut subject = "local-dev-user".to_owned();
    let mut org_filter: Option<String> = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                config_path = args.next();
            }
            "--subject" => {
                subject = args
                    .next()
                    .ok_or_else(|| "missing value after --subject".to_owned())?;
            }
            "--org" => {
                org_filter = Some(
                    args.next()
                        .ok_or_else(|| "missing value after --org".to_owned())?,
                );
            }
            _ => return Err(format!("unsupported argument: {arg}")),
        }
    }

    let config_path = config_path
        .or_else(|| env::var("AGINIX_CONFIG").ok())
        .ok_or_else(|| "provide --config <path> or set AGINIX_CONFIG".to_owned())?;
    let config = ServerConfig::from_file(std::path::Path::new(&config_path))
        .map_err(|err| format!("failed to load config: {err}"))?;
    let secrets = EnvFileSecretProvider::new();

    let mapping = match &org_filter {
        Some(org) => config
            .github_oauth
            .organization_mappings
            .iter()
            .find(|item| &item.organization == org)
            .ok_or_else(|| format!("organization mapping not found: {org}"))?,
        None => config
            .github_oauth
            .organization_mappings
            .first()
            .ok_or_else(|| "no github_oauth.organization_mappings configured".to_owned())?,
    };

    let session_hmac_ref = SecretRef::parse(&config.github_oauth.session_hmac_key_ref)
        .map_err(|err| format!("invalid session_hmac_key_ref: {err}"))?;
    let session_aes_ref = SecretRef::parse(&config.github_oauth.session_aes_key_ref)
        .map_err(|err| format!("invalid session_aes_key_ref: {err}"))?;
    let session_hmac_key = secrets
        .resolve_key_32(&session_hmac_ref)
        .map_err(|err| format!("failed to resolve session HMAC key: {err}"))?;
    let session_aes_key = secrets
        .resolve_key_32(&session_aes_ref)
        .map_err(|err| format!("failed to resolve session AES key: {err}"))?;

    let redis_config = config
        .redis_connection_config()
        .map_err(|err| format!("invalid Redis config: {err}"))?;
    let redis_client = Arc::new(
        RedisCommandClientAdapter::new(redis_config.clone(), secrets)
            .map_err(|err| format!("failed to create Redis client: {err}"))?,
    );
    let store = RedisGitHubSessionStore::new(
        redis_client,
        config.github_oauth.session_prefix.clone(),
        HmacSessionTokenProtector::new(session_hmac_key),
        EncryptedSecretProtector::new(session_aes_key),
        redis_config.clone(),
        Duration::from_secs(config.github_oauth.session_ttl_secs),
        redis_config.timeout,
    )
    .map_err(|err| format!("failed to create session store: {err}"))?;

    let identity = AuthenticatedIdentity::new(
        subject,
        mapping.tenant_id.clone(),
        mapping.permissions.clone(),
        mapping.data_scopes.clone(),
        "local-docker-smoke",
        config.github_oauth.policy_version.clone(),
    )
    .map_err(|err| format!("invalid identity: {err}"))?;
    let dummy_gh_token = GitHubAccessToken::from_verified_transport("gho_local_docker_smoke_token")
        .map_err(|err| format!("invalid placeholder token: {err}"))?;

    let credential = store
        .issue(dummy_gh_token, identity, SystemTime::now())
        .await
        .map_err(|err| format!("failed to store session in Redis: {err}"))?;
    Ok(credential.as_str().to_owned())
}
