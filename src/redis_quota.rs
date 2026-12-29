use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::RwLock;

use crate::{
    AdapterError, AdapterErrorKind, BoxFuture, DistributedQuotaBackend,
    DistributedQuotaReservation, QuotaBackendError, QuotaPolicy, QuotaRequest, QuotaSnapshot,
    Result,
};

/// Redis deployment topology supported by the quota adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedisTopology {
    /// One standalone Redis endpoint.
    Standalone {
        /// Redis endpoint without embedded credentials.
        endpoint: String,
    },
    /// Redis Sentinel service and its monitored endpoints.
    Sentinel {
        /// Sentinel master service name.
        service_name: String,
        /// Sentinel endpoints used for discovery.
        endpoints: Vec<String>,
    },
    /// Redis Cluster startup endpoints.
    Cluster {
        /// Cluster startup endpoints.
        endpoints: Vec<String>,
    },
}

/// Redis connection policy. Passwords are referenced through a secret manager, never stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisConnectionConfig {
    /// Redis deployment topology.
    pub topology: RedisTopology,
    /// Require TLS at the Redis transport boundary.
    pub tls: bool,
    /// Optional Redis ACL username.
    pub username: Option<String>,
    /// Secret-manager reference for the Redis ACL password.
    pub password_ref: Option<String>,
    /// Database number for standalone deployments.
    pub database: Option<u32>,
    /// Connection and command timeout.
    pub timeout: Duration,
}

impl RedisConnectionConfig {
    /// Creates a standalone configuration.
    pub fn standalone(endpoint: impl Into<String>) -> Self {
        Self {
            topology: RedisTopology::Standalone {
                endpoint: endpoint.into(),
            },
            tls: true,
            username: None,
            password_ref: None,
            database: None,
            timeout: Duration::from_secs(2),
        }
    }

    /// Creates a Sentinel configuration.
    pub fn sentinel(service_name: impl Into<String>, endpoints: Vec<String>) -> Self {
        Self {
            topology: RedisTopology::Sentinel {
                service_name: service_name.into(),
                endpoints,
            },
            ..Self::standalone("rediss://sentinel")
        }
    }

    /// Creates a Cluster configuration.
    pub fn cluster(endpoints: Vec<String>) -> Self {
        Self {
            topology: RedisTopology::Cluster { endpoints },
            ..Self::standalone("rediss://cluster")
        }
    }

    /// Adds ACL and secret-manager references.
    pub fn with_auth(mut self, username: Option<String>, password_ref: Option<String>) -> Self {
        self.username = username;
        self.password_ref = password_ref;
        self
    }

    /// Validates topology, endpoint and credential-reference boundaries.
    pub fn validate(&self) -> Result<()> {
        if self.timeout.is_zero() || self.database.is_some_and(|database| database > 15) {
            return Err(crate::AginixError::InvalidRequest(
                "Redis connection limits are invalid".into(),
            ));
        }
        if self
            .username
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
            || self
                .password_ref
                .as_ref()
                .is_some_and(|value| value.trim().is_empty())
        {
            return Err(crate::AginixError::InvalidRequest(
                "Redis credential references are invalid".into(),
            ));
        }
        match &self.topology {
            RedisTopology::Standalone { endpoint } => validate_endpoint(endpoint, self.tls)?,
            RedisTopology::Sentinel {
                service_name,
                endpoints,
            } => {
                if service_name.trim().is_empty() || endpoints.is_empty() {
                    return Err(crate::AginixError::InvalidRequest(
                        "Redis Sentinel topology is incomplete".into(),
                    ));
                }
                for endpoint in endpoints {
                    validate_endpoint(endpoint, self.tls)?;
                }
            }
            RedisTopology::Cluster { endpoints } => {
                if self.database.is_some() || endpoints.is_empty() {
                    return Err(crate::AginixError::InvalidRequest(
                        "Redis Cluster requires startup endpoints and does not support database selection".into(),
                    ));
                }
                for endpoint in endpoints {
                    validate_endpoint(endpoint, self.tls)?;
                }
            }
        }
        Ok(())
    }
}

/// Quota values enforced atomically by the Redis Lua scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedisQuotaPolicy {
    /// Fixed request window.
    pub window: Duration,
    /// Maximum request cost accumulated in a window.
    pub max_requests: usize,
    /// Maximum active reservations per tenant.
    pub max_active: usize,
    /// Reservation expiry used to recover from crashed workers.
    pub reservation_ttl: Duration,
}

impl RedisQuotaPolicy {
    /// Validates quota values before a backend can be constructed.
    pub fn validate(self) -> Result<()> {
        if self.window.is_zero()
            || self.max_requests == 0
            || self.max_active == 0
            || self.reservation_ttl.is_zero()
        {
            return Err(crate::AginixError::InvalidRequest(
                "Redis quota policy must be positive".into(),
            ));
        }
        Ok(())
    }
}

impl Default for RedisQuotaPolicy {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(60),
            max_requests: 600,
            max_active: 32,
            reservation_ttl: Duration::from_secs(120),
        }
    }
}

/// Redis command request passed to an approved Redis client implementation.
#[derive(Clone, PartialEq, Eq)]
pub struct RedisCommandRequest {
    /// Redis command name, for example `EVAL` or `PING`.
    pub command: String,
    /// Positional command arguments.
    pub args: Vec<String>,
    /// Maximum time the client may spend on the command.
    pub timeout: Duration,
}

impl fmt::Debug for RedisCommandRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisCommandRequest")
            .field("command", &self.command)
            .field("argument_count", &self.args.len())
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Minimal RESP result needed by the atomic quota adapter.
#[derive(Clone, PartialEq, Eq)]
pub enum RedisValue {
    /// Redis nil.
    Nil,
    /// Integer result.
    Integer(i64),
    /// UTF-8 simple/bulk string.
    String(String),
    /// Array result.
    Array(Vec<RedisValue>),
}

impl fmt::Debug for RedisValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nil => formatter.write_str("Nil"),
            Self::Integer(value) => formatter.debug_tuple("Integer").field(value).finish(),
            Self::String(_) => formatter.write_str("String(<redacted>)"),
            Self::Array(values) => formatter.debug_tuple("Array").field(&values.len()).finish(),
        }
    }
}

/// Redis client boundary. The client owns TLS, Sentinel discovery, Cluster routing and secret
/// resolution; this crate supplies bounded, atomic commands only.
pub trait RedisCommandClient: Send + Sync {
    /// Executes one command.
    fn execute<'a>(&'a self, request: &'a RedisCommandRequest)
        -> BoxFuture<'a, Result<RedisValue>>;
    /// Checks connectivity without mutating quota state.
    fn ping<'a>(&'a self, config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool>;
}

impl<C> RedisCommandClient for Arc<C>
where
    C: RedisCommandClient + ?Sized,
{
    fn execute<'a>(
        &'a self,
        request: &'a RedisCommandRequest,
    ) -> BoxFuture<'a, Result<RedisValue>> {
        (**self).execute(request)
    }

    fn ping<'a>(&'a self, config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
        (**self).ping(config)
    }
}

/// Secret resolver used by the real Redis client adapter.
pub trait RedisSecretProvider: Send + Sync {
    /// Resolves an ACL password without retaining it in the connection configuration or logs.
    fn resolve(&self, secret_ref: &str) -> Result<String>;

    /// Reports whether secret resolution is currently available.
    fn readiness(&self) -> bool {
        true
    }
}

#[derive(Clone)]
enum RedisAsyncConnection {
    Standalone(redis::aio::ConnectionManager),
    Sentinel(redis::aio::ConnectionManager),
    Cluster(redis::cluster_async::ClusterConnection),
}

enum RedisAdapterState {
    Disconnected,
    Connected(Box<RedisAsyncConnection>),
}

/// Asynchronous Redis command adapter backed by pooled/multiplexed `redis-rs` connections.
///
/// The adapter supports standalone, Sentinel and Cluster topologies, TLS with certificate and
/// hostname verification, dynamic ACL secret refresh on reconnect/auth failure, bounded command
/// timeouts, and Sentinel master discovery. It deliberately disables implicit retries on
/// state-changing commands so non-idempotent quota scripts cannot double-charge on ambiguous errors.
pub struct RedisCommandClientAdapter<S> {
    config: RedisConnectionConfig,
    secrets: S,
    state: RwLock<RedisAdapterState>,
}

impl<S> fmt::Debug for RedisCommandClientAdapter<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisCommandClientAdapter")
            .field("config", &self.config)
            .field("secrets", &"<redacted>")
            .field("state", &"<redacted>")
            .finish()
    }
}

impl<S> RedisCommandClientAdapter<S>
where
    S: RedisSecretProvider,
{
    /// Creates a Redis adapter without opening a network connection.
    pub fn new(config: RedisConnectionConfig, secrets: S) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            secrets,
            state: RwLock::new(RedisAdapterState::Disconnected),
        })
    }

    /// Returns the validated connection configuration.
    pub fn config(&self) -> &RedisConnectionConfig {
        &self.config
    }

    fn resolve_password(&self) -> Result<Option<String>> {
        self.config
            .password_ref
            .as_deref()
            .map(|secret_ref| {
                let password = self.secrets.resolve(secret_ref)?;
                if password.is_empty() {
                    return Err(crate::AginixError::Unauthorized);
                }
                Ok(password)
            })
            .transpose()
    }

    async fn connect(&self, timeout: Duration) -> Result<RedisAsyncConnection> {
        let password = self.resolve_password()?;
        let username = self.config.username.clone();
        match &self.config.topology {
            RedisTopology::Standalone { endpoint } => {
                let info = connection_info(
                    endpoint,
                    username,
                    password,
                    self.config.database.unwrap_or(0),
                )?;
                let client = redis::Client::open(info).map_err(redis_config_error)?;
                let manager =
                    tokio::time::timeout(timeout, redis::aio::ConnectionManager::new(client))
                        .await
                        .map_err(|_| redis_timeout_error())?
                        .map_err(redis_transport_error)?;
                Ok(RedisAsyncConnection::Standalone(manager))
            }
            RedisTopology::Sentinel {
                service_name,
                endpoints,
            } => {
                let params = endpoints
                    .iter()
                    .map(|endpoint| {
                        connection_info(endpoint, username.clone(), password.clone(), 0)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let manager = connect_sentinel_master_async(
                    &params,
                    service_name,
                    self.config.database.unwrap_or(0),
                    username,
                    password,
                    self.config.tls,
                    timeout,
                )
                .await?;
                Ok(RedisAsyncConnection::Sentinel(manager))
            }
            RedisTopology::Cluster { endpoints } => {
                let params = endpoints
                    .iter()
                    .map(|endpoint| {
                        connection_info(endpoint, username.clone(), password.clone(), 0)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let client = redis::cluster::ClusterClient::builder(params)
                    // EVAL may have committed before an I/O error; never replay it implicitly.
                    .retries(0)
                    .connection_timeout(self.config.timeout)
                    .response_timeout(self.config.timeout)
                    .build()
                    .map_err(redis_config_error)?;
                let connection = tokio::time::timeout(timeout, client.get_async_connection())
                    .await
                    .map_err(|_| redis_timeout_error())?
                    .map_err(redis_transport_error)?;
                Ok(RedisAsyncConnection::Cluster(connection))
            }
        }
    }

    async fn get_connection(&self, timeout: Duration) -> Result<RedisAsyncConnection> {
        {
            let guard = self.state.read().await;
            if let RedisAdapterState::Connected(conn) = &*guard {
                return Ok((**conn).clone());
            }
        }
        let mut guard = self.state.write().await;
        if let RedisAdapterState::Connected(conn) = &*guard {
            return Ok((**conn).clone());
        }
        let conn = self.connect(timeout).await?;
        *guard = RedisAdapterState::Connected(Box::new(conn.clone()));
        Ok(conn)
    }

    async fn invalidate_connection(&self) {
        let mut guard = self.state.write().await;
        *guard = RedisAdapterState::Disconnected;
    }

    async fn execute_inner(&self, request: &RedisCommandRequest) -> Result<RedisValue> {
        if request.timeout.is_zero() {
            return Err(crate::AginixError::InvalidRequest(
                "Redis command timeout must be positive".into(),
            ));
        }
        let deadline = Instant::now()
            .checked_add(request.timeout)
            .ok_or_else(redis_timeout_error)?;
        let connect_budget = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(redis_timeout_error)?;
        let mut conn = tokio::time::timeout(connect_budget, self.get_connection(connect_budget))
            .await
            .map_err(|_| redis_timeout_error())??;
        let cmd_budget = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(redis_timeout_error)?;
        let cmd = build_redis_cmd(request);
        let outcome = tokio::time::timeout(cmd_budget, async {
            match &mut conn {
                RedisAsyncConnection::Standalone(manager)
                | RedisAsyncConnection::Sentinel(manager) => cmd.query_async(manager).await,
                RedisAsyncConnection::Cluster(cluster) => cmd.query_async(cluster).await,
            }
        })
        .await;

        match outcome {
            Ok(Ok(value)) => redis_value(value),
            Ok(Err(error)) => {
                if should_invalidate_connection(&error) {
                    // Drop cached connection so the next call reconnects and refreshes credentials
                    // without blindly replaying a potentially committed state-changing command.
                    self.invalidate_connection().await;
                }
                Err(redis_transport_error(error))
            }
            Err(_) => {
                self.invalidate_connection().await;
                Err(redis_timeout_error())
            }
        }
    }
}

impl<S> RedisCommandClient for RedisCommandClientAdapter<S>
where
    S: RedisSecretProvider,
{
    fn execute<'a>(
        &'a self,
        request: &'a RedisCommandRequest,
    ) -> BoxFuture<'a, Result<RedisValue>> {
        Box::pin(async move {
            if request.command.trim().is_empty() || request.args.len() > 64 {
                return Err(crate::AginixError::InvalidRequest(
                    "Redis command is invalid".into(),
                ));
            }
            self.execute_inner(request).await
        })
    }

    fn ping<'a>(&'a self, config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if config != &self.config || !self.secrets.readiness() {
                return false;
            }
            let request = RedisCommandRequest {
                command: "PING".into(),
                args: Vec::new(),
                timeout: self.config.timeout,
            };
            self.execute(&request).await.is_ok_and(
                |value| matches!(value, RedisValue::String(ref value) if value == "PONG"),
            )
        })
    }
}

fn connection_info(
    endpoint: &str,
    username: Option<String>,
    password: Option<String>,
    database: u32,
) -> Result<redis::ConnectionInfo> {
    let mut info =
        redis::IntoConnectionInfo::into_connection_info(endpoint).map_err(redis_config_error)?;
    info.redis.username = username;
    info.redis.password = password;
    info.redis.db = database as i64;
    Ok(info)
}

async fn connect_sentinel_master_async(
    endpoints: &[redis::ConnectionInfo],
    service_name: &str,
    database: u32,
    username: Option<String>,
    password: Option<String>,
    tls: bool,
    timeout: Duration,
) -> Result<redis::aio::ConnectionManager> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(redis_timeout_error)?;
    let mut last_error: Option<crate::AginixError> = None;
    for (index, endpoint) in endpoints.iter().enumerate() {
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err(redis_timeout_error());
        };
        // Slice remaining budget across untried Sentinel nodes so one blackholed node
        // cannot starve failover to subsequent healthy Sentinels.
        let remaining_nodes = u32::try_from(endpoints.len() - index)
            .unwrap_or(u32::MAX)
            .max(1);
        let node_budget = remaining
            .checked_div(remaining_nodes)
            .filter(|budget| !budget.is_zero())
            .unwrap_or(remaining);
        let node_deadline = now
            .checked_add(node_budget)
            .unwrap_or(deadline)
            .min(deadline);
        let attempt = async {
            let sentinel_client =
                redis::Client::open(endpoint.clone()).map_err(redis_config_error)?;
            let mut sentinel = tokio::time::timeout(
                node_budget,
                sentinel_client.get_multiplexed_async_connection(),
            )
            .await
            .map_err(|_| redis_timeout_error())?
            .map_err(redis_transport_error)?;

            let query_remaining = node_deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(redis_timeout_error)?;
            let address: Vec<String> = tokio::time::timeout(
                query_remaining,
                redis::cmd("SENTINEL")
                    .arg("get-master-addr-by-name")
                    .arg(service_name)
                    .query_async(&mut sentinel),
            )
            .await
            .map_err(|_| redis_timeout_error())?
            .map_err(redis_transport_error)?;
            if address.len() != 2 {
                return Err(crate::AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "Sentinel returned an invalid master address",
                )));
            }
            let port = address[1].parse::<u16>().map_err(|_| {
                crate::AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Protocol,
                    "Sentinel returned an invalid master port",
                ))
            })?;
            let addr = if tls {
                redis::ConnectionAddr::TcpTls {
                    host: address[0].clone(),
                    port,
                    insecure: false,
                    tls_params: None,
                }
            } else {
                redis::ConnectionAddr::Tcp(address[0].clone(), port)
            };
            let master = redis::Client::open(redis::ConnectionInfo {
                addr,
                redis: redis::RedisConnectionInfo {
                    db: database as i64,
                    username: username.clone(),
                    password: password.clone(),
                },
            })
            .map_err(redis_config_error)?;
            let master_remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(redis_timeout_error)?;
            tokio::time::timeout(master_remaining, redis::aio::ConnectionManager::new(master))
                .await
                .map_err(|_| redis_timeout_error())?
                .map_err(redis_transport_error)
        }
        .await;
        match attempt {
            Ok(connection) => return Ok(connection),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        crate::AginixError::AdapterFailure(AdapterError::new(
            AdapterErrorKind::Transport,
            "Sentinel endpoint list is empty",
        ))
    }))
}

fn build_redis_cmd(request: &RedisCommandRequest) -> redis::Cmd {
    let mut command = redis::cmd(&request.command);
    for argument in &request.args {
        command.arg(argument);
    }
    command
}

fn should_invalidate_connection(error: &redis::RedisError) -> bool {
    matches!(
        error.kind(),
        redis::ErrorKind::AuthenticationFailed
            | redis::ErrorKind::IoError
            | redis::ErrorKind::MasterDown
            | redis::ErrorKind::ReadOnly
            | redis::ErrorKind::ClusterDown
            | redis::ErrorKind::ClusterConnectionNotFound
    )
}

fn redis_timeout_error() -> crate::AginixError {
    crate::AginixError::AdapterFailure(AdapterError::new(
        AdapterErrorKind::Timeout,
        "Redis operation timed out",
    ))
}

fn redis_value(value: redis::Value) -> Result<RedisValue> {
    match value {
        redis::Value::Nil => Ok(RedisValue::Nil),
        redis::Value::Int(value) => Ok(RedisValue::Integer(value)),
        redis::Value::Data(value) => {
            String::from_utf8(value)
                .map(RedisValue::String)
                .map_err(|_| {
                    crate::AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Protocol,
                        "Redis returned non-UTF-8 data",
                    ))
                })
        }
        redis::Value::Bulk(values) => values
            .into_iter()
            .map(redis_value)
            .collect::<Result<Vec<_>>>()
            .map(RedisValue::Array),
        redis::Value::Status(value) => Ok(RedisValue::String(value)),
        redis::Value::Okay => Ok(RedisValue::String("OK".into())),
    }
}

fn redis_config_error(_error: redis::RedisError) -> crate::AginixError {
    crate::AginixError::AdapterFailure(AdapterError::new(
        AdapterErrorKind::InvalidRequest,
        "Redis client configuration is invalid",
    ))
}

fn redis_transport_error(error: redis::RedisError) -> crate::AginixError {
    let kind = match error.kind() {
        redis::ErrorKind::AuthenticationFailed => AdapterErrorKind::Unauthorized,
        redis::ErrorKind::InvalidClientConfig => AdapterErrorKind::InvalidRequest,
        redis::ErrorKind::BusyLoadingError
        | redis::ErrorKind::TryAgain
        | redis::ErrorKind::ClusterDown
        | redis::ErrorKind::MasterDown
        | redis::ErrorKind::MasterNameNotFoundBySentinel
        | redis::ErrorKind::NoValidReplicasFoundBySentinel
        | redis::ErrorKind::ClusterConnectionNotFound => AdapterErrorKind::Server,
        redis::ErrorKind::Moved
        | redis::ErrorKind::Ask
        | redis::ErrorKind::CrossSlot
        | redis::ErrorKind::ReadOnly => AdapterErrorKind::Protocol,
        redis::ErrorKind::IoError => AdapterErrorKind::Transport,
        _ => AdapterErrorKind::Protocol,
    };
    crate::AginixError::AdapterFailure(AdapterError::new(kind, "Redis operation failed"))
}

/// Redis-backed distributed quota implementation.
pub struct RedisQuotaBackend<C> {
    client: C,
    connection: RedisConnectionConfig,
    policy: RedisQuotaPolicy,
    key_prefix: String,
}

impl<C> fmt::Debug for RedisQuotaBackend<C> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisQuotaBackend")
            .field("connection", &self.connection)
            .field("policy", &self.policy)
            .field("key_prefix", &self.key_prefix)
            .field("client", &"<redacted>")
            .finish()
    }
}

impl<C> RedisQuotaBackend<C>
where
    C: RedisCommandClient,
{
    /// Creates a backend after validating topology and quota policies.
    pub fn new(
        client: C,
        connection: RedisConnectionConfig,
        policy: RedisQuotaPolicy,
        key_prefix: impl Into<String>,
    ) -> Result<Self> {
        connection.validate()?;
        policy.validate()?;
        let key_prefix = key_prefix.into();
        if key_prefix.trim().is_empty()
            || key_prefix.len() > 128
            || !key_prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'))
        {
            return Err(crate::AginixError::InvalidRequest(
                "Redis quota key prefix is invalid".into(),
            ));
        }
        Ok(Self {
            client,
            connection,
            policy,
            key_prefix,
        })
    }

    /// Returns the connection configuration for a host-owned client factory.
    pub fn connection(&self) -> &RedisConnectionConfig {
        &self.connection
    }

    fn effective_policy(
        &self,
        policy_override: Option<QuotaPolicy>,
    ) -> std::result::Result<RedisQuotaPolicy, QuotaBackendError> {
        let Some(override_policy) = policy_override else {
            return Ok(self.policy);
        };
        let effective = RedisQuotaPolicy {
            window: override_policy.window,
            max_requests: override_policy.max_requests_per_window,
            max_active: override_policy.max_concurrent_requests,
            reservation_ttl: self.policy.reservation_ttl,
        };
        effective
            .validate()
            .map_err(|_| QuotaBackendError::InvalidRequest)?;
        Ok(effective)
    }
}

impl<C> DistributedQuotaBackend for RedisQuotaBackend<C>
where
    C: RedisCommandClient,
{
    fn base_policy(&self) -> Option<QuotaPolicy> {
        Some(QuotaPolicy {
            max_requests_per_window: self.policy.max_requests,
            window: self.policy.window,
            max_concurrent_requests: self.policy.max_active,
            max_cost_per_request: self.policy.max_requests,
        })
    }

    fn acquire<'a>(
        &'a self,
        request: QuotaRequest<'a>,
    ) -> BoxFuture<'a, std::result::Result<DistributedQuotaReservation, QuotaBackendError>> {
        self.acquire_with_policy(request, None)
    }

    fn acquire_with_policy<'a>(
        &'a self,
        request: QuotaRequest<'a>,
        policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, std::result::Result<DistributedQuotaReservation, QuotaBackendError>> {
        Box::pin(async move {
            let policy = self.effective_policy(policy_override)?;
            if request.tenant_id.is_empty()
                || request.cost == 0
                || request.cost > policy.max_requests
            {
                return Err(QuotaBackendError::InvalidRequest);
            }
            let tenant = hex(request.tenant_id.as_bytes());
            // Redis Cluster requires every key in one EVAL call to share a hash slot.
            let window_key = format!("{}:{{{}}}:window", self.key_prefix, tenant);
            let reservation_key = format!("{}:{{{}}}:reservations", self.key_prefix, tenant);
            let sequence_key = format!("{}:{{{}}}:sequence", self.key_prefix, tenant);
            let command = RedisCommandRequest {
                command: "EVAL".into(),
                args: vec![
                    ACQUIRE_SCRIPT.into(),
                    "3".into(),
                    window_key,
                    reservation_key,
                    sequence_key,
                    request.cost.to_string(),
                    policy.max_requests.to_string(),
                    policy.max_active.to_string(),
                    policy.window.as_millis().to_string(),
                    policy.reservation_ttl.as_millis().to_string(),
                    tenant.clone(),
                ],
                timeout: self.connection.timeout,
            };
            let result = self
                .client
                .execute(&command)
                .await
                .map_err(|_| QuotaBackendError::Unavailable)?;
            parse_acquire_result(result, tenant)
        })
    }

    fn release<'a>(&'a self, reservation: DistributedQuotaReservation) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some((tenant, _)) = reservation.reservation_id.split_once(':') else {
                return;
            };
            if tenant.is_empty() || !tenant.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return;
            }
            let reservation_key = format!("{}:{{{}}}:reservations", self.key_prefix, tenant);
            let request = RedisCommandRequest {
                command: "EVAL".into(),
                args: vec![
                    RELEASE_SCRIPT.into(),
                    "1".into(),
                    reservation_key,
                    reservation.reservation_id,
                ],
                timeout: self.connection.timeout,
            };
            let _ = self.client.execute(&request).await;
        })
    }

    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.client.ping(&self.connection)
    }

    fn snapshot<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> BoxFuture<'a, std::result::Result<Option<QuotaSnapshot>, QuotaBackendError>> {
        self.snapshot_with_policy(tenant_id, None)
    }

    fn snapshot_with_policy<'a>(
        &'a self,
        tenant_id: &'a str,
        policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, std::result::Result<Option<QuotaSnapshot>, QuotaBackendError>> {
        Box::pin(async move {
            let policy = self.effective_policy(policy_override)?;
            if tenant_id.is_empty() {
                return Err(QuotaBackendError::InvalidRequest);
            }
            let tenant = hex(tenant_id.as_bytes());
            let window_key = format!("{}:{{{}}}:window", self.key_prefix, tenant);
            let reservation_key = format!("{}:{{{}}}:reservations", self.key_prefix, tenant);
            let command = RedisCommandRequest {
                command: "EVAL".into(),
                args: vec![
                    SNAPSHOT_SCRIPT.into(),
                    "2".into(),
                    window_key,
                    reservation_key,
                ],
                timeout: self.connection.timeout,
            };
            let result = self
                .client
                .execute(&command)
                .await
                .map_err(|_| QuotaBackendError::Unavailable)?;
            parse_snapshot_result(result, tenant_id, policy).map(Some)
        })
    }
}

const ACQUIRE_SCRIPT: &str = "local now_parts=redis.call('TIME'); local now=(tonumber(now_parts[1])*1000)+math.floor(tonumber(now_parts[2])/1000); redis.call('ZREMRANGEBYSCORE',KEYS[2],'-inf',now); local active=redis.call('ZCARD',KEYS[2]); if active>=tonumber(ARGV[3]) then return {0,-1,'active'} end; local used=redis.call('INCRBY',KEYS[1],ARGV[1]); if used==tonumber(ARGV[1]) then redis.call('PEXPIRE',KEYS[1],ARGV[4]) end; if used>tonumber(ARGV[2]) then redis.call('DECRBY',KEYS[1],ARGV[1]); return {0,tonumber(ARGV[2])-used,'rate'} end; local sequence=redis.call('INCR',KEYS[3]); local id=ARGV[6]..':'..sequence; redis.call('ZADD',KEYS[2],now+tonumber(ARGV[5]),id); redis.call('PEXPIRE',KEYS[2],ARGV[5]); return {1,tonumber(ARGV[2])-used,id}";
const RELEASE_SCRIPT: &str = "return redis.call('ZREM',KEYS[1],ARGV[1])";
const SNAPSHOT_SCRIPT: &str = "local now_parts=redis.call('TIME'); local now=(tonumber(now_parts[1])*1000)+math.floor(tonumber(now_parts[2])/1000); local used=tonumber(redis.call('GET',KEYS[1]) or '0') or 0; local pttl=tonumber(redis.call('PTTL',KEYS[1]) or '-2') or -2; if pttl<0 then pttl=0 end; local active=tonumber(redis.call('ZCOUNT',KEYS[2],'('..tostring(now),'+inf') or '0') or 0; return {used,pttl,active}";

fn parse_snapshot_result(
    value: RedisValue,
    tenant_id: &str,
    policy: RedisQuotaPolicy,
) -> std::result::Result<QuotaSnapshot, QuotaBackendError> {
    let RedisValue::Array(values) = value else {
        return Err(QuotaBackendError::Unavailable);
    };
    if values.len() != 3 {
        return Err(QuotaBackendError::Unavailable);
    }
    let current_requests = match values.first() {
        Some(RedisValue::Integer(v)) if *v >= 0 => {
            usize::try_from(*v).map_err(|_| QuotaBackendError::Unavailable)?
        }
        _ => return Err(QuotaBackendError::Unavailable),
    };
    let pttl_ms = match values.get(1) {
        Some(RedisValue::Integer(v)) if *v >= 0 => {
            u64::try_from(*v).map_err(|_| QuotaBackendError::Unavailable)?
        }
        _ => return Err(QuotaBackendError::Unavailable),
    };
    let active_leases = match values.get(2) {
        Some(RedisValue::Integer(v)) if *v >= 0 => {
            usize::try_from(*v).map_err(|_| QuotaBackendError::Unavailable)?
        }
        _ => return Err(QuotaBackendError::Unavailable),
    };
    Ok(QuotaSnapshot {
        tenant_id: tenant_id.to_owned(),
        window_secs: policy.window.as_secs(),
        window_remaining_secs: pttl_ms / 1000,
        max_requests: policy.max_requests,
        current_requests,
        max_active: policy.max_active,
        active_leases,
    })
}

fn parse_acquire_result(
    value: RedisValue,
    tenant: String,
) -> std::result::Result<DistributedQuotaReservation, QuotaBackendError> {
    let RedisValue::Array(values) = value else {
        return Err(QuotaBackendError::Unavailable);
    };
    if values.len() != 3 {
        return Err(QuotaBackendError::Unavailable);
    }
    let allowed = matches!(values.first(), Some(RedisValue::Integer(1)));
    if !allowed {
        return match values.get(2) {
            Some(RedisValue::String(value)) if value == "rate" => {
                Err(QuotaBackendError::RateLimited)
            }
            Some(RedisValue::String(value)) if value == "active" => {
                Err(QuotaBackendError::ConcurrencyLimited)
            }
            _ => Err(QuotaBackendError::Unavailable),
        };
    }
    let remaining_requests = match values.get(1) {
        Some(RedisValue::Integer(value)) if *value >= 0 => {
            usize::try_from(*value).map_err(|_| QuotaBackendError::Unavailable)?
        }
        _ => return Err(QuotaBackendError::Unavailable),
    };
    let sequence = match values.get(2) {
        Some(RedisValue::String(value)) if value.starts_with(&format!("{tenant}:")) => {
            value.clone()
        }
        _ => return Err(QuotaBackendError::Unavailable),
    };
    Ok(DistributedQuotaReservation {
        reservation_id: sequence,
        remaining_requests,
    })
}

fn validate_endpoint(endpoint: &str, tls: bool) -> Result<()> {
    let prefix = if tls { "rediss://" } else { "redis://" };
    if !endpoint.starts_with(prefix)
        || endpoint.contains('@')
        || endpoint.contains('?')
        || endpoint.len() > 2048
    {
        return Err(crate::AginixError::InvalidRequest(
            "Redis endpoint must match the configured TLS policy and contain no credentials".into(),
        ));
    }
    let authority = endpoint.strip_prefix(prefix).unwrap_or_default();
    if authority.is_empty()
        || authority.contains('/')
        || authority.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(crate::AginixError::InvalidRequest(
            "Redis endpoint authority is invalid".into(),
        ));
    }
    Ok(())
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct FakeClient {
        commands: Arc<Mutex<Vec<RedisCommandRequest>>>,
    }

    #[derive(Clone, Copy, Debug)]
    struct NoSecrets;

    impl RedisSecretProvider for NoSecrets {
        fn resolve(&self, _secret_ref: &str) -> Result<String> {
            Err(crate::AginixError::Unauthorized)
        }
    }

    impl RedisCommandClient for FakeClient {
        fn execute<'a>(
            &'a self,
            request: &'a RedisCommandRequest,
        ) -> BoxFuture<'a, Result<RedisValue>> {
            let result = {
                self.commands
                    .lock()
                    .expect("command lock")
                    .push(request.clone());
                if request.command == "EVAL" && request.args.first() == Some(&ACQUIRE_SCRIPT.into())
                {
                    Ok(RedisValue::Array(vec![
                        RedisValue::Integer(1),
                        RedisValue::Integer(599),
                        RedisValue::String("74656e616e742d61:1".into()),
                    ]))
                } else {
                    Ok(RedisValue::Integer(1))
                }
            };
            Box::pin(async move { result })
        }

        fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
            Box::pin(async { true })
        }
    }

    #[test]
    fn all_supported_topologies_validate_without_embedded_credentials() {
        assert!(
            RedisConnectionConfig::standalone("rediss://redis.example.test")
                .validate()
                .is_ok()
        );
        assert!(RedisConnectionConfig::sentinel(
            "master",
            vec!["rediss://sentinel.example.test".into()]
        )
        .validate()
        .is_ok());
        assert!(
            RedisConnectionConfig::cluster(vec!["rediss://node.example.test".into()])
                .validate()
                .is_ok()
        );
        assert!(
            RedisConnectionConfig::standalone("rediss://user:password@redis.example.test")
                .validate()
                .is_err()
        );
        assert!(
            RedisConnectionConfig::standalone("redis://redis.example.test")
                .validate()
                .is_err()
        );
    }

    #[test]
    fn real_adapter_builds_all_topologies_without_opening_a_connection() {
        let standalone = RedisCommandClientAdapter::new(
            RedisConnectionConfig::standalone("rediss://redis.example.test"),
            NoSecrets,
        )
        .unwrap();
        assert_eq!(standalone.config().timeout, Duration::from_secs(2));

        RedisCommandClientAdapter::new(
            RedisConnectionConfig::sentinel(
                "master",
                vec!["rediss://sentinel-a.example.test".into()],
            ),
            NoSecrets,
        )
        .unwrap();
        RedisCommandClientAdapter::new(
            RedisConnectionConfig::cluster(vec!["rediss://node-a.example.test".into()]),
            NoSecrets,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn acquire_uses_atomic_eval_and_release_is_idempotent_by_script_contract() {
        let client = FakeClient::default();
        let commands = Arc::clone(&client.commands);
        let backend = RedisQuotaBackend::new(
            client,
            RedisConnectionConfig::standalone("rediss://redis.example.test"),
            RedisQuotaPolicy::default(),
            "aginix:quota",
        )
        .unwrap();
        let reservation = backend
            .acquire(QuotaRequest {
                tenant_id: "tenant-a",
                cost: 1,
                now: std::time::Instant::now(),
            })
            .await
            .unwrap();
        assert_eq!(reservation.remaining_requests, 599);
        backend.release(reservation).await;
        let commands = commands.lock().expect("command lock");
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0].command, "EVAL");
        assert_eq!(commands[1].command, "EVAL");
        assert!(commands[1].args.iter().any(|value| value == RELEASE_SCRIPT));
    }

    #[tokio::test]
    async fn arc_redis_command_client_delegates_execute_and_ping() {
        struct TogglePingClient {
            inner: FakeClient,
            ping_ok: bool,
        }

        impl RedisCommandClient for TogglePingClient {
            fn execute<'a>(
                &'a self,
                request: &'a RedisCommandRequest,
            ) -> BoxFuture<'a, Result<RedisValue>> {
                self.inner.execute(request)
            }

            fn ping<'a>(&'a self, config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
                let ping_ok = self.ping_ok;
                Box::pin(async move { ping_ok && self.inner.ping(config).await })
            }
        }

        let client = Arc::new(FakeClient::default());
        let config = RedisConnectionConfig::standalone("rediss://redis.example.test");
        let request = RedisCommandRequest {
            command: "GET".into(),
            args: vec!["aginix:key".into()],
            timeout: config.timeout,
        };

        let value = client.execute(&request).await.unwrap();
        assert_eq!(value, RedisValue::Integer(1));
        assert!(client.ping(&config).await);
        {
            let recorded = client.commands.lock().expect("command lock");
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0], request);
        }

        let unready = Arc::new(TogglePingClient {
            inner: FakeClient::default(),
            ping_ok: false,
        });
        assert!(!unready.ping(&config).await);

        let backend = RedisQuotaBackend::new(
            Arc::clone(&client),
            config,
            RedisQuotaPolicy::default(),
            "aginix:quota",
        )
        .unwrap();
        assert!(backend.readiness().await);
    }

    #[tokio::test]
    async fn sentinel_discovery_stalled_query_times_out_without_wedging_adapter() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled sentinel");
        let addr = listener.local_addr().expect("local addr");
        // Accept connections and hold them open without replying to SENTINEL commands.
        let stub = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
                if held.len() >= 2 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    break;
                }
            }
        });

        struct NoopSecrets;
        impl RedisSecretProvider for NoopSecrets {
            fn resolve(&self, _secret_ref: &str) -> Result<String> {
                Ok(String::new())
            }
        }

        let mut config =
            RedisConnectionConfig::sentinel("mymaster", vec![format!("redis://{addr}")]);
        config.tls = false;
        config.timeout = Duration::from_millis(120);
        let adapter = RedisCommandClientAdapter::new(config, NoopSecrets).expect("adapter");

        let request = RedisCommandRequest {
            command: "PING".into(),
            args: Vec::new(),
            timeout: Duration::from_millis(120),
        };
        let started = Instant::now();
        let err = adapter
            .execute(&request)
            .await
            .expect_err("stalled Sentinel query must time out");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "Sentinel timeout took too long: {:?}",
            started.elapsed()
        );
        assert!(matches!(
            err,
            crate::AginixError::AdapterFailure(ref adapter_err)
                if adapter_err.kind() == AdapterErrorKind::Timeout
        ));

        // Subsequent request must also terminate promptly (write lock was released).
        let err2 = adapter
            .execute(&request)
            .await
            .expect_err("second stalled Sentinel query must also time out promptly");
        assert!(matches!(
            err2,
            crate::AginixError::AdapterFailure(ref adapter_err)
                if adapter_err.kind() == AdapterErrorKind::Timeout
        ));
        stub.abort();
    }

    #[tokio::test]
    async fn sentinel_discovery_fails_over_to_second_node_when_first_node_stalls() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

        async fn read_resp_command(
            reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
        ) -> Option<Vec<String>> {
            let mut line = String::new();
            if reader.read_line(&mut line).await.ok()? == 0 {
                return None;
            }
            let argc: usize = line.trim().strip_prefix('*')?.parse().ok()?;
            let mut args = Vec::with_capacity(argc);
            for _ in 0..argc {
                line.clear();
                reader.read_line(&mut line).await.ok()?;
                let len: usize = line.trim().strip_prefix('$')?.parse().ok()?;
                let mut payload = vec![0u8; len + 2];
                reader.read_exact(&mut payload).await.ok()?;
                args.push(String::from_utf8_lossy(&payload[..len]).into_owned());
            }
            Some(args)
        }

        // Node 1 accepts TCP and silently stalls forever (network blackhole).
        let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind blackhole");
        let addr1 = blackhole.local_addr().expect("addr1");
        let stub1 = tokio::spawn(async move {
            if let Ok((_socket, _)) = blackhole.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        // Node 3 acts as the discovered Redis master replying +PONG to PING and +OK to setup commands.
        let master = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind master");
        let master_port = master.local_addr().expect("master addr").port();
        let stub_master = tokio::spawn(async move {
            if let Ok((socket, _)) = master.accept().await {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                while let Some(cmd) = read_resp_command(&mut reader).await {
                    let reply: &[u8] = if cmd
                        .first()
                        .is_some_and(|verb| verb.eq_ignore_ascii_case("PING"))
                    {
                        b"+PONG\r\n"
                    } else {
                        b"+OK\r\n"
                    };
                    if write_half.write_all(reply).await.is_err() {
                        break;
                    }
                }
            }
        });

        // Node 2 accepts TCP, records failover, and answers SENTINEL get-master-addr-by-name.
        let secondary = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind secondary");
        let addr2 = secondary.local_addr().expect("addr2");
        let second_reached = Arc::new(AtomicBool::new(false));
        let reached_flag = Arc::clone(&second_reached);
        let stub2 = tokio::spawn(async move {
            if let Ok((socket, _)) = secondary.accept().await {
                reached_flag.store(true, Ordering::Release);
                let port_str = master_port.to_string();
                let sentinel_reply = format!(
                    "*2\r\n$9\r\n127.0.0.1\r\n${}\r\n{port_str}\r\n",
                    port_str.len()
                );
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                while let Some(cmd) = read_resp_command(&mut reader).await {
                    let reply = if cmd
                        .first()
                        .is_some_and(|verb| verb.eq_ignore_ascii_case("SENTINEL"))
                    {
                        sentinel_reply.as_bytes()
                    } else {
                        b"+OK\r\n"
                    };
                    if write_half.write_all(reply).await.is_err() {
                        break;
                    }
                }
            }
        });

        struct NoopSecrets;
        impl RedisSecretProvider for NoopSecrets {
            fn resolve(&self, _secret_ref: &str) -> Result<String> {
                Ok(String::new())
            }
        }

        let mut config = RedisConnectionConfig::sentinel(
            "mymaster",
            vec![format!("redis://{addr1}"), format!("redis://{addr2}")],
        );
        config.tls = false;
        config.timeout = Duration::from_millis(300);
        let adapter = RedisCommandClientAdapter::new(config, NoopSecrets).expect("adapter");

        let request = RedisCommandRequest {
            command: "PING".into(),
            args: Vec::new(),
            timeout: Duration::from_millis(300),
        };
        let started = Instant::now();
        let value = adapter
            .execute(&request)
            .await
            .expect("failover to secondary sentinel and master must succeed");
        assert!(
            second_reached.load(Ordering::Acquire),
            "Sentinel discovery must fail over to node 2 when node 1 blackholes"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "failover exceeded total timeout budget: {:?}",
            started.elapsed()
        );
        assert_eq!(value, RedisValue::String("PONG".into()));
        stub1.abort();
        stub2.abort();
        stub_master.abort();
    }

    #[tokio::test]
    async fn snapshot_uses_read_only_zcount_excluding_expired_leases() {
        #[derive(Clone)]
        struct SnapshotFakeRedis {
            commands: Arc<std::sync::Mutex<Vec<RedisCommandRequest>>>,
        }
        impl RedisCommandClient for SnapshotFakeRedis {
            fn execute<'a>(
                &'a self,
                request: &'a RedisCommandRequest,
            ) -> BoxFuture<'a, Result<RedisValue>> {
                self.commands.lock().unwrap().push(request.clone());
                Box::pin(async {
                    Ok(RedisValue::Array(vec![
                        RedisValue::Integer(42),
                        RedisValue::Integer(25_400),
                        RedisValue::Integer(3),
                    ]))
                })
            }
            fn ping<'a>(&'a self, _config: &'a RedisConnectionConfig) -> BoxFuture<'a, bool> {
                Box::pin(async { true })
            }
        }

        let client = SnapshotFakeRedis {
            commands: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let backend = RedisQuotaBackend::new(
            client.clone(),
            RedisConnectionConfig::standalone("rediss://redis.internal:6379"),
            RedisQuotaPolicy::default(),
            "aginix:quota",
        )
        .unwrap();
        let snap = backend
            .snapshot("tenant-acme")
            .await
            .expect("snapshot succeeds")
            .expect("snapshot present");
        assert_eq!(snap.tenant_id, "tenant-acme");
        assert_eq!(snap.window_secs, 60);
        assert_eq!(snap.window_remaining_secs, 25);
        assert_eq!(snap.max_requests, 600);
        assert_eq!(snap.current_requests, 42);
        assert_eq!(snap.max_active, 32);
        assert_eq!(snap.active_leases, 3);

        let recorded = client.commands.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].command, "EVAL");
        assert!(recorded[0].args[0].contains("ZCOUNT"));
        assert!(!recorded[0].args[0].contains("ZCARD"));
        assert!(!recorded[0].args[0].contains("INCR"));
        assert_eq!(recorded[0].args[1], "2");
        assert!(recorded[0].args[2].contains("{74656e616e742d61636d65}:window"));
        assert!(recorded[0].args[3].contains("{74656e616e742d61636d65}:reservations"));
    }
}
