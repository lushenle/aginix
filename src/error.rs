use std::{fmt, time::Duration};

/// Classification for failures at an external adapter boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterErrorKind {
    /// The request is invalid and must not be retried.
    InvalidRequest,
    /// Authentication failed and must not be retried.
    Unauthorized,
    /// The caller is not allowed to use the requested resource.
    Forbidden,
    /// The requested resource does not exist.
    NotFound,
    /// The provider asked the caller to slow down.
    RateLimited,
    /// The provider returned a transient server failure.
    Server,
    /// The transport exceeded its deadline.
    Timeout,
    /// The network or underlying transport failed.
    Transport,
    /// The provider response did not match the expected protocol.
    Protocol,
    /// A request or response exceeded an adapter policy limit.
    PayloadTooLarge,
}

impl AdapterErrorKind {
    /// Returns whether this category is safe to retry.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited | Self::Server | Self::Timeout | Self::Transport
        )
    }
}

/// Stable error code safe to expose at a delivery boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicErrorCode {
    /// The request failed validation.
    InvalidRequest,
    /// The caller is not authenticated or authorized.
    Unauthorized,
    /// The caller cancelled the operation.
    Cancelled,
    /// The operation exceeded its deadline.
    Timeout,
    /// A configured limit stopped the operation.
    BudgetExceeded,
    /// A tool call failed policy or bounded argument validation.
    InvalidToolCall,
    /// An external dependency failed without exposing its internal message.
    DependencyFailure,
    /// An internal component failed without exposing its internal message.
    InternalFailure,
}

/// Safe public error projection containing no component message, payload, credential, or query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicError {
    /// Stable machine-readable category.
    pub code: PublicErrorCode,
    /// Whether the caller may retry according to the core classification.
    pub retryable: bool,
}

/// Structured failure returned by an external adapter.
#[derive(Clone, PartialEq, Eq)]
pub struct AdapterError {
    kind: AdapterErrorKind,
    message: String,
    retry_after: Option<Duration>,
}

impl AdapterError {
    /// Creates a classified adapter error.
    pub fn new(kind: AdapterErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            retry_after: None,
        }
    }

    /// Sets an optional provider retry delay, typically from `Retry-After`.
    pub fn with_retry_after(mut self, retry_after: Duration) -> Self {
        self.retry_after = Some(retry_after);
        self
    }

    /// Returns the error classification.
    pub fn kind(&self) -> AdapterErrorKind {
        self.kind
    }

    /// Returns a safe, transport-provided description.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the provider-requested retry delay, if present.
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    /// Returns whether this error should be retried.
    pub fn is_retryable(&self) -> bool {
        self.kind.is_retryable()
    }
}

impl fmt::Debug for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdapterError")
            .field("kind", &self.kind)
            .field("message", &"<redacted>")
            .field("retry_after", &self.retry_after)
            .finish()
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: {}",
            adapter_error_label(self.kind),
            self.message
        )
    }
}

fn adapter_error_label(kind: AdapterErrorKind) -> &'static str {
    match kind {
        AdapterErrorKind::InvalidRequest => "invalid request",
        AdapterErrorKind::Unauthorized => "unauthorized",
        AdapterErrorKind::Forbidden => "forbidden",
        AdapterErrorKind::NotFound => "not found",
        AdapterErrorKind::RateLimited => "rate limited",
        AdapterErrorKind::Server => "provider server failure",
        AdapterErrorKind::Timeout => "timeout",
        AdapterErrorKind::Transport => "transport failure",
        AdapterErrorKind::Protocol => "protocol failure",
        AdapterErrorKind::PayloadTooLarge => "payload too large",
    }
}

/// Errors returned by the Aginix core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AginixError {
    /// The request cannot be executed because it is empty or invalid.
    InvalidRequest(String),
    /// A configured component rejected a search operation.
    Component(String),
    /// The caller cancelled the search.
    Cancelled,
    /// The search exceeded its deadline.
    Timeout,
    /// The search exhausted a configured resource budget.
    BudgetExceeded,
    /// The current policy context is not authorized for the operation.
    Unauthorized,
    /// A tool call failed schema or policy validation.
    InvalidToolCall(String),
    /// An external adapter returned a categorized failure.
    Adapter(String),
    /// An external adapter returned a structured, retry-aware failure.
    AdapterFailure(AdapterError),
}

impl AginixError {
    /// Projects an internal error into a safe delivery-facing category.
    pub fn public_error(&self) -> PublicError {
        let (code, retryable) = match self {
            Self::InvalidRequest(_) => (PublicErrorCode::InvalidRequest, false),
            Self::Component(_) | Self::Adapter(_) => (PublicErrorCode::InternalFailure, false),
            Self::Cancelled => (PublicErrorCode::Cancelled, false),
            Self::Timeout => (PublicErrorCode::Timeout, true),
            Self::BudgetExceeded => (PublicErrorCode::BudgetExceeded, false),
            Self::Unauthorized => (PublicErrorCode::Unauthorized, false),
            Self::InvalidToolCall(_) => (PublicErrorCode::InvalidToolCall, false),
            Self::AdapterFailure(error) => {
                (PublicErrorCode::DependencyFailure, error.is_retryable())
            }
        };
        PublicError { code, retryable }
    }
}

impl fmt::Display for AginixError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => write!(formatter, "invalid request: {message}"),
            Self::Component(message) => write!(formatter, "component error: {message}"),
            Self::Cancelled => write!(formatter, "search cancelled"),
            Self::Timeout => write!(formatter, "search timed out"),
            Self::BudgetExceeded => write!(formatter, "search budget exhausted"),
            Self::Unauthorized => write!(formatter, "operation unauthorized"),
            Self::InvalidToolCall(message) => write!(formatter, "invalid tool call: {message}"),
            Self::Adapter(message) => write!(formatter, "adapter error: {message}"),
            Self::AdapterFailure(error) => write!(formatter, "adapter error: {error}"),
        }
    }
}

impl std::error::Error for AginixError {}

/// The common result type used by the public API.
pub type Result<T> = std::result::Result<T, AginixError>;
