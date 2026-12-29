use std::{
    fmt, thread,
    time::{Duration, Instant},
};

use crate::{AdapterError, AdapterErrorKind, AginixError, ResourceCharge, Result};

/// Limits applied at an external adapter boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterPolicy {
    /// Maximum number of transport attempts, including the first attempt.
    pub max_attempts: usize,
    /// Maximum request payload size in Unicode characters.
    pub max_request_chars: usize,
    /// Maximum response content size in Unicode characters.
    pub max_response_chars: usize,
    /// Maximum wall-clock time allowed for the complete adapter operation.
    pub timeout: Duration,
    /// Base delay between retry attempts.
    pub retry_backoff: Duration,
}

impl AdapterPolicy {
    /// Creates an adapter policy. At least one attempt is always allowed.
    pub fn new(max_attempts: usize, max_request_chars: usize, max_response_chars: usize) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            max_request_chars,
            max_response_chars,
            timeout: Duration::from_secs(30),
            retry_backoff: Duration::ZERO,
        }
    }

    /// Sets the maximum operation timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the base delay used before retrying an adapter failure.
    pub fn with_retry_backoff(mut self, retry_backoff: Duration) -> Self {
        self.retry_backoff = retry_backoff;
        self
    }
}

impl Default for AdapterPolicy {
    fn default() -> Self {
        Self::new(1, 16_384, 32_768)
    }
}

/// Request passed from the core to an external adapter transport.
#[derive(Clone, PartialEq, Eq)]
pub struct AdapterRequest {
    operation: String,
    payload: String,
}

impl AdapterRequest {
    /// Creates an adapter request.
    pub fn new(operation: impl Into<String>, payload: impl Into<String>) -> Self {
        Self {
            operation: operation.into(),
            payload: payload.into(),
        }
    }

    /// Returns the logical operation name.
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns the payload for the transport implementation.
    pub fn payload(&self) -> &str {
        &self.payload
    }
}

impl fmt::Debug for AdapterRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdapterRequest")
            .field("operation", &self.operation)
            .field("payload", &"<redacted>")
            .finish()
    }
}

/// Response returned by an adapter transport.
#[derive(Clone, PartialEq, Eq)]
pub struct AdapterResponse {
    /// Adapter-produced content owned by the caller.
    pub content: String,
    /// Resource amount consumed by the adapter call.
    pub usage: ResourceCharge,
}

impl AdapterResponse {
    /// Creates an adapter response with resource usage metadata.
    pub fn new(content: impl Into<String>, usage: ResourceCharge) -> Self {
        Self {
            content: content.into(),
            usage,
        }
    }
}

impl fmt::Debug for AdapterResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdapterResponse")
            .field("content", &"<redacted>")
            .field("usage", &self.usage)
            .finish()
    }
}

/// Transport implementation supplied by an application or adapter crate.
pub trait AdapterTransport: Send + Sync {
    /// Sends one already-bounded request to the provider boundary.
    fn send(&self, request: &AdapterRequest, timeout: Duration) -> Result<AdapterResponse>;
}

/// Successful adapter response with retry metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterOutcome {
    /// Provider response.
    pub response: AdapterResponse,
    /// Number of transport attempts used.
    pub attempts: usize,
}

/// Policy-enforcing runner around an injected adapter transport.
pub struct AdapterRunner<T> {
    transport: T,
    policy: AdapterPolicy,
}

impl<T> fmt::Debug for AdapterRunner<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdapterRunner")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<T> AdapterRunner<T>
where
    T: AdapterTransport,
{
    /// Creates a runner around a transport and boundary policy.
    pub fn new(transport: T, policy: AdapterPolicy) -> Self {
        Self { transport, policy }
    }

    /// Executes a bounded request, retrying only categorized adapter failures.
    pub fn execute(&self, request: &AdapterRequest) -> Result<AdapterOutcome> {
        if request.operation.trim().is_empty() {
            return Err(AginixError::InvalidRequest(
                "adapter operation must not be empty".into(),
            ));
        }
        if request.payload.chars().count() > self.policy.max_request_chars {
            return Err(AginixError::AdapterFailure(AdapterError::new(
                AdapterErrorKind::PayloadTooLarge,
                "request exceeds adapter policy limit",
            )));
        }

        let deadline = Instant::now()
            .checked_add(self.policy.timeout)
            .ok_or_else(timeout_error)?;
        let mut attempts = 0;
        loop {
            attempts += 1;
            let timeout = remaining(deadline).ok_or_else(timeout_error)?;
            let started = Instant::now();
            let result = self.transport.send(request, timeout);
            if started.elapsed() > timeout {
                return Err(timeout_error());
            }
            match result {
                Ok(response) => {
                    if response.content.chars().count() > self.policy.max_response_chars {
                        return Err(AginixError::AdapterFailure(AdapterError::new(
                            AdapterErrorKind::PayloadTooLarge,
                            "response exceeds adapter policy limit",
                        )));
                    }
                    return Ok(AdapterOutcome { response, attempts });
                }
                Err(error) if is_retryable(&error) && attempts < self.policy.max_attempts => {
                    let delay = retry_delay(&self.policy, &error, attempts);
                    if !sleep_within_deadline(delay, deadline) {
                        return Err(timeout_error());
                    }
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

pub(crate) fn is_retryable(error: &AginixError) -> bool {
    matches!(error, AginixError::AdapterFailure(adapter) if adapter.is_retryable())
}

pub(crate) fn retry_delay(
    policy: &AdapterPolicy,
    error: &AginixError,
    attempts: usize,
) -> Duration {
    if let AginixError::AdapterFailure(adapter) = error {
        if let Some(retry_after) = adapter.retry_after() {
            return retry_after;
        }
    }
    policy
        .retry_backoff
        .checked_mul(attempts as u32)
        .unwrap_or(policy.retry_backoff)
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline.checked_duration_since(Instant::now())
}

pub(crate) fn sleep_within_deadline(delay: Duration, deadline: Instant) -> bool {
    let Some(remaining) = remaining(deadline) else {
        return false;
    };
    if delay > remaining {
        thread::sleep(remaining);
        false
    } else {
        thread::sleep(delay);
        true
    }
}

pub(crate) fn timeout_error() -> AginixError {
    AginixError::AdapterFailure(AdapterError::new(
        AdapterErrorKind::Timeout,
        "adapter operation exceeded its timeout",
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::{AginixError, ResourceCharge};

    struct FlakyTransport {
        calls: AtomicUsize,
    }

    impl AdapterTransport for FlakyTransport {
        fn send(
            &self,
            _request: &AdapterRequest,
            _timeout: Duration,
        ) -> crate::Result<AdapterResponse> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Transport,
                    "temporary provider failure",
                )))
            } else {
                Ok(AdapterResponse::new(
                    "provider answer",
                    ResourceCharge::new(1, 3, 2),
                ))
            }
        }
    }

    #[test]
    fn runner_retries_adapter_failures_and_reports_attempts() {
        let runner = AdapterRunner::new(
            FlakyTransport {
                calls: AtomicUsize::new(0),
            },
            AdapterPolicy::new(2, 100, 100),
        );

        let outcome = runner
            .execute(&AdapterRequest::new("answer", "bounded query"))
            .unwrap();

        assert_eq!(outcome.attempts, 2);
        assert_eq!(outcome.response.content, "provider answer");
        assert_eq!(outcome.response.usage.input_tokens, 3);
    }

    #[test]
    fn runner_rejects_oversized_request_before_transport() {
        let runner = AdapterRunner::new(
            FlakyTransport {
                calls: AtomicUsize::new(0),
            },
            AdapterPolicy::new(1, 4, 100),
        );

        let result = runner.execute(&AdapterRequest::new("answer", "too long"));

        assert!(matches!(result, Err(AginixError::AdapterFailure(_))));
    }

    #[test]
    fn adapter_debug_output_redacts_payload_and_response_content() {
        let request = AdapterRequest::new("answer", "secret payload");
        let response = AdapterResponse::new("secret response", ResourceCharge::default());

        assert!(!format!("{request:?}").contains("secret payload"));
        assert!(!format!("{response:?}").contains("secret response"));
    }

    #[test]
    fn runner_does_not_retry_permanent_adapter_failures() {
        struct PermanentTransport {
            calls: std::sync::Arc<AtomicUsize>,
        }

        impl AdapterTransport for PermanentTransport {
            fn send(
                &self,
                _request: &AdapterRequest,
                _timeout: Duration,
            ) -> crate::Result<AdapterResponse> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(AginixError::AdapterFailure(AdapterError::new(
                    AdapterErrorKind::Unauthorized,
                    "invalid API key",
                )))
            }
        }

        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let transport = PermanentTransport {
            calls: calls.clone(),
        };
        let runner = AdapterRunner::new(transport, AdapterPolicy::new(3, 100, 100));
        let result = runner.execute(&AdapterRequest::new("answer", "query"));

        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn runner_passes_timeout_to_transport_and_rejects_slow_transport() {
        struct SlowTransport;

        impl AdapterTransport for SlowTransport {
            fn send(
                &self,
                _request: &AdapterRequest,
                _timeout: Duration,
            ) -> crate::Result<AdapterResponse> {
                thread::sleep(Duration::from_millis(5));
                Ok(AdapterResponse::new("answer", ResourceCharge::default()))
            }
        }

        let runner = AdapterRunner::new(
            SlowTransport,
            AdapterPolicy::new(1, 100, 100).with_timeout(Duration::from_millis(1)),
        );
        let result = runner.execute(&AdapterRequest::new("answer", "query"));

        assert!(matches!(
            result,
            Err(AginixError::AdapterFailure(error))
                if error.kind() == AdapterErrorKind::Timeout
        ));
    }
}
