use std::sync::Arc;

use crate::{
    AdapterError, AdapterErrorKind, AginixError, BoxFuture, QuotaAcquisition, QuotaLease,
    QuotaLimiter, QuotaPolicy, QuotaRejection, QuotaRequest, QuotaSnapshot, Result,
};

/// Errors returned by an external quota backend before a request enters Core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaBackendError {
    /// The backend could not establish a reliable atomic decision.
    Unavailable,
    /// The backend rejected a malformed reservation request.
    InvalidRequest,
    /// The backend atomically rejected the request because the rate window is full.
    RateLimited,
    /// The backend atomically rejected the request because active reservations are full.
    ConcurrencyLimited,
}

/// Opaque reservation returned by a distributed quota backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributedQuotaReservation {
    /// Backend-owned reservation identifier. It must be safe to log only as an opaque ID.
    pub reservation_id: String,
    /// Requests remaining in the current backend-defined window.
    pub remaining_requests: usize,
}

/// Atomic distributed quota backend contract.
///
/// Implementations may use Redis/Tair, a transactional database, or another approved shared
/// limiter. `acquire` must atomically enforce cost, rate and concurrency limits. `release` must be
/// idempotent because the RAII lease can be dropped during cancellation or process shutdown.
pub trait DistributedQuotaBackend: Send + Sync {
    /// Atomically reserves quota for one verified tenant.
    fn acquire<'a>(
        &'a self,
        request: QuotaRequest<'a>,
    ) -> BoxFuture<'a, std::result::Result<DistributedQuotaReservation, QuotaBackendError>>;

    /// Returns the backend's baseline [`QuotaPolicy`] when dynamic per-tenant overrides are supported.
    fn base_policy(&self) -> Option<QuotaPolicy> {
        None
    }

    /// Atomically reserves quota for one verified tenant using an optional per-tenant [`QuotaPolicy`]
    /// override.
    fn acquire_with_policy<'a>(
        &'a self,
        request: QuotaRequest<'a>,
        _policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, std::result::Result<DistributedQuotaReservation, QuotaBackendError>> {
        self.acquire(request)
    }

    /// Releases a previously accepted reservation. Repeated release must be harmless.
    fn release<'a>(&'a self, reservation: DistributedQuotaReservation) -> BoxFuture<'a, ()>;

    /// Returns a read-only quota snapshot for `tenant_id` without mutating quota state.
    fn snapshot<'a>(
        &'a self,
        _tenant_id: &'a str,
    ) -> BoxFuture<'a, std::result::Result<Option<QuotaSnapshot>, QuotaBackendError>> {
        Box::pin(async { Ok(None) })
    }

    /// Returns a read-only quota snapshot for `tenant_id` using an optional per-tenant [`QuotaPolicy`]
    /// override.
    fn snapshot_with_policy<'a>(
        &'a self,
        tenant_id: &'a str,
        _policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, std::result::Result<Option<QuotaSnapshot>, QuotaBackendError>> {
        self.snapshot(tenant_id)
    }

    /// Reports whether the backend can make reliable quota decisions.
    fn readiness(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

/// Delivery quota adapter backed by an approved shared atomic store.
#[derive(Clone)]
pub struct DistributedQuota<B> {
    backend: Arc<B>,
}

impl<B> std::fmt::Debug for DistributedQuota<B> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DistributedQuota")
            .field("backend", &"<redacted>")
            .finish()
    }
}

impl<B> DistributedQuota<B>
where
    B: DistributedQuotaBackend,
{
    /// Creates a quota adapter around an application-owned shared backend.
    pub fn new(backend: B) -> Self {
        Self {
            backend: Arc::new(backend),
        }
    }

    /// Returns whether the shared backend is ready for fail-closed admission.
    pub fn readiness(&self) -> BoxFuture<'_, bool> {
        self.backend.readiness()
    }

    /// Returns the shared backend for host-owned health and metrics wiring.
    pub fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B> QuotaLimiter for DistributedQuota<B>
where
    B: DistributedQuotaBackend + 'static,
{
    fn readiness(&self) -> BoxFuture<'_, bool> {
        self.backend.readiness()
    }

    fn base_policy(&self) -> Option<QuotaPolicy> {
        self.backend.base_policy()
    }

    fn snapshot<'a>(&'a self, tenant_id: &'a str) -> BoxFuture<'a, Result<Option<QuotaSnapshot>>> {
        self.snapshot_with_policy(tenant_id, None)
    }

    fn snapshot_with_policy<'a>(
        &'a self,
        tenant_id: &'a str,
        policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, Result<Option<QuotaSnapshot>>> {
        Box::pin(async move {
            self.backend
                .snapshot_with_policy(tenant_id, policy_override)
                .await
                .map_err(|error| match error {
                    QuotaBackendError::InvalidRequest => {
                        AginixError::InvalidRequest("invalid tenant quota snapshot request".into())
                    }
                    _ => AginixError::AdapterFailure(AdapterError::new(
                        AdapterErrorKind::Server,
                        "quota backend is unavailable",
                    )),
                })
        })
    }

    fn acquire<'a>(&'a self, request: QuotaRequest<'a>) -> BoxFuture<'a, QuotaAcquisition> {
        self.acquire_with_policy(request, None)
    }

    fn acquire_with_policy<'a>(
        &'a self,
        request: QuotaRequest<'a>,
        policy_override: Option<QuotaPolicy>,
    ) -> BoxFuture<'a, QuotaAcquisition> {
        Box::pin(async move {
            match self
                .backend
                .acquire_with_policy(request, policy_override)
                .await
            {
                Ok(reservation) => {
                    let remaining_requests = reservation.remaining_requests;
                    let backend = Arc::clone(&self.backend);
                    QuotaAcquisition::Allowed {
                        lease: QuotaLease::external_async(move || {
                            Box::pin(async move {
                                backend.release(reservation).await;
                            })
                        }),
                        remaining_requests,
                    }
                }
                Err(QuotaBackendError::RateLimited) => QuotaAcquisition::Rejected {
                    reason: QuotaRejection::RateLimited,
                    retry_after: None,
                },
                Err(QuotaBackendError::ConcurrencyLimited) => QuotaAcquisition::Rejected {
                    reason: QuotaRejection::ConcurrencyLimited,
                    retry_after: None,
                },
                Err(QuotaBackendError::Unavailable | QuotaBackendError::InvalidRequest) => {
                    QuotaAcquisition::Rejected {
                        reason: QuotaRejection::BackendUnavailable,
                        retry_after: None,
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct FakeBackend {
        releases: Arc<Mutex<Vec<String>>>,
        ready: bool,
    }

    impl DistributedQuotaBackend for FakeBackend {
        fn acquire<'a>(
            &'a self,
            request: QuotaRequest<'a>,
        ) -> BoxFuture<'a, std::result::Result<DistributedQuotaReservation, QuotaBackendError>>
        {
            let result = if !self.ready {
                Err(QuotaBackendError::Unavailable)
            } else if request.tenant_id.is_empty() || request.cost == 0 {
                Err(QuotaBackendError::InvalidRequest)
            } else {
                Ok(DistributedQuotaReservation {
                    reservation_id: format!("reservation-{}", request.tenant_id),
                    remaining_requests: 7,
                })
            };
            Box::pin(async move { result })
        }

        fn release<'a>(&'a self, reservation: DistributedQuotaReservation) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.releases
                    .lock()
                    .expect("release mutex")
                    .push(reservation.reservation_id);
            })
        }

        fn readiness(&self) -> BoxFuture<'_, bool> {
            let ready = self.ready;
            Box::pin(async move { ready })
        }
    }

    #[tokio::test]
    async fn distributed_quota_releases_shared_reservation_deterministically_on_release() {
        let backend = FakeBackend {
            ready: true,
            ..FakeBackend::default()
        };
        let releases = Arc::clone(&backend.releases);
        let quota = DistributedQuota::new(backend);
        let request = QuotaRequest {
            tenant_id: "tenant-a",
            cost: 1,
            now: std::time::Instant::now(),
        };
        let acquisition = quota.acquire(request).await;
        assert!(acquisition.is_allowed());
        let lease = acquisition.into_result().expect("quota admitted");
        assert!(quota.readiness().await);
        lease.release().await;
        assert_eq!(
            releases.lock().expect("release mutex").as_slice(),
            ["reservation-tenant-a"]
        );
    }

    #[tokio::test]
    async fn unavailable_shared_quota_fails_closed() {
        let quota = DistributedQuota::new(FakeBackend {
            ready: false,
            ..FakeBackend::default()
        });
        let acquisition = quota
            .acquire(QuotaRequest {
                tenant_id: "tenant-a",
                cost: 1,
                now: std::time::Instant::now(),
            })
            .await;
        assert!(matches!(
            acquisition,
            QuotaAcquisition::Rejected {
                reason: QuotaRejection::BackendUnavailable,
                ..
            }
        ));
        assert!(!quota.readiness().await);
    }
}
