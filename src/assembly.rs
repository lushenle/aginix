use std::sync::Arc;

use crate::{
    AsyncAgentRuntime, BoundedTelemetryBuffer, DeliveryService, DeliveryServicePolicy,
    IdentityProvider, OperationalMetrics, QuotaLimiter, ReqwestGitHubOAuthTransport,
    ReqwestOpenAiHttpSender, ReqwestSearchBackend, Result, SearchCredentialProvider, ToolRegistry,
};

/// Composition root that keeps operational metrics shared across service boundaries.
#[derive(Debug, Clone)]
pub struct OperationalMetricsAssembly {
    metrics: Arc<OperationalMetrics>,
}

impl Default for OperationalMetricsAssembly {
    fn default() -> Self {
        Self::new(Arc::new(OperationalMetrics::default()))
    }
}

impl OperationalMetricsAssembly {
    /// Creates an assembly around an application-owned metrics collector.
    pub fn new(metrics: Arc<OperationalMetrics>) -> Self {
        Self { metrics }
    }

    /// Returns the single metrics collector wired into assembled components.
    pub fn metrics(&self) -> &Arc<OperationalMetrics> {
        &self.metrics
    }

    /// Builds Delivery with the assembly's shared metrics collector.
    pub fn delivery<I, Q>(
        &self,
        runtime: AsyncAgentRuntime,
        identity: I,
        quota: Q,
        policy: DeliveryServicePolicy,
    ) -> Result<DeliveryService<I, Q>>
    where
        I: IdentityProvider,
        Q: QuotaLimiter,
    {
        DeliveryService::new(runtime, identity, quota, policy)
            .map(|service| service.with_operational_metrics(Arc::clone(&self.metrics)))
    }

    /// Wires tool authorization and audit outcomes into the shared collector.
    pub fn tools(&self, registry: ToolRegistry) -> ToolRegistry {
        registry.with_operational_metrics(Arc::clone(&self.metrics))
    }

    /// Wires telemetry drops into the shared collector.
    pub fn telemetry(&self, buffer: BoundedTelemetryBuffer) -> BoundedTelemetryBuffer {
        buffer.with_operational_metrics(Arc::clone(&self.metrics))
    }

    /// Wires GitHub dependency attempts into the shared collector.
    pub fn github(&self, client: ReqwestGitHubOAuthTransport) -> ReqwestGitHubOAuthTransport {
        client.with_operational_metrics(Arc::clone(&self.metrics))
    }

    /// Wires model dependency attempts into the shared collector.
    pub fn openai(&self, sender: ReqwestOpenAiHttpSender) -> ReqwestOpenAiHttpSender {
        sender.with_operational_metrics(Arc::clone(&self.metrics))
    }

    /// Wires search dependency attempts into the shared collector.
    pub fn search<C>(&self, backend: ReqwestSearchBackend<C>) -> ReqwestSearchBackend<C>
    where
        C: SearchCredentialProvider,
    {
        backend.with_operational_metrics(Arc::clone(&self.metrics))
    }
}
