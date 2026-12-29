use crate::{
    AdmissionPolicy, AgentRuntimeBuilder, AginixError, AsyncAgentRuntime, Budget,
    DataGovernancePolicy, DeliveryServicePolicy, ResourceBudget, Result, RuntimeConfig,
    SynthesisConfig,
};

/// Validated cross-module policies for one service assembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePolicyConfig {
    runtime: RuntimeConfig,
    budget: Budget,
    resources: ResourceBudget,
    admission: AdmissionPolicy,
    governance: DataGovernancePolicy,
    synthesis: SynthesisConfig,
    delivery: DeliveryServicePolicy,
}

impl ServicePolicyConfig {
    /// Creates a policy bundle only when all local and cross-module invariants hold.
    pub fn new(
        runtime: RuntimeConfig,
        budget: Budget,
        resources: ResourceBudget,
        admission: AdmissionPolicy,
        governance: DataGovernancePolicy,
        synthesis: SynthesisConfig,
        delivery: DeliveryServicePolicy,
    ) -> Result<Self> {
        if runtime.max_iterations == 0
            || runtime.target_hits == 0
            || budget.max_iterations == 0
            || budget.max_tasks == 0
            || budget.max_candidates == 0
            || resources.max_cost_units == 0
            || resources.max_input_tokens == 0
            || resources.max_output_tokens == 0
            || resources.max_concurrency == 0
        {
            return Err(AginixError::InvalidRequest(
                "service policy limits must be greater than zero".into(),
            ));
        }
        admission.validate()?;
        governance.validate()?;
        synthesis.validate()?;
        delivery.validate()?;
        if delivery.data_governance != governance {
            return Err(AginixError::InvalidRequest(
                "runtime and delivery governance policies must match".into(),
            ));
        }
        if delivery.max_response_bytes > admission.max_response_bytes {
            return Err(AginixError::InvalidRequest(
                "delivery response limit exceeds runtime admission".into(),
            ));
        }
        Ok(Self {
            runtime,
            budget,
            resources,
            admission,
            governance,
            synthesis,
            delivery,
        })
    }

    /// Applies all runtime-owned policies to a builder in one operation.
    pub fn apply_runtime<R, P, O>(
        &self,
        builder: AgentRuntimeBuilder<R, P, O>,
    ) -> AgentRuntimeBuilder<R, P, O> {
        builder
            .config(self.runtime)
            .budget(self.budget)
            .resource_budget(self.resources)
            .admission_policy(self.admission)
            .data_governance_policy(self.governance.clone())
            .synthesis_config(self.synthesis)
    }

    /// Applies all runtime-owned policies to an [`AsyncAgentRuntime`] in one operation.
    pub fn apply_async_runtime(&self, runtime: AsyncAgentRuntime) -> Result<AsyncAgentRuntime> {
        runtime
            .with_config(self.runtime)?
            .with_budget(self.budget)?
            .with_resource_budget(self.resources)?
            .with_max_concurrency(self.resources.max_concurrency)?
            .with_admission_policy(self.admission)?
            .with_data_governance_policy(self.governance.clone())
            .map(|rt| rt.with_synthesis_config(self.synthesis))
    }

    /// Returns the validated Delivery policy.
    pub fn delivery(&self) -> &DeliveryServicePolicy {
        &self.delivery
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cross_module_governance_mismatch() {
        assert!(ServicePolicyConfig::new(
            RuntimeConfig::default(),
            Budget::default(),
            ResourceBudget::default(),
            AdmissionPolicy::default(),
            DataGovernancePolicy::default(),
            SynthesisConfig::default(),
            DeliveryServicePolicy::default(),
        )
        .is_err());
    }

    #[test]
    fn accepts_consistent_bounded_policies() {
        let governance = DataGovernancePolicy::production_strict();
        let config = ServicePolicyConfig::new(
            RuntimeConfig::default(),
            Budget::default(),
            ResourceBudget::default(),
            AdmissionPolicy::default(),
            governance.clone(),
            SynthesisConfig::default(),
            DeliveryServicePolicy {
                data_governance: governance,
                ..DeliveryServicePolicy::default()
            },
        )
        .unwrap();
        assert_eq!(config.delivery().required_permission, "search:read");
    }
}
