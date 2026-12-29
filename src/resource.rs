use crate::{AginixError, Result};

/// Limits for adapter and runtime resource accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudget {
    /// Maximum cumulative cost units.
    pub max_cost_units: usize,
    /// Maximum cumulative input tokens.
    pub max_input_tokens: usize,
    /// Maximum cumulative output tokens.
    pub max_output_tokens: usize,
    /// Maximum active operations at one time.
    pub max_concurrency: usize,
}

impl ResourceBudget {
    /// Creates a resource budget from cost, token and concurrency limits.
    pub fn new(
        max_cost_units: usize,
        max_input_tokens: usize,
        max_output_tokens: usize,
        max_concurrency: usize,
    ) -> Self {
        Self {
            max_cost_units,
            max_input_tokens,
            max_output_tokens,
            max_concurrency,
        }
    }
}

impl Default for ResourceBudget {
    fn default() -> Self {
        Self {
            max_cost_units: usize::MAX,
            max_input_tokens: usize::MAX,
            max_output_tokens: usize::MAX,
            max_concurrency: 1,
        }
    }
}

/// Resource amount charged by one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceCharge {
    /// Cost units consumed by the operation.
    pub cost_units: usize,
    /// Input tokens consumed by the operation.
    pub input_tokens: usize,
    /// Output tokens consumed by the operation.
    pub output_tokens: usize,
}

impl ResourceCharge {
    /// Creates a charge record.
    pub fn new(cost_units: usize, input_tokens: usize, output_tokens: usize) -> Self {
        Self {
            cost_units,
            input_tokens,
            output_tokens,
        }
    }
}

/// Cumulative usage tracked by a resource ledger.
///
/// Completed calls can exceed a configured budget; their reported or estimated usage remains
/// visible here even though the ledger rejects further work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceUsage {
    /// Cumulative cost units consumed.
    pub cost_units: usize,
    /// Cumulative input tokens consumed.
    pub input_tokens: usize,
    /// Cumulative output tokens consumed.
    pub output_tokens: usize,
    /// Number of currently active operations.
    pub active_concurrency: usize,
}

/// Enforces cumulative resource and active-concurrency limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLedger {
    budget: ResourceBudget,
    usage: ResourceUsage,
    exhausted: bool,
}

impl ResourceLedger {
    /// Creates an empty ledger for a budget.
    pub fn new(budget: ResourceBudget) -> Self {
        Self {
            budget,
            usage: ResourceUsage::default(),
            exhausted: false,
        }
    }

    /// Returns the configured budget.
    pub fn budget(&self) -> ResourceBudget {
        self.budget
    }

    /// Returns the current cumulative usage.
    pub fn usage(&self) -> ResourceUsage {
        self.usage
    }

    /// Reserves a pre-call charge atomically if all cumulative limits allow it.
    pub fn try_charge(&mut self, charge: ResourceCharge) -> Result<()> {
        if self.exhausted {
            return Err(AginixError::BudgetExceeded);
        }
        let cost_units = next_within_limit(
            self.usage.cost_units,
            charge.cost_units,
            self.budget.max_cost_units,
        )?;
        let input_tokens = next_within_limit(
            self.usage.input_tokens,
            charge.input_tokens,
            self.budget.max_input_tokens,
        )?;
        let output_tokens = next_within_limit(
            self.usage.output_tokens,
            charge.output_tokens,
            self.budget.max_output_tokens,
        )?;
        self.usage.cost_units = cost_units;
        self.usage.input_tokens = input_tokens;
        self.usage.output_tokens = output_tokens;
        Ok(())
    }

    /// Records completed work even when its usage exceeded the pre-call budget.
    /// Integer overflow saturates the visible counter and permanently closes admission.
    pub(crate) fn record_consumed(&mut self, charge: ResourceCharge) -> Result<()> {
        let cost_units = self.usage.cost_units.checked_add(charge.cost_units);
        let input_tokens = self.usage.input_tokens.checked_add(charge.input_tokens);
        let output_tokens = self.usage.output_tokens.checked_add(charge.output_tokens);
        self.usage.cost_units = cost_units.unwrap_or(usize::MAX);
        self.usage.input_tokens = input_tokens.unwrap_or(usize::MAX);
        self.usage.output_tokens = output_tokens.unwrap_or(usize::MAX);
        self.exhausted |= cost_units.is_none()
            || input_tokens.is_none()
            || output_tokens.is_none()
            || self.usage.cost_units > self.budget.max_cost_units
            || self.usage.input_tokens > self.budget.max_input_tokens
            || self.usage.output_tokens > self.budget.max_output_tokens;
        if self.exhausted {
            Err(AginixError::BudgetExceeded)
        } else {
            Ok(())
        }
    }

    /// Replaces a prior reservation with exact provider-reported usage, including overruns.
    pub fn replace_charge(
        &mut self,
        reserved: ResourceCharge,
        actual: ResourceCharge,
    ) -> Result<()> {
        let base_cost = self
            .usage
            .cost_units
            .checked_sub(reserved.cost_units)
            .ok_or_else(|| AginixError::InvalidRequest("resource reservation mismatch".into()))?;
        let base_input = self
            .usage
            .input_tokens
            .checked_sub(reserved.input_tokens)
            .ok_or_else(|| AginixError::InvalidRequest("resource reservation mismatch".into()))?;
        let base_output = self
            .usage
            .output_tokens
            .checked_sub(reserved.output_tokens)
            .ok_or_else(|| AginixError::InvalidRequest("resource reservation mismatch".into()))?;
        self.usage.cost_units = base_cost;
        self.usage.input_tokens = base_input;
        self.usage.output_tokens = base_output;
        self.record_consumed(actual)
    }

    /// Acquires one active-concurrency slot.
    pub fn try_acquire(&mut self) -> Result<()> {
        if self.exhausted || self.usage.active_concurrency >= self.budget.max_concurrency {
            return Err(AginixError::BudgetExceeded);
        }
        self.usage.active_concurrency += 1;
        Ok(())
    }

    /// Releases one active-concurrency slot.
    pub fn release(&mut self) -> Result<()> {
        if self.usage.active_concurrency == 0 {
            return Err(AginixError::InvalidRequest(
                "cannot release an inactive resource slot".into(),
            ));
        }
        self.usage.active_concurrency -= 1;
        Ok(())
    }
}

fn next_within_limit(current: usize, delta: usize, limit: usize) -> Result<usize> {
    let next = current
        .checked_add(delta)
        .ok_or(AginixError::BudgetExceeded)?;
    if next > limit {
        return Err(AginixError::BudgetExceeded);
    }
    Ok(next)
}

pub(crate) fn estimate_tokens(text: &str) -> usize {
    text.chars().count().saturating_add(3) / 4
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AginixError;

    #[test]
    fn ledger_accumulates_usage_and_rejects_over_budget_charges() {
        let budget = ResourceBudget::new(10, 100, 50, 2);
        let mut ledger = ResourceLedger::new(budget);

        ledger.try_charge(ResourceCharge::new(4, 20, 10)).unwrap();
        assert_eq!(ledger.usage().cost_units, 4);
        assert_eq!(ledger.usage().input_tokens, 20);
        assert_eq!(ledger.usage().output_tokens, 10);

        assert_eq!(
            ledger.try_charge(ResourceCharge::new(7, 1, 1)),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(ledger.usage().cost_units, 4);

        assert_eq!(
            ledger.try_charge(ResourceCharge::new(1, 200, 1)),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(ledger.usage().cost_units, 4);
        assert_eq!(ledger.usage().input_tokens, 20);
    }

    #[test]
    fn ledger_enforces_and_releases_concurrency_slots() {
        let mut ledger = ResourceLedger::new(ResourceBudget::new(10, 100, 50, 2));

        ledger.try_acquire().unwrap();
        ledger.try_acquire().unwrap();
        assert_eq!(ledger.try_acquire(), Err(AginixError::BudgetExceeded));
        assert_eq!(ledger.usage().active_concurrency, 2);

        ledger.release().unwrap();
        assert_eq!(ledger.usage().active_concurrency, 1);
        ledger.release().unwrap();
        assert_eq!(ledger.usage().active_concurrency, 0);
    }

    #[test]
    fn provider_overrun_records_actual_usage_and_blocks_new_work() {
        let mut ledger = ResourceLedger::new(ResourceBudget::new(2, 4, 3, 1));
        let reservation = ResourceCharge::new(1, 1, 0);
        ledger.try_acquire().unwrap();
        ledger.try_charge(reservation).unwrap();
        ledger.release().unwrap();

        assert_eq!(
            ledger.replace_charge(reservation, ResourceCharge::new(3, 5, 4)),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(ledger.usage().cost_units, 3);
        assert_eq!(ledger.usage().input_tokens, 5);
        assert_eq!(ledger.usage().output_tokens, 4);
        assert_eq!(ledger.usage().active_concurrency, 0);
        assert_eq!(ledger.try_acquire(), Err(AginixError::BudgetExceeded));
        assert_eq!(
            ledger.try_charge(ResourceCharge::default()),
            Err(AginixError::BudgetExceeded)
        );
    }

    #[test]
    fn post_call_estimate_records_overrun_without_weakening_pre_call_charges() {
        let mut ledger = ResourceLedger::new(ResourceBudget::new(10, 10, 2, 1));
        assert_eq!(
            ledger.try_charge(ResourceCharge::new(0, 0, 3)),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(ledger.usage().output_tokens, 0);

        assert_eq!(
            ledger.record_consumed(ResourceCharge::new(0, 0, 3)),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(ledger.usage().output_tokens, 3);
        assert_eq!(ledger.try_acquire(), Err(AginixError::BudgetExceeded));
    }

    #[test]
    fn provider_usage_overflow_saturates_and_fails_closed() {
        let mut ledger = ResourceLedger::new(ResourceBudget::new(usize::MAX, 10, 10, 1));
        ledger
            .try_charge(ResourceCharge::new(usize::MAX, 0, 0))
            .unwrap();

        assert_eq!(
            ledger.replace_charge(ResourceCharge::default(), ResourceCharge::new(1, 0, 0)),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(ledger.usage().cost_units, usize::MAX);
        assert_eq!(ledger.try_acquire(), Err(AginixError::BudgetExceeded));
    }

    #[test]
    fn reservation_mismatch_does_not_change_usage_or_close_admission() {
        let mut ledger = ResourceLedger::new(ResourceBudget::new(10, 10, 10, 1));
        ledger.try_charge(ResourceCharge::new(1, 2, 0)).unwrap();
        let before = ledger.usage();

        assert!(matches!(
            ledger.replace_charge(ResourceCharge::new(2, 2, 0), ResourceCharge::new(3, 3, 3)),
            Err(AginixError::InvalidRequest(_))
        ));
        assert_eq!(ledger.usage(), before);
        ledger.try_acquire().unwrap();
        ledger.release().unwrap();
    }

    #[test]
    fn existing_in_flight_calls_settle_after_the_first_overrun() {
        let mut ledger = ResourceLedger::new(ResourceBudget::new(3, 10, 10, 2));
        let reservation = ResourceCharge::new(1, 1, 0);
        for _ in 0..2 {
            ledger.try_acquire().unwrap();
            ledger.try_charge(reservation).unwrap();
        }

        ledger.release().unwrap();
        assert_eq!(
            ledger.replace_charge(reservation, ResourceCharge::new(4, 1, 0)),
            Err(AginixError::BudgetExceeded)
        );
        ledger.release().unwrap();
        assert_eq!(
            ledger.replace_charge(reservation, ResourceCharge::new(2, 1, 0)),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(ledger.usage().cost_units, 6);
        assert_eq!(ledger.usage().active_concurrency, 0);
        assert_eq!(ledger.try_acquire(), Err(AginixError::BudgetExceeded));
    }
}
