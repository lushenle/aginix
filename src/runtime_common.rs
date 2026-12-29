use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use crate::resource::estimate_tokens;
use crate::{
    AdmissionPolicy, AginixError, Budget, Citation, GroundingStatus, ResourceCharge,
    ResourceLedger, ResourceUsage, SearchHit, SearchRequest, SearchResponse, SearchStatus,
    SearchTrace, StopReason, SynthesisConfig, SynthesisContext, SynthesisOutput, TraceEvent,
    TraceSink,
};

/// Cooperative cancellation signal shared by a search caller and runtime.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl CancellationToken {
    /// Creates a non-cancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks the associated request as cancelled.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Returns whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Resolves immediately once cancellation has been requested, without polling.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
            if self.is_cancelled() {
                return;
            }
        }
    }
}

/// Execution metadata propagated across runtime component boundaries.
#[derive(Debug, Clone)]
pub struct ExecutionContext {
    cancellation: CancellationToken,
    deadline: Option<Instant>,
}

impl ExecutionContext {
    /// Creates an execution context from a caller-owned token and optional deadline.
    pub fn new(cancellation: CancellationToken, deadline: Option<Instant>) -> Self {
        Self {
            cancellation,
            deadline,
        }
    }

    /// Returns the caller-owned cancellation token.
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// Returns the absolute deadline, when one was configured.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Returns whether the caller requested cancellation.
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Returns whether the configured deadline has elapsed.
    pub fn is_expired(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// Returns the remaining wall-clock time until the configured deadline, or `None` if unbounded.
    pub fn remaining_deadline(&self) -> Option<Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }
}

/// Runtime limits that protect a search from unbounded planning or retrieval work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Maximum number of planned queries to execute.
    pub max_iterations: usize,
    /// Minimum number of candidate results before convergence is accepted.
    pub target_hits: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            max_iterations: 3,
            target_hits: 10,
        }
    }
}

pub(crate) fn validate_request_preflight(
    request: &SearchRequest,
    require_verified_context: bool,
) -> crate::Result<()> {
    if request.query.trim().is_empty() {
        return Err(AginixError::InvalidRequest(
            "query must not be empty".into(),
        ));
    }
    if require_verified_context {
        request.context.require_verified()?;
        crate::validate_trace_context(&request.trace_context)?;
        if request.deadline.is_none() {
            return Err(AginixError::InvalidRequest(
                "production requests require an absolute deadline".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SynthesisDecision {
    pub(crate) answer: Option<String>,
    pub(crate) citations: Vec<Citation>,
    pub(crate) grounding: GroundingStatus,
    pub(crate) synthesis_model: Option<String>,
    pub(crate) fallback_used: bool,
    pub(crate) failure_reason: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SynthesisReservationRejected;

pub(crate) fn reserve_synthesis_input(
    context: &SynthesisContext,
    resource_ledger: Option<&mut ResourceLedger>,
) -> std::result::Result<Option<ResourceCharge>, SynthesisReservationRejected> {
    let Some(ledger) = resource_ledger else {
        return Ok(None);
    };
    if ledger.try_acquire().is_err() {
        return Err(SynthesisReservationRejected);
    }
    let charge = ResourceCharge::new(
        1,
        estimate_tokens(&context.query) + estimate_tokens(&context.content),
        0,
    );
    if ledger.try_charge(charge).is_err() {
        let _ = ledger.release();
        return Err(SynthesisReservationRejected);
    }
    Ok(Some(charge))
}

pub(crate) fn finalize_synthesis_output(
    output: SynthesisOutput,
    config: SynthesisConfig,
    resource_ledger: Option<&mut ResourceLedger>,
    reservation: Option<ResourceCharge>,
) -> SynthesisDecision {
    let SynthesisOutput {
        answer,
        usage,
        citations,
        grounding,
        synthesis_model,
        fallback_used,
    } = output;
    let grounding_ok = matches!(
        &grounding,
        GroundingStatus::Grounded { citation_count }
            if *citation_count >= config.min_citations && citations.len() >= config.min_citations
    );
    let grounding_rejected = config.require_grounding && !grounding_ok;

    // The provider has already run, so rejected answers still consume its reported usage.
    if let Some(ledger) = resource_ledger {
        let charge_result = if let Some(usage) = usage {
            ledger.replace_charge(reservation.expect("reservation exists"), usage)
        } else {
            ledger.record_consumed(ResourceCharge::new(0, 0, estimate_tokens(&answer)))
        };
        if charge_result.is_err() && !grounding_rejected {
            return SynthesisDecision {
                answer: None,
                citations,
                grounding,
                synthesis_model,
                fallback_used,
                failure_reason: Some("budget_exceeded"),
            };
        }
    }

    if grounding_rejected {
        return SynthesisDecision {
            answer: None,
            citations,
            grounding: GroundingStatus::LowCoverage,
            synthesis_model,
            fallback_used,
            failure_reason: Some("grounding_required"),
        };
    }

    SynthesisDecision {
        answer: Some(answer),
        citations,
        grounding,
        synthesis_model,
        fallback_used,
        failure_reason: None,
    }
}

#[derive(Debug)]
pub(crate) struct BoundedRuntimeOutput {
    pub(crate) hits: Vec<SearchHit>,
    pub(crate) answer: Option<String>,
    pub(crate) citations: Vec<Citation>,
    pub(crate) grounding: GroundingStatus,
    pub(crate) truncated: bool,
}

pub(crate) fn bound_runtime_output(
    policy: &AdmissionPolicy,
    hits: Vec<SearchHit>,
    answer: Option<String>,
    mut citations: Vec<Citation>,
    mut grounding: GroundingStatus,
) -> BoundedRuntimeOutput {
    let had_answer = answer.is_some();
    let (hits, mut answer, truncated) = policy.bound_response(hits, answer);
    let cited_hit_removed = truncated
        && answer.is_some()
        && citations.iter().any(|citation| {
            !hits
                .iter()
                .any(|hit| hit.document.id == citation.document_id)
        });
    if (had_answer && answer.is_none()) || cited_hit_removed {
        answer = None;
        citations.clear();
        grounding = GroundingStatus::NoEvidence;
    }
    BoundedRuntimeOutput {
        hits,
        answer,
        citations,
        grounding,
        truncated,
    }
}

/// Combines a service timeout with a delivery-issued absolute deadline.
pub(crate) fn effective_deadline(
    started_at: Instant,
    timeout: Option<Duration>,
    request_deadline: Option<Instant>,
) -> Option<Instant> {
    // Overflow must fail closed as an immediate deadline rather than silently removing the
    // service-level timeout.
    let service_deadline = timeout.map(|value| started_at.checked_add(value).unwrap_or(started_at));
    match (service_deadline, request_deadline) {
        (Some(service), Some(request)) => Some(service.min(request)),
        (Some(service), None) => Some(service),
        (None, Some(request)) => Some(request),
        (None, None) => None,
    }
}

pub(crate) fn effective_budget(
    service: Budget,
    request: Budget,
    max_candidate_items: usize,
) -> Budget {
    Budget {
        max_iterations: service.max_iterations.min(request.max_iterations),
        max_tasks: service.max_tasks.min(request.max_tasks),
        max_candidates: service
            .max_candidates
            .min(request.max_candidates)
            .min(max_candidate_items),
    }
}

pub(crate) fn execution_stop(context: &ExecutionContext) -> Option<(SearchStatus, StopReason)> {
    if context.is_cancelled() {
        Some((SearchStatus::Cancelled, StopReason::Cancelled))
    } else if context.is_expired() {
        Some((SearchStatus::Partial, StopReason::Timeout))
    } else {
        None
    }
}

pub(crate) fn budget_stop(budget: Budget) -> (SearchStatus, StopReason) {
    (
        SearchStatus::Partial,
        StopReason::BudgetExhausted { budget },
    )
}

pub(crate) fn terminal_trace_event(
    stop_reason: &StopReason,
    iterations: usize,
    has_failure: bool,
) -> Option<TraceEvent> {
    if has_failure {
        return None;
    }
    match stop_reason {
        StopReason::BudgetExhausted { .. } => Some(TraceEvent::MaxIterationsReached { iterations }),
        StopReason::PlanExhausted | StopReason::TargetReached => Some(TraceEvent::Converged {
            iteration: iterations,
        }),
        StopReason::Cancelled
        | StopReason::Timeout
        | StopReason::CleanupPending { .. }
        | StopReason::Failed => None,
    }
}

/// Classifies a component error using the runtime's terminal-state precedence.
pub(crate) fn classify_component_error(
    error: &AginixError,
    context: &ExecutionContext,
    budget: Budget,
) -> (SearchStatus, StopReason, Option<AginixError>) {
    classify_component_errors(std::slice::from_ref(error), context, budget)
}

/// Classifies multiple component errors using the highest-priority terminal state.
pub(crate) fn classify_component_errors(
    errors: &[AginixError],
    context: &ExecutionContext,
    budget: Budget,
) -> (SearchStatus, StopReason, Option<AginixError>) {
    debug_assert!(!errors.is_empty());

    if context.is_cancelled()
        || errors
            .iter()
            .any(|error| matches!(error, AginixError::Cancelled))
    {
        (SearchStatus::Cancelled, StopReason::Cancelled, None)
    } else if context.is_expired()
        || errors
            .iter()
            .any(|error| matches!(error, AginixError::Timeout))
    {
        (SearchStatus::Partial, StopReason::Timeout, None)
    } else if errors
        .iter()
        .any(|error| matches!(error, AginixError::BudgetExceeded))
    {
        (
            SearchStatus::Partial,
            StopReason::BudgetExhausted { budget },
            None,
        )
    } else {
        (
            SearchStatus::Failed,
            StopReason::Failed,
            Some(
                errors
                    .first()
                    .expect("component error list must not be empty")
                    .clone(),
            ),
        )
    }
}

pub(crate) fn merge_hit(
    merged: &mut BTreeMap<String, SearchHit>,
    hit: SearchHit,
    max_candidates: usize,
) {
    if merged.len() >= max_candidates && !merged.contains_key(&hit.document.id) {
        return;
    }
    merged
        .entry(hit.document.id.clone())
        .and_modify(|current| {
            for query in &hit.provenance.matched_queries {
                if !current.provenance.matched_queries.contains(query) {
                    current.provenance.matched_queries.push(query.clone());
                }
            }
            if hit.score > current.score {
                let mut replacement = hit.clone();
                replacement.provenance.matched_queries = current.provenance.matched_queries.clone();
                *current = replacement;
            }
        })
        .or_insert(hit);
}

pub(crate) fn error_category(error: &AginixError) -> &'static str {
    match error {
        AginixError::InvalidRequest(_) => "invalid_request",
        AginixError::Component(_) => "component",
        AginixError::Cancelled => "cancelled",
        AginixError::Timeout => "timeout",
        AginixError::BudgetExceeded => "budget_exceeded",
        AginixError::Unauthorized => "unauthorized",
        AginixError::InvalidToolCall(_) => "invalid_tool_call",
        AginixError::Adapter(_) => "adapter",
        AginixError::AdapterFailure(error) => match error.kind() {
            crate::AdapterErrorKind::InvalidRequest => "adapter_invalid_request",
            crate::AdapterErrorKind::Unauthorized => "adapter_unauthorized",
            crate::AdapterErrorKind::Forbidden => "adapter_forbidden",
            crate::AdapterErrorKind::NotFound => "adapter_not_found",
            crate::AdapterErrorKind::RateLimited => "adapter_rate_limited",
            crate::AdapterErrorKind::Server => "adapter_server",
            crate::AdapterErrorKind::Timeout => "adapter_timeout",
            crate::AdapterErrorKind::Transport => "adapter_transport",
            crate::AdapterErrorKind::Protocol => "adapter_protocol",
            crate::AdapterErrorKind::PayloadTooLarge => "adapter_payload_too_large",
        },
    }
}

pub(crate) fn record_trace(trace_sink: &dyn TraceSink, trace: &mut SearchTrace, event: TraceEvent) {
    trace_sink.record_with_context(&trace.context, event.clone());
    trace.events.push(event);
}

pub(crate) fn record_failure(
    trace_sink: &dyn TraceSink,
    trace: &mut SearchTrace,
    component: &str,
    error: &AginixError,
) {
    record_trace(
        trace_sink,
        trace,
        TraceEvent::Failed {
            component: component.into(),
            reason: error_category(error).into(),
        },
    );
}

pub(crate) fn record_elapsed(
    trace_sink: &dyn TraceSink,
    trace: &mut SearchTrace,
    started_at: Instant,
) {
    record_trace(
        trace_sink,
        trace,
        TraceEvent::Elapsed {
            milliseconds: started_at.elapsed().as_millis(),
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn response(
    hits: Vec<SearchHit>,
    answer: Option<String>,
    iterations: usize,
    trace: SearchTrace,
    status: SearchStatus,
    stop_reason: StopReason,
    error: Option<AginixError>,
    resource_usage: Option<ResourceUsage>,
) -> SearchResponse {
    response_with_grounding(
        hits,
        answer,
        Vec::new(),
        GroundingStatus::NotRequested,
        iterations,
        trace,
        status,
        stop_reason,
        error,
        resource_usage,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn response_with_grounding(
    hits: Vec<SearchHit>,
    answer: Option<String>,
    citations: Vec<Citation>,
    grounding: GroundingStatus,
    iterations: usize,
    trace: SearchTrace,
    status: SearchStatus,
    stop_reason: StopReason,
    error: Option<AginixError>,
    resource_usage: Option<ResourceUsage>,
) -> SearchResponse {
    SearchResponse {
        hits,
        answer,
        citations,
        grounding,
        synthesis_model: None,
        fallback_used: false,
        resource_usage,
        synthesis_usage: None,
        iterations,
        trace,
        status,
        stop_reason,
        error,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;
    use crate::{
        Citation, Document, GroundingStatus, HitProvenance, ResourceBudget, ResourceCharge,
        ResourceLedger, SearchRequest, SearchStatus, SearchTrace, StopReason, SynthesisConfig,
        SynthesisContext, SynthesisOutput, TraceContext, TraceEvent, TraceSink,
        VerifiedPolicyContext, VerifiedPrincipal,
    };

    fn hit(id: &str, query: &str, score: f32) -> SearchHit {
        SearchHit {
            document: Document::new(id, id, query),
            score,
            matched_query: query.into(),
            provenance: HitProvenance {
                backend: "test".into(),
                index_version: None,
                matched_queries: vec![query.into()],
            },
        }
    }

    #[test]
    fn merge_hit_updates_existing_candidate_at_capacity() {
        let mut merged = BTreeMap::new();
        merge_hit(&mut merged, hit("existing", "first", 1.0), 1);
        merge_hit(&mut merged, hit("existing", "second", 2.0), 1);
        merge_hit(&mut merged, hit("new", "third", 3.0), 1);

        assert_eq!(merged.len(), 1);
        let retained = &merged["existing"];
        assert_eq!(retained.score, 2.0);
        assert_eq!(retained.matched_query, "second");
        assert_eq!(retained.provenance.matched_queries, ["first", "second"]);
    }

    #[test]
    fn bounded_output_keeps_only_answers_with_retained_citations() {
        let policy = AdmissionPolicy {
            max_response_bytes: 18,
            ..AdmissionPolicy::default()
        };
        let hits = vec![hit("doc-1", "first", 1.0), hit("doc-2", "second", 0.5)];
        let cited = |document_id: &str| Citation {
            document_id: document_id.into(),
            backend: "test".into(),
            index_version: None,
        };

        let stale = bound_runtime_output(
            &policy,
            hits.clone(),
            Some("ok".into()),
            vec![cited("doc-2")],
            GroundingStatus::Grounded { citation_count: 1 },
        );
        assert_eq!(stale.hits.len(), 1);
        assert!(stale.truncated);
        assert!(stale.answer.is_none());
        assert!(stale.citations.is_empty());
        assert_eq!(stale.grounding, GroundingStatus::NoEvidence);

        let valid = bound_runtime_output(
            &policy,
            hits,
            Some("ok".into()),
            vec![cited("doc-1")],
            GroundingStatus::Grounded { citation_count: 1 },
        );
        assert_eq!(valid.answer.as_deref(), Some("ok"));
        assert_eq!(valid.citations, vec![cited("doc-1")]);
        assert_eq!(
            valid.grounding,
            GroundingStatus::Grounded { citation_count: 1 }
        );
    }

    #[derive(Debug, Default)]
    struct RecordingTraceSink {
        events: Mutex<Vec<(TraceContext, TraceEvent)>>,
    }

    impl TraceSink for RecordingTraceSink {
        fn record(&self, _event: TraceEvent) {}

        fn record_with_context(&self, context: &TraceContext, event: TraceEvent) {
            self.events
                .lock()
                .expect("trace sink lock")
                .push((context.clone(), event));
        }
    }

    #[test]
    fn trace_helpers_keep_sink_and_response_trace_in_sync() {
        let sink = RecordingTraceSink::default();
        let context = TraceContext::new("request-common", "trace-common")
            .expect("valid correlation identifiers");
        let mut trace = SearchTrace::new(context.clone());
        let error = AginixError::Component("sensitive provider detail".into());

        record_failure(&sink, &mut trace, "retriever", &error);

        let expected = TraceEvent::Failed {
            component: "retriever".into(),
            reason: "component".into(),
        };
        assert_eq!(trace.events, vec![expected.clone()]);
        assert_eq!(
            *sink.events.lock().expect("trace sink lock"),
            vec![(context, expected)]
        );
    }

    #[test]
    fn response_helpers_preserve_terminal_and_grounding_fields() {
        let trace = SearchTrace::new(
            TraceContext::new("request-response", "trace-response")
                .expect("valid correlation identifiers"),
        );

        let grounded_response = response_with_grounding(
            Vec::new(),
            Some("bounded answer".into()),
            Vec::new(),
            GroundingStatus::Unverified,
            2,
            trace.clone(),
            SearchStatus::Partial,
            StopReason::Timeout,
            None,
            None,
        );
        assert_eq!(grounded_response.answer.as_deref(), Some("bounded answer"));
        assert_eq!(grounded_response.grounding, GroundingStatus::Unverified);
        assert_eq!(grounded_response.iterations, 2);
        assert_eq!(grounded_response.trace, trace);
        assert_eq!(grounded_response.status, SearchStatus::Partial);
        assert_eq!(grounded_response.stop_reason, StopReason::Timeout);

        let ungrounded = response(
            Vec::new(),
            None,
            0,
            SearchTrace::default(),
            SearchStatus::Cancelled,
            StopReason::Cancelled,
            None,
            None,
        );
        assert!(ungrounded.citations.is_empty());
        assert_eq!(ungrounded.grounding, GroundingStatus::NotRequested);
    }

    #[test]
    fn effective_deadline_uses_earliest_limit_and_fails_closed_on_overflow() {
        let started_at = Instant::now();
        let service_deadline = started_at + Duration::from_secs(10);
        let request_deadline = started_at + Duration::from_secs(5);

        assert_eq!(
            effective_deadline(
                started_at,
                Some(Duration::from_secs(10)),
                Some(request_deadline),
            ),
            Some(request_deadline)
        );
        assert_eq!(
            effective_deadline(started_at, Some(Duration::from_secs(10)), None),
            Some(service_deadline)
        );
        assert_eq!(
            effective_deadline(started_at, Some(Duration::MAX), None),
            Some(started_at)
        );
    }

    #[test]
    fn component_error_classification_preserves_terminal_precedence() {
        let budget = Budget {
            max_iterations: 1,
            max_tasks: 2,
            max_candidates: 3,
        };
        let token = CancellationToken::new();
        token.cancel();
        let cancelled = ExecutionContext::new(token, Some(Instant::now()));
        assert_eq!(
            classify_component_errors(
                &[AginixError::BudgetExceeded, AginixError::Timeout],
                &cancelled,
                budget,
            ),
            (SearchStatus::Cancelled, StopReason::Cancelled, None)
        );

        let active = ExecutionContext::new(CancellationToken::new(), None);
        assert_eq!(
            classify_component_errors(
                &[AginixError::BudgetExceeded, AginixError::Timeout],
                &active,
                budget,
            ),
            (SearchStatus::Partial, StopReason::Timeout, None)
        );
        assert_eq!(
            classify_component_error(&AginixError::BudgetExceeded, &active, budget),
            (
                SearchStatus::Partial,
                StopReason::BudgetExhausted { budget },
                None,
            )
        );
        let failure = AginixError::Component("internal detail".into());
        assert_eq!(
            classify_component_error(&failure, &active, budget),
            (SearchStatus::Failed, StopReason::Failed, Some(failure),)
        );
    }

    #[test]
    fn effective_budget_applies_service_request_and_admission_caps() {
        let service = Budget {
            max_iterations: 8,
            max_tasks: 5,
            max_candidates: 100,
        };
        let request = Budget {
            max_iterations: 3,
            max_tasks: 7,
            max_candidates: 80,
        };

        assert_eq!(
            effective_budget(service, request, 60),
            Budget {
                max_iterations: 3,
                max_tasks: 5,
                max_candidates: 60,
            }
        );
    }

    #[test]
    fn execution_stop_prioritizes_cancellation_before_timeout() {
        let active = ExecutionContext::new(CancellationToken::new(), None);
        assert_eq!(execution_stop(&active), None);

        let expired = ExecutionContext::new(CancellationToken::new(), Some(Instant::now()));
        assert_eq!(
            execution_stop(&expired),
            Some((SearchStatus::Partial, StopReason::Timeout))
        );

        let token = CancellationToken::new();
        token.cancel();
        let cancelled_and_expired = ExecutionContext::new(token, Some(Instant::now()));
        assert_eq!(
            execution_stop(&cancelled_and_expired),
            Some((SearchStatus::Cancelled, StopReason::Cancelled))
        );
    }

    #[test]
    fn stop_helpers_preserve_budget_and_trace_semantics() {
        let budget = Budget {
            max_iterations: 1,
            max_tasks: 2,
            max_candidates: 3,
        };
        assert_eq!(
            budget_stop(budget),
            (
                SearchStatus::Partial,
                StopReason::BudgetExhausted { budget },
            )
        );
        assert_eq!(
            terminal_trace_event(&StopReason::BudgetExhausted { budget }, 4, false),
            Some(TraceEvent::MaxIterationsReached { iterations: 4 })
        );
        assert_eq!(
            terminal_trace_event(&StopReason::TargetReached, 2, false),
            Some(TraceEvent::Converged { iteration: 2 })
        );
        assert_eq!(
            terminal_trace_event(&StopReason::PlanExhausted, 3, true),
            None
        );
        assert_eq!(
            terminal_trace_event(&StopReason::CleanupPending { pending: 1 }, 3, false),
            None
        );
    }

    #[test]
    fn request_preflight_preserves_local_and_production_boundaries() {
        assert_eq!(
            validate_request_preflight(&SearchRequest::new("rust"), false),
            Ok(())
        );
        assert_eq!(
            validate_request_preflight(&SearchRequest::new("  "), false),
            Err(AginixError::InvalidRequest(
                "query must not be empty".into()
            ))
        );
        assert_eq!(
            validate_request_preflight(&SearchRequest::new("rust"), true),
            Err(AginixError::Unauthorized)
        );

        let capability = VerifiedPolicyContext::from_principal(VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "test-issuer",
            "policy-v1",
        ));
        let verified = SearchRequest::new("rust").with_verified_context(capability);
        assert_eq!(
            validate_request_preflight(&verified, true),
            Err(AginixError::InvalidRequest(
                "delivery requires non-local correlation identifiers".into()
            ))
        );

        let issued = verified.with_trace_context(
            TraceContext::new("request-preflight", "trace-preflight")
                .expect("valid correlation identifiers"),
        );
        assert_eq!(
            validate_request_preflight(&issued, true),
            Err(AginixError::InvalidRequest(
                "production requests require an absolute deadline".into()
            ))
        );

        let complete = issued.with_deadline(Instant::now() + Duration::from_secs(1));
        assert_eq!(validate_request_preflight(&complete, true), Ok(()));
    }

    #[test]
    fn synthesis_settlement_rejects_insufficient_grounding() {
        let citation = Citation {
            document_id: "doc-1".into(),
            backend: "search".into(),
            index_version: None,
        };
        let output = SynthesisOutput::grounded("answer", vec![citation.clone()], None);
        let decision = finalize_synthesis_output(
            output,
            SynthesisConfig {
                enabled: true,
                max_context_chars: 1_024,
                require_grounding: true,
                min_citations: 2,
            },
            None,
            None,
        );

        assert_eq!(decision.answer, None);
        assert_eq!(decision.citations, vec![citation]);
        assert_eq!(decision.grounding, GroundingStatus::LowCoverage);
        assert_eq!(decision.failure_reason, Some("grounding_required"));
    }

    #[test]
    fn rejected_grounding_still_accounts_for_provider_usage() {
        let reservation = ResourceCharge::new(1, 2, 0);
        let actual = ResourceCharge::new(2, 3, 4);
        let mut ledger = ResourceLedger::new(ResourceBudget::new(10, 10, 10, 1));
        ledger.try_charge(reservation).unwrap();
        let config = SynthesisConfig {
            enabled: true,
            require_grounding: true,
            ..SynthesisConfig::default()
        };

        let decision = finalize_synthesis_output(
            SynthesisOutput::with_usage("unverified answer", actual),
            config,
            Some(&mut ledger),
            Some(reservation),
        );

        assert!(decision.answer.is_none());
        assert_eq!(decision.grounding, GroundingStatus::LowCoverage);
        assert_eq!(decision.failure_reason, Some("grounding_required"));
        assert_eq!(ledger.usage().cost_units, actual.cost_units);
        assert_eq!(ledger.usage().input_tokens, actual.input_tokens);
        assert_eq!(ledger.usage().output_tokens, actual.output_tokens);

        let mut estimated = ResourceLedger::new(ResourceBudget::new(10, 10, 10, 1));
        estimated.try_charge(reservation).unwrap();
        let decision = finalize_synthesis_output(
            SynthesisOutput::without_usage("unverified answer"),
            config,
            Some(&mut estimated),
            Some(reservation),
        );
        assert_eq!(decision.failure_reason, Some("grounding_required"));
        assert_eq!(
            estimated.usage().output_tokens,
            estimate_tokens("unverified answer")
        );
    }

    #[test]
    fn synthesis_settlement_replaces_reservation_and_rejects_excess_output() {
        let reservation = ResourceCharge::new(1, 2, 0);
        let actual = ResourceCharge::new(2, 3, 4);
        let mut ledger = ResourceLedger::new(ResourceBudget::new(10, 10, 10, 1));
        ledger
            .try_charge(reservation)
            .expect("reservation fits the test budget");
        let accepted = finalize_synthesis_output(
            SynthesisOutput::with_usage("answer", actual),
            SynthesisConfig::default(),
            Some(&mut ledger),
            Some(reservation),
        );
        assert_eq!(accepted.answer.as_deref(), Some("answer"));
        assert_eq!(accepted.failure_reason, None);
        assert_eq!(ledger.usage().cost_units, actual.cost_units);
        assert_eq!(ledger.usage().input_tokens, actual.input_tokens);
        assert_eq!(ledger.usage().output_tokens, actual.output_tokens);

        let mut bounded = ResourceLedger::new(ResourceBudget::new(10, 10, 0, 1));
        bounded
            .try_charge(reservation)
            .expect("reservation fits the test budget");
        let rejected = finalize_synthesis_output(
            SynthesisOutput::without_usage("answer"),
            SynthesisConfig::default(),
            Some(&mut bounded),
            Some(reservation),
        );
        assert_eq!(rejected.answer, None);
        assert_eq!(rejected.grounding, GroundingStatus::Unverified);
        assert_eq!(rejected.failure_reason, Some("budget_exceeded"));
        assert_eq!(bounded.usage().output_tokens, estimate_tokens("answer"));
        assert_eq!(bounded.try_acquire(), Err(AginixError::BudgetExceeded));
    }

    #[test]
    fn synthesis_input_reservation_handles_unmetered_and_rejected_paths() {
        let context = SynthesisContext {
            query: "question".into(),
            content: "bounded context".into(),
            citations: Vec::new(),
            tenant_id: None,
        };
        assert_eq!(reserve_synthesis_input(&context, None), Ok(None));

        let mut ledger = ResourceLedger::new(ResourceBudget::new(10, 10, 10, 1));
        let reservation = reserve_synthesis_input(&context, Some(&mut ledger))
            .expect("reservation should fit")
            .expect("metered ledger returns a charge");
        assert_eq!(reservation.cost_units, 1);
        assert!(reservation.input_tokens > 0);
        assert_eq!(ledger.usage().active_concurrency, 1);
        ledger.release().expect("reservation slot is active");

        let mut concurrency_blocked = ResourceLedger::new(ResourceBudget::new(10, 10, 10, 0));
        assert_eq!(
            reserve_synthesis_input(&context, Some(&mut concurrency_blocked)),
            Err(SynthesisReservationRejected)
        );
        assert_eq!(concurrency_blocked.usage().active_concurrency, 0);

        let mut input_blocked = ResourceLedger::new(ResourceBudget::new(10, 0, 10, 1));
        assert_eq!(
            reserve_synthesis_input(&context, Some(&mut input_blocked)),
            Err(SynthesisReservationRejected)
        );
        assert_eq!(input_blocked.usage().active_concurrency, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_token_cancelled_never_misses_concurrent_cancel() {
        for _ in 0..200 {
            let token = CancellationToken::new();
            let canceller = token.clone();
            let cancel_task = tokio::spawn(async move {
                tokio::task::yield_now().await;
                canceller.cancel();
            });
            tokio::time::timeout(std::time::Duration::from_secs(1), token.cancelled())
                .await
                .expect("concurrent cancel must wake waiter without missing Notify");
            cancel_task.await.unwrap();
        }
    }
}
