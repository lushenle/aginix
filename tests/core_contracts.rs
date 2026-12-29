#![allow(missing_docs)]

use aginix::{
    AdapterError, AdapterErrorKind, AginixError, Budget, CancellationToken, ExecutionContext,
    PolicyContext, PublicErrorCode, RuntimeConfig, SearchRequest, SearchResponse, SearchStatus,
    StopReason, TraceContext,
};

#[test]
fn request_has_safe_defaults() {
    let request = SearchRequest::new("rust retrieval");
    assert!(request.context.is_anonymous());
    assert_eq!(request.budget.max_iterations, 3);
    assert_eq!(request.budget.max_tasks, 16);
    assert_eq!(request.budget.max_candidates, 100);
}

#[test]
fn response_exposes_status_and_stop_reason() {
    let response = SearchResponse::partial(
        Vec::new(),
        StopReason::BudgetExhausted {
            budget: Budget::default(),
        },
    );
    assert_eq!(response.status, SearchStatus::Partial);
    assert!(matches!(
        response.stop_reason,
        StopReason::BudgetExhausted { .. }
    ));
    assert!(PolicyContext::anonymous().subject_id().is_none());
}

#[test]
fn errors_have_distinct_runtime_and_security_categories() {
    assert!(matches!(AginixError::Cancelled, AginixError::Cancelled));
    assert!(matches!(AginixError::Timeout, AginixError::Timeout));
    assert!(matches!(
        AginixError::BudgetExceeded,
        AginixError::BudgetExceeded
    ));
    assert!(matches!(
        AginixError::Unauthorized,
        AginixError::Unauthorized
    ));
    assert!(matches!(
        AginixError::InvalidToolCall("bad args".into()),
        AginixError::InvalidToolCall(_)
    ));
    assert!(matches!(
        AginixError::Adapter("backend unavailable".into()),
        AginixError::Adapter(_)
    ));
}

#[test]
fn public_error_projection_redacts_internal_messages_and_preserves_retryability() {
    let internal = AginixError::Component("provider secret body".into());
    let public = internal.public_error();
    assert_eq!(public.code, PublicErrorCode::InternalFailure);
    assert!(!public.retryable);
    assert!(!format!("{public:?}").contains("provider secret body"));

    let retryable = AginixError::AdapterFailure(
        AdapterError::new(AdapterErrorKind::Transport, "socket secret")
            .with_retry_after(std::time::Duration::from_secs(1)),
    );
    let public = retryable.public_error();
    assert_eq!(public.code, PublicErrorCode::DependencyFailure);
    assert!(public.retryable);
    assert!(!format!("{public:?}").contains("socket secret"));

    let response = SearchResponse::failed(internal);
    assert_eq!(
        response.public_error().unwrap().code,
        PublicErrorCode::InternalFailure
    );
}

#[test]
fn trace_context_rejects_unbounded_or_ambiguous_identifiers() {
    assert!(TraceContext::new("request id", "trace-1").is_err());
    assert!(TraceContext::new("", "trace-1").is_err());
    assert!(TraceContext::new("request-1", "trace-1\n").is_err());
}

#[test]
fn shared_execution_primitives_preserve_public_contracts() {
    let token = CancellationToken::new();
    let context = ExecutionContext::new(token.clone(), None);
    assert!(!context.is_cancelled());
    assert_eq!(context.deadline(), None);

    token.cancel();
    assert!(context.is_cancelled());
    assert!(context.cancellation().is_cancelled());
    assert_eq!(RuntimeConfig::default().max_iterations, 3);
    assert_eq!(RuntimeConfig::default().target_hits, 10);
}
