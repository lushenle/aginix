#![allow(missing_docs)]

use aginix::{PolicyContext, ToolCall, ToolDescriptor, ToolRegistry, TraceEvent};

#[test]
fn public_tool_api_rejects_unauthorized_calls() {
    let registry = ToolRegistry::new().register(ToolDescriptor::read_only(
        "read_document",
        1,
        vec!["search:read"],
    ));

    assert!(registry
        .authorize(
            &PolicyContext::anonymous(),
            &ToolCall::new("read_document", r#"{"id":"doc-1"}"#),
        )
        .is_err());
}

#[test]
fn authorized_audit_and_trace_do_not_contain_raw_arguments() {
    let registry = ToolRegistry::new().register(ToolDescriptor::read_only(
        "read_document",
        1,
        vec!["search:read"],
    ));
    let authorized = registry
        .authorize(
            &PolicyContext::for_local_permissions(vec!["search:read"]),
            &ToolCall::new("read_document", r#"{"id":"secret-doc"}"#),
        )
        .unwrap();
    let audit = authorized.audit_event();
    let trace = TraceEvent::ToolAuthorized {
        tool_name: audit.tool_name.clone(),
    };

    assert!(!format!("{audit:?}").contains("secret-doc"));
    assert!(!format!("{trace:?}").contains("secret-doc"));
}
