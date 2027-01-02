use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use rand::RngCore;

use crate::observability::{redact_tool_identifier, AuditDecision};
use crate::{
    AginixError, AuditDurability, AuditEvent, AuditEventKind, AuditFailurePolicy, AuditOutcome,
    AuditSink, Budget, NoopAuditSink, NoopTraceSink, OperationalMetrics, PolicyContext, Result,
    ToolOutcome, TraceContext, TraceEvent, TraceSink, VerifiedPolicyContext,
};

static USED_CONFIRMATIONS: OnceLock<Mutex<BTreeMap<String, u64>>> = OnceLock::new();

struct ToolAuditRequest<'a> {
    kind: AuditEventKind,
    outcome: AuditOutcome,
    tool_name: &'a str,
    reason: &'a str,
    related_event_id: Option<&'a str>,
    require_audit: bool,
}

/// Side-effect classification for a registered tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolRisk {
    /// The tool must not mutate external state.
    ReadOnly,
    /// The tool may mutate state but downstream retries are idempotent.
    IdempotentWrite,
    /// The tool may mutate state and downstream execution is not inherently idempotent.
    NonIdempotentWrite,
}

impl ToolRisk {
    fn requires_confirmation(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    fn requires_idempotency_key(self) -> bool {
        matches!(self, Self::IdempotentWrite)
    }
}

/// Bounds applied while validating one JSON object of tool arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolArgumentPolicy {
    /// Maximum UTF-8 byte length of the complete argument payload.
    pub max_bytes: usize,
    /// Maximum nested object/array depth.
    pub max_depth: usize,
    /// Maximum number of object fields and array values.
    pub max_fields: usize,
    /// Maximum encoded byte length of one JSON string.
    pub max_string_bytes: usize,
}

impl Default for ToolArgumentPolicy {
    fn default() -> Self {
        Self {
            max_bytes: 16 * 1024,
            max_depth: 8,
            max_fields: 64,
            max_string_bytes: 4 * 1024,
        }
    }
}

/// Opaque confirmation record issued by a trusted delivery/policy boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolConfirmation {
    subject_id: String,
    tenant_id: String,
    tool_name: String,
    arguments_digest: String,
    expires_at_ms: u64,
    audit_event_id: String,
}

impl ToolConfirmation {
    /// Creates a confirmation inside the trusted crate boundary.
    #[cfg(test)]
    pub(crate) fn new_for_test(
        subject_id: impl Into<String>,
        tenant_id: impl Into<String>,
        tool_name: impl Into<String>,
        arguments_digest: impl Into<String>,
        expires_at_ms: u64,
        audit_event_id: impl Into<String>,
    ) -> Self {
        Self {
            subject_id: subject_id.into(),
            tenant_id: tenant_id.into(),
            tool_name: tool_name.into(),
            arguments_digest: arguments_digest.into(),
            expires_at_ms,
            audit_event_id: audit_event_id.into(),
        }
    }

    /// Returns the confirmation subject.
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Returns the confirmation tenant.
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Returns the bound tool name.
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Returns the opaque argument digest supplied by the trusted issuer.
    pub fn arguments_digest(&self) -> &str {
        &self.arguments_digest
    }

    /// Returns the expiry time as Unix milliseconds.
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Returns the audit event identifier bound to this confirmation.
    pub fn audit_event_id(&self) -> &str {
        &self.audit_event_id
    }

    fn is_expired(&self) -> bool {
        unix_time_ms() >= self.expires_at_ms
    }
}

/// Trusted verifier for delivery-issued tool confirmations.
/// Multi-process issuers must durably reject reused confirmation IDs; the registry's replay
/// tracking only covers the current process.
pub trait ToolConfirmationVerifier: Send + Sync {
    /// Verifies subject, tenant, tool, normalized arguments, expiry and audit binding.
    fn verify(
        &self,
        confirmation: &ToolConfirmation,
        context: &VerifiedPolicyContext,
        call: &ToolCall,
    ) -> bool;
}

/// Metadata and policy requirements for a registered tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDescriptor {
    name: String,
    cost: usize,
    permissions: Vec<String>,
    risk: ToolRisk,
    argument_policy: ToolArgumentPolicy,
}

impl ToolDescriptor {
    /// Creates a read-only tool descriptor.
    pub fn read_only<I, S>(name: impl Into<String>, cost: usize, permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            name: name.into(),
            cost,
            permissions: permissions.into_iter().map(Into::into).collect(),
            risk: ToolRisk::ReadOnly,
            argument_policy: ToolArgumentPolicy::default(),
        }
    }

    /// Creates an idempotent write tool that requires confirmation and an idempotency key.
    pub fn idempotent_write<I, S>(name: impl Into<String>, cost: usize, permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            name: name.into(),
            cost,
            permissions: permissions.into_iter().map(Into::into).collect(),
            risk: ToolRisk::IdempotentWrite,
            argument_policy: ToolArgumentPolicy::default(),
        }
    }

    /// Creates a non-idempotent write tool that requires explicit confirmation.
    pub fn non_idempotent_write<I, S>(name: impl Into<String>, cost: usize, permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            name: name.into(),
            cost,
            permissions: permissions.into_iter().map(Into::into).collect(),
            risk: ToolRisk::NonIdempotentWrite,
            argument_policy: ToolArgumentPolicy::default(),
        }
    }

    /// Sets bounded argument validation limits for the tool.
    pub fn with_argument_policy(mut self, policy: ToolArgumentPolicy) -> Self {
        self.argument_policy = policy;
        self
    }

    /// Returns the side-effect classification.
    pub fn risk(&self) -> ToolRisk {
        self.risk
    }
}

/// Untrusted tool call data before policy authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    name: String,
    arguments: String,
    idempotency_key: Option<String>,
}

impl ToolCall {
    /// Creates a tool call from a name and JSON object payload.
    pub fn new(name: impl Into<String>, arguments: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            arguments: arguments.into(),
            idempotency_key: None,
        }
    }

    /// Adds a caller-provided key that downstream idempotent writes must propagate.
    pub fn with_idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    /// Returns the downstream idempotency key, if supplied.
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }
}

/// A tool call that has passed registration and policy checks.
///
/// Authorization is a one-use capability and cannot be cloned for replay.
///
/// ```compile_fail
/// use aginix::{PolicyContext, ToolCall, ToolDescriptor, ToolRegistry};
/// let registry = ToolRegistry::new().register(ToolDescriptor::read_only("read", 1, Vec::<String>::new()));
/// let call = registry.authorize(&PolicyContext::anonymous(), &ToolCall::new("read", "{}")).unwrap();
/// let replay = call.clone();
/// ```
#[derive(PartialEq, Eq)]
pub struct AuthorizedToolCall {
    name: String,
    arguments: String,
    idempotency_key: Option<String>,
    audit_event: ToolAuditEvent,
    registry_id: [u8; 16],
    registry_generation: u64,
    confirmation_expires_at_ms: Option<u64>,
    mutation_event: Option<AuditEvent>,
}

impl fmt::Debug for AuthorizedToolCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizedToolCall")
            .field("name", &self.name)
            .field("arguments", &"<redacted>")
            .field("idempotency_key", &"<redacted>")
            .field("audit_event", &self.audit_event)
            .finish_non_exhaustive()
    }
}

impl AuthorizedToolCall {
    fn is_expired_at(&self, now_ms: u64) -> bool {
        self.confirmation_expires_at_ms
            .is_some_and(|expiry| now_ms >= expiry)
    }

    /// Returns a redacted audit event for this authorization decision.
    pub fn audit_event(&self) -> ToolAuditEvent {
        self.audit_event.clone()
    }

    /// Returns the registered tool name for executor dispatch.
    pub fn tool_name(&self) -> &str {
        &self.name
    }

    /// Returns the validated argument payload for the executor.
    pub fn arguments(&self) -> &str {
        &self.arguments
    }

    /// Returns the idempotency key to propagate to an idempotent downstream write.
    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }
}

/// Redacted record of a tool authorization decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolAuditEvent {
    /// Audit record identifier for this authorization decision.
    pub audit_event_id: String,
    /// Registered tool name.
    pub tool_name: String,
    /// Whether authorization succeeded.
    pub authorized: bool,
    /// Audit event bound to a write confirmation, when present.
    pub confirmation_audit_event_id: Option<String>,
}

/// Registry that applies policy before a tool can execute.
pub struct ToolRegistry {
    registry_id: [u8; 16],
    generation: u64,
    descriptors: BTreeMap<String, ToolDescriptor>,
    executors: BTreeMap<String, Arc<dyn ToolExecutor>>,
    trace_sink: Arc<dyn TraceSink>,
    audit_sink: Arc<dyn AuditSink>,
    audit_failure_policy: AuditFailurePolicy,
    trace_context: TraceContext,
    metrics: Option<Arc<OperationalMetrics>>,
}

impl fmt::Debug for ToolRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ToolRegistry")
            .field("descriptors", &self.descriptors)
            .field("executor_count", &self.executors.len())
            .field("audit_failure_policy", &self.audit_failure_policy)
            .field("trace_context", &self.trace_context)
            .field("metrics_configured", &self.metrics.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        let mut registry_id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut registry_id);
        Self {
            registry_id,
            generation: 0,
            descriptors: BTreeMap::new(),
            executors: BTreeMap::new(),
            trace_sink: Arc::new(NoopTraceSink),
            audit_sink: Arc::new(NoopAuditSink),
            audit_failure_policy: AuditFailurePolicy::FailClosed,
            trace_context: TraceContext::default(),
            metrics: None,
        }
    }

    /// Sets the sink used for redacted authorization events.
    pub fn with_trace_sink(mut self, trace_sink: Arc<dyn TraceSink>) -> Self {
        self.trace_sink = trace_sink;
        self
    }

    /// Sets the sink used for authorization and denial audit records.
    pub fn with_audit_sink(mut self, audit_sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = audit_sink;
        self
    }

    /// Sets the behavior when a required audit record cannot be accepted.
    pub fn with_audit_failure_policy(mut self, policy: AuditFailurePolicy) -> Self {
        self.audit_failure_policy = policy;
        self
    }

    /// Sets request and trace identifiers used by tool telemetry and audit records.
    pub fn with_trace_context(mut self, trace_context: TraceContext) -> Self {
        self.trace_context = trace_context;
        self
    }

    /// Sets the shared process metrics collector used for tool and audit outcomes.
    pub fn with_operational_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Registers a descriptor and returns the registry for chaining.
    pub fn register(mut self, descriptor: ToolDescriptor) -> Self {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("registry generation exhausted");
        self.descriptors.insert(descriptor.name.clone(), descriptor);
        self
    }

    /// Registers a tool and binds its executor to the registry capability.
    pub fn register_with_executor<E>(mut self, descriptor: ToolDescriptor, executor: E) -> Self
    where
        E: ToolExecutor + 'static,
    {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("registry generation exhausted");
        self.executors
            .insert(descriptor.name.clone(), Arc::new(executor));
        self.descriptors.insert(descriptor.name.clone(), descriptor);
        self
    }

    /// Authorizes a call against the default request budget.
    pub fn authorize(
        &self,
        context: &PolicyContext,
        call: &ToolCall,
    ) -> Result<AuthorizedToolCall> {
        self.authorize_with_budget(context, call, &Budget::default())
    }

    /// Authorizes a call against an explicit request budget.
    pub fn authorize_with_budget(
        &self,
        context: &PolicyContext,
        call: &ToolCall,
        budget: &Budget,
    ) -> Result<AuthorizedToolCall> {
        self.authorize_policy_context(context, call, budget, None)
    }

    /// Authorizes a call using a delivery-issued verified identity and tenant scope.
    pub fn authorize_verified(
        &self,
        context: &VerifiedPolicyContext,
        call: &ToolCall,
    ) -> Result<AuthorizedToolCall> {
        self.authorize_verified_with_budget(context, call, &Budget::default())
    }

    /// Authorizes a call using a verified identity and explicit request budget.
    pub fn authorize_verified_with_budget(
        &self,
        context: &VerifiedPolicyContext,
        call: &ToolCall,
        budget: &Budget,
    ) -> Result<AuthorizedToolCall> {
        let policy_context = context.clone().into_policy_context();
        self.authorize_policy_context(&policy_context, call, budget, None)
    }

    /// Authorizes a verified write call with an externally verified confirmation.
    pub fn authorize_verified_with_confirmation(
        &self,
        context: &VerifiedPolicyContext,
        call: &ToolCall,
        budget: &Budget,
        confirmation: &ToolConfirmation,
        verifier: &dyn ToolConfirmationVerifier,
    ) -> Result<AuthorizedToolCall> {
        let policy_context = context.clone().into_policy_context();
        self.authorize_policy_context(
            &policy_context,
            call,
            budget,
            Some((confirmation, context, verifier)),
        )
    }

    /// Executes an authorized call using the executor bound to this registry.
    pub fn execute(&self, mut call: AuthorizedToolCall) -> Result<ToolResult> {
        if call.registry_id != self.registry_id
            || call.registry_generation != self.generation
            || call.is_expired_at(unix_time_ms())
        {
            return Err(AginixError::Unauthorized);
        }
        let Some(executor) = self.executors.get(&call.name) else {
            return Err(AginixError::InvalidToolCall(
                "tool executor is not bound".into(),
            ));
        };
        if self
            .descriptors
            .get(&call.name)
            .is_some_and(|descriptor| descriptor.risk.requires_confirmation())
        {
            let event = call
                .mutation_event
                .take()
                .ok_or(AginixError::Unauthorized)?;
            if self.audit_sink.durability() != AuditDurability::Durable
                || self.audit_sink.record(event).is_err()
            {
                if let Some(metrics) = &self.metrics {
                    metrics.observe_audit_failure();
                }
                return Err(AginixError::Component("audit sink unavailable".into()));
            }
        }
        executor.execute(call)
    }

    fn authorize_policy_context(
        &self,
        context: &PolicyContext,
        call: &ToolCall,
        budget: &Budget,
        confirmation: Option<(
            &ToolConfirmation,
            &VerifiedPolicyContext,
            &dyn ToolConfirmationVerifier,
        )>,
    ) -> Result<AuthorizedToolCall> {
        let descriptor = match self.descriptors.get(&call.name) {
            Some(descriptor) => descriptor,
            None => {
                return self.reject(
                    context,
                    call,
                    &safe_tool_name(&call.name),
                    "not_registered",
                    AginixError::InvalidToolCall("tool is not registered".into()),
                );
            }
        };
        if descriptor
            .permissions
            .iter()
            .any(|permission| !context.has_permission(permission))
        {
            return self.reject(
                context,
                call,
                &safe_tool_name(&descriptor.name),
                "unauthorized",
                AginixError::Unauthorized,
            );
        }
        if descriptor.cost > budget.max_tasks {
            return self.reject(
                context,
                call,
                &safe_tool_name(&descriptor.name),
                "budget_exceeded",
                AginixError::BudgetExceeded,
            );
        }
        if let Err(reason) = validate_json_object(&call.arguments, descriptor.argument_policy) {
            return self.reject(
                context,
                call,
                &safe_tool_name(&descriptor.name),
                "invalid_arguments",
                AginixError::InvalidToolCall(reason.into()),
            );
        }
        if descriptor.risk.requires_idempotency_key() && call.idempotency_key.is_none() {
            return self.reject(
                context,
                call,
                &safe_tool_name(&descriptor.name),
                "idempotency_key_required",
                AginixError::InvalidToolCall("idempotency key is required".into()),
            );
        }
        let (confirmation_audit_event_id, confirmation_expires_at_ms) =
            if descriptor.risk.requires_confirmation() {
                let Some((confirmation, verified_context, verifier)) = confirmation else {
                    return self.reject(
                        context,
                        call,
                        &safe_tool_name(&descriptor.name),
                        "confirmation_required",
                        AginixError::Unauthorized,
                    );
                };
                if confirmation.is_expired()
                    || confirmation.subject_id() != verified_context.subject_id()
                    || confirmation.tenant_id() != verified_context.tenant_id()
                    || confirmation.tool_name() != descriptor.name
                    || !verifier.verify(confirmation, verified_context, call)
                {
                    return self.reject(
                        context,
                        call,
                        &safe_tool_name(&descriptor.name),
                        "invalid_confirmation",
                        AginixError::Unauthorized,
                    );
                }
                if self.audit_sink.durability() != AuditDurability::Durable {
                    if let Some(metrics) = &self.metrics {
                        metrics.observe_audit_failure();
                    }
                    return Err(AginixError::Component(
                        "durable audit sink is required".into(),
                    ));
                }
                consume_confirmation(confirmation)?;
                (
                    Some(confirmation.audit_event_id().to_owned()),
                    Some(confirmation.expires_at_ms()),
                )
            } else {
                (None, None)
            };

        let audit_event_id = match self.record_audit(
            context,
            ToolAuditRequest {
                kind: AuditEventKind::Authorization,
                outcome: AuditOutcome::Allowed,
                tool_name: &descriptor.name,
                reason: "allowed",
                related_event_id: confirmation_audit_event_id.as_deref(),
                require_audit: descriptor.risk.requires_confirmation(),
            },
        ) {
            Ok(event_id) => event_id,
            Err(error) => {
                self.observe_tool(ToolOutcome::Denied);
                return Err(error);
            }
        };
        let trace_context = self.trace_context_for_policy(context);
        self.trace_sink.record_with_context(
            &trace_context,
            TraceEvent::ToolAuthorized {
                tool_name: safe_tool_name(&descriptor.name),
            },
        );
        self.observe_tool(ToolOutcome::Allowed);
        let mutation_event = descriptor.risk.requires_confirmation().then(|| {
            AuditEvent::tool_decision(
                &trace_context,
                AuditDecision {
                    kind: AuditEventKind::Mutation,
                    outcome: AuditOutcome::Allowed,
                    subject_id: context.subject_id(),
                    tenant_id: context.tenant_id(),
                    policy_version: context.policy_version(),
                    operation: &safe_tool_name(&descriptor.name),
                    reason: "execution_requested",
                    related_event_id: Some(&audit_event_id),
                },
            )
        });
        Ok(AuthorizedToolCall {
            name: descriptor.name.clone(),
            arguments: call.arguments.clone(),
            idempotency_key: call.idempotency_key.clone(),
            audit_event: ToolAuditEvent {
                audit_event_id,
                tool_name: safe_tool_name(&descriptor.name),
                authorized: true,
                confirmation_audit_event_id,
            },
            registry_id: self.registry_id,
            registry_generation: self.generation,
            confirmation_expires_at_ms,
            mutation_event,
        })
    }

    fn reject(
        &self,
        context: &PolicyContext,
        call: &ToolCall,
        tool_name: &str,
        reason: &str,
        error: AginixError,
    ) -> Result<AuthorizedToolCall> {
        self.observe_tool(ToolOutcome::Denied);
        let trace_context = self.trace_context_for_policy(context);
        self.trace_sink.record_with_context(
            &trace_context,
            TraceEvent::ToolRejected {
                tool_name: tool_name.to_owned(),
                reason: reason.to_owned(),
            },
        );
        self.record_audit(
            context,
            ToolAuditRequest {
                kind: AuditEventKind::Denial,
                outcome: AuditOutcome::Denied,
                tool_name,
                reason,
                related_event_id: None,
                require_audit: false,
            },
        )?;
        let _ = call;
        Err(error)
    }

    fn trace_context_for_policy(&self, context: &PolicyContext) -> TraceContext {
        let mut trace_context = self.trace_context.clone();
        if let Some(tenant_id) = context.tenant_id() {
            trace_context = trace_context.with_tenant_id(tenant_id);
        }
        if let Some(policy_version) = context.policy_version() {
            if let Ok(updated) = trace_context.clone().with_policy_version(policy_version) {
                trace_context = updated;
            }
        }
        trace_context
    }

    fn record_audit(
        &self,
        context: &PolicyContext,
        request: ToolAuditRequest<'_>,
    ) -> Result<String> {
        let trace_context = self.trace_context_for_policy(context);
        let event = AuditEvent::tool_decision(
            &trace_context,
            AuditDecision {
                kind: request.kind,
                outcome: request.outcome,
                subject_id: context.subject_id(),
                tenant_id: context.tenant_id(),
                policy_version: context.policy_version(),
                operation: &safe_tool_name(request.tool_name),
                reason: request.reason,
                related_event_id: request.related_event_id,
            },
        );
        let event_id = event.event_id().to_owned();
        if self.audit_sink.record(event).is_err() {
            if let Some(metrics) = &self.metrics {
                metrics.observe_audit_failure();
            }
            if request.require_audit
                || matches!(self.audit_failure_policy, AuditFailurePolicy::FailClosed)
            {
                return Err(AginixError::Component("audit sink unavailable".into()));
            }
        }
        Ok(event_id)
    }

    fn observe_tool(&self, outcome: ToolOutcome) {
        if let Some(metrics) = &self.metrics {
            metrics.observe_tool(outcome);
        }
    }
}

/// External execution boundary for already-authorized calls.
pub trait ToolExecutor: Send + Sync {
    /// Executes one authorized call.
    fn execute(&self, call: AuthorizedToolCall) -> Result<ToolResult>;
}

/// Opaque result returned from a tool executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    /// Tool-produced value owned by the caller.
    pub value: String,
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |duration| {
            duration.as_millis().min(u128::from(u64::MAX)) as u64
        })
}

fn consume_confirmation(confirmation: &ToolConfirmation) -> Result<()> {
    let id = confirmation.audit_event_id();
    let now = unix_time_ms();
    if confirmation.expires_at_ms() <= now
        || id.is_empty()
        || id.len() > 256
        || id.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
    {
        return Err(AginixError::Unauthorized);
    }
    let mut used = USED_CONFIRMATIONS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .map_err(|_| AginixError::Unauthorized)?;
    used.retain(|_, expires_at| *expires_at > now);
    if used.contains_key(id) {
        return Err(AginixError::Unauthorized);
    }
    used.insert(id.to_owned(), confirmation.expires_at_ms());
    Ok(())
}

fn safe_tool_name(name: &str) -> String {
    if !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
    {
        name.to_owned()
    } else {
        redact_tool_identifier(name)
    }
}

fn validate_json_object(
    arguments: &str,
    policy: ToolArgumentPolicy,
) -> std::result::Result<(), &'static str> {
    if policy.max_bytes == 0
        || policy.max_depth == 0
        || policy.max_fields == 0
        || policy.max_string_bytes == 0
    {
        return Err("argument policy is invalid");
    }
    if arguments.len() > policy.max_bytes {
        return Err("arguments exceed the byte limit");
    }
    let mut parser = JsonValidator {
        input: arguments.as_bytes(),
        position: 0,
        policy,
        fields: 0,
    };
    parser.parse_object(0)?;
    parser.skip_whitespace();
    if parser.position != parser.input.len() {
        return Err("arguments contain trailing data");
    }
    Ok(())
}

struct JsonValidator<'a> {
    input: &'a [u8],
    position: usize,
    policy: ToolArgumentPolicy,
    fields: usize,
}

impl<'a> JsonValidator<'a> {
    fn parse_object(&mut self, depth: usize) -> std::result::Result<(), &'static str> {
        self.ensure_depth(depth)?;
        self.expect(b'{')?;
        self.skip_whitespace();
        if self.consume(b'}') {
            return Ok(());
        }
        loop {
            self.skip_whitespace();
            self.parse_string()?;
            self.fields = self.fields.saturating_add(1);
            if self.fields > self.policy.max_fields {
                return Err("arguments contain too many fields");
            }
            self.skip_whitespace();
            self.expect(b':')?;
            self.parse_value(depth + 1)?;
            self.skip_whitespace();
            if self.consume(b'}') {
                return Ok(());
            }
            self.expect(b',')?;
        }
    }

    fn parse_array(&mut self, depth: usize) -> std::result::Result<(), &'static str> {
        self.ensure_depth(depth)?;
        self.expect(b'[')?;
        self.skip_whitespace();
        if self.consume(b']') {
            return Ok(());
        }
        loop {
            self.fields = self.fields.saturating_add(1);
            if self.fields > self.policy.max_fields {
                return Err("arguments contain too many fields");
            }
            self.parse_value(depth + 1)?;
            self.skip_whitespace();
            if self.consume(b']') {
                return Ok(());
            }
            self.expect(b',')?;
        }
    }

    fn parse_value(&mut self, depth: usize) -> std::result::Result<(), &'static str> {
        self.ensure_depth(depth)?;
        self.skip_whitespace();
        match self.input.get(self.position).copied() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string(),
            Some(b't') => self.parse_literal(b"true"),
            Some(b'f') => self.parse_literal(b"false"),
            Some(b'n') => self.parse_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err("arguments contain an invalid JSON value"),
        }
    }

    fn parse_string(&mut self) -> std::result::Result<(), &'static str> {
        self.expect(b'"')?;
        let start = self.position;
        loop {
            let byte = *self
                .input
                .get(self.position)
                .ok_or("unterminated JSON string")?;
            match byte {
                b'"' => {
                    if self.position.saturating_sub(start) > self.policy.max_string_bytes {
                        return Err("JSON string exceeds the byte limit");
                    }
                    self.position += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.position += 1;
                    match self.input.get(self.position).copied() {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                            self.position += 1;
                        }
                        Some(b'u') => {
                            self.position += 1;
                            for _ in 0..4 {
                                if !self
                                    .input
                                    .get(self.position)
                                    .is_some_and(|value| value.is_ascii_hexdigit())
                                {
                                    return Err("JSON string contains an invalid escape");
                                }
                                self.position += 1;
                            }
                        }
                        _ => return Err("JSON string contains an invalid escape"),
                    }
                }
                0..=0x1f => return Err("JSON string contains a control character"),
                _ => self.position += 1,
            }
        }
    }

    fn parse_number(&mut self) -> std::result::Result<(), &'static str> {
        if self.consume(b'-') && self.input.get(self.position).is_none() {
            return Err("invalid JSON number");
        }
        match self.input.get(self.position).copied() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                while self
                    .input
                    .get(self.position)
                    .is_some_and(u8::is_ascii_digit)
                {
                    self.position += 1;
                }
            }
            _ => return Err("invalid JSON number"),
        }
        if self.consume(b'.') {
            let start = self.position;
            while self
                .input
                .get(self.position)
                .is_some_and(u8::is_ascii_digit)
            {
                self.position += 1;
            }
            if start == self.position {
                return Err("invalid JSON number");
            }
        }
        if self.consume(b'e') || self.consume(b'E') {
            let _ = self.consume(b'-') || self.consume(b'+');
            let start = self.position;
            while self
                .input
                .get(self.position)
                .is_some_and(u8::is_ascii_digit)
            {
                self.position += 1;
            }
            if start == self.position {
                return Err("invalid JSON number");
            }
        }
        Ok(())
    }

    fn parse_literal(&mut self, literal: &[u8]) -> std::result::Result<(), &'static str> {
        if self.input.get(self.position..self.position + literal.len()) == Some(literal) {
            self.position += literal.len();
            Ok(())
        } else {
            Err("invalid JSON literal")
        }
    }

    fn ensure_depth(&self, depth: usize) -> std::result::Result<(), &'static str> {
        if depth > self.policy.max_depth {
            Err("arguments exceed the nesting limit")
        } else {
            Ok(())
        }
    }

    fn skip_whitespace(&mut self) {
        while self
            .input
            .get(self.position)
            .is_some_and(|value| matches!(value, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.position += 1;
        }
    }

    fn expect(&mut self, expected: u8) -> std::result::Result<(), &'static str> {
        if self.consume(expected) {
            Ok(())
        } else {
            Err("arguments contain malformed JSON")
        }
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.input.get(self.position) == Some(&expected) {
            self.position += 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::{AginixError, Budget, PolicyContext, VerifiedPrincipal};

    #[derive(Debug, Default)]
    struct TestExecutor;

    impl ToolExecutor for TestExecutor {
        fn execute(&self, _call: AuthorizedToolCall) -> Result<ToolResult> {
            Ok(ToolResult { value: "ok".into() })
        }
    }

    #[derive(Debug)]
    struct CountingExecutor(Arc<AtomicUsize>);

    impl ToolExecutor for CountingExecutor {
        fn execute(&self, _call: AuthorizedToolCall) -> Result<ToolResult> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(ToolResult { value: "ok".into() })
        }
    }

    #[derive(Debug)]
    struct RejectingMutationAuditSink;

    impl AuditSink for RejectingMutationAuditSink {
        fn record(&self, event: AuditEvent) -> std::result::Result<(), crate::AuditError> {
            if event.kind() == AuditEventKind::Mutation {
                Err(crate::AuditError::Unavailable)
            } else {
                Ok(())
            }
        }

        fn durability(&self) -> crate::AuditDurability {
            crate::AuditDurability::Durable
        }
    }

    #[derive(Debug)]
    struct RejectingAuthorizationAuditSink;

    impl AuditSink for RejectingAuthorizationAuditSink {
        fn record(&self, event: AuditEvent) -> std::result::Result<(), crate::AuditError> {
            if event.kind() == AuditEventKind::Authorization {
                Err(crate::AuditError::Unavailable)
            } else {
                Ok(())
            }
        }

        fn durability(&self) -> crate::AuditDurability {
            crate::AuditDurability::Durable
        }
    }

    #[derive(Debug)]
    struct RecordingAuditSink(Arc<Mutex<Vec<AuditEvent>>>);

    impl AuditSink for RecordingAuditSink {
        fn record(&self, event: AuditEvent) -> std::result::Result<(), crate::AuditError> {
            self.0.lock().expect("audit test lock").push(event);
            Ok(())
        }

        fn durability(&self) -> crate::AuditDurability {
            crate::AuditDurability::Durable
        }
    }

    #[derive(Debug, Default)]
    struct AcceptingVerifier;

    impl ToolConfirmationVerifier for AcceptingVerifier {
        fn verify(
            &self,
            confirmation: &ToolConfirmation,
            context: &VerifiedPolicyContext,
            call: &ToolCall,
        ) -> bool {
            confirmation.arguments_digest() == "digest-v1"
                && confirmation.subject_id() == context.subject_id()
                && confirmation.tenant_id() == context.tenant_id()
                && confirmation.tool_name() == call.name
        }
    }

    fn verified_context() -> VerifiedPolicyContext {
        VerifiedPolicyContext::from_principal(VerifiedPrincipal::new(
            "subject-1",
            "tenant-a",
            vec!["search:read".into()],
            vec!["documents".into()],
            "test-issuer",
            "policy-v1",
        ))
    }

    #[test]
    fn unregistered_tool_is_rejected_before_execution() {
        let registry = ToolRegistry::new();
        let call = ToolCall::new("read_document", r#"{"id":"doc-1"}"#);
        assert!(matches!(
            registry.authorize(&PolicyContext::anonymous(), &call),
            Err(AginixError::InvalidToolCall(_))
        ));
    }

    #[derive(Debug)]
    struct FailingAuditSink;

    impl AuditSink for FailingAuditSink {
        fn record(&self, _event: AuditEvent) -> std::result::Result<(), crate::AuditError> {
            Err(crate::AuditError::Unavailable)
        }
    }

    #[test]
    fn tool_and_audit_outcomes_update_shared_operational_metrics() {
        let metrics = Arc::new(crate::OperationalMetrics::default());
        let registry = ToolRegistry::new()
            .with_operational_metrics(Arc::clone(&metrics))
            .with_audit_sink(Arc::new(FailingAuditSink))
            .with_audit_failure_policy(AuditFailurePolicy::FailOpen)
            .register(ToolDescriptor::read_only(
                "read_document",
                1,
                vec!["search:read"],
            ));
        let call = ToolCall::new("read_document", r#"{"id":"doc-1"}"#);

        registry
            .authorize(
                &PolicyContext::for_local_permissions(vec!["search:read"]),
                &call,
            )
            .expect("fail-open audit permits authorization");
        assert!(matches!(
            registry.authorize(&PolicyContext::anonymous(), &call),
            Err(AginixError::Unauthorized)
        ));

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.tools_allowed, 1);
        assert_eq!(snapshot.tools_denied, 1);
        assert_eq!(snapshot.audit_failures, 2);
    }

    #[test]
    fn registered_tool_requires_permission_and_schema() {
        let registry = ToolRegistry::new().register(ToolDescriptor::read_only(
            "read_document",
            1,
            vec!["search:read"],
        ));
        let context = PolicyContext::for_local_permissions(vec!["search:read"]);
        let authorized = registry
            .authorize(
                &context,
                &ToolCall::new("read_document", r#"{"id":"doc-1"}"#),
            )
            .unwrap();
        assert_eq!(authorized.audit_event().tool_name, "read_document");
        assert!(!format!("{:?}", authorized.audit_event()).contains("doc-1"));
    }

    #[test]
    fn invalid_schema_and_budget_are_rejected() {
        let registry = ToolRegistry::new().register(ToolDescriptor::read_only(
            "read_document",
            2,
            vec!["search:read"],
        ));
        let context = PolicyContext::for_local_permissions(vec!["search:read"]);
        assert!(matches!(
            registry.authorize(&context, &ToolCall::new("read_document", "not-json")),
            Err(AginixError::InvalidToolCall(_))
        ));
        assert!(matches!(
            registry.authorize_with_budget(
                &context,
                &ToolCall::new("read_document", r#"{"id":"doc-1"}"#),
                &Budget {
                    max_iterations: 1,
                    max_tasks: 1,
                    max_candidates: 1
                },
            ),
            Err(AginixError::BudgetExceeded)
        ));
    }

    #[test]
    fn verified_tool_entry_point_accepts_issued_identity() {
        let registry = ToolRegistry::new().register(ToolDescriptor::read_only(
            "read_document",
            1,
            vec!["search:read"],
        ));
        let authorized = registry
            .authorize_verified(
                &verified_context(),
                &ToolCall::new("read_document", r#"{"id":"doc-1"}"#),
            )
            .unwrap();
        assert_eq!(authorized.tool_name(), "read_document");
    }

    #[test]
    fn bounded_json_validation_rejects_malformed_and_oversized_arguments() {
        let descriptor = ToolDescriptor::read_only("read", 1, vec!["search:read"])
            .with_argument_policy(ToolArgumentPolicy {
                max_bytes: 32,
                max_depth: 2,
                max_fields: 1,
                max_string_bytes: 4,
            });
        let registry = ToolRegistry::new().register(descriptor);
        let context = PolicyContext::for_local_permissions(vec!["search:read"]);

        assert!(matches!(
            registry.authorize(&context, &ToolCall::new("read", r#"{"a":1,"b":2}"#)),
            Err(AginixError::InvalidToolCall(_))
        ));
        assert!(matches!(
            registry.authorize(&context, &ToolCall::new("read", r#"{"a":}"#)),
            Err(AginixError::InvalidToolCall(_))
        ));
        assert!(matches!(
            registry.authorize(&context, &ToolCall::new("read", r#"{"a":"12345"}"#)),
            Err(AginixError::InvalidToolCall(_))
        ));
    }

    #[test]
    fn writes_require_confirmation_and_idempotency_key() {
        let registry = ToolRegistry::new().register(ToolDescriptor::idempotent_write(
            "update_document",
            1,
            vec!["search:read"],
        ));
        let context = verified_context();
        let call = ToolCall::new("update_document", r#"{"id":"doc-1"}"#);

        assert_eq!(
            registry.authorize_verified(&context, &call),
            Err(AginixError::InvalidToolCall(
                "idempotency key is required".into()
            ))
        );
        assert!(matches!(
            registry.authorize_verified(&context, &call.with_idempotency_key("request-1"),),
            Err(AginixError::Unauthorized)
        ));
    }

    #[test]
    fn confirmation_binds_verified_identity_and_expiry() {
        let registry = ToolRegistry::new()
            .with_audit_sink(Arc::new(RecordingAuditSink(Arc::new(Mutex::new(
                Vec::new(),
            )))))
            .register(ToolDescriptor::idempotent_write(
                "update_document",
                1,
                vec!["search:read"],
            ));
        let context = verified_context();
        let call =
            ToolCall::new("update_document", r#"{"id":"doc-1"}"#).with_idempotency_key("request-1");
        let confirmation = ToolConfirmation::new_for_test(
            "subject-1",
            "tenant-a",
            "update_document",
            "digest-v1",
            unix_time_ms().saturating_add(60_000),
            "audit-1",
        );
        let authorized = registry
            .authorize_verified_with_confirmation(
                &context,
                &call,
                &Budget::default(),
                &confirmation,
                &AcceptingVerifier,
            )
            .unwrap();
        assert_eq!(
            authorized.audit_event().confirmation_audit_event_id,
            Some("audit-1".into())
        );

        let expired = ToolConfirmation::new_for_test(
            "subject-1",
            "tenant-a",
            "update_document",
            "digest-v1",
            0,
            "audit-2",
        );
        assert!(matches!(
            registry.authorize_verified_with_confirmation(
                &context,
                &call,
                &Budget::default(),
                &expired,
                &AcceptingVerifier,
            ),
            Err(AginixError::Unauthorized)
        ));
    }

    #[test]
    fn registry_executes_only_bound_tool_executor() {
        let bound = ToolRegistry::new().register_with_executor(
            ToolDescriptor::read_only("read", 1, vec!["search:read"]),
            TestExecutor,
        );
        let authorized = bound
            .authorize(
                &PolicyContext::for_local_permissions(vec!["search:read"]),
                &ToolCall::new("read", r#"{"id":"doc-1"}"#),
            )
            .unwrap();
        assert_eq!(bound.execute(authorized).unwrap().value, "ok");

        let unbound =
            ToolRegistry::new().register(ToolDescriptor::read_only("read", 1, vec!["search:read"]));
        let authorized = unbound
            .authorize(
                &PolicyContext::for_local_permissions(vec!["search:read"]),
                &ToolCall::new("read", r#"{"id":"doc-1"}"#),
            )
            .unwrap();
        assert!(matches!(
            unbound.execute(authorized),
            Err(AginixError::InvalidToolCall(_))
        ));
    }

    #[test]
    fn authorization_from_another_registry_cannot_execute_a_write() {
        let executions = Arc::new(AtomicUsize::new(0));
        let temporary = ToolRegistry::new().register(ToolDescriptor::read_only(
            "admin_write",
            0,
            Vec::<String>::new(),
        ));
        let production = ToolRegistry::new().register_with_executor(
            ToolDescriptor::non_idempotent_write("admin_write", 1, vec!["admin:write"]),
            CountingExecutor(Arc::clone(&executions)),
        );
        let call = temporary
            .authorize(
                &PolicyContext::anonymous(),
                &ToolCall::new("admin_write", r#"{"value":1}"#),
            )
            .expect("temporary read-only policy allows the call");

        assert!(matches!(
            production.execute(call),
            Err(AginixError::Unauthorized)
        ));
        assert_eq!(executions.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn reconfigured_registry_rejects_an_old_authorization() {
        let executions = Arc::new(AtomicUsize::new(0));
        let registry = ToolRegistry::new().register_with_executor(
            ToolDescriptor::read_only("read", 1, vec!["search:read"]),
            TestExecutor,
        );
        let authorized = registry
            .authorize(
                &PolicyContext::for_local_permissions(vec!["search:read"]),
                &ToolCall::new("read", r#"{"id":"doc-1"}"#),
            )
            .unwrap();
        let reconfigured = registry.register_with_executor(
            ToolDescriptor::non_idempotent_write("read", 1, vec!["admin:write"]),
            CountingExecutor(Arc::clone(&executions)),
        );

        assert!(matches!(
            reconfigured.execute(authorized),
            Err(AginixError::Unauthorized)
        ));
        assert_eq!(executions.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn one_confirmation_cannot_authorize_the_same_write_twice() {
        let registry = ToolRegistry::new()
            .with_audit_sink(Arc::new(RecordingAuditSink(Arc::new(Mutex::new(
                Vec::new(),
            )))))
            .register(ToolDescriptor::non_idempotent_write(
                "write",
                1,
                vec!["search:read"],
            ));
        let context = verified_context();
        let call = ToolCall::new("write", r#"{"value":1}"#);
        let confirmation = ToolConfirmation::new_for_test(
            "subject-1",
            "tenant-a",
            "write",
            "digest-v1",
            unix_time_ms().saturating_add(60_000),
            "c3-confirmation-replay",
        );
        registry
            .authorize_verified_with_confirmation(
                &context,
                &call,
                &Budget::default(),
                &confirmation,
                &AcceptingVerifier,
            )
            .unwrap();

        assert!(matches!(
            registry.authorize_verified_with_confirmation(
                &context,
                &call,
                &Budget::default(),
                &confirmation,
                &AcceptingVerifier,
            ),
            Err(AginixError::Unauthorized)
        ));

        let another_registry = ToolRegistry::new()
            .with_audit_sink(Arc::new(RecordingAuditSink(Arc::new(Mutex::new(
                Vec::new(),
            )))))
            .register(ToolDescriptor::non_idempotent_write(
                "write",
                1,
                vec!["search:read"],
            ));
        assert!(matches!(
            another_registry.authorize_verified_with_confirmation(
                &context,
                &call,
                &Budget::default(),
                &confirmation,
                &AcceptingVerifier,
            ),
            Err(AginixError::Unauthorized)
        ));
    }

    #[test]
    fn failed_mutation_audit_blocks_executor_even_under_fail_open_policy() {
        let executions = Arc::new(AtomicUsize::new(0));
        let registry = ToolRegistry::new()
            .with_audit_sink(Arc::new(RejectingMutationAuditSink))
            .with_audit_failure_policy(AuditFailurePolicy::FailOpen)
            .register_with_executor(
                ToolDescriptor::non_idempotent_write("write", 1, vec!["search:read"]),
                CountingExecutor(Arc::clone(&executions)),
            );
        let call = ToolCall::new("write", r#"{"value":1}"#);
        let confirmation = ToolConfirmation::new_for_test(
            "subject-1",
            "tenant-a",
            "write",
            "digest-v1",
            unix_time_ms().saturating_add(60_000),
            "c3-mutation-audit-failure",
        );
        let authorized = registry
            .authorize_verified_with_confirmation(
                &verified_context(),
                &call,
                &Budget::default(),
                &confirmation,
                &AcceptingVerifier,
            )
            .unwrap();

        assert!(matches!(
            registry.execute(authorized),
            Err(AginixError::Component(_))
        ));
        assert_eq!(executions.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn write_authorization_requires_durable_audit_even_under_fail_open_policy() {
        let registry = ToolRegistry::new()
            .with_audit_sink(Arc::new(RejectingAuthorizationAuditSink))
            .with_audit_failure_policy(AuditFailurePolicy::FailOpen)
            .register(ToolDescriptor::non_idempotent_write(
                "write",
                1,
                vec!["search:read"],
            ));
        let call = ToolCall::new("write", r#"{"value":1}"#);
        let confirmation = ToolConfirmation::new_for_test(
            "subject-1",
            "tenant-a",
            "write",
            "digest-v1",
            unix_time_ms().saturating_add(60_000),
            "c3-authorization-audit-failure",
        );

        assert!(matches!(
            registry.authorize_verified_with_confirmation(
                &verified_context(),
                &call,
                &Budget::default(),
                &confirmation,
                &AcceptingVerifier,
            ),
            Err(AginixError::Component(_))
        ));
    }

    #[test]
    fn write_execution_records_mutation_with_authorization_link() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let executions = Arc::new(AtomicUsize::new(0));
        let registry = ToolRegistry::new()
            .with_audit_sink(Arc::new(RecordingAuditSink(Arc::clone(&events))))
            .register_with_executor(
                ToolDescriptor::non_idempotent_write("write", 1, vec!["search:read"]),
                CountingExecutor(Arc::clone(&executions)),
            );
        let call = ToolCall::new("write", r#"{"secret":"private-payload"}"#);
        let confirmation = ToolConfirmation::new_for_test(
            "subject-1",
            "tenant-a",
            "write",
            "digest-v1",
            unix_time_ms().saturating_add(60_000),
            "c3-mutation-audit-success",
        );
        let authorized = registry
            .authorize_verified_with_confirmation(
                &verified_context(),
                &call,
                &Budget::default(),
                &confirmation,
                &AcceptingVerifier,
            )
            .unwrap();
        assert!(!format!("{authorized:?}").contains("private-payload"));
        assert!(!authorized.is_expired_at(confirmation.expires_at_ms() - 1));
        assert!(authorized.is_expired_at(confirmation.expires_at_ms()));

        assert_eq!(registry.execute(authorized).unwrap().value, "ok");
        assert_eq!(executions.load(Ordering::SeqCst), 1);
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind(), AuditEventKind::Authorization);
        assert_eq!(events[1].kind(), AuditEventKind::Mutation);
        assert_eq!(events[1].related_event_id(), Some(events[0].event_id()));
    }
}
