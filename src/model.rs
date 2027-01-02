use std::{collections::BTreeMap, time::Instant};

use crate::{
    error::{AginixError, PublicError},
    observability::TraceContext,
    policy::{Budget, PolicyContext, VerifiedPolicyContext},
    resource::ResourceUsage,
};

/// A searchable piece of content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Stable identifier used for result merging.
    pub id: String,
    /// Optional human-readable title.
    pub title: String,
    /// Text indexed by a retriever.
    pub content: String,
    /// Sensitivity classification used by data governance projection.
    pub sensitivity: crate::DataSensitivity,
    /// Optional business-domain knowledge space identifier.
    pub space_id: Option<String>,
    /// Optional hierarchical folder identifier inside the knowledge space.
    pub folder_id: Option<String>,
    /// Optional external source URL (`https://` only) for citation provenance.
    pub source_url: Option<String>,
    /// Application-defined metadata. Values are intentionally strings so the core does not
    /// impose a serialization format or expose secrets accidentally.
    pub metadata: BTreeMap<String, String>,
}

/// Sanitizes an optional external source URL, retaining only valid `https://` URLs up to 2048 bytes.
pub(crate) fn sanitize_https_source_url(raw: Option<String>) -> Option<String> {
    let trimmed = raw?.trim().to_owned();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let prefix = trimmed.get(..8)?;
    if !prefix.eq_ignore_ascii_case("https://") {
        return None;
    }
    let rest = &trimmed[8..];
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    Some(trimmed)
}

impl Document {
    /// Creates a document without metadata.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            content: content.into(),
            sensitivity: crate::DataSensitivity::Internal,
            space_id: None,
            folder_id: None,
            source_url: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Adds one metadata field and returns the document for builder-style construction.
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Sets the sensitivity classification for this document.
    pub fn with_sensitivity(mut self, sensitivity: crate::DataSensitivity) -> Self {
        self.sensitivity = sensitivity;
        self
    }

    /// Sets the optional knowledge space identifier for this document.
    pub fn with_space_id(mut self, space_id: impl Into<String>) -> Self {
        self.space_id = Some(space_id.into());
        self
    }

    /// Sets the optional folder identifier for this document.
    pub fn with_folder_id(mut self, folder_id: impl Into<String>) -> Self {
        self.folder_id = Some(folder_id.into());
        self
    }

    /// Sets the optional external source URL when it is a valid `https://` URL.
    pub fn with_source_url(mut self, source_url: impl Into<String>) -> Self {
        self.source_url = sanitize_https_source_url(Some(source_url.into()));
        self
    }
}

/// Input accepted by the agent runtime.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchRequest {
    /// The natural-language user query.
    pub query: String,
    /// Maximum number of results returned to the caller.
    pub limit: usize,
    /// Optional per-request answer synthesis switch (`Some(false)` skips synthesis even when enabled).
    pub answer_mode: Option<bool>,
    /// Optional knowledge space filter (narrowed within authorized `data_scopes`).
    pub space_id: Option<String>,
    /// Optional materialized folder path prefix filter (e.g. `"/backend/postgres"`).
    pub folder_path_prefix: Option<String>,
    /// Identity and permission context for the request.
    pub context: PolicyContext,
    /// Resource limits for this request.
    pub budget: Budget,
    /// Absolute deadline issued by the Delivery boundary, when the request is externally served.
    pub deadline: Option<Instant>,
    /// Request and trace identifiers supplied by the delivery boundary.
    pub trace_context: TraceContext,
}

impl std::fmt::Debug for SearchRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchRequest")
            .field("query", &"<redacted>")
            .field("query_bytes", &self.query.len())
            .field("limit", &self.limit)
            .field("answer_mode", &self.answer_mode)
            .field("space_id", &self.space_id)
            .field("folder_path_prefix", &self.folder_path_prefix)
            .field("context", &self.context)
            .field("budget", &self.budget)
            .field("deadline", &self.deadline)
            .field("trace_context", &self.trace_context)
            .finish()
    }
}

impl SearchRequest {
    /// Creates a request with a limit of ten results.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            limit: 10,
            answer_mode: None,
            space_id: None,
            folder_path_prefix: None,
            context: PolicyContext::anonymous(),
            budget: Budget::default(),
            deadline: None,
            trace_context: TraceContext::local(),
        }
    }

    /// Sets an explicit per-request answer synthesis switch (`false` disables synthesis).
    pub fn with_answer_mode(mut self, enabled: bool) -> Self {
        self.answer_mode = Some(enabled);
        self
    }

    /// Narrows retrieval to a single business-domain knowledge space within authorized scopes.
    pub fn with_space_id(mut self, space_id: impl Into<String>) -> Self {
        let trimmed = space_id.into().trim().to_owned();
        self.space_id = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    /// Narrows retrieval to a folder subtree prefix within authorized scopes.
    pub fn with_folder_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        let trimmed = prefix.into().trim().to_owned();
        self.folder_path_prefix = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    /// Sets the result limit. Zero is normalized to one by runtime validation.
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    /// Replaces the request-local resource budget.
    pub fn with_budget(mut self, budget: Budget) -> Self {
        self.budget = budget;
        self
    }

    /// Replaces the local compatibility context with a delivery-issued verified capability.
    pub fn with_verified_context(mut self, context: VerifiedPolicyContext) -> Self {
        self.trace_context = self
            .trace_context
            .clone()
            .with_tenant_id(context.tenant_id());
        if let Ok(trace_context) = self
            .trace_context
            .clone()
            .with_policy_version(context.policy_version())
        {
            self.trace_context = trace_context;
        }
        self.context = context.into_policy_context();
        self
    }

    /// Replaces the request and trace correlation metadata.
    pub fn with_trace_context(mut self, trace_context: TraceContext) -> Self {
        self.trace_context = trace_context;
        self
    }

    /// Sets an absolute deadline issued by a trusted Delivery boundary.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }
}

/// A document returned by a retriever and reranker.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    /// The matched document.
    pub document: Document,
    /// A comparable relevance score. Higher is better.
    pub score: f32,
    /// Query variant that produced this hit.
    pub matched_query: String,
    /// Backend and query provenance for this candidate.
    pub provenance: HitProvenance,
}

/// Source information retained when candidates are merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitProvenance {
    /// Stable backend name.
    pub backend: String,
    /// Optional index version supplied by the backend.
    pub index_version: Option<String>,
    /// Distinct planned queries that matched this candidate.
    pub matched_queries: Vec<String>,
}

/// Source citation attached to a grounded answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Citation {
    /// Stable source document identifier.
    pub document_id: String,
    /// Backend that produced the source.
    pub backend: String,
    /// Backend index version, when supplied.
    pub index_version: Option<String>,
}

/// Evidence state of an answer returned by a synthesizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroundingStatus {
    /// No answer synthesis was requested.
    NotRequested,
    /// The synthesizer returned text without verified evidence metadata.
    Unverified,
    /// The answer includes one or more source citations.
    Grounded {
        /// Number of citations attached to the answer.
        citation_count: usize,
    },
    /// No source evidence was available.
    NoEvidence,
    /// Evidence was available but did not meet the configured coverage threshold.
    LowCoverage,
}

/// Events emitted into a response for lightweight, caller-owned observability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEvent {
    /// The planner produced a query variant.
    Planned {
        /// Query variant that was planned.
        query: String,
    },
    /// A retriever completed one query variant.
    Retrieved {
        /// Query variant sent to the retriever.
        query: String,
        /// Number of hits returned by the retriever.
        hit_count: usize,
    },
    /// The runtime merged and ranked the current result set.
    Ranked {
        /// Number of hits after ranking.
        hit_count: usize,
    },
    /// A tool call passed policy authorization.
    ToolAuthorized {
        /// Registered tool name.
        tool_name: String,
    },
    /// A tool call was rejected by policy.
    ToolRejected {
        /// Registered or requested tool name.
        tool_name: String,
        /// Redacted rejection category.
        reason: String,
    },
    /// Iteration stopped because no new result was found.
    Converged {
        /// Iteration at which the runtime stopped.
        iteration: usize,
    },
    /// Iteration stopped at the configured cap.
    MaxIterationsReached {
        /// Number of iterations performed.
        iterations: usize,
    },
    /// Answer synthesis failed after search results were produced.
    SynthesisFailed {
        /// Redacted component error category.
        reason: String,
    },
    /// A runtime component failed during execution.
    Failed {
        /// Component that produced the failure.
        component: String,
        /// Redacted component error category.
        reason: String,
    },
    /// Elapsed wall-clock time for the runtime execution.
    Elapsed {
        /// Duration in milliseconds.
        milliseconds: u128,
    },
}

/// Runtime output, including trace data suitable for metrics or debugging.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchResponse {
    /// Final ranked hits.
    pub hits: Vec<SearchHit>,
    /// Optional answer produced from the bounded search context.
    pub answer: Option<String>,
    /// Source citations associated with the answer.
    pub citations: Vec<Citation>,
    /// Evidence state of the answer.
    pub grounding: GroundingStatus,
    /// Optional identifier of the actual model that synthesized the answer.
    pub synthesis_model: Option<String>,
    /// Whether a fallback model handled synthesis after a primary fault.
    pub fallback_used: bool,
    /// Resource usage when resource governance was enabled.
    pub resource_usage: Option<ResourceUsage>,
    /// Synthesis-only LLM token usage reported by the provider, independent of
    /// [`SearchResponse::resource_usage`] retrieval estimates.
    pub synthesis_usage: Option<ResourceUsage>,
    /// Number of planner/retriever iterations performed.
    pub iterations: usize,
    /// Structured events. No document content is copied into the trace.
    pub trace: SearchTrace,
    /// Terminal lifecycle status.
    pub status: SearchStatus,
    /// Reason the runtime stopped.
    pub stop_reason: StopReason,
    /// Internal component failure details, when `status` is `Failed`.
    ///
    /// This field may contain adapter/component messages and must not be serialized to an
    /// untrusted caller. Use [`SearchResponse::public_error`] at a delivery boundary.
    pub error: Option<AginixError>,
}

impl SearchResponse {
    /// Returns a safe delivery-facing error projection without internal details.
    pub fn public_error(&self) -> Option<PublicError> {
        self.error.as_ref().map(AginixError::public_error)
    }

    /// Creates a partial response for a bounded or interrupted search.
    pub fn partial(hits: Vec<SearchHit>, stop_reason: StopReason) -> Self {
        Self {
            hits,
            answer: None,
            citations: Vec::new(),
            grounding: GroundingStatus::NotRequested,
            synthesis_model: None,
            fallback_used: false,
            resource_usage: None,
            synthesis_usage: None,
            iterations: 0,
            trace: SearchTrace::default(),
            status: SearchStatus::Partial,
            stop_reason,
            error: None,
        }
    }

    /// Creates a failed response while preserving the component error category.
    pub fn failed(error: AginixError) -> Self {
        Self {
            hits: Vec::new(),
            answer: None,
            citations: Vec::new(),
            grounding: GroundingStatus::NotRequested,
            synthesis_model: None,
            fallback_used: false,
            resource_usage: None,
            synthesis_usage: None,
            iterations: 0,
            trace: SearchTrace::default(),
            status: SearchStatus::Failed,
            stop_reason: StopReason::Failed,
            error: Some(error),
        }
    }
}

/// Terminal lifecycle status of a search request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchStatus {
    /// The runtime completed the planned work.
    Completed,
    /// The runtime returned usable results but stopped before full completion.
    Partial,
    /// The caller cancelled the request.
    Cancelled,
    /// The runtime failed without a usable completion state.
    Failed,
}

/// Why a search runtime stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// The configured request budget was exhausted.
    BudgetExhausted {
        /// Snapshot of the budget that stopped execution.
        budget: Budget,
    },
    /// The caller cancelled the request.
    Cancelled,
    /// The request deadline elapsed.
    Timeout,
    /// Cleanup of one or more external operations is still accounted for outside this request.
    CleanupPending {
        /// Number of operations not yet confirmed stopped.
        pending: usize,
    },
    /// The runtime reached the configured result target.
    TargetReached,
    /// The planner had no more work to execute.
    PlanExhausted,
    /// A configured component failed during execution.
    Failed,
}

/// Structured runtime trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchTrace {
    /// Request and trace correlation metadata for the event sequence.
    pub context: TraceContext,
    /// Ordered events for this request.
    pub events: Vec<TraceEvent>,
}

impl SearchTrace {
    /// Creates an empty trace associated with one request context.
    pub fn new(context: TraceContext) -> Self {
        Self {
            context,
            events: Vec::new(),
        }
    }
}

impl Default for SearchTrace {
    fn default() -> Self {
        Self::new(TraceContext::default())
    }
}
