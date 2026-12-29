use crate::{AginixError, QueryPlan, Result, SearchHit, SynthesisContext};

/// Hard size and materialization limits for one runtime request.
///
/// The default values are conservative local-MVP limits. A production delivery layer should
/// apply a smaller service/tenant policy before constructing a request and adapters should enforce
/// the same limits before decoding unbounded response bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionPolicy {
    /// Maximum UTF-8 byte length of the original query and each planned query.
    pub max_query_bytes: usize,
    /// Maximum number of plans a planner may expose to the runtime.
    pub max_plan_items: usize,
    /// Maximum number of hits one retrieval operation may return.
    pub max_candidate_items: usize,
    /// Maximum UTF-8 byte length of one document title plus content and metadata.
    pub max_document_bytes: usize,
    /// Maximum UTF-8 byte length passed to answer synthesis.
    pub max_context_bytes: usize,
    /// Maximum estimated UTF-8 byte length of a returned response.
    pub max_response_bytes: usize,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self {
            max_query_bytes: 16 * 1024,
            max_plan_items: 32,
            max_candidate_items: 256,
            max_document_bytes: 256 * 1024,
            max_context_bytes: 512 * 1024,
            max_response_bytes: 1024 * 1024,
        }
    }
}

impl AdmissionPolicy {
    /// Validates that every configured limit is usable.
    pub fn validate(&self) -> Result<()> {
        if self.max_query_bytes == 0
            || self.max_plan_items == 0
            || self.max_candidate_items == 0
            || self.max_document_bytes == 0
            || self.max_context_bytes == 0
            || self.max_response_bytes == 0
        {
            return Err(AginixError::InvalidRequest(
                "admission limits must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Rejects an oversized user query before planning starts.
    pub fn validate_query(&self, query: &str) -> Result<()> {
        if query.len() > self.max_query_bytes {
            return Err(AginixError::InvalidRequest(
                "query exceeds the admission byte limit".into(),
            ));
        }
        Ok(())
    }

    /// Rejects a plan collection that exceeded the runtime admission limit.
    pub fn validate_plan_count(&self, count: usize) -> Result<()> {
        if count > self.max_plan_items {
            return Err(AginixError::BudgetExceeded);
        }
        Ok(())
    }

    /// Rejects unbounded or blank planner output before any retrieval starts.
    pub fn validate_plans(&self, plans: &[QueryPlan]) -> Result<()> {
        self.validate_plan_count(plans.len())?;
        if plans
            .iter()
            .any(|plan| plan.query.len() > self.max_query_bytes || plan.query.trim().is_empty())
        {
            return Err(AginixError::BudgetExceeded);
        }
        Ok(())
    }

    /// Rejects oversized or overlong retrieval output before it enters the merge stage.
    pub fn validate_hits(&self, hits: &[SearchHit]) -> Result<()> {
        if hits.len() > self.max_candidate_items {
            return Err(AginixError::BudgetExceeded);
        }
        if hits
            .iter()
            .any(|hit| document_bytes(&hit.document) > self.max_document_bytes)
        {
            return Err(AginixError::BudgetExceeded);
        }
        Ok(())
    }

    /// Rejects synthesis context after bounded construction and before provider dispatch.
    pub fn validate_context(&self, context: &SynthesisContext) -> Result<()> {
        if context.query.len().saturating_add(context.content.len()) > self.max_context_bytes {
            return Err(AginixError::BudgetExceeded);
        }
        Ok(())
    }

    /// Returns a conservative response-size estimate used before delivery serialization.
    pub fn response_bytes(&self, hits: &[SearchHit], answer: Option<&str>) -> usize {
        let hit_bytes = hits.iter().fold(0usize, |total, hit| {
            total.saturating_add(document_bytes(&hit.document))
        });
        hit_bytes.saturating_add(answer.map_or(0, str::len))
    }

    /// Returns whether a response estimate fits the configured delivery bound.
    pub fn response_fits(&self, hits: &[SearchHit], answer: Option<&str>) -> bool {
        self.response_bytes(hits, answer) <= self.max_response_bytes
    }

    /// Conservatively bounds a response before it crosses the delivery boundary.
    ///
    /// Hits are already ranked when this is called, so the method keeps the leading hits and
    /// drops an answer that cannot fit after them. The boolean reports whether any data was
    /// removed.
    pub fn bound_response(
        &self,
        hits: Vec<SearchHit>,
        answer: Option<String>,
    ) -> (Vec<SearchHit>, Option<String>, bool) {
        let original_hit_count = hits.len();
        let original_has_answer = answer.is_some();
        let mut bounded_hits = Vec::with_capacity(hits.len());
        let mut bytes = 0usize;
        for hit in hits {
            let hit_bytes = document_bytes(&hit.document);
            if bytes.saturating_add(hit_bytes) > self.max_response_bytes {
                break;
            }
            bytes = bytes.saturating_add(hit_bytes);
            bounded_hits.push(hit);
        }

        let bounded_answer =
            answer.filter(|value| bytes.saturating_add(value.len()) <= self.max_response_bytes);
        let truncated = bounded_hits.len() != original_hit_count
            || bounded_answer.is_some() != original_has_answer;
        (bounded_hits, bounded_answer, truncated)
    }
}

fn document_bytes(document: &crate::Document) -> usize {
    document
        .id
        .len()
        .saturating_add(document.title.len())
        .saturating_add(document.content.len())
        .saturating_add(
            document
                .metadata
                .iter()
                .fold(0usize, |total, (key, value)| {
                    total.saturating_add(key.len()).saturating_add(value.len())
                }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Document, HitProvenance, QueryPlan};

    fn hit(content: &str) -> SearchHit {
        SearchHit {
            document: Document::new("doc", "title", content),
            score: 1.0,
            matched_query: "query".into(),
            provenance: HitProvenance {
                backend: "test".into(),
                index_version: None,
                matched_queries: vec!["query".into()],
            },
        }
    }

    #[test]
    fn admission_policy_rejects_oversized_query_plan_and_hit() {
        let policy = AdmissionPolicy {
            max_query_bytes: 3,
            max_plan_items: 1,
            max_candidate_items: 1,
            max_document_bytes: 8,
            ..AdmissionPolicy::default()
        };

        assert!(policy.validate_query("long").is_err());
        assert!(matches!(
            policy.validate_plan_count(2),
            Err(AginixError::BudgetExceeded)
        ));
        assert!(matches!(
            policy.validate_hits(&[hit("123456789")]),
            Err(AginixError::BudgetExceeded)
        ));
    }

    #[test]
    fn planned_queries_must_be_nonblank_and_within_the_query_byte_limit() {
        let policy = AdmissionPolicy {
            max_query_bytes: 3,
            max_plan_items: 1,
            ..AdmissionPolicy::default()
        };
        let plan = |query: &str| QueryPlan {
            query: query.into(),
            step: 0,
        };

        assert_eq!(policy.validate_plans(&[plan("中")]), Ok(()));
        assert_eq!(
            policy.validate_plans(&[plan("中文")]),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(
            policy.validate_plans(&[plan("  ")]),
            Err(AginixError::BudgetExceeded)
        );
        assert_eq!(
            policy.validate_plans(&[plan("ok"), plan("ok")]),
            Err(AginixError::BudgetExceeded)
        );
    }

    #[test]
    fn response_estimate_is_bounded_by_bytes_not_characters() {
        let policy = AdmissionPolicy {
            max_response_bytes: 10,
            ..AdmissionPolicy::default()
        };
        assert!(!policy.response_fits(&[hit("123456789")], None));
    }

    #[test]
    fn bound_response_keeps_ranked_prefix_and_drops_oversized_answer() {
        let policy = AdmissionPolicy {
            max_response_bytes: 15,
            ..AdmissionPolicy::default()
        };
        let (hits, answer, truncated) = policy.bound_response(
            vec![hit("123"), hit("456789")],
            Some("answer that does not fit".into()),
        );

        assert_eq!(hits.len(), 1);
        assert!(answer.is_none());
        assert!(truncated);
        assert!(policy.response_fits(&hits, answer.as_deref()));
    }
}
