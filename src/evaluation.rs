use std::collections::BTreeSet;

use crate::{
    AgentRuntime, AginixError, QueryPlanner, Reranker, Retriever, SearchStatus, StopReason,
};

/// One offline search-quality evaluation case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationCase {
    /// Query sent to the runtime.
    pub query: String,
    /// Document IDs considered relevant for this query.
    pub expected_document_ids: Vec<String>,
}

impl EvaluationCase {
    /// Creates a case and removes duplicate expected document IDs.
    pub fn new<I, S>(query: impl Into<String>, expected_document_ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut expected = Vec::new();
        for document_id in expected_document_ids {
            let document_id = document_id.into();
            if !expected.contains(&document_id) {
                expected.push(document_id);
            }
        }
        Self {
            query: query.into(),
            expected_document_ids: expected,
        }
    }
}

/// Quality and lifecycle result for one evaluation case.
#[derive(Debug, Clone, PartialEq)]
pub struct EvaluationResult {
    /// Query evaluated.
    pub query: String,
    /// Expected relevant document IDs.
    pub expected_document_ids: Vec<String>,
    /// Document IDs returned by the runtime, in ranking order.
    pub returned_document_ids: Vec<String>,
    /// Runtime terminal status.
    pub status: SearchStatus,
    /// Runtime stop reason.
    pub stop_reason: StopReason,
    /// Fraction of expected documents returned.
    pub recall: f32,
    /// Reciprocal rank of the first expected document.
    pub reciprocal_rank: f32,
}

/// Aggregated results from an offline evaluation run.
#[derive(Debug, Clone, PartialEq)]
pub struct EvaluationReport {
    /// Per-case results in input order.
    pub results: Vec<EvaluationResult>,
    /// Mean case recall, or zero when no cases were supplied.
    pub mean_recall: f32,
    /// Mean reciprocal rank, or zero when no cases were supplied.
    pub mean_reciprocal_rank: f32,
    /// Number of cases with a completed runtime status.
    pub completed_cases: usize,
    /// Number of cases with a failed runtime status.
    pub failed_cases: usize,
}

/// Executes deterministic, local quality evaluations against a runtime.
#[derive(Debug, Default, Clone, Copy)]
pub struct Evaluator;

impl Evaluator {
    /// Creates an evaluator with no external state.
    pub fn new() -> Self {
        Self
    }

    /// Runs cases in input order and aggregates Recall/MRR metrics.
    pub fn evaluate<R, P, O>(
        &self,
        runtime: &AgentRuntime<R, P, O>,
        cases: &[EvaluationCase],
    ) -> Result<EvaluationReport, AginixError>
    where
        R: Retriever,
        P: QueryPlanner,
        O: Reranker,
    {
        let mut results = Vec::with_capacity(cases.len());
        for case in cases {
            let response = runtime.search(crate::SearchRequest::new(case.query.clone()))?;
            let returned_document_ids = response
                .hits
                .iter()
                .map(|hit| hit.document.id.clone())
                .collect::<Vec<_>>();
            let expected = case
                .expected_document_ids
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>();
            let found = expected
                .iter()
                .filter(|expected_id| {
                    returned_document_ids
                        .iter()
                        .any(|returned_id| returned_id == *expected_id)
                })
                .count();
            let recall = if expected.is_empty() {
                f32::from(returned_document_ids.is_empty())
            } else {
                found as f32 / expected.len() as f32
            };
            let reciprocal_rank = returned_document_ids
                .iter()
                .position(|document_id| expected.contains(document_id.as_str()))
                .map_or(0.0, |position| 1.0 / (position + 1) as f32);
            results.push(EvaluationResult {
                query: case.query.clone(),
                expected_document_ids: case.expected_document_ids.clone(),
                returned_document_ids,
                status: response.status,
                stop_reason: response.stop_reason,
                recall,
                reciprocal_rank,
            });
        }

        let case_count = results.len();
        let mean_recall = if case_count == 0 {
            0.0
        } else {
            results.iter().map(|result| result.recall).sum::<f32>() / case_count as f32
        };
        let mean_reciprocal_rank = if case_count == 0 {
            0.0
        } else {
            results
                .iter()
                .map(|result| result.reciprocal_rank)
                .sum::<f32>()
                / case_count as f32
        };
        let completed_cases = results
            .iter()
            .filter(|result| result.status == SearchStatus::Completed)
            .count();
        let failed_cases = results
            .iter()
            .filter(|result| result.status == SearchStatus::Failed)
            .count();

        Ok(EvaluationReport {
            results,
            mean_recall,
            mean_reciprocal_rank,
            completed_cases,
            failed_cases,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentRuntime, Document, MemoryRetrieverBuilder};

    #[test]
    fn evaluator_reports_recall_and_reciprocal_rank() {
        let runtime = AgentRuntime::new(
            MemoryRetrieverBuilder::new()
                .document(Document::new("rust", "Rust", "memory safety"))
                .document(Document::new("agent", "Agent", "query planning"))
                .build(),
        );
        let report = Evaluator::new()
            .evaluate(
                &runtime,
                &[EvaluationCase::new("rust", ["rust", "missing"])],
            )
            .unwrap();

        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].returned_document_ids, vec!["rust"]);
        assert_eq!(report.results[0].recall, 0.5);
        assert_eq!(report.results[0].reciprocal_rank, 1.0);
        assert_eq!(report.mean_recall, 0.5);
        assert_eq!(report.mean_reciprocal_rank, 1.0);
    }

    #[test]
    fn evaluator_handles_empty_cases_without_running_the_runtime() {
        let runtime = AgentRuntime::new(MemoryRetrieverBuilder::new().build());
        let report = Evaluator::new().evaluate(&runtime, &[]).unwrap();

        assert!(report.results.is_empty());
        assert_eq!(report.mean_recall, 0.0);
        assert_eq!(report.mean_reciprocal_rank, 0.0);
    }
}
