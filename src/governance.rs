use std::collections::BTreeMap;

use crate::{
    observability::{redact_doc_identifier, redact_query_identifier},
    AginixError, Citation, Document, Result, SearchHit,
};

/// Non-sensitive chunk provenance metadata keys retained by default in production governance.
pub(crate) const CHUNK_PROVENANCE_METADATA_KEYS: [&str; 3] =
    ["parent_document_id", "chunk_index", "heading_path"];

/// Sensitivity classification attached to retrieved content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DataSensitivity {
    /// Content approved for unrestricted distribution.
    Public,
    /// Content restricted to the owning application or tenant.
    Internal,
    /// Content requiring an explicit approved data scope.
    Confidential,
    /// Highly protected content that must not cross an approved boundary by default.
    Restricted,
}

/// Field projection and classification policy applied before response or synthesis delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataGovernancePolicy {
    /// Highest document sensitivity allowed to cross this policy boundary.
    pub max_document_sensitivity: DataSensitivity,
    /// Whether document content may be passed to a response or synthesizer.
    pub allow_document_content: bool,
    /// Maximum UTF-8 byte length retained for one document content field.
    pub max_content_bytes: usize,
    /// Whether all metadata keys are allowed. Set false for an explicit allowlist.
    pub allow_all_metadata: bool,
    /// Metadata keys allowed when allow_all_metadata is false.
    pub allowed_metadata_keys: Vec<String>,
    /// Maximum UTF-8 byte length retained for all metadata values of one document.
    pub max_metadata_bytes: usize,
    /// Whether query provenance is replaced with one-way fingerprints.
    pub redact_query_provenance: bool,
    /// Whether source document identifiers are replaced with one-way fingerprints.
    pub redact_source_ids: bool,
}

impl Default for DataGovernancePolicy {
    fn default() -> Self {
        Self {
            max_document_sensitivity: DataSensitivity::Restricted,
            allow_document_content: true,
            max_content_bytes: 256 * 1024,
            allow_all_metadata: true,
            allowed_metadata_keys: Vec::new(),
            max_metadata_bytes: 64 * 1024,
            redact_query_provenance: false,
            redact_source_ids: false,
        }
    }
}

impl DataGovernancePolicy {
    /// Returns a restrictive starting policy for a production delivery boundary.
    pub fn production_strict() -> Self {
        Self {
            max_document_sensitivity: DataSensitivity::Confidential,
            allow_document_content: true,
            max_content_bytes: 32 * 1024,
            allow_all_metadata: false,
            allowed_metadata_keys: vec![
                "source".into(),
                "title".into(),
                "parent_document_id".into(),
                "chunk_index".into(),
                "heading_path".into(),
            ],
            max_metadata_bytes: 4 * 1024,
            redact_query_provenance: true,
            redact_source_ids: true,
        }
    }

    /// Validates projection bounds before a runtime is built.
    pub fn validate(&self) -> Result<()> {
        if self.max_content_bytes == 0 || self.max_metadata_bytes == 0 {
            return Err(AginixError::InvalidRequest(
                "data governance limits must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Projects all hits or fails closed on an over-classified document.
    pub fn project_hits(&self, hits: Vec<SearchHit>) -> Result<Vec<SearchHit>> {
        hits.into_iter().map(|hit| self.project_hit(hit)).collect()
    }

    /// Projects citation identifiers using the same source-id policy as search hits.
    pub fn project_citations(&self, citations: Vec<Citation>) -> Vec<Citation> {
        citations
            .into_iter()
            .map(|mut citation| {
                if self.redact_source_ids {
                    citation.document_id = redact_doc_identifier(&citation.document_id);
                }
                citation
            })
            .collect()
    }

    /// Projects generated answer text to the same bounded content policy used by synthesis.
    pub fn project_answer(&self, answer: Option<String>) -> Option<String> {
        answer.map(|value| truncate_utf8(&value, self.max_content_bytes))
    }

    /// Projects one hit before it enters synthesis or the public response.
    pub fn project_hit(&self, mut hit: SearchHit) -> Result<SearchHit> {
        if hit.document.sensitivity > self.max_document_sensitivity {
            return Err(AginixError::Unauthorized);
        }
        hit.document = self.project_document(&hit.document);
        if self.redact_query_provenance {
            hit.matched_query = redact_query_identifier(&hit.matched_query);
            hit.provenance.matched_queries = hit
                .provenance
                .matched_queries
                .iter()
                .map(|query| redact_query_identifier(query))
                .collect();
        }
        Ok(hit)
    }

    fn project_document(&self, document: &Document) -> Document {
        let mut projected = document.clone();
        projected.source_url = crate::model::sanitize_https_source_url(projected.source_url);
        if self.redact_source_ids {
            projected.id = redact_doc_identifier(&projected.id);
        }
        if !self.allow_document_content {
            projected.content.clear();
        } else {
            projected.content = truncate_utf8(&projected.content, self.max_content_bytes);
        }

        let mut metadata = BTreeMap::new();
        let mut metadata_bytes = 0usize;
        for (key, value) in &document.metadata {
            if !self.allow_document_content && key == "heading_path" {
                continue;
            }
            if !self.allow_all_metadata
                && !self.allowed_metadata_keys.iter().any(|item| item == key)
            {
                continue;
            }
            let remaining = self
                .max_metadata_bytes
                .saturating_sub(metadata_bytes)
                .saturating_sub(key.len());
            if remaining == 0 {
                break;
            }
            let candidate_value;
            let effective_value = if self.redact_source_ids && key == "parent_document_id" {
                candidate_value = redact_doc_identifier(value);
                candidate_value.as_str()
            } else {
                value.as_str()
            };
            let projected_value = truncate_utf8(effective_value, remaining);
            metadata_bytes = metadata_bytes
                .saturating_add(key.len())
                .saturating_add(projected_value.len());
            metadata.insert(key.clone(), projected_value);
        }
        projected.metadata = metadata;
        projected
    }
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HitProvenance, SearchHit};

    fn hit(document: Document) -> SearchHit {
        SearchHit {
            document,
            score: 1.0,
            matched_query: "secret query".into(),
            provenance: HitProvenance {
                backend: "memory".into(),
                index_version: Some("v1".into()),
                matched_queries: vec!["secret query".into()],
            },
        }
    }

    #[test]
    fn strict_policy_projects_fields_and_query_provenance() {
        let document = Document::new("doc-1", "Title", "0123456789")
            .with_sensitivity(DataSensitivity::Confidential)
            .with_metadata("source", "approved")
            .with_metadata("secret", "must not cross");
        let projected = DataGovernancePolicy {
            max_document_sensitivity: DataSensitivity::Confidential,
            allow_document_content: true,
            max_content_bytes: 5,
            allow_all_metadata: false,
            allowed_metadata_keys: vec!["source".into()],
            max_metadata_bytes: 32,
            redact_query_provenance: true,
            redact_source_ids: true,
        }
        .project_hit(hit(document))
        .unwrap();

        assert_eq!(projected.document.content, "01234");
        assert_ne!(projected.document.id, "doc-1");
        assert_eq!(projected.document.metadata.len(), 1);
        assert_eq!(
            projected
                .document
                .metadata
                .get("source")
                .map(String::as_str),
            Some("approved")
        );
        assert!(!format!("{projected:?}").contains("must not cross"));
        assert_eq!(projected.matched_query.len(), 34);
        assert!(!projected.matched_query.contains("secret query"));
    }

    #[test]
    fn strict_policy_rejects_overclassified_documents() {
        let document = Document::new("doc-1", "Title", "restricted")
            .with_sensitivity(DataSensitivity::Restricted);
        assert_eq!(
            DataGovernancePolicy::production_strict().project_hit(hit(document)),
            Err(AginixError::Unauthorized)
        );
    }

    #[test]
    fn production_strict_preserves_chunk_provenance_keys_and_strips_unallowlisted_metadata() {
        let document = Document::new("doc-parent-42", "Refund Guide", "Chunk body text")
            .with_sensitivity(DataSensitivity::Internal)
            .with_metadata("source", "kb")
            .with_metadata("parent_document_id", "doc-parent-42")
            .with_metadata("chunk_index", "3")
            .with_metadata("heading_path", "Guide > Troubleshooting")
            .with_metadata("internal_secret", "do-not-expose");

        let projected = DataGovernancePolicy::production_strict()
            .project_hit(hit(document))
            .expect("internal document should pass production_strict");

        assert_eq!(
            projected
                .document
                .metadata
                .get("source")
                .map(String::as_str),
            Some("kb")
        );
        assert_eq!(
            projected
                .document
                .metadata
                .get("parent_document_id")
                .map(String::as_str),
            Some(projected.document.id.as_str())
        );
        assert_ne!(
            projected
                .document
                .metadata
                .get("parent_document_id")
                .map(String::as_str),
            Some("doc-parent-42")
        );
        assert_eq!(
            projected
                .document
                .metadata
                .get("chunk_index")
                .map(String::as_str),
            Some("3")
        );
        assert_eq!(
            projected
                .document
                .metadata
                .get("heading_path")
                .map(String::as_str),
            Some("Guide > Troubleshooting")
        );
        assert!(!projected.document.metadata.contains_key("internal_secret"));
    }

    #[test]
    fn disallowing_document_content_strips_heading_path_while_preserving_other_chunk_provenance() {
        let document = Document::new("doc-parent-42", "Refund Guide", "Sensitive chunk body")
            .with_sensitivity(DataSensitivity::Internal)
            .with_metadata("source", "kb")
            .with_metadata("parent_document_id", "doc-parent-42")
            .with_metadata("chunk_index", "3")
            .with_metadata("heading_path", "Confidential > Salary Bands");

        let mut strict_no_content = DataGovernancePolicy::production_strict();
        strict_no_content.allow_document_content = false;
        let projected = strict_no_content
            .project_hit(hit(document.clone()))
            .expect("internal document should pass strict policy with content disabled");

        assert!(projected.document.content.is_empty());
        assert!(
            !projected.document.metadata.contains_key("heading_path"),
            "heading_path must be stripped when allow_document_content is false even if allowlisted"
        );
        assert_eq!(
            projected
                .document
                .metadata
                .get("parent_document_id")
                .map(String::as_str),
            Some(projected.document.id.as_str())
        );
        assert_ne!(
            projected
                .document
                .metadata
                .get("parent_document_id")
                .map(String::as_str),
            Some("doc-parent-42")
        );
        assert_eq!(
            projected
                .document
                .metadata
                .get("chunk_index")
                .map(String::as_str),
            Some("3")
        );

        let allow_all_no_content = DataGovernancePolicy {
            allow_document_content: false,
            ..DataGovernancePolicy::default()
        };
        let projected_all = allow_all_no_content.project_hit(hit(document)).unwrap();
        assert!(!projected_all.document.metadata.contains_key("heading_path"));
    }

    #[test]
    fn production_strict_preserves_space_folder_and_sanitizes_source_url() {
        let policy = DataGovernancePolicy::production_strict();
        let doc = Document::new("doc-1", "Guide", "Body")
            .with_space_id("sp_backend")
            .with_folder_id("fld_pg")
            .with_source_url("https://github.com/lushenle/aginix/blob/master/README.md");
        let projected = policy.project_hit(hit(doc)).unwrap();
        assert_eq!(projected.document.space_id.as_deref(), Some("sp_backend"));
        assert_eq!(projected.document.folder_id.as_deref(), Some("fld_pg"));
        assert_eq!(
            projected.document.source_url.as_deref(),
            Some("https://github.com/lushenle/aginix/blob/master/README.md")
        );

        let mut unsafe_doc = Document::new("doc-2", "Bad", "Body");
        unsafe_doc.source_url = Some("javascript:alert(1)".into());
        let projected_unsafe = policy.project_hit(hit(unsafe_doc)).unwrap();
        assert_eq!(projected_unsafe.document.source_url, None);
    }
}
