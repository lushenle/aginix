use std::sync::RwLock;

use crate::{
    AginixError, AsyncRetriever, BoxFuture, CancellationToken, Document, Result, Retriever,
    SearchHit, SearchRequest,
};

/// A thread-safe, dependency-free lexical retriever for local development and tests.
#[derive(Debug, Default)]
pub struct MemoryRetriever {
    documents: RwLock<Vec<Document>>,
    title_boost: f32,
}

impl MemoryRetriever {
    /// Creates an empty retriever with a title boost of two.
    pub fn new() -> Self {
        Self {
            documents: RwLock::new(Vec::new()),
            title_boost: 2.0,
        }
    }

    /// Adds a document. Existing documents with the same id are replaced.
    pub fn upsert(&self, document: Document) {
        let mut documents = self
            .documents
            .write()
            .expect("memory retriever lock poisoned");
        if let Some(existing) = documents.iter_mut().find(|item| item.id == document.id) {
            *existing = document;
        } else {
            documents.push(document);
        }
    }

    /// Adds multiple documents.
    pub fn extend<I>(&self, documents: I)
    where
        I: IntoIterator<Item = Document>,
    {
        for document in documents {
            self.upsert(document);
        }
    }

    fn score(&self, document: &Document, terms: &[String]) -> f32 {
        let title = tokenize(&document.title);
        let content = tokenize(&document.content);
        terms.iter().fold(0.0, |score, term| {
            let title_matches = title.iter().filter(|item| *item == term).count() as f32;
            let content_matches = content.iter().filter(|item| *item == term).count() as f32;
            score + title_matches * self.title_boost + content_matches
        })
    }
}

impl Retriever for MemoryRetriever {
    fn search(&self, request: &SearchRequest) -> Result<Vec<SearchHit>> {
        let terms = tokenize(&request.query);
        if terms.is_empty() {
            return Ok(Vec::new());
        }

        let documents = self
            .documents
            .read()
            .expect("memory retriever lock poisoned");
        let mut hits: Vec<_> = documents
            .iter()
            .filter_map(|document| {
                let score = self.score(document, &terms);
                (score > 0.0).then(|| SearchHit {
                    document: document.clone(),
                    score,
                    matched_query: request.query.clone(),
                    provenance: crate::HitProvenance {
                        backend: "memory".into(),
                        index_version: None,
                        matched_queries: vec![request.query.clone()],
                    },
                })
            })
            .collect();
        hits.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| left.document.id.cmp(&right.document.id))
        });
        hits.truncate(request.limit.max(1));
        Ok(hits)
    }
}

impl AsyncRetriever for MemoryRetriever {
    fn search<'a>(
        &'a self,
        request: &'a SearchRequest,
        token: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Vec<SearchHit>>> {
        let result = if token.is_cancelled() {
            Err(AginixError::Cancelled)
        } else {
            Retriever::search(self, request)
        };
        Box::pin(async move { result })
    }
}

/// Builder for [`MemoryRetriever`].
#[derive(Debug, Default)]
pub struct MemoryRetrieverBuilder {
    documents: Vec<Document>,
    title_boost: f32,
}

impl MemoryRetrieverBuilder {
    /// Creates a builder with the default title boost.
    pub fn new() -> Self {
        Self {
            documents: Vec::new(),
            title_boost: 2.0,
        }
    }

    /// Adds a document to the initial index.
    pub fn document(mut self, document: Document) -> Self {
        self.documents.push(document);
        self
    }

    /// Sets the title match multiplier.
    pub fn title_boost(mut self, title_boost: f32) -> Self {
        self.title_boost = title_boost.max(0.0);
        self
    }

    /// Builds the retriever.
    pub fn build(self) -> MemoryRetriever {
        let retriever = MemoryRetriever {
            documents: RwLock::new(Vec::new()),
            title_boost: self.title_boost,
        };
        retriever.extend(self.documents);
        retriever
    }
}

fn tokenize(text: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut ascii_word = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            ascii_word.push(character.to_ascii_lowercase());
        } else {
            if !ascii_word.is_empty() {
                terms.push(std::mem::take(&mut ascii_word));
            }
            if !character.is_ascii_whitespace() && !character.is_ascii_punctuation() {
                terms.push(character.to_string());
            }
        }
    }
    if !ascii_word.is_empty() {
        terms.push(ascii_word);
    }
    terms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_matches_are_boosted() {
        let retriever = MemoryRetrieverBuilder::new()
            .document(Document::new("content", "Guide", "Rust search"))
            .document(Document::new("title", "Rust Search", "A short note"))
            .build();

        let hits = Retriever::search(&retriever, &SearchRequest::new("rust search")).unwrap();
        assert_eq!(hits[0].document.id, "title");
    }

    #[test]
    fn upsert_replaces_by_id() {
        let retriever = MemoryRetriever::new();
        retriever.upsert(Document::new("doc", "Old", "old"));
        retriever.upsert(Document::new("doc", "New", "rust"));

        let hits = Retriever::search(&retriever, &SearchRequest::new("rust")).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].document.title, "New");
    }
}
