from __future__ import annotations

from typing import Protocol

from app.models import ExtractedDocument, RawFetchedItem


class DocumentExtractor(Protocol):
    def extract(self, item: RawFetchedItem) -> ExtractedDocument: ...
