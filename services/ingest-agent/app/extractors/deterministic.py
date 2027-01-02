from __future__ import annotations

import re
from html.parser import HTMLParser

from app.models import ExtractedDocument, RawFetchedItem

_SKIP_TAGS = frozenset({"script", "style", "nav", "footer", "noscript", "svg"})
_BLOCK_TAGS = frozenset({"p", "div", "section", "article", "li", "br", "h1", "h2", "h3", "h4", "h5", "h6", "tr"})


class _CleanHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self._in_h1 = False
        self.title_parts: list[str] = []
        self.h1_parts: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = True
        elif t == "h1":
            self._in_h1 = True
        if t in _BLOCK_TAGS:
            self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if t == "title":
            self._in_title = False
        elif t == "h1":
            self._in_h1 = False
        if t in _BLOCK_TAGS and self._skip_depth == 0:
            self.text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        if self._in_h1:
            self.h1_parts.append(data)
        if not self._in_title:
            self.text_parts.append(data)


def _clean_whitespace(text: str) -> str:
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    out: list[str] = []
    prev_empty = False
    for ln in lines:
        if not ln:
            if not prev_empty and out:
                out.append("")
            prev_empty = True
        else:
            out.append(ln)
            prev_empty = False
    return "\n".join(out).strip()


def _extract_markdown_title(content: str) -> str:
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    return ""


class DeterministicExtractor:
    """Zero-LLM deterministic extractor for HTML, Markdown, and plain text."""

    def extract(self, item: RawFetchedItem) -> ExtractedDocument:
        meta = dict(item.metadata)
        if item.content_type == "html":
            parser = _CleanHTMLParser()
            parser.feed(item.content)
            parser.close()
            title = (
                " ".join(parser.h1_parts).strip()
                or " ".join(parser.title_parts).strip()
                or item.title
            )
            body = _clean_whitespace("".join(parser.text_parts))
        else:
            md_title = _extract_markdown_title(item.content) if item.content_type == "md" else ""
            title = md_title or item.title
            body = _clean_whitespace(item.content)

        if not body:
            body = title
        return ExtractedDocument(
            external_id=item.external_id,
            source_url=item.source_url,
            title=title[:200] or item.external_id,
            content=body,
            folder_path=item.folder_path,
            metadata=meta,
            llm_degraded=False,
        )
