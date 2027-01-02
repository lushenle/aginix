from __future__ import annotations

import json

from app.extractors.deterministic import DeterministicExtractor
from app.models import ExtractedDocument, RawFetchedItem
from app.safe_http import SafeHTTPClient

_MAX_LLM_INPUT_CHARS = 16000


class OpenAILLMExtractor:
    """Optional OpenAI-compatible LLM extractor routed through SafeHTTPClient with automatic fallback."""

    def __init__(
        self,
        http: SafeHTTPClient,
        *,
        endpoint: str,
        model: str,
        api_key: str,
        fallback: DeterministicExtractor | None = None,
    ) -> None:
        self._http = http
        self._endpoint = endpoint.strip()
        self._model = model.strip()
        self._api_key = api_key.strip()
        self._fallback = fallback or DeterministicExtractor()

    def extract(self, item: RawFetchedItem) -> ExtractedDocument:
        base = self._fallback.extract(item)
        if not self._endpoint or not self._model or not self._api_key:
            base.llm_degraded = True
            return base
        if len(base.content) > _MAX_LLM_INPUT_CHARS:
            # Preserve full deterministic content rather than silently truncating via LLM.
            base.llm_degraded = True
            return base

        prompt = (
            "Clean noise from the document below and return strict JSON with keys: "
            '"title" (string), "content" (clean markdown string), "summary" (short string), '
            '"tags" (array of up to 5 short strings).\n\n'
            f"TITLE: {base.title}\n\nCONTENT:\n{base.content[:_MAX_LLM_INPUT_CHARS]}"
        )
        payload = {
            "model": self._model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": "You are a knowledge extraction engine. Output valid JSON only.",
                },
                {"role": "user", "content": prompt},
            ],
        }
        try:
            resp = self._http.post_json(
                self._endpoint,
                payload,
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Content-Type": "application/json",
                },
            )
            if resp.status_code < 200 or resp.status_code >= 300:
                base.llm_degraded = True
                return base
            outer = json.loads(resp.text)
            raw_content = outer["choices"][0]["message"]["content"]
            parsed = json.loads(raw_content)
            if not isinstance(parsed, dict):
                base.llm_degraded = True
                return base
            raw_title = parsed.get("title")
            clean_title = (raw_title.strip()[:200] if isinstance(raw_title, str) and raw_title.strip() else base.title)
            raw_body = parsed.get("content")
            clean_body = raw_body.strip() if isinstance(raw_body, str) else ""
            if not clean_body:
                base.llm_degraded = True
                return base
            meta = dict(base.metadata)
            raw_summary = parsed.get("summary")
            summary = raw_summary.strip() if isinstance(raw_summary, str) else ""
            if summary:
                meta["summary"] = summary[:400]
            tags = parsed.get("tags")
            if isinstance(tags, list):
                clean_tags = [str(t).strip() for t in tags if str(t).strip()][:5]
                if clean_tags:
                    meta["tags"] = ",".join(clean_tags)
            meta["extractor"] = "llm"
            return ExtractedDocument(
                external_id=base.external_id,
                source_url=base.source_url,
                title=clean_title or base.title,
                content=clean_body,
                folder_path=base.folder_path,
                metadata=meta,
                llm_degraded=False,
            )
        except Exception:
            base.llm_degraded = True
            return base
