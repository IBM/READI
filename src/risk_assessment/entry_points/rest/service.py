"""Async detection service: wraps the synchronous READIAnalyzer for FastAPI.

The READIAnalyzer is CPU-bound (NER model inference takes seconds per
document).  This service offloads it to a thread pool with a configurable
concurrency limit so that the FastAPI event loop stays responsive while
multiple detection requests run in parallel.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING

from risk_assessment.entry_points.rest.schemas import (
    BatchDocumentResult,
    BatchResponse,
    DetectionResponse,
    EntityResponse,
    RedactionResponse,
    StreamChunkEvent,
    StreamDoneEvent,
)
from risk_assessment.entry_points.rest.streaming import (
    DEFAULT_TRAILING_WINDOW,
    DetectedSpan,
    StreamingRedactor,
    StreamSegment,
)
from risk_assessment.masking.actions import redact_factory, synthetic_substitution_factory, tagging_factory

if TYPE_CHECKING:
    from risk_assessment.readi.analyzer import READIAnalyzer


class AsyncDetectionService:
    """Thread-pool-backed async wrapper around READIAnalyzer.

    Args:
        analyzer: The (synchronous) READIAnalyzer instance to wrap.
        max_concurrency: Maximum number of detection requests processed
            simultaneously.  Additional requests queue until a slot frees.
    """

    def __init__(self, analyzer: READIAnalyzer, max_concurrency: int = 4) -> None:
        self._analyzer = analyzer
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._actions = {
            "redact": redact_factory(),
            "tag": tagging_factory(),
            "synthetic": synthetic_substitution_factory(),
        }

    async def detect(self, text: str) -> DetectionResponse:
        """Detect entities in text without blocking the event loop.

        Args:
            text: The text to analyse.

        Returns:
            A :class:`DetectionResponse` with detected entities and counts.
        """
        async with self._semaphore:
            entities = await asyncio.get_event_loop().run_in_executor(None, self._analyzer.detect, text)

        return self._to_detection_response(text, entities)

    async def redact(self, text: str, action: str = "redact") -> RedactionResponse:
        """Detect and mask entities in text.

        Args:
            text: The text to process.
            action: Masking action name ("redact", "tag", or "synthetic").

        Returns:
            A :class:`RedactionResponse` with the masked text and entity details.
        """
        detection = await self.detect(text)

        mask_fn = self._actions.get(action, self._actions["redact"])
        masked_text = text
        for entity in reversed(detection.entities):
            replacement = mask_fn(entity.entity_type, entity.text)
            masked_text = masked_text[: entity.start] + replacement + masked_text[entity.end :]

        return RedactionResponse(
            masked_text=masked_text,
            entities=detection.entities,
            entity_counts=detection.entity_counts,
        )

    async def redact_stream(
        self,
        chunks: AsyncIterator[str],
        *,
        action: str = "redact",
        trailing_window: int = DEFAULT_TRAILING_WINDOW,
    ) -> AsyncIterator[tuple[str, str]]:
        """Redact a stream of text, yielding ``(event, json)`` SSE pairs.

        ``chunk`` events carry redacted segments as soon as they are safe;
        the final ``done`` event carries the authoritative full redaction
        and detection report.

        Args:
            chunks: Async iterator of incoming text chunks.
            action: Masking action name ("redact", "tag", or "synthetic").
            trailing_window: Characters held back while entities complete.

        Raises:
            ValueError: If ``action`` is not a known masking action.
        """
        mask_fn = self._actions.get(action)
        if mask_fn is None:
            raise ValueError(f"Unknown action: {action}")

        redactor = StreamingRedactor(self._detect_spans, mask_fn, trailing_window=trailing_window)

        async for chunk in chunks:
            async with self._semaphore:
                segments = await asyncio.get_event_loop().run_in_executor(None, redactor.feed, chunk)
            for segment in segments:
                yield "chunk", self._chunk_event(segment).model_dump_json()

        async with self._semaphore:
            final_segments = await asyncio.get_event_loop().run_in_executor(None, redactor.finish)
        for segment in final_segments:
            yield "chunk", self._chunk_event(segment).model_dump_json()

        entities = [self._span_response(span) for span in redactor.entities]
        counts: dict[str, int] = {}
        for entity in entities:
            counts[entity.entity_type] = counts.get(entity.entity_type, 0) + 1
        done = StreamDoneEvent(
            masked_text=redactor.masked_text,
            entities=entities,
            entity_counts=dict(sorted(counts.items(), key=lambda item: -item[1])),
            total=len(entities),
            chunks=redactor.chunk_count,
        )
        yield "done", done.model_dump_json()

    def _detect_spans(self, text: str) -> list[DetectedSpan]:
        """Run the analyzer and convert entities to stream spans."""
        return [
            DetectedSpan(
                entity_type=entity.entity_type,
                start=entity.start,
                end=entity.end,
                confidence=entity.confidence,
                sources=tuple(sorted(entity.source)) if entity.source else (),
                text=text[entity.start : entity.end],
            )
            for entity in self._analyzer.detect(text)
        ]

    def _chunk_event(self, segment: StreamSegment) -> StreamChunkEvent:
        """Convert a stream segment to its SSE payload."""
        return StreamChunkEvent(
            index=segment.index,
            start=segment.start,
            end=segment.end,
            masked_text=segment.masked_text,
            entities=[self._span_response(span) for span in segment.entities],
        )

    @staticmethod
    def _span_response(span: DetectedSpan) -> EntityResponse:
        """Convert a stream span to the API entity schema."""
        return EntityResponse(
            entity_type=span.entity_type,
            text=span.text,
            start=span.start,
            end=span.end,
            confidence=span.confidence,
            sources=list(span.sources),
        )

    async def batch(self, documents: list[dict[str, str]]) -> BatchResponse:
        """Process multiple documents concurrently.

        Args:
            documents: List of ``{"id": ..., "text": ...}`` dicts.

        Returns:
            A :class:`BatchResponse` with per-document results.
        """
        tasks = [self._detect_one(doc) for doc in documents]
        results = await asyncio.gather(*tasks)

        total_entities = sum(len(r.entities) for r in results if r.error is None)
        errors = sum(1 for r in results if r.error is not None)

        return BatchResponse(
            results=results,
            total_documents=len(results),
            total_entities=total_entities,
            errors=errors,
        )

    async def _detect_one(self, doc: dict[str, str]) -> BatchDocumentResult:
        """Detect entities in a single batch document, capturing errors."""
        try:
            detection = await self.detect(doc["text"])
            return BatchDocumentResult(
                id=doc["id"],
                entities=detection.entities,
                entity_counts=detection.entity_counts,
            )
        except Exception as e:
            return BatchDocumentResult(id=doc["id"], entities=[], entity_counts={}, error=str(e))

    def _to_detection_response(self, text: str, entities: list) -> DetectionResponse:
        """Convert analyzer output to the API response schema."""
        responses = [
            EntityResponse(
                entity_type=e.entity_type,
                text=text[e.start : e.end],
                start=e.start,
                end=e.end,
                confidence=e.confidence,
                sources=sorted(e.source) if e.source else [],
            )
            for e in entities
        ]
        counts: dict[str, int] = {}
        for e in responses:
            counts[e.entity_type] = counts.get(e.entity_type, 0) + 1
        return DetectionResponse(
            entities=responses,
            entity_counts=dict(sorted(counts.items(), key=lambda item: -item[1])),
            total=len(responses),
        )
