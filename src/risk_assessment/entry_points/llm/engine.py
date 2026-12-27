"""Synchronous redaction engine for LLM ingestion adapters.

Document ingestion is batch-oriented, so the engine runs the asynchronous
detection service on a private event loop per batch and returns plain
dataclasses.  The analyzer (the expensive part) is created once and reused;
the service is created per batch so its concurrency primitives always belong
to the loop that runs them.
"""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from risk_assessment.readi.analyzer import READIAnalyzer

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class EntitySpan:
    """A redacted entity with its offsets in the original text."""

    entity_type: str
    text: str
    start: int
    end: int
    confidence: float | None = None
    sources: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Outcome of redacting one document."""

    text: str
    masked_text: str
    entities: tuple[EntitySpan, ...]
    entity_counts: dict[str, int]

    @property
    def total(self) -> int:
        """Number of redacted entities."""
        return len(self.entities)


class RedactionEngine:
    """Synchronous facade over ``AsyncDetectionService``.

    Args:
        detection_type: ``"phi"`` or ``"pii"`` detection profile.
        action: Masking action (``"redact"``, ``"tag"`` or ``"synthetic"``).
        analyzer: Optional pre-built ``READIAnalyzer`` (or compatible test
            double).  Created lazily from ``detection_type`` when omitted.
    """

    def __init__(
        self,
        *,
        detection_type: str = "phi",
        action: str = "redact",
        analyzer: Any = None,
    ) -> None:
        if detection_type not in {"phi", "pii"}:
            raise ValueError(f"detection_type must be 'phi' or 'pii', got {detection_type!r}")
        if action not in {"redact", "tag", "synthetic"}:
            raise ValueError(f"action must be 'redact', 'tag' or 'synthetic', got {action!r}")
        self.detection_type = detection_type
        self.action = action
        self._analyzer = analyzer

    def _get_analyzer(self) -> READIAnalyzer:
        if self._analyzer is None:
            from risk_assessment.readi.analyzer import READIAnalyzer

            kind = READIAnalyzer.DetectionType.PII if self.detection_type == "pii" else READIAnalyzer.DetectionType.PHI
            self._analyzer = READIAnalyzer(detection_type=kind)
        return self._analyzer

    def _make_service(self) -> Any:
        from risk_assessment.entry_points.rest.service import AsyncDetectionService

        return AsyncDetectionService(self._get_analyzer())

    def redact_text(self, text: str) -> RedactionResult:
        """Redact a single document."""
        return self.redact_texts([text])[0]

    def redact_texts(self, texts: Sequence[str]) -> list[RedactionResult]:
        """Redact a batch of documents, preserving order."""
        if not texts:
            return []
        return _run_sync(self._redact_batch(list(texts)))

    async def _redact_batch(self, texts: list[str]) -> list[RedactionResult]:
        service = self._make_service()
        responses = await asyncio.gather(*(service.redact(text, self.action) for text in texts))
        results = []
        for text, response in zip(texts, responses, strict=True):
            entities = tuple(
                EntitySpan(
                    entity_type=entity.entity_type,
                    text=entity.text,
                    start=entity.start,
                    end=entity.end,
                    confidence=entity.confidence,
                    sources=tuple(entity.sources),
                )
                for entity in response.entities
            )
            results.append(
                RedactionResult(
                    text=text,
                    masked_text=response.masked_text,
                    entities=entities,
                    entity_counts=dict(response.entity_counts),
                )
            )
        return results


def _run_sync(coroutine: Coroutine[Any, Any, _T]) -> _T:
    """Run ``coroutine`` to completion from synchronous code.

    Uses ``asyncio.run`` when no loop is running.  Inside a running loop
    (for example a Jupyter notebook) the coroutine is executed on a
    short-lived thread with its own loop so the caller's loop is not
    re-entered.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(lambda: asyncio.run(coroutine))
        return future.result()
