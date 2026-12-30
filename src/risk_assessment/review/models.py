"""Review-queue models for human adjudication of detections."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


class ReviewStatus(StrEnum):
    """Current state of a review item."""

    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    MODIFIED = "modified"


class ReviewDecision(StrEnum):
    """Adjudication actions a reviewer can take."""

    ACCEPT = "accept"
    REJECT = "reject"
    CHANGE_TYPE = "change_type"
    ADJUST_SPAN = "adjust_span"


@dataclass(frozen=True, slots=True)
class ReviewEvent:
    """One immutable adjudication event."""

    timestamp: str
    reviewer: str
    decision: ReviewDecision
    rationale: str = ""
    entity_type: str | None = None
    start: int | None = None
    end: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "timestamp": self.timestamp,
            "reviewer": self.reviewer,
            "decision": self.decision.value,
            "rationale": self.rationale,
            "entity_type": self.entity_type,
            "start": self.start,
            "end": self.end,
        }


@dataclass(frozen=True, slots=True)
class ReviewItem:
    """A detection span awaiting or having received human review."""

    id: str
    document_id: str
    text: str
    start: int
    end: int
    entity_type: str
    confidence: float | None
    status: ReviewStatus
    created_at: str
    updated_at: str
    reviewer: str | None = None
    rationale: str = ""
    history: tuple[ReviewEvent, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def span_text(self) -> str:
        """The currently selected text span."""
        return self.text[self.start : self.end]

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "document_id": self.document_id,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "entity_type": self.entity_type,
            "confidence": self.confidence,
            "status": self.status.value,
            "reviewer": self.reviewer,
            "rationale": self.rationale,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "history": [event.to_dict() for event in self.history],
            "metadata": self.metadata,
        }


@dataclass(frozen=True, slots=True)
class ReviewPolicy:
    """Selects which detections need human review.

    Attributes:
        max_confidence: Review detections at or below this confidence.
            Detections without a confidence are always reviewed.
        entity_types: Only review these types; ``None`` means all.
        sample_rate: Fraction of matching detections to review (0.0-1.0).
        seed: Seed for deterministic sampling.
    """

    max_confidence: float = 0.85
    entity_types: frozenset[str] | None = None
    sample_rate: float = 1.0
    seed: int = 0

    def __post_init__(self) -> None:
        if not 0.0 <= self.max_confidence <= 1.0:
            raise ValueError("max_confidence must be between 0 and 1")
        if not 0.0 <= self.sample_rate <= 1.0:
            raise ValueError("sample_rate must be between 0 and 1")
        if self.entity_types is not None:
            object.__setattr__(self, "entity_types", frozenset(self.entity_types))

    def should_review(self, entity_type: str, confidence: float | None, key: str) -> bool:
        """Return whether a detection should enter the review queue."""
        if self.entity_types is not None and entity_type not in self.entity_types:
            return False
        if confidence is not None and confidence > self.max_confidence:
            return False
        if self.sample_rate >= 1.0:
            return True
        if self.sample_rate <= 0.0:
            return False
        digest = hashlib.sha256(f"{self.seed}:{key}".encode()).digest()
        return int.from_bytes(digest[:8], "big") / 2**64 < self.sample_rate
