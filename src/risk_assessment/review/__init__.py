"""Human review and active-learning loop for detections.

The review queue collects low-confidence or high-impact spans, records
immutable adjudication decisions, and exports accepted examples for
recognizer training and evaluation.

Typical usage::

    from risk_assessment.review import ReviewPolicy, ReviewQueue

    queue = ReviewQueue()
    queue.add_from_entities("doc-1", text, detections, policy=ReviewPolicy(max_confidence=0.7))
    queue.adjudicate("review-000001", "accept", reviewer="alice", rationale="confirmed")
"""

from __future__ import annotations

from typing import Any

from risk_assessment.review.models import (
    ReviewDecision,
    ReviewEvent,
    ReviewItem,
    ReviewPolicy,
    ReviewStatus,
)
from risk_assessment.review.queue import ReviewQueue

__all__ = [
    "ReviewDecision",
    "ReviewEvent",
    "ReviewItem",
    "ReviewPolicy",
    "ReviewQueue",
    "ReviewStatus",
]


def __getattr__(name: str) -> Any:
    """Load the HTTP API on demand."""
    if name in {"app", "create_review_app"}:
        from risk_assessment.review.api import app, create_review_app

        return create_review_app if name == "create_review_app" else app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
