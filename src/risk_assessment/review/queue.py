"""Thread-safe review queue with immutable adjudication history."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any

from risk_assessment.review.models import (
    ReviewDecision,
    ReviewEvent,
    ReviewItem,
    ReviewPolicy,
    ReviewStatus,
    utc_now_iso,
)


class ReviewQueue:
    """In-memory review queue with optional JSON persistence.

    Adjudications append immutable events; the item's current state is
    updated, but prior decisions remain in ``history``.
    """

    def __init__(self) -> None:
        self._items: dict[str, ReviewItem] = {}
        self._counter = 0
        self._lock = threading.RLock()

    def add_item(
        self,
        document_id: str,
        text: str,
        *,
        start: int,
        end: int,
        entity_type: str,
        confidence: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ReviewItem:
        """Add a detection span to the queue."""
        if not document_id:
            raise ValueError("document_id must not be empty")
        if not entity_type:
            raise ValueError("entity_type must not be empty")
        if not 0 <= start < end <= len(text):
            raise ValueError("span must satisfy 0 <= start < end <= len(text)")

        with self._lock:
            self._counter += 1
            now = utc_now_iso()
            item = ReviewItem(
                id=f"review-{self._counter:06d}",
                document_id=document_id,
                text=text,
                start=start,
                end=end,
                entity_type=entity_type,
                confidence=confidence,
                status=ReviewStatus.PENDING,
                created_at=now,
                updated_at=now,
                metadata=dict(metadata or {}),
            )
            self._items[item.id] = item
            return item

    def add_from_entities(
        self,
        document_id: str,
        text: str,
        entities: Iterable[Any],
        *,
        policy: ReviewPolicy | None = None,
    ) -> list[ReviewItem]:
        """Add detections that match ``policy`` to the queue.

        ``entities`` may be objects with ``entity_type``, ``start``, ``end``
        and optional ``confidence`` attributes, or mappings with those keys.
        """
        policy = policy or ReviewPolicy()
        created = []
        for entity in entities:
            if isinstance(entity, dict):
                entity_type = entity.get("entity_type")
                start = entity.get("start")
                end = entity.get("end")
                confidence = entity.get("confidence")
            else:
                entity_type = getattr(entity, "entity_type", None)
                start = getattr(entity, "start", None)
                end = getattr(entity, "end", None)
                confidence = getattr(entity, "confidence", None)
            if entity_type is None or start is None or end is None:
                continue
            key = f"{document_id}:{start}:{end}:{entity_type}"
            if not policy.should_review(str(entity_type), confidence, key):
                continue
            created.append(
                self.add_item(
                    document_id,
                    text,
                    start=int(start),
                    end=int(end),
                    entity_type=str(entity_type),
                    confidence=confidence,
                )
            )
        return created

    def get(self, item_id: str) -> ReviewItem | None:
        """Return an item by id."""
        with self._lock:
            return self._items.get(item_id)

    def list_items(
        self,
        *,
        status: ReviewStatus | str | None = None,
        entity_type: str | None = None,
        document_id: str | None = None,
    ) -> list[ReviewItem]:
        """List items, optionally filtered."""
        status_value = ReviewStatus(status) if status is not None else None
        with self._lock:
            items = list(self._items.values())
        return [
            item
            for item in items
            if (status_value is None or item.status is status_value)
            and (entity_type is None or item.entity_type == entity_type)
            and (document_id is None or item.document_id == document_id)
        ]

    def adjudicate(
        self,
        item_id: str,
        decision: ReviewDecision | str,
        *,
        reviewer: str,
        rationale: str = "",
        entity_type: str | None = None,
        start: int | None = None,
        end: int | None = None,
    ) -> ReviewItem:
        """Apply a reviewer decision and append it to the item's history."""
        if not reviewer or not reviewer.strip():
            raise ValueError("reviewer must not be empty")
        decision = ReviewDecision(decision)

        with self._lock:
            item = self._items.get(item_id)
            if item is None:
                raise KeyError(item_id)

            new_start, new_end = item.start, item.end
            new_entity_type = item.entity_type
            if decision is ReviewDecision.CHANGE_TYPE:
                if not entity_type:
                    raise ValueError("entity_type is required for change_type")
                new_entity_type = entity_type
            elif decision is ReviewDecision.ADJUST_SPAN:
                if start is None or end is None:
                    raise ValueError("start and end are required for adjust_span")
                if not 0 <= start < end <= len(item.text):
                    raise ValueError("span must satisfy 0 <= start < end <= len(text)")
                new_start, new_end = start, end

            status = {
                ReviewDecision.ACCEPT: ReviewStatus.ACCEPTED,
                ReviewDecision.REJECT: ReviewStatus.REJECTED,
                ReviewDecision.CHANGE_TYPE: ReviewStatus.MODIFIED,
                ReviewDecision.ADJUST_SPAN: ReviewStatus.MODIFIED,
            }[decision]

            now = utc_now_iso()
            event = ReviewEvent(
                timestamp=now,
                reviewer=reviewer,
                decision=decision,
                rationale=rationale,
                entity_type=new_entity_type,
                start=new_start,
                end=new_end,
            )
            updated = replace(
                item,
                entity_type=new_entity_type,
                start=new_start,
                end=new_end,
                status=status,
                reviewer=reviewer,
                rationale=rationale,
                updated_at=now,
                history=(*item.history, event),
            )
            self._items[item_id] = updated
            return updated

    def export_training_examples(self) -> list[dict[str, Any]]:
        """Export accepted/modified items as recognizer training examples."""
        with self._lock:
            items = list(self._items.values())
        return [
            {
                "document_id": item.document_id,
                "text": item.text,
                "start": item.start,
                "end": item.end,
                "span_text": item.span_text,
                "entity_type": item.entity_type,
                "reviewer": item.reviewer,
                "rationale": item.rationale,
            }
            for item in items
            if item.status in {ReviewStatus.ACCEPTED, ReviewStatus.MODIFIED}
        ]

    def to_dict(self) -> dict[str, Any]:
        """Serialise the queue to a JSON-compatible dictionary."""
        with self._lock:
            return {"items": [item.to_dict() for item in self._items.values()]}

    def save(self, path: str | Path) -> None:
        """Persist the queue to a JSON file."""
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> ReviewQueue:
        """Load a queue from a JSON file."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        queue = cls()
        for raw in data.get("items", []):
            history = tuple(
                ReviewEvent(
                    timestamp=event["timestamp"],
                    reviewer=event["reviewer"],
                    decision=ReviewDecision(event["decision"]),
                    rationale=event.get("rationale", ""),
                    entity_type=event.get("entity_type"),
                    start=event.get("start"),
                    end=event.get("end"),
                )
                for event in raw.get("history", [])
            )
            item = ReviewItem(
                id=raw["id"],
                document_id=raw["document_id"],
                text=raw["text"],
                start=int(raw["start"]),
                end=int(raw["end"]),
                entity_type=raw["entity_type"],
                confidence=raw.get("confidence"),
                status=ReviewStatus(raw["status"]),
                created_at=raw["created_at"],
                updated_at=raw["updated_at"],
                reviewer=raw.get("reviewer"),
                rationale=raw.get("rationale", ""),
                history=history,
                metadata=raw.get("metadata", {}),
            )
            queue._items[item.id] = item
            queue._counter = max(queue._counter, int(item.id.rsplit("-", 1)[-1]))
        return queue
