"""HTTP API for the human review queue.

Run with::

    uvicorn risk_assessment.review.api:app
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from risk_assessment.review.models import ReviewPolicy
from risk_assessment.review.queue import ReviewQueue


class EntityInput(BaseModel):
    """A detection span submitted for review."""

    entity_type: str = Field(..., min_length=1)
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    confidence: float | None = None


class PolicyInput(BaseModel):
    """Review-selection policy."""

    max_confidence: float = 0.85
    entity_types: list[str] | None = None
    sample_rate: float = 1.0
    seed: int = 0


class CreateReviewRequest(BaseModel):
    """Request body for creating review items."""

    document_id: str = Field(..., min_length=1)
    text: str = Field(..., min_length=1)
    entities: list[EntityInput] = Field(default_factory=list)
    policy: PolicyInput | None = None


class AdjudicationRequest(BaseModel):
    """Request body for adjudicating a review item."""

    decision: str
    reviewer: str = Field(..., min_length=1)
    rationale: str = ""
    entity_type: str | None = None
    start: int | None = None
    end: int | None = None


def create_review_app(queue: ReviewQueue | None = None) -> FastAPI:
    """Create the review-queue ASGI application."""
    queue = queue or ReviewQueue()
    app = FastAPI(
        title="READI Review Queue",
        description="Human review and adjudication of PII/PHI detections.",
        version="1.0.0",
    )
    app.state.queue = queue

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/reviews")
    async def create_reviews(body: CreateReviewRequest) -> dict[str, Any]:
        try:
            policy = (
                ReviewPolicy(
                    max_confidence=body.policy.max_confidence,
                    entity_types=frozenset(body.policy.entity_types) if body.policy.entity_types else None,
                    sample_rate=body.policy.sample_rate,
                    seed=body.policy.seed,
                )
                if body.policy is not None
                else ReviewPolicy()
            )
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        items = queue.add_from_entities(
            body.document_id,
            body.text,
            [entity.model_dump() for entity in body.entities],
            policy=policy,
        )
        return {"count": len(items), "items": [item.to_dict() for item in items]}

    @app.get("/v1/reviews")
    async def list_reviews(
        status: str | None = None,
        entity_type: str | None = None,
        document_id: str | None = None,
    ) -> dict[str, Any]:
        try:
            items = queue.list_items(status=status, entity_type=entity_type, document_id=document_id)
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        return {"count": len(items), "items": [item.to_dict() for item in items]}

    @app.get("/v1/reviews/export")
    async def export_examples() -> dict[str, Any]:
        return {"examples": queue.export_training_examples()}

    @app.get("/v1/reviews/{item_id}")
    async def get_review(item_id: str) -> dict[str, Any]:
        item = queue.get(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Unknown review item")
        return item.to_dict()

    @app.post("/v1/reviews/{item_id}/adjudicate")
    async def adjudicate(item_id: str, body: AdjudicationRequest) -> dict[str, Any]:
        try:
            item = queue.adjudicate(
                item_id,
                body.decision,
                reviewer=body.reviewer,
                rationale=body.rationale,
                entity_type=body.entity_type,
                start=body.start,
                end=body.end,
            )
        except KeyError as err:
            raise HTTPException(status_code=404, detail="Unknown review item") from err
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        return item.to_dict()

    return app


app = create_review_app()
