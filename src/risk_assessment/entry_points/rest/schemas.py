"""Pydantic schemas for the READI REST API.

These schemas define the request/response contract. They are the API
stability commitment: breaking changes require a schema version bump.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, model_validator


class DetectionRequest(BaseModel):
    """Request body for /detect_phi and /detect_pii."""

    text: str = Field(..., min_length=1, max_length=1_000_000, description="Text to analyse")


class EntityResponse(BaseModel):
    """A single detected entity in the API response."""

    entity_type: str = Field(..., description="Type of entity (e.g. 'Person', 'Email')")
    text: str = Field(..., description="The matched text span")
    start: int = Field(..., ge=0, description="Starting character offset")
    end: int = Field(..., ge=0, description="Ending character offset (exclusive)")
    confidence: float | None = Field(None, description="Detection confidence (0.0-1.0)")
    sources: list[str] = Field(default_factory=list, description="Extractor names that detected this entity")


class DetectionResponse(BaseModel):
    """Response for /detect_phi and /detect_pii."""

    entities: list[EntityResponse] = Field(..., description="Detected entities")
    entity_counts: dict[str, int] = Field(..., description="Per-type entity counts")
    total: int = Field(..., ge=0, description="Total number of entities detected")


class RedactionRequest(BaseModel):
    """Request body for /redact."""

    text: str = Field(..., min_length=1, max_length=1_000_000)
    action: str = Field("redact", description="Masking action: 'redact', 'tag', or 'synthetic'")


class RedactionResponse(BaseModel):
    """Response for /redact."""

    masked_text: str = Field(..., description="The redacted text")
    entities: list[EntityResponse] = Field(..., description="Entities that were masked")
    entity_counts: dict[str, int] = Field(..., description="Per-type entity counts")


class BatchDocument(BaseModel):
    """A single document in a batch request."""

    id: str = Field(..., description="Document identifier")
    text: str = Field(..., min_length=1, max_length=1_000_000)


class BatchRequest(BaseModel):
    """Request body for /batch."""

    documents: list[BatchDocument] = Field(..., min_length=1, max_length=100)


class BatchDocumentResult(BaseModel):
    """Result for one document in a batch response."""

    id: str = Field(..., description="Document identifier")
    entities: list[EntityResponse] = Field(..., description="Detected entities")
    entity_counts: dict[str, int] = Field(..., description="Per-type counts")
    error: str | None = Field(None, description="Error message if processing failed")


class BatchResponse(BaseModel):
    """Response for /batch."""

    results: list[BatchDocumentResult] = Field(..., description="Per-document results")
    total_documents: int = Field(..., ge=0)
    total_entities: int = Field(..., ge=0)
    errors: int = Field(..., ge=0, description="Number of documents that failed")


class HealthResponse(BaseModel):
    """Response for /health."""

    status: str = "ok"
    version: str = "1.0"


class StreamChunkEvent(BaseModel):
    """Payload of a ``chunk`` Server-Sent Event from /redact_stream."""

    index: int = Field(..., ge=0, description="Zero-based segment index")
    start: int = Field(..., ge=0, description="Absolute start offset in the original stream")
    end: int = Field(..., ge=0, description="Absolute end offset (exclusive)")
    masked_text: str = Field(..., description="Redacted text for this segment")
    entities: list[EntityResponse] = Field(..., description="Entities redacted in this segment")


class StreamDoneEvent(BaseModel):
    """Payload of the final ``done`` Server-Sent Event from /redact_stream."""

    masked_text: str = Field(..., description="Authoritative redaction of the full input")
    entities: list[EntityResponse] = Field(..., description="All redacted entities")
    entity_counts: dict[str, int] = Field(..., description="Per-type entity counts")
    total: int = Field(..., ge=0, description="Total number of redacted entities")
    chunks: int = Field(..., ge=0, description="Number of chunk events emitted")


class PlayMaskRequest(BaseModel):
    """Request body for /mask."""

    payload: str = Field(..., min_length=1, max_length=1_000_000)
    play: dict[str, Any] | None = Field(None, description="Inline Play policy")
    play_id: str | None = Field(None, description="Previously stored Play policy")
    metadata: dict[str, Any] = Field(default_factory=dict)
    tweak: str = Field("", max_length=1024, description="Non-secret domain separator")

    @model_validator(mode="after")
    def _exactly_one_policy(self) -> PlayMaskRequest:
        if (self.play is None) == (self.play_id is None):
            raise ValueError("Provide exactly one of 'play' or 'play_id'")
        return self


class PlayMaskResponse(BaseModel):
    """Response for /mask."""

    masked_payload: str = Field(..., description="The processed payload")
    decisions: int = Field(..., ge=0, description="Number of masking decisions")


class PlayDocument(BaseModel):
    """Request body for storing a Play policy."""

    play: dict[str, Any]


class PlaySummary(BaseModel):
    """Stored Play policy metadata."""

    play_id: str
    status: str = "stored"
