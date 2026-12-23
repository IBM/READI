"""Pydantic schemas for the READI REST API.

These schemas define the request/response contract. They are the API
stability commitment: breaking changes require a schema version bump.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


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
