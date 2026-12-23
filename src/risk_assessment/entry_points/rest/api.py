"""FastAPI application for the READI REST API.

Started with::

    uvicorn risk_assessment.entry_points.rest.api:app

Endpoints:

- ``GET  /health``       — service liveness probe
- ``POST /detect_phi``   — detect PHI in text
- ``POST /detect_pii``   — detect PII in text
- ``POST /redact``       — detect and mask entities in text
- ``POST /batch``        — process multiple documents concurrently

Interactive documentation is served at ``/docs``.
"""

from __future__ import annotations

from functools import lru_cache

from fastapi import FastAPI, HTTPException

from risk_assessment.entry_points.rest.schemas import (
    BatchRequest,
    BatchResponse,
    DetectionRequest,
    DetectionResponse,
    HealthResponse,
    RedactionRequest,
    RedactionResponse,
)
from risk_assessment.entry_points.rest.service import AsyncDetectionService

app = FastAPI(
    title="READI — Risk Evaluation and De-Identification",
    description="Privacy engine for AI data pipelines: PII/PHI detection, masking and risk assessment.",
    version="1.0.0",
)


@lru_cache(maxsize=2)
def _get_service(detection_type: str = "phi") -> AsyncDetectionService:
    """Construct (and cache) the detection service for a detection type."""
    from risk_assessment.readi.analyzer import READIAnalyzer

    dt = READIAnalyzer.DetectionType.PII if detection_type == "pii" else READIAnalyzer.DetectionType.PHI
    return AsyncDetectionService(READIAnalyzer(detection_type=dt))


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Liveness probe."""
    return HealthResponse()


@app.post("/detect_phi", response_model=DetectionResponse)
async def detect_phi(request: DetectionRequest) -> DetectionResponse:
    """Detect Protected Health Information in text."""
    service = _get_service("phi")
    return await service.detect(request.text)


@app.post("/detect_pii", response_model=DetectionResponse)
async def detect_pii(request: DetectionRequest) -> DetectionResponse:
    """Detect Personally Identifiable Information in text."""
    service = _get_service("pii")
    return await service.detect(request.text)


@app.post("/redact", response_model=RedactionResponse)
async def redact(request: RedactionRequest) -> RedactionResponse:
    """Detect and mask entities in text."""
    if request.action not in ("redact", "tag", "synthetic"):
        raise HTTPException(status_code=400, detail=f"Unknown action: {request.action}")
    service = _get_service("phi")
    return await service.redact(request.text, request.action)


@app.post("/batch", response_model=BatchResponse)
async def batch(request: BatchRequest) -> BatchResponse:
    """Process multiple documents concurrently."""
    service = _get_service("phi")
    return await service.batch([doc.model_dump() for doc in request.documents])
