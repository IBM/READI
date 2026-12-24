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

import asyncio
import os
from functools import lru_cache, partial

from fastapi import FastAPI, HTTPException

from risk_assessment.entry_points.rest.play_store import PlayStore
from risk_assessment.entry_points.rest.schemas import (
    BatchRequest,
    BatchResponse,
    DetectionRequest,
    DetectionResponse,
    HealthResponse,
    PlayDocument,
    PlayMaskRequest,
    PlayMaskResponse,
    PlaySummary,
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


_play_store = PlayStore()


def _server_bindings() -> dict[str, object]:
    """Resolve server-side disguise bindings from the environment."""
    bindings: dict[str, object] = {}
    vault_path = os.environ.get("READI_VAULT_PATH")
    if vault_path:
        try:
            from risk_assessment.masking.vault import EncryptedFileVault
        except ImportError:
            return bindings
        bindings["vault"] = EncryptedFileVault(vault_path)
    return bindings


def _server_key() -> bytes | None:
    """Load the optional server-side Play key."""
    if not os.environ.get("READI_PLAY_KEY"):
        return None
    from risk_assessment.masking.play import key_from_env

    return key_from_env("READI_PLAY_KEY")


def _compile_play(spec: dict, bindings: dict[str, object]):
    from risk_assessment.masking.play import Play

    return Play.from_dict(spec, bindings=bindings)


@app.put("/plays/{play_id}", response_model=PlaySummary)
async def put_play(play_id: str, document: PlayDocument) -> PlaySummary:
    """Validate and store a Play policy."""
    from risk_assessment.masking.play import PlayError

    try:
        _compile_play(document.play, _server_bindings())
    except PlayError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    _play_store.put(play_id, document.play)
    return PlaySummary(play_id=play_id)


@app.get("/plays")
async def list_plays() -> dict[str, list[str]]:
    """List stored Play policy identifiers."""
    return {"play_ids": _play_store.list_ids()}


@app.get("/plays/{play_id}")
async def get_play(play_id: str) -> dict[str, object]:
    """Return a stored Play policy."""
    spec = _play_store.get(play_id)
    if spec is None:
        raise HTTPException(status_code=404, detail=f"Unknown play_id: {play_id}")
    return {"play_id": play_id, "play": spec}


@app.delete("/plays/{play_id}")
async def delete_play(play_id: str) -> dict[str, str]:
    """Delete a stored Play policy."""
    if not _play_store.delete(play_id):
        raise HTTPException(status_code=404, detail=f"Unknown play_id: {play_id}")
    return {"play_id": play_id, "status": "deleted"}


@app.post("/mask", response_model=PlayMaskResponse)
async def mask(request: PlayMaskRequest) -> PlayMaskResponse:
    """Mask a payload using an inline or stored Play policy."""
    from risk_assessment.masking.play import PlayError, PlayState
    from risk_assessment.reporting.audit import MaskingAuditTrail

    if request.play_id is not None:
        spec = _play_store.get(request.play_id)
        if spec is None:
            raise HTTPException(status_code=404, detail=f"Unknown play_id: {request.play_id}")
    else:
        spec = request.play
    assert spec is not None

    try:
        play = _compile_play(spec, _server_bindings())
        state = PlayState(key=_server_key(), tweak=request.tweak.encode())
        audit = MaskingAuditTrail()
        masked = await asyncio.get_event_loop().run_in_executor(
            None,
            partial(
                play.run,
                request.payload,
                metadata=request.metadata,
                state=state,
                audit=audit,
                document_id="rest",
            ),
        )
    except PlayError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err
    return PlayMaskResponse(masked_payload=masked, decisions=audit.total_decisions)
