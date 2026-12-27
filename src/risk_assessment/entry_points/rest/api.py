"""FastAPI application for the READI REST API.

Started with::

    uvicorn risk_assessment.entry_points.rest.api:app

Endpoints:

- ``GET  /health``       — service liveness probe
- ``POST /detect_phi``   — detect PHI in text
- ``POST /detect_pii``   — detect PII in text
- ``POST /redact``       — detect and mask entities in text
- ``POST /redact_stream`` — redact a streamed text body (Server-Sent Events)
- ``POST /batch``        — process multiple documents concurrently

Interactive documentation is served at ``/docs``.
"""

from __future__ import annotations

import asyncio
import codecs
import os
from collections.abc import AsyncIterator
from functools import lru_cache, partial

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from starlette.requests import ClientDisconnect
from starlette.types import Receive, Scope, Send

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
from risk_assessment.entry_points.rest.streaming import DEFAULT_TRAILING_WINDOW, MAX_TRAILING_WINDOW


class FullDuplexStreamingResponse(StreamingResponse):
    """Streaming response that lets the body iterator consume the request body.

    On ASGI spec versions below 2.4, Starlette's ``StreamingResponse`` runs a
    concurrent ``listen_for_disconnect(receive)`` task. For full-duplex
    endpoints that read the request body while streaming the response, that
    task steals ``http.request`` messages from ``Request.stream()`` and the
    upload stalls. This subclass uses the spec >= 2.4 behaviour (stream only)
    on every server; disconnects are observed by the body iterator through
    ``Request.stream()`` itself.
    """

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await self.stream_response(send)
        except OSError:
            raise ClientDisconnect() from None
        if self.background is not None:
            await self.background()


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


@app.post("/redact_stream")
async def redact_stream(
    request: Request,
    action: str = "redact",
    detection_type: str = "phi",
    trailing_window: int = DEFAULT_TRAILING_WINDOW,
) -> StreamingResponse:
    """Redact a streamed text body, emitting Server-Sent Events.

    The request body is the raw text to redact, sent incrementally (HTTP
    chunked transfer). Query parameters select the masking ``action``,
    the ``detection_type`` profile (``phi`` or ``pii``) and the
    ``trailing_window`` hold-back in characters.

    The response is a ``text/event-stream`` of ``chunk`` events followed by
    one ``done`` event. Each ``chunk`` carries a redacted segment as soon as
    it is safe; the ``done`` event carries the authoritative full redaction
    and detection report. Chunk boundaries never split a token or an entity
    that fits within ``trailing_window``; longer multi-token entities may be
    split across ``chunk`` events — the ``done`` event is always authoritative.
    """
    if action not in ("redact", "tag", "synthetic"):
        raise HTTPException(status_code=400, detail=f"Unknown action: {action}")
    if detection_type not in ("phi", "pii"):
        raise HTTPException(status_code=400, detail=f"Unknown detection_type: {detection_type}")
    if not 0 <= trailing_window <= MAX_TRAILING_WINDOW:
        raise HTTPException(
            status_code=400,
            detail=f"trailing_window must be between 0 and {MAX_TRAILING_WINDOW}",
        )

    service = _get_service(detection_type)

    async def text_chunks() -> AsyncIterator[str]:
        decoder = codecs.getincrementaldecoder("utf-8")()
        async for raw in request.stream():
            text = decoder.decode(raw)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail

    async def events() -> AsyncIterator[str]:
        async for event, payload in service.redact_stream(
            text_chunks(),
            action=action,
            trailing_window=trailing_window,
        ):
            yield f"event: {event}\ndata: {payload}\n\n"

    return FullDuplexStreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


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
