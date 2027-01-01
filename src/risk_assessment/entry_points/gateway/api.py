"""OpenAI-compatible privacy gateway.

The gateway pseudonymizes chat requests before they leave the trust boundary
and deanonymizes responses on the way back, using session-scoped vault
mappings.  It exposes ``POST /v1/chat/completions`` with the OpenAI request
and response shape, including Server-Sent Events for ``stream: true``.

Run with::

    uvicorn risk_assessment.entry_points.gateway.api:app

Configuration is read from ``READI_GATEWAY_*`` environment variables; see
:class:`~risk_assessment.entry_points.gateway.config.GatewayConfig`.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from risk_assessment.entry_points.gateway.audit import record_event
from risk_assessment.entry_points.gateway.config import GatewayConfig, GatewayPolicy
from risk_assessment.entry_points.gateway.pseudonymizer import (
    StreamingDeanonymizer,
    deanonymize_text,
    pseudonymize_messages,
)
from risk_assessment.entry_points.gateway.sessions import GatewaySession, SessionStore
from risk_assessment.entry_points.rest.service import AsyncDetectionService


class GatewayError(Exception):
    """An error that should be returned to the gateway client."""

    def __init__(self, status_code: int, message: str, *, code: str = "gateway_error") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.code = code


class GatewayRuntime:
    """Shared gateway state: configuration, sessions and upstream client."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        analyzer: Any = None,
        vault_factory: Any = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.sessions = SessionStore(config.session_ttl_seconds, vault_factory=vault_factory)
        self._analyzer = analyzer
        self._services: dict[str, AsyncDetectionService] = {}
        self._http_client = http_client
        self._owns_client = http_client is None

    def service_for(self, detection_type: str) -> AsyncDetectionService:
        """Return the detection service for a policy profile."""
        if detection_type not in self._services:
            analyzer = self._analyzer
            if analyzer is None:
                from risk_assessment.readi.analyzer import READIAnalyzer

                kind = READIAnalyzer.DetectionType.PII if detection_type == "pii" else READIAnalyzer.DetectionType.PHI
                analyzer = READIAnalyzer(detection_type=kind)
            self._services[detection_type] = AsyncDetectionService(analyzer)
        return self._services[detection_type]

    @property
    def http_client(self) -> httpx.AsyncClient:
        """Return the upstream HTTP client, creating it on first use."""
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=self.config.request_timeout_seconds)
        return self._http_client

    async def aclose(self) -> None:
        """Close the upstream client if the runtime owns it."""
        if self._owns_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None


def _session_id_from_request(request: Request, body: dict[str, Any], config: GatewayConfig) -> str | None:
    session_id = request.headers.get(config.session_header) or body.get("session_id")
    if session_id is None:
        return None
    if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
        raise GatewayError(400, "Invalid session id", code="invalid_session")
    return session_id


def _resolve_session(runtime: GatewayRuntime, session_id: str | None) -> GatewaySession:
    if session_id is None:
        return runtime.sessions.create()
    session = runtime.sessions.get(session_id)
    if session is None:
        raise GatewayError(404, "Unknown or expired session", code="unknown_session")
    return session


def _upstream_headers(request: Request, config: GatewayConfig) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    authorization = request.headers.get("authorization")
    if authorization:
        headers["Authorization"] = authorization
    elif config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    return headers


def _forward_body(body: dict[str, Any], messages: list[Any]) -> dict[str, Any]:
    forward = {key: value for key, value in body.items() if key != "session_id"}
    forward["messages"] = messages
    return forward


def _sse(payload: dict[str, Any]) -> str:
    return f"data: {json.dumps(payload)}\n\n"


def _content_chunk(template: dict[str, Any] | None, index: int, text: str) -> dict[str, Any]:
    """Build a chat-completion chunk carrying ``text`` for one choice."""
    chunk = {key: value for key, value in (template or {}).items() if key != "choices"}
    choices = []
    for choice in (template or {}).get("choices", []):
        if int(choice.get("index", 0)) != index:
            continue
        new_choice = {key: value for key, value in choice.items() if key != "delta"}
        delta = dict(choice.get("delta") or {})
        delta["content"] = text
        new_choice["delta"] = delta
        choices.append(new_choice)
    if not choices:
        choices = [{"index": index, "delta": {"content": text}}]
    chunk["choices"] = choices
    return chunk


async def _pseudonymize_request(
    runtime: GatewayRuntime,
    session: GatewaySession,
    policy: GatewayPolicy,
    messages: list[Any],
    *,
    model: str | None,
    tenant: str | None,
) -> list[Any]:
    try:
        pseudonymized, counts = await pseudonymize_messages(
            runtime.service_for(policy.detection_type),
            session,
            messages,
            policy,
        )
    except Exception as err:
        if policy.fail_closed:
            record_event(
                "fail_closed",
                session_id=session.id,
                model=model,
                tenant=tenant,
                policy=policy.name,
            )
            raise GatewayError(502, "Request pseudonymization failed", code="pseudonymization_failed") from err
        record_event(
            "fail_open",
            session_id=session.id,
            model=model,
            tenant=tenant,
            policy=policy.name,
        )
        return messages

    record_event(
        "request_pseudonymized",
        session_id=session.id,
        model=model,
        tenant=tenant,
        policy=policy.name,
        entity_counts=counts,
    )
    return pseudonymized


async def _json_completion(
    runtime: GatewayRuntime,
    session: GatewaySession,
    policy: GatewayPolicy,
    body: dict[str, Any],
    headers: dict[str, str],
    *,
    model: str | None,
    tenant: str | None,
) -> JSONResponse:
    try:
        response = await runtime.http_client.post(
            f"{runtime.config.upstream_base_url}/chat/completions",
            json=body,
            headers=headers,
        )
    except httpx.HTTPError as err:
        record_event("upstream_error", session_id=session.id, error=type(err).__name__)
        raise GatewayError(502, "Upstream request failed", code="upstream_error") from err

    if response.status_code >= 400:
        record_event("upstream_error", session_id=session.id, status=response.status_code)
        raise GatewayError(response.status_code, "Upstream request failed", code="upstream_error")

    try:
        payload = response.json()
    except ValueError as err:
        raise GatewayError(502, "Invalid upstream response", code="upstream_error") from err
    if not isinstance(payload, dict):
        raise GatewayError(502, "Invalid upstream response", code="upstream_error")

    for choice in payload.get("choices", []):
        message = choice.get("message")
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            message["content"] = deanonymize_text(session, message["content"])

    record_event(
        "response_deanonymized",
        session_id=session.id,
        model=model,
        tenant=tenant,
        policy=policy.name,
    )
    return JSONResponse(payload, headers={runtime.config.session_header: session.id})


async def _open_upstream_stream(
    runtime: GatewayRuntime,
    body: dict[str, Any],
    headers: dict[str, str],
) -> httpx.Response:
    request = runtime.http_client.build_request(
        "POST",
        f"{runtime.config.upstream_base_url}/chat/completions",
        json=body,
        headers=headers,
    )
    try:
        response = await runtime.http_client.send(request, stream=True)
    except httpx.HTTPError as err:
        raise GatewayError(502, "Upstream request failed", code="upstream_error") from err
    if response.status_code >= 400:
        await response.aread()
        await response.aclose()
        raise GatewayError(response.status_code, "Upstream request failed", code="upstream_error")
    return response


async def _stream_events(
    runtime: GatewayRuntime,
    session: GatewaySession,
    policy: GatewayPolicy,
    response: httpx.Response,
    *,
    model: str | None,
    tenant: str | None,
) -> AsyncIterator[str]:
    deanonymizers: dict[int, StreamingDeanonymizer] = {}
    last_payload: dict[str, Any] | None = None
    try:
        async for line in response.aiter_lines():
            if line == "":
                yield "\n"
                continue
            if not line.startswith("data:"):
                yield f"{line}\n"
                continue

            data = line[len("data:") :].strip()
            if data == "[DONE]":
                for index, deanonymizer in sorted(deanonymizers.items()):
                    tail = deanonymizer.flush()
                    if tail:
                        yield _sse(_content_chunk(last_payload, index, tail))
                yield "data: [DONE]\n\n"
                record_event(
                    "response_deanonymized",
                    session_id=session.id,
                    model=model,
                    tenant=tenant,
                    policy=policy.name,
                )
                return

            try:
                payload = json.loads(data)
            except json.JSONDecodeError:
                yield f"{line}\n"
                continue

            last_payload = payload
            for choice in payload.get("choices", []):
                index = int(choice.get("index", 0))
                delta = choice.get("delta")
                if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                    deanonymizer = deanonymizers.setdefault(index, StreamingDeanonymizer(session))
                    delta["content"] = deanonymizer.feed(delta["content"])
            yield _sse(payload)

        for index, deanonymizer in sorted(deanonymizers.items()):
            tail = deanonymizer.flush()
            if tail:
                yield _sse(_content_chunk(last_payload, index, tail))
    except httpx.HTTPError as err:
        record_event("upstream_error", session_id=session.id, error=type(err).__name__)
        yield _sse({"error": {"message": "Upstream stream failed", "type": "readi_gateway_error"}})
        yield "data: [DONE]\n\n"
    finally:
        await response.aclose()


def create_app(
    config: GatewayConfig | None = None,
    *,
    analyzer: Any = None,
    vault_factory: Any = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Create the gateway ASGI application.

    Args:
        config: Gateway configuration.  Defaults to ``GatewayConfig.from_env()``.
        analyzer: Optional analyzer (or test double) shared by all policies.
        vault_factory: Optional factory for per-session vaults.
        http_client: Optional upstream client (for tests).
    """
    config = config or GatewayConfig.from_env()
    runtime = GatewayRuntime(
        config,
        analyzer=analyzer,
        vault_factory=vault_factory,
        http_client=http_client,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await runtime.aclose()

    app = FastAPI(
        title="READI Privacy Gateway",
        description="OpenAI-compatible privacy gateway with reversible pseudonymization.",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.runtime = runtime

    @app.exception_handler(GatewayError)
    async def _gateway_error(_: Request, exc: GatewayError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"message": exc.message, "type": "readi_gateway_error", "code": exc.code}},
        )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/sessions")
    async def create_session(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except ValueError:
            body = {}
        metadata = body.get("metadata") if isinstance(body, dict) else None
        session = runtime.sessions.create(metadata=metadata if isinstance(metadata, dict) else None)
        return {"id": session.id, "expires_in": config.session_ttl_seconds}

    @app.delete("/v1/sessions/{session_id}")
    async def delete_session(session_id: str) -> Response:
        if not runtime.sessions.delete(session_id):
            raise GatewayError(404, "Unknown or expired session", code="unknown_session")
        return Response(status_code=204)

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Response:
        try:
            body = await request.json()
        except ValueError as err:
            raise GatewayError(400, "Invalid JSON body", code="invalid_request") from err
        if not isinstance(body, dict):
            raise GatewayError(400, "JSON body must be an object", code="invalid_request")

        messages = body.get("messages")
        if not isinstance(messages, list):
            raise GatewayError(400, "messages must be a list", code="invalid_request")

        model = body.get("model") if isinstance(body.get("model"), str) else None
        tenant = request.headers.get(config.tenant_header)
        policy = config.policy_for(request.url.path, model, tenant)
        session = _resolve_session(runtime, _session_id_from_request(request, body, config))

        record_event(
            "request_received",
            session_id=session.id,
            model=model,
            tenant=tenant,
            policy=policy.name,
            stream=bool(body.get("stream")),
        )

        pseudonymized = await _pseudonymize_request(
            runtime,
            session,
            policy,
            messages,
            model=model,
            tenant=tenant,
        )
        forward = _forward_body(body, pseudonymized)
        headers = _upstream_headers(request, config)

        if body.get("stream"):
            upstream = await _open_upstream_stream(runtime, forward, headers)
            return StreamingResponse(
                _stream_events(runtime, session, policy, upstream, model=model, tenant=tenant),
                media_type="text/event-stream",
                headers={
                    config.session_header: session.id,
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                },
            )

        return await _json_completion(
            runtime,
            session,
            policy,
            forward,
            headers,
            model=model,
            tenant=tenant,
        )

    return app


app = create_app()
