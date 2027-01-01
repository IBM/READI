"""Tests for the OpenAI-compatible privacy gateway."""

from __future__ import annotations

import json
import logging
import re

import httpx
from fastapi.testclient import TestClient

from risk_assessment.classification.unstructured import Entity
from risk_assessment.entry_points.gateway.api import create_app
from risk_assessment.entry_points.gateway.config import GatewayConfig, GatewayPolicy
from risk_assessment.entry_points.gateway.pseudonymizer import StreamingDeanonymizer
from risk_assessment.entry_points.gateway.sessions import GatewaySession, SessionStore, SessionVault


class StubAnalyzer:
    """Deterministic analyzer double."""

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.mapping = mapping or {"alice@example.com": "Email", "Alice": "Person"}

    def detect(self, text: str) -> list[Entity]:
        entities = []
        for value, entity_type in self.mapping.items():
            start = text.find(value)
            if start >= 0:
                entities.append(
                    Entity(
                        start=start,
                        end=start + len(value),
                        entity_type=entity_type,
                        source=frozenset({"stub"}),
                        confidence=0.99,
                    )
                )
        return entities


class FailingAnalyzer:
    def detect(self, text: str) -> list[Entity]:
        raise RuntimeError("detection failed")


def make_client(
    handler,
    *,
    config: GatewayConfig | None = None,
    analyzer=None,
) -> TestClient:
    config = config or GatewayConfig(upstream_base_url="http://upstream/v1", api_key="test")
    transport = httpx.MockTransport(handler)
    http_client = httpx.AsyncClient(transport=transport, base_url="http://upstream")
    app = create_app(config, analyzer=analyzer or StubAnalyzer(), http_client=http_client)
    return TestClient(app)


def token_from(body: dict) -> str:
    match = re.search(r"__READI_[A-Z0-9]+_\d+__", json.dumps(body))
    assert match is not None
    return match.group(0)


class TestChatCompletions:
    def test_pseudonymizes_request_and_deanonymizes_response(self):
        seen = {}

        def handler(request):
            seen["body"] = json.loads(request.content)
            token = token_from(seen["body"])
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-1",
                    "choices": [
                        {"index": 0, "message": {"role": "assistant", "content": f"Contact {token}"}},
                    ],
                },
            )

        client = make_client(handler)
        response = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4", "messages": [{"role": "user", "content": "Email alice@example.com"}]},
        )

        assert response.status_code == 200
        assert "alice@example.com" not in json.dumps(seen["body"])
        assert response.json()["choices"][0]["message"]["content"] == "Contact alice@example.com"
        assert response.headers["x-readi-session-id"]

    def test_session_reuse_keeps_mapping(self):
        tokens = []

        def handler(request):
            body = json.loads(request.content)
            tokens.append(token_from(body))
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})

        client = make_client(handler)
        first = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4", "messages": [{"role": "user", "content": "alice@example.com"}]},
        )
        session_id = first.headers["x-readi-session-id"]
        client.post(
            "/v1/chat/completions",
            headers={"X-READI-Session-ID": session_id},
            json={"model": "gpt-4", "messages": [{"role": "user", "content": "alice@example.com again"}]},
        )

        assert tokens[0] == tokens[1]

    def test_unknown_session_returns_404(self):
        client = make_client(lambda request: httpx.Response(200, json={}))

        response = client.post(
            "/v1/chat/completions",
            headers={"X-READI-Session-ID": "missing"},
            json={"model": "gpt-4", "messages": [{"role": "user", "content": "hello"}]},
        )

        assert response.status_code == 404

    def test_streaming_deanonymizes_split_tokens(self):
        def handler(request):
            body = json.loads(request.content)
            token = token_from(body)
            split = len(token) // 2
            events = [
                {"choices": [{"index": 0, "delta": {"content": f"Email: {token[:split]}"}}]},
                {"choices": [{"index": 0, "delta": {"content": token[split:]}}]},
            ]
            sse = "".join(f"data: {json.dumps(event)}\n\n" for event in events) + "data: [DONE]\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=sse)

        client = make_client(handler)
        with client.stream(
            "POST",
            "/v1/chat/completions",
            json={
                "model": "gpt-4",
                "stream": True,
                "messages": [{"role": "user", "content": "Email alice@example.com"}],
            },
        ) as response:
            assert response.status_code == 200
            body = "".join(response.iter_text())

        contents = []
        for block in body.strip().split("\n\n"):
            for line in block.splitlines():
                if line.startswith("data: ") and line != "data: [DONE]":
                    payload = json.loads(line[len("data: ") :])
                    for choice in payload.get("choices", []):
                        content = choice.get("delta", {}).get("content")
                        if content:
                            contents.append(content)
        assert "".join(contents) == "Email: alice@example.com"

    def test_model_policy_filters_entity_types(self):
        seen = {}

        def handler(request):
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})

        config = GatewayConfig(
            upstream_base_url="http://upstream/v1",
            model_policies={"gpt-4": GatewayPolicy(name="email-only", entity_types=frozenset({"Email"}))},
        )
        client = make_client(handler, config=config)

        client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4",
                "messages": [{"role": "user", "content": "Alice alice@example.com"}],
            },
        )

        content = seen["body"]["messages"][0]["content"]
        assert "Alice" in content
        assert "alice@example.com" not in content

    def test_fail_closed_rejects_request(self):
        called = []

        def handler(request):
            called.append(True)
            return httpx.Response(200, json={})

        client = make_client(handler, analyzer=FailingAnalyzer())

        response = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4", "messages": [{"role": "user", "content": "secret"}]},
        )

        assert response.status_code == 502
        assert called == []

    def test_fail_open_forwards_original(self):
        seen = {}

        def handler(request):
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})

        config = GatewayConfig(
            upstream_base_url="http://upstream/v1",
            default_policy=GatewayPolicy(name="open", fail_closed=False),
        )
        client = make_client(handler, config=config, analyzer=FailingAnalyzer())

        response = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4", "messages": [{"role": "user", "content": "alice@example.com"}]},
        )

        assert response.status_code == 200
        assert seen["body"]["messages"][0]["content"] == "alice@example.com"

    def test_audit_events_do_not_log_text(self, caplog):
        def handler(request):
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]})

        client = make_client(handler)
        with caplog.at_level(logging.INFO, logger="readi.gateway.audit"):
            client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4", "messages": [{"role": "user", "content": "alice@example.com"}]},
            )

        messages = [record.message for record in caplog.records if record.name == "readi.gateway.audit"]
        assert any("request_pseudonymized" in message for message in messages)
        assert all("alice@example.com" not in message for message in messages)


class TestSessions:
    def test_session_vault_stable_tokens(self):
        vault = SessionVault()

        first = vault.get_or_create("Email", "a@b.com")
        second = vault.get_or_create("Email", "a@b.com")
        other = vault.get_or_create("Email", "c@d.com")

        assert first == second
        assert first != other
        entry = vault.resolve(first)
        assert entry is not None
        assert entry.original_text == "a@b.com"

    def test_session_ttl_cleanup(self):
        now = [100.0]
        store = SessionStore(ttl_seconds=10, clock=lambda: now[0])
        session = store.create("abc")

        assert store.get("abc") is session
        now[0] += 11
        assert store.get("abc") is None
        assert len(store) == 0

    def test_session_endpoints(self):
        client = make_client(lambda request: httpx.Response(200, json={}))

        created = client.post("/v1/sessions", json={"metadata": {"tenant": "t"}})
        assert created.status_code == 200
        session_id = created.json()["id"]
        assert created.json()["expires_in"] == 3600

        deleted = client.delete(f"/v1/sessions/{session_id}")
        assert deleted.status_code == 204
        deleted_again = client.delete(f"/v1/sessions/{session_id}")
        assert deleted_again.status_code == 404

    def test_health(self):
        client = make_client(lambda request: httpx.Response(200, json={}))
        assert client.get("/health").json() == {"status": "ok"}


class TestStreamingDeanonymizer:
    def test_holds_partial_tokens(self):
        session = GatewaySession(id="s", vault=SessionVault(), created_at=0.0, last_accessed=0.0)
        token = session.vault.get_or_create("Email", "a@b.com")
        session.remember(token)
        deanonymizer = StreamingDeanonymizer(session)

        first = deanonymizer.feed(f"hello {token[:5]}")
        second = deanonymizer.feed(token[5:])
        tail = deanonymizer.flush()

        assert first == "hello "
        assert second == "a@b.com"
        assert tail == ""
