"""Tests for the streaming redaction contract and its SSE endpoint."""

from __future__ import annotations

import json
import re
from itertools import pairwise
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient

from risk_assessment.classification.unstructured import Entity
from risk_assessment.entry_points.rest.service import AsyncDetectionService
from risk_assessment.entry_points.rest.streaming import (
    DetectedSpan,
    StreamingRedactor,
)

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def detect_emails(text: str) -> list[DetectedSpan]:
    """Deterministic stand-in detector used by the unit tests."""
    return [
        DetectedSpan("Email", match.start(), match.end(), confidence=0.99, text=match.group(0))
        for match in EMAIL_RE.finditer(text)
    ]


def mask_xxx(entity_type: str, text: str) -> str:
    return "XXX"


def run_stream(redactor: StreamingRedactor, chunks: list[str]) -> list:
    segments = []
    for chunk in chunks:
        segments.extend(redactor.feed(chunk))
    segments.extend(redactor.finish())
    return segments


class TestStreamingRedactor:
    def test_entity_split_across_feeds_is_redacted_whole(self):
        redactor = StreamingRedactor(detect_emails, mask_xxx, trailing_window=8)
        segments = []
        segments += redactor.feed("write to john.doe@exam")
        segments += redactor.feed("ple.com please")
        segments += redactor.finish()

        assert segments[0].masked_text == "write to "
        assert "".join(segment.masked_text for segment in segments) == "write to XXX please"
        assert redactor.masked_text == "write to XXX please"
        assert [(entity.start, entity.end, entity.text) for entity in redactor.entities] == [
            (9, 29, "john.doe@example.com"),
        ]

    def test_long_unbroken_token_is_never_split(self):
        redactor = StreamingRedactor(detect_emails, mask_xxx, trailing_window=4)
        token = "x" * 200

        assert redactor.feed(token) == []
        segments = redactor.finish()

        assert [segment.masked_text for segment in segments] == [token]
        assert (segments[0].start, segments[0].end) == (0, 200)

    def test_segments_are_contiguous_and_cover_input(self):
        text = "a@b.com " * 5 + "tail"
        redactor = StreamingRedactor(detect_emails, mask_xxx, trailing_window=5)
        segments = run_stream(redactor, [text[:17], text[17:40], text[40:]])

        assert segments[0].start == 0
        for previous, following in pairwise(segments):
            assert previous.end == following.start
        assert segments[-1].end == len(text)
        assert "".join(segment.masked_text for segment in segments) == redactor.masked_text
        assert "a@b.com" not in redactor.masked_text

    def test_multi_token_entity_within_window_is_redacted_whole(self):
        def detect_person(text: str) -> list[DetectedSpan]:
            return [
                DetectedSpan("Person", match.start(), match.end(), text=match.group(0))
                for match in re.finditer("John Doe", text)
            ]

        redactor = StreamingRedactor(detect_person, mask_xxx, trailing_window=32)
        run_stream(redactor, ["Patient John", " Doe is here"])

        assert redactor.masked_text == "Patient XXX is here"

    def test_finish_flushes_remainder(self):
        redactor = StreamingRedactor(detect_emails, mask_xxx)
        redactor.feed("no entities here")

        segments = redactor.finish()

        assert "".join(segment.masked_text for segment in segments) == "no entities here"
        assert redactor.finish() == []

    def test_empty_feed_is_noop(self):
        redactor = StreamingRedactor(detect_emails, mask_xxx)
        assert redactor.feed("") == []
        assert redactor.finish() == []

    def test_negative_window_rejected(self):
        with pytest.raises(ValueError, match="trailing_window"):
            StreamingRedactor(detect_emails, mask_xxx, trailing_window=-1)


class StubAnalyzer:
    """Minimal analyzer double exposing the READIAnalyzer.detect contract."""

    def detect(self, text: str) -> list[Entity]:
        return [
            Entity(
                start=match.start(),
                end=match.end(),
                entity_type="Email",
                source=frozenset({"stub"}),
                confidence=0.99,
            )
            for match in EMAIL_RE.finditer(text)
        ]


@pytest.fixture()
def client(monkeypatch):
    from risk_assessment.entry_points.rest import api as api_module

    service = AsyncDetectionService(cast(Any, StubAnalyzer()))
    monkeypatch.setattr(api_module, "_get_service", lambda detection_type="phi": service)
    return TestClient(api_module.app)


def parse_sse(payload: str) -> list[tuple[str, dict]]:
    """Parse a text/event-stream body into (event, data) pairs."""
    events = []
    for block in payload.strip().split("\n\n"):
        if not block.strip():
            continue
        name = "message"
        data = ""
        for line in block.splitlines():
            if line.startswith("event: "):
                name = line[len("event: ") :]
            elif line.startswith("data: "):
                data += line[len("data: ") :]
        events.append((name, json.loads(data)))
    return events


class TestRedactStreamAPI:
    def test_streams_chunks_and_done_event(self, client):
        def body():
            yield b"Contact john@example.com "
            yield b"or jane@example.com"

        with client.stream("POST", "/redact_stream?trailing_window=8", content=body()) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            payload = "".join(response.iter_text())

        events = parse_sse(payload)
        assert events[-1][0] == "done"
        done = events[-1][1]
        assert done["masked_text"] == "Contact XXX or XXX"
        assert done["total"] == 2
        assert done["entity_counts"] == {"Email": 2}

        chunks = [data for name, data in events if name == "chunk"]
        assert chunks
        assert "".join(chunk["masked_text"] for chunk in chunks) == done["masked_text"]
        assert [chunk["index"] for chunk in chunks] == list(range(len(chunks)))
        assert done["chunks"] == len(chunks)

        original = "Contact john@example.com or jane@example.com"
        for entity in done["entities"]:
            assert original[entity["start"] : entity["end"]] == entity["text"]

    def test_invalid_action_rejected(self, client):
        response = client.post("/redact_stream?action=bogus", content=b"hello")
        assert response.status_code == 400

    def test_invalid_detection_type_rejected(self, client):
        response = client.post("/redact_stream?detection_type=bogus", content=b"hello")
        assert response.status_code == 400

    def test_invalid_trailing_window_rejected(self, client):
        response = client.post("/redact_stream?trailing_window=-1", content=b"hello")
        assert response.status_code == 400

    def test_real_analyzer_stream(self):
        from risk_assessment.entry_points.rest.api import app

        client = TestClient(app)
        text = "Patient email john.doe@example.com"
        with client.stream("POST", "/redact_stream", content=iter([text.encode()])) as response:
            assert response.status_code == 200
            payload = "".join(response.iter_text())

        done = parse_sse(payload)[-1][1]
        assert "john.doe@example.com" not in done["masked_text"]
        assert done["total"] >= 1
