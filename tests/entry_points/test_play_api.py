"""Tests for the Play REST endpoints."""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from risk_assessment.entry_points.rest.api import app


@pytest.fixture()
def client():
    return TestClient(app)


@pytest.fixture()
def play_spec() -> dict:
    return {
        "root": {
            "scene": "text",
            "cues": [
                {
                    "select": {"type": "regex", "pattern": "secret", "entity_type": "Token"},
                    "next": {"scene": "mask", "disguise": "redact"},
                },
            ],
        },
    }


class TestPlayMask:
    def test_inline_play(self, client: TestClient, play_spec: dict) -> None:
        response = client.post("/mask", json={"payload": "secret", "play": play_spec})
        assert response.status_code == 200
        assert response.json() == {"masked_payload": "XXX", "decisions": 1}

    def test_invalid_play(self, client: TestClient) -> None:
        response = client.post("/mask", json={"payload": "x", "play": {"root": {"scene": "nope"}}})
        assert response.status_code == 400

    def test_requires_exactly_one_policy(self, client: TestClient, play_spec: dict) -> None:
        response = client.post("/mask", json={"payload": "x"})
        assert response.status_code == 422
        response = client.post(
            "/mask",
            json={"payload": "x", "play": play_spec, "play_id": "other"},
        )
        assert response.status_code == 422

    def test_keyed_disguise_uses_server_key(
        self,
        client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("READI_PLAY_KEY", base64.b64encode(bytes(range(32))).decode())
        spec = {
            "roles": {"digit": {"type": "integer", "min": 0, "max": 9}},
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "role", "role": "digit"},
                        "next": {"scene": "mask", "role": "digit", "disguise": "token"},
                    },
                ],
            },
        }
        first = client.post("/mask", json={"payload": "5", "play": spec})
        second = client.post("/mask", json={"payload": "5", "play": spec})
        assert first.status_code == 200
        assert first.json()["masked_payload"] == second.json()["masked_payload"]
        assert first.json()["masked_payload"] != "5"


class TestPlayStore:
    def test_crud_and_mask_by_id(self, client: TestClient, play_spec: dict) -> None:
        play_id = "test-play-crud"
        response = client.put(f"/plays/{play_id}", json={"play": play_spec})
        assert response.status_code == 200
        assert response.json() == {"play_id": play_id, "status": "stored"}

        listed = client.get("/plays").json()["play_ids"]
        assert play_id in listed
        fetched = client.get(f"/plays/{play_id}").json()["play"]
        assert fetched == play_spec

        masked = client.post("/mask", json={"payload": "secret", "play_id": play_id})
        assert masked.status_code == 200
        assert masked.json()["masked_payload"] == "XXX"

        deleted = client.delete(f"/plays/{play_id}")
        assert deleted.status_code == 200
        missing = client.get(f"/plays/{play_id}")
        assert missing.status_code == 404
        deleted_again = client.delete(f"/plays/{play_id}")
        assert deleted_again.status_code == 404

    def test_store_rejects_invalid_policy(self, client: TestClient) -> None:
        response = client.put("/plays/bad", json={"play": {"root": {"scene": "nope"}}})
        assert response.status_code == 400
