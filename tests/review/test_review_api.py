"""Tests for the review queue HTTP API."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from risk_assessment.review.api import create_review_app
from risk_assessment.review.queue import ReviewQueue


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_review_app(ReviewQueue()))


@pytest.fixture()
def created_item(client):
    response = client.post(
        "/v1/reviews",
        json={
            "document_id": "doc-1",
            "text": "Alice alice@example.com",
            "entities": [
                {"entity_type": "Person", "start": 0, "end": 5, "confidence": 0.99},
                {"entity_type": "Email", "start": 6, "end": 23, "confidence": 0.5},
            ],
            "policy": {"max_confidence": 0.85},
        },
    )
    assert response.status_code == 200
    return response.json()["items"][0]


class TestReviewAPI:
    def test_create_and_list(self, client, created_item):
        assert created_item["entity_type"] == "Email"
        assert created_item["status"] == "pending"

        listed = client.get("/v1/reviews", params={"status": "pending"})
        assert listed.status_code == 200
        assert listed.json()["count"] == 1
        assert listed.json()["items"][0]["id"] == created_item["id"]

    def test_get_item(self, client, created_item):
        response = client.get(f"/v1/reviews/{created_item['id']}")

        assert response.status_code == 200
        assert response.json()["entity_type"] == "Email"

    def test_adjudicate(self, client, created_item):
        response = client.post(
            f"/v1/reviews/{created_item['id']}/adjudicate",
            json={"decision": "accept", "reviewer": "alice", "rationale": "confirmed"},
        )

        assert response.status_code == 200
        assert response.json()["status"] == "accepted"
        assert response.json()["history"][0]["reviewer"] == "alice"

    def test_export(self, client, created_item):
        client.post(
            f"/v1/reviews/{created_item['id']}/adjudicate",
            json={"decision": "accept", "reviewer": "alice"},
        )

        response = client.get("/v1/reviews/export")

        assert response.status_code == 200
        assert response.json()["examples"][0]["span_text"] == "alice@example.com"

    def test_unknown_item(self, client):
        assert client.get("/v1/reviews/missing").status_code == 404
        assert (
            client.post(
                "/v1/reviews/missing/adjudicate",
                json={"decision": "accept", "reviewer": "alice"},
            ).status_code
            == 404
        )

    def test_invalid_decision(self, client, created_item):
        response = client.post(
            f"/v1/reviews/{created_item['id']}/adjudicate",
            json={"decision": "unknown", "reviewer": "alice"},
        )

        assert response.status_code == 400

    def test_health(self, client):
        assert client.get("/health").json() == {"status": "ok"}
