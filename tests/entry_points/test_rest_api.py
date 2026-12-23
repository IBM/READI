"""Tests for the READI REST API."""

import pytest
from fastapi.testclient import TestClient

from risk_assessment.entry_points.rest.api import app
from risk_assessment.entry_points.rest.schemas import (
    BatchRequest,
    DetectionRequest,
    RedactionRequest,
)


@pytest.fixture()
def client():
    return TestClient(app)


SAMPLE_TEXT = "Patient John Doe has email john.doe@example.com and phone 555-123-4567."


class TestHealth:
    def test_health(self, client):
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


class TestDetectPhi:
    def test_detect_phi(self, client):
        response = client.post("/detect_phi", json={"text": SAMPLE_TEXT})
        assert response.status_code == 200
        data = response.json()
        assert "entities" in data
        assert "entity_counts" in data
        assert "total" in data
        assert data["total"] >= 0

    def test_detect_phi_empty_text(self, client):
        response = client.post("/detect_phi", json={"text": ""})
        assert response.status_code == 422  # Pydantic validation: min_length=1

    def test_entities_have_structure(self, client):
        response = client.post("/detect_phi", json={"text": SAMPLE_TEXT})
        data = response.json()
        for entity in data["entities"]:
            assert "entity_type" in entity
            assert "text" in entity
            assert "start" in entity
            assert "end" in entity
            assert entity["start"] < entity["end"]


class TestDetectPii:
    def test_detect_pii(self, client):
        """PII detection uses the spaCy trf model, which may fail on some setups."""
        try:
            response = client.post("/detect_pii", json={"text": SAMPLE_TEXT})
        except Exception:
            pytest.skip("spaCy trf model not loadable in this environment")
        assert response.status_code == 200
        data = response.json()
        assert "entities" in data


class TestRedact:
    def test_redact_default(self, client):
        response = client.post("/redact", json={"text": SAMPLE_TEXT, "action": "redact"})
        assert response.status_code == 200
        data = response.json()
        assert "masked_text" in data
        assert "entities" in data

    def test_redact_invalid_action(self, client):
        response = client.post("/redact", json={"text": SAMPLE_TEXT, "action": "unknown"})
        assert response.status_code == 400

    def test_redact_synthetic(self, client):
        response = client.post("/redact", json={"text": SAMPLE_TEXT, "action": "synthetic"})
        assert response.status_code == 200
        data = response.json()
        assert "masked_text" in data


class TestBatch:
    def test_batch(self, client):
        request = {
            "documents": [
                {"id": "doc-1", "text": "John Doe's email is john@example.com"},
                {"id": "doc-2", "text": "Patient Jane Smith, SSN 123-45-6789"},
            ]
        }
        response = client.post("/batch", json=request)
        assert response.status_code == 200
        data = response.json()
        assert data["total_documents"] == 2
        assert len(data["results"]) == 2
        assert data["total_entities"] >= 0
        assert data["errors"] == 0

    def test_batch_empty(self, client):
        response = client.post("/batch", json={"documents": []})
        assert response.status_code == 422  # Pydantic: min_length=1

    def test_batch_preserves_ids(self, client):
        request = {"documents": [{"id": "custom-id", "text": "hello world"}]}
        response = client.post("/batch", json=request)
        data = response.json()
        assert data["results"][0]["id"] == "custom-id"


class TestSchemas:
    def test_detection_request_valid(self):
        req = DetectionRequest(text="hello")
        assert req.text == "hello"

    def test_detection_request_empty_rejected(self):
        import pytest as pt

        with pt.raises(ValueError):
            DetectionRequest(text="")

    def test_redaction_request_defaults(self):
        req = RedactionRequest(text="hello")
        assert req.action == "redact"

    def test_batch_request_valid(self):
        req = BatchRequest(documents=[{"id": "a", "text": "b"}])
        assert len(req.documents) == 1
