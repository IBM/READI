"""Tests for the authenticated multi-tenant API and vault governance."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient

from risk_assessment.classification.unstructured import Entity
from risk_assessment.entry_points.auth.api import create_auth_app
from risk_assessment.entry_points.auth.config import ApiKeyRecord, AuthConfig

JWT_SECRET = "test-secret-key-0123456789-0123456789"  # pragma: allowlist secret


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


@pytest.fixture()
def config() -> AuthConfig:
    return AuthConfig(
        api_keys={
            "admin-key": ApiKeyRecord(
                subject="admin",
                tenant="acme",
                roles=frozenset({"mask", "policy-admin", "reidentify", "auditor"}),
            ),
            "mask-key": ApiKeyRecord(subject="masker", tenant="acme", roles=frozenset({"mask"})),
            "auditor-key": ApiKeyRecord(subject="auditor", tenant="acme", roles=frozenset({"auditor"})),
            "other-key": ApiKeyRecord(
                subject="other",
                tenant="other",
                roles=frozenset({"mask", "reidentify"}),
            ),
        },
        jwt_secret=JWT_SECRET,
        rate_limit_per_minute=1000,
    )


def make_client(config: AuthConfig, *, clock=None) -> TestClient:
    return TestClient(create_auth_app(config, analyzer=StubAnalyzer(), clock=clock))


def auth(key: str) -> dict[str, str]:
    return {"X-API-Key": key}


class TestAuthentication:
    def test_health_is_public(self, config):
        client = make_client(config)
        assert client.get("/health").json() == {"status": "ok"}

    def test_credentials_required(self, config):
        client = make_client(config)
        assert client.get("/v1/auth/me").status_code == 401
        assert client.get("/v1/auth/me", headers=auth("bad")).status_code == 401

    def test_api_key(self, config):
        client = make_client(config)

        response = client.get("/v1/auth/me", headers=auth("mask-key"))

        assert response.status_code == 200
        assert response.json() == {
            "subject": "masker",
            "tenant": "acme",
            "roles": ["mask"],
            "auth_method": "api-key",
        }

    def test_bearer_api_key(self, config):
        client = make_client(config)

        response = client.get("/v1/auth/me", headers={"Authorization": "Bearer mask-key"})

        assert response.status_code == 200
        assert response.json()["subject"] == "masker"

    def test_jwt(self, config):
        token = jwt.encode(
            {
                "sub": "jwt-user",
                "tenant": "acme",
                "roles": ["mask"],
                "exp": datetime.now(UTC) + timedelta(minutes=5),
            },
            JWT_SECRET,
            algorithm="HS256",
        )
        client = make_client(config)

        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})

        assert response.status_code == 200
        assert response.json() == {
            "subject": "jwt-user",
            "tenant": "acme",
            "roles": ["mask"],
            "auth_method": "jwt",
        }

    def test_expired_jwt_rejected(self, config):
        token = jwt.encode(
            {
                "sub": "jwt-user",
                "tenant": "acme",
                "roles": ["mask"],
                "exp": datetime.now(UTC) - timedelta(minutes=5),
            },
            JWT_SECRET,
            algorithm="HS256",
        )
        client = make_client(config)

        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})

        assert response.status_code == 401

    def test_jwt_wrong_secret_rejected(self, config):
        token = jwt.encode(
            {"sub": "jwt-user", "tenant": "acme", "roles": ["mask"]},
            "a-different-secret-key-0123456789-0123456789",
            algorithm="HS256",
        )
        client = make_client(config)

        response = client.get("/v1/auth/me", headers={"Authorization": f"Bearer {token}"})

        assert response.status_code == 401


class TestAuthorization:
    def test_mask_role_can_mask(self, config):
        client = make_client(config)

        response = client.post(
            "/v1/mask",
            headers=auth("mask-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        )

        assert response.status_code == 200
        assert response.json()["tenant"] == "acme"
        assert response.json()["masked_text"] == "acme-00000001"
        assert response.json()["entity_counts"] == {"Email": 1}

    def test_mask_role_cannot_reidentify(self, config):
        client = make_client(config)

        response = client.post(
            "/v1/reidentify",
            headers=auth("mask-key"),
            json={"pseudonym": "acme-00000001", "purpose": "support"},
        )

        assert response.status_code == 403

    def test_mask_role_cannot_read_audit(self, config):
        client = make_client(config)
        assert client.get("/v1/audit", headers=auth("mask-key")).status_code == 403

    def test_auditor_can_read_audit(self, config):
        client = make_client(config)
        assert client.get("/v1/audit", headers=auth("auditor-key")).status_code == 200

    def test_policy_admin_required_for_policy_writes(self, config):
        client = make_client(config)

        forbidden = client.put("/v1/policies/p1", headers=auth("mask-key"), json={"play": {}})
        assert forbidden.status_code == 403
        stored = client.put("/v1/policies/p1", headers=auth("admin-key"), json={"play": {}})
        assert stored.status_code == 200


class TestVaultGovernance:
    def test_reidentify_round_trip(self, config):
        client = make_client(config)
        masked = client.post(
            "/v1/mask",
            headers=auth("admin-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        ).json()["masked_text"]

        response = client.post(
            "/v1/reidentify",
            headers=auth("admin-key"),
            json={"pseudonym": masked, "purpose": "customer support"},
        )

        assert response.status_code == 200
        assert response.json() == {"pseudonym": masked, "original_text": "alice@example.com"}

    def test_tenant_isolation(self, config):
        client = make_client(config)
        masked = client.post(
            "/v1/mask",
            headers=auth("admin-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        ).json()["masked_text"]

        response = client.post(
            "/v1/reidentify",
            headers=auth("other-key"),
            json={"pseudonym": masked, "purpose": "support"},
        )

        assert response.status_code == 404

    def test_vault_ttl_expiry(self, config):
        now = [1000.0]
        ttl_config = AuthConfig(
            api_keys=config.api_keys,
            jwt_secret=JWT_SECRET,
            vault_ttl_seconds=10,
            rate_limit_per_minute=1000,
        )
        client = make_client(ttl_config, clock=lambda: now[0])
        masked = client.post(
            "/v1/mask",
            headers=auth("admin-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        ).json()["masked_text"]

        now[0] += 11
        response = client.post(
            "/v1/reidentify",
            headers=auth("admin-key"),
            json={"pseudonym": masked, "purpose": "support"},
        )

        assert response.status_code == 404

    def test_vault_erasure(self, config):
        client = make_client(config)
        masked = client.post(
            "/v1/mask",
            headers=auth("admin-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        ).json()["masked_text"]

        erased = client.post(
            "/v1/vault/erase",
            headers=auth("admin-key"),
            json={"pseudonym": masked},
        )
        assert erased.json() == {"erased": 1}

        response = client.post(
            "/v1/reidentify",
            headers=auth("admin-key"),
            json={"pseudonym": masked, "purpose": "support"},
        )
        assert response.status_code == 404

    def test_vault_rekey(self, config):
        client = make_client(config)
        masked = client.post(
            "/v1/mask",
            headers=auth("admin-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        ).json()["masked_text"]

        new_key = base64.urlsafe_b64encode(b"k" * 32).decode()
        rekeyed = client.post("/v1/vault/rekey", headers=auth("admin-key"), json={"key": new_key})
        assert rekeyed.status_code == 200
        assert rekeyed.json()["status"] == "rekeyed"

        response = client.post(
            "/v1/reidentify",
            headers=auth("admin-key"),
            json={"pseudonym": masked, "purpose": "support"},
        )
        assert response.status_code == 200
        assert response.json()["original_text"] == "alice@example.com"

    def test_vault_entries_omit_originals(self, config):
        client = make_client(config)
        client.post(
            "/v1/mask",
            headers=auth("admin-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        )

        response = client.get("/v1/vault/entries", headers=auth("auditor-key"))

        assert response.status_code == 200
        entry = response.json()["entries"][0]
        assert entry["entity_type"] == "Email"
        assert "original_text" not in entry


class TestAuditAndPolicies:
    def test_audit_contains_identity_but_not_original(self, config):
        client = make_client(config)
        client.post(
            "/v1/mask",
            headers=auth("admin-key"),
            json={"text": "alice@example.com", "action": "pseudonymize"},
        )

        response = client.get("/v1/audit", headers=auth("auditor-key"))

        assert response.status_code == 200
        events = response.json()["events"]
        assert any(event["subject"] == "admin" and event["tenant"] == "acme" for event in events)
        assert all("alice@example.com" not in json.dumps(event) for event in events)

    def test_policy_crud_and_tenancy(self, config):
        client = make_client(config)

        assert (
            client.put(
                "/v1/policies/p1",
                headers=auth("admin-key"),
                json={"play": {"root": {"scene": "text"}}},
            ).status_code
            == 200
        )
        assert client.get("/v1/policies", headers=auth("mask-key")).json() == {"policy_ids": ["p1"]}
        assert client.get("/v1/policies/p1", headers=auth("mask-key")).json()["play"] == {"root": {"scene": "text"}}

        assert client.get("/v1/policies/p1", headers=auth("other-key")).status_code == 404

        deleted = client.delete("/v1/policies/p1", headers=auth("admin-key"))
        assert deleted.status_code == 200
        assert client.get("/v1/policies/p1", headers=auth("admin-key")).status_code == 404


class TestRateLimiting:
    def test_rate_limit_per_tenant(self, config):
        now = [1000.0]
        limited = AuthConfig(
            api_keys=config.api_keys,
            jwt_secret=JWT_SECRET,
            rate_limit_per_minute=2,
        )
        client = make_client(limited, clock=lambda: now[0])

        assert client.get("/v1/auth/me", headers=auth("mask-key")).status_code == 200
        assert client.get("/v1/auth/me", headers=auth("mask-key")).status_code == 200
        assert client.get("/v1/auth/me", headers=auth("mask-key")).status_code == 429

        assert client.get("/v1/auth/me", headers=auth("other-key")).status_code == 200
