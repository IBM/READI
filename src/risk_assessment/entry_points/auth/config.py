"""Configuration for the authenticated multi-tenant API."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ApiKeyRecord:
    """Identity associated with an API key."""

    subject: str
    tenant: str
    roles: frozenset[str]

    def __post_init__(self) -> None:
        if not self.subject:
            raise ValueError("subject must not be empty")
        if not self.tenant:
            raise ValueError("tenant must not be empty")
        object.__setattr__(self, "roles", frozenset(self.roles))


@dataclass(slots=True)
class AuthConfig:
    """Authentication, tenancy and vault-governance configuration.

    Attributes:
        api_keys: API key to identity mapping.
        jwt_secret: Shared secret for HS256/HS384/HS512 tokens.
        jwt_algorithms: Allowed JWT algorithms.
        jwt_issuer: Required token issuer, if any.
        jwt_audience: Required token audience, if any.
        jwks_url: OIDC/JWKS endpoint for asymmetric token validation.
        tenant_claim: JWT claim holding the tenant identifier.
        roles_claim: JWT claim holding the role list.
        detection_type: ``"phi"`` or ``"pii"`` detection profile.
        rate_limit_per_minute: Per-tenant request budget (0 disables).
        vault_ttl_seconds: Optional TTL for vault entries.
        vault_key: Optional 32-byte master key for tenant vaults.
        audit_log_path: Optional JSONL path for the audit trail.
    """

    api_keys: dict[str, ApiKeyRecord] = field(default_factory=dict)
    jwt_secret: str | None = None
    jwt_algorithms: tuple[str, ...] = ("HS256",)
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    jwks_url: str | None = None
    tenant_claim: str = "tenant"
    roles_claim: str = "roles"
    detection_type: str = "phi"
    rate_limit_per_minute: int = 60
    vault_ttl_seconds: int | None = None
    vault_key: bytes | None = None
    audit_log_path: str | None = None

    def __post_init__(self) -> None:
        if self.detection_type not in {"phi", "pii"}:
            raise ValueError("detection_type must be 'phi' or 'pii'")
        if self.rate_limit_per_minute < 0:
            raise ValueError("rate_limit_per_minute must be non-negative")
        if self.vault_ttl_seconds is not None and self.vault_ttl_seconds < 1:
            raise ValueError("vault_ttl_seconds must be >= 1")
        if self.vault_key is not None and len(self.vault_key) != 32:
            raise ValueError("vault_key must be 32 bytes")

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> AuthConfig:
        """Build a configuration from ``READI_AUTH_*`` environment variables."""
        env: dict[str, str] = dict(os.environ) if environ is None else environ
        api_keys: dict[str, ApiKeyRecord] = {}
        if env.get("READI_AUTH_API_KEYS"):
            for key, record in json.loads(env["READI_AUTH_API_KEYS"]).items():
                api_keys[key] = ApiKeyRecord(
                    subject=record["subject"],
                    tenant=record["tenant"],
                    roles=frozenset(record.get("roles", [])),
                )

        vault_key = None
        if env.get("READI_AUTH_VAULT_KEY"):
            vault_key = base64.urlsafe_b64decode(env["READI_AUTH_VAULT_KEY"])

        return cls(
            api_keys=api_keys,
            jwt_secret=env.get("READI_AUTH_JWT_SECRET"),
            jwt_issuer=env.get("READI_AUTH_JWT_ISSUER"),
            jwt_audience=env.get("READI_AUTH_JWT_AUDIENCE"),
            jwks_url=env.get("READI_AUTH_JWKS_URL"),
            detection_type=env.get("READI_AUTH_DETECTION_TYPE", "phi"),
            rate_limit_per_minute=int(env.get("READI_AUTH_RATE_LIMIT", "60")),
            vault_ttl_seconds=int(env["READI_AUTH_VAULT_TTL"]) if env.get("READI_AUTH_VAULT_TTL") else None,
            vault_key=vault_key,
            audit_log_path=env.get("READI_AUTH_AUDIT_LOG"),
        )
