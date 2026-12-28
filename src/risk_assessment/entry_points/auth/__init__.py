"""Authenticated multi-tenant API and vault governance (optional ``auth`` extra).

The app provides API-key and JWT/OIDC authentication, role-based
authorization (``mask``, ``policy-admin``, ``reidentify``, ``auditor``),
tenant-scoped policy and vault namespaces, per-tenant rate limits, and an
authenticated audit trail.

Run with::

    pip install 'readi-privacy[security]'
    uvicorn risk_assessment.entry_points.auth.api:app
"""

from __future__ import annotations

from typing import Any

from risk_assessment.entry_points.auth.config import ApiKeyRecord, AuthConfig
from risk_assessment.entry_points.auth.identity import (
    APIKeyAuthenticator,
    AuthenticationError,
    Authenticator,
    ChainAuthenticator,
    JWTAuthenticator,
    Principal,
)
from risk_assessment.entry_points.auth.tenancy import (
    AuditEvent,
    AuditLog,
    GovernedVault,
    RateLimiter,
    TenantRegistry,
    VaultEntryInfo,
)

__all__ = [
    "APIKeyAuthenticator",
    "ApiKeyRecord",
    "AuditEvent",
    "AuditLog",
    "AuthConfig",
    "AuthenticationError",
    "Authenticator",
    "ChainAuthenticator",
    "GovernedVault",
    "JWTAuthenticator",
    "Principal",
    "RateLimiter",
    "TenantRegistry",
    "VaultEntryInfo",
]


def __getattr__(name: str) -> Any:
    """Load the ASGI application on demand."""
    if name in {"app", "create_auth_app"}:
        from risk_assessment.entry_points.auth.api import app, create_auth_app

        return create_auth_app if name == "create_auth_app" else app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
