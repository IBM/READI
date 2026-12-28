"""OpenAI-compatible privacy gateway (optional ``gateway`` extra).

The gateway pseudonymizes chat requests before they leave the trust
boundary and deanonymizes responses on the way back, using session-scoped
vault mappings.  It supports both regular and streaming chat completions.

Run with::

    pip install 'readi-privacy[gateway]'
    uvicorn risk_assessment.entry_points.gateway.api:app
"""

from __future__ import annotations

from typing import Any

from risk_assessment.entry_points.gateway.config import GatewayConfig, GatewayPolicy
from risk_assessment.entry_points.gateway.pseudonymizer import (
    StreamingDeanonymizer,
    deanonymize_text,
    pseudonymize_text,
)
from risk_assessment.entry_points.gateway.sessions import GatewaySession, SessionStore, SessionVault

__all__ = [
    "GatewayConfig",
    "GatewayPolicy",
    "GatewaySession",
    "SessionStore",
    "SessionVault",
    "StreamingDeanonymizer",
    "deanonymize_text",
    "pseudonymize_text",
]


def __getattr__(name: str) -> Any:
    """Load the ASGI application on demand."""
    if name in {"create_app", "app"}:
        from risk_assessment.entry_points.gateway.api import app, create_app

        return create_app if name == "create_app" else app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
