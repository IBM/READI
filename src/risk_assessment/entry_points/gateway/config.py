"""Configuration for the OpenAI-compatible privacy gateway."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class GatewayPolicy:
    """Privacy policy applied to a gateway request.

    Attributes:
        name: Human-readable policy name.
        detection_type: ``"phi"`` or ``"pii"`` detection profile.
        entity_types: Entity types to pseudonymize; ``None`` means all.
        fail_closed: If True, pseudonymization failures reject the request
            instead of forwarding it upstream.
    """

    name: str = "default"
    detection_type: str = "phi"
    entity_types: frozenset[str] | None = None
    fail_closed: bool = True

    def __post_init__(self) -> None:
        if self.detection_type not in {"phi", "pii"}:
            raise ValueError("detection_type must be 'phi' or 'pii'")
        if self.entity_types is not None:
            object.__setattr__(self, "entity_types", frozenset(self.entity_types))


@dataclass(slots=True)
class GatewayConfig:
    """Runtime configuration for the privacy gateway.

    Attributes:
        upstream_base_url: Base URL of the OpenAI-compatible upstream API.
        api_key: Optional bearer token used when the client sends none.
        default_policy: Policy used when no route, model or tenant matches.
        route_policies: Policies keyed by request path.
        model_policies: Policies keyed by the request's ``model`` value.
        tenant_policies: Policies keyed by the tenant header value.
        session_ttl_seconds: Idle time after which a session mapping expires.
        request_timeout_seconds: Timeout for upstream requests.
        session_header: Header carrying the gateway session identifier.
        tenant_header: Header carrying the tenant identifier.
    """

    upstream_base_url: str = "https://api.openai.com/v1"
    api_key: str | None = None
    default_policy: GatewayPolicy = field(default_factory=GatewayPolicy)
    route_policies: dict[str, GatewayPolicy] = field(default_factory=dict)
    model_policies: dict[str, GatewayPolicy] = field(default_factory=dict)
    tenant_policies: dict[str, GatewayPolicy] = field(default_factory=dict)
    session_ttl_seconds: int = 3600
    request_timeout_seconds: float = 60.0
    session_header: str = "X-READI-Session-ID"
    tenant_header: str = "X-READI-Tenant-ID"

    def __post_init__(self) -> None:
        if self.session_ttl_seconds < 1:
            raise ValueError("session_ttl_seconds must be >= 1")
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")
        self.upstream_base_url = self.upstream_base_url.rstrip("/")

    def policy_for(self, route: str, model: str | None, tenant: str | None) -> GatewayPolicy:
        """Resolve the policy for a request.

        Precedence: tenant, model, route, default.
        """
        if tenant and tenant in self.tenant_policies:
            return self.tenant_policies[tenant]
        if model and model in self.model_policies:
            return self.model_policies[model]
        if route in self.route_policies:
            return self.route_policies[route]
        return self.default_policy

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> GatewayConfig:
        """Build a configuration from environment variables."""
        env: dict[str, str] = dict(os.environ) if environ is None else environ
        default_policy = GatewayPolicy(
            name="env",
            detection_type=env.get("READI_GATEWAY_DETECTION_TYPE", "phi"),
            entity_types=frozenset(
                item.strip() for item in env.get("READI_GATEWAY_ENTITY_TYPES", "").split(",") if item.strip()
            )
            or None,
            fail_closed=env.get("READI_GATEWAY_FAIL_CLOSED", "true").strip().lower() not in {"0", "false", "no", "off"},
        )
        return cls(
            upstream_base_url=env.get("READI_GATEWAY_UPSTREAM_URL", "https://api.openai.com/v1"),
            api_key=env.get("READI_GATEWAY_API_KEY") or env.get("OPENAI_API_KEY"),
            default_policy=default_policy,
            session_ttl_seconds=int(env.get("READI_GATEWAY_SESSION_TTL", "3600")),
            request_timeout_seconds=float(env.get("READI_GATEWAY_TIMEOUT", "60")),
        )
