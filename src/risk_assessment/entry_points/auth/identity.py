"""Authentication and role-based identity for the multi-tenant API."""

from __future__ import annotations

import secrets
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from risk_assessment.entry_points.auth.config import ApiKeyRecord, AuthConfig


class AuthenticationError(Exception):
    """Raised when credentials are present but invalid."""


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated caller identity."""

    subject: str
    tenant: str
    roles: frozenset[str]
    auth_method: str

    def has_any_role(self, *roles: str) -> bool:
        """Return True if the principal holds at least one of ``roles``."""
        return bool(self.roles.intersection(roles))


class Authenticator(ABC):
    """Authenticate a request from its headers."""

    @abstractmethod
    def authenticate(self, headers: Mapping[str, str]) -> Principal | None:
        """Return a principal, or ``None`` if this authenticator does not apply."""


def _header(headers: Mapping[str, str], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


class APIKeyAuthenticator(Authenticator):
    """Authenticate ``X-API-Key`` or bearer API keys."""

    def __init__(self, api_keys: Mapping[str, ApiKeyRecord]) -> None:
        self._api_keys = dict(api_keys)

    def authenticate(self, headers: Mapping[str, str]) -> Principal | None:
        candidate = _header(headers, "x-api-key")
        if candidate is None:
            authorization = _header(headers, "authorization")
            if authorization and authorization.lower().startswith("bearer "):
                candidate = authorization[7:].strip()
        if candidate is None:
            return None
        for stored_key, record in self._api_keys.items():
            if secrets.compare_digest(candidate, stored_key):
                return Principal(
                    subject=record.subject,
                    tenant=record.tenant,
                    roles=record.roles,
                    auth_method="api-key",
                )
        return None


class JWTAuthenticator(Authenticator):
    """Authenticate bearer JWTs using a shared secret or OIDC/JWKS."""

    def __init__(self, config: AuthConfig) -> None:
        self._config = config
        self._jwk_client: Any = None
        if config.jwks_url:
            import jwt

            self._jwk_client = jwt.PyJWKClient(config.jwks_url)

    def authenticate(self, headers: Mapping[str, str]) -> Principal | None:
        authorization = _header(headers, "authorization")
        if not authorization or not authorization.lower().startswith("bearer "):
            return None
        token = authorization[7:].strip()
        if token.count(".") != 2:
            return None

        try:
            import jwt

            if self._jwk_client is not None:
                key: Any = self._jwk_client.get_signing_key_from_jwt(token).key
                algorithms = list(self._config.jwt_algorithms)
                if algorithms == ["HS256"]:
                    algorithms = ["RS256", "ES256"]
            else:
                if not self._config.jwt_secret:
                    return None
                key = self._config.jwt_secret
                algorithms = list(self._config.jwt_algorithms)

            claims = jwt.decode(
                token,
                key=key,
                algorithms=algorithms,
                issuer=self._config.jwt_issuer,
                audience=self._config.jwt_audience,
            )
        except Exception as err:
            raise AuthenticationError("Invalid or expired token") from err

        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise AuthenticationError("Token is missing a subject")
        tenant = claims.get(self._config.tenant_claim) or "default"
        roles = claims.get(self._config.roles_claim, [])
        if isinstance(roles, str):
            roles = [roles]
        if not isinstance(roles, list):
            raise AuthenticationError("Token roles claim must be a list")
        return Principal(
            subject=subject,
            tenant=str(tenant),
            roles=frozenset(str(role) for role in roles),
            auth_method="jwt",
        )


class ChainAuthenticator(Authenticator):
    """Try authenticators in order."""

    def __init__(self, *authenticators: Authenticator) -> None:
        self._authenticators = authenticators

    def authenticate(self, headers: Mapping[str, str]) -> Principal | None:
        for authenticator in self._authenticators:
            principal = authenticator.authenticate(headers)
            if principal is not None:
                return principal
        return None


def build_authenticator(config: AuthConfig) -> Authenticator:
    """Build the default authenticator chain for ``config``."""
    return ChainAuthenticator(
        APIKeyAuthenticator(config.api_keys),
        JWTAuthenticator(config),
    )
