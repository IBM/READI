"""Authenticated multi-tenant API and vault governance.

The app combines API-key/JWT authentication, role-based authorization,
tenant-scoped policy and vault namespaces, per-tenant rate limits, and an
authenticated audit trail.  It exposes detection/masking, reversible
re-identification, policy administration, and vault lifecycle operations.

Run with::

    uvicorn risk_assessment.entry_points.auth.api:app
"""

from __future__ import annotations

import base64
import binascii
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator

from risk_assessment.entry_points.auth.config import AuthConfig
from risk_assessment.entry_points.auth.identity import (
    AuthenticationError,
    Principal,
    build_authenticator,
)
from risk_assessment.entry_points.auth.tenancy import (
    AuditEvent,
    AuditLog,
    RateLimiter,
    TenantRegistry,
    utc_now_iso,
)
from risk_assessment.entry_points.rest.service import AsyncDetectionService
from risk_assessment.masking.vault import (
    AccessDeniedError,
    AccessLog,
    ReidentificationService,
    UnknownPseudonymError,
    VaultAccessEvent,
    VaultAuthorizationError,
)

MASK_ROLES = ("mask", "policy-admin")
POLICY_ADMIN_ROLES = ("policy-admin",)
AUDITOR_ROLES = ("auditor", "policy-admin")
REIDENTIFY_ROLES = ("reidentify",)


class AuthRuntime:
    """Shared state for the authenticated API."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        analyzer: Any = None,
        clock: Any = None,
    ) -> None:
        self.config = config
        self.audit = AuditLog(config.audit_log_path)
        self.registry = TenantRegistry(config, clock=clock)
        self.rate_limiter = RateLimiter(config.rate_limit_per_minute, clock=clock)
        self.authenticator = build_authenticator(config)
        self._analyzer = analyzer
        self._service: AsyncDetectionService | None = None

    def detection_service(self) -> AsyncDetectionService:
        """Return the detection service, creating it on first use."""
        if self._service is None:
            analyzer = self._analyzer
            if analyzer is None:
                from risk_assessment.readi.analyzer import READIAnalyzer

                kind = (
                    READIAnalyzer.DetectionType.PII
                    if self.config.detection_type == "pii"
                    else READIAnalyzer.DetectionType.PHI
                )
                analyzer = READIAnalyzer(detection_type=kind)
            self._service = AsyncDetectionService(analyzer)
        return self._service


class _VaultAuditAdapter(AccessLog):
    """Adapt vault access events to the authenticated audit trail."""

    def __init__(self, audit: AuditLog, principal: Principal) -> None:
        self._audit = audit
        self._principal = principal

    def record(self, event: VaultAccessEvent) -> None:
        self._audit.record(
            AuditEvent(
                timestamp=event.timestamp,
                tenant=self._principal.tenant,
                subject=self._principal.subject,
                action=event.action,
                outcome=event.outcome,
                details={"purpose": event.purpose, "pseudonym": event.pseudonym},
            )
        )


class MaskRequest(BaseModel):
    """Request body for /v1/mask."""

    text: str = Field(..., min_length=1, max_length=1_000_000)
    action: str = Field("redact", description="redact or pseudonymize")


class DetectRequest(BaseModel):
    """Request body for /v1/detect."""

    text: str = Field(..., min_length=1, max_length=1_000_000)


class ReidentifyRequest(BaseModel):
    """Request body for /v1/reidentify."""

    pseudonym: str = Field(..., min_length=1)
    purpose: str = Field(..., min_length=1, max_length=256)


class PolicyDocument(BaseModel):
    """Request body for storing a Play policy."""

    play: dict[str, Any]


class EraseRequest(BaseModel):
    """Request body for /v1/vault/erase."""

    pseudonym: str | None = None
    all: bool = False

    @model_validator(mode="after")
    def _exactly_one_target(self) -> EraseRequest:
        if (self.pseudonym is None) == (not self.all):
            raise ValueError("Provide either 'pseudonym' or 'all: true'")
        return self


class RekeyRequest(BaseModel):
    """Request body for /v1/vault/rekey."""

    key: str = Field(..., min_length=1, description="Base64-encoded 32-byte key")


def _principal(request: Request) -> Principal:
    principal = getattr(request.state, "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    return principal


def require_roles(*roles: str):
    """FastAPI dependency enforcing role membership."""

    def dependency(principal: Principal = Depends(_principal)) -> Principal:
        if not principal.has_any_role(*roles):
            raise HTTPException(status_code=403, detail="Insufficient role")
        return principal

    return dependency


def create_auth_app(
    config: AuthConfig | None = None,
    *,
    analyzer: Any = None,
    clock: Any = None,
) -> FastAPI:
    """Create the authenticated multi-tenant ASGI application."""
    config = config or AuthConfig.from_env()
    runtime = AuthRuntime(config, analyzer=analyzer, clock=clock)

    app = FastAPI(
        title="READI Authenticated Privacy API",
        description="Multi-tenant PII/PHI detection, masking and vault governance.",
        version="1.0.0",
    )
    app.state.runtime = runtime

    @app.middleware("http")
    async def security_context(request: Request, call_next):
        path = request.url.path
        if path in {"/health", "/openapi.json"} or path.startswith("/docs"):
            return await call_next(request)

        try:
            principal = runtime.authenticator.authenticate(request.headers)
        except AuthenticationError:
            return JSONResponse(
                status_code=401,
                content={"error": {"message": "Authentication failed", "type": "authentication_error"}},
            )
        if principal is None:
            return JSONResponse(
                status_code=401,
                content={"error": {"message": "Authentication required", "type": "authentication_error"}},
            )
        if not runtime.rate_limiter.allow(principal.tenant):
            return JSONResponse(
                status_code=429,
                content={"error": {"message": "Rate limit exceeded", "type": "rate_limit_error"}},
            )

        request.state.principal = principal
        response = await call_next(request)
        runtime.audit.record(
            AuditEvent(
                timestamp=utc_now_iso(),
                tenant=principal.tenant,
                subject=principal.subject,
                action=f"{request.method} {path}",
                outcome=str(response.status_code),
                details={"roles": sorted(principal.roles)},
            )
        )
        return response

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/auth/me")
    async def me(principal: Principal = Depends(_principal)) -> dict[str, Any]:
        return {
            "subject": principal.subject,
            "tenant": principal.tenant,
            "roles": sorted(principal.roles),
            "auth_method": principal.auth_method,
        }

    @app.post("/v1/detect")
    async def detect(
        body: DetectRequest,
        principal: Principal = Depends(require_roles(*MASK_ROLES)),
    ) -> dict[str, Any]:
        detection = await runtime.detection_service().detect(body.text)
        return {
            "tenant": principal.tenant,
            "entities": [entity.model_dump() for entity in detection.entities],
            "entity_counts": detection.entity_counts,
            "total": detection.total,
        }

    @app.post("/v1/mask")
    async def mask(
        body: MaskRequest,
        principal: Principal = Depends(require_roles(*MASK_ROLES)),
    ) -> dict[str, Any]:
        if body.action not in {"redact", "pseudonymize"}:
            raise HTTPException(status_code=400, detail="action must be 'redact' or 'pseudonymize'")

        detection = await runtime.detection_service().detect(body.text)
        vault = runtime.registry.vault_for(principal.tenant)
        masked = body.text
        for entity in sorted(detection.entities, key=lambda item: item.start, reverse=True):
            if body.action == "pseudonymize":
                replacement = vault.get_or_create(entity.entity_type, entity.text)
            else:
                replacement = "XXX"
            masked = masked[: entity.start] + replacement + masked[entity.end :]

        return {
            "tenant": principal.tenant,
            "masked_text": masked,
            "entity_counts": detection.entity_counts,
        }

    @app.post("/v1/reidentify")
    async def reidentify(
        body: ReidentifyRequest,
        principal: Principal = Depends(require_roles(*REIDENTIFY_ROLES)),
    ) -> dict[str, str]:
        vault = runtime.registry.vault_for(principal.tenant)
        service = ReidentificationService(
            vault,
            authorizer=lambda actor, purpose, pseudonym: True,
            access_log=_VaultAuditAdapter(runtime.audit, principal),
        )
        try:
            original = service.reidentify(
                body.pseudonym,
                actor=f"{principal.tenant}:{principal.subject}",
                purpose=body.purpose,
            )
        except UnknownPseudonymError as err:
            raise HTTPException(status_code=404, detail="Unknown pseudonym") from err
        except AccessDeniedError as err:
            raise HTTPException(status_code=403, detail="Re-identification denied") from err
        except (VaultAuthorizationError, ValueError) as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        return {"pseudonym": body.pseudonym, "original_text": original}

    @app.get("/v1/audit")
    async def export_audit(
        principal: Principal = Depends(require_roles(*AUDITOR_ROLES)),
    ) -> dict[str, Any]:
        return {"events": runtime.audit.export(principal.tenant)}

    @app.get("/v1/vault/entries")
    async def vault_entries(
        principal: Principal = Depends(require_roles(*AUDITOR_ROLES)),
    ) -> dict[str, Any]:
        entries = runtime.registry.vault_for(principal.tenant).entries()
        return {"entries": [entry.to_dict() for entry in entries]}

    @app.post("/v1/vault/erase")
    async def erase_vault_entries(
        body: EraseRequest,
        principal: Principal = Depends(require_roles(*POLICY_ADMIN_ROLES)),
    ) -> dict[str, Any]:
        vault = runtime.registry.vault_for(principal.tenant)
        if body.all:
            count = vault.erase_all()
        else:
            count = 1 if body.pseudonym is not None and vault.delete(body.pseudonym) else 0
        runtime.audit.record(
            AuditEvent(
                timestamp=utc_now_iso(),
                tenant=principal.tenant,
                subject=principal.subject,
                action="vault.erase",
                outcome="success",
                details={"all": body.all, "pseudonym": body.pseudonym, "count": count},
            )
        )
        return {"erased": count}

    @app.post("/v1/vault/rekey")
    async def rekey_vault(
        body: RekeyRequest,
        principal: Principal = Depends(require_roles(*POLICY_ADMIN_ROLES)),
    ) -> dict[str, str]:
        try:
            key = base64.urlsafe_b64decode(body.key)
        except (binascii.Error, ValueError) as err:
            raise HTTPException(status_code=400, detail="key must be base64-encoded") from err
        if len(key) != 32:
            raise HTTPException(status_code=400, detail="key must decode to 32 bytes")

        vault = runtime.registry.vault_for(principal.tenant)
        vault.rekey(key)
        runtime.audit.record(
            AuditEvent(
                timestamp=utc_now_iso(),
                tenant=principal.tenant,
                subject=principal.subject,
                action="vault.rekey",
                outcome="success",
                details={"key_id": vault.key_id},
            )
        )
        return {"status": "rekeyed", "key_id": vault.key_id}

    @app.post("/v1/vault/cleanup")
    async def cleanup_vault(
        principal: Principal = Depends(require_roles(*POLICY_ADMIN_ROLES)),
    ) -> dict[str, int]:
        count = runtime.registry.vault_for(principal.tenant).cleanup_expired()
        runtime.audit.record(
            AuditEvent(
                timestamp=utc_now_iso(),
                tenant=principal.tenant,
                subject=principal.subject,
                action="vault.cleanup",
                outcome="success",
                details={"count": count},
            )
        )
        return {"removed": count}

    @app.get("/v1/policies")
    async def list_policies(
        principal: Principal = Depends(require_roles(*MASK_ROLES)),
    ) -> dict[str, list[str]]:
        return {"policy_ids": runtime.registry.play_store_for(principal.tenant).list_ids()}

    @app.get("/v1/policies/{policy_id}")
    async def get_policy(
        policy_id: str,
        principal: Principal = Depends(require_roles(*MASK_ROLES)),
    ) -> dict[str, Any]:
        spec = runtime.registry.play_store_for(principal.tenant).get(policy_id)
        if spec is None:
            raise HTTPException(status_code=404, detail="Unknown policy")
        return {"policy_id": policy_id, "play": spec}

    @app.put("/v1/policies/{policy_id}")
    async def put_policy(
        policy_id: str,
        body: PolicyDocument,
        principal: Principal = Depends(require_roles(*POLICY_ADMIN_ROLES)),
    ) -> dict[str, str]:
        runtime.registry.play_store_for(principal.tenant).put(policy_id, body.play)
        return {"policy_id": policy_id, "status": "stored"}

    @app.delete("/v1/policies/{policy_id}")
    async def delete_policy(
        policy_id: str,
        principal: Principal = Depends(require_roles(*POLICY_ADMIN_ROLES)),
    ) -> dict[str, str]:
        if not runtime.registry.play_store_for(principal.tenant).delete(policy_id):
            raise HTTPException(status_code=404, detail="Unknown policy")
        return {"policy_id": policy_id, "status": "deleted"}

    return app


app = create_auth_app()
