"""Per-run state and execution context for the Play engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping

    from risk_assessment.masking.play.disguises import Disguise
    from risk_assessment.masking.play.roles import Role
    from risk_assessment.masking.play.runtime import PlayRuntime
    from risk_assessment.reporting.audit import MaskingAuditTrail


@dataclass(frozen=True, slots=True)
class PlayState:
    """Per-call secret material.

    Attributes:
        key: Optional 256-bit key used by keyed disguises.  It is excluded
            from ``repr`` and must never be logged or serialized.
        tweak: Non-secret domain separator, for example a tenant identifier.
    """

    key: bytes | None = field(default=None, repr=False)
    tweak: bytes = b""


@dataclass(frozen=True, slots=True)
class Span:
    """A half-open character span."""

    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Selection:
    """A payload fragment selected for further processing."""

    start: int
    end: int
    text: str
    entity_type: str | None = None
    role: Role | None = None
    meta: Any = None


@dataclass(slots=True)
class RunContext:
    """Mutable-per-call context passed through the scene graph."""

    metadata: Mapping[str, Any]
    state: PlayState
    runtime: PlayRuntime
    audit: MaskingAuditTrail | None = None
    document_id: Any = None
    selection_entity_type: str | None = None


@dataclass(frozen=True, slots=True)
class DisguiseContext:
    """Context handed to a disguise for one masking decision."""

    entity_type: str
    text: str
    role: Role | None
    state: PlayState
    metadata: Mapping[str, Any]
    runtime: PlayRuntime
    disguise: Disguise | None = None
