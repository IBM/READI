"""Per-run state and execution context for the Play engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from risk_assessment.masking.play.spans import Span

if TYPE_CHECKING:
    from collections.abc import Mapping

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
class Selection:
    """A payload fragment selected for further processing."""

    start: int
    end: int
    text: str
    entity_type: str | None = None
    role: Any = None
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
    role: Any
    state: PlayState
    metadata: Mapping[str, Any]
    runtime: PlayRuntime
    disguise: Any = None


__all__ = ["DisguiseContext", "PlayState", "RunContext", "Selection", "Span"]
