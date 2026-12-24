"""The Play: a compiled, reusable masking policy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from risk_assessment.masking.play.disguises import DisguiseRegistry
from risk_assessment.masking.play.errors import PlayConfigurationError
from risk_assessment.masking.play.pattern import compile_pattern
from risk_assessment.masking.play.runtime import PlayRuntime
from risk_assessment.masking.play.scenes import Scene
from risk_assessment.masking.play.state import PlayState, RunContext
from risk_assessment.reporting.audit import MaskingAuditTrail


class Play:
    """A compiled masking policy.

    A Play is safe to reuse across documents and threads.  Repeatable
    disguises keep their state (sequential tags, synthetic mappings) at
    the Play level; per-call secrets and metadata live in
    :class:`PlayState` and ``metadata``.
    """

    def __init__(self, root: Scene, runtime: PlayRuntime, *, source: str | None = None) -> None:
        self._root = root
        self._runtime = runtime
        self.source = source

    @classmethod
    def from_dict(
        cls,
        spec: dict[str, Any],
        *,
        bindings: dict[str, Any] | None = None,
        registry: DisguiseRegistry | None = None,
    ) -> Play:
        """Compile a Play from a policy dictionary."""
        runtime = PlayRuntime(bindings)
        root = compile_pattern(
            spec,
            registry=registry or DisguiseRegistry.with_defaults(),
            runtime=runtime,
        )
        return cls(root, runtime)

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        bindings: dict[str, Any] | None = None,
        registry: DisguiseRegistry | None = None,
    ) -> Play:
        """Load and compile a Play policy from a JSON file."""
        policy_path = Path(path)
        try:
            spec = json.loads(policy_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            raise PlayConfigurationError(f"Unable to load Play policy {policy_path}: {err}") from err
        if not isinstance(spec, dict):
            raise PlayConfigurationError("A Play policy must be a JSON object")
        return cls.from_dict(spec, bindings=bindings, registry=registry)

    def run(
        self,
        payload: str,
        *,
        metadata: dict[str, Any] | None = None,
        state: PlayState | None = None,
        audit: MaskingAuditTrail | None = None,
        document_id: Any = None,
    ) -> str:
        """Process ``payload`` according to the compiled policy."""
        context = RunContext(
            metadata=metadata or {},
            state=state or PlayState(),
            runtime=self._runtime,
            audit=audit,
            document_id=document_id,
        )
        return self._root.run(payload, context)
