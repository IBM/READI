"""Directions: small, safe guards for conditional processing.

Directions deliberately are not a programming language.  They are a
JSON-logic-style tree of comparisons and boolean operators evaluated
against metadata, with no access to Python objects or callables.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from risk_assessment.masking.play.errors import PlayConfigurationError


class Direction:
    """A validated boolean expression."""

    def __init__(self, spec: Any) -> None:
        self.spec = spec
        self._validate(spec)

    def evaluate(self, metadata: Mapping[str, Any], payload_size: int = 0) -> bool:
        """Evaluate the direction against ``metadata``."""
        return bool(self._eval(self.spec, metadata, payload_size))

    def _eval(self, spec: Any, metadata: Mapping[str, Any], payload_size: int) -> Any:
        if not isinstance(spec, Mapping):
            return spec
        if "var" in spec:
            return self._resolve(spec["var"], metadata, payload_size)
        if len(spec) != 1:
            raise PlayConfigurationError("A Direction object must have exactly one operator")
        operator, operands = next(iter(spec.items()))
        values = operands if isinstance(operands, list) else [operands]

        if operator == "and":
            return all(self._eval(value, metadata, payload_size) for value in values)
        if operator == "or":
            return any(self._eval(value, metadata, payload_size) for value in values)
        if operator == "not":
            return not self._eval(values[0], metadata, payload_size)
        if operator == "truthy":
            return bool(self._eval(values[0], metadata, payload_size))
        if operator == "exists":
            return self._eval(values[0], metadata, payload_size) is not None

        evaluated = [self._eval(value, metadata, payload_size) for value in values]
        if operator == "eq":
            return evaluated[0] == evaluated[1]
        if operator == "ne":
            return evaluated[0] != evaluated[1]
        if operator == "in":
            return evaluated[0] in evaluated[1]
        if operator in {"gt", "gte", "lt", "lte"}:
            left, right = evaluated[0], evaluated[1]
            if operator == "gt":
                return left > right
            if operator == "gte":
                return left >= right
            if operator == "lt":
                return left < right
            return left <= right
        raise PlayConfigurationError(f"Unknown Direction operator {operator!r}")

    def _resolve(self, path: Any, metadata: Mapping[str, Any], payload_size: int) -> Any:
        if not isinstance(path, str):
            raise PlayConfigurationError("A Direction 'var' must be a string")
        if path == "payload.size":
            return payload_size
        parts = path.split(".")
        if parts[0] != "metadata":
            raise PlayConfigurationError("Direction variables must start with 'metadata.' or be 'payload.size'")
        current: Any = metadata
        for part in parts[1:]:
            if not isinstance(current, Mapping) or part not in current:
                return None
            current = current[part]
        return current

    def _validate(self, spec: Any) -> None:
        if not isinstance(spec, Mapping):
            return
        if "var" in spec:
            path = spec["var"]
            if not isinstance(path, str):
                raise PlayConfigurationError("A Direction 'var' must be a string")
            if path != "payload.size" and not path.startswith("metadata."):
                raise PlayConfigurationError(
                    "Direction variables must start with 'metadata.' or be 'payload.size'",
                )
            return
        if len(spec) != 1:
            raise PlayConfigurationError("A Direction object must have exactly one operator")
        operator, operands = next(iter(spec.items()))
        if operator not in {"and", "or", "not", "truthy", "exists", "eq", "ne", "in", "gt", "gte", "lt", "lte"}:
            raise PlayConfigurationError(f"Unknown Direction operator {operator!r}")
        values = operands if isinstance(operands, list) else [operands]
        if operator in {"not", "truthy", "exists"} and len(values) != 1:
            raise PlayConfigurationError(f"Direction {operator!r} expects one operand")
        if operator in {"eq", "ne", "in", "gt", "gte", "lt", "lte"} and len(values) != 2:
            raise PlayConfigurationError(f"Direction {operator!r} expects two operands")
        if operator in {"and", "or"} and not values:
            raise PlayConfigurationError(f"Direction {operator!r} expects at least one operand")
        for value in values:
            self._validate(value)


def optional_direction(spec: Any) -> Direction | None:
    """Build a Direction from an optional policy value."""
    if spec is None:
        return None
    if isinstance(spec, bool):
        return Direction(spec)
    return Direction(spec)


def ensure_sequence(value: Any) -> Sequence[Any]:
    """Return ``value`` as a sequence, wrapping scalars."""
    return value if isinstance(value, list) else [value]
