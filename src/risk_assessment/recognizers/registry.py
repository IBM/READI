"""Recognizer registry with Python entry-point discovery."""

from __future__ import annotations

import importlib.metadata
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from risk_assessment.recognizers.base import Recognizer, RecognizerConfigurationError, RecognizerFinding
from risk_assessment.recognizers.declarative import recognizer_from_dict


class RecognizerRegistry:
    """A named collection of recognizers.

    Recognizers can be registered directly, loaded from declarative JSON/YAML
    definitions, or discovered from the ``readi.recognizers`` entry-point
    group.  An entry point may expose a ``Recognizer`` instance, a
    ``Recognizer`` subclass, or a zero-argument factory returning one.
    """

    def __init__(self, recognizers: Iterable[Recognizer] | None = None) -> None:
        self._recognizers: dict[str, Recognizer] = {}
        for recognizer in recognizers or ():
            self.register(recognizer)

    def register(self, recognizer: Recognizer, *, replace: bool = False) -> None:
        """Register a recognizer under its configured name."""
        if not isinstance(recognizer, Recognizer):
            raise TypeError("recognizer must be a Recognizer instance")
        name = recognizer.config.name
        if name in self._recognizers and not replace:
            raise RecognizerConfigurationError(f"Recognizer {name!r} is already registered")
        self._recognizers[name] = recognizer

    def unregister(self, name: str) -> None:
        """Remove a recognizer by name."""
        if name not in self._recognizers:
            raise RecognizerConfigurationError(f"Unknown recognizer: {name!r}")
        del self._recognizers[name]

    def get(self, name: str) -> Recognizer:
        """Return a recognizer by name."""
        if name not in self._recognizers:
            raise RecognizerConfigurationError(f"Unknown recognizer: {name!r}")
        return self._recognizers[name]

    def names(self) -> list[str]:
        """Return registered names in sorted order."""
        return sorted(self._recognizers)

    def __len__(self) -> int:
        return len(self._recognizers)

    def __iter__(self):
        return iter(self._recognizers.values())

    def __contains__(self, name: object) -> bool:
        return name in self._recognizers

    def scan(self, text: str, *, entity_types: list[str] | None = None) -> list[RecognizerFinding]:
        """Run all registered recognizers over ``text``.

        Findings are sorted by position.  When several recognizers report the
        exact same span, only the highest-confidence finding is kept.
        """
        findings: list[RecognizerFinding] = []
        for recognizer in self._recognizers.values():
            findings.extend(recognizer.run(text))
        if entity_types is not None:
            allowed = set(entity_types)
            findings = [finding for finding in findings if finding.entity_type in allowed]

        best: dict[tuple[int, int], RecognizerFinding] = {}
        for finding in findings:
            key = (finding.start, finding.end)
            current = best.get(key)
            if current is None or finding.confidence > current.confidence:
                best[key] = finding
        return sorted(best.values(), key=lambda finding: (finding.start, finding.end, finding.recognizer))

    def discover(
        self,
        group: str = "readi.recognizers",
        *,
        entry_points_fn: Any = None,
    ) -> int:
        """Load recognizers from Python entry points.

        Args:
            group: Entry-point group to load.
            entry_points_fn: Optional callable returning entry points (for
                tests); defaults to :func:`importlib.metadata.entry_points`.

        Returns:
            Number of recognizers registered.
        """
        entry_points = entry_points_fn() if entry_points_fn is not None else importlib.metadata.entry_points()
        if hasattr(entry_points, "select"):
            selected = list(entry_points.select(group=group))
        else:
            selected = [entry_point for entry_point in entry_points if getattr(entry_point, "group", group) == group]

        count = 0
        for entry_point in selected:
            try:
                loaded = entry_point.load()
            except Exception as err:
                raise RecognizerConfigurationError(
                    f"Failed to load recognizer entry point {entry_point.name!r}: {err}"
                ) from err
            self.register(self._coerce(loaded, entry_point.name))
            count += 1
        return count

    @staticmethod
    def _coerce(loaded: Any, entry_point_name: str) -> Recognizer:
        if isinstance(loaded, Recognizer):
            return loaded
        if isinstance(loaded, type) and issubclass(loaded, Recognizer):
            return loaded()
        if callable(loaded):
            try:
                return RecognizerRegistry._coerce(loaded(), entry_point_name)
            except RecognizerConfigurationError:
                raise
            except Exception as err:
                raise RecognizerConfigurationError(f"Entry point {entry_point_name!r} factory failed: {err}") from err
        raise RecognizerConfigurationError(f"Entry point {entry_point_name!r} did not provide a Recognizer")

    @classmethod
    def from_dict(cls, spec: Any) -> RecognizerRegistry:
        """Build a registry from a declarative mapping."""
        return registry_from_dict(spec)

    @classmethod
    def from_file(cls, path: Any) -> RecognizerRegistry:
        """Build a registry from a JSON or YAML file."""
        return load_registry(path)


def registry_from_dict(spec: Any) -> RecognizerRegistry:
    """Build a registry from a mapping with a ``recognizers`` list."""
    if isinstance(spec, Mapping):
        entries = spec.get("recognizers")
    elif isinstance(spec, list):
        entries = spec
    else:
        entries = None
    if not isinstance(entries, list):
        raise RecognizerConfigurationError("expected a 'recognizers' list")

    registry = RecognizerRegistry()
    for entry in entries:
        registry.register(recognizer_from_dict(entry))
    return registry


def load_registry(path: str | Path) -> RecognizerRegistry:
    """Load a registry from a JSON or YAML file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as err:  # pragma: no cover - PyYAML is a core dependency
            raise RecognizerConfigurationError("YAML recognizer files require PyYAML") from err
        spec = yaml.safe_load(text)
    else:
        spec = json.loads(text)
    return registry_from_dict(spec)
