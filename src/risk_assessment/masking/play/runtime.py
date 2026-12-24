"""Per-Play runtime state: bindings and repeatable-tag storage."""

from __future__ import annotations

import threading
from typing import Any

from risk_assessment.masking.actions import MappingStorage


class PlayStorage(MappingStorage):
    """Instance-local, lock-protected storage for sequential tags.

    The legacy :class:`~risk_assessment.masking.actions.InMemoryMappingStorage`
    keeps its mapping at class level, which makes independent callers share
    labels.  A Play must not inherit that behaviour: each Play gets its own
    storage so repeatability is scoped to the Play instance.
    """

    def __init__(self) -> None:
        self._labels: dict[str, dict[str, str]] = {}
        self._lock = threading.RLock()

    def get_or_create(self, type_name: str, value: str) -> str:
        """Return the stable label for ``value`` under ``type_name``."""
        with self._lock:
            type_labels = self._labels.setdefault(type_name, {})
            if value not in type_labels:
                type_labels[value] = f"{type_name.upper()}-{len(type_labels) + 1}"
            return type_labels[value]


class PlayRuntime:
    """Objects shared by all runs of one Play instance."""

    def __init__(self, bindings: dict[str, Any] | None = None) -> None:
        self.bindings: dict[str, Any] = dict(bindings or {})
        self.storage = PlayStorage()
        self.lock = threading.RLock()
