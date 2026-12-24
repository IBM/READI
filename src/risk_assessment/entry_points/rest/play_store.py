"""In-memory store for Play policies used by the REST API."""

from __future__ import annotations

import threading
from typing import Any


class PlayStore:
    """Thread-safe in-memory Play policy store."""

    def __init__(self) -> None:
        self._plays: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def put(self, play_id: str, spec: dict[str, Any]) -> None:
        """Store a policy."""
        with self._lock:
            self._plays[play_id] = spec

    def get(self, play_id: str) -> dict[str, Any] | None:
        """Return a policy, or ``None`` if it is unknown."""
        with self._lock:
            return self._plays.get(play_id)

    def delete(self, play_id: str) -> bool:
        """Delete a policy, returning whether it existed."""
        with self._lock:
            return self._plays.pop(play_id, None) is not None

    def list_ids(self) -> list[str]:
        """Return stored policy identifiers."""
        with self._lock:
            return sorted(self._plays)
