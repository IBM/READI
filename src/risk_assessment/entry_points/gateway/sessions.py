"""Session-scoped pseudonym vaults with TTL cleanup."""

from __future__ import annotations

import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from risk_assessment.masking.vault import VaultEntry, VaultStore


def _token_type(entity_type: str) -> str:
    """Return a token-safe, bounded entity-type label."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "", entity_type).upper()
    return (cleaned or "ENTITY")[:16]


class SessionVault(VaultStore):
    """In-memory vault producing gateway-friendly surrogate tokens.

    Tokens have the form ``__READI_<TYPE>_<NNNNNN>__`` and are stable for the
    lifetime of the vault.  The vault is intentionally process-local; use a
    persistent :class:`VaultStore` when mappings must survive restarts.
    """

    def __init__(self) -> None:
        self._entries: dict[str, VaultEntry] = {}
        self._reverse: dict[str, str] = {}
        self._counter = 0
        self._lock = threading.Lock()

    def get_or_create(self, entity_type: str, original_text: str) -> str:
        """Return the stable token for an entity, creating it if needed."""
        if not entity_type:
            raise ValueError("entity_type must not be empty")
        key = f"{entity_type}\x00{original_text}"
        with self._lock:
            existing = self._reverse.get(key)
            if existing is not None:
                return existing
            self._counter += 1
            token = f"__READI_{_token_type(entity_type)}_{self._counter:06d}__"
            self._entries[token] = VaultEntry(
                pseudonym=token,
                entity_type=entity_type,
                original_text=original_text,
            )
            self._reverse[key] = token
            return token

    def resolve(self, pseudonym: str) -> VaultEntry | None:
        """Resolve a token to its vault entry."""
        with self._lock:
            return self._entries.get(pseudonym)


@dataclass(slots=True)
class GatewaySession:
    """A gateway session and its pseudonym mapping."""

    id: str
    vault: VaultStore
    created_at: float
    last_accessed: float
    tokens: set[str] = field(default_factory=set)
    metadata: dict[str, Any] = field(default_factory=dict)

    def remember(self, token: str) -> None:
        """Record a token issued to this session."""
        self.tokens.add(token)


class SessionStore:
    """Thread-safe session registry with idle TTL expiry.

    Args:
        ttl_seconds: Idle time after which a session is discarded.
        vault_factory: Factory for per-session vaults.  Defaults to
            :class:`SessionVault`.
        clock: Monotonic clock, injectable for tests.
    """

    def __init__(
        self,
        ttl_seconds: int = 3600,
        *,
        vault_factory: Callable[[], VaultStore] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be >= 1")
        self._ttl_seconds = ttl_seconds
        self._vault_factory = vault_factory or SessionVault
        self._clock = clock or time.monotonic
        self._sessions: dict[str, GatewaySession] = {}
        self._lock = threading.RLock()

    def create(
        self,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> GatewaySession:
        """Create a session, replacing any existing session with the same id."""
        self.cleanup_expired()
        now = self._clock()
        session = GatewaySession(
            id=session_id or secrets.token_urlsafe(18),
            vault=self._vault_factory(),
            created_at=now,
            last_accessed=now,
            metadata=dict(metadata or {}),
        )
        with self._lock:
            self._sessions[session.id] = session
        return session

    def get(self, session_id: str) -> GatewaySession | None:
        """Return a live session and refresh its idle timer."""
        self.cleanup_expired()
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session.last_accessed = self._clock()
            return session

    def delete(self, session_id: str) -> bool:
        """Delete a session.  Returns True if it existed."""
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def cleanup_expired(self) -> int:
        """Remove sessions idle for longer than the TTL.  Returns the count."""
        now = self._clock()
        with self._lock:
            expired = [
                session_id
                for session_id, session in self._sessions.items()
                if now - session.last_accessed >= self._ttl_seconds
            ]
            for session_id in expired:
                del self._sessions[session_id]
            return len(expired)

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)
