"""Tenant-scoped vaults, policies, rate limits and audit trail."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from risk_assessment.entry_points.auth.config import AuthConfig
from risk_assessment.entry_points.rest.play_store import PlayStore
from risk_assessment.masking.vault import VaultEntry, VaultStore


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One authenticated API operation."""

    timestamp: str
    tenant: str
    subject: str
    action: str
    outcome: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "timestamp": self.timestamp,
            "tenant": self.tenant,
            "subject": self.subject,
            "action": self.action,
            "outcome": self.outcome,
            "details": self.details,
        }


class AuditLog:
    """Thread-safe audit trail with optional JSONL persistence."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._events: list[AuditEvent] = []
        self._path = Path(path) if path is not None else None
        self._lock = threading.RLock()

    def record(self, event: AuditEvent) -> None:
        """Append an event and persist it when a path is configured."""
        with self._lock:
            self._events.append(event)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                descriptor = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
                    if os.name != "nt":
                        os.fchmod(stream.fileno(), 0o600)
                    stream.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")

    def export(self, tenant: str) -> list[dict[str, Any]]:
        """Return all events for ``tenant``."""
        with self._lock:
            return [event.to_dict() for event in self._events if event.tenant == tenant]


@dataclass(frozen=True, slots=True)
class VaultEntryInfo:
    """Non-secret metadata about a vault entry."""

    pseudonym: str
    entity_type: str
    created_at: float
    expires_at: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "pseudonym": self.pseudonym,
            "entity_type": self.entity_type,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }


@dataclass(slots=True)
class _StoredEntry:
    entity_type: str
    reverse_key: str
    created_at: float
    expires_at: float | None
    ciphertext: bytes


class GovernedVault(VaultStore):
    """Encrypted, tenant-scoped vault with TTL, erasure and re-keying.

    Original values are encrypted at rest with AES-256-GCM using a
    per-tenant data key.  The vault is process-local; deployments that need
    durability can supply a persistent ``VaultStore`` in place of this class.

    Args:
        tenant: Tenant namespace.
        key: Optional 32-byte data-encryption key.  Generated when omitted.
        ttl_seconds: Optional entry TTL.
        clock: Clock used for TTL, injectable for tests.
    """

    def __init__(
        self,
        tenant: str,
        *,
        key: bytes | None = None,
        ttl_seconds: int | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if key is not None and len(key) != 32:
            raise ValueError("vault key must be 32 bytes")
        if ttl_seconds is not None and ttl_seconds < 1:
            raise ValueError("ttl_seconds must be >= 1")
        self._tenant = tenant
        self._key = key or secrets.token_bytes(32)
        self._ttl_seconds = ttl_seconds
        self._clock = clock or time.time
        self._entries: dict[str, _StoredEntry] = {}
        self._reverse: dict[str, str] = {}
        self._counter = 0
        self._lock = threading.RLock()

    @property
    def key_id(self) -> str:
        """Non-secret identifier for the current data key."""
        return hashlib.sha256(self._key).hexdigest()[:16]

    def get_or_create(self, entity_type: str, original_text: str) -> str:
        """Return a stable pseudonym, creating it if necessary."""
        if not entity_type:
            raise ValueError("entity_type must not be empty")
        self.cleanup_expired()
        reverse_key = self._reverse_key(entity_type, original_text)
        with self._lock:
            existing = self._reverse.get(reverse_key)
            if existing is not None:
                return existing

            self._counter += 1
            pseudonym = f"{self._tenant}-{self._counter:08d}"
            now = self._clock()
            expires_at = now + self._ttl_seconds if self._ttl_seconds is not None else None
            self._entries[pseudonym] = _StoredEntry(
                entity_type=entity_type,
                reverse_key=reverse_key,
                created_at=now,
                expires_at=expires_at,
                ciphertext=self._encrypt(self._key, pseudonym, original_text),
            )
            self._reverse[reverse_key] = pseudonym
            return pseudonym

    def resolve(self, pseudonym: str) -> VaultEntry | None:
        """Resolve a pseudonym, returning ``None`` if unknown or expired."""
        with self._lock:
            stored = self._entries.get(pseudonym)
            if stored is None:
                return None
            if self._is_expired(stored):
                self._delete_locked(pseudonym)
                return None
            return VaultEntry(
                pseudonym=pseudonym,
                entity_type=stored.entity_type,
                original_text=self._decrypt(self._key, pseudonym, stored.ciphertext),
            )

    def delete(self, pseudonym: str) -> bool:
        """Erase a pseudonym.  Returns whether it existed."""
        with self._lock:
            return self._delete_locked(pseudonym)

    def erase_all(self) -> int:
        """Erase every entry in the vault.  Returns the number removed."""
        with self._lock:
            count = len(self._entries)
            self._entries.clear()
            self._reverse.clear()
            return count

    def cleanup_expired(self) -> int:
        """Remove expired entries.  Returns the number removed."""
        with self._lock:
            expired = [pseudonym for pseudonym, stored in self._entries.items() if self._is_expired(stored)]
            for pseudonym in expired:
                self._delete_locked(pseudonym)
            return len(expired)

    def rekey(self, new_key: bytes) -> None:
        """Re-encrypt every entry under ``new_key``."""
        if len(new_key) != 32:
            raise ValueError("vault key must be 32 bytes")
        with self._lock:
            for pseudonym, stored in self._entries.items():
                plaintext = self._decrypt(self._key, pseudonym, stored.ciphertext)
                stored.ciphertext = self._encrypt(new_key, pseudonym, plaintext)
            self._key = new_key

    def entries(self) -> list[VaultEntryInfo]:
        """Return non-secret metadata for all live entries."""
        with self._lock:
            return [
                VaultEntryInfo(
                    pseudonym=pseudonym,
                    entity_type=stored.entity_type,
                    created_at=stored.created_at,
                    expires_at=stored.expires_at,
                )
                for pseudonym, stored in sorted(self._entries.items())
                if not self._is_expired(stored)
            ]

    def _is_expired(self, stored: _StoredEntry) -> bool:
        return stored.expires_at is not None and self._clock() >= stored.expires_at

    def _delete_locked(self, pseudonym: str) -> bool:
        stored = self._entries.pop(pseudonym, None)
        if stored is None:
            return False
        self._reverse.pop(stored.reverse_key, None)
        return True

    @staticmethod
    def _reverse_key(entity_type: str, original_text: str) -> str:
        payload = json.dumps([entity_type, original_text], ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def _encrypt(key: bytes, pseudonym: str, plaintext: str) -> bytes:
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), pseudonym.encode("utf-8"))
        return nonce + ciphertext

    @staticmethod
    def _decrypt(key: bytes, pseudonym: str, payload: bytes) -> str:
        nonce, ciphertext = payload[:12], payload[12:]
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, pseudonym.encode("utf-8"))
        return plaintext.decode("utf-8")


class TenantRegistry:
    """Per-tenant vault and policy namespaces."""

    def __init__(
        self,
        config: AuthConfig,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._clock = clock
        self._vaults: dict[str, GovernedVault] = {}
        self._play_stores: dict[str, PlayStore] = {}
        self._lock = threading.RLock()

    def vault_for(self, tenant: str) -> GovernedVault:
        """Return the vault for ``tenant``, creating it on first use."""
        with self._lock:
            if tenant not in self._vaults:
                self._vaults[tenant] = GovernedVault(
                    tenant,
                    key=self._tenant_key(tenant),
                    ttl_seconds=self._config.vault_ttl_seconds,
                    clock=self._clock,
                )
            return self._vaults[tenant]

    def play_store_for(self, tenant: str) -> PlayStore:
        """Return the policy store for ``tenant``."""
        with self._lock:
            if tenant not in self._play_stores:
                self._play_stores[tenant] = PlayStore()
            return self._play_stores[tenant]

    def _tenant_key(self, tenant: str) -> bytes:
        if self._config.vault_key is None:
            return secrets.token_bytes(32)
        return hmac.new(self._config.vault_key, tenant.encode("utf-8"), hashlib.sha256).digest()


class RateLimiter:
    """Per-tenant token-bucket rate limiter."""

    def __init__(
        self,
        requests_per_minute: int,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._capacity = float(requests_per_minute)
        self._refill_per_second = requests_per_minute / 60.0
        self._clock = clock or time.monotonic
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, tenant: str) -> bool:
        """Consume one request from ``tenant``'s budget."""
        if self._capacity <= 0:
            return True
        now = self._clock()
        with self._lock:
            tokens, updated_at = self._buckets.get(tenant, (self._capacity, now))
            tokens = min(self._capacity, tokens + (now - updated_at) * self._refill_per_second)
            if tokens < 1.0:
                self._buckets[tenant] = (tokens, now)
                return False
            self._buckets[tenant] = (tokens - 1.0, now)
            return True
