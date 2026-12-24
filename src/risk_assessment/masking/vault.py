"""Encrypted reversible pseudonymization for masking workflows.

The vault stores the mapping between pseudonyms and original entity text in an
encrypted local file.  It is designed to be used through
:func:`risk_assessment.masking.actions.pseudonymize_factory` and to keep the
re-identification path separate from ordinary masking.

Security model:

- A random 256-bit data-encryption key (DEK) encrypts the vault payload with
  AES-256-GCM.  The DEK is wrapped by a key-encryption key (KEK) supplied by a
  :class:`VaultKeyProvider`.
- The default :class:`EnvironmentKeyProvider` reads a base64-encoded 256-bit
  KEK from ``READI_VAULT_KEY``.  Production deployments should implement
  :class:`VaultKeyProvider` against their KMS/HSM instead.
- Vault files and access logs are written with owner-only permissions.  The
  vault never falls back to plaintext storage.
- Re-identification requires an explicit authorizer callback and an audit log.
  The ``actor`` and ``purpose`` values must come from an authenticated caller
  context; they are audit attributes, not proof of identity.

Typical usage::

    from risk_assessment.masking import EncryptedFileVault, pseudonymize_factory
    from risk_assessment.masking.vault import EnvironmentKeyProvider

    vault = EncryptedFileVault("/secure/path/pseudonyms.json", EnvironmentKeyProvider())
    action = pseudonymize_factory(vault)
    pseudonym = action("Email", "person@example.com")
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import tempfile
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Final, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_SIZE: Final = 32
_NONCE_SIZE: Final = 12
_VAULT_VERSION: Final = 1
_CIPHER_NAME: Final = "AES-256-GCM"
_KEY_WRAP_AAD: Final = b"readi-vault-key-wrap-v1:"
_PAYLOAD_AAD: Final = b"readi-vault-payload-v1:"


class VaultError(Exception):
    """Base class for pseudonymization-vault errors."""


class VaultConfigurationError(VaultError):
    """Raised when vault key material is missing or invalid."""


class VaultIntegrityError(VaultError):
    """Raised when a vault file is malformed."""


class VaultDecryptionError(VaultError):
    """Raised when a vault cannot be authenticated or decrypted."""


class VaultAuthorizationError(VaultError):
    """Raised when the authorization backend cannot make a decision."""


class AccessDeniedError(VaultError):
    """Raised when an authorizer denies re-identification."""


class UnknownPseudonymError(VaultError):
    """Raised when a pseudonym is not present in the vault."""


class AccessLogError(VaultError):
    """Raised when an access-log entry cannot be persisted."""


class VaultKeyProvider(ABC):
    """Key-encryption-key provider used to wrap and unwrap the vault DEK.

    Implementations can delegate to an external KMS/HSM.  ``key_id`` is stored
    in the vault header so the provider can select the right key during
    decryption.  It must not contain secret material.
    """

    @property
    @abstractmethod
    def key_id(self) -> str:
        """Identifier of the current key-encryption key."""

    @abstractmethod
    def wrap_key(self, plaintext_key: bytes) -> bytes:
        """Wrap a plaintext data-encryption key."""

    @abstractmethod
    def unwrap_key(self, wrapped_key: bytes, key_id: str) -> bytes:
        """Unwrap a data-encryption key using the key identified by ``key_id``."""


class EnvironmentKeyProvider(VaultKeyProvider):
    """Read a base64-encoded 256-bit KEK from an environment variable.

    Args:
        env_var: Environment variable containing the base64-encoded key.
            Defaults to ``READI_VAULT_KEY``.

    Raises:
        VaultConfigurationError: If the variable is unset, malformed, or does
            not contain exactly 32 bytes.
    """

    def __init__(self, env_var: str = "READI_VAULT_KEY") -> None:
        self._env_var = env_var
        self._key = self._read_key(env_var)
        self._key_id = sha256(b"readi-vault-key-id-v1" + self._key).hexdigest()[:16]

    @property
    def key_id(self) -> str:
        """Non-secret identifier derived from the KEK."""
        return self._key_id

    def wrap_key(self, plaintext_key: bytes) -> bytes:
        """Wrap ``plaintext_key`` with AES-256-GCM."""
        if len(plaintext_key) != _KEY_SIZE:
            raise ValueError(f"Vault data key must be {_KEY_SIZE} bytes")
        nonce = secrets.token_bytes(_NONCE_SIZE)
        associated_data = _KEY_WRAP_AAD + self._key_id.encode("utf-8")
        return nonce + AESGCM(self._key).encrypt(nonce, plaintext_key, associated_data)

    def unwrap_key(self, wrapped_key: bytes, key_id: str) -> bytes:
        """Unwrap a DEK, rejecting authentication failures."""
        if len(wrapped_key) <= _NONCE_SIZE:
            raise VaultDecryptionError("Unable to decrypt vault: wrong key or corrupted file")
        nonce, ciphertext = wrapped_key[:_NONCE_SIZE], wrapped_key[_NONCE_SIZE:]
        associated_data = _KEY_WRAP_AAD + key_id.encode("utf-8")
        try:
            return AESGCM(self._key).decrypt(nonce, ciphertext, associated_data)
        except (InvalidTag, ValueError) as err:
            raise VaultDecryptionError("Unable to decrypt vault: wrong key or corrupted file") from err

    @staticmethod
    def _read_key(env_var: str) -> bytes:
        value = os.environ.get(env_var)
        if value is None or not value.strip():
            raise VaultConfigurationError(f"Environment variable {env_var} must contain a base64-encoded vault key")
        try:
            key = base64.b64decode(value.strip(), altchars=b"-_", validate=True)
        except (binascii.Error, ValueError) as err:
            raise VaultConfigurationError(f"Environment variable {env_var} is not valid base64") from err
        if len(key) != _KEY_SIZE:
            raise VaultConfigurationError(f"Environment variable {env_var} must decode to exactly {_KEY_SIZE} bytes")
        return key


def generate_vault_key() -> str:
    """Generate a base64-encoded 256-bit key for ``READI_VAULT_KEY``."""
    return base64.urlsafe_b64encode(secrets.token_bytes(_KEY_SIZE)).decode("ascii")


@dataclass(frozen=True, slots=True)
class VaultEntry:
    """A single pseudonym-to-original mapping."""

    pseudonym: str
    entity_type: str
    original_text: str


class VaultStore(ABC):
    """Storage interface for reversible pseudonym mappings."""

    @abstractmethod
    def get_or_create(self, entity_type: str, original_text: str) -> str:
        """Return the stable pseudonym for an entity, creating it if needed."""

    @abstractmethod
    def resolve(self, pseudonym: str) -> VaultEntry | None:
        """Resolve ``pseudonym`` to its vault entry, or return ``None``."""


class EncryptedFileVault(VaultStore):
    """Local file-backed vault with authenticated encryption.

    The file contains a wrapped DEK and an AES-256-GCM-encrypted payload.  The
    same ``(entity_type, original_text)`` pair always receives the same
    pseudonym for the lifetime of the vault.  Writes are atomic and protected
    by a process-local lock; multi-process writers are not supported.

    Args:
        path: Vault file path.  Parent directories are created as needed.
        key_provider: KEK provider.  Defaults to
            :class:`EnvironmentKeyProvider`.

    Raises:
        VaultConfigurationError: If the default key provider has no valid key.
        VaultIntegrityError: If an existing vault file is malformed.
        VaultDecryptionError: If an existing vault cannot be decrypted.
    """

    def __init__(
        self,
        path: str | Path,
        key_provider: VaultKeyProvider | None = None,
    ) -> None:
        self._path = Path(path)
        self._key_provider = key_provider if key_provider is not None else EnvironmentKeyProvider()
        self._lock = threading.RLock()
        self._entries: dict[str, VaultEntry] = {}
        self._reverse: dict[str, str] = {}

        if self._path.exists():
            self._key_id, self._wrapped_key, self._dek = self._load()
        else:
            self._dek = secrets.token_bytes(_KEY_SIZE)
            self._key_id = self._validated_key_id(self._key_provider.key_id)
            self._wrapped_key = self._key_provider.wrap_key(self._dek)
            self._write_vault()

    def get_or_create(self, entity_type: str, original_text: str) -> str:
        """Return a stable pseudonym, persisting a new mapping if necessary."""
        if not entity_type:
            raise ValueError("entity_type must not be empty")

        reverse_key = _reverse_key(entity_type, original_text)
        with self._lock:
            existing = self._reverse.get(reverse_key)
            if existing is not None:
                return existing

            pseudonym = self._new_pseudonym(entity_type)
            entry = VaultEntry(
                pseudonym=pseudonym,
                entity_type=entity_type,
                original_text=original_text,
            )
            previous_entries = self._entries.copy()
            previous_reverse = self._reverse.copy()
            self._entries[pseudonym] = entry
            self._reverse[reverse_key] = pseudonym
            try:
                self._write_vault()
            except Exception:
                self._entries = previous_entries
                self._reverse = previous_reverse
                raise
            return pseudonym

    def resolve(self, pseudonym: str) -> VaultEntry | None:
        """Resolve a pseudonym without performing authorization or audit logging.

        Callers should normally use :class:`ReidentificationService`, which
        enforces authorization and records access.
        """
        with self._lock:
            return self._entries.get(pseudonym)

    def rotate_key(self, key_provider: VaultKeyProvider | None = None) -> None:
        """Re-wrap the vault DEK with a new KEK and re-encrypt the payload.

        Args:
            key_provider: New provider.  Defaults to the current provider,
                which is useful after rotating its underlying key material.
        """
        provider = key_provider if key_provider is not None else self._key_provider
        with self._lock:
            new_key_id = self._validated_key_id(provider.key_id)
            new_wrapped_key = provider.wrap_key(self._dek)
            self._write_vault(key_id=new_key_id, wrapped_key=new_wrapped_key)
            self._key_provider = provider
            self._key_id = new_key_id
            self._wrapped_key = new_wrapped_key

    def _new_pseudonym(self, entity_type: str) -> str:
        pseudonym = f"{entity_type.upper()}-{secrets.token_hex(16)}"
        while pseudonym in self._entries:
            pseudonym = f"{entity_type.upper()}-{secrets.token_hex(16)}"
        return pseudonym

    def _load(self) -> tuple[str, bytes, bytes]:
        try:
            document: object = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
            raise VaultIntegrityError("Vault file is malformed or unreadable") from err

        key_id, wrapped_key, nonce, ciphertext = self._parse_document(document)
        try:
            dek = self._key_provider.unwrap_key(wrapped_key, key_id)
        except VaultError:
            raise
        except Exception as err:
            raise VaultDecryptionError("Unable to decrypt vault: wrong key or corrupted file") from err
        if len(dek) != _KEY_SIZE:
            raise VaultDecryptionError("Unable to decrypt vault: wrong key or corrupted file")

        associated_data = _PAYLOAD_AAD + key_id.encode("utf-8")
        try:
            plaintext = AESGCM(dek).decrypt(nonce, ciphertext, associated_data)
        except (InvalidTag, ValueError) as err:
            raise VaultDecryptionError("Unable to decrypt vault: wrong key or corrupted file") from err
        self._load_entries(plaintext)
        return key_id, wrapped_key, dek

    def _parse_document(self, document: object) -> tuple[str, bytes, bytes, bytes]:
        if not isinstance(document, dict):
            raise VaultIntegrityError("Vault file is malformed")
        if document.get("version") != _VAULT_VERSION or document.get("cipher") != _CIPHER_NAME:
            raise VaultIntegrityError("Vault file is malformed or uses an unsupported format")

        key_id = document.get("key_id")
        if not isinstance(key_id, str) or not key_id:
            raise VaultIntegrityError("Vault file is malformed")
        return (
            key_id,
            self._decode_field(document, "wrapped_key"),
            self._decode_field(document, "nonce"),
            self._decode_field(document, "ciphertext"),
        )

    @staticmethod
    def _decode_field(document: dict[object, object], field_name: str) -> bytes:
        value = document.get(field_name)
        if not isinstance(value, str):
            raise VaultIntegrityError("Vault file is malformed")
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as err:
            raise VaultIntegrityError("Vault file is malformed") from err

    def _load_entries(self, plaintext: bytes) -> None:
        try:
            payload: object = json.loads(plaintext)
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            raise VaultIntegrityError("Vault payload is malformed") from err
        if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
            raise VaultIntegrityError("Vault payload is malformed")

        entries: dict[str, VaultEntry] = {}
        reverse: dict[str, str] = {}
        for item in payload["entries"]:
            if not isinstance(item, dict):
                raise VaultIntegrityError("Vault payload is malformed")
            pseudonym = item.get("pseudonym")
            entity_type = item.get("entity_type")
            original_text = item.get("original_text")
            if not isinstance(pseudonym, str) or not pseudonym:
                raise VaultIntegrityError("Vault payload is malformed")
            if not isinstance(entity_type, str) or not entity_type:
                raise VaultIntegrityError("Vault payload is malformed")
            if not isinstance(original_text, str):
                raise VaultIntegrityError("Vault payload is malformed")

            reverse_key = _reverse_key(entity_type, original_text)
            if pseudonym in entries or reverse_key in reverse:
                raise VaultIntegrityError("Vault payload contains duplicate mappings")
            entries[pseudonym] = VaultEntry(pseudonym, entity_type, original_text)
            reverse[reverse_key] = pseudonym

        self._entries = entries
        self._reverse = reverse

    def _write_vault(self, key_id: str | None = None, wrapped_key: bytes | None = None) -> None:
        effective_key_id = key_id if key_id is not None else self._key_id
        effective_wrapped_key = wrapped_key if wrapped_key is not None else self._wrapped_key
        payload = {
            "entries": [
                {
                    "pseudonym": entry.pseudonym,
                    "entity_type": entry.entity_type,
                    "original_text": entry.original_text,
                }
                for entry in self._entries.values()
            ]
        }
        plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        nonce = secrets.token_bytes(_NONCE_SIZE)
        associated_data = _PAYLOAD_AAD + effective_key_id.encode("utf-8")
        ciphertext = AESGCM(self._dek).encrypt(nonce, plaintext, associated_data)
        document = {
            "version": _VAULT_VERSION,
            "cipher": _CIPHER_NAME,
            "key_id": effective_key_id,
            "wrapped_key": _encode_base64(effective_wrapped_key),
            "nonce": _encode_base64(nonce),
            "ciphertext": _encode_base64(ciphertext),
        }
        serialized = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._atomic_write(serialized)

    def _atomic_write(self, data: bytes) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, temporary_name = tempfile.mkstemp(
            dir=self._path.parent,
            prefix=f".{self._path.name}.",
            suffix=".tmp",
        )
        temporary_path = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            temporary_path.replace(self._path)
        finally:
            temporary_path.unlink(missing_ok=True)

    @staticmethod
    def _validated_key_id(key_id: str) -> str:
        if not key_id or len(key_id) > 128:
            raise VaultConfigurationError("Vault key provider returned an invalid key id")
        return key_id


AccessOutcome = Literal["success", "denied", "not_found", "error"]


@dataclass(frozen=True, slots=True)
class VaultAccessEvent:
    """One re-identification attempt, suitable for audit logging."""

    timestamp: str
    actor: str
    purpose: str
    pseudonym: str
    outcome: AccessOutcome
    action: str = "reidentify"

    def to_dict(self) -> dict[str, str]:
        """Serialize the event without including the original entity text."""
        return {
            "timestamp": self.timestamp,
            "action": self.action,
            "actor": self.actor,
            "purpose": self.purpose,
            "pseudonym": self.pseudonym,
            "outcome": self.outcome,
        }


class AccessLog(ABC):
    """Destination for re-identification audit events."""

    @abstractmethod
    def record(self, event: VaultAccessEvent) -> None:
        """Persist one access event or raise :class:`AccessLogError`."""


class JsonlAccessLog(AccessLog):
    """Append-only JSON Lines access log with owner-only permissions."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()

    def record(self, event: VaultAccessEvent) -> None:
        """Append ``event`` to the log and flush it to disk."""
        line = json.dumps(event.to_dict(), sort_keys=True, separators=(",", ":")) + "\n"
        with self._lock:
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                descriptor = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
                    if os.name != "nt":
                        os.fchmod(stream.fileno(), 0o600)
                    stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())
            except OSError as err:
                raise AccessLogError("Unable to write vault access log") from err


AccessAuthorizer = Callable[[str, str, str], bool]


class ReidentificationService:
    """Authorized, audited access to original values.

    Args:
        vault: Vault containing the pseudonym mappings.
        authorizer: Callback receiving ``(actor, purpose, pseudonym)`` and
            returning whether the operation is allowed.  It must derive its
            decision from an authenticated caller context.
        access_log: Destination for every authorization decision and outcome.
    """

    def __init__(
        self,
        vault: VaultStore,
        authorizer: AccessAuthorizer,
        access_log: AccessLog,
    ) -> None:
        self._vault = vault
        self._authorizer = authorizer
        self._access_log = access_log

    def reidentify(self, pseudonym: str, *, actor: str, purpose: str) -> str:
        """Return the original text for ``pseudonym`` if authorized.

        Every non-validation attempt is logged.  If the access log cannot be
        written, no original value is returned.

        Raises:
            ValueError: If ``pseudonym``, ``actor``, or ``purpose`` is empty.
            AccessDeniedError: If the authorizer denies the request.
            UnknownPseudonymError: If the pseudonym is not in the vault.
            VaultAuthorizationError: If the authorizer cannot decide.
            AccessLogError: If the audit event cannot be persisted.
        """
        if not pseudonym:
            raise ValueError("pseudonym must not be empty")
        if not actor or not actor.strip():
            raise ValueError("actor must not be empty")
        if not purpose or not purpose.strip():
            raise ValueError("purpose must not be empty")

        try:
            allowed = self._authorizer(actor, purpose, pseudonym)
        except Exception as err:
            self._record("error", actor=actor, purpose=purpose, pseudonym=pseudonym)
            raise VaultAuthorizationError("Authorization check failed") from err

        if not allowed:
            self._record("denied", actor=actor, purpose=purpose, pseudonym=pseudonym)
            raise AccessDeniedError("Re-identification denied")

        try:
            entry = self._vault.resolve(pseudonym)
        except Exception:
            self._record("error", actor=actor, purpose=purpose, pseudonym=pseudonym)
            raise

        if entry is None:
            self._record("not_found", actor=actor, purpose=purpose, pseudonym=pseudonym)
            raise UnknownPseudonymError("Unknown pseudonym")

        self._record("success", actor=actor, purpose=purpose, pseudonym=pseudonym)
        return entry.original_text

    def _record(self, outcome: AccessOutcome, *, actor: str, purpose: str, pseudonym: str) -> None:
        self._access_log.record(
            VaultAccessEvent(
                timestamp=datetime.now(UTC).isoformat(),
                actor=actor,
                purpose=purpose,
                pseudonym=pseudonym,
                outcome=outcome,
            )
        )


def _reverse_key(entity_type: str, original_text: str) -> str:
    return json.dumps([entity_type, original_text], ensure_ascii=False, separators=(",", ":"))


def _encode_base64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


__all__ = [
    "AccessAuthorizer",
    "AccessDeniedError",
    "AccessLog",
    "AccessLogError",
    "AccessOutcome",
    "EncryptedFileVault",
    "EnvironmentKeyProvider",
    "JsonlAccessLog",
    "ReidentificationService",
    "UnknownPseudonymError",
    "VaultAccessEvent",
    "VaultAuthorizationError",
    "VaultConfigurationError",
    "VaultDecryptionError",
    "VaultEntry",
    "VaultError",
    "VaultIntegrityError",
    "VaultKeyProvider",
    "VaultStore",
    "generate_vault_key",
]
