"""Disguises: the transformations applied at the leaves of a Play."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESSIV

from risk_assessment.masking.play.errors import (
    NotReversibleError,
    PlayConfigurationError,
    RoleError,
)
from risk_assessment.masking.play.fpe import IntegerCipher, derive_key
from risk_assessment.masking.play.roles import Role
from risk_assessment.masking.play.runtime import PlayRuntime
from risk_assessment.masking.play.state import DisguiseContext


@dataclass(frozen=True, slots=True)
class Capabilities:
    """Behavioural guarantees of a disguise.

    Attributes:
        reversible: Whether an authorised caller can recover the input.
        repeatable: Whether the same input produces the same output.
        repeatability: Scope of repeatability: ``always``, ``play``, ``key``,
            ``vault`` or ``never``.
        validates_input: Whether the disguise understands a Role and only
            emits values from that Role.
        requires_role: Whether a Role must be attached to the mask scene.
        required_bindings: Runtime bindings needed to construct the disguise.
    """

    reversible: bool = False
    repeatable: bool = False
    repeatability: str = "never"
    validates_input: bool = False
    requires_role: bool = False
    required_bindings: frozenset[str] = field(default_factory=frozenset)


class Disguise(ABC):
    """Abstract masking transformation."""

    capabilities: Capabilities = Capabilities()

    @abstractmethod
    def apply(self, text: str, context: DisguiseContext) -> str:
        """Return the masked replacement for ``text``."""

    def reveal(self, text: str, context: DisguiseContext) -> str:
        """Reverse a replacement when the disguise supports it."""
        raise NotReversibleError(f"{type(self).__name__} does not support revealing values")


class ActionDisguise(Disguise):
    """Adapt a legacy ``(entity_type, entity_text) -> str`` masking action."""

    def __init__(
        self,
        action: Callable[[str, str], str],
        *,
        capabilities: Capabilities | None = None,
    ) -> None:
        self.action = action
        self.__readi_reversible__ = bool(getattr(action, "__readi_reversible__", False))
        self.capabilities = capabilities or Capabilities(
            reversible=self.__readi_reversible__,
            repeatable=False,
            repeatability="never",
        )

    def __call__(self, entity_type: str, text: str) -> str:
        """Remain a drop-in callable for existing readi masking APIs."""
        return self.action(entity_type, text)

    def apply(self, text: str, context: DisguiseContext) -> str:
        """Apply the wrapped action using the resolved entity type."""
        return self.action(context.entity_type, text)


class IdentityDisguise(Disguise):
    """Return the input unchanged."""

    capabilities = Capabilities(repeatable=True, repeatability="always")

    def apply(self, text: str, context: DisguiseContext) -> str:
        """Return ``text``."""
        return text


class _RoleDisguise(Disguise):
    """Base class for disguises that operate through a Role."""

    def __init__(self, role: Role | None = None) -> None:
        self.role = role

    def _role(self, context: DisguiseContext) -> Role:
        role = self.role or context.role
        if role is None:
            raise PlayConfigurationError("This disguise requires a Role on its mask scene")
        if not role.rankable or role.domain_size is None:
            raise PlayConfigurationError(f"Role {role.name!r} does not have a finite integer domain")
        return role

    @staticmethod
    def _key(context: DisguiseContext) -> bytes:
        if context.state.key is None:
            raise PlayConfigurationError("This disguise requires a key in PlayState")
        return context.state.key


class TokenDisguise(_RoleDisguise):
    """Repeatable, non-reversible format-preserving tokenization."""

    capabilities = Capabilities(
        reversible=False,
        repeatable=True,
        repeatability="key",
        validates_input=True,
        requires_role=True,
    )

    def apply(self, text: str, context: DisguiseContext) -> str:
        """Replace ``text`` with a deterministic token in the same Role."""
        role = self._role(context)
        key = self._key(context)
        tweak = context.state.tweak
        info = b"readi-play-token-v1" + len(tweak).to_bytes(2, "big") + tweak
        return role.transform(text, lambda index, offset, size: offset + _uniform_index(key, info, index, size))


class EncipherDisguise(_RoleDisguise):
    """Reversible format-preserving encryption."""

    capabilities = Capabilities(
        reversible=True,
        repeatable=True,
        repeatability="key",
        validates_input=True,
        requires_role=True,
    )

    def __init__(self, role: Role | None = None) -> None:
        super().__init__(role)
        self._ciphers: dict[tuple[str, int, int, bytes, bytes], IntegerCipher] = {}
        self._lock = threading.Lock()

    def __getstate__(self) -> dict[str, Any]:
        """Serialize the role without process-local locks or cipher caches."""
        return {"role": self.role}

    def __setstate__(self, state: dict[str, Any]) -> None:
        """Restore the role and rebuild process-local cipher state."""
        self.role = state["role"]
        self._ciphers = {}
        self._lock = threading.Lock()

    def _cipher(self, role: Role, offset: int, size: int, context: DisguiseContext) -> IntegerCipher:
        key = self._key(context)
        cache_key = (role.name, offset, size, context.state.tweak, hashlib.sha256(key).digest())
        with self._lock:
            cipher = self._ciphers.get(cache_key)
            if cipher is None:
                cipher = IntegerCipher(
                    key,
                    tweak=context.state.tweak,
                    context=f"{role.name}:{offset}:{size}".encode(),
                    domain_size=size,
                )
                self._ciphers[cache_key] = cipher
            return cipher

    def apply(self, text: str, context: DisguiseContext) -> str:
        """Encrypt ``text`` into another member of the same Role."""
        role = self._role(context)
        return role.transform(
            text,
            lambda index, offset, size: offset + self._cipher(role, offset, size, context).encrypt(index - offset),
        )

    def reveal(self, text: str, context: DisguiseContext) -> str:
        """Decrypt a replacement produced by :meth:`apply`."""
        role = self._role(context)
        return role.transform(
            text,
            lambda index, offset, size: offset + self._cipher(role, offset, size, context).decrypt(index - offset),
        )


class SealDisguise(Disguise):
    """Deterministic authenticated encryption with AES-SIV."""

    capabilities = Capabilities(
        reversible=True,
        repeatable=True,
        repeatability="key",
        validates_input=False,
        requires_role=False,
    )

    def apply(self, text: str, context: DisguiseContext) -> str:
        """Encrypt and authenticate ``text``."""
        if context.state.key is None:
            raise PlayConfigurationError("The seal disguise requires a key in PlayState")
        key = derive_key(context.state.key, b"readi-play-seal-v1", length=64)
        associated = [b"readi-play-seal-v1", context.state.tweak]
        if context.role is not None:
            associated.append(context.role.name.encode())
        ciphertext = AESSIV(key).encrypt(text.encode(), associated)
        return "siv:" + base64.urlsafe_b64encode(ciphertext).decode("ascii")

    def reveal(self, text: str, context: DisguiseContext) -> str:
        """Decrypt a value produced by :meth:`apply`."""
        if context.state.key is None:
            raise PlayConfigurationError("The seal disguise requires a key in PlayState")
        if not text.startswith("siv:"):
            raise ValueError("Not a sealed value")
        key = derive_key(context.state.key, b"readi-play-seal-v1", length=64)
        associated = [b"readi-play-seal-v1", context.state.tweak]
        if context.role is not None:
            associated.append(context.role.name.encode())
        try:
            ciphertext = base64.urlsafe_b64decode(text[4:].encode("ascii"))
            plaintext = AESSIV(key).decrypt(ciphertext, associated)
        except Exception as err:
            raise ValueError("Unable to open sealed value") from err
        return plaintext.decode()


class FabricateDisguise(_RoleDisguise):
    """Replace a value with a fabricated member of the same Role."""

    def __init__(self, role: Role | None = None, *, repeatable: bool = True) -> None:
        super().__init__(role)
        self.repeatable = repeatable
        self.capabilities = Capabilities(
            reversible=False,
            repeatable=repeatable,
            repeatability="key" if repeatable else "never",
            validates_input=True,
            requires_role=True,
        )

    def apply(self, text: str, context: DisguiseContext) -> str:
        """Fabricate a Role member, deterministically or at random."""
        role = self._role(context)
        if role.match(text):
            return role.transform(
                text,
                lambda index, offset, size: offset + self._index(text, offset, size, context),
            )
        return role.from_index(self._index(text, 0, role.domain_size or 0, context))

    def _index(self, text: str, offset: int, size: int, context: DisguiseContext) -> int:
        if not self.repeatable:
            return secrets.randbelow(size)
        key = context.state.key if context.state.key is not None else b"readi-play-fabricate-v1"
        tweak = context.state.tweak
        info = (
            b"readi-play-fabricate-v1"
            + len(tweak).to_bytes(2, "big")
            + tweak
            + offset.to_bytes(8, "big")
            + text.encode()
        )
        return _uniform_index(key, info, 0, size)


class DisguiseRegistry:
    """Factory registry for policy-declared disguises."""

    def __init__(self) -> None:
        self._factories: dict[str, Callable[[Mapping[str, Any], PlayRuntime], Disguise]] = {}

    def register(
        self,
        type_name: str,
        factory: Callable[[Mapping[str, Any], PlayRuntime], Disguise],
    ) -> None:
        """Register ``factory`` under ``type_name``."""
        self._factories[type_name] = factory

    def create(self, spec: str | Mapping[str, Any], runtime: PlayRuntime) -> Disguise:
        """Create a disguise from a policy specification."""
        if isinstance(spec, str):
            spec = {"type": spec}
        if not isinstance(spec, Mapping):
            raise PlayConfigurationError("A disguise specification must be a string or an object")
        type_name = spec.get("type")
        if not isinstance(type_name, str) or type_name not in self._factories:
            raise PlayConfigurationError(f"Unknown disguise type {type_name!r}")
        return self._factories[type_name](spec, runtime)

    def describe(self) -> dict[str, Capabilities]:
        """Return the capabilities of every registered disguise."""
        descriptions: dict[str, Capabilities] = {}
        for name in sorted(self._factories):
            try:
                disguise = self._factories[name]({}, PlayRuntime())
            except Exception:
                if name == "vault":
                    descriptions[name] = Capabilities(
                        reversible=True,
                        repeatable=True,
                        repeatability="vault",
                        required_bindings=frozenset({"vault"}),
                    )
                elif name == "random_series":
                    descriptions[name] = Capabilities(required_bindings=frozenset({"series"}))
                else:
                    descriptions[name] = Capabilities()
                continue
            descriptions[name] = disguise.capabilities
        return descriptions

    @classmethod
    def with_defaults(cls) -> DisguiseRegistry:
        """Return a registry containing all built-in disguises."""
        registry = cls()
        registry._register_defaults()
        return registry

    def _register_defaults(self) -> None:
        from risk_assessment.masking.actions import (
            format_preserving_redact,
            no_action,
            random_from_series_factory,
            redact_factory,
            redact_size_preserving,
            synthetic_substitution_factory,
            tagging_factory,
            tagging_with_hash,
        )

        self.register(
            "redact",
            lambda spec, _: ActionDisguise(
                redact_factory(symbol=str(spec.get("symbol", "X")), size=int(spec.get("size", 3))),
                capabilities=Capabilities(repeatable=True, repeatability="always"),
            ),
        )
        self.register(
            "redact_size_preserving",
            lambda _spec, _: ActionDisguise(
                redact_size_preserving,
                capabilities=Capabilities(repeatable=True, repeatability="always"),
            ),
        )
        self.register(
            "format_preserving_redact",
            lambda _spec, _: ActionDisguise(
                format_preserving_redact,
                capabilities=Capabilities(repeatable=True, repeatability="always"),
            ),
        )
        self.register(
            "tag",
            lambda _spec, runtime: ActionDisguise(
                tagging_factory(storage=runtime.storage),
                capabilities=Capabilities(repeatable=True, repeatability="play"),
            ),
        )
        self.register(
            "tag_hash",
            lambda _spec, _: ActionDisguise(
                tagging_with_hash,
                capabilities=Capabilities(repeatable=True, repeatability="always"),
            ),
        )
        self.register(
            "synthetic",
            lambda spec, _: ActionDisguise(
                synthetic_substitution_factory(
                    locale=str(spec.get("locale", "en_US")),
                    seed=spec.get("seed"),
                ),
                capabilities=Capabilities(repeatable=True, repeatability="play"),
            ),
        )
        self.register(
            "random_series",
            lambda _spec, runtime: ActionDisguise(
                random_from_series_factory(_require_binding(runtime, "series")),
                capabilities=Capabilities(
                    repeatable=False, repeatability="never", required_bindings=frozenset({"series"})
                ),
            ),
        )
        self.register(
            "vault",
            lambda _spec, runtime: ActionDisguise(
                _vault_action(runtime),
                capabilities=Capabilities(
                    reversible=True,
                    repeatable=True,
                    repeatability="vault",
                    required_bindings=frozenset({"vault"}),
                ),
            ),
        )
        self.register(
            "no_action",
            lambda _spec, _: ActionDisguise(
                no_action,
                capabilities=Capabilities(repeatable=True, repeatability="always"),
            ),
        )
        self.register("identity", lambda _spec, _: IdentityDisguise())
        self.register("token", lambda _spec, _runtime: TokenDisguise())
        self.register("encipher", lambda _spec, _runtime: EncipherDisguise())
        self.register("seal", lambda _spec, _runtime: SealDisguise())
        self.register(
            "fabricate",
            lambda spec, _runtime: FabricateDisguise(repeatable=bool(spec.get("repeatable", True))),
        )


def _require_binding(runtime: PlayRuntime, name: str) -> Any:
    if name not in runtime.bindings:
        raise PlayConfigurationError(f"The {name!r} binding is required by this disguise")
    return runtime.bindings[name]


def _vault_action(runtime: PlayRuntime) -> Callable[[str, str], str]:
    try:
        from risk_assessment.masking.actions import pseudonymize_factory
    except ImportError as err:
        raise PlayConfigurationError("The vault disguise requires the pseudonymization vault") from err
    return pseudonymize_factory(_require_binding(runtime, "vault"))


def _uniform_index(key: bytes, info: bytes, index: int, size: int) -> int:
    """Map ``index`` uniformly into ``[0, size)`` using keyed rejection sampling."""
    if size <= 1:
        return 0
    bits = (size - 1).bit_length()
    byte_count = (bits + 7) // 8
    mask = (1 << bits) - 1
    message = info + index.to_bytes((index.bit_length() + 7) // 8 or 1, "big")
    for counter in range(256):
        digest = hmac.new(key, message + counter.to_bytes(1, "big"), hashlib.sha256).digest()
        candidate = int.from_bytes(digest[:byte_count], "big") & mask
        if candidate < size:
            return candidate
    raise RoleError("Unable to sample a value in the target domain")
