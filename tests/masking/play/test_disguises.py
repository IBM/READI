"""Tests for Disguises, the legacy-action adapter, and the registry."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pandas as pd
import pytest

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
from risk_assessment.masking.play import (
    ActionDisguise,
    DisguiseRegistry,
    IntegerRole,
    PlayConfigurationError,
    PlayState,
    PlayStorage,
    RestrictedRole,
)
from risk_assessment.masking.play.disguises import (
    EncipherDisguise,
    FabricateDisguise,
    IdentityDisguise,
    SealDisguise,
    TokenDisguise,
)
from risk_assessment.masking.play.errors import NotReversibleError
from risk_assessment.masking.play.fpe import IntegerCipher
from risk_assessment.masking.play.roles import IPv4Role, IPv6Role
from risk_assessment.masking.play.runtime import PlayRuntime
from risk_assessment.masking.play.state import DisguiseContext


def _context(
    *,
    role=None,
    key: bytes | None = bytes(range(32)),
    tweak: bytes = b"test",
    entity_type: str = "Test",
    runtime: PlayRuntime | None = None,
) -> DisguiseContext:
    return DisguiseContext(
        entity_type=entity_type,
        text="",
        role=role,
        state=PlayState(key=key, tweak=tweak),
        metadata={},
        runtime=runtime or PlayRuntime(),
    )


class TestActionDisguise:
    @pytest.mark.parametrize(
        "action",
        [
            redact_factory(),
            redact_factory(symbol="*", size=8),
            redact_size_preserving,
            format_preserving_redact,
            tagging_factory(PlayStorage()),
            tagging_with_hash,
            synthetic_substitution_factory(seed=42),
            no_action,
        ],
    )
    def test_matches_legacy_callable(self, action) -> None:
        disguise = ActionDisguise(action)
        assert disguise("Email", "person@example.com") == action("Email", "person@example.com")
        context = _context(entity_type="Email")
        assert disguise.apply("person@example.com", context) == action("Email", "person@example.com")

    def test_random_series_adapter_uses_pool(self) -> None:
        action = random_from_series_factory(pd.Series(["A", "B", "C"]))
        disguise = ActionDisguise(action)
        assert disguise("Person", "John") in {"A", "B", "C"}

    def test_reversible_marker_is_preserved(self) -> None:
        class ReversibleAction:
            __readi_reversible__ = True

            def __call__(self, entity_type: str, text: str) -> str:
                return "pseudo"

        disguise = ActionDisguise(ReversibleAction())
        assert disguise.capabilities.reversible
        assert disguise.__readi_reversible__

    def test_reveal_is_not_supported(self) -> None:
        disguise = ActionDisguise(redact_factory())
        with pytest.raises(NotReversibleError):
            disguise.reveal("XXX", _context())


class TestRegistry:
    def test_builtin_names(self) -> None:
        registry = DisguiseRegistry.with_defaults()
        assert set(registry.describe()) == {
            "redact",
            "redact_size_preserving",
            "format_preserving_redact",
            "tag",
            "tag_hash",
            "synthetic",
            "random_series",
            "vault",
            "no_action",
            "identity",
            "token",
            "encipher",
            "seal",
            "fabricate",
        }

    def test_unknown_disguise_type(self) -> None:
        with pytest.raises(PlayConfigurationError):
            DisguiseRegistry.with_defaults().create({"type": "nope"}, PlayRuntime())

    def test_describe_reports_binding_requirements(self) -> None:
        descriptions = DisguiseRegistry.with_defaults().describe()
        assert descriptions["vault"].reversible
        assert descriptions["vault"].required_bindings == frozenset({"vault"})
        assert descriptions["random_series"].required_bindings == frozenset({"series"})

    def test_missing_binding(self) -> None:
        registry = DisguiseRegistry.with_defaults()
        with pytest.raises(PlayConfigurationError):
            registry.create({"type": "random_series"}, PlayRuntime())
        with pytest.raises(PlayConfigurationError):
            registry.create({"type": "vault"}, PlayRuntime())

    def test_tag_storage_is_per_runtime(self) -> None:
        registry = DisguiseRegistry.with_defaults()
        first = registry.create("tag", PlayRuntime())
        second = registry.create("tag", PlayRuntime())
        context = _context(entity_type="Email")
        assert first.apply("a@example.com", context) == "EMAIL-1"
        assert second.apply("b@example.com", context) == "EMAIL-1"
        assert first.apply("a@example.com", context) == "EMAIL-1"

    def test_identity(self) -> None:
        disguise = DisguiseRegistry.with_defaults().create("identity", PlayRuntime())
        assert isinstance(disguise, IdentityDisguise)
        assert disguise.apply("unchanged", _context()) == "unchanged"


class TestTokenDisguise:
    def test_deterministic_and_in_domain(self) -> None:
        role = IntegerRole(0, 99)
        disguise = TokenDisguise()
        context = _context(role=role)
        first = disguise.apply("42", context)
        second = disguise.apply("42", context)
        assert first == second
        assert role.match(first)

    def test_tweak_changes_output(self) -> None:
        role = IntegerRole(0, 99)
        disguise = TokenDisguise()
        outputs = {
            disguise.apply(str(value), _context(role=role, tweak=tweak))
            for value in range(10)
            for tweak in (b"a", b"b")
        }
        assert len(outputs) > 10

    def test_requires_key(self) -> None:
        with pytest.raises(PlayConfigurationError):
            TokenDisguise().apply("42", _context(role=IntegerRole(0, 99), key=None))

    def test_requires_rankable_role(self) -> None:
        with pytest.raises(PlayConfigurationError):
            TokenDisguise().apply("abc", _context(role=None))


class TestEncipherDisguise:
    def test_integer_cipher_is_a_permutation(self) -> None:
        cipher = IntegerCipher(bytes(range(32)), tweak=b"t", context=b"test", domain_size=100)
        encrypted = [cipher.encrypt(value) for value in range(100)]
        assert sorted(encrypted) == list(range(100))
        assert all(cipher.decrypt(value) == index for index, value in enumerate(encrypted))

    def test_reveal_round_trip(self) -> None:
        role = IntegerRole(0, 99)
        disguise = EncipherDisguise()
        context = _context(role=role)
        for value in ("0", "7", "42", "99"):
            assert disguise.reveal(disguise.apply(value, context), context) == value

    def test_restricted_ip_stays_in_family(self) -> None:
        role = RestrictedRole([IPv4Role(), IPv6Role()], name="ip")
        disguise = EncipherDisguise()
        context = _context(role=role)
        ipv4 = disguise.apply("192.168.1.1", context)
        ipv6 = disguise.apply("2001:db8::1", context)
        assert IPv4Role().match(ipv4)
        assert IPv6Role().match(ipv6)
        assert disguise.reveal(ipv4, context) == "192.168.1.1"
        assert disguise.reveal(ipv6, context) == "2001:db8::1"

    def test_different_keys_differ(self) -> None:
        role = IntegerRole(0, 99)
        disguise = EncipherDisguise()
        first = disguise.apply("42", _context(role=role, key=b"a" * 32))
        second = disguise.apply("42", _context(role=role, key=b"b" * 32))
        assert first != second


class TestSealDisguise:
    def test_round_trip_and_determinism(self) -> None:
        disguise = SealDisguise()
        context = _context()
        sealed = disguise.apply("sensitive", context)
        assert sealed.startswith("siv:")
        assert sealed == disguise.apply("sensitive", context)
        assert disguise.reveal(sealed, context) == "sensitive"

    def test_tampering_fails(self) -> None:
        disguise = SealDisguise()
        context = _context()
        sealed = disguise.apply("sensitive", context)
        with pytest.raises(ValueError):
            disguise.reveal(sealed[:-2] + "AA", context)


class TestFabricateDisguise:
    def test_repeatable_fabrication_of_invalid_value(self) -> None:
        role = IntegerRole(0, 9)
        disguise = FabricateDisguise(role)
        context = _context(role=role)
        first = disguise.apply("not a number", context)
        assert role.match(first)
        assert first == disguise.apply("not a number", context)

    def test_random_fabrication_stays_in_domain(self) -> None:
        role = IntegerRole(0, 9)
        disguise = FabricateDisguise(role, repeatable=False)
        context = _context(role=role)
        assert all(role.match(disguise.apply("x", context)) for _ in range(20))

    def test_requires_rankable_role(self) -> None:
        with pytest.raises(PlayConfigurationError):
            FabricateDisguise().apply("x", _context(role=None))


class TestPlayStorage:
    def test_instances_are_isolated(self) -> None:
        first = PlayStorage()
        second = PlayStorage()
        assert first.get_or_create("Email", "a@example.com") == "EMAIL-1"
        assert second.get_or_create("Email", "b@example.com") == "EMAIL-1"

    def test_concurrent_access_is_safe(self) -> None:
        storage = PlayStorage()

        def create(index: int) -> str:
            return storage.get_or_create("Person", f"person-{index}")

        with ThreadPoolExecutor(max_workers=8) as executor:
            labels = list(executor.map(create, range(200)))
        assert len(set(labels)) == 200
        assert storage.get_or_create("Person", "person-0") == labels[0]
