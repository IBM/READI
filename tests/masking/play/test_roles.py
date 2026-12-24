"""Tests for Role domains, composition, and restrictions."""

from __future__ import annotations

import pytest

from risk_assessment.classification.identifiers import CreditCard
from risk_assessment.masking.play import (
    CompositeRole,
    FixedRole,
    FixedStringRole,
    IdentifierRole,
    IntegerRole,
    RegexRole,
    RestrictedRole,
    RoleError,
    StringSetRole,
    UnionRole,
)
from risk_assessment.masking.play.errors import PlayConfigurationError
from risk_assessment.masking.play.roles import IPv4Role, IPv6Role, builtin_roles, role_from_spec


class TestIntegerRole:
    def test_match_and_index(self) -> None:
        role = IntegerRole(0, 255)
        assert role.match("0")
        assert role.match("255")
        assert not role.match("256")
        assert not role.match("-1")
        assert role.to_index("255") == 255
        assert role.from_index(255) == "255"

    def test_find_spans(self) -> None:
        role = IntegerRole(0, 255)
        spans = list(role.find("a 12 b 250 c"))
        assert [(span.start, span.end) for span in spans] == [(2, 4), (7, 10)]

    def test_domain_bounds(self) -> None:
        role = IntegerRole(10, 19)
        assert role.domain_size == 10
        assert role.to_index("10") == 0
        assert role.from_index(0) == "10"
        with pytest.raises(RoleError):
            role.from_index(10)


class TestFixedStringRole:
    def test_round_trip(self) -> None:
        role = FixedStringRole("abc", 3)
        assert role.domain_size == 27
        for value in ("aaa", "abc", "cab"):
            assert role.from_index(role.to_index(value)) == value

    def test_find_and_prefix(self) -> None:
        role = FixedStringRole(".", 1)
        assert next(iter(role.find("a.b"))).start == 1
        assert list(role.prefix_indices(".rest")) == [(1, 0)]


class TestStringSetRole:
    def test_round_trip_and_find(self) -> None:
        role = StringSetRole(["Alice", "Bob", "Carol"])
        assert role.domain_size == 3
        assert role.from_index(role.to_index("Bob")) == "Bob"
        spans = list(role.find("Alice met Bob"))
        assert [(span.start, span.end) for span in spans] == [(0, 5), (10, 13)]

    def test_empty_values_rejected(self) -> None:
        with pytest.raises(PlayConfigurationError):
            StringSetRole([])


class TestRegexRole:
    def test_match_and_search(self) -> None:
        role = RegexRole(r"[0-9]{3}")
        assert role.match("123")
        assert not role.match("12")
        assert [span.start for span in role.find("a 123 b 456")] == [2, 8]

    def test_bounded_enumeration_is_rankable(self) -> None:
        role = RegexRole(r"[a-z]{2}", alphabet="abc", max_length=2)
        assert role.rankable
        assert role.domain_size == 9
        assert role.from_index(role.to_index("ab")) == "ab"

    def test_unbounded_regex_is_not_rankable(self) -> None:
        role = RegexRole(r"[a-z]+")
        assert not role.rankable
        with pytest.raises(RoleError):
            role.to_index("abc")

    def test_huge_enumeration_rejected(self) -> None:
        with pytest.raises(PlayConfigurationError):
            RegexRole(r".*", alphabet="abcdefghij", max_length=20, max_domain=1000)


class TestIdentifierRole:
    def test_credit_card_match_and_search(self) -> None:
        role = IdentifierRole(CreditCard(), search_pattern=r"[0-9][0-9 -]{11,20}[0-9]")
        assert role.match("4532015112830366")
        assert not role.match("1234567890123456")
        spans = list(role.find("card 4532015112830366 end"))
        assert len(spans) == 1

    def test_identifier_role_is_not_rankable(self) -> None:
        role = IdentifierRole(CreditCard())
        assert not role.rankable
        with pytest.raises(RoleError):
            role.to_index("4532015112830366")


class TestIPRoles:
    def test_ipv4_round_trip(self) -> None:
        role = IPv4Role()
        assert role.to_index("192.168.1.1") == 3232235777
        assert role.from_index(3232235777) == "192.168.1.1"

    def test_ipv6_round_trip(self) -> None:
        role = IPv6Role()
        assert role.from_index(role.to_index("2001:db8::1")) == "2001:db8::1"

    def test_restricted_transform_stays_in_family(self) -> None:
        role = RestrictedRole([IPv4Role(), IPv6Role()], name="ip")
        ipv4 = role.transform("192.168.1.1", lambda index, offset, size: offset + (index - offset + 1) % size)
        ipv6 = role.transform("::1", lambda index, offset, size: offset + (index - offset + 1) % size)
        assert IPv4Role().match(ipv4)
        assert IPv6Role().match(ipv6)
        assert ipv4 == "192.168.1.2"
        assert ipv6 == "::2"

    def test_union_domain_is_sum(self) -> None:
        role = UnionRole([IPv4Role(), IPv6Role()])
        assert role.domain_size == 2**32 + 2**128
        assert role.to_index("192.168.1.1") == 3232235777
        assert role.from_index(3232235777) == "192.168.1.1"

    def test_builtin_roles(self) -> None:
        roles = builtin_roles()
        assert set(roles) == {"ipv4", "ipv6", "ip"}
        assert roles["ip"].match("10.0.0.1")
        assert roles["ip"].match("::1")


class TestCompositeRole:
    def test_round_trip_and_find(self) -> None:
        role = CompositeRole([IntegerRole(0, 255), FixedStringRole(".", 1), IntegerRole(0, 255)])
        assert role.match("12.34")
        assert role.from_index(role.to_index("12.34")) == "12.34"
        spans = list(role.find("ip 12.34."))
        assert [(span.start, span.end) for span in spans] == [(3, 8)]

    def test_transform_preserves_fixed_children(self) -> None:
        role = CompositeRole(
            [
                IntegerRole(0, 9),
                FixedRole(FixedStringRole("-", 1)),
                IntegerRole(0, 9),
            ],
        )
        result = role.transform("1-2", lambda index, offset, size: offset + (index - offset + 1) % size)
        assert result == "2-3"

    def test_composite_domain(self) -> None:
        role = CompositeRole([IntegerRole(0, 9), FixedStringRole("-", 1), IntegerRole(0, 9)])
        assert role.domain_size == 100


class TestRoleFactory:
    def test_unknown_role_name(self) -> None:
        with pytest.raises(PlayConfigurationError):
            role_from_spec("missing", {})

    def test_unknown_role_type(self) -> None:
        with pytest.raises(PlayConfigurationError):
            role_from_spec({"type": "does_not_exist"}, {})

    def test_composite_from_spec(self) -> None:
        role = role_from_spec(
            {"type": "composite", "roles": [{"type": "integer", "min": 0, "max": 9}, "dash"]},
            {"dash": FixedStringRole("-", 1)},
        )
        assert isinstance(role, CompositeRole)
