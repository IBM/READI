"""Roles: structural descriptions of the values a disguise can transform.

A Role answers four questions about a value domain:

* ``match`` - is this text a valid member?
* ``find`` - where are members of this domain in a larger text?
* ``to_index`` / ``from_index`` - map between members and ``[0, domain_size)``
* ``transform_index`` - apply an integer transformation while honouring
  restrictions such as banded or pinned sub-domains.

Roles that cannot provide a finite integer domain (for example an
arbitrary identifier backed only by a validator) are still useful for
matching and searching, but Role-backed disguises reject them at policy
load time.
"""

from __future__ import annotations

import ipaddress
import itertools
import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import re2

from risk_assessment.masking.play.errors import PlayConfigurationError, RoleError
from risk_assessment.masking.play.spans import Span

IndexTransform = Callable[[int, int, int], int]
"""``transform(index, offset, size)`` returns a new index in the same sub-domain."""


@dataclass(frozen=True, slots=True)
class RoleCapabilities:
    """What a Role can do."""

    rankable: bool
    searchable: bool
    domain_size: int | None


class Role(ABC):
    """Abstract value domain."""

    name: str = "role"
    rankable: bool = False
    searchable: bool = False
    domain_size: int | None = None

    @property
    def capabilities(self) -> RoleCapabilities:
        """Return the Role's capabilities."""
        return RoleCapabilities(self.rankable, self.searchable, self.domain_size)

    @abstractmethod
    def match(self, text: str) -> bool:
        """Return whether ``text`` is a member of this domain."""

    def find(self, text: str) -> Iterator[Span]:
        """Yield spans of domain members in ``text``."""
        return iter(())

    def prefix_lengths(self, text: str) -> Iterator[int]:
        """Yield the lengths of valid prefixes of ``text``."""
        if self.rankable:
            for length, _ in self.prefix_indices(text):
                yield length
        elif self.match(text):
            yield len(text)

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        """Yield ``(characters_consumed, index)`` for valid prefixes."""
        if self.rankable and self.match(text):
            yield len(text), self.to_index(text)

    def to_index(self, text: str) -> int:
        """Map a member to its integer index."""
        raise RoleError(f"Role {self.name!r} does not support integer indexing")

    def from_index(self, index: int) -> str:
        """Map an integer index back to a member."""
        raise RoleError(f"Role {self.name!r} does not support integer indexing")

    def transform_index(self, index: int, transform: IndexTransform) -> int:
        """Apply ``transform`` while honouring this Role's restrictions."""
        if not self.rankable or self.domain_size is None:
            raise RoleError(f"Role {self.name!r} does not support integer transformations")
        return transform(index, 0, self.domain_size)

    def transform(self, text: str, transform: IndexTransform) -> str:
        """Transform a member, returning another member of the domain."""
        if not self.rankable or self.domain_size is None:
            raise RoleError(f"Role {self.name!r} does not support integer transformations")
        return self.from_index(self.transform_index(self.to_index(text), transform))

    def _check_index(self, index: int) -> int:
        if self.domain_size is None or not 0 <= index < self.domain_size:
            raise RoleError(f"Index {index} is outside the domain of Role {self.name!r}")
        return index


class IntegerRole(Role):
    """Integers in ``[minimum, maximum]``."""

    rankable = True
    searchable = True

    def __init__(self, minimum: int = 0, maximum: int = 9, name: str = "integer") -> None:
        if minimum < 0:
            raise PlayConfigurationError("IntegerRole currently supports non-negative ranges only")
        if maximum < minimum:
            raise PlayConfigurationError("IntegerRole maximum must be >= minimum")
        self.minimum = minimum
        self.maximum = maximum
        self.name = name
        self.domain_size = maximum - minimum + 1
        self._width = len(str(maximum))
        self._pattern = re.compile(rf"(?<![0-9])[0-9]{{1,{self._width}}}(?![0-9])")

    def match(self, text: str) -> bool:
        return (
            text.isascii() and text.isdigit() and text == str(int(text)) and self.minimum <= int(text) <= self.maximum
        )

    def find(self, text: str) -> Iterator[Span]:
        for found in self._pattern.finditer(text):
            if self.match(found.group(0)):
                yield Span(*found.span())

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        for length in range(1, min(self._width, len(text)) + 1):
            candidate = text[:length]
            if self.match(candidate):
                yield length, self.to_index(candidate)

    def to_index(self, text: str) -> int:
        if not self.match(text):
            raise RoleError(f"{text!r} is not in Role {self.name!r}")
        return int(text) - self.minimum

    def from_index(self, index: int) -> str:
        return str(self.minimum + self._check_index(index))


class FixedStringRole(Role):
    """Fixed-length strings over an explicit alphabet."""

    rankable = True
    searchable = True

    def __init__(self, alphabet: str, length: int, name: str = "fixed_string") -> None:
        if not alphabet:
            raise PlayConfigurationError("FixedStringRole alphabet must not be empty")
        if length < 1:
            raise PlayConfigurationError("FixedStringRole length must be positive")
        self.alphabet = "".join(sorted(set(alphabet)))
        self.length = length
        self.name = name
        self.domain_size = len(self.alphabet) ** length
        self._pattern = re.compile(rf"[{re.escape(self.alphabet)}]{{{length}}}")

    def match(self, text: str) -> bool:
        return len(text) == self.length and all(char in self.alphabet for char in text)

    def find(self, text: str) -> Iterator[Span]:
        for found in self._pattern.finditer(text):
            yield Span(*found.span())

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        if len(text) >= self.length and self.match(text[: self.length]):
            yield self.length, self.to_index(text[: self.length])

    def to_index(self, text: str) -> int:
        if not self.match(text):
            raise RoleError(f"{text!r} is not in Role {self.name!r}")
        index = 0
        base = len(self.alphabet)
        for char in text:
            index = index * base + self.alphabet.index(char)
        return index

    def from_index(self, index: int) -> str:
        self._check_index(index)
        base = len(self.alphabet)
        chars = [""] * self.length
        for position in range(self.length - 1, -1, -1):
            index, remainder = divmod(index, base)
            chars[position] = self.alphabet[remainder]
        return "".join(chars)


class StringSetRole(Role):
    """A finite, explicitly enumerated set of strings."""

    rankable = True
    searchable = True

    def __init__(self, values: Iterable[str], name: str = "string_set") -> None:
        unique = sorted(set(values))
        if not unique:
            raise PlayConfigurationError("StringSetRole requires at least one value")
        self.values = tuple(unique)
        self.name = name
        self.domain_size = len(self.values)
        self._indices = {value: index for index, value in enumerate(self.values)}
        self._pattern = re.compile("|".join(re.escape(value) for value in sorted(self.values, key=len, reverse=True)))

    def match(self, text: str) -> bool:
        return text in self._indices

    def find(self, text: str) -> Iterator[Span]:
        for found in self._pattern.finditer(text):
            yield Span(*found.span())

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        for value in self.values:
            if text.startswith(value):
                yield len(value), self._indices[value]

    def to_index(self, text: str) -> int:
        if text not in self._indices:
            raise RoleError(f"{text!r} is not in Role {self.name!r}")
        return self._indices[text]

    def from_index(self, index: int) -> str:
        return self.values[self._check_index(index)]


class RegexRole(Role):
    """Strings matched by a regular expression.

    Matching and searching are always available.  Integer indexing is
    available only when ``alphabet`` and ``max_length`` bound the language
    to at most ``max_domain`` members; the members are then enumerated in
    lexicographic order.
    """

    searchable = True

    def __init__(
        self,
        pattern: str,
        *,
        alphabet: str | None = None,
        max_length: int | None = None,
        max_domain: int = 1_000_000,
        name: str = "regex",
    ) -> None:
        self.pattern = pattern
        self.name = name
        self.max_length = max_length
        try:
            self._compiled = re2.compile(pattern)
        except re2.error as err:
            raise PlayConfigurationError(f"Invalid or unsupported regex for Role {name!r}: {err}") from err

        self.rankable = False
        self.domain_size = None
        self._indices: dict[str, int] = {}
        self._values: tuple[str, ...] = ()

        if alphabet is not None and max_length is not None:
            if max_length < 0:
                raise PlayConfigurationError("RegexRole max_length must be non-negative")
            domain = sum(len(alphabet) ** length for length in range(max_length + 1))
            if domain > max_domain:
                raise PlayConfigurationError(
                    f"RegexRole {name!r} would enumerate {domain} candidates; "
                    f"increase max_domain or leave alphabet/max_length unset",
                )
            values = [
                candidate
                for length in range(max_length + 1)
                for candidate in map("".join, itertools.product(alphabet, repeat=length))
                if self._compiled.fullmatch(candidate)
            ]
            values.sort()
            self._values = tuple(values)
            self._indices = {value: index for index, value in enumerate(self._values)}
            self.domain_size = len(self._values)
            self.rankable = self.domain_size > 0

    def match(self, text: str) -> bool:
        return self._compiled.fullmatch(text) is not None

    def find(self, text: str) -> Iterator[Span]:
        for found in self._compiled.finditer(text):
            yield Span(*found.span())

    def prefix_lengths(self, text: str) -> Iterator[int]:
        limit = len(text) if self.max_length is None else min(len(text), self.max_length)
        for length in range(1, limit + 1):
            if self.match(text[:length]):
                yield length

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        if self.rankable:
            for length in self.prefix_lengths(text):
                yield length, self.to_index(text[:length])

    def to_index(self, text: str) -> int:
        if text not in self._indices:
            raise RoleError(f"{text!r} is not in the indexed domain of Role {self.name!r}")
        return self._indices[text]

    def from_index(self, index: int) -> str:
        if not self.rankable:
            raise RoleError(f"Role {self.name!r} does not have a finite indexed domain")
        return self._values[self._check_index(index)]


class IdentifierRole(Role):
    """Adapter exposing an existing readi Identifier as a Role."""

    def __init__(self, identifier: Any, *, search_pattern: str | None = None, name: str | None = None) -> None:
        self.identifier = identifier
        self.name = name or str(identifier)
        self._search = None
        if search_pattern is not None:
            try:
                self._search = re2.compile(search_pattern)
            except re2.error as err:
                raise PlayConfigurationError(f"Invalid search pattern for Role {self.name!r}: {err}") from err
        self.searchable = self._search is not None

    def match(self, text: str) -> bool:
        return bool(self.identifier.is_of_this_type(text))

    def find(self, text: str) -> Iterator[Span]:
        if self._search is None:
            return
        for found in self._search.finditer(text):
            if self.match(found.group(0)):
                yield Span(*found.span())

    def prefix_lengths(self, text: str) -> Iterator[int]:
        for length in range(1, len(text) + 1):
            if self.match(text[:length]):
                yield length


class IPv4Role(Role):
    """IPv4 addresses, indexed as 32-bit integers."""

    rankable = True
    searchable = True
    domain_size = 2**32
    name = "ipv4"

    _pattern = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")

    def match(self, text: str) -> bool:
        try:
            ipaddress.IPv4Address(text)
        except ipaddress.AddressValueError:
            return False
        return True

    def find(self, text: str) -> Iterator[Span]:
        for found in self._pattern.finditer(text):
            if self.match(found.group(0)):
                yield Span(*found.span())

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        for length in range(1, min(15, len(text)) + 1):
            candidate = text[:length]
            if self.match(candidate):
                yield length, self.to_index(candidate)

    def to_index(self, text: str) -> int:
        try:
            return int(ipaddress.IPv4Address(text))
        except ipaddress.AddressValueError as err:
            raise RoleError(f"{text!r} is not an IPv4 address") from err

    def from_index(self, index: int) -> str:
        return str(ipaddress.IPv4Address(self._check_index(index)))


class IPv6Role(Role):
    """IPv6 addresses, indexed as 128-bit integers."""

    rankable = True
    searchable = True
    domain_size = 2**128
    name = "ipv6"

    _pattern = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+(?![0-9A-Fa-f:])")

    def match(self, text: str) -> bool:
        try:
            ipaddress.IPv6Address(text)
        except ipaddress.AddressValueError:
            return False
        return True

    def find(self, text: str) -> Iterator[Span]:
        for found in self._pattern.finditer(text):
            if self.match(found.group(0)):
                yield Span(*found.span())

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        for length in range(1, min(45, len(text)) + 1):
            candidate = text[:length]
            if self.match(candidate):
                yield length, self.to_index(candidate)

    def to_index(self, text: str) -> int:
        try:
            return int(ipaddress.IPv6Address(text))
        except ipaddress.AddressValueError as err:
            raise RoleError(f"{text!r} is not an IPv6 address") from err

    def from_index(self, index: int) -> str:
        return str(ipaddress.IPv6Address(self._check_index(index)))


class CompositeRole(Role):
    """Concatenation of sub-roles, indexed in mixed-radix order."""

    def __init__(self, roles: Sequence[Role], name: str = "composite") -> None:
        if not roles:
            raise PlayConfigurationError("CompositeRole requires at least one sub-role")
        self.roles = tuple(roles)
        self.name = name
        self.rankable = all(role.rankable and role.domain_size is not None for role in self.roles)
        self.searchable = all(role.searchable for role in self.roles)
        if self.rankable:
            self.domain_size = 1
            for role in self.roles:
                self.domain_size *= role.domain_size or 1
        self._suffix_domains: tuple[int, ...] = ()
        if self.rankable:
            suffix = 1
            values = []
            for role in reversed(self.roles):
                values.append(suffix)
                suffix *= role.domain_size or 1
            self._suffix_domains = tuple(reversed(values))

    def match(self, text: str) -> bool:
        return any(length == len(text) for length, _ in self.prefix_indices(text))

    def find(self, text: str) -> Iterator[Span]:
        if not self.searchable:
            return
        position = 0
        while position < len(text):
            longest = 0
            for length, _ in self.prefix_indices(text[position:]):
                longest = max(longest, length)
            if longest:
                yield Span(position, position + longest)
                position += longest
            else:
                position += 1

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        if not self.rankable:
            for length in self._prefix_lengths_from(0, text):
                yield length, 0
            return
        yield from self._prefix_from(0, text)

    def _prefix_lengths_from(self, position: int, text: str) -> Iterator[int]:
        role = self.roles[position]
        for length in role.prefix_lengths(text):
            if position == len(self.roles) - 1:
                yield length
                continue
            for remainder_length in self._prefix_lengths_from(position + 1, text[length:]):
                yield length + remainder_length

    def _prefix_from(self, position: int, text: str) -> Iterator[tuple[int, int]]:
        role = self.roles[position]
        for length, child_index in role.prefix_indices(text):
            if position == len(self.roles) - 1:
                yield length, child_index
                continue
            for remainder_length, remainder_index in self._prefix_from(position + 1, text[length:]):
                index = child_index * self._suffix_domains[position + 1] + remainder_index
                yield length + remainder_length, index

    def to_index(self, text: str) -> int:
        for length, index in self.prefix_indices(text):
            if length == len(text):
                return index
        raise RoleError(f"{text!r} is not in Role {self.name!r}")

    def from_index(self, index: int) -> str:
        if not self.rankable:
            raise RoleError(f"Role {self.name!r} does not support integer indexing")
        self._check_index(index)
        parts = []
        for position, role in enumerate(self.roles):
            child_index, index = divmod(index, self._suffix_domains[position])
            parts.append(role.from_index(child_index))
        return "".join(parts)

    def transform_index(self, index: int, transform: IndexTransform) -> int:
        if not self.rankable:
            raise RoleError(f"Role {self.name!r} does not support integer transformations")
        self._check_index(index)
        child_indices = []
        for position in range(len(self.roles)):
            child_index, index = divmod(index, self._suffix_domains[position])
            child_indices.append(child_index)
        transformed = [
            role.transform_index(child_index, transform)
            for role, child_index in zip(self.roles, child_indices, strict=True)
        ]
        result = 0
        for position, child_index in enumerate(transformed):
            result += child_index * self._suffix_domains[position]
        return result


class UnionRole(Role):
    """Union of sub-roles with a contiguous integer domain."""

    def __init__(self, roles: Sequence[Role], *, restricted: bool = False, name: str = "union") -> None:
        if not roles:
            raise PlayConfigurationError("UnionRole requires at least one sub-role")
        self.roles = tuple(roles)
        self.restricted = restricted
        self.name = name
        self.rankable = all(role.rankable and role.domain_size is not None for role in self.roles)
        self.searchable = all(role.searchable for role in self.roles)
        self._offsets: tuple[int, ...] = ()
        if self.rankable:
            offsets = []
            total = 0
            for role in self.roles:
                offsets.append(total)
                total += role.domain_size or 0
            self._offsets = tuple(offsets)
            self.domain_size = total

    def match(self, text: str) -> bool:
        return any(role.match(text) for role in self.roles)

    def find(self, text: str) -> Iterator[Span]:
        spans: set[Span] = set()
        for role in self.roles:
            spans.update(role.find(text))
        yield from sorted(spans, key=lambda span: (span.start, span.end))

    def _locate(self, text: str) -> tuple[int, int]:
        for position, role in enumerate(self.roles):
            if role.match(text):
                return position, role.to_index(text)
        raise RoleError(f"{text!r} is not in Role {self.name!r}")

    def to_index(self, text: str) -> int:
        position, child_index = self._locate(text)
        return self._offsets[position] + child_index

    def from_index(self, index: int) -> str:
        if not self.rankable:
            raise RoleError(f"Role {self.name!r} does not support integer indexing")
        self._check_index(index)
        for position in range(len(self.roles) - 1, -1, -1):
            if index >= self._offsets[position]:
                return self.roles[position].from_index(index - self._offsets[position])
        raise RoleError(f"Index {index} is outside the domain of Role {self.name!r}")

    def transform_index(self, index: int, transform: IndexTransform) -> int:
        if not self.rankable:
            raise RoleError(f"Role {self.name!r} does not support integer transformations")
        self._check_index(index)
        if not self.restricted:
            return transform(index, 0, self.domain_size or 0)
        for position in range(len(self.roles) - 1, -1, -1):
            if index >= self._offsets[position]:
                child_index = index - self._offsets[position]
                transformed = self.roles[position].transform_index(child_index, transform)
                return self._offsets[position] + transformed
        raise RoleError(f"Index {index} is outside the domain of Role {self.name!r}")


class RestrictedRole(UnionRole):
    """Union whose transformations stay inside the matched sub-role."""

    def __init__(self, roles: Sequence[Role], name: str = "restricted") -> None:
        super().__init__(roles, restricted=True, name=name)


class FixedRole(Role):
    """A pinned sub-role: valid and indexable, but never transformed."""

    def __init__(self, role: Role, name: str | None = None) -> None:
        self.role = role
        self.name = name or f"fixed_{role.name}"
        self.rankable = role.rankable
        self.searchable = role.searchable
        self.domain_size = role.domain_size

    def match(self, text: str) -> bool:
        return self.role.match(text)

    def find(self, text: str) -> Iterator[Span]:
        return self.role.find(text)

    def prefix_indices(self, text: str) -> Iterator[tuple[int, int]]:
        return self.role.prefix_indices(text)

    def to_index(self, text: str) -> int:
        return self.role.to_index(text)

    def from_index(self, index: int) -> str:
        return self.role.from_index(index)

    def transform_index(self, index: int, transform: IndexTransform) -> int:
        return index


def builtin_roles() -> dict[str, Role]:
    """Return the Roles available without a policy definition."""
    ipv4 = IPv4Role()
    ipv6 = IPv6Role()
    return {
        "ipv4": ipv4,
        "ipv6": ipv6,
        "ip": RestrictedRole([ipv4, ipv6], name="ip"),
    }


def role_from_spec(spec: Any, named_roles: Mapping[str, Role]) -> Role:
    """Build a Role from a policy specification."""
    if isinstance(spec, str):
        if spec not in named_roles:
            raise PlayConfigurationError(f"Unknown Role {spec!r}")
        return named_roles[spec]
    if not isinstance(spec, dict):
        raise PlayConfigurationError("A Role specification must be a name or an object")

    role_type = spec.get("type")
    if not isinstance(role_type, str):
        raise PlayConfigurationError("A Role specification requires a string 'type'")
    name = spec.get("name", role_type)

    if role_type == "integer":
        return IntegerRole(int(spec.get("min", 0)), int(spec.get("max", 9)), name=name)
    if role_type == "fixed_string":
        if "alphabet" not in spec or "length" not in spec:
            raise PlayConfigurationError("fixed_string Role requires 'alphabet' and 'length'")
        return FixedStringRole(str(spec["alphabet"]), int(spec["length"]), name=name)
    if role_type == "string_set":
        values = spec.get("values")
        if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
            raise PlayConfigurationError("string_set Role requires a string list 'values'")
        return StringSetRole(values, name=name)
    if role_type == "regex":
        if "pattern" not in spec:
            raise PlayConfigurationError("regex Role requires a 'pattern'")
        return RegexRole(
            str(spec["pattern"]),
            alphabet=spec.get("alphabet"),
            max_length=spec.get("max_length"),
            max_domain=int(spec.get("max_domain", 1_000_000)),
            name=name,
        )
    if role_type == "identifier":
        if "identifier" not in spec:
            raise PlayConfigurationError("identifier Role requires an 'identifier' class name")
        identifier = _load_identifier(str(spec["identifier"]))
        return IdentifierRole(identifier, search_pattern=spec.get("search_pattern"), name=name)
    if role_type == "ipv4":
        return IPv4Role()
    if role_type == "ipv6":
        return IPv6Role()
    if role_type in {"composite", "union", "restricted"}:
        sub_specs = spec.get("roles")
        if not isinstance(sub_specs, list) or not sub_specs:
            raise PlayConfigurationError(f"{role_type} Role requires a non-empty 'roles' list")
        sub_roles = [role_from_spec(sub_spec, named_roles) for sub_spec in sub_specs]
        if role_type == "composite":
            return CompositeRole(sub_roles, name=name)
        if role_type == "restricted":
            return RestrictedRole(sub_roles, name=name)
        return UnionRole(sub_roles, name=name)
    if role_type == "fixed":
        if "role" not in spec:
            raise PlayConfigurationError("fixed Role requires a 'role'")
        return FixedRole(role_from_spec(spec["role"], named_roles), name=name)
    raise PlayConfigurationError(f"Unknown Role type {role_type!r}")


def _load_identifier(class_name: str) -> Any:
    from risk_assessment.classification import identifiers

    try:
        identifier_class = getattr(identifiers, class_name)
    except AttributeError as err:
        raise PlayConfigurationError(f"Unknown identifier {class_name!r}") from err
    try:
        return identifier_class()
    except TypeError as err:
        raise PlayConfigurationError(f"Identifier {class_name!r} cannot be constructed without arguments") from err
