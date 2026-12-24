"""A small CSS selector engine for HTML scene selectors.

Supported compounds: tag, ``*``, ``#id``, ``.class``, ``[attr]``,
``[attr=value]``, ``:first-child``, ``:last-child`` and
``:nth-child(n)``.  Combinators: descendant (space) and child (``>``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from risk_assessment.masking.play.errors import PlayConfigurationError
from risk_assessment.masking.play.html_span import HtmlNode

_IDENTIFIER = re.compile(r"[-_a-zA-Z0-9]+")


@dataclass(frozen=True, slots=True)
class _Compound:
    tag: str | None = None
    ids: tuple[str, ...] = ()
    classes: tuple[str, ...] = ()
    attributes: tuple[tuple[str, str | None], ...] = ()
    nth_child: int | None = None
    first_child: bool = False
    last_child: bool = False


@dataclass(frozen=True, slots=True)
class _Part:
    combinator: str | None
    compound: _Compound


@dataclass(slots=True)
class CssSelector:
    """Compiled CSS selector."""

    parts: list[_Part] = field(default_factory=list)

    def select(self, root: HtmlNode) -> list[HtmlNode]:
        """Return matching elements in document order."""
        return [node for node in root.descendants() if self.matches(node)]

    def matches(self, node: HtmlNode) -> bool:
        """Return whether ``node`` matches the selector."""
        if not self.parts or not self._matches_compound(node, self.parts[-1].compound):
            return False
        current = node
        for index in range(len(self.parts) - 2, -1, -1):
            combinator = self.parts[index + 1].combinator
            compound = self.parts[index].compound
            if combinator == ">":
                if current.parent is None or not self._matches_compound(current.parent, compound):
                    return False
                current = current.parent
                continue
            ancestor = current.parent
            while ancestor is not None and not self._matches_compound(ancestor, compound):
                ancestor = ancestor.parent
            if ancestor is None:
                return False
            current = ancestor
        return True

    @staticmethod
    def _matches_compound(node: HtmlNode, compound: _Compound) -> bool:
        if node.tag == "#document":
            return False
        if compound.tag is not None and node.tag != compound.tag:
            return False
        if compound.ids and node.attributes.get("id") not in compound.ids:
            return False
        classes = set(node.attributes.get("class", "").split())
        if any(name not in classes for name in compound.classes):
            return False
        for name, expected in compound.attributes:
            if name not in node.attributes:
                return False
            if expected is not None and node.attributes[name] != expected:
                return False
        if compound.first_child or compound.last_child or compound.nth_child is not None:
            siblings = node.parent.children if node.parent is not None else []
            if not siblings:
                return False
            position = next(index for index, sibling in enumerate(siblings) if sibling is node) + 1
            if compound.first_child and position != 1:
                return False
            if compound.last_child and position != len(siblings):
                return False
            if compound.nth_child is not None and position != compound.nth_child:
                return False
        return True


def parse_selector(selector: str) -> CssSelector:
    """Compile a CSS selector."""
    tokens = re.findall(r"[^\s>]+|>", selector)
    if not tokens:
        raise PlayConfigurationError("CSS selector must not be empty")
    parts: list[_Part] = []
    combinator: str | None = None
    position = 0
    while position < len(tokens):
        part = tokens[position]
        if part == ">":
            if not parts:
                raise PlayConfigurationError(f"CSS selector {selector!r} cannot start with '>'")
            combinator = ">"
            position += 1
            continue
        parts.append(_Part(combinator, _parse_compound(part)))
        combinator = " "
        position += 1
    if combinator == ">":
        raise PlayConfigurationError(f"CSS selector {selector!r} cannot end with '>'")
    return CssSelector(parts)


def _parse_compound(token: str) -> _Compound:
    tag: str | None = None
    ids: list[str] = []
    classes: list[str] = []
    attributes: list[tuple[str, str | None]] = []
    nth_child: int | None = None
    first_child = False
    last_child = False

    position = 0
    if token[0] == "*":
        position = 1
    elif token[0].isalpha():
        found = _IDENTIFIER.match(token)
        if found is None:
            raise PlayConfigurationError(f"Invalid CSS compound {token!r}")
        tag = found.group(0).lower()
        position = found.end()

    while position < len(token):
        char = token[position]
        if char == "#":
            found = _IDENTIFIER.match(token, position + 1)
            if found is None:
                raise PlayConfigurationError(f"Invalid CSS id in {token!r}")
            ids.append(found.group(0))
            position = found.end()
        elif char == ".":
            found = _IDENTIFIER.match(token, position + 1)
            if found is None:
                raise PlayConfigurationError(f"Invalid CSS class in {token!r}")
            classes.append(found.group(0))
            position = found.end()
        elif char == ":":
            if token.startswith(":nth-child(", position):
                end = token.find(")", position)
                if end == -1:
                    raise PlayConfigurationError(f"Invalid :nth-child in {token!r}")
                try:
                    nth_child = int(token[position + len(":nth-child(") : end])
                except ValueError as err:
                    raise PlayConfigurationError(f"Invalid :nth-child in {token!r}") from err
                position = end + 1
            elif token.startswith(":first-child", position):
                first_child = True
                position += len(":first-child")
            elif token.startswith(":last-child", position):
                last_child = True
                position += len(":last-child")
            else:
                raise PlayConfigurationError(f"Unsupported CSS pseudo-class in {token!r}")
        elif char == "[":
            end = token.find("]", position)
            if end == -1:
                raise PlayConfigurationError(f"Invalid CSS attribute in {token!r}")
            content = token[position + 1 : end]
            if "=" in content:
                name, value = content.split("=", 1)
                attributes.append((name.strip(), value.strip().strip("'\"")))
            else:
                attributes.append((content.strip(), None))
            position = end + 1
        else:
            raise PlayConfigurationError(f"Unsupported CSS syntax in {token!r}")

    return _Compound(
        tag=tag,
        ids=tuple(ids),
        classes=tuple(classes),
        attributes=tuple(attributes),
        nth_child=nth_child,
        first_child=first_child,
        last_child=last_child,
    )
