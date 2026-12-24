"""A small XPath subset for XML scene selectors.

Supported steps are child (``/tag``), descendant (``//tag``), wildcard
(``*``), positional (``[n]``) and attribute predicates
(``[@name]``, ``[@name='value']``).  Functions, axes and unions are
intentionally out of scope.

Parsing is implemented with linear scans rather than regular
expressions so that hostile policy strings cannot trigger catastrophic
backtracking.
"""

from __future__ import annotations

from dataclasses import dataclass

from risk_assessment.masking.play.errors import PlayConfigurationError
from risk_assessment.masking.play.xml_span import XmlElement


@dataclass(frozen=True, slots=True)
class _Step:
    axis: str
    name: str
    predicates: tuple[str, ...]


class XPath:
    """Compiled XPath subset expression."""

    def __init__(self, expression: str) -> None:
        self.expression = expression
        self.steps = self._parse(expression)

    def select(self, root: XmlElement) -> list[XmlElement]:
        """Return elements selected from ``root``."""
        current = [root]
        for step_index, step in enumerate(self.steps):
            candidates: list[XmlElement] = []
            for node in current:
                if step_index == 0:
                    pool = [node] if step.axis == "child" else [node, *node.descendants()]
                else:
                    pool = node.children if step.axis == "child" else node.descendants()
                candidates.extend(
                    candidate
                    for candidate in pool
                    if (step.name in {"*", candidate.name}) and self._matches_predicates(candidate, step.predicates)
                )
            for predicate in step.predicates:
                if predicate.isdigit():
                    position = int(predicate)
                    candidates = [candidates[position - 1]] if 0 < position <= len(candidates) else []
            current = candidates
        return current

    @staticmethod
    def _matches_predicates(element: XmlElement, predicates: tuple[str, ...]) -> bool:
        for predicate in predicates:
            if predicate.isdigit():
                continue
            name, expected = _parse_attribute_predicate(predicate)
            if name not in element.attributes:
                return False
            if expected is not None and element.attributes[name] != expected:
                return False
        return True

    @staticmethod
    def _parse(expression: str) -> list[_Step]:
        if not expression.startswith("/"):
            raise PlayConfigurationError("XPath must be absolute and start with '/'")
        steps: list[_Step] = []
        position = 0
        while position < len(expression):
            if expression.startswith("//", position):
                axis = "descendant"
                position += 2
            elif expression[position] == "/":
                axis = "child"
                position += 1
            else:
                raise PlayConfigurationError(f"Invalid XPath {expression!r}")
            end = position
            brackets = 0
            while end < len(expression):
                char = expression[end]
                if char == "[":
                    brackets += 1
                elif char == "]":
                    brackets -= 1
                elif char == "/" and brackets == 0:
                    break
                end += 1
            if brackets != 0:
                raise PlayConfigurationError(f"Unbalanced predicate in XPath {expression!r}")
            token = expression[position:end]
            if not token:
                raise PlayConfigurationError(f"Empty XPath step in {expression!r}")
            name, predicates = XPath._parse_token(token)
            steps.append(_Step(axis, name, predicates))
            position = end
        return steps

    @staticmethod
    def _parse_token(token: str) -> tuple[str, tuple[str, ...]]:
        bracket = token.find("[")
        if bracket == -1:
            return token, ()
        name = token[:bracket]
        if not name:
            raise PlayConfigurationError(f"XPath step {token!r} is missing an element name")

        predicates: list[str] = []
        position = bracket
        while position < len(token):
            if token[position] != "[":
                raise PlayConfigurationError(f"Invalid XPath step {token!r}")
            end = token.find("]", position + 1)
            if end == -1:
                raise PlayConfigurationError(f"Unbalanced predicate in XPath step {token!r}")
            predicates.append(token[position + 1 : end])
            position = end + 1

        for predicate in predicates:
            if predicate.isdigit():
                continue
            if not predicate.startswith("@"):
                raise PlayConfigurationError(f"Unsupported XPath predicate [{predicate}]")
            _parse_attribute_predicate(predicate)
        return name, tuple(predicates)


def _parse_attribute_predicate(predicate: str) -> tuple[str, str | None]:
    """Parse ``@name`` or ``@name='value'`` without a backtracking regex."""
    if not predicate.startswith("@"):
        raise PlayConfigurationError(f"Unsupported XPath predicate [{predicate}]")
    body = predicate[1:]
    if not body:
        raise PlayConfigurationError(f"Unsupported XPath predicate [{predicate}]")

    if "=" not in body:
        name, expected = body.strip(), None
    else:
        name, _, value = body.partition("=")
        name = name.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] in {"'", '"'} and value[-1] == value[0]:
            expected = value[1:-1]
        else:
            raise PlayConfigurationError(f"Unsupported XPath predicate [{predicate}]")

    if not name or any(char in name for char in "[]='\"") or any(char.isspace() for char in name):
        raise PlayConfigurationError(f"Unsupported XPath predicate [{predicate}]")
    return name, expected
