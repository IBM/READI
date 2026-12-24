"""A deliberately small JSONPath implementation.

Supported steps: ``$``, ``.key``, ``['key']``, ``[index]``, ``[*]`` and
recursive descent ``..key``.  Filters and script expressions are
intentionally unsupported.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from risk_assessment.masking.play.errors import PlayConfigurationError
from risk_assessment.masking.play.json_span import JsonNode


@dataclass(frozen=True, slots=True)
class _Step:
    kind: str
    value: Any = None


class JPath:
    """Compiled JSONPath expression."""

    def __init__(self, expression: str) -> None:
        self.expression = expression
        self.steps = self._parse(expression)

    def select(self, root: JsonNode) -> list[JsonNode]:
        """Return the nodes selected by this expression."""
        current = [root]
        for step in self.steps:
            following: list[JsonNode] = []
            for node in current:
                if step.kind == "key":
                    if node.kind == "object" and step.value in node.members:
                        following.append(node.members[step.value])
                elif step.kind == "index":
                    if node.kind == "array":
                        try:
                            following.append(node.children[step.value])
                        except IndexError:
                            continue
                elif step.kind == "wildcard":
                    if node.kind == "object":
                        following.extend(node.members.values())
                    elif node.kind == "array":
                        following.extend(node.children)
                elif step.kind == "recursive":
                    following.extend(self._descendants_with_key(node, step.value))
            current = following
        return current

    def _descendants_with_key(self, node: JsonNode, key: str) -> list[JsonNode]:
        found: list[JsonNode] = []
        if node.kind == "object":
            if key in node.members:
                found.append(node.members[key])
            for child in node.members.values():
                found.extend(self._descendants_with_key(child, key))
        elif node.kind == "array":
            for child in node.children:
                found.extend(self._descendants_with_key(child, key))
        return found

    @staticmethod
    def _parse(expression: str) -> list[_Step]:
        if not expression:
            raise PlayConfigurationError("JSONPath expression must not be empty")
        position = 0
        if expression[0] == "$":
            position = 1
        steps: list[_Step] = []
        while position < len(expression):
            char = expression[position]
            if char == ".":
                if position + 1 < len(expression) and expression[position + 1] == ".":
                    position += 2
                    key, position = JPath._read_key(expression, position)
                    steps.append(_Step("recursive", key))
                    continue
                position += 1
                if position < len(expression) and expression[position] == "*":
                    steps.append(_Step("wildcard"))
                    position += 1
                    continue
                key, position = JPath._read_key(expression, position)
                steps.append(_Step("key", key))
                continue
            if char == "[":
                end = expression.find("]", position)
                if end == -1:
                    raise PlayConfigurationError(f"Unclosed '[' in JSONPath {expression!r}")
                content = expression[position + 1 : end].strip()
                if content == "*":
                    steps.append(_Step("wildcard"))
                elif content.startswith(("'", '"')) and content.endswith(("'", '"')):
                    steps.append(_Step("key", content[1:-1]))
                else:
                    try:
                        steps.append(_Step("index", int(content)))
                    except ValueError as err:
                        raise PlayConfigurationError(f"Unsupported JSONPath step [{content}]") from err
                position = end + 1
                continue
            raise PlayConfigurationError(f"Unexpected character {char!r} in JSONPath {expression!r}")
        return steps

    @staticmethod
    def _read_key(expression: str, position: int) -> tuple[str, int]:
        end = position
        while end < len(expression) and expression[end] not in ".[":
            end += 1
        if end == position:
            raise PlayConfigurationError(f"Expected a key in JSONPath {expression!r}")
        return expression[position:end], end
