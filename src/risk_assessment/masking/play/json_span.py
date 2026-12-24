"""A small JSON parser that remembers source spans.

The standard library decoder is excellent for values but discards the
original layout.  A Play must replace selected values without
reformatting the rest of the document, so this module records the
half-open source span of every value.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from risk_assessment.masking.play.errors import PlayExecutionError

_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_WHITESPACE = " \t\r\n"


@dataclass(slots=True)
class JsonNode:
    """A JSON value and its source span."""

    kind: str
    start: int
    end: int
    value: Any = None
    children: list[JsonNode] = field(default_factory=list)
    members: dict[str, JsonNode] = field(default_factory=dict)

    def raw(self, text: str) -> str:
        """Return the original source for this node."""
        return text[self.start : self.end]


class JsonParser:
    """Recursive-descent JSON parser with span tracking."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.length = len(text)

    def parse(self) -> JsonNode:
        """Parse the whole document."""
        position = self._skip_space(0)
        node, position = self._value(position)
        position = self._skip_space(position)
        if position != self.length:
            raise PlayExecutionError(f"Unexpected trailing JSON content at offset {position}")
        return node

    def _skip_space(self, position: int) -> int:
        while position < self.length and self.text[position] in _WHITESPACE:
            position += 1
        return position

    def _value(self, position: int) -> tuple[JsonNode, int]:
        if position >= self.length:
            raise PlayExecutionError("Unexpected end of JSON input")
        char = self.text[position]
        if char == "{":
            return self._object(position)
        if char == "[":
            return self._array(position)
        if char == '"':
            end = self._string_end(position)
            return JsonNode("string", position, end, json.loads(self.text[position:end])), end
        if self.text.startswith("true", position):
            return JsonNode("boolean", position, position + 4, True), position + 4
        if self.text.startswith("false", position):
            return JsonNode("boolean", position, position + 5, False), position + 5
        if self.text.startswith("null", position):
            return JsonNode("null", position, position + 4, None), position + 4
        found = _NUMBER.match(self.text, position)
        if found is None:
            raise PlayExecutionError(f"Invalid JSON value at offset {position}")
        end = found.end()
        return JsonNode("number", position, end, json.loads(found.group(0))), end

    def _object(self, position: int) -> tuple[JsonNode, int]:
        node = JsonNode("object", position, position)
        position = self._skip_space(position + 1)
        if position < self.length and self.text[position] == "}":
            node.end = position + 1
            return node, position + 1
        while True:
            if position >= self.length or self.text[position] != '"':
                raise PlayExecutionError(f"Expected a JSON object key at offset {position}")
            key_end = self._string_end(position)
            key = json.loads(self.text[position:key_end])
            position = self._skip_space(key_end)
            if position >= self.length or self.text[position] != ":":
                raise PlayExecutionError(f"Expected ':' at offset {position}")
            child, position = self._value(self._skip_space(position + 1))
            node.members[key] = child
            position = self._skip_space(position)
            if position < self.length and self.text[position] == ",":
                position = self._skip_space(position + 1)
                continue
            if position < self.length and self.text[position] == "}":
                node.end = position + 1
                return node, position + 1
            raise PlayExecutionError(f"Expected ',' or '}}' at offset {position}")

    def _array(self, position: int) -> tuple[JsonNode, int]:
        node = JsonNode("array", position, position)
        position = self._skip_space(position + 1)
        if position < self.length and self.text[position] == "]":
            node.end = position + 1
            return node, position + 1
        while True:
            child, position = self._value(position)
            node.children.append(child)
            position = self._skip_space(position)
            if position < self.length and self.text[position] == ",":
                position = self._skip_space(position + 1)
                continue
            if position < self.length and self.text[position] == "]":
                node.end = position + 1
                return node, position + 1
            raise PlayExecutionError(f"Expected ',' or ']' at offset {position}")

    def _string_end(self, position: int) -> int:
        position += 1
        while position < self.length:
            char = self.text[position]
            if char == "\\":
                position += 2
                continue
            if char == '"':
                return position + 1
            position += 1
        raise PlayExecutionError("Unterminated JSON string")


def parse_json(text: str) -> JsonNode:
    """Parse ``text`` into a span-preserving JSON tree."""
    return JsonParser(text).parse()
