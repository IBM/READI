"""Tests for the JSONPath subset."""

from __future__ import annotations

import pytest

from risk_assessment.masking.play import PlayConfigurationError
from risk_assessment.masking.play.jpath import JPath
from risk_assessment.masking.play.json_span import parse_json


@pytest.fixture()
def document():
    return parse_json('{"a": {"b": 1}, "items": [10, 20], "ids": [{"id": 1}, {"id": 2}], "id": 0}')


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("$.a.b", ["1"]),
        ("$['a']['b']", ["1"]),
        ('$.a["b"]', ["1"]),
        ("$.items[0]", ["10"]),
        ("$.items[-1]", ["20"]),
        ("$.items[*]", ["10", "20"]),
        ("$.a.*", ["1"]),
        ("$..id", ["0", "1", "2"]),
        ("$.missing", []),
        ("$.items[9]", []),
    ],
)
def test_jpath_selection(document, expression, expected) -> None:
    assert [node.raw(document_text(document)) for node in JPath(expression).select(document)] == expected


def document_text(document) -> str:
    return '{"a": {"b": 1}, "items": [10, 20], "ids": [{"id": 1}, {"id": 2}], "id": 0}'


@pytest.mark.parametrize("expression", ["", "$.", "$[", "$[x]", "x", "$.a[", "$.."])
def test_invalid_jpath(expression) -> None:
    with pytest.raises(PlayConfigurationError):
        JPath(expression)
