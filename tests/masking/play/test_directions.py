"""Tests for Direction guards."""

from __future__ import annotations

import pytest

from risk_assessment.masking.play import PlayConfigurationError
from risk_assessment.masking.play.directions import Direction, optional_direction


@pytest.mark.parametrize(
    ("spec", "metadata", "expected"),
    [
        ({"eq": [1, 1]}, {}, True),
        ({"ne": [1, 2]}, {}, True),
        ({"gt": [2, 1]}, {}, True),
        ({"gte": [2, 2]}, {}, True),
        ({"lt": [1, 2]}, {}, True),
        ({"lte": [2, 2]}, {}, True),
        ({"in": ["a", ["a", "b"]]}, {}, True),
        ({"in": ["ell", "hello"]}, {}, True),
        ({"and": [True, {"eq": [1, 1]}]}, {}, True),
        ({"or": [False, True]}, {}, True),
        ({"not": False}, {}, True),
        ({"truthy": "value"}, {}, True),
        ({"exists": {"var": "metadata.present"}}, {"present": 1}, True),
        ({"exists": {"var": "metadata.missing"}}, {}, False),
        ({"eq": [{"var": "metadata.env"}, "prod"]}, {"env": "prod"}, True),
        ({"eq": [{"var": "metadata.nested.value"}, 3]}, {"nested": {"value": 3}}, True),
        ({"eq": [{"var": "payload.size"}, 10]}, {}, True),
        (True, {}, True),
        (False, {}, False),
    ],
)
def test_direction_operators(spec, metadata, expected) -> None:
    assert Direction(spec).evaluate(metadata, payload_size=10) is expected


@pytest.mark.parametrize(
    "spec",
    [
        {"unknown": [1]},
        {"eq": [1]},
        {"not": [True, False]},
        {"and": []},
        {"var": 1},
        {"var": "payload.other"},
        {"eq": [1, 2], "ne": [1, 2]},
    ],
)
def test_invalid_directions(spec) -> None:
    with pytest.raises(PlayConfigurationError):
        Direction(spec)


def test_optional_direction() -> None:
    assert optional_direction(None) is None
    direction = optional_direction(True)
    assert direction is not None
    assert direction.evaluate({}) is True


def test_missing_metadata_path_returns_none() -> None:
    assert Direction({"var": "metadata.a.b"}).evaluate({}) is False
