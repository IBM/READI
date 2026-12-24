"""Validation tests for Play policy compilation."""

from __future__ import annotations

import pytest

from risk_assessment.masking.play import Play, PlayConfigurationError


@pytest.mark.parametrize(
    "spec",
    [
        [],
        {"roles": [], "root": {"scene": "text"}},
        {"root": []},
        {"root": {}},
        {"root": {"scene": 1}},
        {"root": {"scene": "mask"}},
        {"root": {"scene": "mask", "disguise": "redact", "redact": []}},
        {"root": {"scene": "text", "cues": {}}},
        {"root": {"scene": "csv", "delimiter": "||"}},
        {"root": {"scene": "text", "cues": [[]]}},
        {"root": {"scene": "text", "cues": [{}]}},
        {"root": {"scene": "text", "cues": [{"select": []}]}},
        {"root": {"scene": "text", "cues": [{"select": {"type": "regex"}}]}},
        {"root": {"scene": "text", "cues": [{"select": {"type": "regex", "pattern": "x"}}]}},
        {
            "root": {
                "scene": "text",
                "cues": [{"select": {"type": "regex"}, "next": {"scene": "mask", "disguise": "redact"}}],
            }
        },
        {
            "root": {
                "scene": "text",
                "cues": [{"select": {"type": "role"}, "next": {"scene": "mask", "disguise": "redact"}}],
            }
        },
        {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "detected", "entity_types": "Email"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        },
        {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "detected", "detection_type": "other"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        },
        {
            "root": {
                "scene": "json",
                "cues": [{"select": {"type": "jpath"}, "next": {"scene": "mask", "disguise": "redact"}}],
            },
        },
        {
            "root": {
                "scene": "xml",
                "cues": [{"select": {"type": "xpath"}, "next": {"scene": "mask", "disguise": "redact"}}],
            },
        },
        {
            "root": {
                "scene": "html",
                "cues": [{"select": {"type": "css"}, "next": {"scene": "mask", "disguise": "redact"}}],
            },
        },
        {
            "root": {
                "scene": "csv",
                "cues": [{"select": {"type": "cell"}, "next": {"scene": "mask", "disguise": "redact"}}],
            },
        },
        {
            "root": {
                "scene": "csv",
                "cues": [
                    {
                        "select": {"type": "cell", "column": 0, "rows": "all"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        },
        {
            "root": {
                "scene": "csv",
                "cues": [
                    {
                        "select": {"type": "cell", "column": 0, "rows": [1, "x"]},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        },
    ],
)
def test_invalid_policies(spec) -> None:
    with pytest.raises(PlayConfigurationError):
        Play.from_dict(spec)


@pytest.mark.parametrize(
    "role_spec",
    [
        {"type": "fixed_string", "alphabet": "a"},
        {"type": "fixed_string", "length": 2},
        {"type": "regex"},
        {"type": "identifier"},
        {"type": "fixed"},
        {"type": "composite", "roles": []},
        {"type": "union", "roles": []},
        {"type": "restricted", "roles": []},
        {"type": "string_set", "values": "not-a-list"},
        {"type": "string_set", "values": [1, 2]},
        {"type": "integer", "min": -1},
        {"type": "integer", "min": 5, "max": 2},
        {"type": "fixed_string", "alphabet": "", "length": 2},
        {"type": "fixed_string", "alphabet": "a", "length": 0},
        {"type": "unknown"},
    ],
)
def test_invalid_role_specs(role_spec) -> None:
    with pytest.raises(PlayConfigurationError):
        Play.from_dict({"root": {"scene": "mask", "role": role_spec, "disguise": "token"}})


@pytest.mark.parametrize(
    ("scene", "payload"),
    [("text", "payload"), ("json", "{}"), ("csv", "payload"), ("xml", "<root/>"), ("html", "payload")],
)
def test_empty_scenes_are_valid(scene: str, payload: str) -> None:
    play = Play.from_dict({"root": {"scene": scene}})
    assert play.run(payload) == payload


def test_user_role_overrides_builtin() -> None:
    spec = {
        "roles": {"ipv4": {"type": "string_set", "values": ["only"]}},
        "root": {
            "scene": "text",
            "cues": [
                {
                    "select": {"type": "role", "role": "ipv4"},
                    "next": {"scene": "mask", "disguise": "redact"},
                },
            ],
        },
    }
    assert Play.from_dict(spec).run("only") == "XXX"
