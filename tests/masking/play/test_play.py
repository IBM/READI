"""Tests for Play compilation, configuration, and lifecycle."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from risk_assessment.masking.play import (
    Play,
    PlayConfigurationError,
    PlayExecutionError,
    PlayState,
    key_from_env,
)


class TestPlayLoading:
    def test_from_file(self, tmp_path: Path) -> None:
        policy = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "secret"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        path = tmp_path / "policy.json"
        path.write_text(json.dumps(policy), encoding="utf-8")
        assert Play.from_file(path).run("secret") == "XXX"

    def test_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(PlayConfigurationError):
            Play.from_file(tmp_path / "missing.json")

    def test_invalid_json_file(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(PlayConfigurationError):
            Play.from_file(path)


class TestPolicyValidation:
    def test_unsupported_version(self) -> None:
        with pytest.raises(PlayConfigurationError):
            Play.from_dict({"version": 2, "root": {"scene": "text"}})

    def test_missing_root(self) -> None:
        with pytest.raises(PlayConfigurationError):
            Play.from_dict({"version": 1})

    def test_unknown_scene(self) -> None:
        with pytest.raises(PlayConfigurationError):
            Play.from_dict({"root": {"scene": "spreadsheet"}})

    def test_unknown_disguise(self) -> None:
        with pytest.raises(PlayConfigurationError):
            Play.from_dict({"root": {"scene": "mask", "disguise": "does_not_exist"}})

    def test_unknown_role_reference(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "role", "role": "missing"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        with pytest.raises(PlayConfigurationError):
            Play.from_dict(spec)

    def test_role_disguise_requires_role(self) -> None:
        with pytest.raises(PlayConfigurationError):
            Play.from_dict({"root": {"scene": "mask", "disguise": "token"}})

    def test_role_disguise_requires_rankable_role(self) -> None:
        spec = {
            "roles": {"words": {"type": "regex", "pattern": "[a-z]+"}},
            "root": {"scene": "mask", "role": "words", "disguise": "encipher"},
        }
        with pytest.raises(PlayConfigurationError):
            Play.from_dict(spec)

    def test_cue_scene_mismatch(self) -> None:
        spec = {
            "root": {
                "scene": "json",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "x"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        with pytest.raises(PlayConfigurationError):
            Play.from_dict(spec)

    def test_circular_role_reference(self) -> None:
        spec = {
            "roles": {
                "first": {"type": "composite", "roles": ["second"]},
                "second": {"type": "composite", "roles": ["first"]},
            },
            "root": {"scene": "mask", "role": "first", "disguise": "token"},
        }
        with pytest.raises(PlayConfigurationError):
            Play.from_dict(spec)

    def test_invalid_on_invalid(self) -> None:
        spec = {
            "root": {
                "scene": "mask",
                "role": {"type": "integer", "min": 0, "max": 9},
                "disguise": "token",
                "on_invalid": "explode",
            },
        }
        with pytest.raises(PlayConfigurationError):
            Play.from_dict(spec)

    def test_forward_role_references(self) -> None:
        spec = {
            "roles": {
                "pair": {
                    "type": "composite",
                    "roles": [
                        "octet",
                        {"type": "fixed", "role": {"type": "fixed_string", "alphabet": ".", "length": 1}},
                        "octet",
                    ],
                },
                "octet": {"type": "integer", "min": 0, "max": 255},
            },
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "role", "role": "pair"},
                        "next": {"scene": "mask", "role": "pair", "disguise": "token"},
                    },
                ],
            },
        }
        play = Play.from_dict(spec)
        first = play.run("1.2", state=PlayState(key=b"k" * 32))
        assert first != "1.2"
        assert "." in first


class TestDetectedCue:
    def test_injected_analyzer(self) -> None:
        class Entity:
            entity_type = "Email"
            start = 0
            end = 7

        class Analyzer:
            def detect(self, text: str) -> list[Entity]:
                return [Entity()]

        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "detected", "detection_type": "pii"},
                        "next": {"scene": "mask", "disguise": "tag_hash"},
                    },
                ],
            },
        }
        play = Play.from_dict(spec, bindings={"analyzer": Analyzer()})
        assert play.run("a@b.com") == "EMAIL-75adf"


class TestPlayLifecycle:
    def test_repeatable_tag_across_documents(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": r"\S+@\S+", "entity_type": "Email"},
                        "next": {"scene": "mask", "disguise": "tag"},
                    },
                ],
            },
        }
        play = Play.from_dict(spec)
        assert play.run("a@b.com") == "EMAIL-1"
        assert play.run("a@b.com") == "EMAIL-1"
        assert play.run("c@d.com") == "EMAIL-2"

        other = Play.from_dict(spec)
        assert other.run("a@b.com") == "EMAIL-1"

    def test_state_key_is_not_in_repr(self) -> None:
        state = PlayState(key=b"super-secret-key")
        assert "super-secret-key" not in repr(state)

    def test_default_on_invalid_for_role_disguise_is_fabricate(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "[a-z]+"},
                        "next": {
                            "scene": "mask",
                            "role": {"type": "integer", "min": 0, "max": 9},
                            "disguise": "token",
                        },
                    },
                ],
            },
        }
        result = Play.from_dict(spec).run("abc", state=PlayState(key=b"k" * 32))
        assert result.isdigit()

    def test_default_on_invalid_for_action_disguise_is_skip(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "[a-z]+"},
                        "next": {
                            "scene": "mask",
                            "role": {"type": "integer", "min": 0, "max": 9},
                            "disguise": "redact",
                        },
                    },
                ],
            },
        }
        assert Play.from_dict(spec).run("abc") == "abc"


class TestKeyLoading:
    def test_valid_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        raw = bytes(range(32))
        monkeypatch.setenv("READI_PLAY_KEY", base64.urlsafe_b64encode(raw).decode())
        assert key_from_env("READI_PLAY_KEY") == raw

    def test_missing_key(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("READI_PLAY_KEY", raising=False)
        with pytest.raises(PlayConfigurationError):
            key_from_env("READI_PLAY_KEY")

    def test_wrong_length(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("READI_PLAY_KEY", base64.b64encode(b"short").decode())
        with pytest.raises(PlayConfigurationError):
            key_from_env("READI_PLAY_KEY")

    def test_invalid_base64(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("READI_PLAY_KEY", "not base64!")
        with pytest.raises(PlayConfigurationError):
            key_from_env("READI_PLAY_KEY")


class TestExecutionErrors:
    def test_malformed_payload_raises(self) -> None:
        play = Play.from_dict({"root": {"scene": "json", "cues": []}})
        with pytest.raises(PlayExecutionError):
            play.run("{")
