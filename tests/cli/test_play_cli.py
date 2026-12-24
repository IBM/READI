"""CLI tests for Play-based masking and policy commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from risk_assessment.cli.main import main


@pytest.fixture()
def play_policy(tmp_path: Path) -> Path:
    policy = {
        "root": {
            "scene": "text",
            "cues": [
                {
                    "select": {"type": "regex", "pattern": "[0-9]+", "entity_type": "Number"},
                    "next": {"scene": "mask", "disguise": {"type": "redact", "size": 1}},
                },
            ],
        },
    }
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    return path


def test_mask_with_play_policy(tmp_path: Path, play_policy: Path) -> None:
    source = tmp_path / "input.txt"
    source.write_text("secret 123", encoding="utf-8")

    exit_code = main(["mask", str(source), "--play", str(play_policy)])

    assert exit_code == 0
    masked = source.with_suffix(".txt.masked")
    assert masked.read_text(encoding="utf-8") == "secret X"


def test_play_validate(play_policy: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["play", "validate", str(play_policy)]) == 0
    assert "valid Play policy" in capsys.readouterr().out


def test_play_validate_invalid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "bad.json"
    path.write_text('{"version": 2, "root": {"scene": "text"}}', encoding="utf-8")
    assert main(["play", "validate", str(path)]) == 1
    assert "invalid Play policy" in capsys.readouterr().err


def test_play_disguises(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["play", "disguises"]) == 0
    output = capsys.readouterr().out
    assert "encipher" in output
    assert "redact" in output


def test_action_and_play_are_mutually_exclusive(tmp_path: Path, play_policy: Path) -> None:
    source = tmp_path / "input.txt"
    source.write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit):
        main(["mask", str(source), "--action", "tag", "--play", str(play_policy)])
