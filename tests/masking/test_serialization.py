"""Serialization tests for partition-ready masking stacks."""

from __future__ import annotations

import pickle
import subprocess
import sys

import pandas as pd
import pytest

from risk_assessment.classification.identifiers import IBAN, SSN, Email, Phone
from risk_assessment.classification.unstructured.drl import DRLEntityExtractor
from risk_assessment.masking import (
    Partition,
    PartitionJob,
    PlayPartitionOperation,
    ensure_picklable,
)
from risk_assessment.masking.actions import (
    format_preserving_redact,
    random_from_series_factory,
    redact_factory,
    synthetic_substitution_factory,
    tagging_factory,
)
from risk_assessment.masking.play import Play, PlayState


def _roundtrip(value):
    return pickle.loads(pickle.dumps(value))  # noqa: S301 - locally constructed test payload


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        (redact_factory(), "XXX"),
        (redact_factory(symbol="*", size=5), "*****"),
        (format_preserving_redact, "XXXX XXX"),
        (tagging_factory(), "PERSON-1"),
        (random_from_series_factory(pd.Series(["Alice"])), "Alice"),
        (synthetic_substitution_factory(seed=42), None),
    ],
)
def test_builtin_actions_are_picklable(action, expected) -> None:
    clone = _roundtrip(action)

    result = clone("Person", "John Doe")

    if expected is None:
        assert result == action("Person", "John Doe")
    else:
        assert result == expected


def test_tagging_state_survives_pickle_roundtrip() -> None:
    action = tagging_factory()
    assert action("Person", "John") == "PERSON-1"

    clone = _roundtrip(action)

    assert clone("Person", "John") == "PERSON-1"
    assert clone("Person", "Jane") == "PERSON-2"


def test_synthetic_mapping_survives_pickle_roundtrip() -> None:
    action = synthetic_substitution_factory(seed=42)
    first = action("Person", "John Doe")

    clone = _roundtrip(action)

    assert clone("Person", "John Doe") == first
    assert clone("Person", "Jane Doe")


@pytest.mark.parametrize(
    ("spec", "text", "state"),
    [
        (
            {
                "root": {
                    "scene": "text",
                    "cues": [
                        {
                            "select": {"type": "regex", "pattern": "secret", "entity_type": "X"},
                            "next": {"scene": "mask", "disguise": "redact"},
                        }
                    ],
                }
            },
            "secret",
            None,
        ),
        (
            {
                "root": {
                    "scene": "text",
                    "cues": [
                        {
                            "select": {"type": "regex", "pattern": "secret", "entity_type": "X"},
                            "next": {"scene": "mask", "disguise": "tag"},
                        }
                    ],
                }
            },
            "secret",
            None,
        ),
        (
            {"root": {"scene": "mask", "role": {"type": "integer", "min": 0, "max": 9}, "disguise": "token"}},
            "123",
            PlayState(key=b"k" * 32),
        ),
        (
            {"root": {"scene": "mask", "role": {"type": "integer", "min": 0, "max": 9}, "disguise": "encipher"}},
            "123",
            PlayState(key=b"k" * 32),
        ),
    ],
)
def test_play_policies_are_picklable(spec, text, state) -> None:
    play = Play.from_dict(spec)
    clone = _roundtrip(play)

    assert clone.run(text, state=state) == play.run(text, state=state)


@pytest.mark.parametrize(
    ("identifier", "text", "expected"),
    [
        (Email(), "person@example.com", True),
        (IBAN(), "GB82WEST12345698765432", True),
        (SSN(), "123-45-6789", True),
        (Phone(), "(123)-456-7890", True),
    ],
)
def test_identifiers_are_picklable(identifier, text, expected) -> None:
    clone = _roundtrip(identifier)

    assert clone.is_of_this_type(text) is expected


def test_drl_extractor_is_picklable() -> None:
    extractor = DRLEntityExtractor(identifiers=[Email(), IBAN()])

    clone = _roundtrip(extractor)

    assert clone.extract("person@example.com") == extractor.extract("person@example.com")


def test_partition_job_runs_in_a_fresh_process() -> None:
    play = Play.from_dict(
        {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "secret", "entity_type": "Secret"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    }
                ],
            }
        }
    )
    job = PartitionJob(
        PlayPartitionOperation(play),
        Partition(index=0, items=("secret one", "secret two"), start=0),
    )
    ensure_picklable(job, name="partition job")
    payload = pickle.dumps(job)
    script = (
        "import pickle, sys\n"
        "job = pickle.loads(sys.stdin.buffer.read())\n"
        "result = job.run()\n"
        "sys.stdout.buffer.write(pickle.dumps(result))\n"
    )

    completed = subprocess.run(  # noqa: S603 - fixed local interpreter and script
        [sys.executable, "-c", script],
        input=payload,
        capture_output=True,
        check=True,
    )
    result = pickle.loads(completed.stdout)  # noqa: S301 - locally constructed test payload

    assert result.ok
    assert result.items == ("XXX one", "XXX two")
    assert result.audit.total_decisions == 2


def test_ensure_picklable_rejects_local_closures() -> None:
    with pytest.raises(TypeError, match="lambda"):
        ensure_picklable(lambda value: value, name="lambda")
