"""Shared types and helpers for the secrets detector pack.

This module holds the detector/finding dataclasses and the entropy and
placeholder helpers.  It has no dependencies on the rest of the package, so
both :mod:`risk_assessment.secrets.detectors` (the scanner) and
:mod:`risk_assessment.secrets.patterns` (the built-in rules) can import it
without creating an import cycle.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass

Validator = Callable[[str], bool]

_PLACEHOLDER_VALUES = frozenset(
    {
        "example",
        "examples",
        "changeme",
        "change_me",
        "dummy",
        "fixme",
        "none",
        "null",
        "password",
        "placeholder",
        "redacted",
        "sample",
        "secret",
        "test",
        "testing",
        "todo",
        "token",
        "xxx",
        "xxxx",
    }
)
_PLACEHOLDER_PREFIXES = (
    "your_",
    "your-",
    "insert_",
    "insert-",
    "replace_",
    "replace-",
    "<",
    "{{",
)


@dataclass(frozen=True, slots=True)
class SecretDetector:
    """A single secret detection rule.

    Attributes:
        name: Stable detector identifier.
        pattern: Compiled regular expression.
        entity_type: Type label assigned to findings (e.g. ``"GitHubToken"``).
        group: Capture group holding the secret value.
        confidence: Confidence assigned to findings (0.0-1.0).
        min_entropy: Optional Shannon-entropy floor in bits per character.
        validator: Optional callable rejecting false positives.
        description: Human-readable description.
    """

    name: str
    pattern: re.Pattern[str]
    entity_type: str
    group: int = 0
    confidence: float = 0.9
    min_entropy: float | None = None
    validator: Validator | None = None
    description: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        if self.group < 0:
            raise ValueError("group must be non-negative")


@dataclass(frozen=True, slots=True)
class SecretFinding:
    """A detected secret span."""

    secret_type: str
    text: str
    start: int
    end: int
    confidence: float
    detector: str

    def to_dict(self) -> dict[str, object]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "secret_type": self.secret_type,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "confidence": self.confidence,
            "detector": self.detector,
        }


def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of ``text`` in bits per character."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_placeholder(value: str) -> bool:
    """Return True for obvious placeholder values (``changeme``, ``your_key``…)."""
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    return any(lowered.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES)
