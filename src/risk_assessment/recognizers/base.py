"""Public recognizer interface, configuration and findings."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


class RecognizerError(Exception):
    """Base error for recognizer failures."""


class RecognizerConfigurationError(RecognizerError):
    """Raised when a recognizer is misconfigured or cannot be loaded."""


@dataclass(frozen=True, slots=True)
class ContextRule:
    """A supporting-context rule for a recognizer.

    Attributes:
        pattern: Regex that must match near the finding.
        window: Number of characters on each side of the finding to search.
        boost: Confidence added when the pattern matches.
        required: If True, findings without this context are discarded.
    """

    pattern: str
    window: int = 50
    boost: float = 0.1
    required: bool = False

    def __post_init__(self) -> None:
        if self.window < 0:
            raise ValueError("window must be non-negative")
        if self.boost < 0:
            raise ValueError("boost must be non-negative")
        try:
            re.compile(self.pattern)
        except re.error as err:
            raise ValueError(f"invalid context pattern: {err}") from err


@dataclass(frozen=True, slots=True)
class RecognizerConfig:
    """Configuration shared by all recognizers.

    Attributes:
        name: Unique recognizer name.
        entity_type: Default entity type for findings.
        confidence: Base confidence (0.0-1.0).
        context_rules: Supporting-context rules.
        allow_list: If non-empty, only these exact values are kept.
        deny_list: Exact values to discard.
        calibration: Multiplier applied to confidence after context boosts.
    """

    name: str
    entity_type: str
    confidence: float = 0.8
    context_rules: tuple[ContextRule, ...] = ()
    allow_list: frozenset[str] = frozenset()
    deny_list: frozenset[str] = frozenset()
    calibration: float = 1.0

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("name must not be empty")
        if not self.entity_type:
            raise ValueError("entity_type must not be empty")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        if self.calibration < 0:
            raise ValueError("calibration must be non-negative")


@dataclass(frozen=True, slots=True)
class RecognizerFinding:
    """A single recognizer decision with its explanation metadata."""

    entity_type: str
    start: int
    end: int
    text: str
    confidence: float
    recognizer: str
    rule: str
    context: str | None = None

    def explain(self) -> str:
        """Return a human-readable explanation of the decision."""
        message = (
            f"{self.entity_type} detected by {self.recognizer} (rule: {self.rule}, confidence: {self.confidence:.2f})"
        )
        if self.context:
            message += f"; context: {self.context!r}"
        return message

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "entity_type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "text": self.text,
            "confidence": self.confidence,
            "recognizer": self.recognizer,
            "rule": self.rule,
            "context": self.context,
        }


class Recognizer(ABC):
    """Base class for recognizers.

    Subclasses implement :meth:`recognize`, returning raw findings.  The
    :meth:`run` template method then applies allow/deny lists, context rules
    and confidence calibration, and attaches the recognizer name.
    """

    def __init__(self, config: RecognizerConfig) -> None:
        self.config = config
        self._context_patterns = [(rule, re.compile(rule.pattern)) for rule in config.context_rules]

    @property
    def name(self) -> str:
        """Recognizer name."""
        return self.config.name

    @property
    def entity_type(self) -> str:
        """Default entity type."""
        return self.config.entity_type

    @abstractmethod
    def recognize(self, text: str) -> list[RecognizerFinding]:
        """Return raw findings before context, list and calibration rules."""

    def run(self, text: str) -> list[RecognizerFinding]:
        """Run the recognizer and apply its configuration to the findings."""
        findings: list[RecognizerFinding] = []
        for finding in self.recognize(text):
            value = text[finding.start : finding.end]
            if self.config.allow_list and value not in self.config.allow_list:
                continue
            if value in self.config.deny_list:
                continue

            confidence = finding.confidence
            context_parts = [finding.context] if finding.context else []
            required_met = True
            for rule, pattern in self._context_patterns:
                match = self._find_context(pattern, text, finding.start, finding.end, rule.window)
                if match is None:
                    if rule.required:
                        required_met = False
                        break
                    continue
                confidence += rule.boost
                context_parts.append(match)
            if not required_met:
                continue

            confidence = min(1.0, max(0.0, confidence * self.config.calibration))
            findings.append(
                RecognizerFinding(
                    entity_type=finding.entity_type or self.config.entity_type,
                    start=finding.start,
                    end=finding.end,
                    text=value,
                    confidence=confidence,
                    recognizer=self.config.name,
                    rule=finding.rule,
                    context=" | ".join(context_parts) if context_parts else None,
                )
            )
        return findings

    @staticmethod
    def _find_context(
        pattern: re.Pattern[str],
        text: str,
        start: int,
        end: int,
        window: int,
    ) -> str | None:
        """Search for ``pattern`` in the context surrounding a finding."""
        left = max(0, start - window)
        right = min(len(text), end + window)
        for segment in (text[left:start], text[end:right]):
            match = pattern.search(segment)
            if match:
                return match.group(0)
        return None
