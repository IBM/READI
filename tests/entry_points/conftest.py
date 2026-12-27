"""Shared fixtures for entry-point adapter tests."""

from __future__ import annotations

import re

import pytest

from risk_assessment.classification.unstructured import Entity

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


class StubAnalyzer:
    """Minimal analyzer double exposing the READIAnalyzer.detect contract."""

    def detect(self, text: str) -> list[Entity]:
        return [
            Entity(
                start=match.start(),
                end=match.end(),
                entity_type="Email",
                source=frozenset({"stub"}),
                confidence=0.99,
            )
            for match in EMAIL_RE.finditer(text)
        ]


@pytest.fixture()
def stub_analyzer() -> StubAnalyzer:
    return StubAnalyzer()
