"""Small dependency-free value types shared across the Play engine."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Span:
    """A half-open character span."""

    start: int
    end: int
