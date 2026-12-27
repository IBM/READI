"""Regex, entropy and validation-based secret detection."""

from __future__ import annotations

from collections.abc import Sequence

from risk_assessment.secrets.base import (
    SecretDetector,
    SecretFinding,
    is_placeholder,
    shannon_entropy,
)


def _dedupe(findings: list[SecretFinding]) -> list[SecretFinding]:
    """Sort findings and drop overlapping lower-priority spans."""
    findings.sort(key=lambda finding: (finding.start, -finding.confidence, -(finding.end - finding.start)))
    selected: list[SecretFinding] = []
    last_end = -1
    for finding in findings:
        if finding.start >= last_end:
            selected.append(finding)
            last_end = finding.end
    return selected


class SecretScanner:
    """Scan text for secrets using a configurable detector pack.

    Args:
        detectors: Detectors to apply.  Defaults to
            :func:`risk_assessment.secrets.patterns.builtin_detectors`.
    """

    def __init__(self, detectors: Sequence[SecretDetector] | None = None) -> None:
        if detectors is None:
            from risk_assessment.secrets.patterns import builtin_detectors

            detectors = builtin_detectors()
        self.detectors = tuple(detectors)

    def scan(self, text: str) -> list[SecretFinding]:
        """Return non-overlapping secret findings in ``text``.

        Findings are sorted by start offset.  When detectors overlap, the
        earliest start wins, then highest confidence and longest span.
        """
        findings: list[SecretFinding] = []
        for detector in self.detectors:
            for match in detector.pattern.finditer(text):
                try:
                    value = match.group(detector.group)
                except IndexError:
                    continue
                if not value:
                    continue
                if is_placeholder(value):
                    continue
                if detector.min_entropy is not None and shannon_entropy(value) < detector.min_entropy:
                    continue
                if detector.validator is not None and not detector.validator(value):
                    continue
                start, end = match.span(detector.group)
                findings.append(
                    SecretFinding(
                        secret_type=detector.entity_type,
                        text=value,
                        start=start,
                        end=end,
                        confidence=detector.confidence,
                        detector=detector.name,
                    )
                )
        return _dedupe(findings)
