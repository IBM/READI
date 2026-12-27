"""Secrets and credential detection for source and configuration data.

The detector pack finds cloud keys, API tokens, private keys, connection
strings, dotenv assignments and generic secret-like assignments in text.
Detection combines regexes, Shannon-entropy floors and optional validation
hooks, with placeholder filtering to control false positives.

Typical usage::

    from risk_assessment.secrets import SecretScanner, mask_secrets

    findings = SecretScanner().scan(text)
    safe_text = mask_secrets(text)

Findings can also be exposed as READI entities
(:class:`SecretsEntityExtractor`) or selected by a Play policy with the
``secrets`` cue.
"""

from __future__ import annotations

from collections.abc import Callable

from risk_assessment.secrets.base import (
    SecretDetector,
    SecretFinding,
    is_placeholder,
    shannon_entropy,
)
from risk_assessment.secrets.detectors import SecretScanner
from risk_assessment.secrets.extractor import SecretsEntityExtractor
from risk_assessment.secrets.patterns import builtin_detectors

__all__ = [
    "SecretDetector",
    "SecretFinding",
    "SecretScanner",
    "SecretsEntityExtractor",
    "builtin_detectors",
    "is_placeholder",
    "mask_secrets",
    "scan_secrets",
    "shannon_entropy",
]


def scan_secrets(text: str, *, scanner: SecretScanner | None = None) -> list[SecretFinding]:
    """Scan ``text`` for secrets using ``scanner`` or the default pack."""
    return (scanner or SecretScanner()).scan(text)


def mask_secrets(
    text: str,
    action: Callable[[str, str], str] | None = None,
    *,
    scanner: SecretScanner | None = None,
) -> str:
    """Replace detected secrets in ``text``.

    Args:
        text: Text to scan.
        action: ``(entity_type, secret_text) -> replacement`` masking action.
            Defaults to :func:`risk_assessment.masking.actions.redact_factory`.
        scanner: Optional preconfigured :class:`SecretScanner`.

    Returns:
        The text with every detected secret replaced.
    """
    findings = (scanner or SecretScanner()).scan(text)
    if action is None:
        from risk_assessment.masking.actions import redact_factory

        action = redact_factory()

    masked = text
    for finding in sorted(findings, key=lambda item: item.start, reverse=True):
        replacement = action(finding.secret_type, finding.text)
        masked = masked[: finding.start] + replacement + masked[finding.end :]
    return masked
