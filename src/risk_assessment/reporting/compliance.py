"""Top-level compliance report: containers, JSON export, diff-friendly output."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from risk_assessment.reporting.audit import MaskingAuditTrail
from risk_assessment.reporting.risk import RiskReport
from risk_assessment.reporting.scan import SCHEMA_VERSION, ScanReport


class ComplianceReport:
    """Composable compliance report with JSON export.

    Holds the three report types (scan, masking audit trail, risk
    assessment) under one container so a single JSON file documents the
    full de-identification workflow: what was found, what was done about
    it, and what risk remains.

    The JSON output is deterministic (sorted keys, no timestamps inside
    the sub-reports) so two runs over the same data produce identical
    files, enabling regression tracking of detection coverage and risk
    scores.  Only the top-level ``created_at`` timestamp varies.

    Attributes:
        scan: Detection results (what was found).
        masking_audit: Masking decisions (what was done).
        risk: Risk assessment (what remains).
    """

    def __init__(self) -> None:
        self.scan: ScanReport | None = None
        self.masking_audit: MaskingAuditTrail | None = None
        self.risk: RiskReport | None = None

    def add_scan(self, scan: ScanReport) -> None:
        """Attach a scan report."""
        self.scan = scan

    def add_masking_audit(self, audit: MaskingAuditTrail) -> None:
        """Attach a masking audit trail."""
        self.masking_audit = audit

    def add_risk(self, risk: RiskReport) -> None:
        """Attach a risk report."""
        self.risk = risk

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "created_at": datetime.now(UTC).isoformat(),
            "scan": self.scan.to_dict() if self.scan else None,
            "masking_audit": self.masking_audit.to_dict() if self.masking_audit else None,
            "risk": self.risk.to_dict() if self.risk else None,
        }

    def to_json(self, path: str | Path, **kwargs: Any) -> None:
        """Write the report to a JSON file.

        Args:
            path: Output file path.
            **kwargs: Additional arguments passed to ``json.dump``
                (e.g. ``indent=2``).
        """
        Path(path).write_text(
            json.dumps(self.to_dict(), sort_keys=True, default=str, **kwargs),
            encoding="utf-8",
        )

    def to_json_string(self, **kwargs: Any) -> str:
        """Return the report as a JSON string.

        Args:
            **kwargs: Additional arguments passed to ``json.dumps``.

        Returns:
            The JSON string.
        """
        return json.dumps(self.to_dict(), sort_keys=True, default=str, **kwargs)
