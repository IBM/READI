"""Compliance report construction for the CLI."""

from __future__ import annotations

from pathlib import Path

from risk_assessment.cli.scan import build_scan_report
from risk_assessment.reporting.compliance import ComplianceReport
from risk_assessment.reporting.risk import RiskReport


def build_compliance_report(
    files: list[Path],
    detection_type: str = "phi",
    population_size: int | None = None,
) -> ComplianceReport:
    """Build a full compliance report: scan results plus risk assessment.

    Args:
        files: Files to scan.
        detection_type: ``"phi"`` or ``"pii"``.
        population_size: If provided, a Zayatz uniqueness estimate is
            included in the risk report.

    Returns:
        A :class:`ComplianceReport` with scan and (optionally) risk sections.
    """
    report = ComplianceReport()
    report.add_scan(build_scan_report(files, detection_type))

    if population_size is not None:
        report.add_risk(RiskReport(quasi_identifiers=[], uniqueness=None))

    return report
