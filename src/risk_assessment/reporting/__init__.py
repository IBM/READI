"""Machine-readable compliance and risk reports.

This module produces structured, diffable reports that document what
sensitive information was found, what masking was applied, and what
residual privacy risk remains — the evidence base for DPIA support,
GDPR Art. 30 records, and internal data-governance reviews.

Three report types are available, composable under :class:`ComplianceReport`:

- :class:`ScanReport` — what the analyzer detected, per document, with
  per-type counts and individual entity details.
- :class:`MaskingAuditTrail` — every masking decision taken during
  :func:`~risk_assessment.masking.cleanse_dataframe_field`, recording
  the original text, the replacement, and the entity type.
- :class:`RiskReport` — quasi-identifier discoveries, re-identification
  risk estimates over a DataFrame, and model-level membership-inference
  assessments.

All reports are JSON-serialisable and carry a schema version plus a
creation timestamp so consumers can handle format evolution and provenance.

Typical usage::

    from risk_assessment.reporting import ComplianceReport, ScanReport

    report = ComplianceReport()
    report.add_scan(ScanReport.from_entities("doc-1", entities))
    report.to_json("report.json")
"""

from risk_assessment.reporting.audit import AuditEntry, MaskingAuditTrail
from risk_assessment.reporting.compliance import ComplianceReport
from risk_assessment.reporting.risk import RiskReport
from risk_assessment.reporting.scan import EntityFinding, ScanReport
from risk_assessment.vulnerability.membership_inference import MembershipInferenceReport

__all__ = [
    "AuditEntry",
    "ComplianceReport",
    "EntityFinding",
    "MaskingAuditTrail",
    "MembershipInferenceReport",
    "RiskReport",
    "ScanReport",
]
