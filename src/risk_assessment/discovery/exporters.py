"""Catalog tag exporters for discovery reports.

DataHub exports one entry per PII column with tag URNs suitable for the
``globalTags`` aspect. Amundsen exports one entry per PII column with tags
suitable for its column-tag API. Neither format contains sampled values.
"""

from __future__ import annotations

from typing import Any

from risk_assessment.discovery.models import DiscoveryReport


def to_datahub_tags(
    report: DiscoveryReport,
    *,
    platform: str | None = None,
    environment: str = "PROD",
) -> list[dict[str, Any]]:
    """Return DataHub field-tag entries for every PII column."""
    platform_name = platform or report.platform
    entries: list[dict[str, Any]] = []
    for finding in report.findings:
        dataset = f"urn:li:dataset:(urn:li:dataPlatform:{platform_name},{finding.schema}.{finding.table},{environment})"
        entries.append(
            {
                "dataset": dataset,
                "fieldPath": finding.column,
                "tags": [f"urn:li:tag:PII.{pii_type}" for pii_type in finding.pii_types],
            }
        )
    return entries


def to_amundsen_tags(report: DiscoveryReport) -> list[dict[str, Any]]:
    """Return Amundsen column-tag entries for every PII column."""
    return [
        {
            "schema": finding.schema,
            "table": finding.table,
            "column": finding.column,
            "tags": [f"PII:{pii_type}" for pii_type in finding.pii_types],
        }
        for finding in report.findings
    ]
