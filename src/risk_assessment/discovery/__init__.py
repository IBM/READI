"""Database and warehouse PII discovery.

Install the ``discovery`` extra to enable SQLAlchemy-backed scanning::

    pip install 'readi-privacy[discovery]'

The scanner reads metadata and bounded samples, classifies columns, and
exports column-level reports plus DataHub/Amundsen tags. Raw sampled values
are never included in reports or persisted state.
"""

from __future__ import annotations

from risk_assessment.discovery.config import ScanConfig
from risk_assessment.discovery.detectors import detect_column, detect_metadata, detect_value
from risk_assessment.discovery.exporters import to_amundsen_tags, to_datahub_tags
from risk_assessment.discovery.models import ColumnFinding, DiscoveryReport, TableReport
from risk_assessment.discovery.scanner import DatabaseScanner
from risk_assessment.discovery.state import ScanState

__all__ = [
    "ColumnFinding",
    "DatabaseScanner",
    "DiscoveryReport",
    "ScanConfig",
    "ScanState",
    "TableReport",
    "detect_column",
    "detect_metadata",
    "detect_value",
    "to_amundsen_tags",
    "to_datahub_tags",
]
