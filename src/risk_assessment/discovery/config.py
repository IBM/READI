"""Configuration for database PII discovery scans."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ScanConfig:
    """Controls what a discovery scan inspects and how it samples data.

    Schema and table filters use :mod:`fnmatch` patterns matched against both
    the bare name and the ``schema.table`` qualified name.
    """

    sample_size: int = 100
    sample_threshold: float = 0.1
    metadata_confidence: float = 0.6
    include_schemas: tuple[str, ...] = ()
    exclude_schemas: tuple[str, ...] = ()
    include_tables: tuple[str, ...] = ()
    exclude_tables: tuple[str, ...] = ()
    include_views: bool = True
    metadata_only: bool = False
    rescan: bool = False
    state_path: Path | None = None
