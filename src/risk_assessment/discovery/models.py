"""Report models produced by database PII discovery."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ColumnFinding:
    """PII evidence for one database column.

    Raw sampled values are deliberately never included: reports carry counts
    and classifications only, so they are safe to ship to a catalog.
    """

    schema: str
    table: str
    column: str
    data_type: str
    pii_types: tuple[str, ...]
    methods: tuple[str, ...]
    confidence: float
    sampled_values: int = 0
    matched_values: int = 0

    @property
    def qualified_name(self) -> str:
        """Return ``schema.table.column``."""
        return f"{self.schema}.{self.table}.{self.column}"

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "schema": self.schema,
            "table": self.table,
            "column": self.column,
            "data_type": self.data_type,
            "pii_types": list(self.pii_types),
            "methods": list(self.methods),
            "confidence": round(self.confidence, 4),
            "sampled_values": self.sampled_values,
            "matched_values": self.matched_values,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ColumnFinding:
        """Rebuild a finding from :meth:`to_dict` output."""
        return cls(
            schema=str(data["schema"]),
            table=str(data["table"]),
            column=str(data["column"]),
            data_type=str(data.get("data_type", "")),
            pii_types=tuple(data.get("pii_types", ())),
            methods=tuple(data.get("methods", ())),
            confidence=float(data.get("confidence", 0.0)),
            sampled_values=int(data.get("sampled_values", 0)),
            matched_values=int(data.get("matched_values", 0)),
        )


@dataclass(frozen=True)
class TableReport:
    """Findings for one table or view."""

    schema: str
    table: str
    column_count: int = 0
    scanned_columns: int = 0
    skipped_columns: int = 0
    findings: tuple[ColumnFinding, ...] = ()
    error: str | None = None

    @property
    def qualified_name(self) -> str:
        """Return ``schema.table``."""
        return f"{self.schema}.{self.table}"

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "schema": self.schema,
            "table": self.table,
            "column_count": self.column_count,
            "scanned_columns": self.scanned_columns,
            "skipped_columns": self.skipped_columns,
            "findings": [finding.to_dict() for finding in self.findings],
            "error": self.error,
        }


@dataclass
class DiscoveryReport:
    """Complete result of a database discovery scan."""

    platform: str
    database: str
    started_at: str
    finished_at: str
    sample_size: int
    tables: list[TableReport] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def findings(self) -> list[ColumnFinding]:
        """Return every column finding across all scanned tables."""
        return [finding for table in self.tables for finding in table.findings]

    @property
    def scanned_columns(self) -> int:
        """Number of columns inspected in this run."""
        return sum(table.scanned_columns for table in self.tables)

    @property
    def skipped_columns(self) -> int:
        """Number of unchanged columns reused from incremental state."""
        return sum(table.skipped_columns for table in self.tables)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "platform": self.platform,
            "database": self.database,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "sample_size": self.sample_size,
            "scanned_columns": self.scanned_columns,
            "skipped_columns": self.skipped_columns,
            "tables": [table.to_dict() for table in self.tables],
            "errors": list(self.errors),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the report to JSON."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)
