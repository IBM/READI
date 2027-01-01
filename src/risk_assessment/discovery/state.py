"""Incremental scan state.

Scheduled scans persist per-column signatures and findings so unchanged
columns are not re-sampled. A signature combines the column name and SQL type;
adding, dropping, or retyping a column invalidates only that column.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

STATE_VERSION = 1


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def column_signature(column: str, data_type: str) -> str:
    """Return the change-detection signature for a column."""
    return f"{column}:{data_type}"


@dataclass
class ColumnState:
    """Persisted state for one column."""

    signature: str
    finding: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {"signature": self.signature, "finding": self.finding}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ColumnState:
        """Rebuild from :meth:`to_dict` output."""
        finding = data.get("finding")
        return cls(
            signature=str(data.get("signature", "")),
            finding=finding if isinstance(finding, dict) else None,
        )


@dataclass
class TableState:
    """Persisted state for one table."""

    scanned_at: str = ""
    columns: dict[str, ColumnState] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "scanned_at": self.scanned_at,
            "columns": {name: column.to_dict() for name, column in self.columns.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TableState:
        """Rebuild from :meth:`to_dict` output."""
        columns = {
            str(name): ColumnState.from_dict(value)
            for name, value in dict(data.get("columns", {})).items()
            if isinstance(value, dict)
        }
        return cls(scanned_at=str(data.get("scanned_at", "")), columns=columns)


@dataclass
class ScanState:
    """Persisted state for a whole database."""

    tables: dict[str, TableState] = field(default_factory=dict)
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "version": STATE_VERSION,
            "updated_at": self.updated_at or utc_now(),
            "tables": {name: table.to_dict() for name, table in self.tables.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanState:
        """Rebuild from :meth:`to_dict` output."""
        tables = {
            str(name): TableState.from_dict(value)
            for name, value in dict(data.get("tables", {})).items()
            if isinstance(value, dict)
        }
        return cls(tables=tables, updated_at=str(data.get("updated_at", "")))

    @classmethod
    def load(cls, path: str | Path | None) -> ScanState:
        """Load state from ``path``; return an empty state when absent."""
        if path is None:
            return cls()
        state_path = Path(path)
        if not state_path.is_file():
            return cls()
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            raise ValueError(f"Unable to read scan state {state_path}: {err}") from err
        if not isinstance(data, dict):
            raise ValueError(f"Invalid scan state in {state_path}: expected a JSON object")
        return cls.from_dict(data)

    def save(self, path: str | Path | None) -> None:
        """Persist state to ``path`` atomically, if configured."""
        if path is None:
            return
        state_path = Path(path)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        self.updated_at = utc_now()
        temporary = state_path.with_name(state_path.name + ".tmp")
        temporary.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        temporary.replace(state_path)
