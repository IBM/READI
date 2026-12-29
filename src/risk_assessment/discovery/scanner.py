"""Read-only database and warehouse PII discovery.

The scanner uses SQLAlchemy metadata for table/column discovery and a bounded
``SELECT`` per table for sampled-value classification. It never writes to the
scanned database and never persists raw values.
"""

from __future__ import annotations

from contextlib import suppress
from fnmatch import fnmatch
from typing import TYPE_CHECKING, Any

from risk_assessment.discovery.config import ScanConfig
from risk_assessment.discovery.detectors import detect_column, detect_metadata
from risk_assessment.discovery.models import ColumnFinding, DiscoveryReport, TableReport
from risk_assessment.discovery.state import ColumnState, ScanState, TableState, column_signature, utc_now

if TYPE_CHECKING:
    from sqlalchemy.engine import Connection, Engine
    from sqlalchemy.sql.schema import MetaData

_SYSTEM_SCHEMAS = frozenset(
    {
        "information_schema",
        "mysql",
        "performance_schema",
        "sys",
        "sqlite_temp_master",
    }
)


def _require_sqlalchemy() -> Any:
    try:
        import sqlalchemy
    except ImportError:
        raise ImportError(
            "Database discovery requires SQLAlchemy; install it with 'pip install readi-privacy[discovery]'"
        ) from None
    return sqlalchemy


def _matches(patterns: tuple[str, ...], name: str, qualified: str) -> bool:
    return any(fnmatch(name, pattern) or fnmatch(qualified, pattern) for pattern in patterns)


class DatabaseScanner:
    """Discover PII columns in a SQL database.

    Args:
        url: SQLAlchemy database URL, or an existing :class:`~sqlalchemy.engine.Engine`.
        config: Scan configuration; defaults to :class:`ScanConfig`.
    """

    def __init__(self, url: str | Engine, config: ScanConfig | None = None) -> None:
        _require_sqlalchemy()
        self.url: str | None = url if isinstance(url, str) else None
        self.config = config or ScanConfig()
        self._engine: Engine | None = None if isinstance(url, str) else url

    @property
    def engine(self) -> Engine:
        """Return the lazily-created SQLAlchemy engine."""
        if self._engine is None:
            from sqlalchemy import create_engine

            if self.url is None:  # pragma: no cover - guarded by __init__
                raise ValueError("A database URL or engine is required")
            self._engine = create_engine(self.url)
        return self._engine

    def scan(self) -> DiscoveryReport:
        """Scan the configured database and return a discovery report."""
        from sqlalchemy import inspect

        engine = self.engine
        started_at = utc_now()
        state = ScanState.load(self.config.state_path)
        next_state = ScanState()
        tables: list[TableReport] = []
        errors: list[str] = []

        inspector = inspect(engine)
        with engine.connect() as connection:
            for schema in self._schemas(inspector):
                for table_name in self._tables(inspector, schema):
                    if not self._include_table(schema, table_name):
                        continue
                    key = f"{schema}.{table_name}"
                    try:
                        table_report, table_state = self._scan_table(connection, inspector, schema, table_name, state)
                    except Exception as err:
                        errors.append(f"{key}: {err}")
                        continue
                    tables.append(table_report)
                    next_state.tables[key] = table_state

        if self.config.state_path is not None:
            next_state.save(self.config.state_path)

        return DiscoveryReport(
            platform=engine.dialect.name,
            database=self._database_label(engine),
            started_at=started_at,
            finished_at=utc_now(),
            sample_size=0 if self.config.metadata_only else self.config.sample_size,
            tables=tables,
            errors=errors,
        )

    def _database_label(self, engine: Engine) -> str:
        url = engine.url
        try:
            return url.render_as_string(hide_password=True)
        except Exception:
            return str(url)

    def _schemas(self, inspector: Any) -> list[str]:
        schemas: list[str] = []
        for schema in inspector.get_schema_names():
            if schema in _SYSTEM_SCHEMAS or schema.startswith("pg_"):
                continue
            if self.config.include_schemas and not _matches(self.config.include_schemas, schema, schema):
                continue
            if self.config.exclude_schemas and _matches(self.config.exclude_schemas, schema, schema):
                continue
            schemas.append(schema)
        return schemas

    def _tables(self, inspector: Any, schema: str) -> list[str]:
        names = list(inspector.get_table_names(schema=schema))
        if self.config.include_views:
            with suppress(Exception):
                names.extend(inspector.get_view_names(schema=schema))
        return list(dict.fromkeys(names))

    def _include_table(self, schema: str, table: str) -> bool:
        qualified = f"{schema}.{table}"
        if self.config.include_tables and not _matches(self.config.include_tables, table, qualified):
            return False
        return not (self.config.exclude_tables and _matches(self.config.exclude_tables, table, qualified))

    def _scan_table(
        self,
        connection: Connection,
        inspector: Any,
        schema: str,
        table_name: str,
        state: ScanState,
    ) -> tuple[TableReport, TableState]:
        columns = list(inspector.get_columns(table_name, schema=schema))
        previous = state.tables.get(f"{schema}.{table_name}")
        table_state = TableState(scanned_at=utc_now())
        findings: list[ColumnFinding] = []
        to_scan: list[tuple[str, str, str]] = []
        skipped = 0

        for column in columns:
            name = str(column["name"])
            data_type = str(column.get("type", ""))
            signature = column_signature(name, data_type)
            previous_column = previous.columns.get(name) if previous is not None else None
            if not self.config.rescan and previous_column is not None and previous_column.signature == signature:
                skipped += 1
                table_state.columns[name] = previous_column
                if previous_column.finding is not None:
                    findings.append(ColumnFinding.from_dict(previous_column.finding))
                continue
            to_scan.append((name, data_type, signature))

        sample_error: str | None = None
        sampled: dict[str, list[str]] = {}
        if to_scan and not self.config.metadata_only and self.config.sample_size > 0:
            try:
                sampled = self._sample_columns(
                    connection,
                    schema,
                    table_name,
                    [name for name, _, _ in to_scan],
                )
            except Exception as err:
                sample_error = f"sampling failed: {err}"

        for name, data_type, signature in to_scan:
            values = sampled.get(name, [])
            metadata_types = detect_metadata(name)
            sample_confidences, matched = detect_column(values, self.config.sample_threshold) if values else ({}, 0)
            pii_types = tuple(dict.fromkeys([*metadata_types, *sample_confidences]))
            methods: list[str] = []
            if metadata_types:
                methods.append("metadata")
            if sample_confidences:
                methods.append("sample")

            finding: ColumnFinding | None = None
            if pii_types:
                metadata_confidence = self.config.metadata_confidence if metadata_types else 0.0
                sample_confidence = max(sample_confidences.values(), default=0.0)
                confidence = metadata_confidence + sample_confidence - metadata_confidence * sample_confidence
                finding = ColumnFinding(
                    schema=schema,
                    table=table_name,
                    column=name,
                    data_type=data_type,
                    pii_types=pii_types,
                    methods=tuple(methods),
                    confidence=confidence,
                    sampled_values=len(values),
                    matched_values=matched,
                )
                findings.append(finding)

            if sample_error is not None and not values:
                # Leave the column out of the state so the next scan retries it.
                continue
            table_state.columns[name] = ColumnState(
                signature=signature,
                finding=finding.to_dict() if finding is not None else None,
            )

        report = TableReport(
            schema=schema,
            table=table_name,
            column_count=len(columns),
            scanned_columns=len(to_scan),
            skipped_columns=skipped,
            findings=tuple(findings),
            error=sample_error,
        )
        return report, table_state

    def _sample_columns(
        self,
        connection: Connection,
        schema: str,
        table_name: str,
        column_names: list[str],
    ) -> dict[str, list[str]]:
        from sqlalchemy import MetaData, Table, select

        metadata: MetaData = MetaData()
        table = Table(table_name, metadata, schema=schema, autoload_with=connection)
        available = [name for name in column_names if name in table.c]
        if not available:
            return {}
        statement = select(*(table.c[name] for name in available)).limit(self.config.sample_size)
        values: dict[str, list[str]] = {name: [] for name in available}
        for row in connection.execute(statement).mappings():
            for name in available:
                value = row[name]
                if value is None or isinstance(value, bytes | bytearray | memoryview):
                    continue
                values[name].append(str(value))
        return values
