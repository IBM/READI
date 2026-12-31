"""Tests for database and warehouse PII discovery."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("sqlalchemy", reason="discovery extra not installed")

from sqlalchemy import create_engine, text

from risk_assessment.discovery import (
    ColumnFinding,
    DatabaseScanner,
    DiscoveryReport,
    ScanConfig,
    detect_column,
    detect_metadata,
    detect_value,
    to_amundsen_tags,
    to_datahub_tags,
)


@pytest.fixture()
def database(tmp_path: Path) -> str:
    path = tmp_path / "discovery.db"
    engine = create_engine(f"sqlite:///{path}")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE customers (id INTEGER, name TEXT, email TEXT, phone TEXT, notes TEXT)"))
        connection.execute(
            text(
                "INSERT INTO customers VALUES "
                "(1, 'Alice Smith', 'alice@example.com', '+1 415 555 0100', 'likes tea'),"
                "(2, 'Bob Jones', 'bob@example.org', '+1 415 555 0101', 'prefers coffee')"
            )
        )
        connection.execute(text("CREATE TABLE orders (id INTEGER, customer_email TEXT, amount REAL)"))
        connection.execute(text("INSERT INTO orders VALUES (1, 'alice@example.com', 42.5)"))
    engine.dispose()
    return f"sqlite:///{path}"


def _findings(report: DiscoveryReport) -> dict[str, ColumnFinding]:
    return {finding.column: finding for table in report.tables for finding in table.findings}


def test_metadata_and_sample_detection(database: str) -> None:
    report = DatabaseScanner(database, ScanConfig(sample_size=10)).scan()
    findings = _findings(report)

    assert report.platform == "sqlite"
    assert report.errors == []
    assert {"name", "email", "phone"} <= set(findings)
    assert findings["email"].pii_types == ("Email",)
    assert findings["email"].methods == ("metadata", "sample")
    assert findings["name"].pii_types == ("Person",)
    assert findings["phone"].pii_types == ("Phone",)
    assert "id" not in findings
    assert "notes" not in findings
    assert report.scanned_columns == 8
    assert report.skipped_columns == 0

    serialized = report.to_json()
    assert "alice@example.com" not in serialized
    assert "Alice Smith" not in serialized


def test_table_filters(database: str) -> None:
    included = DatabaseScanner(database, ScanConfig(include_tables=("customers",))).scan()
    assert [table.table for table in included.tables] == ["customers"]

    excluded = DatabaseScanner(database, ScanConfig(exclude_tables=("orders",))).scan()
    assert [table.table for table in excluded.tables] == ["customers"]

    qualified = DatabaseScanner(database, ScanConfig(include_tables=("main.orders",))).scan()
    assert [table.table for table in qualified.tables] == ["orders"]


def test_incremental_state(database: str, tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    first = DatabaseScanner(database, ScanConfig(sample_size=10, state_path=state_path)).scan()
    assert first.skipped_columns == 0
    assert state_path.is_file()
    assert "alice@example.com" not in state_path.read_text(encoding="utf-8")

    second = DatabaseScanner(database, ScanConfig(sample_size=10, state_path=state_path)).scan()
    assert second.skipped_columns == 8
    assert second.scanned_columns == 0
    assert "email" in _findings(second)

    engine = create_engine(database)
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE customers ADD COLUMN ssn TEXT"))
    engine.dispose()

    third = DatabaseScanner(database, ScanConfig(sample_size=10, state_path=state_path)).scan()
    assert third.skipped_columns == 8
    assert third.scanned_columns == 1
    assert _findings(third)["ssn"].pii_types == ("NationalIdentity",)


def test_metadata_only(database: str) -> None:
    report = DatabaseScanner(database, ScanConfig(metadata_only=True)).scan()
    findings = _findings(report)

    assert report.sample_size == 0
    assert findings["email"].methods == ("metadata",)
    assert findings["email"].sampled_values == 0


def test_exports(database: str) -> None:
    report = DatabaseScanner(database, ScanConfig(sample_size=10)).scan()

    datahub = to_datahub_tags(report)
    email_entry = next(entry for entry in datahub if entry["fieldPath"] == "email")
    assert email_entry["dataset"] == ("urn:li:dataset:(urn:li:dataPlatform:sqlite,main.customers,PROD)")
    assert "urn:li:tag:PII.Email" in email_entry["tags"]

    amundsen = to_amundsen_tags(report)
    assert {
        "schema": "main",
        "table": "customers",
        "column": "email",
        "tags": ["PII:Email"],
    } in amundsen


def test_value_detectors() -> None:
    assert detect_metadata("email_address") == ("Email",)
    assert detect_metadata("customer_name") == ("Person",)
    assert detect_metadata("phone_number") == ("Phone",)
    assert detect_metadata("order_total") == ()

    assert detect_value("alice@example.com") == ("Email",)
    assert detect_value("4111 1111 1111 1111") == ("Financial",)
    assert detect_value("8.8.8.8") == ("IPAddress",)
    assert detect_value("192.168.1.1") == ("IPAddress",)
    assert detect_value("not pii") == ()

    confidences, matched = detect_column(["a@example.com", "b@example.org", "plain"], 0.5)
    assert matched == 2
    assert confidences == {"Email": pytest.approx(2 / 3)}


def test_cli(database: str, tmp_path: Path) -> None:
    from risk_assessment.cli.main import main

    output = tmp_path / "report.json"
    assert main(["discover", "--url", database, "--sample-size", "10", "-o", str(output)]) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["platform"] == "sqlite"
    assert {finding["column"] for table in payload["tables"] for finding in table["findings"]} >= {
        "email",
        "name",
    }
