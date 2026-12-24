"""Tests for the compliance reporting module."""

import json
from pathlib import Path

import pandas as pd
import pytest

from risk_assessment.classification.unstructured import Entity
from risk_assessment.masking import cleanse_dataframe_field
from risk_assessment.masking.actions import redact_factory
from risk_assessment.reporting import (
    AuditEntry,
    ComplianceReport,
    EntityFinding,
    MaskingAuditTrail,
    MembershipInferenceReport,
    RiskReport,
    ScanReport,
)

# ---------------------------------------------------------------------------
# ScanReport
# ---------------------------------------------------------------------------


class TestScanReport:
    def test_empty_report(self):
        report = ScanReport()
        assert report.documents == []
        assert report.to_dict()["documents"] == []

    def test_add_document(self):
        report = ScanReport()
        findings = [EntityFinding(entity_type="Person", text="John", start=0, end=4)]
        scan = report.add_document("doc-1", findings)
        assert scan.document_id == "doc-1"
        assert len(report.documents) == 1

    def test_entity_counts(self):
        report = ScanReport()
        findings = [
            EntityFinding(entity_type="Person", text="A", start=0, end=1),
            EntityFinding(entity_type="Person", text="B", start=5, end=6),
            EntityFinding(entity_type="Email", text="c@d.com", start=10, end=16),
        ]
        report.add_document("doc-1", findings)
        assert report.documents[0].entity_counts == {"Person": 2, "Email": 1}

    def test_from_entities(self):
        entities = [
            Entity(0, 10, "Person", frozenset(["TEST"]), confidence=0.95),
            Entity(15, 25, "Email", frozenset(["TEST"]), confidence=0.8),
        ]
        report = ScanReport.from_entities("test-doc", entities)
        assert len(report.documents) == 1
        assert report.documents[0].entity_counts == {"Person": 1, "Email": 1}
        assert report.documents[0].entities[0].entity_type == "Person"
        assert report.documents[0].entities[0].confidence == 0.95

    def test_to_dict_is_json_serializable(self):
        report = ScanReport.from_entities("d", [Entity(0, 5, "Phone", frozenset(["X"]))])
        json.dumps(report.to_dict())


# ---------------------------------------------------------------------------
# MaskingAuditTrail
# ---------------------------------------------------------------------------


class TestMaskingAuditTrail:
    def test_empty_trail(self):
        trail = MaskingAuditTrail()
        assert trail.total_decisions == 0
        assert trail.entity_type_counts == {}

    def test_record(self):
        trail = MaskingAuditTrail()
        trail.record(0, "Person", "John Doe", "PERSON-1")
        trail.record(1, "Email", "a@b.com", "EMAIL-1")
        assert trail.total_decisions == 2
        assert trail.entity_type_counts == {"Person": 1, "Email": 1}

    def test_entity_type_counts_sorted(self):
        trail = MaskingAuditTrail()
        trail.record(0, "Email", "a", "X")
        trail.record(0, "Person", "b", "Y")
        trail.record(1, "Person", "c", "Z")
        assert trail.entity_type_counts == {"Person": 2, "Email": 1}

    def test_to_dict_is_json_serializable(self):
        trail = MaskingAuditTrail()
        trail.record(0, "Person", "John", "PERSON-1")
        json.dumps(trail.to_dict())


# ---------------------------------------------------------------------------
# RiskReport
# ---------------------------------------------------------------------------


class TestRiskReport:
    def test_empty_report(self):
        report = RiskReport()
        d = report.to_dict()
        assert d["quasi_identifiers"] == []
        assert d["uniqueness"] is None
        assert d["membership_inference"] is None

    def test_membership_inference_section(self):
        report = RiskReport()
        report.add_membership_inference(
            MembershipInferenceReport(
                attack="loss-threshold",
                member_count=10,
                non_member_count=10,
                threshold=0.5,
                accuracy=0.8,
                advantage=0.6,
                auc=0.9,
                true_positive_rate=0.9,
                false_positive_rate=0.3,
                member_loss_mean=0.1,
                non_member_loss_mean=0.7,
            )
        )

        d = report.to_dict()
        assert d["membership_inference"]["attack"] == "loss-threshold"
        assert d["membership_inference"]["advantage"] == 0.6
        json.dumps(d)

    def test_from_dataframe_with_quasi_identifiers(self):
        df = pd.DataFrame(
            {
                "age": [25, 25, 30, 30, 35],
                "zip": ["12345", "12345", "67890", "67890", "11111"],
                "diagnosis": ["A", "B", "A", "B", "C"],
            }
        )
        report = RiskReport.from_dataframe(df, k=2)
        assert isinstance(report.quasi_identifiers, list)
        assert report.uniqueness is None

    def test_from_dataframe_with_uniqueness(self):
        df = pd.DataFrame(
            {
                "age": [25, 25, 30, 30, 35, 40, 45, 50, 55, 60],
                "zip": ["11111", "11111", "22222", "22222", "33333", "33333", "44444", "44444", "55555", "66666"],
            }
        )
        report = RiskReport.from_dataframe(df, k=2, population_size=1000)
        assert report.uniqueness is not None
        assert report.uniqueness.method == "zayatz"
        assert report.uniqueness.population_size == 1000
        assert report.uniqueness.estimate >= 0.0  # Zayatz can exceed 1.0 with small samples

    def test_to_dict_is_json_serializable(self):
        df = pd.DataFrame({"a": [1, 2, 3, 4, 5], "b": ["x", "y", "x", "y", "z"]})
        report = RiskReport.from_dataframe(df, k=2, population_size=100)
        json.dumps(report.to_dict())


# ---------------------------------------------------------------------------
# ComplianceReport
# ---------------------------------------------------------------------------


class TestComplianceReport:
    def test_empty_report(self):
        report = ComplianceReport()
        d = report.to_dict()
        assert d["scan"] is None
        assert d["masking_audit"] is None
        assert d["risk"] is None
        assert "created_at" in d
        assert "schema_version" in d

    def test_full_report(self):
        report = ComplianceReport()
        report.add_scan(ScanReport.from_entities("d", [Entity(0, 5, "Person", frozenset())]))

        audit = MaskingAuditTrail()
        audit.record(0, "Person", "John", "PERSON-1")
        report.add_masking_audit(audit)

        df = pd.DataFrame({"a": [1, 2, 3, 4, 5]})
        report.add_risk(RiskReport.from_dataframe(df, k=2))

        d = report.to_dict()
        assert d["scan"] is not None
        assert d["masking_audit"] is not None
        assert d["risk"] is not None

    def test_to_json_file(self, tmp_path: Path):
        report = ComplianceReport()
        report.add_scan(ScanReport.from_entities("d", []))
        out = tmp_path / "report.json"
        report.to_json(out, indent=2)
        assert out.exists()
        loaded = json.loads(out.read_text())
        assert loaded["schema_version"] == "1.0"

    def test_to_json_string(self):
        report = ComplianceReport()
        s = report.to_json_string()
        assert isinstance(s, str)
        parsed = json.loads(s)
        assert "schema_version" in parsed

    def test_deterministic_output(self):
        """Two reports with the same content produce the same JSON (minus timestamp)."""
        r1 = ComplianceReport()
        r1.add_scan(ScanReport.from_entities("d", [Entity(0, 5, "Person", frozenset())]))
        r2 = ComplianceReport()
        r2.add_scan(ScanReport.from_entities("d", [Entity(0, 5, "Person", frozenset())]))
        d1 = r1.to_dict()
        d2 = r2.to_dict()
        d1.pop("created_at")
        d2.pop("created_at")
        assert d1 == d2


# ---------------------------------------------------------------------------
# MaskingAuditTrail integration with cleanse_dataframe_field
# ---------------------------------------------------------------------------


class TestAuditTrailIntegration:
    @pytest.fixture()
    def masking_setup(self, tmp_path: Path):
        text = "John Doe's email is john@example.com and his phone is 555-1234."
        report = {
            "extracted_text": text,
            "entities": [["John Doe", 0, 8, "Person"], ["john@example.com", 20, 36, "Email"]],
        }
        report_path = tmp_path / "mytext-1.json"
        report_path.write_text(json.dumps(report))
        df = pd.DataFrame({"notes": [text]})
        return df, "notes", tmp_path

    def test_audit_records_masking_decisions(self, masking_setup):
        df, field, tmp_path = masking_setup
        audit = MaskingAuditTrail()
        transformations = {"Person": redact_factory(), "Email": redact_factory()}

        cleanse_dataframe_field(df, field, tmp_path, transformations=transformations, audit=audit)

        assert audit.total_decisions == 2
        assert audit.entity_type_counts == {"Person": 1, "Email": 1}
        entries_by_type = {e.entity_type: e for e in audit.entries}
        assert entries_by_type["Person"].original_text == "John Doe"
        assert entries_by_type["Email"].original_text == "john@example.com"

    def test_audit_is_optional(self, masking_setup):
        """Existing callers without the audit parameter work unchanged."""
        df, field, tmp_path = masking_setup
        transformations = {"Person": redact_factory(), "Email": redact_factory()}
        result = cleanse_dataframe_field(df, field, tmp_path, transformations=transformations)
        assert result is not None
