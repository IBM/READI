"""Tests for declarative JSON/YAML recognizer definitions."""

from __future__ import annotations

import json

import pytest

from risk_assessment.recognizers import (
    RecognizerConfigurationError,
    RecognizerRegistry,
    recognizer_from_dict,
)


@pytest.fixture()
def spec() -> dict:
    return {
        "recognizers": [
            {
                "name": "employee_id",
                "type": "regex",
                "entity_type": "EmployeeID",
                "pattern": r"\bEMP-\d{6}\b",
                "confidence": 0.85,
                "context_rules": [{"pattern": "employee", "window": 30, "boost": 0.1}],
                "deny_list": ["EMP-000000"],
            },
            {
                "name": "department",
                "type": "dictionary",
                "entity_type": "Department",
                "terms": ["engineering", "sales"],
            },
        ]
    }


class TestDeclarative:
    def test_registry_from_dict(self, spec):
        registry = RecognizerRegistry.from_dict(spec)

        findings = registry.scan("employee EMP-123456 in Engineering; EMP-000000")

        assert [finding.text for finding in findings] == ["EMP-123456", "Engineering"]
        assert findings[0].confidence == pytest.approx(0.95)
        assert findings[0].context == "employee"

    def test_json_file(self, tmp_path, spec):
        path = tmp_path / "recognizers.json"
        path.write_text(json.dumps(spec), encoding="utf-8")

        registry = RecognizerRegistry.from_file(path)

        assert registry.names() == ["department", "employee_id"]
        assert registry.scan("EMP-123456")[0].entity_type == "EmployeeID"

    def test_yaml_file(self, tmp_path):
        path = tmp_path / "recognizers.yaml"
        path.write_text(
            """
recognizers:
  - name: employee_id
    type: regex
    entity_type: EmployeeID
    pattern: '\\bEMP-\\d{6}\\b'
""",
            encoding="utf-8",
        )

        registry = RecognizerRegistry.from_file(path)

        assert registry.names() == ["employee_id"]
        assert registry.scan("EMP-123456")[0].entity_type == "EmployeeID"

    def test_checksum_declarative(self):
        recognizer = recognizer_from_dict(
            {
                "name": "email",
                "type": "checksum",
                "entity_type": "Email",
                "identifier": "risk_assessment.classification.identifiers.Email",
                "candidate_pattern": r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b",
            }
        )

        assert recognizer.run("a@b.com")[0].text == "a@b.com"

    def test_unknown_type(self):
        with pytest.raises(RecognizerConfigurationError, match="Unknown recognizer type"):
            recognizer_from_dict({"name": "x", "type": "unknown"})

    def test_missing_pattern(self):
        with pytest.raises(RecognizerConfigurationError, match="pattern"):
            recognizer_from_dict({"name": "x", "type": "regex"})

    def test_invalid_definition(self):
        with pytest.raises(RecognizerConfigurationError):
            RecognizerRegistry.from_dict({"recognizers": [{"type": "regex"}]})
