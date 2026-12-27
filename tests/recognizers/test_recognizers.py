"""Tests for the recognizer SDK adapters, configuration and registry."""

from __future__ import annotations

from functools import partial

import pytest

from risk_assessment.classification.identifiers import LuhnIdentifier
from risk_assessment.classification.unstructured import Entity, EntityExtractor
from risk_assessment.recognizers import (
    ChecksumRecognizer,
    ContextRule,
    DictionaryRecognizer,
    NERRecognizer,
    RecognizerConfig,
    RecognizerConfigurationError,
    RecognizerEntityExtractor,
    RecognizerRegistry,
    RegexRecognizer,
)


class TestRegexRecognizer:
    def test_matches_and_explains(self):
        recognizer = RegexRecognizer(
            RecognizerConfig(name="employee_id", entity_type="EmployeeID", confidence=0.85),
            r"\bEMP-\d{6}\b",
        )

        findings = recognizer.run("employee EMP-123456")

        assert len(findings) == 1
        finding = findings[0]
        assert (finding.entity_type, finding.text, finding.start, finding.end) == (
            "EmployeeID",
            "EMP-123456",
            9,
            19,
        )
        assert finding.recognizer == "employee_id"
        assert finding.rule == "regex"
        assert "employee_id" in finding.explain()
        assert "regex" in finding.explain()

    def test_context_boost_and_explanation(self):
        recognizer = RegexRecognizer(
            RecognizerConfig(
                name="employee_id",
                entity_type="EmployeeID",
                confidence=0.8,
                context_rules=(ContextRule(pattern="employee", window=20, boost=0.1),),
            ),
            r"\bEMP-\d{6}\b",
        )

        finding = recognizer.run("employee EMP-123456")[0]

        assert finding.confidence == pytest.approx(0.9)
        assert finding.context == "employee"
        assert "employee" in finding.explain()

    def test_required_context(self):
        recognizer = RegexRecognizer(
            RecognizerConfig(
                name="employee_id",
                entity_type="EmployeeID",
                context_rules=(ContextRule(pattern="badge", required=True),),
            ),
            r"\bEMP-\d{6}\b",
        )

        assert recognizer.run("employee EMP-123456") == []

    def test_allow_and_deny_lists(self):
        allow = RegexRecognizer(
            RecognizerConfig(
                name="employee_id",
                entity_type="EmployeeID",
                allow_list=frozenset({"EMP-123456"}),
            ),
            r"\bEMP-\d{6}\b",
        )
        deny = RegexRecognizer(
            RecognizerConfig(
                name="employee_id",
                entity_type="EmployeeID",
                deny_list=frozenset({"EMP-123456"}),
            ),
            r"\bEMP-\d{6}\b",
        )

        assert [finding.text for finding in allow.run("EMP-123456 EMP-654321")] == ["EMP-123456"]
        assert [finding.text for finding in deny.run("EMP-123456 EMP-654321")] == ["EMP-654321"]

    def test_calibration(self):
        recognizer = RegexRecognizer(
            RecognizerConfig(name="x", entity_type="X", confidence=0.8, calibration=0.5),
            "x",
        )

        assert recognizer.run("x")[0].confidence == pytest.approx(0.4)


class TestDictionaryRecognizer:
    def test_case_insensitive_terms(self):
        recognizer = DictionaryRecognizer(
            RecognizerConfig(name="department", entity_type="Department"),
            ["engineering", "sales"],
        )

        findings = recognizer.run("Engineering and SALES")

        assert [finding.text for finding in findings] == ["Engineering", "SALES"]

    def test_case_sensitive_terms(self):
        recognizer = DictionaryRecognizer(
            RecognizerConfig(name="department", entity_type="Department"),
            ["Engineering"],
            case_sensitive=True,
        )

        assert recognizer.run("engineering") == []

    def test_word_boundaries(self):
        recognizer = DictionaryRecognizer(
            RecognizerConfig(name="animal", entity_type="Animal"),
            ["cat"],
        )

        findings = recognizer.run("concatenate cat")

        assert [finding.text for finding in findings] == ["cat"]

    def test_empty_terms(self):
        recognizer = DictionaryRecognizer(RecognizerConfig(name="empty", entity_type="Empty"), [])

        assert recognizer.run("anything") == []


class TestChecksumRecognizer:
    def test_luhn_checksum(self):
        class Luhn(LuhnIdentifier):
            def is_of_this_type(self, text: str) -> bool:
                return text.isdigit() and self.check_luhn(text)

        recognizer = ChecksumRecognizer(
            RecognizerConfig(name="card", entity_type="CreditCard"),
            Luhn(),
            candidate_pattern=r"\b\d{13,19}\b",
        )

        findings = recognizer.run("valid 4532015112830366 invalid 4532015112830367")

        assert [finding.text for finding in findings] == ["4532015112830366"]
        assert findings[0].rule == "Luhn"


class TestNERRecognizer:
    def test_entity_extractor(self):
        class FakeExtractor(EntityExtractor):
            def __init__(self):
                super().__init__(type_mapping={})

            def extract(self, text: str) -> list[Entity]:
                start = text.index("ACME")
                return [
                    Entity(
                        start=start,
                        end=start + 4,
                        entity_type="Organization",
                        source=frozenset({"fake"}),
                        confidence=0.9,
                    )
                ]

        recognizer = NERRecognizer(RecognizerConfig(name="ner", entity_type="Entity"), FakeExtractor())

        finding = recognizer.run("ACME corp")[0]

        assert finding.entity_type == "Organization"
        assert finding.rule == "ner:Organization"
        assert finding.context == "fake"
        assert finding.confidence == 0.9

    def test_callable_extractor_uses_config_confidence(self):
        def extract(text: str) -> list[Entity]:
            return [Entity(start=0, end=4, entity_type="Organization", source=frozenset({"callable"}))]

        recognizer = NERRecognizer(
            RecognizerConfig(name="ner", entity_type="Entity", confidence=0.7),
            extract,
        )

        finding = recognizer.run("ACME")[0]

        assert finding.confidence == 0.7
        assert finding.context == "callable"


class TestRecognizerRegistry:
    def test_register_get_and_scan(self):
        first = RegexRecognizer(RecognizerConfig(name="first", entity_type="First"), "abc")
        second = RegexRecognizer(RecognizerConfig(name="second", entity_type="Second"), "def")
        registry = RecognizerRegistry([first, second])

        assert registry.names() == ["first", "second"]
        assert len(registry) == 2
        assert registry.get("first") is first
        assert "first" in registry
        assert [finding.text for finding in registry.scan("abc def")] == ["abc", "def"]

        registry.unregister("first")
        assert registry.names() == ["second"]
        with pytest.raises(RecognizerConfigurationError):
            registry.get("first")

    def test_duplicate_registration_rejected(self):
        registry = RecognizerRegistry([RegexRecognizer(RecognizerConfig(name="same", entity_type="X"), "x")])

        with pytest.raises(RecognizerConfigurationError, match="already registered"):
            registry.register(RegexRecognizer(RecognizerConfig(name="same", entity_type="Y"), "y"))

    def test_scan_dedupes_identical_spans(self):
        low = RegexRecognizer(RecognizerConfig(name="low", entity_type="X", confidence=0.5), "abc")
        high = RegexRecognizer(RecognizerConfig(name="high", entity_type="Y", confidence=0.9), "abc")
        registry = RecognizerRegistry([low, high])

        findings = registry.scan("abc")

        assert len(findings) == 1
        assert findings[0].recognizer == "high"
        assert [finding.recognizer for finding in registry.scan("abc", entity_types=["X"])] == ["low"]

    def test_entity_type_filter(self):
        registry = RecognizerRegistry(
            [
                RegexRecognizer(RecognizerConfig(name="x", entity_type="X"), "abc"),
                RegexRecognizer(RecognizerConfig(name="y", entity_type="Y"), "def"),
            ]
        )

        assert [finding.text for finding in registry.scan("abc def", entity_types=["Y"])] == ["def"]


class FakeEntryPoint:
    def __init__(self, name, loaded, group="readi.recognizers"):
        self.name = name
        self._loaded = loaded
        self.group = group

    def load(self):
        return self._loaded


class EPRecognizer(RegexRecognizer):
    def __init__(self):
        super().__init__(RecognizerConfig(name="ep", entity_type="EP"), r"\bEP-\d+\b")


class TestEntryPointDiscovery:
    def test_discover_class(self):
        registry = RecognizerRegistry()

        count = registry.discover(entry_points_fn=lambda: [FakeEntryPoint("ep", EPRecognizer)])

        assert count == 1
        assert registry.get("ep").run("EP-1")[0].text == "EP-1"

    def test_discover_instance_and_factory(self):
        instance_registry = RecognizerRegistry()
        factory_registry = RecognizerRegistry()

        instance_registry.discover(entry_points_fn=lambda: [FakeEntryPoint("ep", EPRecognizer())])
        factory_registry.discover(entry_points_fn=lambda: [FakeEntryPoint("ep", partial(EPRecognizer))])

        assert instance_registry.names() == ["ep"]
        assert factory_registry.names() == ["ep"]

    def test_discover_ignores_other_groups(self):
        registry = RecognizerRegistry()

        count = registry.discover(entry_points_fn=lambda: [FakeEntryPoint("ep", EPRecognizer, group="other")])

        assert count == 0
        assert registry.names() == []

    def test_discover_rejects_invalid_entry_point(self):
        registry = RecognizerRegistry()

        with pytest.raises(RecognizerConfigurationError, match="did not provide"):
            registry.discover(entry_points_fn=lambda: [FakeEntryPoint("bad", object())])


class TestRecognizerEntityExtractor:
    def test_extract_entities(self):
        registry = RecognizerRegistry(
            [RegexRecognizer(RecognizerConfig(name="emp", entity_type="EmployeeID"), r"\bEMP-\d+\b")]
        )
        extractor = RecognizerEntityExtractor(registry, type_mapping={"EmployeeID": "Employee"})

        entities = extractor.extract("EMP-123")

        assert len(entities) == 1
        assert entities[0].entity_type == "Employee"
        assert entities[0].source == frozenset({"emp"})
        assert (entities[0].start, entities[0].end) == (0, 7)
