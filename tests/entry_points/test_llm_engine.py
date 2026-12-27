"""Tests for the synchronous LLM redaction engine."""

from __future__ import annotations

import pytest

from risk_assessment.entry_points.llm import RedactionEngine


class TestRedactionEngine:
    def test_redact_text(self, stub_analyzer):
        engine = RedactionEngine(analyzer=stub_analyzer)

        result = engine.redact_text("Contact john@example.com")

        assert result.text == "Contact john@example.com"
        assert result.masked_text == "Contact XXX"
        assert result.total == 1
        assert result.entity_counts == {"Email": 1}
        entity = result.entities[0]
        assert (entity.entity_type, entity.text, entity.start, entity.end) == (
            "Email",
            "john@example.com",
            8,
            24,
        )
        assert entity.sources == ("stub",)

    def test_redact_texts_preserves_order(self, stub_analyzer):
        engine = RedactionEngine(analyzer=stub_analyzer)

        results = engine.redact_texts(["a@b.com", "no entities", "c@d.com"])

        assert [result.masked_text for result in results] == ["XXX", "no entities", "XXX"]
        assert [result.total for result in results] == [1, 0, 1]

    def test_empty_batch(self, stub_analyzer):
        engine = RedactionEngine(analyzer=stub_analyzer)
        assert engine.redact_texts([]) == []

    def test_invalid_detection_type(self, stub_analyzer):
        with pytest.raises(ValueError, match="detection_type"):
            RedactionEngine(detection_type="bogus", analyzer=stub_analyzer)

    def test_invalid_action(self, stub_analyzer):
        with pytest.raises(ValueError, match="action"):
            RedactionEngine(action="bogus", analyzer=stub_analyzer)

    @pytest.mark.asyncio
    async def test_engine_inside_running_event_loop(self, stub_analyzer):
        """Sync adapters must also work from notebooks with a live loop."""
        engine = RedactionEngine(analyzer=stub_analyzer)

        result = engine.redact_text("a@b.com")

        assert result.masked_text == "XXX"
