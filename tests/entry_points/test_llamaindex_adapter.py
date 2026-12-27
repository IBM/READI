"""Contract tests for the LlamaIndex ingestion adapter."""

from __future__ import annotations

import pytest

pytest.importorskip("llama_index.core")

from llama_index.core.schema import Document, TextNode

from risk_assessment.entry_points.llm import RedactingNodeParser, RedactionEngine
from risk_assessment.entry_points.llm.llamaindex import redact_documents, redact_nodes


class TestRedactingNodeParser:
    def test_get_nodes_from_documents(self, stub_analyzer):
        parser = RedactingNodeParser(engine=RedactionEngine(analyzer=stub_analyzer))
        documents = [Document(text="Email john@example.com", metadata={"src": "crm"})]

        nodes = parser.get_nodes_from_documents(documents)

        assert len(nodes) == 1
        node = nodes[0]
        assert node.get_content() == "Email XXX"
        assert node.metadata["src"] == "crm"
        assert node.metadata["readi"] == {"entity_counts": {"Email": 1}, "total": 1}
        assert node.node_id == documents[0].node_id
        assert node is not documents[0]

    def test_redact_nodes_preserves_identity(self, stub_analyzer):
        node = TextNode(text="Email john@example.com", metadata={"src": "crm"})

        parsed = redact_nodes([node], engine=RedactionEngine(analyzer=stub_analyzer))

        assert parsed[0].get_content() == "Email XXX"
        assert parsed[0].node_id == node.node_id
        assert parsed[0].metadata["src"] == "crm"

    def test_redact_documents_hook(self, stub_analyzer):
        documents = [Document(text="a@b.com")]

        nodes = redact_documents(documents, engine=RedactionEngine(analyzer=stub_analyzer))

        assert nodes[0].get_content() == "XXX"

    def test_metadata_key_none_leaves_metadata_untouched(self, stub_analyzer):
        parser = RedactingNodeParser(
            engine=RedactionEngine(analyzer=stub_analyzer),
            metadata_key=None,
        )
        documents = [Document(text="a@b.com", metadata={"src": "crm"})]

        nodes = parser.get_nodes_from_documents(documents)

        assert nodes[0].metadata == {"src": "crm"}

    def test_invalid_detection_type_rejected(self):
        with pytest.raises(ValueError, match="detection_type"):
            RedactingNodeParser(detection_type="bogus")
