"""Contract tests for the LangChain ingestion adapter."""

from __future__ import annotations

import pytest

pytest.importorskip("langchain_core")

from langchain_core.documents import Document

from risk_assessment.entry_points.llm import RedactingDocumentTransformer
from risk_assessment.entry_points.llm.langchain import redact_documents


class TestRedactingDocumentTransformer:
    def test_transform_documents(self, stub_analyzer):
        transformer = RedactingDocumentTransformer(analyzer=stub_analyzer)
        documents = [
            Document(
                page_content="Email john@example.com",
                metadata={"source": "crm"},
                id="doc-1",
            )
        ]

        transformed = transformer.transform_documents(documents)

        assert len(transformed) == 1
        document = transformed[0]
        assert document.page_content == "Email XXX"
        assert document.id == "doc-1"
        assert document.metadata["source"] == "crm"
        assert document.metadata["readi"] == {"entity_counts": {"Email": 1}, "total": 1}

    def test_metadata_key_none_leaves_metadata_untouched(self, stub_analyzer):
        transformer = RedactingDocumentTransformer(analyzer=stub_analyzer, metadata_key=None)
        documents = [Document(page_content="a@b.com", metadata={"source": "crm"})]

        transformed = transformer.transform_documents(documents)

        assert transformed[0].metadata == {"source": "crm"}

    def test_redact_documents_hook(self, stub_analyzer):
        documents = [Document(page_content="a@b.com")]

        transformed = redact_documents(documents, analyzer=stub_analyzer)

        assert transformed[0].page_content == "XXX"

    @pytest.mark.asyncio
    async def test_atransform_documents(self, stub_analyzer):
        transformer = RedactingDocumentTransformer(analyzer=stub_analyzer)
        documents = [Document(page_content="a@b.com")]

        transformed = await transformer.atransform_documents(documents)

        assert transformed[0].page_content == "XXX"
