"""LangChain document transformer that redacts before embedding.

Requires the optional ``llm`` extra::

    pip install 'readi-privacy[llm]'

Usage::

    from langchain_core.documents import Document
    from risk_assessment.entry_points.llm.langchain import RedactingDocumentTransformer

    transformer = RedactingDocumentTransformer(detection_type="pii")
    safe_documents = transformer.transform_documents(documents)
    vector_store.add_documents(safe_documents)
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

try:
    from langchain_core.documents import Document

    try:  # langchain-core >= 1.0
        from langchain_core.documents.transformers import BaseDocumentTransformer
    except ImportError:  # langchain-core < 1.0
        from langchain_core.document_transformers import BaseDocumentTransformer
except ImportError as err:  # pragma: no cover - exercised only without the extra
    raise ImportError(
        "The LangChain adapter requires langchain-core. Install it with: pip install 'readi-privacy[llm]'"
    ) from err

from risk_assessment.entry_points.llm.engine import RedactionEngine


class RedactingDocumentTransformer(BaseDocumentTransformer):
    """Redact document text before it is embedded or stored.

    Args:
        detection_type: ``"phi"`` or ``"pii"`` detection profile.
        action: Masking action (``"redact"``, ``"tag"`` or ``"synthetic"``).
        engine: Optional preconfigured :class:`RedactionEngine`.
        analyzer: Optional analyzer passed to a default engine.
        metadata_key: Metadata key receiving the redaction summary.  Set to
            ``None`` to leave metadata untouched.
    """

    def __init__(
        self,
        *,
        detection_type: str = "phi",
        action: str = "redact",
        engine: RedactionEngine | None = None,
        analyzer: Any = None,
        metadata_key: str | None = "readi",
    ) -> None:
        self._engine = engine or RedactionEngine(detection_type=detection_type, action=action, analyzer=analyzer)
        self._metadata_key = metadata_key

    def transform_documents(self, documents: Sequence[Document], **kwargs: Any) -> list[Document]:
        """Return copies of ``documents`` with redacted text."""
        results = self._engine.redact_texts([document.page_content for document in documents])
        transformed = []
        for document, result in zip(documents, results, strict=True):
            metadata = dict(document.metadata)
            if self._metadata_key is not None:
                metadata[self._metadata_key] = {
                    "entity_counts": result.entity_counts,
                    "total": result.total,
                }
            transformed.append(Document(page_content=result.masked_text, metadata=metadata, id=document.id))
        return transformed


def redact_documents(documents: Sequence[Document], **kwargs: Any) -> list[Document]:
    """Redact LangChain documents before ``add_documents`` / embedding.

    This is the small ingestion hook for document loaders that do not use a
    ``DocumentTransformer`` pipeline.
    """
    return RedactingDocumentTransformer(**kwargs).transform_documents(documents)
