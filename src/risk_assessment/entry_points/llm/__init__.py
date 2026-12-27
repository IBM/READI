"""LLM ingestion adapters (optional ``llm`` extra).

The adapters redact documents *before* they are embedded or written to a
vector store, which is the point where PII in a RAG corpus can still be
removed.  They are thin synchronous wrappers around the same
:class:`~risk_assessment.entry_points.rest.service.AsyncDetectionService`
that powers the REST API.

LangChain and LlamaIndex are optional dependencies.  Importing this package
does not require them; the adapter classes are loaded on first access and
raise a clear error when the ``llm`` extra is not installed::

    pip install 'readi-privacy[llm]'
"""

from __future__ import annotations

from typing import Any

from risk_assessment.entry_points.llm.engine import EntitySpan, RedactionEngine, RedactionResult

__all__ = [
    "EntitySpan",
    "RedactionEngine",
    "RedactionResult",
]

# RedactingDocumentTransformer and RedactingNodeParser are loaded on demand
# by __getattr__ so importing this package does not require the optional
# frameworks. They are intentionally omitted from __all__ (which would make
# static analyzers treat them as undefined names); explicit imports still
# resolve through __getattr__.


def __getattr__(name: str) -> Any:
    """Load the optional adapter classes on first access."""
    if name == "RedactingDocumentTransformer":
        from risk_assessment.entry_points.llm.langchain import RedactingDocumentTransformer

        return RedactingDocumentTransformer
    if name == "RedactingNodeParser":
        from risk_assessment.entry_points.llm.llamaindex import RedactingNodeParser

        return RedactingNodeParser
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
