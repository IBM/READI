"""LlamaIndex node parser that redacts before embedding.

Requires the optional ``llm`` extra::

    pip install 'readi-privacy[llm]'

Usage::

    from llama_index.core import Document
    from risk_assessment.entry_points.llm.llamaindex import RedactingNodeParser

    parser = RedactingNodeParser(detection_type="pii")
    safe_nodes = parser.get_nodes_from_documents(documents)
    vector_store.add(safe_nodes)
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

try:
    from llama_index.core.node_parser import NodeParser
    from llama_index.core.schema import BaseNode, Document, MetadataMode
except ImportError as err:  # pragma: no cover - exercised only without the extra
    raise ImportError(
        "The LlamaIndex adapter requires llama-index-core. Install it with: pip install 'readi-privacy[llm]'"
    ) from err

from pydantic import Field

from risk_assessment.entry_points.llm.engine import RedactionEngine


class RedactingNodeParser(NodeParser):
    """Redact node text before it is embedded or stored.

    The parser copies each input node, replaces its text with the redacted
    version and records a redaction summary in metadata.  Node IDs,
    relationships and existing metadata are preserved.

    Args:
        detection_type: ``"phi"`` or ``"pii"`` detection profile.
        action: Masking action (``"redact"``, ``"tag"`` or ``"synthetic"``).
        metadata_key: Metadata key receiving the redaction summary.  Set to
            ``None`` to leave metadata untouched.
        engine: Optional preconfigured :class:`RedactionEngine`.
    """

    detection_type: str = "phi"
    action: str = "redact"
    metadata_key: str | None = "readi"
    engine: Any = Field(default=None, exclude=True)

    def model_post_init(self, __context: Any, /) -> None:
        if self.engine is None:
            self.engine = RedactionEngine(detection_type=self.detection_type, action=self.action)

    def _parse_nodes(
        self,
        nodes: Sequence[BaseNode],
        show_progress: bool = False,
        **kwargs: Any,
    ) -> list[BaseNode]:
        """Return redacted copies of ``nodes``."""
        texts = [node.get_content(metadata_mode=MetadataMode.NONE) for node in nodes]
        results = self.engine.redact_texts(texts)

        parsed = []
        for node, result in zip(nodes, results, strict=True):
            new_node = node.model_copy(deep=True)
            new_node.set_content(result.masked_text)
            if self.metadata_key is not None and hasattr(new_node, "metadata"):
                new_node.metadata = {
                    **new_node.metadata,
                    self.metadata_key: {
                        "entity_counts": result.entity_counts,
                        "total": result.total,
                    },
                }
            parsed.append(new_node)
        return parsed


def redact_nodes(nodes: Sequence[BaseNode], **kwargs: Any) -> list[BaseNode]:
    """Redact existing nodes before ``VectorStoreIndex.insert`` / embedding."""
    return RedactingNodeParser(**kwargs)._parse_nodes(list(nodes))


def redact_documents(documents: Sequence[Document], **kwargs: Any) -> list[BaseNode]:
    """Redact LlamaIndex documents before embedding."""
    return RedactingNodeParser(**kwargs).get_nodes_from_documents(list(documents))
