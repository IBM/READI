"""Data models for document ingestion and redaction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class EmbeddedImage:
    """An image embedded in a document."""

    name: str
    data: bytes
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TextBlock:
    """A structural unit of extracted text.

    Attributes:
        text: Text content.
        page: Page number for paginated formats (1-based).
        bbox: Optional bounding box ``(x0, top, x1, bottom)``.
        metadata: Format-specific location (paragraph, slide, sheet, cell…).
    """

    text: str
    page: int | None = None
    bbox: tuple[float, float, float, float] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ExtractedDocument:
    """A document's extracted text, structure and embedded images."""

    source: str
    media_type: str
    blocks: tuple[TextBlock, ...]
    metadata: dict[str, Any] = field(default_factory=dict)
    images: tuple[EmbeddedImage, ...] = ()

    @property
    def text(self) -> str:
        """Full text with blocks separated by newlines."""
        return "\n".join(block.text for block in self.blocks)

    def to_dict(self, *, include_text: bool = True) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "source": self.source,
            "media_type": self.media_type,
            "metadata": self.metadata,
            "blocks": [
                {
                    "text": block.text if include_text else None,
                    "page": block.page,
                    "bbox": list(block.bbox) if block.bbox else None,
                    "metadata": block.metadata,
                }
                for block in self.blocks
            ],
            "images": [{"name": image.name, "metadata": image.metadata} for image in self.images],
        }


@dataclass(frozen=True, slots=True)
class DocumentFinding:
    """A detected entity within a document block."""

    entity_type: str
    text: str
    start: int
    end: int
    block_index: int
    confidence: float | None = None
    replacement: str | None = None

    def to_dict(self, *, include_text: bool = True) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary.

        ``text`` is the original matched value and is omitted unless
        ``include_text`` is true; ``replacement`` is the masked value.
        """
        return {
            "entity_type": self.entity_type,
            "text": self.text if include_text else None,
            "start": self.start,
            "end": self.end,
            "block_index": self.block_index,
            "confidence": self.confidence,
            "replacement": self.replacement,
        }


@dataclass(frozen=True, slots=True)
class RedactedDocument:
    """Result of redacting one document."""

    source: str
    media_type: str
    masked_text: str
    findings: tuple[DocumentFinding, ...]
    output_path: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, *, include_text: bool = False) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "source": self.source,
            "media_type": self.media_type,
            "masked_text": self.masked_text if include_text else None,
            "findings": [finding.to_dict(include_text=include_text) for finding in self.findings],
            "output_path": self.output_path,
            "metadata": self.metadata,
        }
