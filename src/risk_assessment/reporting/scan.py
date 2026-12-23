"""Scan report: structured detection results for compliance documentation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from risk_assessment.classification.unstructured import Entity


SCHEMA_VERSION = "1.0"


@dataclass
class EntityFinding:
    """A single detected entity in a scan report.

    Attributes:
        entity_type: Type of the detected entity (e.g. ``"Person"``).
        text: The matched text span.
        start: Starting character offset in the source document.
        end: Ending character offset (exclusive).
        confidence: Detection confidence (0.0-1.0), if available.
        sources: Extractor names that contributed to the detection.
    """

    entity_type: str
    text: str
    start: int
    end: int
    confidence: float | None = None
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "entity_type": self.entity_type,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "confidence": self.confidence,
            "sources": self.sources,
        }


@dataclass
class DocumentScan:
    """Detection results for a single document.

    Attributes:
        document_id: Identifier for the scanned document or column.
        entities: All entities detected in this document.
    """

    document_id: str
    entities: list[EntityFinding] = field(default_factory=list)

    @property
    def entity_counts(self) -> dict[str, int]:
        """Per-type entity counts, sorted by count descending."""
        counts: dict[str, int] = {}
        for entity in self.entities:
            counts[entity.entity_type] = counts.get(entity.entity_type, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: -item[1]))

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "document_id": self.document_id,
            "entity_counts": self.entity_counts,
            "entities": [e.to_dict() for e in self.entities],
        }


@dataclass
class ScanReport:
    """Structured report of what the analyzer detected.

    Captures detection results across one or more documents so they can be
    exported as compliance evidence.  Reports are diffable across runs:
    identical inputs produce identical JSON, enabling regression tracking
    of detection coverage.

    Attributes:
        documents: Per-document detection results.
    """

    documents: list[DocumentScan] = field(default_factory=list)

    def add_document(self, document_id: str, entities: list[EntityFinding]) -> DocumentScan:
        """Add detection results for one document.

        Args:
            document_id: Identifier for the document (filename, row ID, etc.).
            entities: Detected entities.

        Returns:
            The created :class:`DocumentScan`.
        """
        scan = DocumentScan(document_id=document_id, entities=entities)
        self.documents.append(scan)
        return scan

    @classmethod
    def from_entities(cls, document_id: str, entities: list[Entity]) -> ScanReport:
        """Create a scan report from analyzer output.

        Args:
            document_id: Identifier for the scanned document.
            entities: ``list[Entity]`` as returned by ``READIAnalyzer.detect``.

        Returns:
            A :class:`ScanReport` with one document entry.
        """
        findings = [
            EntityFinding(
                entity_type=e.entity_type,
                text="",
                start=e.start,
                end=e.end,
                confidence=e.confidence,
                sources=sorted(e.source) if e.source else [],
            )
            for e in entities
        ]
        report = cls()
        report.add_document(document_id, findings)
        return report

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "documents": [d.to_dict() for d in self.documents],
        }
