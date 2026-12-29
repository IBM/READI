"""Redaction of extracted documents."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from risk_assessment.ingestion.models import DocumentFinding, ExtractedDocument, RedactedDocument
from risk_assessment.ingestion.writers import redact_embedded_images, write_redacted
from risk_assessment.masking.actions import synthetic_substitution_factory, tagging_factory


class AnalyzerDetector:
    """Lazy READIAnalyzer-backed entity detector."""

    def __init__(self, detection_type: str = "phi", analyzer: Any = None) -> None:
        if detection_type not in {"phi", "pii"}:
            raise ValueError("detection_type must be 'phi' or 'pii'")
        self.detection_type = detection_type
        self._analyzer = analyzer

    def __call__(self, text: str) -> Sequence[Any]:
        if self._analyzer is None:
            from risk_assessment.readi.analyzer import READIAnalyzer

            kind = READIAnalyzer.DetectionType.PII if self.detection_type == "pii" else READIAnalyzer.DetectionType.PHI
            self._analyzer = READIAnalyzer(detection_type=kind)
        return self._analyzer.detect(text)


def _select_entities(text: str, entities: Sequence[Any]) -> list[Any]:
    """Filter invalid spans and drop overlapping detections."""
    valid = [entity for entity in entities if 0 <= entity.start < entity.end <= len(text)]
    ordered = sorted(valid, key=lambda entity: (entity.start, entity.end))
    selected = []
    last_end = -1
    for entity in ordered:
        if entity.start >= last_end:
            selected.append(entity)
            last_end = entity.end
    return selected


class DocumentRedactor:
    """Detect and redact entities in extracted documents.

    Args:
        detector: Callable returning entities for a text block.  Defaults to
            a lazily constructed :class:`AnalyzerDetector`.
        action: ``"redact"`` (XXX), ``"tag"`` (TYPE-N) or ``"synthetic"``.
        image_redactor: Optional image redactor applied to images embedded
            in DOCX/PPTX files.
    """

    def __init__(
        self,
        detector: Callable[[str], Sequence[Any]] | None = None,
        *,
        action: str = "redact",
        image_redactor: Any = None,
    ) -> None:
        if action not in {"redact", "tag", "synthetic"}:
            raise ValueError("action must be 'redact', 'tag' or 'synthetic'")
        self.detector = detector or AnalyzerDetector()
        self.action = action
        self.image_redactor = image_redactor
        self._tagger = tagging_factory() if action == "tag" else None
        self._synthetic = synthetic_substitution_factory() if action == "synthetic" else None

    def _replacement(self, entity_type: str, text: str) -> str:
        if self.action == "redact":
            return "XXX"
        if self.action == "tag":
            assert self._tagger is not None
            return self._tagger(entity_type, text)
        assert self._synthetic is not None
        return self._synthetic(entity_type, text)

    def redact(
        self,
        document: ExtractedDocument,
        output_path: str | Path | None = None,
    ) -> RedactedDocument:
        """Redact a document, optionally writing a native-format copy."""
        masked_blocks: list[str] = []
        findings: list[DocumentFinding] = []

        for block_index, block in enumerate(document.blocks):
            entities = _select_entities(block.text, list(self.detector(block.text)))
            masked = block.text
            for entity in reversed(entities):
                original = block.text[entity.start : entity.end]
                replacement = self._replacement(entity.entity_type, original)
                masked = masked[: entity.start] + replacement + masked[entity.end :]
                findings.append(
                    DocumentFinding(
                        entity_type=entity.entity_type,
                        text=original,
                        start=entity.start,
                        end=entity.end,
                        block_index=block_index,
                        confidence=getattr(entity, "confidence", None),
                        replacement=replacement,
                    )
                )
            masked_blocks.append(masked)

        masked_text = "\n".join(masked_blocks)
        output = str(output_path) if output_path is not None else None
        if output_path is not None:
            self._write_output(document, masked_blocks, tuple(findings), Path(output_path))

        return RedactedDocument(
            source=document.source,
            media_type=document.media_type,
            masked_text=masked_text,
            findings=tuple(findings),
            output_path=output,
            metadata=document.metadata,
        )

    def _write_output(
        self,
        document: ExtractedDocument,
        masked_blocks: list[str],
        findings: tuple[DocumentFinding, ...],
        output_path: Path,
    ) -> None:
        """Write text and image redactions atomically.

        A failure part-way through (for example an OCR error on an embedded
        image) must not leave a seemingly valid document with unredacted
        content behind.
        """
        output_path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            dir=output_path.parent,
            prefix=f".{output_path.stem}.",
            suffix=output_path.suffix,
        )
        os.close(descriptor)
        temporary = Path(temporary_name)
        try:
            write_redacted(document, masked_blocks, findings, temporary, action=self.action)
            if self.image_redactor is not None and Path(document.source).suffix.lower() in {".docx", ".pptx"}:
                redact_embedded_images(temporary, self.image_redactor)
            temporary.replace(output_path)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
