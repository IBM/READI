"""Batch document redaction with per-document error reporting."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from risk_assessment.ingestion.extractors import extract_document, supported_suffixes
from risk_assessment.ingestion.models import RedactedDocument
from risk_assessment.ingestion.redactor import AnalyzerDetector, DocumentRedactor


@dataclass(frozen=True, slots=True)
class DocumentError:
    """A document that could not be processed."""

    path: str
    error: str

    def to_dict(self) -> dict[str, str]:
        """Serialise to a JSON-compatible dictionary."""
        return {"path": self.path, "error": self.error}


@dataclass(frozen=True, slots=True)
class BatchResult:
    """Outcome of a batch redaction run."""

    documents: tuple[RedactedDocument, ...]
    errors: tuple[DocumentError, ...]

    def to_dict(self, *, include_text: bool = False) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "documents": [document.to_dict(include_text=include_text) for document in self.documents],
            "errors": [error.to_dict() for error in self.errors],
            "total": len(self.documents),
            "failed": len(self.errors),
        }


def redact_file(
    path: str | Path,
    output_path: str | Path | None = None,
    *,
    detector: Any = None,
    action: str = "redact",
    image_redactor: Any = None,
    detection_type: str = "phi",
) -> RedactedDocument:
    """Extract and redact one document."""
    document = extract_document(path)
    redactor = DocumentRedactor(
        detector or AnalyzerDetector(detection_type),
        action=action,
        image_redactor=image_redactor,
    )
    return redactor.redact(document, output_path)


def redact_path(
    path: str | Path,
    output_dir: str | Path | None = None,
    *,
    detector: Any = None,
    action: str = "redact",
    image_redactor: Any = None,
    detection_type: str = "phi",
    recursive: bool = True,
) -> BatchResult:
    """Redact a file or every supported document in a directory.

    For file input, ``output_dir`` is the output file path.  For directory
    input, it is the directory that receives redacted files.  Errors are
    collected per document so one malformed file does not abort the batch.
    """
    path = Path(path)
    if path.is_file():
        target = Path(output_dir) if output_dir is not None else _default_output(path)
        try:
            document = redact_file(
                path,
                target,
                detector=detector,
                action=action,
                image_redactor=image_redactor,
                detection_type=detection_type,
            )
            return BatchResult(documents=(document,), errors=())
        except Exception as err:
            return BatchResult(documents=(), errors=(DocumentError(str(path), str(err)),))

    if not path.is_dir():
        raise FileNotFoundError(f"No such file or directory: {path}")

    output_root = Path(output_dir) if output_dir is not None else _default_directory_output(path)
    candidates = path.rglob("*") if recursive else path.glob("*")
    files = sorted(
        candidate
        for candidate in candidates
        if candidate.is_file() and candidate.suffix.lower() in supported_suffixes()
    )

    documents: list[RedactedDocument] = []
    errors: list[DocumentError] = []
    for file_path in files:
        target = output_root / file_path.relative_to(path)
        try:
            documents.append(
                redact_file(
                    file_path,
                    target,
                    detector=detector,
                    action=action,
                    image_redactor=image_redactor,
                    detection_type=detection_type,
                )
            )
        except Exception as err:
            errors.append(DocumentError(str(file_path), str(err)))
    return BatchResult(documents=tuple(documents), errors=tuple(errors))


def _default_output(path: Path) -> Path:
    return path.with_name(f"{path.stem}.redacted{path.suffix}")


def _default_directory_output(path: Path) -> Path:
    resolved = path.resolve()
    return resolved.with_name(f"{resolved.name or 'root'}-redacted")
