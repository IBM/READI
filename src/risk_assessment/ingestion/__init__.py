"""Document and multimodal ingestion with layout-aware redaction.

Extract text and structure from PDF, DOCX, PPTX, XLSX, EML and plain-text
files, redact detected entities, and write native-format redacted copies.
PDF output preserves word positions; Office output preserves document
structure; embedded images in DOCX/PPTX can be redacted through the existing
image module.

Optional dependencies are loaded on demand::

    pip install 'readi-privacy[documents]'

Typical usage::

    from risk_assessment.ingestion import extract_document, redact_file

    document = extract_document("contract.pdf")
    result = redact_file("contract.pdf", "contract.redacted.pdf")
"""

from risk_assessment.ingestion.batch import BatchResult, DocumentError, redact_file, redact_path
from risk_assessment.ingestion.extractors import (
    DocumentExtractor,
    DocxExtractor,
    EmailExtractor,
    PdfExtractor,
    PptxExtractor,
    TextExtractor,
    UnsupportedDocumentError,
    XlsxExtractor,
    extract_document,
    extractor_for,
    supported_suffixes,
)
from risk_assessment.ingestion.models import (
    DocumentFinding,
    EmbeddedImage,
    ExtractedDocument,
    RedactedDocument,
    TextBlock,
)
from risk_assessment.ingestion.redactor import AnalyzerDetector, DocumentRedactor
from risk_assessment.ingestion.writers import redact_embedded_images

__all__ = [
    "AnalyzerDetector",
    "BatchResult",
    "DocumentError",
    "DocumentExtractor",
    "DocumentFinding",
    "DocumentRedactor",
    "DocxExtractor",
    "EmailExtractor",
    "EmbeddedImage",
    "ExtractedDocument",
    "PdfExtractor",
    "PptxExtractor",
    "RedactedDocument",
    "TextBlock",
    "TextExtractor",
    "UnsupportedDocumentError",
    "XlsxExtractor",
    "extract_document",
    "extractor_for",
    "redact_embedded_images",
    "redact_file",
    "redact_path",
    "supported_suffixes",
]
