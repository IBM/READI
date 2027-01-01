"""Extractors for PDF, Office, email and plain-text documents."""

from __future__ import annotations

import zipfile
from abc import ABC, abstractmethod
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from risk_assessment.ingestion.models import EmbeddedImage, ExtractedDocument, TextBlock


class UnsupportedDocumentError(Exception):
    """Raised when no extractor supports a file type."""


class DocumentExtractor(ABC):
    """Extract structured text from a document."""

    @abstractmethod
    def extract(self, path: str | Path) -> ExtractedDocument:
        """Extract text and metadata from ``path``."""


class TextExtractor(DocumentExtractor):
    """Plain-text and Markdown extractor."""

    def extract(self, path: str | Path) -> ExtractedDocument:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        suffix = Path(path).suffix.lower()
        media_type = "text/markdown" if suffix == ".md" else "text/plain"
        return ExtractedDocument(
            source=str(path),
            media_type=media_type,
            blocks=(TextBlock(text=text),),
            metadata={"suffix": suffix},
        )


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def text(self) -> str:
        return "".join(self.parts)


def _html_to_text(html: str) -> str:
    parser = _HTMLTextExtractor()
    parser.feed(html)
    return parser.text()


class EmailExtractor(DocumentExtractor):
    """RFC 822 email extractor using the standard library."""

    def extract(self, path: str | Path) -> ExtractedDocument:
        message = BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())
        metadata = {
            "subject": str(message.get("subject", "")),
            "from": str(message.get("from", "")),
            "to": str(message.get("to", "")),
            "date": str(message.get("date", "")),
        }
        blocks: list[TextBlock] = []
        images: list[EmbeddedImage] = []

        for part_index, part in enumerate(message.walk()):
            if part.is_multipart():
                continue
            content_type = part.get_content_type()
            filename = part.get_filename()
            payload = part.get_payload(decode=True)
            if not isinstance(payload, bytes):
                payload = b""
            if content_type == "text/plain" and not filename:
                text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                blocks.append(
                    TextBlock(
                        text=text,
                        metadata={"kind": "body", "part_index": part_index, "content_type": content_type},
                    )
                )
            elif content_type == "text/html" and not filename:
                html = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                blocks.append(
                    TextBlock(
                        text=_html_to_text(html),
                        metadata={"kind": "body", "part_index": part_index, "content_type": content_type},
                    )
                )
            elif content_type.startswith("image/"):
                images.append(
                    EmbeddedImage(
                        name=filename or f"image-{part_index}",
                        data=payload,
                        metadata={"content_type": content_type},
                    )
                )
        return ExtractedDocument(
            source=str(path),
            media_type="message/rfc822",
            blocks=tuple(blocks),
            metadata=metadata,
            images=tuple(images),
        )


class DocxExtractor(DocumentExtractor):
    """Microsoft Word extractor preserving paragraphs and tables."""

    def extract(self, path: str | Path) -> ExtractedDocument:
        try:
            from docx import Document
        except ImportError as err:  # pragma: no cover - optional extra
            raise ImportError("DOCX support requires python-docx. Install 'readi-privacy[documents]'.") from err

        document = Document(str(path))
        blocks: list[TextBlock] = []
        for index, paragraph in enumerate(document.paragraphs):
            if paragraph.text:
                blocks.append(TextBlock(text=paragraph.text, metadata={"kind": "paragraph", "index": index}))
        for table_index, table in enumerate(document.tables):
            for row_index, row in enumerate(table.rows):
                for column_index, cell in enumerate(row.cells):
                    if cell.text:
                        blocks.append(
                            TextBlock(
                                text=cell.text,
                                metadata={
                                    "kind": "table_cell",
                                    "table": table_index,
                                    "row": row_index,
                                    "column": column_index,
                                },
                            )
                        )

        images: list[EmbeddedImage] = []
        with zipfile.ZipFile(path) as archive:
            images.extend(
                EmbeddedImage(name=name, data=archive.read(name))
                for name in archive.namelist()
                if name.startswith("word/media/")
            )

        return ExtractedDocument(
            source=str(path),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            blocks=tuple(blocks),
            metadata={"paragraphs": len(document.paragraphs), "tables": len(document.tables)},
            images=tuple(images),
        )


def _iter_pptx_shapes(shapes: Any, prefix: tuple[int, ...] = ()) -> Any:
    """Yield ``(path, shape)`` for every shape, recursing into groups."""
    from pptx.enum.shapes import MSO_SHAPE_TYPE

    for shape_index, shape in enumerate(shapes):
        path = (*prefix, shape_index)
        yield path, shape
        if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
            yield from _iter_pptx_shapes(shape.shapes, path)


def iter_pptx_paragraphs(shapes: Any, slide_index: int) -> Any:
    """Yield ``(metadata, paragraph)`` for all text-bearing PPTX paragraphs.

    Text frames, table cells and grouped shapes are traversed in a stable
    order so extractors and writers see the same sequence of paragraphs.
    """
    for path, shape in _iter_pptx_shapes(shapes):
        shape_metadata: dict[str, Any] = {"slide": slide_index, "shape": path[0]}
        if len(path) > 1:
            shape_metadata["shape_path"] = path
        if getattr(shape, "has_text_frame", False):
            for paragraph_index, paragraph in enumerate(shape.text_frame.paragraphs):
                yield (
                    {
                        **shape_metadata,
                        "kind": "paragraph",
                        "paragraph": paragraph_index,
                    },
                    paragraph,
                )
        if getattr(shape, "has_table", False):
            for row_index, row in enumerate(shape.table.rows):
                for column_index, cell in enumerate(row.cells):
                    for paragraph_index, paragraph in enumerate(cell.text_frame.paragraphs):
                        yield (
                            {
                                **shape_metadata,
                                "kind": "table_cell",
                                "row": row_index,
                                "column": column_index,
                                "paragraph": paragraph_index,
                            },
                            paragraph,
                        )


class PptxExtractor(DocumentExtractor):
    """Microsoft PowerPoint extractor preserving slides and shapes."""

    def extract(self, path: str | Path) -> ExtractedDocument:
        try:
            from pptx import Presentation
            from pptx.enum.shapes import MSO_SHAPE_TYPE
        except ImportError as err:  # pragma: no cover - optional extra
            raise ImportError("PPTX support requires python-pptx. Install 'readi-privacy[documents]'.") from err

        presentation = Presentation(str(path))
        blocks: list[TextBlock] = []
        images: list[EmbeddedImage] = []
        for slide_index, slide in enumerate(presentation.slides):
            for metadata, paragraph in iter_pptx_paragraphs(slide.shapes, slide_index):
                text = "".join(run.text for run in paragraph.runs) or paragraph.text
                if text:
                    blocks.append(TextBlock(text=text, metadata=metadata))
            for shape_path, shape in _iter_pptx_shapes(slide.shapes):
                if shape.shape_type == MSO_SHAPE_TYPE.PICTURE:
                    image = shape.image
                    metadata = {"slide": slide_index, "shape": shape_path[0]}
                    if len(shape_path) > 1:
                        metadata["shape_path"] = shape_path
                    images.append(
                        EmbeddedImage(
                            name=f"slide{slide_index}-shape{'-'.join(map(str, shape_path))}.{image.ext}",
                            data=image.blob,
                            metadata=metadata,
                        )
                    )

        return ExtractedDocument(
            source=str(path),
            media_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
            blocks=tuple(blocks),
            metadata={"slides": len(presentation.slides)},
            images=tuple(images),
        )


class XlsxExtractor(DocumentExtractor):
    """Microsoft Excel extractor preserving sheets and cell coordinates."""

    def extract(self, path: str | Path) -> ExtractedDocument:
        try:
            from openpyxl import load_workbook
        except ImportError as err:  # pragma: no cover - optional extra
            raise ImportError("XLSX support requires openpyxl. Install 'readi-privacy[documents]'.") from err

        workbook = load_workbook(path, data_only=False)
        try:
            blocks: list[TextBlock] = [
                TextBlock(
                    text=cell.value,
                    metadata={
                        "kind": "cell",
                        "sheet": sheet.title,
                        "row": cell.row,
                        "column": cell.column,
                    },
                )
                for sheet in workbook.worksheets
                for row in sheet.iter_rows()
                for cell in row
                if isinstance(cell.value, str) and cell.value
            ]
            sheet_names = list(workbook.sheetnames)
        finally:
            workbook.close()
        return ExtractedDocument(
            source=str(path),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            blocks=tuple(blocks),
            metadata={"sheets": sheet_names},
        )


def _words_to_text(words: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """Join PDF words into text while recording their character spans."""
    parts: list[str] = []
    spans: list[dict[str, Any]] = []
    cursor = 0
    last_top: float | None = None

    for word in words:
        top = float(word["top"])
        if last_top is not None and abs(top - last_top) > 2:
            parts.append("\n")
            cursor += 1
        elif parts:
            parts.append(" ")
            cursor += 1

        start = cursor
        text = str(word["text"])
        parts.append(text)
        cursor += len(text)
        spans.append(
            {
                "text": text,
                "x0": float(word["x0"]),
                "x1": float(word["x1"]),
                "top": top,
                "bottom": float(word["bottom"]),
                "start": start,
                "end": cursor,
            }
        )
        last_top = top

    return "".join(parts), spans


class PdfExtractor(DocumentExtractor):
    """PDF extractor using pdfplumber word coordinates."""

    def extract(self, path: str | Path) -> ExtractedDocument:
        try:
            import pdfplumber
        except ImportError as err:  # pragma: no cover - optional extra
            raise ImportError("PDF support requires pdfplumber. Install 'readi-privacy[documents]'.") from err

        blocks: list[TextBlock] = []
        with pdfplumber.open(str(path)) as pdf:
            for page_number, page in enumerate(pdf.pages, start=1):
                text, words = _words_to_text(page.extract_words())
                blocks.append(
                    TextBlock(
                        text=text,
                        page=page_number,
                        metadata={
                            "kind": "page",
                            "words": words,
                            "width": float(page.width),
                            "height": float(page.height),
                        },
                    )
                )
        return ExtractedDocument(
            source=str(path),
            media_type="application/pdf",
            blocks=tuple(blocks),
            metadata={"pages": len(blocks)},
        )


_EXTRACTORS: dict[str, type[DocumentExtractor]] = {
    ".txt": TextExtractor,
    ".md": TextExtractor,
    ".eml": EmailExtractor,
    ".docx": DocxExtractor,
    ".pptx": PptxExtractor,
    ".xlsx": XlsxExtractor,
    ".pdf": PdfExtractor,
}


def supported_suffixes() -> tuple[str, ...]:
    """Return the file suffixes supported by the extractor registry."""
    return tuple(sorted(_EXTRACTORS))


def extractor_for(path: str | Path) -> DocumentExtractor:
    """Return an extractor for ``path`` based on its suffix."""
    suffix = Path(path).suffix.lower()
    if suffix not in _EXTRACTORS:
        raise UnsupportedDocumentError(f"Unsupported document type: {suffix or '<none>'}")
    return _EXTRACTORS[suffix]()


def extract_document(path: str | Path) -> ExtractedDocument:
    """Extract a document using the registered extractor for its suffix."""
    return extractor_for(path).extract(path)
