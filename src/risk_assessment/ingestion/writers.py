"""Format-specific writers for redacted documents."""

from __future__ import annotations

import html
import io
import zipfile
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from risk_assessment.ingestion.extractors import UnsupportedDocumentError, iter_pptx_paragraphs
from risk_assessment.ingestion.models import DocumentFinding, ExtractedDocument


def _set_paragraph_text(paragraph: Any, text: str) -> None:
    if paragraph.runs:
        paragraph.runs[0].text = text
        for run in paragraph.runs[1:]:
            run.text = ""
    else:
        paragraph.add_run(text)


def _docx_runs(paragraph: Any) -> list[Any]:
    """Return runs that contribute to ``paragraph.text``, including hyperlinks."""
    from docx.oxml.ns import qn
    from docx.text.run import Run

    runs: list[Any] = []
    for child in paragraph._p.xpath("w:r | w:hyperlink"):
        if child.tag == qn("w:r"):
            runs.append(Run(child, paragraph))
        else:
            runs.extend(Run(run, paragraph) for run in child.xpath(".//w:r"))
    return runs


def _set_docx_paragraph_text(paragraph: Any, text: str) -> None:
    runs = _docx_runs(paragraph)
    if runs:
        runs[0].text = text
        for run in runs[1:]:
            run.text = ""
    else:
        paragraph.add_run(text)


def _write_eml(document: ExtractedDocument, masked_blocks: list[str], output_path: Path) -> None:
    message = BytesParser(policy=policy.default).parsebytes(Path(document.source).read_bytes())
    index = 0
    for part in message.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type()
        filename = part.get_filename()
        if content_type == "text/plain" and not filename:
            part.set_content(masked_blocks[index])
            index += 1
        elif content_type == "text/html" and not filename:
            part.set_content(html.escape(masked_blocks[index]), subtype="html")
            index += 1
    output_path.write_bytes(message.as_bytes())


def _write_docx(document: ExtractedDocument, masked_blocks: list[str], output_path: Path) -> None:
    from docx import Document

    doc = Document(document.source)
    index = 0
    for paragraph in doc.paragraphs:
        if paragraph.text:
            _set_docx_paragraph_text(paragraph, masked_blocks[index])
            index += 1
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text:
                    if cell.paragraphs:
                        _set_docx_paragraph_text(cell.paragraphs[0], masked_blocks[index])
                        for extra in cell.paragraphs[1:]:
                            _set_docx_paragraph_text(extra, "")
                    else:
                        cell.text = masked_blocks[index]
                    index += 1
    doc.save(str(output_path))


def _write_pptx(document: ExtractedDocument, masked_blocks: list[str], output_path: Path) -> None:
    from pptx import Presentation

    presentation = Presentation(document.source)
    index = 0
    for slide_index, slide in enumerate(presentation.slides):
        for _, paragraph in iter_pptx_paragraphs(slide.shapes, slide_index):
            text = "".join(run.text for run in paragraph.runs) or paragraph.text
            if text:
                _set_paragraph_text(paragraph, masked_blocks[index])
                index += 1
    presentation.save(str(output_path))


def _write_xlsx(document: ExtractedDocument, masked_blocks: list[str], output_path: Path) -> None:
    from openpyxl import load_workbook

    workbook = load_workbook(document.source)
    try:
        index = 0
        for sheet in workbook.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and cell.value:
                        cell.value = masked_blocks[index]
                        index += 1
        workbook.save(output_path)
    finally:
        workbook.close()


def _draw_pdf_word(pdf_canvas: Any, word: dict[str, Any], height: float, text: str) -> None:
    x0 = float(word["x0"])
    bottom = float(word["bottom"])
    top = float(word["top"])
    font_size = max(4.0, min(12.0, bottom - top))
    pdf_canvas.setFillColorRGB(0, 0, 0)
    pdf_canvas.setFont("Helvetica", font_size)
    pdf_canvas.drawString(x0, height - bottom, text)


def _blackout_pdf_word(pdf_canvas: Any, word: dict[str, Any], height: float) -> None:
    x0 = float(word["x0"])
    x1 = float(word["x1"])
    bottom = float(word["bottom"])
    top = float(word["top"])
    pdf_canvas.setFillColorRGB(0, 0, 0)
    pdf_canvas.rect(x0, height - bottom, max(1.0, x1 - x0), max(1.0, bottom - top), fill=1, stroke=0)


def _write_pdf(
    document: ExtractedDocument,
    masked_blocks: list[str],
    findings: tuple[DocumentFinding, ...],
    output_path: Path,
    *,
    action: str = "redact",
) -> None:
    try:
        import pdfplumber
        from reportlab.pdfgen import canvas
    except ImportError as err:  # pragma: no cover - optional extra
        raise ImportError(
            "PDF redaction requires pdfplumber and reportlab. Install 'readi-privacy[documents]'."
        ) from err

    findings_by_block: dict[int, list[tuple[int, DocumentFinding]]] = {}
    for finding_index, finding in enumerate(findings):
        findings_by_block.setdefault(finding.block_index, []).append((finding_index, finding))

    with pdfplumber.open(document.source) as pdf:
        pages = [(float(page.width), float(page.height)) for page in pdf.pages]

    pdf_canvas = canvas.Canvas(str(output_path), pagesize=pages[0] if pages else (612, 792))
    for page_index, (width, height) in enumerate(pages):
        pdf_canvas.setPageSize((width, height))
        block_findings = findings_by_block.get(page_index, [])
        block = document.blocks[page_index] if page_index < len(document.blocks) else None
        words = block.metadata.get("words", []) if block is not None else []
        rendered_findings: set[int] = set()
        for word in words:
            start = word.get("start")
            end = word.get("end")
            overlapping = [
                (finding_index, finding)
                for finding_index, finding in block_findings
                if start is not None and end is not None and start < finding.end and end > finding.start
            ]
            if not overlapping:
                _draw_pdf_word(pdf_canvas, word, height, str(word["text"]))
                continue
            if action == "redact":
                _blackout_pdf_word(pdf_canvas, word, height)
                continue
            finding_index, finding = overlapping[0]
            if finding_index in rendered_findings:
                continue
            rendered_findings.add(finding_index)
            if finding.replacement is None:
                _blackout_pdf_word(pdf_canvas, word, height)
            elif finding.replacement:
                _draw_pdf_word(pdf_canvas, word, height, finding.replacement)
        pdf_canvas.showPage()
    pdf_canvas.save()


def write_redacted(
    document: ExtractedDocument,
    masked_blocks: list[str],
    findings: tuple[DocumentFinding, ...],
    output_path: str | Path,
    *,
    action: str = "redact",
) -> None:
    """Write a redacted document in its native format."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    suffix = Path(document.source).suffix.lower()

    if suffix in {".txt", ".md"}:
        output_path.write_text("\n".join(masked_blocks), encoding="utf-8")
    elif suffix == ".eml":
        _write_eml(document, masked_blocks, output_path)
    elif suffix == ".docx":
        _write_docx(document, masked_blocks, output_path)
    elif suffix == ".pptx":
        _write_pptx(document, masked_blocks, output_path)
    elif suffix == ".xlsx":
        _write_xlsx(document, masked_blocks, output_path)
    elif suffix == ".pdf":
        _write_pdf(document, masked_blocks, findings, output_path, action=action)
    else:
        raise UnsupportedDocumentError(f"Unsupported output type: {suffix}")


def redact_embedded_images(path: str | Path, image_redactor: Any) -> int:
    """Replace images embedded in a DOCX/PPTX with redacted versions.

    Returns the number of images replaced.  The file is rewritten atomically.
    """
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix not in {".docx", ".pptx"}:
        return 0

    prefixes = ("word/media/",) if suffix == ".docx" else ("ppt/media/",)
    replaced = 0
    temporary = path.with_suffix(path.suffix + ".tmp")

    try:
        with zipfile.ZipFile(path) as source, zipfile.ZipFile(temporary, "w") as target:
            for item in source.infolist():
                data = source.read(item.filename)
                if item.filename.startswith(prefixes) and image_redactor is not None:
                    result = image_redactor.redact(data)
                    data = _encode_like(data, result.image)
                    replaced += 1
                target.writestr(item, data)
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return replaced


def _encode_like(original: bytes, array: Any) -> bytes:
    """Encode a redacted numpy image using the original image format."""
    from PIL import Image

    with Image.open(io.BytesIO(original)) as image:
        image_format = image.format or "PNG"
    output = io.BytesIO()
    redacted = Image.fromarray(array)
    if image_format.upper() in {"JPEG", "JPG"}:
        redacted = redacted.convert("RGB")
    redacted.save(output, format=image_format)
    return output.getvalue()
