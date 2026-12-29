"""Tests for document ingestion and redaction."""

from __future__ import annotations

import json
import zipfile
from email.message import EmailMessage
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from risk_assessment.classification.unstructured import Entity
from risk_assessment.ingestion import (
    UnsupportedDocumentError,
    extract_document,
    extractor_for,
    redact_file,
    redact_path,
)
from risk_assessment.ingestion.redactor import DocumentRedactor


class StubDetector:
    """Deterministic detector double."""

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.mapping = mapping or {"alice@example.com": "Email", "Alice": "Person"}

    def __call__(self, text: str) -> list[Entity]:
        entities = []
        for value, entity_type in self.mapping.items():
            start = text.find(value)
            if start >= 0:
                entities.append(
                    Entity(
                        start=start,
                        end=start + len(value),
                        entity_type=entity_type,
                        source=frozenset({"stub"}),
                        confidence=0.99,
                    )
                )
        return entities


class FakeImageRedactor:
    """Image redactor double returning a black image."""

    def redact(self, image):
        return type("Result", (), {"image": np.zeros((10, 20, 3), dtype=np.uint8)})()


class FailingImageRedactor:
    """Image redactor double that always fails."""

    def redact(self, image):
        raise RuntimeError("OCR failed")


def _add_hyperlink(paragraph, text: str, url: str) -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    relationship_id = paragraph.part.relate_to(
        url,
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        is_external=True,
    )
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), relationship_id)
    run = OxmlElement("w:r")
    text_element = OxmlElement("w:t")
    text_element.text = text
    run.append(text_element)
    hyperlink.append(run)
    paragraph._p.append(hyperlink)


@pytest.fixture()
def detector() -> StubDetector:
    return StubDetector()


class TestTextExtraction:
    def test_txt_round_trip(self, tmp_path: Path, detector):
        source = tmp_path / "note.txt"
        source.write_text("Contact alice@example.com", encoding="utf-8")
        output = tmp_path / "note.redacted.txt"

        document = extract_document(source)
        assert document.text == "Contact alice@example.com"

        result = redact_file(source, output, detector=detector)

        assert result.masked_text == "Contact XXX"
        assert output.read_text(encoding="utf-8") == "Contact XXX"
        assert result.findings[0].entity_type == "Email"

    def test_unsupported_suffix(self, tmp_path: Path):
        source = tmp_path / "file.xyz"
        source.write_text("data", encoding="utf-8")

        with pytest.raises(UnsupportedDocumentError):
            extractor_for(source)


class TestOfficeDocuments:
    def test_docx_paragraphs_and_tables(self, tmp_path: Path, detector):
        from docx import Document

        source = tmp_path / "document.docx"
        document = Document()
        document.add_paragraph("Contact alice@example.com")
        table = document.add_table(rows=1, cols=1)
        table.cell(0, 0).text = "Alice"
        document.save(str(source))
        output = tmp_path / "document.redacted.docx"

        result = redact_file(source, output, detector=detector)

        assert result.masked_text == "Contact XXX\nXXX"
        redacted = Document(str(output))
        assert redacted.paragraphs[0].text == "Contact XXX"
        assert redacted.tables[0].cell(0, 0).text == "XXX"

    def test_docx_hyperlink_is_redacted(self, tmp_path: Path, detector):
        from docx import Document

        source = tmp_path / "hyperlink.docx"
        document = Document()
        paragraph = document.add_paragraph("Contact ")
        _add_hyperlink(paragraph, "alice@example.com", "mailto:alice@example.com")
        document.save(str(source))
        output = tmp_path / "hyperlink.redacted.docx"

        result = redact_file(source, output, detector=detector)

        assert result.masked_text == "Contact XXX"
        redacted = Document(str(output))
        assert redacted.paragraphs[0].text == "Contact XXX"
        assert "alice@example.com" not in redacted.paragraphs[0].text

    def test_docx_embedded_image_redaction(self, tmp_path: Path, detector):
        from docx import Document

        image_path = tmp_path / "pixel.png"
        Image.new("RGB", (20, 10), color="white").save(image_path)

        source = tmp_path / "with-image.docx"
        document = Document()
        document.add_paragraph("Contact alice@example.com")
        document.add_picture(str(image_path))
        document.save(str(source))
        output = tmp_path / "with-image.redacted.docx"

        redact_file(source, output, detector=detector, image_redactor=FakeImageRedactor())

        with zipfile.ZipFile(source) as original_zip, zipfile.ZipFile(output) as redacted_zip:
            media = [name for name in original_zip.namelist() if name.startswith("word/media/")]
            assert media
            assert any(original_zip.read(name) != redacted_zip.read(name) for name in media)

    def test_pptx_text(self, tmp_path: Path, detector):
        from pptx import Presentation
        from pptx.util import Inches

        source = tmp_path / "slides.pptx"
        presentation = Presentation()
        slide = presentation.slides.add_slide(presentation.slide_layouts[6])
        box = slide.shapes.add_textbox(Inches(1), Inches(1), Inches(4), Inches(1))
        box.text_frame.text = "Email alice@example.com"
        presentation.save(str(source))
        output = tmp_path / "slides.redacted.pptx"

        result = redact_file(source, output, detector=detector)

        assert result.masked_text == "Email XXX"
        redacted = Presentation(str(output))
        texts = [
            run.text
            for slide in redacted.slides
            for shape in slide.shapes
            if getattr(shape, "has_text_frame", False)
            for paragraph in shape.text_frame.paragraphs
            for run in paragraph.runs
        ]
        assert "Email XXX" in texts

    def test_pptx_table_cells(self, tmp_path: Path, detector):
        from pptx import Presentation
        from pptx.util import Inches

        source = tmp_path / "table.pptx"
        presentation = Presentation()
        slide = presentation.slides.add_slide(presentation.slide_layouts[6])
        table = slide.shapes.add_table(1, 1, Inches(1), Inches(1), Inches(4), Inches(1)).table
        table.cell(0, 0).text = "alice@example.com"
        presentation.save(str(source))
        output = tmp_path / "table.redacted.pptx"

        result = redact_file(source, output, detector=detector)

        assert result.masked_text == "XXX"
        redacted = Presentation(str(output))
        texts = [
            cell.text
            for shape in redacted.slides[0].shapes
            if getattr(shape, "has_table", False)
            for row in shape.table.rows
            for cell in row.cells
        ]
        assert texts == ["XXX"]

    def test_xlsx_cells(self, tmp_path: Path, detector):
        from openpyxl import Workbook, load_workbook

        source = tmp_path / "book.xlsx"
        workbook = Workbook()
        sheet = workbook.active
        sheet["A1"] = "alice@example.com"
        sheet["A2"] = "Alice"
        workbook.save(source)
        output = tmp_path / "book.redacted.xlsx"

        result = redact_file(source, output, detector=detector)

        assert result.masked_text == "XXX\nXXX"
        redacted = load_workbook(output)
        assert redacted.active["A1"].value == "XXX"
        assert redacted.active["A2"].value == "XXX"


class TestEmailAndPdf:
    def test_eml_body(self, tmp_path: Path, detector):
        message = EmailMessage()
        message["Subject"] = "Hello"
        message["From"] = "sender@example.com"
        message["To"] = "recipient@example.com"
        message.set_content("Contact alice@example.com")
        source = tmp_path / "message.eml"
        source.write_bytes(message.as_bytes())
        output = tmp_path / "message.redacted.eml"

        result = redact_file(source, output, detector=detector)

        assert "alice@example.com" not in result.masked_text
        assert "XXX" in result.masked_text
        assert "alice@example.com" not in output.read_text(encoding="utf-8")
        assert "XXX" in output.read_text(encoding="utf-8")

    def test_pdf_layout_redaction(self, tmp_path: Path, detector):
        from reportlab.pdfgen import canvas

        source = tmp_path / "document.pdf"
        pdf = canvas.Canvas(str(source))
        pdf.drawString(72, 720, "Contact alice@example.com")
        pdf.save()
        output = tmp_path / "document.redacted.pdf"

        result = redact_file(source, output, detector=detector)

        assert result.findings
        assert output.exists()
        assert "alice@example.com" not in result.masked_text

        import pdfplumber

        with pdfplumber.open(output) as redacted:
            text = "\n".join(page.extract_text() or "" for page in redacted.pages)
        assert "alice@example.com" not in text
        assert "Contact" in text

    def test_pdf_tag_action_writes_replacement(self, tmp_path: Path, detector):
        from reportlab.pdfgen import canvas

        source = tmp_path / "tag.pdf"
        pdf = canvas.Canvas(str(source))
        pdf.drawString(72, 720, "Contact alice@example.com")
        pdf.save()
        output = tmp_path / "tag.redacted.pdf"

        result = redact_file(source, output, detector=detector, action="tag")

        assert result.masked_text == "Contact EMAIL-1"
        import pdfplumber

        with pdfplumber.open(output) as redacted:
            text = "\n".join(page.extract_text() or "" for page in redacted.pages)
        assert "alice@example.com" not in text
        assert "EMAIL-1" in text
        assert "Contact" in text


class TestBatch:
    def test_directory_with_malformed_document(self, tmp_path: Path, detector):
        source_dir = tmp_path / "input"
        source_dir.mkdir()
        (source_dir / "good.txt").write_text("alice@example.com", encoding="utf-8")
        (source_dir / "bad.pdf").write_bytes(b"not a pdf")
        output_dir = tmp_path / "output"

        result = redact_path(source_dir, output_dir, detector=detector)

        assert len(result.documents) == 1
        assert result.documents[0].masked_text == "XXX"
        assert len(result.errors) == 1
        assert result.errors[0].path.endswith("bad.pdf")
        assert (output_dir / "good.txt").read_text(encoding="utf-8") == "XXX"

    def test_batch_result_json(self, tmp_path: Path, detector):
        source = tmp_path / "note.txt"
        source.write_text("alice@example.com", encoding="utf-8")

        result = redact_path(source, tmp_path / "out", detector=detector)
        payload = json.loads(json.dumps(result.to_dict()))

        assert payload["total"] == 1
        assert payload["failed"] == 0
        assert payload["documents"][0]["findings"][0]["entity_type"] == "Email"
        assert payload["documents"][0]["findings"][0]["text"] is None
        assert payload["documents"][0]["findings"][0]["replacement"] == "XXX"
        assert "alice@example.com" not in json.dumps(payload)

    def test_json_report_can_include_original_text(self, tmp_path: Path, detector):
        source = tmp_path / "note.txt"
        source.write_text("alice@example.com", encoding="utf-8")

        result = redact_path(source, tmp_path / "out", detector=detector)
        payload = result.to_dict(include_text=True)

        assert payload["documents"][0]["findings"][0]["text"] == "alice@example.com"

    def test_cli_json_omits_original_text(self, tmp_path: Path, detector, monkeypatch, capsys):
        from risk_assessment.cli.main import main
        from risk_assessment.ingestion.redactor import AnalyzerDetector

        monkeypatch.setattr(AnalyzerDetector, "__call__", lambda self, text: detector(text))
        source = tmp_path / "note.txt"
        source.write_text("alice@example.com", encoding="utf-8")

        assert main(["ingest", "redact", str(source), "--json"]) == 0
        output = capsys.readouterr().out

        assert "alice@example.com" not in output
        assert '"text": null' in output
        assert '"replacement": "XXX"' in output

    def test_failed_image_redaction_leaves_no_output(self, tmp_path: Path, detector):
        from docx import Document

        image_path = tmp_path / "pixel.png"
        Image.new("RGB", (20, 10), color="white").save(image_path)
        source = tmp_path / "with-image.docx"
        document = Document()
        document.add_paragraph("Contact alice@example.com")
        document.add_picture(str(image_path))
        document.save(str(source))
        output = tmp_path / "with-image.redacted.docx"

        with pytest.raises(RuntimeError, match="OCR failed"):
            redact_file(source, output, detector=detector, image_redactor=FailingImageRedactor())

        assert not output.exists()
        assert list(tmp_path.glob(".*.docx")) == []

    def test_current_directory_input(self, tmp_path: Path, detector, monkeypatch):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "note.txt").write_text("alice@example.com", encoding="utf-8")

        result = redact_path(Path(), detector=detector)

        output = tmp_path.parent / f"{tmp_path.name}-redacted" / "note.txt"
        assert result.errors == ()
        assert output.read_text(encoding="utf-8") == "XXX"

    def test_single_file_output_path(self, tmp_path: Path, detector):
        source = tmp_path / "note.txt"
        source.write_text("alice@example.com", encoding="utf-8")
        output = tmp_path / "custom.txt"

        result = redact_path(source, output, detector=detector)

        assert output.read_text(encoding="utf-8") == "XXX"
        assert result.documents[0].output_path == str(output)
