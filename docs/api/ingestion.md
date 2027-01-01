# ingestion

Optional `documents` extra: extract text and structure from PDF, DOCX, PPTX,
XLSX, EML and plain-text files, redact detected entities, and write
native-format redacted copies.

::: risk_assessment.ingestion.models

::: risk_assessment.ingestion.extractors

::: risk_assessment.ingestion.redactor

::: risk_assessment.ingestion.batch

## Usage

```python
from risk_assessment.ingestion import extract_document, redact_file

document = extract_document("contract.pdf")
print(document.text)

result = redact_file("contract.pdf", "contract.redacted.pdf")
print(result.masked_text)
```

Batch processing with per-document error reporting:

```python
from risk_assessment.ingestion import redact_path

result = redact_path("./incoming", "./redacted")
for document in result.documents:
    print(document.source, len(document.findings))
for error in result.errors:
    print(error.path, error.error)
```

CLI:

```bash
readi ingest redact ./incoming -o ./redacted --action redact --json
```

## Format support

| Format | Extraction | Redacted output |
| --- | --- | --- |
| PDF | Text with word coordinates | New PDF with redacted regions blacked out, or tag/synthetic replacements drawn at original positions |
| DOCX | Paragraphs, tables, hyperlinks, embedded images | Structure-preserving DOCX; embedded images redacted through the image module |
| PPTX | Slide text, tables, grouped shapes, embedded images | Structure-preserving PPTX; embedded images redacted |
| XLSX | Cells with sheet/row/column metadata | Structure-preserving XLSX |
| EML | Headers metadata, text/plain and HTML bodies, image attachments | EML with redacted body parts |
| TXT/Markdown | Full text | Redacted text |

Audio/ASR extraction with timestamp-aligned redaction is a planned
follow-on phase. Image redaction requires the `image` extra in addition to
`documents`.

## Reports

`RedactedDocument.to_dict()` and `BatchResult.to_dict()` omit original matched
text by default (`"text": null` in each finding) so JSON reports are safe to
ship. Pass `include_text=True` when the original values are explicitly needed.
The masked replacement is always included as `replacement`.

## Limitations

- PDF redaction draws non-sensitive words at their original coordinates and
  blacks out sensitive word regions (or draws tag/synthetic replacements).
  Complex fonts, right-to-left text and multi-column layouts may need manual
  review.
- Office redaction preserves document structure but replaces text at the
  paragraph/cell level, so mixed formatting within a paragraph may be
  flattened.
- Embedded-image redaction is supported for DOCX and PPTX media; PDF image
  redaction is not yet implemented.