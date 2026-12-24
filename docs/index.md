# READI — Risk Evaluation and De-Identification

<p align="center">
  <img src="assets/readi-logo.svg" width="420" alt="READI — Risk Evaluation and De-Identification">
</p>

READI is a toolkit for data privacy risk assessment and de-identification in
Python-based ML pipelines. It augments the
[IBM Data Privacy Toolkit](https://github.com/IBM/data-privacy-toolkit) with
state-of-the-art detection of personal and sensitive information in
unstructured documents.

## Features

- **Advanced PII detection** across structured and unstructured data
- **Anonymization** with k-Anonymity, l-Diversity and t-Closeness constraints
- **Masking actions** for free text (redaction, tagging, hashing)
- **Image and DICOM redaction** with optional OCR and header scrubbing
- **Reversible pseudonymization** with an encrypted vault and audited,
  authorized re-identification
- **REST API** for remote processing (optional `rest` extra)
- **Vulnerability discovery** (DUCC, brute-force quasi-identifier search)

## Installation

```bash
pip install readi-privacy
```

Optional extras: `rest` (FastAPI server), `presidio` (Microsoft Presidio
analyzer integration), `image` (OCR-backed image redaction), and `dicom`
(DICOM header and pixel redaction).

## Quick start

```python
from risk_assessment.readi.analyzer import READIAnalyzer

analyzer = READIAnalyzer()
entities = analyzer.detect("My name is John Doe and my email is john@example.com")
```

See the [notebooks](https://github.com/IBM/READI/tree/main/notebooks) for
complete walkthroughs of classification, masking and anonymization, and the
[API Reference](api/risk_assessment.md) for the full library surface.

## Support

- Apache License 2.0
- Partly supported by the Innovative Health Initiative (IHI JU, grant
  agreement no. 101172997 — SEARCH) and Horizon Europe (grant agreement
  no. 101298664 — RegulAIze)
