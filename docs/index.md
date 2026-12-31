# READI — Risk Evaluation and De-Identification

<p align="center">
  <img src="assets/readi-logo.svg" width="420" alt="READI — Risk Evaluation and De-Identification">
</p>

READI is a toolkit for data privacy risk assessment and de-identification in
Python-based ML pipelines. It augments the
[IBM Data Privacy Toolkit](https://github.com/IBM/data-privacy-toolkit) with
state-of-the-art detection of personal and sensitive information in
unstructured documents.

<p align="center">
  <img src="assets/readi-flow.svg" width="920" alt="READI workflow: detect sensitive data, mitigate it, and assess residual risk">
</p>

## Features

- **Advanced PII detection** across structured and unstructured data
- **Anonymization** with k-Anonymity, l-Diversity and t-Closeness constraints
- **Masking actions** for free text (redaction, tagging, hashing)
- **Image and DICOM redaction** with optional OCR and header scrubbing
- **Reversible pseudonymization** with an encrypted vault and audited,
  authorized re-identification
- **REST API** for remote processing (optional `rest` extra)
- **LLM ingestion adapters** for LangChain and LlamaIndex that redact before
  embedding (optional `llm` extra)
- **OpenAI-compatible privacy gateway** with reversible pseudonymization and
  streaming response handling (optional `gateway` extra)
- **Custom recognizer SDK** with regex, dictionary, checksum and NER
  adapters, declarative JSON/YAML definitions, and entry-point discovery
- **Secrets and credential detection** for source code and configuration
  data, with regex, entropy and validation hooks
- **Database and warehouse PII discovery** with metadata and sampled-value
  classification, incremental scans, and DataHub/Amundsen tag export
  (optional `discovery` extra)
- **Authenticated multi-tenant API** with RBAC, tenant-scoped vaults and
  policies, rate limits, and audited re-identification (optional `security` extra)
- **Human review and active-learning loop** for detections, with immutable
  adjudication history and training-example export (optional `review` extra)
- **Document and multimodal ingestion** with PDF, Office and email
  extraction and structure-preserving redaction (optional `documents` extra)
- **Vulnerability discovery** (DUCC, FPVI, brute-force quasi-identifier search)
  and IPV identification-risk estimation
- **LLM memorization tests** with synthetic canaries, PII-regurgitation and
  verbatim-extraction probes, exposure metrics, and CI thresholds

## Installation

```bash
pip install readi-privacy
```

Optional extras: `rest` (FastAPI server), `llm` (LangChain/LlamaIndex
ingestion adapters), `presidio` (Microsoft Presidio analyzer integration),
`image` (OCR-backed image redaction), `dicom` (DICOM header and pixel
redaction), and `discovery` (SQLAlchemy database/warehouse PII discovery).

## Quick start

```python
from risk_assessment.readi.analyzer import READIAnalyzer

analyzer = READIAnalyzer()
entities = analyzer.detect("My name is John Doe and my email is john@example.com")
```

<p align="center">
  <img src="assets/quickstart-preview.png" width="720" alt="Terminal preview of the READI quickstart detecting and masking PII">
</p>

Start with the [five-minute quickstart](https://github.com/IBM/READI/blob/main/notebooks/example-quickstart.ipynb),
browse the [notebook gallery](notebooks.md) for complete walkthroughs, or see
the [API Reference](api/risk_assessment.md) for the full library surface.

## Support

- Apache License 2.0
- Partly supported by the Innovative Health Initiative (IHI JU, grant
  agreement no. 101172997 — SEARCH) and Horizon Europe (grant agreement
  no. 101298664 — RegulAIze)
