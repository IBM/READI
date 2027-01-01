<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logos/readi-logo-dark.png">
    <img src="assets/logos/readi-logo-light.png" width="420" alt="READI — Risk Evaluation and De-Identification">
  </picture>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/Apache-2.0"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13%20|%203.14-blue.svg" alt="Python"></a>
  <a href="https://github.com/IBM/READI/actions/workflows/ci.yml"><img src="https://github.com/IBM/READI/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/IBM/READI/actions/workflows/publish.yml"><img src="https://github.com/IBM/READI/actions/workflows/publish.yml/badge.svg" alt="Publish to PyPI"></a>
  <a href="https://pypi.org/project/readi-privacy/"><img src="https://img.shields.io/pypi/v/READI.svg" alt="PyPI"></a>
  <a href="https://github.com/astral-sh/uv"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json" alt="uv"></a>
  <a href="https://github.com/astral-sh/ruff"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff"></a>
</p>

> **The privacy engine for AI data pipelines** — detect, mitigate, and assess privacy risk in Python, from free text to tabular data.

READI is a pip-installable engine that slots into data and ML pipelines: find personal and sensitive information, apply de-identification, and quantify residual privacy risk. It descends from the [IBM Data Privacy Toolkit](https://github.com/IBM/data-privacy-toolkit) lineage and is built for modern compliance workflows (GDPR, HIPAA, EU AI Act) and AI model training pipelines.

<p align="center">
  <img src="docs/assets/readi-flow.svg" width="920" alt="READI workflow: detect sensitive data, mitigate it, and assess residual risk">
</p>

---

## ⚙️ What it does

### 1. Detect — find PII and PHI in text and tables

40+ identifier types across six locales (US, UK, IT, GR, JP + international) — SSN, IBAN, ICD-9/10/11, DEA numbers, credit cards, VIN, SWIFT and more — combined with pluggable NER extractors (Hugging Face transformers, spaCy, Microsoft Presidio) and relation-extraction filtering for messy clinical text.

```python
from risk_assessment.readi.analyzer import READIAnalyzer

analyzer = READIAnalyzer()  # PHI out of the box; use DetectionType.PII for PII
entities = analyzer.detect("John Doe can be reached at john.doe@example.com")
```

### 2. Mitigate — mask text, anonymize tables

For free text, a policy-driven masking framework (redaction, tagging, hashing,
format-preserving, and reversible pseudonymization):

```python
from risk_assessment.masking import cleanse_dataframe_field
from risk_assessment.masking.actions import format_preserving_redact, tagging_factory

policy = {"Email": tagging_factory(), "CreditCardNumber": format_preserving_redact}
cleaned = cleanse_dataframe_field(df, "notes", "./nlp_reports/", transformations=policy)
```

For screenshots, scans, and DICOM, the optional `image` and `dicom` extras add
OCR-backed pixel redaction and PS3.15-style header scrubbing. See
[Image redaction](docs/api/image.md) and [DICOM redaction](docs/api/dicom.md).

For documents, the `documents` extra extracts PDF, DOCX, PPTX, XLSX and EML
files and writes structure-preserving redacted copies, with optional
embedded-image OCR redaction. See
[Document ingestion](docs/api/ingestion.md).

For domain-specific detectors, `risk_assessment.recognizers` provides a
custom recognizer SDK with regex, dictionary, checksum and NER adapters,
context rules, allow/deny lists, confidence calibration, declarative
JSON/YAML definitions, and Python entry-point discovery. See
[Recognizers](docs/api/recognizers.md).

For source code and configuration, `risk_assessment.secrets` detects cloud
keys, API tokens, private keys, connection strings and dotenv assignments
using regex, entropy and validation hooks. Findings can be redacted directly
or selected in a Play policy with the `secrets` cue. See
[Secrets](docs/api/secrets.md).

For databases and warehouses, `risk_assessment.discovery` performs read-only
metadata and sampled-value PII discovery with schema/table filters,
incremental scan state, and DataHub/Amundsen tag export. See
[Database discovery](docs/api/discovery.md).

For large corpora, `risk_assessment.masking.partition` provides a
substrate-agnostic contract with ordering, per-partition error handling,
report aggregation, and pickle-safe worker jobs. See
[Partitioned masking](docs/api/partition.md).

When authorized re-identification is required, use the encrypted vault. The
vault key is read from `READI_VAULT_KEY`; access requires an explicit
authorizer and writes a JSONL audit trail.

```python
from risk_assessment.masking import (
    EncryptedFileVault,
    JsonlAccessLog,
    ReidentificationService,
    pseudonymize_factory,
)

vault = EncryptedFileVault("./vault.json")
policy = {"Email": pseudonymize_factory(vault)}


def authorizer(actor: str, purpose: str, pseudonym: str) -> bool:
    # Replace with a check against your authenticated identity/role context.
    return actor == "privacy-officer" and purpose == "data-correction"


service = ReidentificationService(
    vault=vault,
    authorizer=authorizer,
    access_log=JsonlAccessLog("./vault-access.jsonl"),
)
```

For tabular data, lattice-based anonymization with formal privacy constraints (k-anonymity, l-diversity, t-closeness) via Mondrian, OLA and FLASH:

```python
from risk_assessment.anonymization import KAnonymity, TCloseness
from risk_assessment.anonymization.mondrian import Mondrian, MondrianOptions

constraints = [KAnonymity(k=5), TCloseness(t=0.2)]
options = MondrianOptions(privacy_constraints=constraints)
anonymized_df, report = Mondrian(options).anonymize(df, column_information)
```

### 3. Assess risk — quantify what remains

Quasi-identifier discovery (DUCC, FPVI and brute-force search),
re-identification and uniqueness estimation, and information-loss metrics
that quantify the utility/privacy trade-off of every mitigation — the
analysis your DPIA and data-governance reviews need.

For model-level leakage, `risk_assessment.vulnerability.memorization` provides
synthetic canary insertion and exposure metrics, PII-regurgitation and
verbatim-extraction probes, per-entity leakage rates, and CI-friendly
threshold reports. See [Memorization tests](docs/api/memorization.md).

---

## 🚀 Installation

```bash
pip install readi-privacy
```

Or with [uv](https://docs.astral.sh/uv/) (10–100x faster): `uv pip install readi-privacy`. Requires Python 3.11+. Install from source with `pip install -e .` after cloning.

| Optional extra | What it adds |
|-------|-------------|
| `hf` | HuggingFace `transformers` and `torch` entity extractors & tokenizers |
| `spacy` | spaCy entity extractor, POS tagger, and tokenizer |
| `japanese` | MeCab + UniDic morphological tokenizer for Japanese text |
| `nlp` | All optional NLP/ML backends (`hf`, `spacy`, `japanese`) |
| `rest` | FastAPI server for the REST API below |
| `llm` | LangChain and LlamaIndex ingestion adapters that redact before embedding |
| `gateway` | OpenAI-compatible privacy gateway with reversible pseudonymization |
| `security` | Authenticated multi-tenant API with RBAC and vault governance |
| `review` | Human review queue and adjudication API for detections |
| `documents` | PDF, Office and email extraction with structure-preserving redaction |
| `presidio` | Microsoft Presidio analyzer integration |
| `discovery` | SQLAlchemy database/warehouse PII discovery with DataHub/Amundsen export |
| `discovery-postgres` / `discovery-mysql` | Discovery with the PostgreSQL / MySQL driver |
| `discovery-snowflake` / `discovery-bigquery` | Discovery with the Snowflake / BigQuery driver |
| `image` | OCR-backed image redaction (RapidOCR, ONNX Runtime, Pillow) |
| `dicom` | DICOM header and burned-in pixel redaction (pydicom); combine with `image` for OCR |
| `dp` | Differential-privacy statistics via diffprivlib (IBM Research) |
| `dev` | Development tools (pytest, ruff, ty, …) |

Combine freely: `pip install "readi-privacy[presidio,rest]"`.

The `llm` extra provides a LangChain `DocumentTransformer` and a LlamaIndex
`NodeParser` that redact documents before they are embedded or written to a
vector store. See [LLM ingestion](docs/api/llm.md).

---

## 🌐 REST API

For remote and service-oriented processing:

```bash
pip install 'readi-privacy[rest]'
uvicorn risk_assessment.entry_points.rest.api:app
```

```bash
curl -H 'Content-Type: application/json' \
     http://localhost:8000/detect_phi \
     --data-raw '{"text":"My text with email: john@gmail.com"}'
```

Streaming redaction (Server-Sent Events) accepts the text body incrementally
and emits redacted segments as soon as they are safe, followed by a final
authoritative report:

```bash
curl -N -X POST --data-binary @document.txt \
     'http://localhost:8000/redact_stream?action=redact&trailing_window=256'
```

`chunk` events carry redacted segments; the final `done` event carries the
full masked text and detection report. Chunk boundaries never split a
whitespace-delimited token or an entity that fits within `trailing_window`;
the `done` event is always authoritative.

For LLM traffic, the optional `gateway` extra provides an OpenAI-compatible
privacy gateway: requests are pseudonymized before leaving the trust
boundary and responses are deanonymized on the way back, including streaming
responses. See [Privacy gateway](docs/api/gateway.md).

For authenticated multi-tenant deployments, the `security` extra adds
API-key and JWT/OIDC authentication, role-based authorization, tenant-scoped
policy and vault namespaces, per-tenant rate limits, and audited
re-identification. See [Authenticated API](docs/api/auth.md).

For human-in-the-loop review, the `review` extra provides a queue API for
low-confidence or high-impact detections, with immutable adjudication history
and training-example export for custom recognizers. See
[Review queue](docs/api/review.md).

Interactive documentation is served at `http://localhost:8000/docs`.

---

## 📚 Documentation & tutorials

<p align="center">
  <img src="docs/assets/quickstart-preview.png" width="720" alt="Terminal preview of the READI quickstart detecting and masking PII">
</p>

- **Start here** — [five-minute quickstart](https://github.com/IBM/READI/blob/main/notebooks/example-quickstart.ipynb): detect PII, mask it with Play, and emit a compliance report
- **Notebook gallery** — [all 18 notebooks](https://ibm.github.io/READI/notebooks/) with required extras, runtime, and network notes
- **API reference** — hosted at [ibm.github.io/READI](https://ibm.github.io/READI/) (built with mkdocs; run `uv run mkdocs serve` for a local copy after installing the `dev` extras)
- **Docstrings** — every public module is documented (numpy style)

### Evaluation

Detection quality and utility preservation are evaluated with academic-grade benchmarks on public de-identification corpora; results will be published alongside the [research](#-research-publications--funding) below. READI's detection and anonymization components come from peer-reviewed work, and rigorous evaluation is a design requirement here — not an afterthought.

---

## 🤝 Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for code style, testing requirements, and the PR process. Development setup: `uv pip install -e ".[dev]"` then `pre-commit install`. Good first issues are marked on the [issue tracker](https://github.com/IBM/READI/issues).

---

## 📄 License

Apache License 2.0 — see [LICENSE](LICENSE).

---

## 🎓 Research, publications & funding

READI is built on years of privacy research at IBM, and its components are grounded in peer-reviewed work. If you use READI in academic work, cite the most relevant publication below, or the software itself:

```bibtex
@software{readi_ibm,
  title        = {READI: Risk Evaluation and De-Identification},
  author       = {Stefano Braghin and Liubov Nedoshivina and Anisa Halimi and Naoise Holohan and Kieran Fraser},
  year         = {2025},
  url          = {https://github.com/IBM/READI}
}
```

For unstructured document de-identification specifically, prefer:

```bibtex
@article{nedoshivina2024pragmatic,
  title   = {Pragmatic De-Identification of Cross-Domain Unstructured Documents: A Utility-Preserving Approach with Relation Extraction Filtering},
  author  = {Liubov Nedoshivina and Anisa Halimi and Joa Bettencourt-Silva and Stefano Braghin},
  journal = {AMIA Summits on Translational Science Proceedings},
  volume  = {2024},
  pages   = {85},
  year    = {2024}
}
```

**Key publications**

1. **Nedoshivina, L., Halimi, A., Bettencourt-Silva, J., & Braghin, S.** (2024). *Pragmatic De-Identification of Cross-Domain Unstructured Documents: A Utility-Preserving Approach with Relation Extraction Filtering.* AMIA Summits on Translational Science Proceedings, 2024, 85.

2. **Pachilakis, M., Antonatos, S., Levacher, K., & Braghin, S.** (2020). *PrivLeAD: Privacy Leakage Detection on the Web.* Intelligent Systems and Applications. IntelliSys 2020. Advances in Intelligent Systems and Computing, vol 1250. Springer, Cham. [DOI: 10.1007/978-3-030-55180-3_32](https://doi.org/10.1007/978-3-030-55180-3_32)

3. **Braghin, S., Bettencourt-Silva, J. H., Levacher, K., & Antonatos, S.** (2019). *An Extensible De-Identification Framework for Privacy Protection of Unstructured Health Information: Creating Sustainable Privacy Infrastructures.* MEDINFO 2019: Health and Wellbeing e-Networks for All (pp. 1140-1144). IOS Press. [DOI: 10.3233/SHTI190404](https://doi.org/10.3233/SHTI190404)

4. **Antonatos, S., Braghin, S., Holohan, N., Gkoufas, Y., & Mac Aonghusa, P.** (2018). *PRIMA: An End-to-End Framework for Privacy at Scale.* 2018 IEEE 34th International Conference on Data Engineering (ICDE), pp. 1531-1542. [DOI: 10.1109/ICDE.2018.00171](https://doi.org/10.1109/ICDE.2018.00171)

5. **Gkoulalas-Divanis, A., & Braghin, S.** (2016). *IPV: A system for identifying privacy vulnerabilities in datasets.* IBM Journal of Research and Development, vol. 60, no. 4, pp. 14:1-14:10. [DOI: 10.1147/JRD.2016.2576818](https://doi.org/10.1147/JRD.2016.2576818)

6. **Gkoulalas-Divanis, A., Braghin, S., & Antonatos, S.** (2016). *FPVI: A scalable method for discovering privacy vulnerabilities in microdata.* 2016 IEEE International Smart Cities Conference (ISC2), pp. 1-8. [DOI: 10.1109/ISC2.2016.7580849](https://doi.org/10.1109/ISC2.2016.7580849)

7. **Gkoulalas-Divanis, A., & Braghin, S.** (2015). *Efficient algorithms for identifying privacy vulnerabilities.* 2015 IEEE First International Smart Cities Conference (ISC2), pp. 1-8. [DOI: 10.1109/ISC2.2015.7366170](https://doi.org/10.1109/ISC2.2015.7366170)

**Funding** — this project is partly supported by the Innovative Health Initiative Joint Undertaking (IHI JU) under Grant Agreement No. 101172997 – SEARCH, and by the European Union's Horizon research and innovation programme under Grant Agreement No. 101298664 - RegulAIze.

---

## 💬 Support & Community

- 🐛 **Issues**: [GitHub Issues](https://github.com/IBM/READI/issues)
- 💡 **Discussions**: [GitHub Discussions](https://github.com/IBM/READI/discussions)
- 📧 **Contact**: For enterprise support, please contact the IBM Research team

---

<div align="center">

**Built with ❤️ by IBM Research**

[Documentation](./docs) • [Tutorials](./notebooks) • [Contributing](CONTRIBUTING.md) • [License](LICENSE)

</div>
