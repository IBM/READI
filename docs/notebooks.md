# Notebook gallery

READI's notebooks are executable examples with saved outputs. Start with the
[five-minute quickstart](https://github.com/IBM/READI/blob/main/notebooks/example-quickstart.ipynb),
then pick a workflow below.

## Running the notebooks

Install the project with the extras listed for the notebook, then launch
Jupyter from the repository root:

```bash
uv pip install -e ".[dev]"
uv run jupyter lab notebooks/example-quickstart.ipynb
```

For example, the Polars notebook needs `uv pip install -e ".[dev,polars]"`.
Notebooks that use external datasets or model downloads say so in the table.

## Start here

| Notebook | What it covers | Extras | Data and runtime |
|---|---|---|---|
| [Five-minute quickstart](https://github.com/IBM/READI/blob/main/notebooks/example-quickstart.ipynb) | Detect PII, mask with Play, emit a compliance report | None | Synthetic text; first run may fetch NLTK resources |

## Core workflows

| Notebook | What it covers | Extras | Data and runtime |
|---|---|---|---|
| [Structured classification](https://github.com/IBM/READI/blob/main/notebooks/example-structured-data-classification.ipynb) | DataFrame classification, detection reports, custom `RegexIdentifier` | None | Local synthetic CSV; no network |
| [Unstructured classification](https://github.com/IBM/READI/blob/main/notebooks/example-unstructured-data-classification.ipynb) | `READIAnalyzer`, DRL, spaCy, custom extractors, aggregation | None | Hugging Face dataset and spaCy models; network required |
| [Structured masking](https://github.com/IBM/READI/blob/main/notebooks/example-structured-data-masking.ipynb) | Type-driven policies, redaction, tagging, random and synthetic substitution | None | Local synthetic CSV; no network |
| [Unstructured masking](https://github.com/IBM/READI/blob/main/notebooks/example-unstructured-masking.ipynb) | PII_NO_MODEL, masking actions, encrypted vault, audited re-identification | None | Synthetic text; first run may fetch NLTK resources |
| [Tabular anonymization](https://github.com/IBM/READI/blob/main/notebooks/example-data-anonymization.ipynb) | Mondrian, OLA, FLASH, k-anonymity, distinct/entropy l-diversity, t-closeness | None | Local synthetic CSV; about 30 seconds |

## Masking engine and scale

| Notebook | What it covers | Extras | Data and runtime |
|---|---|---|---|
| [Play masking](https://github.com/IBM/READI/blob/main/notebooks/example-play-masking.ipynb) | Text, JSON, CSV, XML, HTML, Directions, Roles, keyed disguises | None | Synthetic payloads; no network |
| [Partitioned masking](https://github.com/IBM/READI/blob/main/notebooks/example-partitioned-masking.ipynb) | Partition contract, error isolation, DataFrame parity, serialization | None | Synthetic data and temporary files; no network |
| [Polars adapter](https://github.com/IBM/READI/blob/main/notebooks/example-polars-masking.ipynb) | Single-node Polars DataFrame masking | `polars` | Synthetic DataFrame; no network |
| [Ray adapter](https://github.com/IBM/READI/blob/main/notebooks/example-ray-masking.ipynb) | Distributed masking over Ray tasks | `ray` | Local Ray instance; no cluster required |
| [PySpark adapter](https://github.com/IBM/READI/blob/main/notebooks/example-pyspark-masking.ipynb) | Spark DataFrame masking and partition reports | `pyspark` | Local Spark; Java required |

## Additional modalities

| Notebook | What it covers | Extras | Data and runtime |
|---|---|---|---|
| [Image redaction](https://github.com/IBM/READI/blob/main/notebooks/example-image-redaction.ipynb) | OCR-backed region redaction, filters, RapidOCR | `image` | Synthetic images; first OCR run downloads models |
| [DICOM redaction](https://github.com/IBM/READI/blob/main/notebooks/example-dicom-redaction.ipynb) | Header policies, UID remapping, burned-in pixel redaction | `dicom`, plus `image` for pixels | Synthetic DICOM; no patient data |

## Risk, governance, and integrations

| Notebook | What it covers | Extras | Data and runtime |
|---|---|---|---|
| [Differential privacy](https://github.com/IBM/READI/blob/main/notebooks/example-differential-privacy.ipynb) | DP counts, histograms, means, quantiles, budget accounting | `dp` | Synthetic data; no network |
| [Risk assessment](https://github.com/IBM/READI/blob/main/notebooks/example-risk-assessment.ipynb) | DUCC, brute-force discovery, membership inference, information loss, uniqueness | None | Synthetic data; no network |
| [Compliance reporting](https://github.com/IBM/READI/blob/main/notebooks/example-compliance-reporting.ipynb) | Scan, masking-audit, risk, and compliance reports | None | Synthetic data; first run may fetch NLTK resources |
| [CLI and REST API](https://github.com/IBM/READI/blob/main/notebooks/example-cli-rest.ipynb) | `scan`, `mask`, `report`, Play CLI, FastAPI endpoints | `rest` | Temporary files and `TestClient`; no server required |
| [External NER extractors](https://github.com/IBM/READI/blob/main/notebooks/example-external-ner-extractors.ipynb) | Presidio and Hugging Face token-classification extractors | `presidio` | Small spaCy and tiny HF test models; first-run downloads |

## Choosing a path

- **New to READI:** quickstart, then structured classification or unstructured
  masking.
- **Building a masking pipeline:** Play, partitioned masking, then the adapter
  for your execution substrate.
- **Working with regulated data:** anonymization, risk assessment, and
  compliance reporting.
- **Using READI as a service:** CLI and REST API, then the Play policy
  endpoints.
