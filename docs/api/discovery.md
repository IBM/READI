# Database discovery

Read-only PII/PHI discovery for databases and warehouses. The scanner reads
SQLAlchemy metadata and a bounded sample of rows, classifies columns by name
and by value, and emits column-level reports plus DataHub/Amundsen tags. Raw
sampled values are never included in reports or persisted state.

Install the `discovery` extra (and the driver for your platform):

```bash
pip install 'readi-privacy[discovery]'          # SQLite and any installed driver
pip install 'readi-privacy[discovery-postgres]'  # PostgreSQL (psycopg)
pip install 'readi-privacy[discovery-mysql]'     # MySQL (PyMySQL)
pip install 'readi-privacy[discovery-snowflake]' # Snowflake
pip install 'readi-privacy[discovery-bigquery]'  # BigQuery
```

::: risk_assessment.discovery

## Python API

```python
from pathlib import Path

from risk_assessment.discovery import DatabaseScanner, ScanConfig

scanner = DatabaseScanner(
    "postgresql://db.example.com/analytics",
    ScanConfig(
        sample_size=200,
        include_schemas=("public",),
        exclude_tables=("*_staging",),
        state_path=Path(".readi/discovery-state.json"),
    ),
)
report = scanner.scan()

for finding in report.findings:
    print(finding.qualified_name, finding.pii_types, finding.confidence)
```

`ScanConfig` controls sampling, metadata/sample thresholds, schema/table
include/exclude patterns, views, and incremental state. Re-running with the
same `state_path` only inspects new or retyped columns; unchanged findings are
reused.

## CLI

```bash
export READI_DATABASE_URL='postgresql://db.example.com/analytics'
readi discover --sample-size 200 --state .readi/state.json \
  --output report.json \
  --datahub-tags datahub.json \
  --amundsen-tags amundsen.json
```

Pass `--metadata-only` to classify column names without reading rows, or
`--rescan` to ignore incremental state. `--include-schema`,
`--exclude-schema`, `--include-table`, and `--exclude-table` accept
`fnmatch` patterns and may be repeated.

## Catalog exports

- `to_datahub_tags(report)` returns one entry per PII column with a dataset
  URN, `fieldPath`, and `urn:li:tag:PII.<type>` tags.
- `to_amundsen_tags(report)` returns one entry per PII column with
  `schema`, `table`, `column`, and `PII:<type>` tags.

Exports contain classifications and counts only, so they are safe to publish
to a governance catalog.