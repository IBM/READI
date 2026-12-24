# Partitioned masking

`risk_assessment.masking.partition` defines the substrate-agnostic contract for
running masking over partitions.  Adapters for Polars, Ray, PySpark, or a custom
executor only need to execute `run_partition` for each partition and assemble
the resulting `PartitionReport`.

## Contract

- A `Partition` carries a stable `index`, an ordered tuple of `items`, and an
  optional global `start` offset.
- A partition operation maps a `Partition` to a `PartitionOutput` containing
  masked items and a `MaskingAuditTrail`.
- `run_partition` converts exceptions into a `PartitionResult` with a
  `PartitionError`; it does not raise for user-code failures.
- `map_partitions` is the in-process reference executor.  Results are sorted by
  partition index, items retain their within-partition order, and successful
  partitions continue after a failure unless `fail_fast=True`.
- `PartitionReport.items` contains successful outputs in partition order.
  `PartitionReport.audit` aggregates audit entries in the same order.
  `raise_for_errors()` turns collected failures into a
  `PartitionExecutionError`.

```python
from risk_assessment.masking import Play, PlayPartitionOperation, map_partitions

play = Play.from_file("policy.json")
operation = PlayPartitionOperation(play, partition_safe=True)

report = map_partitions(
    [documents[:1000], documents[1000:]],
    operation,
    require_partition_safe=True,
)
if report.ok:
    masked_documents = report.items
else:
    for error in report.errors:
        print(error.partition_index, error.message)
```

For the pandas path, `DataFramePartitionOperation` wraps
`cleanse_dataframe_field`.  Report files are resolved from `Partition.start`,
while output rows and audit entries preserve the DataFrame's original index
labels.

```python
from risk_assessment.masking import DataFramePartitionOperation, Partition

operation = DataFramePartitionOperation(
    field_name="notes",
    nlp_report_directory="./nlp_reports",
    transformations={"Email": email_action},
    partition_safe=True,
)
partitions = [
    Partition(index=0, items=(df.iloc[:500],), start=0),
    Partition(index=1, items=(df.iloc[500:],), start=500),
]
report = map_partitions(partitions, operation, require_partition_safe=True)
```

## Partition safety and parity

Adapters must only claim cross-substrate parity for operations marked
`partition_safe=True`.  A partition-safe operation is deterministic and
independent of partition boundaries, worker assignment, and execution order.

- Safe examples: `redact`, `tag_hash`, format-preserving redaction,
  `token`/`encipher` with a fixed key, and pure per-item callables.
- Stateful examples that are **not** partition-safe by default: sequential
  `tag`, `synthetic`, `random_series`, and `vault`.  Their output can depend on
  the order in which values are first seen or on worker-local state.

`ensure_partition_safe(operation)` and `require_partition_safe=True` reject
unmarked operations instead of silently producing partition-dependent output.

## Serialization

`PartitionJob` bundles an operation and a partition for transport to a worker.
Use `ensure_picklable(job)` before submitting it to a substrate that serializes
with `pickle`.

```python
import pickle

from risk_assessment.masking import PartitionJob, ensure_picklable

job = PartitionJob(operation, partition)
ensure_picklable(job, name="masking job")
payload = pickle.dumps(job)
```

Deserialize only trusted payloads.  Built-in masking actions, identifiers, the
DRL extractor, and Play policies are covered by serialization tests.  Locks
are rebuilt on unpickle; vault bindings and custom analyzers must be
reconstructible in the worker process.

## Pandas baseline

The baseline in `benchmarks/pandas_baseline.json` was measured on a
single Apple-silicon Mac (macOS 26.5.1, arm64), Python 3.13.15, and pandas
3.1.2.  The corpus has 5,000 documents (352,780 bytes), with three entities per
document and one JSON NLP report per row.  Each measurement is the median of
nine runs.

| Path | Median seconds | Rows/second | MB/second |
|------|---------------:|------------:|----------:|
| Current pandas path (`cleanse_dataframe_field`) | 0.2946 | 16,974 | 1.198 |
| Partition contract, 8 partitions (reference executor) | 0.2420 | 20,661 | 1.458 |

The partitioned run was verified to produce the same DataFrame and audit trail
as the direct path.  These are single-machine baseline numbers, not adapter
scaling claims; adapter issues #149, #150, and #151 should compare against the
direct pandas baseline on the same hardware.

Reproduce with:

```bash
uv run python benchmarks/pandas_baseline.py \
  --rows 5000 --partitions 8 --repetitions 9 \
  --output benchmarks/pandas_baseline.json
```
