"""Benchmark the current pandas masking path and the partition contract.

The corpus and NLP reports are generated deterministically in a temporary
directory.  Report generation is not timed; the measured region is the
masking transformation itself, including report loading.

Run with::

    uv run python benchmarks/pandas_baseline.py --rows 5000 --partitions 8 --repetitions 5
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd

from risk_assessment.masking import (
    DataFramePartitionOperation,
    Partition,
    cleanse_dataframe_field,
    map_partitions,
)
from risk_assessment.masking.actions import format_preserving_redact, redact_factory


def _make_document(index: int) -> tuple[str, list[list[Any]]]:
    """Return one deterministic document and its NLP report entities."""
    name = f"Person{index}"
    email = f"user{index}@example.com"
    phone = f"555-{index:04d}"
    prefix = f"Customer {name} can be reached at "
    middle = " or "
    text = f"{prefix}{email}{middle}{phone}."
    name_start = len("Customer ")
    email_start = len(prefix)
    phone_start = email_start + len(email) + len(middle)
    entities = [
        [name, name_start, name_start + len(name), "Person"],
        [email, email_start, email_start + len(email), "Email"],
        [phone, phone_start, phone_start + len(phone), "Phone"],
    ]
    return text, entities


def _build_corpus(rows: int, directory: Path) -> tuple[pd.DataFrame, int]:
    """Create the DataFrame and one JSON report per row."""
    texts: list[str] = []
    total_bytes = 0
    for index in range(rows):
        text, entities = _make_document(index)
        texts.append(text)
        total_bytes += len(text.encode("utf-8"))
        report = {"extracted_text": text, "entities": entities}
        (directory / f"mytext-{index + 1}.json").write_text(json.dumps(report), encoding="utf-8")
    return pd.DataFrame({"text": texts}), total_bytes


def _make_partitions(frame: pd.DataFrame, count: int) -> list[Partition[pd.DataFrame]]:
    """Split *frame* into *count* contiguous, index-preserving partitions."""
    rows = len(frame)
    partitions: list[Partition[pd.DataFrame]] = []
    for index in range(count):
        start = (index * rows) // count
        end = ((index + 1) * rows) // count
        partitions.append(
            Partition(
                index=index,
                items=(frame.iloc[start:end],),
                start=start,
            )
        )
    return partitions


def _measure(operation: Callable[[], pd.DataFrame], repetitions: int) -> list[float]:
    """Return wall-clock seconds for each repetition."""
    timings: list[float] = []
    for _ in range(repetitions):
        started = time.perf_counter()
        operation()
        timings.append(time.perf_counter() - started)
    return timings


def _summary(timings: Sequence[float], rows: int, corpus_bytes: int) -> dict[str, float]:
    """Summarise timings as seconds and throughput."""
    median = statistics.median(timings)
    return {
        "median_seconds": median,
        "min_seconds": min(timings),
        "max_seconds": max(timings),
        "rows_per_second": rows / median,
        "mb_per_second": (corpus_bytes / 1_000_000) / median,
    }


def main() -> int:
    """Run the baseline benchmark and emit a JSON report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=5000)
    parser.add_argument("--partitions", type=int, default=8)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    if args.rows < 1:
        parser.error("--rows must be positive")
    if args.partitions < 1 or args.partitions > args.rows:
        parser.error("--partitions must be between 1 and --rows")
    if args.repetitions < 1:
        parser.error("--repetitions must be positive")

    policy = {
        "Person": redact_factory(),
        "Email": format_preserving_redact,
        "Phone": format_preserving_redact,
    }

    with tempfile.TemporaryDirectory(prefix="readi-masking-benchmark-") as tmp:
        report_dir = Path(tmp)
        frame, corpus_bytes = _build_corpus(args.rows, report_dir)
        partitions = _make_partitions(frame, args.partitions)
        operation = DataFramePartitionOperation(
            field_name="text",
            nlp_report_directory=report_dir,
            transformations=policy,
            partition_safe=True,
        )

        def direct() -> pd.DataFrame:
            return cleanse_dataframe_field(frame.copy(), "text", report_dir, transformations=policy)

        def partitioned() -> pd.DataFrame:
            report = map_partitions(partitions, operation, require_partition_safe=True)
            if not report.ok:
                raise RuntimeError(f"partitioned benchmark failed: {report.errors}")
            return pd.concat(report.items)

        expected = direct()
        actual = partitioned()
        pd.testing.assert_frame_equal(actual, expected)

        # Warm up imports and filesystem caches before measuring.
        direct()
        partitioned()
        direct_timings = _measure(direct, args.repetitions)
        partitioned_timings = _measure(partitioned, args.repetitions)

    result = {
        "benchmark": "pandas_masking_baseline",
        "timestamp": datetime.now(UTC).isoformat(),
        "python": platform.python_version(),
        "pandas": pd.__version__,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "rows": args.rows,
        "partitions": args.partitions,
        "repetitions": args.repetitions,
        "corpus_bytes": corpus_bytes,
        "parity_verified": True,
        "direct": _summary(direct_timings, args.rows, corpus_bytes),
        "partitioned": _summary(partitioned_timings, args.rows, corpus_bytes),
    }
    payload = json.dumps(result, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
