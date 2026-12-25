"""Tests for the Polars masking adapter.

Polars is an optional dependency (the ``polars`` extra); these tests are
skipped when it is not installed.
"""

import pytest

pytest.importorskip("polars", reason="polars extra not installed")

import polars as pl

from risk_assessment.masking.partition import (
    CallablePartitionOperation,
    PartitionReport,
)
from risk_assessment.masking.polars_adapter import map_partitions_with_polars


class _UpperOperation:
    """Deterministic, partition-safe test operation that upper-cases items."""

    partition_safe = True

    def __call__(self, partition):
        return tuple(item.upper() for item in partition.items)


class _FailOnBoom:
    """Deterministic, partition-safe test operation that fails on 'boom'."""

    partition_safe = True

    def __call__(self, partition):
        if "boom" in partition.items:
            raise ValueError("boom")
        return partition.items


class _NotPartitionSafe:
    """Operation without the partition_safe marker."""

    partition_safe = False

    def __call__(self, partition):
        return partition.items


def _make_df(texts: list[str]) -> pl.DataFrame:
    return pl.DataFrame({"id": range(len(texts)), "text": texts})


class TestPolarsAdapter:
    def test_basic_masking(self):
        df = _make_df(["hello", "world", "foo"])
        result, report = map_partitions_with_polars(df, "text", _UpperOperation())

        assert isinstance(result, pl.DataFrame)
        assert isinstance(report, PartitionReport)
        assert report.ok
        assert result["text"].to_list() == ["HELLO", "WORLD", "FOO"]

    def test_preserves_other_columns(self):
        df = _make_df(["a", "b"])
        result, _ = map_partitions_with_polars(df, "text", _UpperOperation())

        assert result["id"].to_list() == [0, 1]
        assert result["text"].to_list() == ["A", "B"]

    def test_empty_dataframe(self):
        df = pl.DataFrame({"id": [], "text": []}, schema={"id": pl.Int64, "text": pl.String})
        result, report = map_partitions_with_polars(df, "text", _UpperOperation())

        assert report.ok
        assert report.partition_count == 0
        assert len(result) == 0

    def test_batch_size_controls_partitioning(self):
        df = _make_df([f"item-{i}" for i in range(100)])
        _, report = map_partitions_with_polars(df, "text", _UpperOperation(), batch_size=30)

        assert report.partition_count == 4  # ceil(100 / 30)
        assert report.ok

    def test_error_isolation(self):
        df = _make_df(["safe1", "safe2", "boom", "safe3"])
        _, report = map_partitions_with_polars(df, "text", _FailOnBoom(), batch_size=1)

        assert not report.ok
        assert report.failed_partitions == 1
        assert report.successful_partitions == 3

    def test_require_partition_safe(self):
        df = _make_df(["a"])
        with pytest.raises(ValueError, match="partition_safe"):
            map_partitions_with_polars(df, "text", _NotPartitionSafe())

    def test_missing_column(self):
        df = _make_df(["a"])
        with pytest.raises(ValueError, match="not found"):
            map_partitions_with_polars(df, "nonexistent", _UpperOperation())

    def test_callable_partition_operation(self):
        operation = CallablePartitionOperation(func=str.upper, partition_safe=True)
        df = _make_df(["a", "b"])
        result, report = map_partitions_with_polars(df, "text", operation)

        assert report.ok
        assert result["text"].to_list() == ["A", "B"]

    def test_report_items_match_masked_column(self):
        texts = ["one", "two", "three"]
        df = _make_df(texts)
        result, report = map_partitions_with_polars(df, "text", _UpperOperation())

        assert list(report.items) == result["text"].to_list()

    def test_large_batch_single_partition(self):
        texts = [f"doc-{i}" for i in range(1000)]
        df = _make_df(texts)
        result, report = map_partitions_with_polars(df, "text", _UpperOperation(), batch_size=10_000)

        assert report.partition_count == 1
        assert report.ok
        assert len(result) == 1000
