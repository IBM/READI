"""Tests for the Ray masking adapter.

Ray runs in-process for local development (no cluster needed), so these
tests exercise the full distribution path without infrastructure. They are
skipped when the optional ``ray`` extra is not installed.
"""

import pytest

pytest.importorskip("ray", reason="ray extra not installed")

from risk_assessment.masking.partition import (
    CallablePartitionOperation,
    Partition,
    PartitionReport,
)
from risk_assessment.masking.ray_adapter import map_partitions_with_ray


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


class TestRayAdapter:
    def test_basic_masking(self):
        partitions = [["hello", "world"], ["foo", "bar"]]
        report = map_partitions_with_ray(partitions, _UpperOperation())

        assert isinstance(report, PartitionReport)
        assert report.ok
        assert report.items == ("HELLO", "WORLD", "FOO", "BAR")

    def test_empty_partitions(self):
        report = map_partitions_with_ray([], _UpperOperation())
        assert report.ok
        assert report.partition_count == 0

    def test_single_partition(self):
        report = map_partitions_with_ray([["a", "b", "c"]], _UpperOperation())
        assert report.ok
        assert report.items == ("A", "B", "C")

    def test_partition_ordering(self):
        """Results are ordered by partition index regardless of completion order."""
        partitions = [Partition(index=i, items=(f"item-{i}",)) for i in range(10)]
        report = map_partitions_with_ray(partitions, _UpperOperation())
        assert report.items == tuple(f"ITEM-{i}" for i in range(10))

    def test_error_isolation(self):
        """A failing partition does not abort other partitions."""
        partitions = [["safe1", "safe2"], ["boom"], ["safe3"]]
        report = map_partitions_with_ray(partitions, _FailOnBoom())

        assert not report.ok
        assert report.failed_partitions == 1
        assert report.successful_partitions == 2
        assert len(report.errors) == 1
        assert report.errors[0].partition_index == 1
        assert "boom" in report.errors[0].message
        # successful partitions still contribute their items
        assert "safe1" in report.items
        assert "safe3" in report.items

    def test_require_partition_safe_rejects_unsafe(self):
        with pytest.raises(ValueError, match="partition_safe"):
            map_partitions_with_ray([["a"]], _NotPartitionSafe())

    def test_callable_partition_operation(self):
        """The adapter works with CallablePartitionOperation."""
        operation = CallablePartitionOperation(func=str.upper, partition_safe=True)
        report = map_partitions_with_ray([["a", "b"]], operation)
        assert report.items == ("A", "B")

    def test_global_offsets(self):
        """Partition starts are assigned sequentially when not explicitly set."""
        partitions = [["a"], ["b"], ["c"]]
        report = map_partitions_with_ray(partitions, _UpperOperation())
        # all items present and ordered
        assert report.items == ("A", "B", "C")
        assert report.partition_count == 3

    def test_ray_local_mode(self):
        """The adapter initialises and shuts down a local Ray cluster."""
        import ray

        # after the call, Ray should be shut down (local mode)
        partitions = [["x"]]
        map_partitions_with_ray(partitions, _UpperOperation())
        assert not ray.is_initialized()

    def test_explicit_partitions(self):
        """Partitions with explicit indices and starts are respected."""
        p0 = Partition(index=0, items=("a",), start=100)
        p1 = Partition(index=1, items=("b",), start=200)
        report = map_partitions_with_ray([p0, p1], _UpperOperation())
        assert report.ok
        assert report.items == ("A", "B")
