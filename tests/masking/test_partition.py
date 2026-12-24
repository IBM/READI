"""Tests for the substrate-agnostic masking partition contract."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from risk_assessment.masking import (
    CallablePartitionOperation,
    DataFramePartitionOperation,
    Partition,
    PartitionExecutionError,
    PlayPartitionOperation,
    cleanse_dataframe_field,
    map_partitions,
)
from risk_assessment.masking.actions import redact_factory
from risk_assessment.masking.play import Play
from risk_assessment.reporting.audit import MaskingAuditTrail


class _FailOnBoom:
    """Test operation that fails when a partition contains ``"boom"``."""

    partition_safe = True

    def __call__(self, partition: Partition[str]) -> tuple[str, ...]:
        if "boom" in partition.items:
            raise ValueError("boom")
        return partition.items


def _redact_play() -> Play:
    return Play.from_dict(
        {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "secret", "entity_type": "Secret"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    }
                ],
            }
        }
    )


def test_partition_normalizes_items_and_validates_indices() -> None:
    partition = Partition(index=0, items=("a", "b"), start=0)
    assert partition.items == ("a", "b")

    with pytest.raises(ValueError, match="partition index"):
        Partition(index=-1, items=())
    with pytest.raises(ValueError, match="partition start"):
        Partition(index=0, items=(), start=-1)


def test_map_partitions_orders_results_by_partition_index() -> None:
    partitions = [
        Partition(index=1, items=("b",), start=1),
        Partition(index=0, items=("a",), start=0),
    ]

    report = map_partitions(
        partitions,
        CallablePartitionOperation(str.upper, partition_safe=True),
        require_partition_safe=True,
    )

    assert report.ok
    assert report.items == ("A", "B")
    assert [result.partition_index for result in report.results] == [0, 1]


def test_map_partitions_collects_errors_and_continues() -> None:
    report = map_partitions([["a"], ["boom"], ["c"]], _FailOnBoom())

    assert not report.ok
    assert report.items == ("a", "c")
    assert report.partition_count == 3
    assert report.successful_partitions == 2
    assert report.failed_partitions == 1
    assert len(report.errors) == 1
    assert report.errors[0].partition_index == 1
    assert report.errors[0].error_type == "ValueError"
    assert report.errors[0].message == "boom"
    assert report.errors[0].traceback is not None
    assert "ValueError: boom" in report.errors[0].traceback

    with pytest.raises(PartitionExecutionError, match="partition 1"):
        report.raise_for_errors()


def test_map_partitions_fail_fast_stops_after_first_error() -> None:
    report = map_partitions([["boom"], ["unreached"]], _FailOnBoom(), fail_fast=True)

    assert report.partition_count == 1
    assert report.failed_partitions == 1
    assert report.items == ()


def test_map_partitions_rejects_duplicate_indices() -> None:
    partitions = [Partition(index=0, items=("a",)), Partition(index=0, items=("b",))]

    with pytest.raises(ValueError, match="duplicate partition index"):
        map_partitions(partitions, CallablePartitionOperation(str.upper))


def test_require_partition_safe_rejects_unmarked_operations() -> None:
    with pytest.raises(ValueError, match="partition_safe"):
        map_partitions(
            [["a"]],
            CallablePartitionOperation(str.upper),
            require_partition_safe=True,
        )


def test_play_partition_parity_and_audit_aggregation() -> None:
    play = _redact_play()
    documents = ["secret one", "secret two", "secret three"]
    operation = PlayPartitionOperation(play, partition_safe=True)

    single = map_partitions([documents], operation, require_partition_safe=True)
    partitioned = map_partitions(
        [documents[:2], documents[2:]],
        operation,
        require_partition_safe=True,
    )

    assert partitioned.ok
    assert partitioned.items == single.items == ("XXX one", "XXX two", "XXX three")
    assert partitioned.audit.to_dict() == single.audit.to_dict()
    assert [entry.row_index for entry in partitioned.audit.entries] == [0, 1, 2]


def test_play_partition_report_is_json_serializable() -> None:
    report = map_partitions([["secret"], ["text"]], PlayPartitionOperation(_redact_play()))

    payload = report.to_dict()

    assert payload["ok"] is True
    assert payload["items"] == ["XXX", "text"]
    json.dumps(payload)


def test_dataframe_partition_matches_pandas_path() -> None:
    data_dir = Path(__file__).parent / "data"
    frame = pd.read_csv(data_dir / "data_with_headers.csv")
    policy = {"PERSON": redact_factory()}

    direct_audit = MaskingAuditTrail()
    direct = cleanse_dataframe_field(
        frame.copy(),
        "text",
        data_dir / "markers",
        r"markers-{}.json",
        transformations=policy,
        audit=direct_audit,
    )

    operation = DataFramePartitionOperation(
        field_name="text",
        nlp_report_directory=data_dir / "markers",
        nlp_report_file_pattern=r"markers-{}.json",
        transformations=policy,
        partition_safe=True,
    )
    report = map_partitions(
        [
            Partition(index=0, items=(frame.iloc[:1],), start=0),
            Partition(index=1, items=(frame.iloc[1:],), start=1),
        ],
        operation,
        require_partition_safe=True,
    )

    assert report.ok
    pd.testing.assert_frame_equal(pd.concat(report.items), direct)
    assert report.audit.to_dict() == direct_audit.to_dict()


def test_pandas_path_preserves_custom_index_in_audit() -> None:
    data_dir = Path(__file__).parent / "data"
    frame = pd.read_csv(data_dir / "data_with_headers.csv")
    frame.index = [10, 11, 12]
    audit = MaskingAuditTrail()

    result = cleanse_dataframe_field(
        frame,
        "text",
        data_dir / "markers",
        r"markers-{}.json",
        transformations={"PERSON": redact_factory()},
        audit=audit,
    )

    assert list(result.index) == [10, 11, 12]
    assert [entry.row_index for entry in audit.entries] == [10, 11, 12, 12]


def test_dataframe_partition_restores_original_index() -> None:
    data_dir = Path(__file__).parent / "data"
    frame = pd.read_csv(data_dir / "data_with_headers.csv")
    frame.index = [10, 11, 12]
    operation = DataFramePartitionOperation(
        field_name="text",
        nlp_report_directory=data_dir / "markers",
        nlp_report_file_pattern=r"markers-{}.json",
        transformations={"PERSON": redact_factory()},
        partition_safe=True,
    )

    report = map_partitions(
        [Partition(index=0, items=(frame,), start=0)],
        operation,
        require_partition_safe=True,
    )

    assert report.ok
    assert list(report.items[0].index) == [10, 11, 12]
    assert [entry.row_index for entry in report.audit.entries] == [10, 11, 12, 12]
