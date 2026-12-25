"""Tests for the PySpark masking adapter."""

import shutil
import subprocess

import pytest

pytest.importorskip("pyspark", reason="pyspark extra not installed")

from pyspark.sql import SparkSession

from risk_assessment.masking.partition import (
    CallablePartitionOperation,
    PartitionReport,
)
from risk_assessment.masking.pyspark_adapter import (
    map_partitions_with_pyspark,
    mask_spark_column,
)

_java = shutil.which("java")
if _java is None:
    pytest.skip("Java not available for PySpark", allow_module_level=True)
else:
    try:
        subprocess.run([_java, "-version"], capture_output=True, check=True)  # noqa: S603
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("Java not available for PySpark", allow_module_level=True)


class _NotPartitionSafe:
    partition_safe = False

    def __call__(self, partition):
        return partition.items


def _upper_operation() -> CallablePartitionOperation:
    return CallablePartitionOperation(func=str.upper, partition_safe=True)


@pytest.fixture(scope="module")
def spark():
    session = (
        SparkSession.builder.master("local[2]")
        .appName("readi-pyspark-test")
        .config("spark.sql.shuffle.partitions", "2")
        .config("spark.ui.enabled", "false")
        .getOrCreate()
    )
    yield session
    session.stop()


def _make_df(spark, texts):
    return spark.createDataFrame([(i, t) for i, t in enumerate(texts)], ["id", "text"])


class TestMaskSparkColumn:
    def test_basic(self, spark):
        df = _make_df(spark, ["hello", "world"])
        result = mask_spark_column(spark, df, "text", _upper_operation())
        assert [r["text"] for r in result.collect()] == ["HELLO", "WORLD"]

    def test_preserves_other_columns(self, spark):
        df = _make_df(spark, ["a", "b"])
        result = mask_spark_column(spark, df, "text", _upper_operation())
        assert result.collect()[0]["id"] == 0

    def test_none_passthrough(self, spark):
        df = spark.createDataFrame([(0, None), (1, "hello")], ["id", "text"])
        result = mask_spark_column(spark, df, "text", _upper_operation())
        assert result.collect()[0]["text"] is None


class TestMapPartitions:
    def test_basic_with_report(self, spark):
        df = _make_df(spark, ["hello", "world", "foo"])
        _, report = map_partitions_with_pyspark(spark, df, "text", _upper_operation())
        assert isinstance(report, PartitionReport)
        assert report.ok

    def test_partition_count(self, spark):
        df = _make_df(spark, [f"item-{i}" for i in range(50)])
        _, report = map_partitions_with_pyspark(spark, df, "text", _upper_operation(), batch_size=20)
        assert report.partition_count == 3

    def test_require_partition_safe(self, spark):
        df = _make_df(spark, ["a"])
        with pytest.raises(ValueError, match="partition_safe"):
            map_partitions_with_pyspark(spark, df, "text", _NotPartitionSafe())

    def test_empty(self, spark):
        df = spark.createDataFrame([], schema="id INT, text STRING")
        _, report = map_partitions_with_pyspark(spark, df, "text", _upper_operation())
        assert report.ok
