"""PySpark adapter for distributed masking on enterprise data platforms."""

from __future__ import annotations

from typing import TYPE_CHECKING, TypeVar

from risk_assessment.masking.partition import (
    Partition,
    PartitionOperation,
    PartitionReport,
    ensure_partition_safe,
    ensure_picklable,
    run_partition,
)

if TYPE_CHECKING:
    T = TypeVar("T")
    R = TypeVar("R")


def mask_spark_column(
    spark,
    data,
    text_column: str,
    operation: PartitionOperation[str, str],
) -> object:
    """Apply masking to a Spark DataFrame column via a broadcast UDF."""
    from pyspark.sql.functions import col, udf
    from pyspark.sql.types import StringType

    ensure_picklable(operation, name="partition operation")
    broadcast_op = spark.sparkContext.broadcast(operation)

    @udf(StringType())
    def _mask_udf(text):
        if text is None:
            return None
        op = broadcast_op.value
        partition = Partition(index=0, items=(str(text),), start=0)
        result = run_partition(op, partition, capture_traceback=False)
        if result.ok and result.items:
            return result.items[0]
        return str(text)

    return data.withColumn(text_column, _mask_udf(col(text_column)))


def map_partitions_with_pyspark(
    spark,
    data,
    text_column: str,
    operation: PartitionOperation[str, str],
    *,
    batch_size: int = 10_000,
    require_partition_safe: bool = True,
) -> tuple[object, PartitionReport[str]]:
    """Mask a text column in a Spark DataFrame using the partition contract."""
    from risk_assessment.masking.partition import map_partitions

    if require_partition_safe:
        ensure_partition_safe(operation)
    ensure_picklable(operation, name="partition operation")

    masked_df = mask_spark_column(spark, data, text_column, operation)
    texts = [row[0] for row in data.select(text_column).collect()]
    batches = [texts[i : i + batch_size] for i in range(0, len(texts), batch_size)]
    report = map_partitions(batches, operation, require_partition_safe=False)

    return masked_df, report


__all__ = ["map_partitions_with_pyspark", "mask_spark_column"]
