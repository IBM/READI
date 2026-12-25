"""Polars adapter for single-node, multi-threaded masking.

Provides Polars-native input/output over the partition contract: accepts a
``polars.DataFrame``, applies the partition masking operation to the text
column, and returns the masked DataFrame alongside a
:class:`~risk_assessment.masking.partition.PartitionReport`.

This is the Tier 1 scaling adapter — single-node, no cluster required.
Polars' Rayon threading handles native DataFrame operations in parallel;
the masking itself runs through the partition contract, which provides
ordering, error isolation, and audit-trail aggregation.

Requires the optional ``polars`` extra::

    pip install "readi-privacy[polars]"

Typical usage::

    import polars as pl
    from risk_assessment.masking.polars_adapter import map_partitions_with_polars
    from risk_assessment.masking.play import Play, PlayPartitionOperation

    df = pl.read_csv("documents.csv")
    play = Play.from_file("policy.json")
    operation = PlayPartitionOperation(play=play, partition_safe=True)

    masked_df, report = map_partitions_with_polars(df, "text", operation)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from risk_assessment.masking.partition import (
    PartitionOperation,
    PartitionReport,
    ensure_partition_safe,
    map_partitions,
)

if TYPE_CHECKING:
    import polars as pl


def map_partitions_with_polars(
    data: pl.DataFrame,
    text_column: str,
    operation: PartitionOperation[str, str],
    *,
    batch_size: int = 10_000,
    require_partition_safe: bool = True,
) -> tuple[pl.DataFrame, PartitionReport[str]]:
    """Mask a text column in a Polars DataFrame using the partition contract.

    Extracts the text column, splits it into partitions of ``batch_size``
    items, applies the partition operation to each partition, and returns
    the masked DataFrame alongside the partition report.

    Args:
        data: Polars DataFrame containing the text column to mask.
        text_column: Name of the column containing free text to de-identify.
        operation: Partition operation to apply (e.g.
            :class:`~risk_assessment.masking.partition.PlayPartitionOperation`).
        batch_size: Number of items per partition. Controls error-isolation
            granularity and audit-trail chunking. Defaults to 10 000.
        require_partition_safe: Reject operations not marked
            ``partition_safe=True``. Defaults to ``True``.

    Returns:
        A tuple of ``(masked DataFrame, PartitionReport)``.

    Raises:
        ImportError: If the ``polars`` extra is not installed.
        ValueError: If ``require_partition_safe`` and the operation is not
            partition-safe, or if ``text_column`` is not in ``data``.
    """
    import polars as pl

    if require_partition_safe:
        ensure_partition_safe(operation)

    if text_column not in data.columns:
        raise ValueError(f"Column {text_column!r} not found in DataFrame (columns: {data.columns})")

    # Extract the text column and split into batches
    texts = data[text_column].to_list()
    batches: list[list[str]] = [texts[i : i + batch_size] for i in range(0, len(texts), batch_size)]

    # Apply the partition contract (in-process; ordering and error semantics
    # are guaranteed by map_partitions)
    report = map_partitions(batches, operation, require_partition_safe=False)

    # Reconstruct the DataFrame, keeping original text for failed partitions
    # (items from failed partitions are absent from report.items)
    masked_texts: list[str] = []
    item_offset = 0
    for partition_result in report.results:
        if partition_result.ok:
            masked_texts.extend(partition_result.items)
            item_offset += len(partition_result.items)
        else:
            # Failed partition: keep the original text for those items
            failed_items = texts[item_offset : item_offset + len(batches[partition_result.partition_index])]
            masked_texts.extend(failed_items)
            item_offset += len(failed_items)

    result = data.with_columns(pl.Series(text_column, masked_texts, dtype=pl.String))

    return result, report


__all__ = ["map_partitions_with_polars"]
