"""Substrate-agnostic partition contract for masking workloads.

The contract in this module is deliberately small: a partition operation
maps a :class:`Partition` to a :class:`PartitionOutput`, and
:func:`map_partitions` executes an iterable of partitions while preserving
ordering and collecting per-partition failures.  Adapters for Polars, Ray,
PySpark, or any other execution substrate only need to call
:func:`run_partition` for each partition and assemble the resulting
:class:`PartitionReport`.

Ordering and error semantics:

* Results are ordered by ``partition_index``; items keep their order within
  each partition.
* A failed partition contributes an error and no items.  Other partitions
  continue unless ``fail_fast=True``.
* Reports and audit entries are aggregated in partition order, so a
  successful partitioned run is identical to the equivalent single-partition
  run for deterministic, order-independent operations.

Serialization:

* :class:`PartitionJob` bundles an operation and a partition for transport to
  a worker process.  Use :func:`ensure_picklable` before submitting work to a
  substrate that serializes with :mod:`pickle`.
"""

from __future__ import annotations

import pickle
import traceback
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generic, Protocol, TypeVar

from pandas import DataFrame

from risk_assessment.masking.play import Play, PlayState
from risk_assessment.reporting.audit import MaskingAuditTrail

T = TypeVar("T")
R = TypeVar("R")


@dataclass(frozen=True, slots=True)
class Partition(Generic[T]):
    """A contiguous group of items to mask.

    Attributes:
        index: Stable partition identifier used for result ordering.
        items: Items in their original order.
        start: Optional global item offset of the first item.  Partition
            operations use it for document IDs and report row indices.
    """

    index: int
    items: tuple[T, ...]
    start: int | None = None

    def __post_init__(self) -> None:
        if self.index < 0:
            raise ValueError("partition index must be non-negative")
        if self.start is not None and self.start < 0:
            raise ValueError("partition start must be non-negative")
        object.__setattr__(self, "items", tuple(self.items))


@dataclass(frozen=True, slots=True)
class PartitionOutput(Generic[R]):
    """The successful output of one partition operation."""

    items: tuple[R, ...]
    audit: MaskingAuditTrail = field(default_factory=MaskingAuditTrail)

    def __post_init__(self) -> None:
        object.__setattr__(self, "items", tuple(self.items))


@dataclass(frozen=True, slots=True)
class PartitionError:
    """A partition failure captured without aborting the whole job."""

    partition_index: int
    error_type: str
    message: str
    traceback: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "partition_index": self.partition_index,
            "error_type": self.error_type,
            "message": self.message,
            "traceback": self.traceback,
        }


@dataclass(frozen=True, slots=True)
class PartitionResult(Generic[R]):
    """The outcome of one partition, including an optional failure."""

    partition_index: int
    items: tuple[R, ...] = ()
    audit: MaskingAuditTrail = field(default_factory=MaskingAuditTrail)
    error: PartitionError | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "items", tuple(self.items))

    @property
    def ok(self) -> bool:
        """Whether the partition completed successfully."""
        return self.error is None

    def to_dict(self, *, include_items: bool = True) -> dict[str, Any]:
        """Serialise the result, optionally omitting potentially large items."""
        payload: dict[str, Any] = {
            "partition_index": self.partition_index,
            "ok": self.ok,
            "audit": self.audit.to_dict(),
            "error": self.error.to_dict() if self.error is not None else None,
        }
        if include_items:
            payload["items"] = list(self.items)
        return payload


class PartitionExecutionError(RuntimeError):
    """Raised by :meth:`PartitionReport.raise_for_errors` when partitions fail."""

    def __init__(self, errors: Sequence[PartitionError]) -> None:
        self.errors = tuple(errors)
        summary = ", ".join(f"partition {error.partition_index}: {error.message}" for error in self.errors)
        super().__init__(f"{len(self.errors)} partition(s) failed ({summary})")


@dataclass(frozen=True, slots=True)
class PartitionReport(Generic[R]):
    """Ordered, error-aware aggregation of partition results."""

    results: tuple[PartitionResult[R], ...]

    def __post_init__(self) -> None:
        ordered = tuple(sorted(self.results, key=lambda result: result.partition_index))
        seen: set[int] = set()
        for result in ordered:
            if result.partition_index in seen:
                raise ValueError(f"duplicate partition index {result.partition_index}")
            seen.add(result.partition_index)
        object.__setattr__(self, "results", ordered)

    @property
    def ok(self) -> bool:
        """Whether every partition completed successfully."""
        return all(result.ok for result in self.results)

    @property
    def partition_count(self) -> int:
        """Number of partitions represented in the report."""
        return len(self.results)

    @property
    def successful_partitions(self) -> int:
        """Number of partitions that completed successfully."""
        return sum(1 for result in self.results if result.ok)

    @property
    def failed_partitions(self) -> int:
        """Number of partitions that failed."""
        return sum(1 for result in self.results if not result.ok)

    @property
    def items(self) -> tuple[R, ...]:
        """Items from successful partitions, in partition order.

        Failed partitions contribute no items.  Use :attr:`errors` to inspect
        failures and :meth:`raise_for_errors` when a job must be all-or-nothing.
        """
        return tuple(item for result in self.results if result.ok for item in result.items)

    @property
    def errors(self) -> tuple[PartitionError, ...]:
        """Failures in partition order."""
        return tuple(result.error for result in self.results if result.error is not None)

    @property
    def audit(self) -> MaskingAuditTrail:
        """Audit entries from successful partitions, in partition order."""
        return MaskingAuditTrail(
            entries=[entry for result in self.results if result.ok for entry in result.audit.entries]
        )

    def raise_for_errors(self) -> None:
        """Raise :class:`PartitionExecutionError` if any partition failed."""
        if self.errors:
            raise PartitionExecutionError(self.errors)

    def to_dict(self, *, include_items: bool = True) -> dict[str, Any]:
        """Serialise the report, optionally omitting potentially large items."""
        return {
            "ok": self.ok,
            "partition_count": self.partition_count,
            "successful_partitions": self.successful_partitions,
            "failed_partitions": self.failed_partitions,
            "items": list(self.items) if include_items else None,
            "audit": self.audit.to_dict(),
            "errors": [error.to_dict() for error in self.errors],
        }


class PartitionOperation(Protocol[T, R]):
    """Callable contract implemented by substrate-specific operations.

    Implementations should expose a ``partition_safe: bool`` attribute that is
    true only when output is deterministic and independent of partition
    boundaries and execution order.  Adapters can enforce this with
    :func:`ensure_partition_safe` or ``require_partition_safe=True``.
    """

    def __call__(self, partition: Partition[T]) -> PartitionOutput[R] | Sequence[R]:
        """Mask one partition and return its output."""
        raise NotImplementedError()


@dataclass(frozen=True, slots=True)
class CallablePartitionOperation(Generic[T, R]):
    """Adapt a per-item callable to the partition contract."""

    func: Callable[[T], R]
    partition_safe: bool = False

    def __call__(self, partition: Partition[T]) -> PartitionOutput[R]:
        return PartitionOutput(tuple(self.func(item) for item in partition.items))


@dataclass(frozen=True, slots=True)
class PlayPartitionOperation:
    """Apply a compiled :class:`~risk_assessment.masking.play.Play` per document."""

    play: Play
    state: PlayState | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    partition_safe: bool = False

    def __call__(self, partition: Partition[str]) -> PartitionOutput[str]:
        audit = MaskingAuditTrail()
        base = partition.start or 0
        masked = [
            self.play.run(
                text,
                metadata=dict(self.metadata),
                state=self.state,
                audit=audit,
                document_id=base + offset,
            )
            for offset, text in enumerate(partition.items)
        ]
        return PartitionOutput(tuple(masked), audit)


@dataclass(frozen=True, slots=True)
class DataFramePartitionOperation:
    """Apply the pandas masking path to DataFrame partitions.

    Each item in the partition is a DataFrame.  Report lookup uses the global
    row offset from :attr:`Partition.start`; output rows and audit entries
    preserve the DataFrame's original index labels.
    """

    field_name: Any
    nlp_report_directory: str | Path
    nlp_report_file_pattern: str = r"mytext-{}.json"
    transformations: dict[str, Callable[[str, str], str]] | None = None
    default: Callable[[str, str], str] | None = None
    partition_safe: bool = False

    def __call__(self, partition: Partition[DataFrame]) -> PartitionOutput[DataFrame]:
        from risk_assessment.masking import cleanse_dataframe_field

        audit = MaskingAuditTrail()
        outputs: list[DataFrame] = []
        next_offset = partition.start or 0
        for frame in partition.items:
            kwargs: dict[str, Any] = {}
            if self.transformations is not None:
                kwargs["transformations"] = dict(self.transformations)
            if self.default is not None:
                kwargs["default"] = self.default
            masked = cleanse_dataframe_field(
                frame.copy(),
                self.field_name,
                self.nlp_report_directory,
                self.nlp_report_file_pattern,
                audit=audit,
                report_index_offset=next_offset,
                **kwargs,
            )
            outputs.append(masked)
            next_offset += len(frame)
        return PartitionOutput(tuple(outputs), audit)


@dataclass(frozen=True, slots=True)
class PartitionJob(Generic[T, R]):
    """A picklable unit of work for a worker process."""

    operation: PartitionOperation[T, R]
    partition: Partition[T]

    def run(self) -> PartitionResult[R]:
        """Execute the job and return its partition result."""
        return run_partition(self.operation, self.partition)


def run_partition(
    operation: PartitionOperation[T, R],
    partition: Partition[T],
    *,
    capture_traceback: bool = True,
) -> PartitionResult[R]:
    """Execute one partition, converting exceptions into a result.

    This is the function substrate adapters should call for each partition.
    It never raises for user-code failures; inspect :attr:`PartitionResult.error`.
    """
    try:
        output = operation(partition)
        if isinstance(output, PartitionOutput):
            return PartitionResult(partition.index, output.items, output.audit)
        return PartitionResult(partition.index, tuple(output))
    except Exception as err:
        return PartitionResult(
            partition.index,
            error=PartitionError(
                partition_index=partition.index,
                error_type=type(err).__name__,
                message=str(err),
                traceback=traceback.format_exc() if capture_traceback else None,
            ),
        )


def map_partitions(
    partitions: Iterable[Partition[T] | Sequence[T]],
    operation: PartitionOperation[T, R],
    *,
    fail_fast: bool = False,
    capture_traceback: bool = True,
    require_partition_safe: bool = False,
) -> PartitionReport[R]:
    """Mask an iterable of partitions with the in-process reference executor.

    Args:
        partitions: Partitions or raw item sequences.  Raw sequences receive
            sequential indices and global offsets.
        operation: Partition operation to apply.
        fail_fast: Stop after the first failed partition.
        capture_traceback: Include formatted tracebacks in partition errors.
        require_partition_safe: Reject operations that are not marked
            ``partition_safe=True``.  Adapters should enable this when
            cross-substrate parity is required.

    Returns:
        A :class:`PartitionReport` with results sorted by partition index.
    """
    if require_partition_safe:
        ensure_partition_safe(operation)

    results: list[PartitionResult[R]] = []
    next_start = 0
    for index, raw in enumerate(partitions):
        if isinstance(raw, Partition):
            partition = raw
            if partition.start is None:
                partition = Partition(partition.index, partition.items, next_start)
        else:
            partition = Partition(index=index, items=tuple(raw), start=next_start)

        result = run_partition(operation, partition, capture_traceback=capture_traceback)
        results.append(result)
        if fail_fast and result.error is not None:
            break
        next_start = (partition.start or 0) + len(partition.items)

    return PartitionReport(tuple(results))


def ensure_partition_safe(operation: PartitionOperation[T, R]) -> None:
    """Raise :class:`ValueError` when *operation* is not partition-safe.

    Partition-safe operations produce identical output regardless of
    partition boundaries, worker assignment, and execution order.  Stateful
    actions such as sequential tagging must remain single-partition or be
    replaced with deterministic alternatives.
    """
    if not getattr(operation, "partition_safe", False):
        raise ValueError(
            "operation is not marked partition_safe=True; "
            "use a deterministic, order-independent operation for partitioned execution"
        )


def ensure_picklable(value: Any, *, name: str = "object") -> None:
    """Raise :class:`TypeError` when *value* cannot be pickled.

    Args:
        value: Object to validate.
        name: Human-readable name used in the error message.
    """
    try:
        pickle.dumps(value)
    except Exception as err:
        raise TypeError(f"{name} is not picklable: {err}") from err


__all__ = [
    "CallablePartitionOperation",
    "DataFramePartitionOperation",
    "Partition",
    "PartitionError",
    "PartitionExecutionError",
    "PartitionJob",
    "PartitionOperation",
    "PartitionOutput",
    "PartitionReport",
    "PartitionResult",
    "PlayPartitionOperation",
    "ensure_partition_safe",
    "ensure_picklable",
    "map_partitions",
    "run_partition",
]
