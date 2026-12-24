"""Ray adapter for distributed masking over the partition contract.

Distributes :class:`~risk_assessment.masking.partition.PartitionJob` objects
across a Ray cluster using remote tasks.  The partition contract guarantees
ordering, error isolation, and audit-trail aggregation; this adapter is the
thin distribution layer on top.

Requires the optional ``ray`` extra::

    pip install "readi-privacy[ray]"

Typical usage::

    from risk_assessment.masking.partition import Partition, PlayPartitionOperation
    from risk_assessment.masking.ray_adapter import map_partitions_with_ray
    from risk_assessment.masking.play import Play

    play = Play.from_file("policy.json")
    operation = PlayPartitionOperation(play=play, partition_safe=True)
    partitions = [Partition(index=i, items=batch) for i, batch in enumerate(batches)]

    report = map_partitions_with_ray(partitions, operation)
    report.raise_for_errors()  # or inspect report.errors
"""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Sequence
from typing import TYPE_CHECKING, TypeVar

from risk_assessment.masking.partition import (
    Partition,
    PartitionJob,
    PartitionOperation,
    PartitionReport,
    PartitionResult,
    ensure_partition_safe,
    ensure_picklable,
)

if TYPE_CHECKING:
    T = TypeVar("T")
    R = TypeVar("R")


def map_partitions_with_ray(
    partitions: Sequence[Partition[T] | Sequence[T]],
    operation: PartitionOperation[T, R],
    *,
    require_partition_safe: bool = True,
    num_retries: int = 0,
    ray_address: str | None = None,
) -> PartitionReport[R]:
    """Distribute partition masking across a Ray cluster.

    Submits each partition as a remote Ray task that calls
    :func:`~risk_assessment.masking.partition.run_partition` on the worker.
    Results are collected in partition order and assembled into a
    :class:`PartitionReport` with the same semantics as the in-process
    executor.

    Args:
        partitions: Partitions or raw item sequences.  Raw sequences receive
            sequential indices and global offsets.
        operation: Partition operation to apply on each worker.
        require_partition_safe: Reject operations that are not marked
            ``partition_safe=True``.  Defaults to ``True`` for the Ray
            adapter because cross-worker parity is the point of
            distribution.
        num_retries: Number of times Ray retries a failed task before
            reporting it as an error.  Defaults to 0 (Ray's default).
            Masking operations are idempotent, so retries are safe.
        ray_address: Ray cluster address.  When ``None``, Ray initialises
            a local in-process cluster (suitable for testing and
            single-machine use).  Pass ``"auto"`` to connect to an
            existing cluster.

    Returns:
        A :class:`PartitionReport` with results sorted by partition index.

    Raises:
        ImportError: If the ``ray`` extra is not installed.
        ValueError: If ``require_partition_safe`` and the operation is not
            partition-safe.
        TypeError: If the operation or partition items are not picklable.
    """
    import ray

    if require_partition_safe:
        ensure_partition_safe(operation)

    # Normalise partitions and build jobs
    jobs = _build_jobs(partitions, operation)

    # Validate picklability before submission (fail fast, not on the worker)
    for job in jobs:
        ensure_picklable(job, name=f"partition job {job.partition.index}")

    # Ensure Ray workers use the same Python executable as the driver;
    # without this, uv-managed venvs cause workers to spawn with a
    # different interpreter that cannot find the ray module
    os.environ.setdefault("RAY_PYTHON_EXECUTABLE", sys.executable)

    # Initialise Ray only when not already running; remember whether we
    # started it so we can clean up without shutting down a user's cluster
    started_locally = False
    if not ray.is_initialized():
        ray.init(
            address=ray_address,
            ignore_reinit_error=True,
            logging_level=logging.ERROR,
            runtime_env={"env_vars": {"PYTHONPATH": os.pathsep.join(sys.path)}},
        )
        started_locally = ray_address is None

    # Define the remote task
    @ray.remote(max_retries=num_retries)
    def _run_partition_job(job: PartitionJob[T, R]) -> PartitionResult[R]:
        return job.run()

    # Submit and collect
    futures = [_run_partition_job.remote(job) for job in jobs]
    results: list[PartitionResult[R]] = ray.get(futures)

    # Shut down only the local cluster we started (never a user's cluster)
    if started_locally:
        ray.shutdown()

    return PartitionReport(tuple(results))


def _build_jobs(
    partitions: Sequence[Partition[T] | Sequence[T]],
    operation: PartitionOperation[T, R],
) -> list[PartitionJob[T, R]]:
    """Normalise partitions and bundle them with the operation into picklable jobs."""
    jobs: list[PartitionJob[T, R]] = []
    next_start = 0
    for index, raw in enumerate(partitions):
        if isinstance(raw, Partition):
            partition = raw
            if partition.start is None:
                partition = Partition(partition.index, partition.items, next_start)
        else:
            partition = Partition(index=index, items=tuple(raw), start=next_start)
        jobs.append(PartitionJob(operation, partition))
        next_start = (partition.start or 0) + len(partition.items)
    return jobs


__all__ = ["map_partitions_with_ray"]
