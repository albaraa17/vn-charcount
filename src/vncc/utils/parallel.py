"""Multi-process batch execution helper with deterministic result ordering."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ProcessPoolExecutor
import os
import sys
from typing import TypeVar

T = TypeVar("T")
R = TypeVar("R")

DEFAULT_MIN_ITEMS = 8
DEFAULT_MIN_TOTAL_WEIGHT = 512 * 1024
DEFAULT_MAX_WORKERS = 8


def _resolve_worker_count(max_workers: int, item_count: int) -> int:
    cpu_count = os.cpu_count() or 1
    return min(max_workers, cpu_count, item_count)


def _can_spawn_workers() -> bool:
    """Return False for non-file ``__main__`` modules (e.g. ``<stdin>``) that break Windows spawn."""
    main_mod = sys.modules.get("__main__")
    if main_mod is not None and getattr(main_mod, "__spec__", None) is None:
        main_file = getattr(main_mod, "__file__", None)
        if isinstance(main_file, str) and main_file.startswith("<") and main_file.endswith(">"):
            return False
    return True


def _pack_weighted_buckets(
    items: list[T],
    weights: list[int],
    worker_count: int,
) -> tuple[list[list[T]], list[list[int]]]:
    """Pack items greedily largest-first into balanced worker buckets."""
    indexed = sorted(enumerate(weights), key=lambda pair: (-pair[1], pair[0]))
    bucket_weights = [0] * worker_count
    bucket_indices: list[list[int]] = [[] for _ in range(worker_count)]
    buckets: list[list[T]] = [[] for _ in range(worker_count)]

    for idx, weight in indexed:
        target = min(range(worker_count), key=bucket_weights.__getitem__)
        bucket_weights[target] += max(0, weight)
        bucket_indices[target].append(idx)
        buckets[target].append(items[idx])

    non_empty_buckets: list[list[T]] = []
    non_empty_indices: list[list[int]] = []
    for bucket, indices in zip(buckets, bucket_indices, strict=True):
        if bucket:
            non_empty_buckets.append(bucket)
            non_empty_indices.append(indices)
    return non_empty_buckets, non_empty_indices


def parallel_map_ordered(
    worker_fn: Callable[[list[T]], list[R]],
    items: Sequence[T],
    *,
    weights: Sequence[int] | None = None,
    min_items: int = DEFAULT_MIN_ITEMS,
    min_total_weight: int = DEFAULT_MIN_TOTAL_WEIGHT,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> list[R]:
    """Run ``worker_fn`` across balanced process batches and restore original item order.

    Falls back to a single in-process call when the workload is below threshold,
    only one worker is available, or process pool creation fails in restricted
    environments.
    """
    items_list = list(items)
    if not items_list:
        return []

    if weights is not None:
        if len(weights) != len(items_list):
            raise ValueError(
                f"weights length ({len(weights)}) must match items length ({len(items_list)})"
            )
        weight_list = [max(0, int(w)) for w in weights]
        total_weight = sum(weight_list)
    else:
        weight_list = [1] * len(items_list)
        total_weight = len(items_list)

    worker_count = _resolve_worker_count(max_workers, len(items_list))
    below_weight = weights is not None and total_weight < min_total_weight
    if (
        worker_count <= 1
        or len(items_list) < min_items
        or below_weight
        or not _can_spawn_workers()
    ):
        return list(worker_fn(items_list))

    buckets, bucket_indices = _pack_weighted_buckets(items_list, weight_list, worker_count)
    if len(buckets) <= 1:
        return list(worker_fn(items_list))

    try:
        with ProcessPoolExecutor(max_workers=len(buckets)) as pool:
            bucket_results = list(pool.map(worker_fn, buckets))
    except (OSError, PermissionError, RuntimeError):
        return list(worker_fn(items_list))

    results: list[R | None] = [None] * len(items_list)
    for indices, res_batch in zip(bucket_indices, bucket_results, strict=True):
        if len(indices) != len(res_batch):
            raise ValueError(
                f"Worker returned {len(res_batch)} results for batch of {len(indices)} items"
            )
        for orig_idx, res in zip(indices, res_batch, strict=True):
            results[orig_idx] = res

    return results  # type: ignore[return-value]
