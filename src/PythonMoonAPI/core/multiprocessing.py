"""Multiprocessing aman untuk ``forkserver`` dan ``spawn``."""

from __future__ import annotations

import multiprocessing
from collections.abc import Callable
from multiprocessing.context import BaseContext
from queue import Empty
from typing import Any

__all__ = ["get_process_context", "run_in_process"]


def get_process_context(method: str = "spawn") -> BaseContext:
    """Dapatkan konteks multiprocessing yang eksplisit dan portabel.

    Args:
        method: ``"spawn"`` atau ``"forkserver"`` (``"fork"`` ditolak).

    Returns:
        Konteks multiprocessing.

    Raises:
        ValueError: Bila method bukan ``spawn``/``forkserver``.

    Examples:
        >>> get_process_context("spawn").get_start_method()
        'spawn'

    """
    if method not in {"spawn", "forkserver"}:
        raise ValueError("Hanya 'spawn' atau 'forkserver' yang didukung agar aman di semua OS.")
    return multiprocessing.get_context(method)


def run_in_process[T](
    fn: Callable[..., T],
    *args: Any,
    method: str = "spawn",
    timeout: float = 30.0,
    **kwargs: Any,
) -> T:
    """Jalankan fungsi CPU-bound di process pool dan ambil hasilnya.

    ``fn`` harus top-level dan picklable. Timeout membatalkan proses anak.

    Args:
        fn: Fungsi top-level.
        *args: Argumen posisional.
        method: ``spawn`` atau ``forkserver``.
        timeout: Batas waktu detik.
        **kwargs: Argumen kata kunci.

    Returns:
        Hasil fungsi.

    Raises:
        TimeoutError: Bila melewati batas waktu.

    """
    ctx = get_process_context(method)
    queue: Any = ctx.Queue(maxsize=1)
    process_cls: Any = getattr(ctx, "Process")  # noqa: B009
    proc: Any = process_cls(target=_process_entry, args=(queue, fn, args, kwargs), daemon=True)
    proc.start()
    try:
        try:
            result: T = queue.get(timeout=timeout)
        except Empty as exc:
            raise TimeoutError(f"Proses melebihi batas waktu {timeout} detik.") from exc
        if isinstance(result, BaseException):
            raise result
    finally:
        proc.join(timeout=1.0)
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=1.0)
        queue.close()
    return result


def _process_entry(
    queue: Any,
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> None:
    try:
        queue.put(fn(*args, **kwargs))
    except BaseException as exc:
        queue.put(exc)
