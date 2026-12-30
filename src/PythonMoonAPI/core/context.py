"""Propagasi ``contextvars`` dan patch terbatas tanpa monkey patch global."""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Awaitable, Callable, Generator, Mapping
from contextlib import contextmanager
from typing import Any

__all__ = [
    "copy_context_vars",
    "run_in_thread",
    "scoped_patch",
]


def copy_context_vars() -> contextvars.Context:
    """Salin contextvars aktif untuk diteruskan ke thread/task lain.

    Returns:
        Salinan :class:`contextvars.Context` yang tidak berbagi perubahan baru.

    """
    return contextvars.copy_context()


async def run_in_thread[**P, T](
    fn: Callable[P, T],
    *args: P.args,
    **kwargs: P.kwargs,
) -> T:
    """Jalankan fungsi sinkron di thread sambil mempertahankan contextvars.

    Catatan: untuk kerja CPU berat gunakan process pool, bukan fungsi ini.

    Args:
        fn: Fungsi yang akan dijalankan di thread.
        *args: Argumen posisional.
        **kwargs: Argumen kata kunci.

    Returns:
        Nilai kembali dari ``fn``.

    """
    ctx = contextvars.copy_context()
    return await asyncio.to_thread(ctx.run, fn, *args, **kwargs)


@contextmanager
def scoped_patch(target: object, name: str, value: Any) -> Generator[None, None, None]:
    """Pasang atribut sementara lalu kembalikan saat keluar (termasuk error).

    Ini menggantikan monkey patch global permanen: perubahan selalu dipulihkan.

    Args:
        target: Objek yang atributnya diubah sementara.
        name: Nama atribut.
        value: Nilai sementara.

    Yields:
        ``None``.

    Examples:
        >>> class A: x = 1
        >>> with scoped_patch(A, "x", 2):
        ...     A.x
        2
        >>> A.x
        1

    """
    missing = object()
    previous = getattr(target, name, missing)
    setattr(target, name, value)
    try:
        yield
    finally:
        if previous is missing:
            delattr(target, name)
        else:
            setattr(target, name, previous)


def apply_context_map(values: Mapping[contextvars.ContextVar[Any], Any]) -> contextvars.Context:
    """Bangun Context baru dengan nilai tertentu (helper test/worker)."""
    ctx = contextvars.copy_context()
    for var, value in values.items():
        ctx.run(var.set, value)
    return ctx


async def _await_value[T](coro: Awaitable[T]) -> T:
    return await coro


async def gather_with_context[T](coros: list[Awaitable[T]]) -> list[T]:
    """Jalankan awaitable dengan salinan context masing-masing."""
    tasks = [asyncio.create_task(_await_value(coro), context=copy_context_vars()) for coro in coros]
    return list(await asyncio.gather(*tasks))
