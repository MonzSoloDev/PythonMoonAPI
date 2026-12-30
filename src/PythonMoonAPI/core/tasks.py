"""Pengelolaan task async agar referensi tidak hilang dan bisa dibatalkan."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from types import TracebackType
from typing import Any, Self, TypeVar

__all__ = ["TaskSupervisor"]

T = TypeVar("T")


async def _resolve_awaitable[T](awaitable: Awaitable[T]) -> T:
    return await awaitable


class TaskSupervisor:
    """Simpan referensi task agar tidak dibersihkan GC sebelum selesai.

    Args:
        name: Nama prefix untuk task.

    Examples:
        >>> async def main() -> list[int]:
        ...     async with TaskSupervisor() as sup:
        ...         t = sup.spawn(asyncio.sleep(0, result=7))
        ...         return [await t]
        >>> asyncio.run(main())
        [7]

    """

    def __init__(self, *, name: str = "moonapi-task") -> None:
        self._name = name
        self._tasks: set[asyncio.Task[Any]] = set()
        self._counter = 0

    def spawn(self, coro: Awaitable[T], *, name: str | None = None) -> asyncio.Task[T]:
        """Jadwalkan coroutine dan simpan referensinya sampai selesai."""
        self._counter += 1
        task_name = name or f"{self._name}-{self._counter}"
        task: asyncio.Task[T] = asyncio.create_task(_resolve_awaitable(coro), name=task_name)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def cancel_all(self) -> None:
        """Batalkan semua task yang masih berjalan dan tunggu penyelesaiannya."""
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def drain(self) -> None:
        """Tunggu semua task selesai tanpa membatalkannya."""
        tasks = list(self._tasks)
        if tasks:
            await asyncio.gather(*tasks)

    @property
    def tasks(self) -> frozenset[asyncio.Task[Any]]:
        """Salinan immutable daftar task aktif."""
        return frozenset(self._tasks)

    async def __aenter__(self) -> Self:
        """Masuk context manager."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Batalkan semua task yang tersisa saat keluar."""
        await self.cancel_all()
