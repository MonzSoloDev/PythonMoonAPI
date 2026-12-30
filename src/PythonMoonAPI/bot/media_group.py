"""Penggabungan update media group Telegram dengan debounce (BOT-06)."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = ["MediaGroup", "MediaGroupCollector"]


@dataclass(frozen=True, slots=True)
class MediaGroup:
    """Sekumpulan item media yang berasal dari ``media_group_id`` sama."""

    group_id: str
    chat_id: int
    items: tuple[Mapping[str, Any], ...]


GroupHandler = Callable[[MediaGroup], Awaitable[None]]
ErrorCallback = Callable[[BaseException], None]


@dataclass(slots=True)
class _PendingGroup:
    chat_id: int
    items: list[Mapping[str, Any]]
    timer: asyncio.Task[None] | None = None


class MediaGroupCollector:
    """Kumpulkan pesan album lalu panggil handler sekali setelah jendela waktu.

    Args:
        handler: Callback async untuk media group lengkap.
        window_seconds: Jendela debounce sejak item terakhir.
        max_items: Batas item per group; saat tercapai group langsung di-flush.
        max_pending_groups: Batas group yang tertampung.
        on_error: Callback untuk error handler yang tidak boleh hilang.

    """

    def __init__(
        self,
        handler: GroupHandler,
        *,
        window_seconds: float = 1.0,
        max_items: int = 10,
        max_pending_groups: int = 1000,
        on_error: ErrorCallback | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds harus positif.")
        if max_items < 1:
            raise ValueError("max_items minimal 1.")
        if max_pending_groups < 1:
            raise ValueError("max_pending_groups minimal 1.")
        self._handler = handler
        self._window = window_seconds
        self._max_items = max_items
        self._max_pending = max_pending_groups
        self._on_error = on_error
        self._pending: dict[str, _PendingGroup] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    def _track(self, task: asyncio.Task[None]) -> None:
        self._tasks.add(task)
        task.add_done_callback(self._task_done)

    def _task_done(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            return
        exception = task.exception()
        if exception is not None and self._on_error is not None:
            self._on_error(exception)

    def add_message(self, message: Mapping[str, Any]) -> bool:
        """Tambahkan pesan ke buffer media group.

        Returns:
            ``True`` bila pesan memiliki ``media_group_id`` dan diterima.

        """
        group_id = message.get("media_group_id")
        if not isinstance(group_id, str) or not group_id:
            return False
        chat = message.get("chat")
        if not isinstance(chat, Mapping) or "id" not in chat:
            raise ValueError("Pesan media group memerlukan chat.id.")
        chat_id = int(chat["id"])
        pending = self._pending.get(group_id)
        if pending is None:
            if len(self._pending) >= self._max_pending:
                raise ValueError("Terlalu banyak media group tertunda.")
            pending = _PendingGroup(chat_id=chat_id, items=[])
            self._pending[group_id] = pending
        pending.items.append(message)
        if pending.timer is not None and not pending.timer.done():
            pending.timer.cancel()
            pending.timer = None
        if len(pending.items) >= self._max_items:
            flush_task = asyncio.get_running_loop().create_task(self._flush_group(group_id))
            self._track(flush_task)
            return True
        timer = asyncio.get_running_loop().create_task(self._debounced_flush(group_id))
        pending.timer = timer
        self._track(timer)
        return True

    async def _debounced_flush(self, group_id: str) -> None:
        await asyncio.sleep(self._window)
        await self._flush_group(group_id)

    async def _flush_group(self, group_id: str) -> None:
        pending = self._pending.pop(group_id, None)
        if pending is None:
            return
        if pending.timer is not None and not pending.timer.done():
            pending.timer.cancel()
        group = MediaGroup(
            group_id=group_id,
            chat_id=pending.chat_id,
            items=tuple(pending.items),
        )
        await self._handler(group)

    async def aclose(self) -> None:
        """Batalkan timer lalu flush semua group yang tertunda."""
        for pending in self._pending.values():
            if pending.timer is not None and not pending.timer.done():
                pending.timer.cancel()
        for group_id in list(self._pending):
            try:
                await self._flush_group(group_id)
            except Exception as exc:
                if self._on_error is not None:
                    self._on_error(exc)
        tasks = set(self._tasks)
        if tasks:
            with contextlib.suppress(Exception):
                await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
