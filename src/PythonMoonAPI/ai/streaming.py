"""Streaming dengan pembatalan saat client disconnect dan batas durasi (AI-05)."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import TypeVar

from PythonMoonAPI.ai.errors import StreamCancelledError, StreamLimitError

__all__ = ["guarded_stream"]

T = TypeVar("T")


async def _cancel_task(task: asyncio.Task[object]) -> None:
    if not task.done():
        task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def guarded_stream(
    source: AsyncIterator[T],
    *,
    disconnect_event: asyncio.Event,
    max_duration: float,
    on_close: Callable[[], Awaitable[None]] | None = None,
) -> AsyncIterator[T]:
    """Bungkus stream agar dibatalkan saat client disconnect atau timeout.

    Stream sumber selalu ditutup (``aclose``) ketika dibatalkan, timeout, atau
    konsumen berhenti lebih awal. ``on_close`` dipanggil sekali pada kondisi
    pembatalan.

    Args:
        source: Async iterator dari provider.
        disconnect_event: Event yang di-set ketika client terputus.
        max_duration: Batas durasi total streaming dalam detik.
        on_close: Callback async opsional untuk membersihkan resource.

    Yields:
        Item dari ``source``.

    Raises:
        StreamCancelledError: Bila client terputus.
        StreamLimitError: Bila durasi melebihi ``max_duration``.
        ValueError: Bila ``max_duration`` tidak positif.

    Examples:
        >>> async def chunks() -> AsyncIterator[str]:
        ...     yield "a"
        >>> # guarded_stream(chunks(), disconnect_event=event, max_duration=5.0)

    """
    if max_duration <= 0:
        raise ValueError("max_duration harus positif.")
    iterator = source.__aiter__()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max_duration
    cancelled = False
    exhausted = False

    async def close_source() -> None:
        aclose = getattr(iterator, "aclose", None)
        if callable(aclose):
            await aclose()

    try:
        while True:
            if disconnect_event.is_set():
                cancelled = True
                raise StreamCancelledError("Client terputus saat streaming.")
            remaining = deadline - loop.time()
            if remaining <= 0:
                cancelled = True
                raise StreamLimitError("Durasi streaming melebihi batas.")
            next_task: asyncio.Task[T] = asyncio.ensure_future(anext(iterator))
            disconnect_task: asyncio.Task[bool] = asyncio.ensure_future(disconnect_event.wait())
            done, pending = await asyncio.wait(
                {next_task, disconnect_task},
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                await _cancel_task(task)
            if not done:
                cancelled = True
                raise StreamLimitError("Durasi streaming melebihi batas.")
            if disconnect_task in done and disconnect_event.is_set():
                if next_task not in done:
                    await _cancel_task(next_task)
                else:
                    with contextlib.suppress(BaseException):
                        next_task.result()
                cancelled = True
                raise StreamCancelledError("Client terputus saat streaming.")
            try:
                item = next_task.result()
            except StopAsyncIteration:
                exhausted = True
                return
            yield item
    finally:
        if not exhausted:
            cancelled = True
        await close_source()
        if cancelled and on_close is not None:
            await on_close()
