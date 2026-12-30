"""Kontrol graceful shutdown dan sinyal SIGTERM/SIGINT (APP-01)."""

from __future__ import annotations

import asyncio
import inspect
import signal
from collections.abc import AsyncGenerator, Callable, Iterable
from contextlib import asynccontextmanager
from typing import Any

__all__ = ["ShutdownController"]


class ShutdownController:
    """Mengelola status shutdown, pelacakan request in-flight, dan cleanup."""

    def __init__(self, *, timeout: float = 10.0) -> None:
        self._timeout = timeout
        self._event = asyncio.Event()
        self._inflight = 0
        self._drained = asyncio.Event()
        self._drained.set()
        self._installed_signals: list[tuple[asyncio.AbstractEventLoop, signal.Signals]] = []

    @property
    def stopping(self) -> bool:
        """Apakah sinyal shutdown sudah dipicu."""
        return self._event.is_set()

    def trigger(self) -> None:
        """Picu event shutdown."""
        self._event.set()

    async def wait(self) -> None:
        """Tunggu hingga shutdown dipicu."""
        await self._event.wait()

    def install_signal_handlers(
        self,
        loop: asyncio.AbstractEventLoop,
        *,
        signals: Iterable[signal.Signals] = (signal.SIGTERM, signal.SIGINT),
    ) -> tuple[signal.Signals, ...]:
        """Pasang handler sinyal pada event loop dan kembalikan sinyal yang terpasang."""
        installed: list[signal.Signals] = []
        for sig in signals:
            loop.add_signal_handler(sig, self.trigger)
            self._installed_signals.append((loop, sig))
            installed.append(sig)
        return tuple(installed)

    def remove_signal_handlers(self, loop: asyncio.AbstractEventLoop) -> None:
        """Lepas seluruh handler sinyal yang pernah dipasang pada loop."""
        remaining: list[tuple[asyncio.AbstractEventLoop, signal.Signals]] = []
        for item_loop, sig in self._installed_signals:
            if item_loop is loop:
                loop.remove_signal_handler(sig)
            else:
                remaining.append((item_loop, sig))
        self._installed_signals = remaining

    @asynccontextmanager
    async def track(self) -> AsyncGenerator[None]:
        """Lacak pekerjaan in-flight agar shutdown menunggu penyelesaiannya."""
        self._inflight += 1
        self._drained.clear()
        try:
            yield
        finally:
            self._inflight -= 1
            if self._inflight == 0:
                self._drained.set()

    async def shutdown(
        self,
        *,
        cleanup: Callable[[], Any] | None = None,
        timeout: float | None = None,
    ) -> bool:
        """Tunggu pekerjaan in-flight selesai dalam batas timeout lalu jalankan cleanup."""
        self.trigger()
        effective_timeout = self._timeout if timeout is None else timeout
        try:
            await asyncio.wait_for(self._drained.wait(), timeout=effective_timeout)
        except TimeoutError:
            return False
        if cleanup is not None:
            res = cleanup()
            if inspect.isawaitable(res):
                await res
        return True
