"""Runner long-polling dengan shutdown graceful saat deploy (BOT-04, BOT-08)."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Mapping
from typing import Any

from PythonMoonAPI.bot.config import BotMode, TelegramBotConfig
from PythonMoonAPI.bot.dispatch import BotDispatcher
from PythonMoonAPI.bot.errors import ConfigError
from PythonMoonAPI.bot.shutdown import install_signal_handlers as _install_handlers
from PythonMoonAPI.bot.transport import ClosableTransport, PollingTransport
from PythonMoonAPI.core.errors import MoonAPIError

__all__ = ["BotRunner"]


class BotRunner:
    """Jalankan loop polling dan drain handler saat shutdown.

    Mode webhook tidak dijalankan runner ini (gunakan :class:`WebhookEndpoint`
    di server produksi), sehingga runner menolak konfigurasi webhook.

    Args:
        config: Konfigurasi bot.
        transport: Transport polling (dan opsional ``close``).
        dispatcher: Dispatcher update.
        shutdown_timeout: Batas waktu drain handler saat shutdown.
        install_signal_handlers: Pasang handler SIGTERM/SIGINT otomatis.

    Examples:
        >>> runner = BotRunner(config, transport, dispatcher)
        >>> asyncio.run(runner.run())  # doctest: +SKIP

    """

    def __init__(
        self,
        config: TelegramBotConfig,
        transport: PollingTransport,
        dispatcher: BotDispatcher,
        *,
        shutdown_timeout: float = 15.0,
        install_signal_handlers: bool = True,
    ) -> None:
        if config.mode is not BotMode.POLLING:
            raise ConfigError("BotRunner hanya untuk mode polling.")
        if shutdown_timeout <= 0:
            raise ValueError("shutdown_timeout harus positif.")
        self._config = config
        self._transport = transport
        self._dispatcher = dispatcher
        self._shutdown_timeout = shutdown_timeout
        self._install_signals = install_signal_handlers
        self._stop = asyncio.Event()
        self._stopped = False

    @property
    def stopped(self) -> bool:
        """Apakah runner sudah selesai shutdown."""
        return self._stopped

    async def request_shutdown(self) -> None:
        """Minta runner berhenti (misal dari handler sinyal deploy)."""
        self._stop.set()

    async def _poll_once(self, offset: int | None) -> tuple[int | None, Any]:
        poll_task = asyncio.ensure_future(
            self._transport.get_updates(
                offset=offset,
                timeout=self._config.polling_timeout,
                limit=self._config.polling_limit,
            )
        )
        stop_task = asyncio.ensure_future(self._stop.wait())
        try:
            done, pending = await asyncio.wait(
                {poll_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            if self._stop.is_set():
                if not poll_task.done():
                    poll_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await poll_task
                return offset, None
            try:
                updates = poll_task.result()
            except Exception as exc:
                if isinstance(exc, MoonAPIError):
                    raise
                raise MoonAPIError("Polling gagal.") from exc
            next_offset = offset
            for update in updates:
                if not isinstance(update, Mapping):
                    continue
                update_id = update.get("update_id")
                if isinstance(update_id, bool) or not isinstance(update_id, int):
                    continue
                next_offset = max(next_offset or 0, update_id + 1)
                await self._dispatcher.schedule(update)
            return next_offset, updates
        finally:
            for task in (poll_task, stop_task):
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

    async def run(self) -> None:
        """Jalankan polling sampai shutdown diminta lalu drain handler."""
        loop = asyncio.get_running_loop()
        if self._install_signals:
            _install_handlers(loop, self._stop)
        offset: int | None = None
        try:
            while not self._stop.is_set():
                try:
                    offset, updates = await self._poll_once(offset)
                except MoonAPIError:
                    if self._stop.is_set():
                        break
                    await self._sleep_or_stop()
                    continue
                if self._stop.is_set():
                    break
                if updates is not None and len(updates) == 0:
                    await self._sleep_or_stop()
        finally:
            await self._shutdown()

    async def _sleep_or_stop(self) -> None:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(
                self._stop.wait(),
                timeout=min(0.05, max(0.001, self._config.polling_timeout)),
            )

    async def _shutdown(self) -> None:
        try:
            await self._dispatcher.drain(timeout=self._shutdown_timeout)
            if isinstance(self._transport, ClosableTransport):
                await self._transport.close()
        finally:
            self._stopped = True
