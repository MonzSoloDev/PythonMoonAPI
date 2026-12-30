"""Protocol transport bot agar adapter SDK/HTTP dapat disuntikkan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "ClosableTransport",
    "PollingTransport",
    "TelegramTransport",
]


@runtime_checkable
class TelegramTransport(Protocol):
    """Operasi pengiriman pesan dan callback Telegram."""

    async def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        parse_mode: str | None = None,
        reply_markup: Mapping[str, Any] | None = None,
    ) -> None:
        """Kirim pesan teks ke chat."""
        ...

    async def answer_callback_query(
        self, callback_query_id: str, *, text: str | None = None
    ) -> None:
        """Jawab callback query agar indikator loading berhenti."""
        ...


@runtime_checkable
class PollingTransport(Protocol):
    """Operasi long-polling ``getUpdates``."""

    async def get_updates(
        self, *, offset: int | None, timeout: float, limit: int
    ) -> Sequence[Mapping[str, Any]]:
        """Ambil batch update dengan timeout long-poll yang eksplisit."""
        ...


@runtime_checkable
class ClosableTransport(Protocol):
    """Transport yang memiliki resource untuk ditutup saat shutdown."""

    async def close(self) -> None:
        """Tutup koneksi/resource transport."""
        ...
