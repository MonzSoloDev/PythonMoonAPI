"""Deduplikasi update dan handler idempotent (BOT-02)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from PythonMoonAPI.bot.fsm import StateStore

__all__ = ["IdempotentHandler", "IdempotentResult", "UpdateDeduplicator"]

T = TypeVar("T")


class UpdateDeduplicator:
    """Klaim update ID secara atomik agar update hanya diproses sekali.

    Args:
        store: State store dengan operasi ``set_if_absent`` atomik.
        ttl_seconds: Lama update ID diingat.

    Examples:
        >>> dedupe = UpdateDeduplicator(store, ttl_seconds=3600)
        >>> asyncio.run(dedupe.claim(123))
        True

    """

    def __init__(self, store: StateStore, *, ttl_seconds: float = 86_400.0) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds harus positif.")
        self._store = store
        self._ttl = ttl_seconds

    @staticmethod
    def _key(update_id: int | str) -> str:
        text = str(update_id).strip()
        if not text:
            raise ValueError("update_id tidak boleh kosong.")
        return f"dedupe:{text}"

    async def claim(self, update_id: int | str) -> bool:
        """Klaim update; ``True`` bila update baru, ``False`` bila duplikat."""
        return await self._store.set_if_absent(self._key(update_id), "1", ttl_seconds=self._ttl)

    async def release(self, update_id: int | str) -> None:
        """Lepas klaim agar update gagal dapat dicoba ulang."""
        await self._store.delete(self._key(update_id))


@dataclass(frozen=True, slots=True)
class IdempotentResult(Generic[T]):
    """Hasil eksekusi handler idempotent."""

    executed: bool
    value: T | None


class IdempotentHandler:
    """Wrapper handler yang mengeksekusi sekali per update ID.

    Bila handler gagal, klaim dilepas sehingga pengiriman ulang dapat mencoba
    lagi; selama handler sedang berjalan, duplikat konkuren ditolak.

    Args:
        deduplicator: Deduplicator update.

    """

    def __init__(self, deduplicator: UpdateDeduplicator) -> None:
        self._dedupe = deduplicator

    async def handle(
        self,
        update_id: int | str,
        action: Callable[[], Awaitable[T]],
    ) -> IdempotentResult[T]:
        """Jalankan ``action`` hanya bila update belum pernah diproses.

        Args:
            update_id: ID update.
            action: Fungsi async yang idempotent.

        Returns:
            IdempotentResult; ``executed=False`` untuk duplikat.

        Raises:
            Exception: Exception dari ``action`` diteruskan setelah klaim dilepas.

        """
        claimed = await self._dedupe.claim(update_id)
        if not claimed:
            return IdempotentResult(executed=False, value=None)
        try:
            value = await action()
        except BaseException:
            await self._dedupe.release(update_id)
            raise
        return IdempotentResult(executed=True, value=value)
