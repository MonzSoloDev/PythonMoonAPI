"""Konfigurasi connection pool dan manajemen async engine per event loop."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["DatabaseEngineManager", "PoolSettings", "ping_engine"]


@dataclass(frozen=True)
class PoolSettings:
    """Ukuran pool yang dihitung per worker proses.

    Args:
        workers: Jumlah worker proses yang berbagi database.
        pool_size_per_worker: Koneksi idle yang dipertahankan tiap worker.
        max_overflow_per_worker: Koneksi tambahan sementara tiap worker.
        pool_timeout: Batas waktu menunggu koneksi dari pool (detik).
        pool_recycle: Umur maksimum koneksi sebelum didaur ulang (detik).
        max_total_connections: Anggaran total koneksi lintas worker (opsional).

    Examples:
        >>> PoolSettings(workers=4, pool_size_per_worker=10).per_worker()
        (10, 5)

    """

    workers: int = 1
    pool_size_per_worker: int = 10
    max_overflow_per_worker: int = 5
    pool_timeout: float = 30.0
    pool_recycle: int = 1800
    max_total_connections: int | None = None

    def __post_init__(self) -> None:
        if self.workers < 1:
            raise ValidationMoonError("workers minimal 1.")
        if self.pool_size_per_worker < 1:
            raise ValidationMoonError("pool_size_per_worker minimal 1.")
        if self.max_overflow_per_worker < 0:
            raise ValidationMoonError("max_overflow_per_worker tidak boleh negatif.")
        if self.pool_timeout <= 0:
            raise ValidationMoonError("pool_timeout harus lebih besar dari 0.")
        if self.pool_recycle < 1:
            raise ValidationMoonError("pool_recycle minimal 1 detik.")
        if self.max_total_connections is not None and self.max_total_connections < self.workers:
            raise ValidationMoonError(
                "max_total_connections harus cukup untuk minimal satu koneksi per worker."
            )

    def per_worker(self) -> tuple[int, int]:
        """Hitung ``(pool_size, max_overflow)`` efektif untuk satu worker.

        Returns:
            Tuple ukuran pool dan overflow setelah dibatasi anggaran total.

        """
        size = self.pool_size_per_worker
        overflow = self.max_overflow_per_worker
        if self.max_total_connections is not None:
            budget = max(1, self.max_total_connections // self.workers)
            if size + overflow > budget:
                size = max(1, min(size, budget))
                overflow = max(0, budget - size)
        return size, overflow

    @property
    def total_max_connections(self) -> int:
        """Batas atas koneksi total semua worker."""
        size, overflow = self.per_worker()
        return (size + overflow) * self.workers

    def engine_kwargs(self, url: str) -> dict[str, Any]:
        """Bangun kwargs pool yang sesuai backend database.

        SQLite memakai pool bawaan SQLAlchemy (``StaticPool``/``NullPool``) sehingga
        parameter ukuran pool tidak diteruskan.

        Args:
            url: URL SQLAlchemy.

        Returns:
            Kwargs untuk :func:`sqlalchemy.ext.asyncio.create_async_engine`.

        Examples:
            >>> PoolSettings().engine_kwargs("sqlite+aiosqlite:///local.db")
            {}

        """
        backend = make_url(url).get_backend_name()
        if backend == "sqlite":
            return {}
        size, overflow = self.per_worker()
        return {
            "pool_size": size,
            "max_overflow": overflow,
            "pool_timeout": self.pool_timeout,
            "pool_recycle": self.pool_recycle,
        }


class DatabaseEngineManager:
    """Pemilik async engine yang terikat pada event loop aktif.

    ``AsyncEngine`` tidak boleh dipakai lintas event loop. Manager ini membuat engine
    terpisah untuk setiap event loop dan mengembalikan engine yang sama selama berada
    di loop yang sama.

    Args:
        url: URL SQLAlchemy async.
        pool: Konfigurasi pool per worker.
        echo: Aktifkan logging SQL.
        connect_args: Argumen tambahan untuk driver database.

    Examples:
        >>> manager = DatabaseEngineManager("sqlite+aiosqlite:///app.db")
        >>> async def run() -> bool:
        ...     engine = manager.engine_for_loop()
        ...     await manager.dispose()
        ...     return engine.dialect.name == "sqlite"
        >>> asyncio.run(run())
        True

    """

    def __init__(
        self,
        url: str,
        *,
        pool: PoolSettings | None = None,
        echo: bool = False,
        connect_args: dict[str, Any] | None = None,
    ) -> None:
        self._url = url
        self._pool = pool or PoolSettings()
        self._echo = echo
        self._connect_args: dict[str, Any] = dict(connect_args or {})
        self._engines: dict[int, tuple[AsyncEngine, asyncio.AbstractEventLoop]] = {}

    @property
    def url(self) -> str:
        """URL database yang dikelola."""
        return self._url

    @property
    def pool(self) -> PoolSettings:
        """Konfigurasi pool yang dipakai."""
        return self._pool

    def engine_for_loop(self, loop: asyncio.AbstractEventLoop | None = None) -> AsyncEngine:
        """Ambil atau buat engine untuk event loop yang sedang berjalan.

        Args:
            loop: Event loop target; default loop yang sedang berjalan.

        Returns:
            AsyncEngine yang terikat pada ``loop``.

        Examples:
            >>> async def get_name() -> str:
            ...     manager = DatabaseEngineManager("sqlite+aiosqlite:///:memory:")
            ...     engine = manager.engine_for_loop()
            ...     name = engine.dialect.name
            ...     await manager.dispose()
            ...     return name
            >>> asyncio.run(get_name())
            'sqlite'

        """
        target = loop or asyncio.get_running_loop()
        key = id(target)
        existing = self._engines.get(key)
        if existing is not None and existing[1] is target and not target.is_closed():
            return existing[0]
        if existing is not None:
            stale_engine, _stale_loop = existing
            self._engines.pop(key, None)
            stale_engine.sync_engine.dispose()
        kwargs: dict[str, Any] = {
            "echo": self._echo,
            **self._pool.engine_kwargs(self._url),
        }
        if self._connect_args:
            kwargs["connect_args"] = dict(self._connect_args)
        engine = create_async_engine(self._url, **kwargs)
        self._engines[key] = (engine, target)
        return engine

    async def dispose(self) -> None:
        """Dispose semua engine yang pernah dibuat manager ini."""
        entries = list(self._engines.values())
        self._engines.clear()
        for engine, loop in entries:
            if loop.is_closed():
                engine.sync_engine.dispose()
            else:
                await engine.dispose()

    async def __aenter__(self) -> DatabaseEngineManager:
        """Masuk konteks async dan siapkan engine untuk loop ini."""
        self.engine_for_loop()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> None:
        """Dispose engine saat keluar konteks."""
        await self.dispose()


async def ping_engine(engine: AsyncEngine, *, timeout: float = 2.0) -> bool:
    """Cek koneksi database dengan query ringan berbatas waktu.

    Args:
        engine: AsyncEngine yang dicek.
        timeout: Batas waktu dalam detik.

    Returns:
        ``True`` jika ``SELECT 1`` berhasil, ``False`` untuk kegagalan/timeout.

    Examples:
        >>> async def check() -> bool:
        ...     engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        ...     result = await ping_engine(engine)
        ...     await engine.dispose()
        ...     return result
        >>> asyncio.run(check())
        True

    """
    try:
        async with asyncio.timeout(timeout):
            async with engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
    except (TimeoutError, SQLAlchemyError, OSError):
        return False
    return True
