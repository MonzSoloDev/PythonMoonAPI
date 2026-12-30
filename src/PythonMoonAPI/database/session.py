"""Operasi transaksi, retry deadlock, bulk insert, dan lock baris."""

from __future__ import annotations

import asyncio
import inspect as pyinspect
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import Any, TypeVar

from sqlalchemy import insert, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)
from sqlalchemy.orm.exc import StaleDataError
from sqlalchemy.sql import Select

from PythonMoonAPI.core.errors import ValidationMoonError
from PythonMoonAPI.database.base import MoonAsyncSession
from PythonMoonAPI.database.errors import (
    DatabaseError,
    DeadlockError,
    OptimisticLockError,
)

__all__ = [
    "after_commit",
    "bulk_insert",
    "commit_with_version_check",
    "create_session_factory",
    "is_deadlock_error",
    "lock_rows",
    "row_lock_statement",
    "run_with_deadlock_retry",
    "transaction",
    "transaction_with_retry",
    "update_versioned",
]

T = TypeVar("T")
AfterCommitCallback = Callable[[], Awaitable[object] | object]


def create_session_factory(
    engine: AsyncEngine,
    *,
    expire_on_commit: bool = False,
) -> async_sessionmaker[AsyncSession]:
    """Buat session factory async dengan filter soft delete dan tenant aktif.

    Args:
        engine: AsyncEngine yang dimiliki event loop saat ini.
        expire_on_commit: Apakah atribut di-expire setelah commit.

    Returns:
        :class:`async_sessionmaker` yang membuat :class:`MoonAsyncSession`.

    Examples:
        >>> # factory = create_session_factory(engine)
        >>> callable(create_session_factory)
        True

    """
    return async_sessionmaker(
        engine,
        class_=MoonAsyncSession,
        expire_on_commit=expire_on_commit,
    )


async def _maybe_await(value: Awaitable[object] | object) -> object:
    if pyinspect.isawaitable(value):
        return await value
    return value


@asynccontextmanager
async def transaction(
    factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Jalankan transaksi pendek yang commit otomatis.

    Jangan melakukan I/O eksternal (HTTP, Redis, queue) di dalam blok transaksi;
    gunakan :func:`after_commit` agar efek samping berjalan setelah commit.

    Args:
        factory: Session factory async.

    Yields:
        :class:`AsyncSession` yang terikat pada transaksi aktif.

    Raises:
        DatabaseError: Jika operasi SQL gagal.

    Examples:
        >>> async def insert_one(factory: async_sessionmaker[AsyncSession]) -> None:
        ...     async with transaction(factory) as session:
        ...         session.add(object())

    """
    async with factory() as session:
        try:
            async with session.begin():
                yield session
        except SQLAlchemyError as exc:
            raise DatabaseError("Transaksi database gagal.") from exc
        callbacks = list(session.info.pop("moonapi_after_commit", []))
    for callback in callbacks:
        await _maybe_await(callback())


def after_commit(session: AsyncSession, callback: AfterCommitCallback) -> None:
    """Daftarkan efek samping yang dijalankan setelah transaksi commit.

    Callback tidak dijalankan bila transaksi rollback.

    Args:
        session: Session di dalam :func:`transaction`.
        callback: Fungsi sync/async tanpa argumen.

    Examples:
        >>> # after_commit(session, lambda: notify())
        >>> callable(after_commit)
        True

    """
    callbacks = session.info.setdefault("moonapi_after_commit", [])
    if isinstance(callbacks, list):
        callbacks.append(callback)


def is_deadlock_error(exc: BaseException) -> bool:
    """Deteksi deadlock PostgreSQL atau serialization failure.

    Args:
        exc: Exception SQLAlchemy/driver.

    Returns:
        ``True`` bila exception merupakan deadlock/serialization failure.

    Examples:
        >>> is_deadlock_error(ValueError("biasa"))
        False

    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        orig = getattr(current, "orig", None)
        for candidate in (current, orig):
            if candidate is None:
                continue
            for attr in ("pgcode", "sqlstate"):
                code = getattr(candidate, attr, None)
                if isinstance(code, str) and code.lower() in {"40p01", "40001"}:
                    return True
            message = " ".join(str(arg) for arg in getattr(candidate, "args", ())).lower()
            if any(
                phrase in message
                for phrase in (
                    "deadlock detected",
                    "could not serialize access",
                    "serialization failure",
                    "40p01",
                    "40001",
                )
            ):
                return True
        current = current.__cause__ or current.__context__
    return False


async def run_with_deadlock_retry(
    operation: Callable[[], Awaitable[T]],
    *,
    retries: int = 3,
    base_delay: float = 0.05,
    max_delay: float = 2.0,
    sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
) -> T:
    """Jalankan operasi dengan retry terbatas untuk deadlock database.

    Args:
        operation: Callable async yang menjalankan satu percobaan transaksi.
        retries: Jumlah retry tambahan setelah percobaan pertama.
        base_delay: Delay awal backoff eksponensial (detik).
        max_delay: Batas atas delay (detik).
        sleep: Fungsi sleep async yang dapat diinjeksi untuk test.

    Returns:
        Hasil operasi yang berhasil.

    Raises:
        DeadlockError: Jika deadlock tetap terjadi setelah semua retry.
        ValidationMoonError: Jika parameter retry tidak valid.

    Examples:
        >>> async def work() -> int:
        ...     return 42
        >>> asyncio.run(run_with_deadlock_retry(work))
        42

    """
    if retries < 0:
        raise ValidationMoonError("retries tidak boleh negatif.")
    if base_delay < 0 or max_delay < 0:
        raise ValidationMoonError("delay retry tidak boleh negatif.")
    attempt = 0
    while True:
        try:
            return await operation()
        except Exception as exc:
            if not is_deadlock_error(exc):
                raise
            if attempt >= retries:
                raise DeadlockError("Deadlock database tetap terjadi setelah retry.") from exc
            delay = min(base_delay * (2**attempt), max_delay)
            attempt += 1
            await sleep(delay)


async def transaction_with_retry(
    factory: async_sessionmaker[AsyncSession],
    work: Callable[[AsyncSession], Awaitable[T]],
    *,
    retries: int = 3,
    base_delay: float = 0.05,
    max_delay: float = 2.0,
    sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
) -> T:
    """Jalankan :func:`transaction` dengan retry deadlock.

    Args:
        factory: Session factory async.
        work: Fungsi async yang menerima session transaksi.
        retries: Jumlah retry tambahan.
        base_delay: Delay awal backoff.
        max_delay: Batas atas delay.
        sleep: Fungsi sleep async.

    Returns:
        Hasil ``work``.

    Examples:
        >>> async def use(factory: async_sessionmaker[AsyncSession]) -> None:
        ...     async def work(session: AsyncSession) -> None:
        ...         session.add(object())
        ...     await transaction_with_retry(factory, work)

    """

    async def attempt() -> T:
        async with transaction(factory) as session:
            return await work(session)

    return await run_with_deadlock_retry(
        attempt,
        retries=retries,
        base_delay=base_delay,
        max_delay=max_delay,
        sleep=sleep,
    )


def _primary_key_attribute(model: type[Any], id_column: Any | None) -> Any:
    if id_column is not None:
        return id_column
    mapper = model.__mapper__  # pyright: ignore[reportAttributeAccessIssue]
    primary_key = mapper.primary_key[0]
    return getattr(model, primary_key.key)


def row_lock_statement(
    model: type[Any],
    identifiers: Sequence[Any],
    *,
    id_column: Any | None = None,
) -> Select[tuple[Any, ...]]:
    """Bangun SELECT ``FOR UPDATE`` dengan urutan primary key konsisten.

    Mengurutkan ID sebelum query mencegah deadlock akibat urutan lock berbeda.

    Args:
        model: Kelas model SQLAlchemy.
        identifiers: Daftar primary key yang akan dikunci.
        id_column: Kolom primary key opsional.

    Returns:
        Statement SELECT dengan ``ORDER BY`` dan ``FOR UPDATE``.

    Examples:
        >>> # row_lock_statement(User, [3, 1, 2])
        >>> callable(row_lock_statement)
        True

    """
    pk_attr = _primary_key_attribute(model, id_column)
    ordered = sorted(set(identifiers))
    return select(model).where(pk_attr.in_(ordered)).order_by(pk_attr).with_for_update()


async def lock_rows(
    session: AsyncSession,
    model: type[Any],
    identifiers: Sequence[Any],
    *,
    id_column: Any | None = None,
) -> list[Any]:
    """Kunci baris dalam urutan primary key yang konsisten.

    Args:
        session: Session aktif (harus berada dalam transaksi).
        model: Kelas model SQLAlchemy.
        identifiers: Primary key baris yang dikunci.
        id_column: Kolom primary key opsional.

    Returns:
        Baris terkunci terurut menaik berdasarkan primary key.

    Examples:
        >>> # rows = await lock_rows(session, User, [3, 1])
        >>> callable(lock_rows)
        True

    """
    if not identifiers:
        return []
    statement = row_lock_statement(model, identifiers, id_column=id_column)
    result = await session.scalars(statement)
    return list(result.all())


async def bulk_insert(
    session: AsyncSession,
    model: type[Any],
    rows: Sequence[Mapping[str, Any]],
    *,
    batch_size: int = 500,
) -> int:
    """Insert banyak baris per batch memakai ``session.execute(insert(Model), rows)``.

    Args:
        session: Session aktif.
        model: Kelas model SQLAlchemy.
        rows: Daftar mapping kolom.
        batch_size: Jumlah baris per eksekusi SQL.

    Returns:
        Total baris yang di-insert.

    Raises:
        ValidationMoonError: Jika ``rows`` kosong atau ``batch_size`` tidak valid.

    Examples:
        >>> async def insert_many(session: AsyncSession) -> int:
        ...     return await bulk_insert(session, object, [{"name": "a"}])

    """
    if batch_size < 1:
        raise ValidationMoonError("batch_size minimal 1.")
    if not rows:
        raise ValidationMoonError("rows tidak boleh kosong.")
    inserted = 0
    for start in range(0, len(rows), batch_size):
        chunk = [dict(row) for row in rows[start : start + batch_size]]
        await session.execute(insert(model), chunk)
        inserted += len(chunk)
    return inserted


async def update_versioned(
    session: AsyncSession,
    model: type[Any],
    identifier: Any,
    *,
    expected_version: int,
    values: Mapping[str, Any],
    id_column: Any | None = None,
) -> Any:
    """Update baris dengan optimistic lock eksplisit berdasarkan kolom versi.

    Args:
        session: Session aktif.
        model: Kelas model dengan :class:`VersionMixin`.
        identifier: Primary key baris.
        expected_version: Versi yang dibaca pemanggil.
        values: Kolom yang diubah.
        id_column: Kolom primary key opsional.

    Returns:
        Instance model terbaru setelah update.

    Raises:
        OptimisticLockError: Jika versi sudah berubah atau baris tidak ada.

    Examples:
        >>> # updated = await update_versioned(
        ... #     session, Doc, 1, expected_version=2, values={"name": "baru"}
        ... # )
        >>> callable(update_versioned)
        True

    """
    pk_attr = _primary_key_attribute(model, id_column)
    version_attr = model.version  # pyright: ignore[reportAttributeAccessIssue]
    statement = (
        update(model)
        .where(pk_attr == identifier, version_attr == expected_version)
        .values(**dict(values), version=expected_version + 1)
        .returning(model)
    )
    result = await session.execute(statement)
    updated = result.scalar_one_or_none()
    if updated is None:
        raise OptimisticLockError("Versi baris sudah berubah atau baris tidak ditemukan.")
    return updated


async def commit_with_version_check(session: AsyncSession) -> None:
    """Commit sesi ORM dan petakan ``StaleDataError`` ke :class:`OptimisticLockError`.

    Args:
        session: Session dengan perubahan yang memakai :class:`VersionMixin`.

    Raises:
        OptimisticLockError: Jika update kalah balapan dengan penulis lain.

    Examples:
        >>> # await commit_with_version_check(session)
        >>> callable(commit_with_version_check)
        True

    """
    try:
        await session.commit()
    except StaleDataError as exc:
        await session.rollback()
        raise OptimisticLockError("Update ditolak karena versi baris sudah berubah.") from exc
