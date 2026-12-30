"""Operasi migrasi index PostgreSQL yang tidak memblokir penulisan."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import AbstractContextManager
from typing import Any, Protocol

from PythonMoonAPI.core.errors import ConfigError

__all__ = ["create_index_concurrently", "drop_index_concurrently"]


class MigrationDialect(Protocol):
    """Dialect Alembic minimal yang dibutuhkan helper."""

    @property
    def name(self) -> str: ...


class MigrationContext(Protocol):
    """Konteks Alembic minimal dengan blok autocommit."""

    @property
    def dialect(self) -> MigrationDialect: ...

    def autocommit_block(self) -> AbstractContextManager[Any]: ...


class MigrationOperations(Protocol):
    """Operasi Alembic minimal yang dipakai helper konkuren."""

    def get_context(self) -> MigrationContext: ...

    def create_index(
        self,
        index_name: str,
        table_name: str,
        columns: Sequence[str],
        **kw: Any,
    ) -> Any: ...

    def drop_index(self, index_name: str, table_name: str | None = None, **kw: Any) -> Any: ...


def _require_postgresql(ops: MigrationOperations, *, operation: str) -> None:
    dialect_name = ops.get_context().dialect.name
    if dialect_name != "postgresql":
        raise ConfigError(
            f"{operation} CONCURRENTLY hanya didukung PostgreSQL (dialect: {dialect_name})."
        )


def create_index_concurrently(
    ops: MigrationOperations,
    index_name: str,
    table_name: str,
    columns: Sequence[str],
    *,
    unique: bool = False,
) -> None:
    """Buat index secara ``CONCURRENTLY`` dalam blok ``autocommit_block``.

    ``CREATE INDEX CONCURRENTLY`` tidak boleh berjalan di dalam transaksi; Alembic
    menyediakan ``autocommit_block()`` untuk keluar dari transaksi migrasi sementara.

    Args:
        ops: Objek operasi Alembic (biasanya ``alembic.op``).
        index_name: Nama index.
        table_name: Nama tabel.
        columns: Daftar nama kolom.
        unique: Apakah index unik.

    Raises:
        ConfigError: Jika dialect bukan PostgreSQL.

    Examples:
        >>> # from alembic import op
        >>> # create_index_concurrently(op, "ix_users_email", "users", ["email"], unique=True)
        >>> callable(create_index_concurrently)
        True

    """
    _require_postgresql(ops, operation="Create index")
    kwargs: dict[str, Any] = {"postgresql_concurrently": True}
    if unique:
        kwargs["unique"] = True
    with ops.get_context().autocommit_block():
        ops.create_index(index_name, table_name, list(columns), **kwargs)


def drop_index_concurrently(
    ops: MigrationOperations,
    index_name: str,
    *,
    table_name: str | None = None,
) -> None:
    """Hapus index secara ``CONCURRENTLY`` dalam blok ``autocommit_block``.

    Args:
        ops: Objek operasi Alembic.
        index_name: Nama index.
        table_name: Nama tabel opsional.

    Raises:
        ConfigError: Jika dialect bukan PostgreSQL.

    Examples:
        >>> # drop_index_concurrently(op, "ix_users_email", table_name="users")
        >>> callable(drop_index_concurrently)
        True

    """
    _require_postgresql(ops, operation="Drop index")
    kwargs: dict[str, Any] = {"postgresql_concurrently": True}
    with ops.get_context().autocommit_block():
        ops.drop_index(index_name, table_name, **kwargs)
