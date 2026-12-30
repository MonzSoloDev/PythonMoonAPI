"""Konteks tenant dan DDL row-level security PostgreSQL."""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import TextClause

from PythonMoonAPI.core.errors import ValidationMoonError
from PythonMoonAPI.database.base import TENANT_INFO_KEY

__all__ = [
    "enable_row_level_security",
    "tenant_scope",
    "tenant_setting_statement",
]

_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_identifier(value: str, *, label: str) -> str:
    if not _IDENTIFIER_PATTERN.match(value):
        raise ValidationMoonError(f"{label} bukan identifier SQL yang valid.")
    return value


@contextmanager
def tenant_scope(session: AsyncSession, tenant_id: str) -> Iterator[AsyncSession]:
    """Pasang konteks tenant pada session untuk query dan write yang aman.

    Semua SELECT pada model :class:`TenantMixin` otomatis difilter ke tenant ini;
    INSERT baru otomatis diberi ``tenant_id`` dan perubahan ``tenant_id`` ditolak.

    Args:
        session: Session aktif.
        tenant_id: ID tenant non-kosong.

    Yields:
        Session yang sama dengan konteks tenant terpasang.

    Raises:
        ValidationMoonError: Jika ``tenant_id`` kosong atau bukan string.

    Examples:
        >>> async def list_items(session: AsyncSession) -> list[object]:
        ...     with tenant_scope(session, "tenant-a"):
        ...         return list((await session.scalars(select(TenantModel))).all())

    """
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValidationMoonError("tenant_id harus string non-kosong.")
    previous = session.info.get(TENANT_INFO_KEY)
    session.info[TENANT_INFO_KEY] = tenant_id
    try:
        yield session
    finally:
        if previous is None:
            session.info.pop(TENANT_INFO_KEY, None)
        else:
            session.info[TENANT_INFO_KEY] = previous


def enable_row_level_security(
    table_name: str,
    *,
    tenant_column: str = "tenant_id",
    policy_name: str = "tenant_isolation",
) -> tuple[str, ...]:
    """Hasilkan DDL PostgreSQL untuk mengaktifkan row-level security per tenant.

    Policy memakai ``current_setting('app.tenant_id', true)`` sehingga aplikasi
    wajib mengisi setting tersebut per transaksi (mis. dengan
    :func:`tenant_setting_statement`).

    Args:
        table_name: Nama tabel.
        tenant_column: Nama kolom tenant.
        policy_name: Nama policy.

    Returns:
        Tuple statement SQL yang dapat dieksekusi berurutan.

    Raises:
        ValidationMoonError: Jika nama identifier tidak valid.

    Examples:
        >>> ddl = enable_row_level_security("items")
        >>> any("ENABLE ROW LEVEL SECURITY" in stmt for stmt in ddl)
        True

    """
    table = _validate_identifier(table_name, label="table_name")
    column = _validate_identifier(tenant_column, label="tenant_column")
    policy = _validate_identifier(policy_name, label="policy_name")
    predicate = f"{column} = current_setting('app.tenant_id', true)"
    return (
        f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY',
        f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY',
        (f'CREATE POLICY "{policy}" ON "{table}" USING ({predicate}) WITH CHECK ({predicate})'),
    )


def tenant_setting_statement(tenant_id: str) -> TextClause:
    """Buat statement PostgreSQL ``set_config`` lokal transaksi untuk tenant.

    Args:
        tenant_id: ID tenant non-kosong.

    Returns:
        TextClause dengan bind parameter ``tenant_id``.

    Raises:
        ValidationMoonError: Jika ``tenant_id`` kosong.

    Examples:
        >>> stmt = tenant_setting_statement("tenant-a")
        >>> "set_config" in str(stmt)
        True

    """
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValidationMoonError("tenant_id harus string non-kosong.")
    statement = text("SELECT set_config('app.tenant_id', :tenant_id, true)")
    return statement.bindparams(tenant_id=tenant_id)
