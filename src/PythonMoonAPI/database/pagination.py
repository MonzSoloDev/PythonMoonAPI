"""Keyset pagination yang deterministik dan bebas offset besar."""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Generic, TypeVar

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["KeysetPage", "decode_cursor", "encode_cursor", "paginate_keyset"]

ModelT = TypeVar("ModelT")
MAX_PAGE_SIZE = 1000


@dataclass(frozen=True)
class KeysetPage(Generic[ModelT]):
    """Satu halaman hasil keyset pagination.

    Attributes:
        items: Baris pada halaman ini.
        next_cursor: Cursor halaman berikutnya, atau ``None`` bila habis.
        has_more: Apakah masih ada halaman berikutnya.

    """

    items: tuple[ModelT, ...]
    next_cursor: str | None
    has_more: bool


def _encode_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return {"__datetime__": value.isoformat()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    raise ValidationMoonError(f"Tipe nilai cursor tidak didukung: {type(value).__name__}.")


def _decode_value(value: Any) -> Any:
    if isinstance(value, dict) and "__datetime__" in value:
        raw = value.get("__datetime__")
        if not isinstance(raw, str):
            raise ValidationMoonError("Nilai datetime cursor tidak valid.")
        try:
            return datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValidationMoonError("Nilai datetime cursor tidak valid.") from exc
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    raise ValidationMoonError("Struktur nilai cursor tidak valid.")


def encode_cursor(values: Sequence[Any]) -> str:
    """Encode nilai kolom order menjadi cursor URL-safe base64.

    Args:
        values: Nilai kolom sesuai urutan ``order_by``.

    Returns:
        String cursor yang aman dipakai di query string.

    Examples:
        >>> decode_cursor(encode_cursor([1, "a"]))
        [1, 'a']

    """
    payload = json.dumps(
        [_encode_value(value) for value in values],
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decode_cursor(cursor: str) -> list[Any]:
    """Decode cursor menjadi daftar nilai kolom.

    Args:
        cursor: Cursor hasil :func:`encode_cursor`.

    Returns:
        Daftar nilai kolom.

    Raises:
        ValidationMoonError: Jika cursor rusak atau bukan base64/JSON valid.

    Examples:
        >>> decode_cursor(encode_cursor([42]))
        [42]

    """
    if not cursor:
        raise ValidationMoonError("Cursor tidak boleh kosong.")
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ValidationMoonError("Cursor pagination tidak valid.") from exc
    if not isinstance(data, list):
        raise ValidationMoonError("Cursor pagination tidak valid.")
    return [_decode_value(item) for item in data]


def _keyset_predicate(
    columns: Sequence[Any],
    values: Sequence[Any],
    directions: Sequence[bool],
) -> Any:
    clauses: list[Any] = []
    for index, column in enumerate(columns):
        equality = [columns[j] == values[j] for j in range(index)]
        comparison = column < values[index] if directions[index] else column > values[index]
        clauses.append(and_(*equality, comparison))
    return or_(*clauses)


async def paginate_keyset(
    session: AsyncSession,
    model: type[ModelT],
    *,
    order_by: Sequence[Any],
    descending: bool | Sequence[bool] = False,
    limit: int = 50,
    cursor: str | None = None,
    where: Sequence[Any] = (),
) -> KeysetPage[ModelT]:
    """Ambil satu halaman dengan keyset pagination berbasis kolom order.

    Args:
        session: Session aktif.
        model: Kelas model SQLAlchemy.
        order_by: Kolom mapped yang menjadi urutan deterministik (harus unik).
        descending: Arah urutan global atau per kolom.
        limit: Jumlah baris per halaman (1..1000).
        cursor: Cursor dari halaman sebelumnya.
        where: Predikat tambahan.

    Returns:
        :class:`KeysetPage` berisi item dan cursor berikutnya.

    Raises:
        ValidationMoonError: Jika parameter tidak valid atau cursor rusak.

    Examples:
        >>> async def page(session: AsyncSession) -> KeysetPage[object]:
        ...     return await paginate_keyset(session, object, order_by=[])

    """
    if limit < 1 or limit > MAX_PAGE_SIZE:
        raise ValidationMoonError(f"limit harus di antara 1 dan {MAX_PAGE_SIZE}.")
    columns = list(order_by)
    if not columns:
        raise ValidationMoonError("order_by minimal berisi satu kolom.")
    if isinstance(descending, bool):
        directions = [descending] * len(columns)
    else:
        directions = list(descending)
        if len(directions) != len(columns):
            raise ValidationMoonError("Panjang descending harus sama dengan order_by.")

    statement = select(model)
    if where:
        statement = statement.where(*where)
    if cursor is not None:
        values = decode_cursor(cursor)
        if len(values) != len(columns):
            raise ValidationMoonError("Jumlah nilai cursor tidak sesuai order_by.")
        statement = statement.where(_keyset_predicate(columns, values, directions))

    order_clauses = [
        column.desc() if desc else column.asc()
        for column, desc in zip(columns, directions, strict=True)
    ]
    statement = statement.order_by(*order_clauses).limit(limit + 1)
    result = await session.scalars(statement)
    rows = list(result.all())
    has_more = len(rows) > limit
    page_items = rows[:limit]
    next_cursor: str | None = None
    if has_more and page_items:
        last = page_items[-1]
        values = [getattr(last, column.key) for column in columns]
        next_cursor = encode_cursor(values)
    return KeysetPage(items=tuple(page_items), next_cursor=next_cursor, has_more=has_more)
