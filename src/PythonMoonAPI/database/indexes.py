"""Index PostgreSQL untuk JSONB (GIN) dan full-text search."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import Index, func, literal_column
from sqlalchemy.sql import ColumnElement

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["full_text_index", "full_text_search", "gin_jsonb_index"]

_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_identifier(value: str, *, label: str) -> str:
    if not _IDENTIFIER_PATTERN.match(value):
        raise ValidationMoonError(f"{label} bukan identifier SQL yang valid.")
    return value


def gin_jsonb_index(
    name: str,
    column: Any,
    *,
    path_ops: bool = True,
) -> Index:
    """Buat index GIN untuk kolom JSONB agar query containment cepat.

    Args:
        name: Nama index.
        column: Kolom bertipe JSONB.
        path_ops: Gunakan operator class ``jsonb_path_ops``.

    Returns:
        :class:`sqlalchemy.Index` dengan ``postgresql_using='gin'``.

    Examples:
        >>> # index = gin_jsonb_index("ix_docs_payload", Doc.__table__.c.payload)
        >>> callable(gin_jsonb_index)
        True

    """
    index_name = _validate_identifier(name, label="name")
    kwargs: dict[str, Any] = {"postgresql_using": "gin"}
    if path_ops:
        kwargs["postgresql_ops"] = {column.key: "jsonb_path_ops"}
    return Index(index_name, column, **kwargs)


def _tsvector_expression(
    columns: tuple[Any, ...],
    *,
    config: str,
) -> ColumnElement[Any]:
    config_literal = literal_column(f"'{config}'::regconfig")
    concatenated = func.concat_ws(" ", *columns)
    return func.to_tsvector(config_literal, concatenated)


def full_text_index(
    name: str,
    table: Any,
    columns: tuple[str, ...],
    *,
    config: str = "simple",
) -> Index:
    """Buat index ekspresi GIN ``to_tsvector`` untuk pencarian full-text.

    Args:
        name: Nama index.
        table: Objek ``Table`` SQLAlchemy.
        columns: Nama kolom teks yang digabung.
        config: Konfigurasi text search PostgreSQL (identifier valid).

    Returns:
        :class:`sqlalchemy.Index` ekspresi dengan ``USING gin``.

    Raises:
        ValidationMoonError: Jika nama index/konfigurasi/kolom tidak valid.

    Examples:
        >>> # index = full_text_index("ix_posts_fts", Post.__table__, ("title", "body"))
        >>> callable(full_text_index)
        True

    """
    index_name = _validate_identifier(name, label="name")
    validated_config = _validate_identifier(config, label="config")
    if not columns:
        raise ValidationMoonError("columns minimal berisi satu kolom.")
    expressions = []
    for column_name in columns:
        key = _validate_identifier(column_name, label="column")
        if key not in table.c:
            raise ValidationMoonError(f"Kolom {key!r} tidak ada pada tabel.")
        expressions.append(table.c[key])
    tsvector = _tsvector_expression(tuple(expressions), config=validated_config)
    index = Index(index_name, tsvector, postgresql_using="gin")
    table.append_constraint(index)
    return index


def full_text_search(*args: Any, config: str = "simple") -> ColumnElement[Any]:
    """Bangun predikat full-text ``tsvector @@ plainto_tsquery`` tanpa LIKE.

    Argumen posisional adalah kolom-kolom teks diikuti query string terakhir.

    Args:
        *args: Satu atau lebih kolom teks, lalu query pencarian sebagai argumen terakhir.
        config: Konfigurasi text search PostgreSQL (identifier valid).

    Returns:
        Ekspresi boolean SQLAlchemy untuk klausa ``WHERE``.

    Raises:
        ValidationMoonError: Jika argumen atau konfigurasi tidak valid.

    Examples:
        >>> # stmt = select(Doc).where(full_text_search(Doc.title, Doc.body, "moon"))
        >>> callable(full_text_search)
        True

    """
    validated_config = _validate_identifier(config, label="config")
    if len(args) < 2:
        raise ValidationMoonError("full_text_search butuh minimal satu kolom dan query.")
    query = args[-1]
    if not isinstance(query, str) or not query.strip():
        raise ValidationMoonError("Query full-text harus string non-kosong.")
    columns = args[:-1]
    tsvector = _tsvector_expression(tuple(columns), config=validated_config)
    tsquery = func.plainto_tsquery(literal_column(f"'{validated_config}'::regconfig"), query)
    return tsvector.op("@@")(tsquery)
