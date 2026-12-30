"""Helper eager loading untuk mencegah N+1 query."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import selectinload
from sqlalchemy.sql import Select

__all__ = ["eager_load"]


def eager_load(statement: Select[Any], *relationships: Any) -> Select[Any]:
    """Tambahkan ``selectinload`` untuk relasi yang dibutuhkan.

    ``selectinload`` menjalankan satu query tambahan per relasi alih-alih satu query
    per baris induk (N+1).

    Args:
        statement: Statement SELECT ORM.
        *relationships: Atribut relasi model, mis. ``Parent.children``.

    Returns:
        Statement dengan opsi eager loading.

    Examples:
        >>> # stmt = eager_load(select(Parent), Parent.children)
        >>> callable(eager_load)
        True

    """
    if not relationships:
        return statement
    return statement.options(*(selectinload(relationship) for relationship in relationships))
