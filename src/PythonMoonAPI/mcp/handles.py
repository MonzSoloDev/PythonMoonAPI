"""Handle eksplisit untuk state lintas pemanggilan pada server MCP stateless."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from PythonMoonAPI.mcp.errors import HandleNotFoundError

__all__ = ["HandleStore", "is_handle_store", "require_handle"]


@runtime_checkable
class HandleStore(Protocol):
    """Kontrak penyimpanan state yang dialamatkan oleh handle eksplisit.

    Implementasi produksi sebaiknya berada di Redis/database sehingga server
    MCP tetap stateless dan dapat di-scale horizontal.
    """

    async def load(self, handle: str) -> Mapping[str, Any] | None:
        """Ambil payload untuk handle, atau ``None`` bila tidak ada."""
        ...

    async def save(self, handle: str, payload: Mapping[str, Any], *, ttl_seconds: int) -> None:
        """Simpan payload dengan TTL positif."""
        ...

    async def delete(self, handle: str) -> None:
        """Hapus handle."""
        ...


def is_handle_store(candidate: object) -> bool:
    """Periksa apakah objek memenuhi protokol :class:`HandleStore`.

    Args:
        candidate: Objek yang akan diperiksa.

    Returns:
        ``True`` bila objek memiliki seluruh method async kontrak.

    Examples:
        >>> is_handle_store(object())
        False

    """
    return isinstance(candidate, HandleStore)


def require_handle(handle: str) -> str:
    """Validasi format handle eksplisit sebelum diteruskan ke store.

    Args:
        handle: Handle dari input tool.

    Returns:
        Handle yang sudah divalidasi.

    Raises:
        HandleNotFoundError: Bila handle kosong atau terlalu panjang.

    Examples:
        >>> require_handle("abc-123")
        'abc-123'

    """
    if not handle or len(handle) > 128 or not handle.isprintable():
        raise HandleNotFoundError("Handle tidak valid.")
    return handle
