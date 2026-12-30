"""Contextvar request ID agar terbawa lintas pemanggilan async."""

from __future__ import annotations

import contextvars

__all__ = [
    "bind_request_id",
    "get_request_id",
    "request_id_var",
    "reset_request_id",
    "set_request_id",
]

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "moonapi_request_id", default=None
)


def get_request_id() -> str | None:
    """Ambil request ID aktif pada context saat ini."""
    return request_id_var.get()


def set_request_id(request_id: str) -> contextvars.Token[str | None]:
    """Set request ID dan kembalikan token untuk reset."""
    return request_id_var.set(request_id)


def reset_request_id(token: contextvars.Token[str | None]) -> None:
    """Pulihkan request ID sebelumnya."""
    request_id_var.reset(token)


def bind_request_id(request_id: str) -> contextvars.Token[str | None]:
    """Alias yang lebih ekspresif untuk dipakai middleware."""
    return set_request_id(request_id)
