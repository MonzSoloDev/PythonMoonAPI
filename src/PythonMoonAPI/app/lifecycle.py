"""Inisialisasi lifespan aplikasi secara concurrent tanpa blocking (APP-04)."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable, Sequence
from typing import Any

__all__ = ["run_initializers"]


async def _run_one(fn: Callable[[], Any]) -> Any:
    res = fn()
    if inspect.isawaitable(res):
        return await res
    return res


async def run_initializers(
    initializers: Sequence[Callable[[], Any]],
    *,
    timeout: float = 10.0,
) -> list[Any]:
    """Jalankan seluruh initializer secara concurrent dengan batas timeout."""
    if not initializers:
        return []
    coro = asyncio.gather(*(_run_one(fn) for fn in initializers))
    return list(await asyncio.wait_for(coro, timeout=timeout))
