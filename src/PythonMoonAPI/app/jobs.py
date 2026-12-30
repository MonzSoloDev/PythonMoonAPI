"""Penjadwalan job terdistribusi agar tidak berjalan ganda antar worker (APP-13)."""

from __future__ import annotations

import inspect
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "DistributedLock",
    "JobRunResult",
    "LockToken",
    "RedisLock",
    "ScheduledJobRunner",
]

_RELEASE_SCRIPT = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
"""


@dataclass(frozen=True, slots=True)
class LockToken:
    """Token kepemilikan lock terdistribusi."""

    key: str
    owner: str
    value: str


@runtime_checkable
class DistributedLock(Protocol):
    """Kontrak lock terdistribusi untuk koordinasi antar worker."""

    async def acquire(self, key: str, *, ttl: float, owner: str) -> LockToken | None:
        """Ambil lock untuk key tertentu; kembalikan None bila sedang dipegang worker lain."""
        ...

    async def release(self, key: str, token: LockToken) -> bool:
        """Lepas lock hanya jika token masih cocok."""
        ...


class RedisLock:
    """Implementasi DistributedLock berbasis Redis SET NX PX dan Lua release."""

    def __init__(self, client: Any, *, key_prefix: str = "moon:lock:") -> None:
        self._client = client
        self._key_prefix = key_prefix

    def _full_key(self, key: str) -> str:
        return f"{self._key_prefix}{key}"

    async def acquire(self, key: str, *, ttl: float, owner: str) -> LockToken | None:
        """Ambil lock di Redis dengan TTL milidetik."""
        token_value = f"{owner}:{secrets.token_hex(16)}"
        px = max(1, int(ttl * 1000))
        acquired = await self._client.set(self._full_key(key), token_value, nx=True, px=px)
        if not acquired:
            return None
        return LockToken(key=key, owner=owner, value=token_value)

    async def release(self, key: str, token: LockToken) -> bool:
        """Lepas lock secara atomik jika nilai token di Redis masih cocok."""
        result = await self._client.eval(_RELEASE_SCRIPT, 1, self._full_key(key), token.value)
        return bool(result)


@dataclass(frozen=True, slots=True)
class JobRunResult:
    """Hasil eksekusi scheduled job."""

    ran: bool
    result: Any = None


class ScheduledJobRunner:
    """Menjalankan scheduled job hanya pada satu worker yang berhasil memegang lock."""

    def __init__(self, lock: DistributedLock, *, owner: str) -> None:
        self._lock = lock
        self._owner = owner

    async def run(
        self,
        job_name: str,
        fn: Callable[[], Any],
        *,
        ttl: float = 60.0,
    ) -> JobRunResult:
        """Eksekusi job jika lock berhasil diambil."""
        token = await self._lock.acquire(job_name, ttl=ttl, owner=self._owner)
        if token is None:
            return JobRunResult(ran=False, result=None)
        try:
            res = fn()
            if inspect.isawaitable(res):
                res = await res
            return JobRunResult(ran=True, result=res)
        finally:
            await self._lock.release(job_name, token)
