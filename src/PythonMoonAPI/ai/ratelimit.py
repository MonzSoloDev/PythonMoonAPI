"""Resiliensi provider: queue, semaphore, backoff, dan cache (AI-09)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import random
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Protocol

from PythonMoonAPI.ai.errors import (
    ProviderRateLimitError,
    StreamCancelledError,
)
from PythonMoonAPI.ai.types import (
    ChatRequest,
    ChatResponse,
    EmbedResponse,
    StreamChunk,
)
from PythonMoonAPI.core.errors import (
    ExternalServiceError,
    MoonAPIError,
    RateLimitError,
    TimeoutMoonError,
)

__all__ = [
    "AsyncCache",
    "MemoryTTLCache",
    "ProviderRateLimitError",
    "ResilientProvider",
    "TokenBucketRateLimiter",
    "compose_backoff",
    "parse_retry_after",
]

Clock = Callable[[], float]
Sleeper = Callable[[float], Awaitable[None]]


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> float | None:
    """Ubah header ``Retry-After`` menjadi detik.

    Mendukung angka detik dan HTTP-date. Nilai negatif/valid dianggap nol.

    Args:
        value: Nilai header mentah.
        now: Waktu referensi untuk HTTP-date (default UTC sekarang).

    Returns:
        Detik tunggu atau ``None`` bila tidak valid.

    Examples:
        >>> parse_retry_after("3")
        3.0

    """
    if value is None:
        return None
    candidate = value.strip()
    if not candidate:
        return None
    try:
        seconds = float(candidate)
    except ValueError:
        try:
            target = parsedate_to_datetime(candidate)
        except (TypeError, ValueError):
            return None
        if target.tzinfo is None:
            target = target.replace(tzinfo=UTC)
        reference = now or datetime.now(UTC)
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=UTC)
        return max(0.0, (target - reference).total_seconds())
    if seconds != seconds:  # NaN
        return None
    return max(0.0, seconds)


def compose_backoff(
    attempt: int,
    *,
    base_delay: float = 0.5,
    max_delay: float = 30.0,
    jitter: float = 0.0,
    rng: Callable[[], float] | None = None,
) -> float:
    """Hitung exponential backoff dengan jitter opsional.

    Args:
        attempt: Indeks percobaan mulai 0.
        base_delay: Jeda dasar dalam detik.
        max_delay: Batas atas jeda.
        jitter: Fraksi jitter 0..1 (mengurangi delay secara acak).
        rng: Sumber angka acak 0..1; default ``random.random``.

    Returns:
        Jeda dalam detik.

    Raises:
        ValueError: Bila parameter tidak valid.

    Examples:
        >>> compose_backoff(2, base_delay=0.5, max_delay=5.0)
        2.0

    """
    if attempt < 0:
        raise ValueError("attempt tidak boleh negatif.")
    if base_delay <= 0 or max_delay <= 0:
        raise ValueError("base_delay dan max_delay harus positif.")
    if not 0.0 <= jitter <= 1.0:
        raise ValueError("jitter harus di antara 0 dan 1.")
    delay = min(base_delay * (2.0**attempt), max_delay)
    if jitter:
        random_value = (rng or random.random)()
        delay *= 1.0 - jitter * random_value
    return delay


class AsyncCache(Protocol):
    """Kontrak cache async untuk respons provider."""

    async def get(self, key: str) -> Any | None:
        """Ambil nilai atau ``None``."""
        ...

    async def set(self, key: str, value: Any) -> None:
        """Simpan nilai dengan TTL bawaan implementasi."""
        ...


class MemoryTTLCache:
    """Cache LRU dengan TTL untuk satu proses; dapat diganti cache bersama.

    Args:
        max_size: Jumlah entri maksimum.
        ttl_seconds: Umur entri dalam detik.
        clock: Sumber waktu monotonic yang dapat disuntikkan.

    Examples:
        >>> cache = MemoryTTLCache(max_size=10, ttl_seconds=60.0)
        >>> asyncio.run(cache.set("a", 1))
        >>> asyncio.run(cache.get("a"))
        1

    """

    def __init__(
        self,
        *,
        max_size: int = 256,
        ttl_seconds: float = 60.0,
        clock: Clock = time.monotonic,
    ) -> None:
        if max_size < 1:
            raise ValueError("max_size minimal 1.")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds harus positif.")
        self._max_size = max_size
        self._ttl = ttl_seconds
        self._clock = clock
        self._items: OrderedDict[str, tuple[Any, float]] = OrderedDict()

    async def get(self, key: str) -> Any | None:
        """Ambil nilai yang belum kedaluwarsa dan perbarui urutan LRU."""
        item = self._items.get(key)
        if item is None:
            return None
        value, expires_at = item
        if expires_at <= self._clock():
            self._items.pop(key, None)
            return None
        self._items.move_to_end(key)
        return value

    async def set(self, key: str, value: Any) -> None:
        """Simpan nilai dan evict entri tertua bila melebihi kapasitas."""
        self._items[key] = (value, self._clock() + self._ttl)
        self._items.move_to_end(key)
        while len(self._items) > self._max_size:
            self._items.popitem(last=False)

    async def delete(self, key: str) -> None:
        """Hapus entri bila ada."""
        self._items.pop(key, None)


class TokenBucketRateLimiter:
    """Rate limiter token bucket async dengan antrean adil.

    Args:
        rate_per_second: Kecepatan pengisian token per detik.
        burst: Kapasitas burst maksimum.
        clock: Sumber waktu monotonic.
        sleep: Fungsi tidur async yang dapat disuntikkan untuk pengujian.

    Examples:
        >>> limiter = TokenBucketRateLimiter(rate_per_second=5, burst=5)
        >>> asyncio.run(limiter.acquire())

    """

    def __init__(
        self,
        *,
        rate_per_second: float,
        burst: int = 1,
        clock: Clock = time.monotonic,
        sleep: Sleeper = asyncio.sleep,
    ) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second harus positif.")
        if burst < 1:
            raise ValueError("burst minimal 1.")
        self._rate = rate_per_second
        self._capacity = float(burst)
        self._tokens = float(burst)
        self._clock = clock
        self._sleep = sleep
        self._last = clock()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: float = 1.0) -> None:
        """Ambil token, menunggu bila buffer kosong."""
        if tokens <= 0 or tokens > self._capacity:
            raise ValueError("Jumlah token tidak valid.")
        async with self._lock:
            while True:
                now = self._clock()
                elapsed = max(0.0, now - self._last)
                self._last = now
                self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return
                wait = (tokens - self._tokens) / self._rate
                await self._sleep(wait)


@dataclass(frozen=True, slots=True)
class _RetryConfig:
    max_attempts: int = 3
    base_delay: float = 0.5
    max_delay: float = 30.0
    jitter: float = 0.0


def _is_retryable(exc: BaseException) -> bool:
    return isinstance(
        exc,
        (
            ProviderRateLimitError,
            ExternalServiceError,
            TimeoutMoonError,
            ConnectionError,
            TimeoutError,
            OSError,
        ),
    )


def _chat_cache_payload(request: ChatRequest) -> Mapping[str, object]:
    return {
        "messages": [
            {"role": m.role, "content": m.content, "name": m.name} for m in request.messages
        ],
        "model": request.model,
        "max_tokens": request.max_tokens,
        "temperature": request.temperature,
    }


def _cache_key(prefix: str, payload: object) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return f"{prefix}:{serialized}"


class ResilientProvider:
    """Decorator provider dengan semaphore, rate limit, retry backoff, dan cache.

    Args:
        inner: Adapter provider sebenarnya.
        max_concurrency: Jumlah request bersamaan maksimum (semaphore/queue).
        rate_limiter: Token bucket opsional.
        cache: Cache opsional untuk respons sukses.
        max_attempts: Batas percobaan total.
        base_delay: Jeda dasar backoff.
        max_delay: Jeda maksimum backoff.
        jitter: Fraksi jitter backoff.
        sleep: Fungsi tidur async yang dapat disuntikkan.
        rng: Sumber acak untuk jitter.

    Examples:
        >>> provider = ResilientProvider(inner, max_concurrency=4)  # doctest: +SKIP

    """

    def __init__(
        self,
        inner: Any,
        *,
        max_concurrency: int = 4,
        rate_limiter: TokenBucketRateLimiter | None = None,
        cache: AsyncCache | None = None,
        max_attempts: int = 3,
        base_delay: float = 0.5,
        max_delay: float = 30.0,
        jitter: float = 0.0,
        sleep: Sleeper = asyncio.sleep,
        rng: Callable[[], float] | None = None,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency minimal 1.")
        if max_attempts < 1:
            raise ValueError("max_attempts minimal 1.")
        self._inner = inner
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._rate_limiter = rate_limiter
        self._cache = cache
        self._retry = _RetryConfig(
            max_attempts=max_attempts,
            base_delay=base_delay,
            max_delay=max_delay,
            jitter=jitter,
        )
        self._sleep = sleep
        self._rng = rng or random.random

    async def _acquire(self, queue_timeout: float | None) -> None:
        try:
            if queue_timeout is None:
                await self._semaphore.acquire()
            else:
                await asyncio.wait_for(self._semaphore.acquire(), timeout=queue_timeout)
        except TimeoutError as exc:
            raise RateLimitError("Antrean provider penuh; coba lagi nanti.") from exc
        if self._rate_limiter is not None:
            with contextlib.suppress(Exception):
                try:
                    await self._rate_limiter.acquire()
                except Exception:
                    self._semaphore.release()
                    raise

    async def _run(
        self,
        operation: Callable[[], Awaitable[Any]],
        *,
        cache_key: str,
        expected_type: type[Any],
        queue_timeout: float | None,
    ) -> Any:
        if self._cache is not None:
            cached = await self._cache.get(cache_key)
            if isinstance(cached, expected_type):
                return cached
        await self._acquire(queue_timeout)
        try:
            last_error: Exception | None = None
            for attempt in range(self._retry.max_attempts):
                try:
                    result = await operation()
                except Exception as exc:
                    last_error = exc
                    if attempt >= self._retry.max_attempts - 1 or not _is_retryable(exc):
                        break
                    retry_after = (
                        exc.retry_after if isinstance(exc, ProviderRateLimitError) else None
                    )
                    delay = (
                        min(retry_after, self._retry.max_delay)
                        if retry_after is not None
                        else compose_backoff(
                            attempt,
                            base_delay=self._retry.base_delay,
                            max_delay=self._retry.max_delay,
                            jitter=self._retry.jitter,
                            rng=self._rng,
                        )
                    )
                    await self._sleep(delay)
                    continue
                if self._cache is not None:
                    await self._cache.set(cache_key, result)
                return result
            if last_error is None:
                raise ExternalServiceError("Provider tidak mengembalikan hasil.")
            if isinstance(last_error, MoonAPIError):
                raise last_error
            raise ExternalServiceError("Provider gagal setelah retry.") from last_error
        finally:
            self._semaphore.release()

    async def generate(
        self, request: ChatRequest, *, queue_timeout: float | None = None
    ) -> ChatResponse:
        """Hasilkan chat dengan antrean, retry, dan cache."""
        key = _cache_key("chat", _chat_cache_payload(request))
        result = await self._run(
            lambda: self._inner.generate(request),
            cache_key=key,
            expected_type=ChatResponse,
            queue_timeout=queue_timeout,
        )
        assert isinstance(result, ChatResponse)  # invariant internal
        return result

    async def embed(
        self, texts: Sequence[str], *, model: str, queue_timeout: float | None = None
    ) -> EmbedResponse:
        """Hasilkan embedding dengan antrean, retry, dan cache."""
        key = _cache_key("embed", {"texts": list(texts), "model": model})
        result = await self._run(
            lambda: self._inner.embed(texts, model=model),
            cache_key=key,
            expected_type=EmbedResponse,
            queue_timeout=queue_timeout,
        )
        assert isinstance(result, EmbedResponse)  # invariant internal
        return result

    async def stream(
        self, request: ChatRequest, *, queue_timeout: float | None = None
    ) -> AsyncIterator[StreamChunk]:
        """Streaming dengan semaphore; tidak melakukan retry setelah chunk pertama."""
        await self._acquire(queue_timeout)
        try:
            async for chunk in self._inner.stream(request):
                yield chunk
        except asyncio.CancelledError as exc:
            raise StreamCancelledError("Streaming dibatalkan.") from exc
        finally:
            self._semaphore.release()
