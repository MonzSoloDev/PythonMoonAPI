"""Circuit breaker dengan timeout dan fallback (APP-10)."""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Callable
from enum import StrEnum
from typing import Any, TypeVar

from PythonMoonAPI.core.errors import ExternalServiceError, TimeoutMoonError

__all__ = ["CircuitBreaker", "CircuitState"]

T = TypeVar("T")


class CircuitState(StrEnum):
    """Status state machine circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Circuit breaker async untuk melindungi panggilan ke dependensi eksternal."""

    def __init__(
        self,
        name: str,
        *,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        call_timeout: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.name = name
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout
        self._call_timeout = call_timeout
        self._clock = clock
        self._state = CircuitState.CLOSED
        self._failures = 0
        self._opened_at = 0.0

    @property
    def state(self) -> CircuitState:
        """Status circuit breaker saat ini."""
        if (
            self._state is CircuitState.OPEN
            and (self._clock() - self._opened_at) >= self._recovery_timeout
        ):
            return CircuitState.HALF_OPEN
        return self._state

    async def _run_fallback(self, fallback: Callable[[], Any]) -> Any:
        res = fallback()
        if inspect.isawaitable(res):
            return await res
        return res

    def _record_failure(self) -> None:
        self._failures += 1
        if self._state is CircuitState.HALF_OPEN or self._failures >= self._failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()

    def _record_success(self) -> None:
        self._failures = 0
        self._state = CircuitState.CLOSED

    async def call(
        self,
        fn: Callable[[], Any],
        *,
        fallback: Callable[[], Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        """Eksekusi fn melalui circuit breaker; gunakan fallback bila circuit terbuka."""
        current = self.state
        if current is CircuitState.OPEN:
            if fallback is not None:
                return await self._run_fallback(fallback)
            raise ExternalServiceError(f"Circuit breaker '{self.name}' sedang terbuka.")
        if current is CircuitState.HALF_OPEN:
            self._state = CircuitState.HALF_OPEN

        effective_timeout = self._call_timeout if timeout is None else timeout
        try:
            coro = fn()
            if inspect.isawaitable(coro):
                if effective_timeout is not None:
                    result = await asyncio.wait_for(coro, timeout=effective_timeout)
                else:
                    result = await coro
            else:
                result = coro
        except TimeoutError as exc:
            self._record_failure()
            if fallback is not None:
                return await self._run_fallback(fallback)
            raise TimeoutMoonError(f"Panggilan '{self.name}' timeout.") from exc
        except Exception:
            self._record_failure()
            if fallback is not None:
                return await self._run_fallback(fallback)
            raise
        self._record_success()
        return result
