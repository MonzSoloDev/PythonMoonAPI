"""Rate limit login dan lockout sementara dengan state eksternal."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from PythonMoonAPI.core.errors import ConfigError, RateLimitError, ValidationMoonError

__all__ = [
    "LoginAttemptStore",
    "LoginRateLimiter",
    "LoginState",
]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


@dataclass(frozen=True, slots=True)
class LoginState:
    """State percobaan login untuk satu identifier.

    Attributes:
        failures: Jumlah kegagalan dalam window aktif.
        window_started_at: Awal window penghitungan.
        locked_until: Akhir lockout sementara atau ``None``.

    """

    failures: int
    window_started_at: datetime
    locked_until: datetime | None = None


class LoginAttemptStore(Protocol):
    """Penyimpanan state percobaan login eksternal (Redis/database)."""

    def get(self, key: str) -> LoginState | None:
        """Ambil state untuk identifier."""
        ...

    def put(self, key: str, state: LoginState) -> None:
        """Simpan state."""
        ...

    def delete(self, key: str) -> None:
        """Hapus state."""
        ...


class LoginRateLimiter:
    """Batasi percobaan login dan kunci sementara setelah terlalu banyak gagal.

    Args:
        store: Penyimpanan state eksternal.
        max_failures: Jumlah kegagalan sebelum lockout.
        lockout: Durasi lockout sementara.
        window: Jendela waktu penghitungan kegagalan.
        clock: Sumber waktu UTC-aware.

    Raises:
        ConfigError: Bila konfigurasi tidak valid.

    Examples:
        >>> from datetime import datetime, UTC
        >>> state: dict[str, LoginState] = {}
        >>> class Store:
        ...     def get(self, k): return state.get(k)
        ...     def put(self, k, s): state[k] = s
        ...     def delete(self, k): state.pop(k, None)
        >>> limiter = LoginRateLimiter(Store(), max_failures=2)
        >>> limiter.record_failure("alice").failures
        1
        >>> limiter.record_failure("alice").locked_until is not None
        True

    """

    __slots__ = ("_clock", "_lockout", "_max_failures", "_store", "_window")

    def __init__(
        self,
        store: LoginAttemptStore,
        *,
        max_failures: int = 5,
        lockout: timedelta = timedelta(minutes=15),
        window: timedelta = timedelta(minutes=15),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(max_failures, int) or isinstance(max_failures, bool) or max_failures < 1:
            raise ConfigError("max_failures harus int >= 1.")
        if not isinstance(lockout, timedelta) or lockout <= timedelta(0):
            raise ConfigError("lockout harus timedelta positif.")
        if not isinstance(window, timedelta) or window <= timedelta(0):
            raise ConfigError("window harus timedelta positif.")
        self._store = store
        self._max_failures = max_failures
        self._lockout = lockout
        self._window = window
        self._clock = clock if clock is not None else _utcnow
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    @staticmethod
    def _validate_identifier(identifier: str) -> None:
        if not isinstance(identifier, str) or not identifier:
            raise ValidationMoonError("Identifier login tidak boleh kosong.")

    def _active_state(self, identifier: str, now: datetime) -> LoginState | None:
        state = self._store.get(identifier)
        if state is None:
            return None
        if state.locked_until is not None:
            if now < state.locked_until:
                return state
            self._store.delete(identifier)
            return None
        if now - state.window_started_at >= self._window:
            self._store.delete(identifier)
            return None
        return state

    def ensure_allowed(self, identifier: str) -> None:
        """Pastikan identifier tidak sedang terkunci.

        Args:
            identifier: Kunci rate limit, misalnya username dan/atau IP.

        Raises:
            ValidationMoonError: Bila identifier kosong.
            RateLimitError: Bila masih dalam lockout sementara.

        Examples:
            >>> state: dict[str, LoginState] = {}
            >>> class Store:
            ...     def get(self, k): return state.get(k)
            ...     def put(self, k, s): state[k] = s
            ...     def delete(self, k): state.pop(k, None)
            >>> LoginRateLimiter(Store()).ensure_allowed("alice")

        """
        self._validate_identifier(identifier)
        now = self._now()
        state = self._active_state(identifier, now)
        if state is not None and state.locked_until is not None and now < state.locked_until:
            retry_after = max(1, math.ceil((state.locked_until - now).total_seconds()))
            raise RateLimitError(
                "Terlalu banyak percobaan login. Coba lagi nanti.",
                code="login_locked",
            )

    def record_failure(self, identifier: str) -> LoginState:
        """Catat kegagalan login dan aktifkan lockout bila mencapai batas.

        Args:
            identifier: Kunci rate limit.

        Returns:
            State terbaru.

        Raises:
            ValidationMoonError: Bila identifier kosong.
            RateLimitError: Bila identifier sudah terkunci.

        """
        self._validate_identifier(identifier)
        now = self._now()
        state = self._active_state(identifier, now)
        if state is not None and state.locked_until is not None and now < state.locked_until:
            raise RateLimitError(
                "Terlalu banyak percobaan login. Coba lagi nanti.",
                code="login_locked",
            )
        if state is None:
            failures = 1
            window_started = now
        else:
            failures = state.failures + 1
            window_started = state.window_started_at
        locked_until = now + self._lockout if failures >= self._max_failures else None
        updated = LoginState(
            failures=failures,
            window_started_at=window_started,
            locked_until=locked_until,
        )
        self._store.put(identifier, updated)
        return updated

    def record_success(self, identifier: str) -> None:
        """Reset hitungan kegagalan setelah login sukses.

        Args:
            identifier: Kunci rate limit.

        Raises:
            ValidationMoonError: Bila identifier kosong.

        """
        self._validate_identifier(identifier)
        self._store.delete(identifier)
