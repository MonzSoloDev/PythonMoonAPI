"""Kontrak tipe generik dan helper kelengkapan cabang (TYPE-02/03/04/06/13)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal, Protocol, TypedDict, assert_never, overload, runtime_checkable

from PythonMoonAPI.core.errors import ConfigError

__all__ = [
    "AsyncCloser",
    "LogLevel",
    "RetryPolicy",
    "SupportsClose",
    "level_rank",
    "normalize_level",
    "parse_bool",
]


@runtime_checkable
class SupportsClose(Protocol):
    """Kontrak resource sinkron yang bisa ditutup."""

    def close(self) -> None:
        """Tutup resource."""
        ...


@runtime_checkable
class AsyncCloser(Protocol):
    """Kontrak resource async yang bisa ditutup."""

    def aclose(self) -> Awaitable[None]:
        """Tutup resource secara async."""
        ...


class LogLevel(TypedDict):
    """Bentuk tetap data level log untuk serialisasi."""

    name: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    rank: int


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Kebijakan retry terbatas yang immutable.

    Attributes:
        attempts: Total percobaan (minimal 1).
        base_delay: Jeda awal dalam detik.
        max_delay: Batas atas jeda.
        retry_on: Predikat exception yang boleh di-retry.

    """

    attempts: int = 3
    base_delay: float = 0.1
    max_delay: float = 5.0
    retry_on: tuple[type[BaseException], ...] = (TimeoutError,)

    def __post_init__(self) -> None:
        """Validasi invariant retry."""
        if self.attempts < 1:
            raise ConfigError("RetryPolicy.attempts minimal 1.")
        if self.base_delay < 0 or self.max_delay < self.base_delay:
            raise ConfigError("RetryPolicy delay tidak valid.")

    def delay_for(self, attempt: int) -> float:
        """Hitung exponential backoff terbatas untuk percobaan ke-``attempt``.

        Args:
            attempt: Nomor percobaan mulai 1.

        Returns:
            Jeda dalam detik.

        """
        raw = self.base_delay * (2 ** max(0, attempt - 1))
        return min(raw, self.max_delay)

    def should_retry(self, exc: BaseException, attempt: int) -> bool:
        """Putuskan apakah percobaan berikutnya masih diizinkan."""
        return attempt < self.attempts and isinstance(exc, self.retry_on)


@overload
def parse_bool(value: bool) -> bool: ...


@overload
def parse_bool(value: str) -> bool: ...


def parse_bool(value: bool | str) -> bool:
    """Parse boolean dari bool atau string env dengan eksplisit.

    Args:
        value: ``True``/``False`` atau string ``"true"``/``"false"``/``"1"``/``"0"``.

    Returns:
        Nilai boolean.

    Raises:
        ConfigError: Bila string tidak dikenali.

    Examples:
        >>> parse_bool("true"), parse_bool(False)
        (True, False)

    """
    if isinstance(value, bool):
        return value
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"Nilai boolean tidak valid: {value!r}")


LogLevelName = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
_RANKS: dict[LogLevelName, int] = {
    "DEBUG": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}


def normalize_level(level: str) -> LogLevel:
    """Normalisasi string level logging menjadi :class:`LogLevel`."""
    upper = level.upper()
    if upper not in _RANKS:
        raise ConfigError(f"Level log tidak valid: {level!r}")
    name: LogLevelName = upper
    return {"name": name, "rank": _RANKS[name]}


def level_rank(level: LogLevelName) -> int:
    """Kembalikan rank numerik dengan kelengkapan cabang dicek saat compile-time.

    Args:
        level: Salah satu level log.

    Returns:
        Rank numerik.

    Examples:
        >>> level_rank("INFO")
        20

    """
    match level:
        case "DEBUG":
            return 10
        case "INFO":
            return 20
        case "WARNING":
            return 30
        case "ERROR":
            return 40
        case "CRITICAL":
            return 50
        case _:
            assert_never(level)
            raise AssertionError("tidak tercapai")


def identity_decorator(func: Callable[..., object]) -> Callable[..., object]:
    """Contoh generik sederhana untuk Callable yang mempertahankan signature."""
    return func
