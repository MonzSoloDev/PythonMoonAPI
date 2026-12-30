"""Pembuatan UUIDv7 yang terurut berdasarkan waktu."""

from __future__ import annotations

import secrets
import time
import uuid

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["MAX_UUID7_MILLISECONDS", "uuid7"]

MAX_UUID7_MILLISECONDS = (1 << 48) - 1
_RANDOM_BYTES = 10
_RAND_A_MASK = 0x0FFF
_RAND_B_MASK = (1 << 62) - 1


def uuid7(timestamp_ms: int | None = None, *, random_bytes: bytes | None = None) -> uuid.UUID:
    """Buat UUIDv7 (RFC 9562) dengan 48 bit timestamp milidetik dan 74 bit acak.

    Args:
        timestamp_ms: Milidetik sejak epoch Unix. Bila ``None``, pakai waktu sekarang.
        random_bytes: Tepat 10 byte acak untuk pengujian deterministik. Bila
            ``None``, diambil dari ``secrets.token_bytes``.

    Returns:
        ``uuid.UUID`` versi 7 dengan varian RFC 4122.

    Raises:
        ValidationMoonError: Timestamp di luar 48 bit atau panjang byte acak salah.

    Examples:
        >>> value = uuid7(1_700_000_000_000)
        >>> value.version
        7

    """
    if timestamp_ms is None:
        timestamp_ms = time.time_ns() // 1_000_000
    if (
        isinstance(timestamp_ms, bool)
        or not isinstance(timestamp_ms, int)
        or not 0 <= timestamp_ms <= MAX_UUID7_MILLISECONDS
    ):
        raise ValidationMoonError("timestamp_ms harus bilangan bulat 0..2^48-1")

    if random_bytes is None:
        random_bytes = secrets.token_bytes(_RANDOM_BYTES)
    elif not isinstance(random_bytes, (bytes, bytearray)) or len(random_bytes) != _RANDOM_BYTES:
        raise ValidationMoonError("random_bytes harus tepat 10 byte")

    raw = bytes(random_bytes)
    rand_a = int.from_bytes(raw[:2], "big") & _RAND_A_MASK
    rand_b = int.from_bytes(raw[2:], "big") & _RAND_B_MASK

    value = (timestamp_ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    return uuid.UUID(int=value)
