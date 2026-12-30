"""Pembuatan dan verifikasi OTP numerik dengan TTL."""

from __future__ import annotations

import hmac
import math
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["MAX_OTP_LENGTH", "MIN_OTP_LENGTH", "OtpCode", "generate_otp", "verify_otp"]

MIN_OTP_LENGTH = 4
MAX_OTP_LENGTH = 10


@dataclass(frozen=True)
class OtpCode:
    """OTP beserta waktu terbit dan kedaluwarsa.

    Attributes:
        code: Kode OTP numerik dengan panjang tetap.
        issued_at: Waktu terbit (timezone-aware).
        expires_at: Waktu kedaluwarsa (timezone-aware).

    """

    code: str
    issued_at: datetime
    expires_at: datetime


def _require_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValidationMoonError(f"{name} harus datetime timezone-aware")


def generate_otp(
    length: int = 6,
    ttl_seconds: int | float = 300,
    *,
    now: datetime | None = None,
    randbelow: Callable[[int], int] | None = None,
) -> OtpCode:
    """Buat OTP numerik acak dengan masa berlaku TTL.

    Args:
        length: Jumlah digit (4 sampai 10; default 6).
        ttl_seconds: Umur OTP dalam detik (> 0).
        now: Waktu acuan timezone-aware; default waktu UTC sekarang.
        randbelow: Sumber acak terinjeksi untuk pengujian; default
            ``secrets.randbelow``.

    Returns:
        :class:`OtpCode` berisi kode berawalan nol bila perlu dan waktu kedaluwarsa.

    Raises:
        ValidationMoonError: Panjang, TTL, waktu, atau nilai acak tidak valid.

    Examples:
        >>> otp = generate_otp(now=datetime(2026, 1, 1, tzinfo=UTC))
        >>> len(otp.code)
        6

    """
    if (
        isinstance(length, bool)
        or not isinstance(length, int)
        or not MIN_OTP_LENGTH <= length <= MAX_OTP_LENGTH
    ):
        raise ValidationMoonError(f"length harus {MIN_OTP_LENGTH}..{MAX_OTP_LENGTH}")
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, (int, float))
        or not math.isfinite(float(ttl_seconds))
        or float(ttl_seconds) <= 0
    ):
        raise ValidationMoonError("ttl_seconds harus angka positif")
    current = datetime.now(UTC) if now is None else now
    _require_aware(current, "now")
    try:
        expires_at = current + timedelta(seconds=float(ttl_seconds))
    except OverflowError as exc:
        raise ValidationMoonError("ttl_seconds terlalu besar") from exc

    generator = secrets.randbelow if randbelow is None else randbelow
    modulus = 10**length
    value = generator(modulus)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < modulus:
        raise ValidationMoonError("randbelow harus mengembalikan 0..10^length-1")
    code = f"{value:0{length}d}"
    return OtpCode(code=code, issued_at=current, expires_at=expires_at)


def verify_otp(otp: OtpCode, candidate: str, *, now: datetime | None = None) -> bool:
    """Verifikasi OTP dengan perbandingan konstan-waktu dan batas TTL.

    Args:
        otp: OTP yang diterbitkan.
        candidate: Kode yang dikirim pengguna.
        now: Waktu acuan timezone-aware; default waktu UTC sekarang.

    Returns:
        ``True`` hanya bila kode cocok dan belum kedaluwarsa.

    Raises:
        ValidationMoonError: ``now`` tidak timezone-aware atau tipe kandidat salah.

    Examples:
        >>> otp = generate_otp(now=datetime(2026, 1, 1, tzinfo=UTC))
        >>> verify_otp(otp, otp.code, now=datetime(2026, 1, 1, tzinfo=UTC))
        True

    """
    if not isinstance(candidate, str):
        raise ValidationMoonError("candidate harus string")
    current = datetime.now(UTC) if now is None else now
    _require_aware(current, "now")
    if current >= otp.expires_at:
        return False
    if current < otp.issued_at:
        return False
    return hmac.compare_digest(otp.code.encode("utf-8"), candidate.encode("utf-8"))
