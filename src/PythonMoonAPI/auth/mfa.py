"""OTP/MFA single-use dengan TTL, hash tersimpan, dan batas percobaan."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = ["OtpChallenge", "OtpService", "OtpStore"]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


@dataclass(frozen=True, slots=True)
class OtpChallenge:
    """Rekaman OTP tersimpan; kode asli tidak pernah disimpan.

    Attributes:
        subject: ID pengguna/subjek.
        purpose: Tujuan OTP, misalnya ``"mfa"``.
        code_hash: HMAC-SHA256 kode OTP.
        expires_at: Batas waktu kedaluwarsa.
        attempts: Jumlah percobaan gagal.

    """

    subject: str
    purpose: str
    code_hash: str
    expires_at: datetime
    attempts: int = 0


class OtpStore(Protocol):
    """Penyimpanan OTP eksternal dengan operasi konsumsi atomik."""

    def put(self, record: OtpChallenge) -> None:
        """Simpan challenge OTP."""
        ...

    def get(self, subject: str, purpose: str) -> OtpChallenge | None:
        """Ambil challenge OTP."""
        ...

    def record_failure(
        self,
        subject: str,
        purpose: str,
        *,
        max_attempts: int,
    ) -> OtpChallenge | None:
        """Naikkan hitungan gagal; hapus bila mencapai batas."""
        ...

    def consume(self, subject: str, purpose: str, *, code_hash: str) -> bool:
        """Hapus dan tandai terpakai secara atomik bila hash cocok."""
        ...

    def delete(self, subject: str, purpose: str) -> None:
        """Hapus challenge OTP."""
        ...


class OtpService:
    """Terbitkan dan verifikasi OTP single-use ber-TTL.

    Kode disimpan sebagai HMAC-SHA256 dengan secret server, diverifikasi
    constant-time, dan hanya dapat dipakai sekali.

    Args:
        store: Penyimpanan OTP eksternal.
        secret: Secret server minimal 32 byte untuk hashing kode.
        ttl: Umur OTP; default 5 menit.
        code_length: Panjang kode digit 6..10.
        max_attempts: Batas percobaan gagal sebelum OTP dihapus.
        clock: Sumber waktu UTC-aware.

    Raises:
        ConfigError: Bila konfigurasi tidak valid.

    Examples:
        >>> store: dict[tuple[str, str], OtpChallenge] = {}
        >>> class Store:
        ...     def put(self, r): store[(r.subject, r.purpose)] = r
        ...     def get(self, s, p): return store.get((s, p))
        ...     def record_failure(self, s, p, *, max_attempts): return None
        ...     def consume(self, s, p, *, code_hash):
        ...         r = store.get((s, p))
        ...         if r is None or r.code_hash != code_hash: return False
        ...         del store[(s, p)]; return True
        ...     def delete(self, s, p): store.pop((s, p), None)
        >>> otp = OtpService(Store(), b"s" * 32)
        >>> code = otp.issue("user-1")
        >>> otp.verify("user-1", code)

    """

    __slots__ = ("_clock", "_code_length", "_max_attempts", "_secret", "_store", "_ttl")

    def __init__(
        self,
        store: OtpStore,
        secret: bytes,
        *,
        ttl: timedelta = timedelta(minutes=5),
        code_length: int = 6,
        max_attempts: int = 5,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ConfigError("Secret OTP minimal 32 byte.")
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
            raise ConfigError("TTL OTP harus timedelta positif.")
        if (
            not isinstance(code_length, int)
            or isinstance(code_length, bool)
            or not 6 <= code_length <= 10
        ):
            raise ConfigError("code_length harus 6..10.")
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 1:
            raise ConfigError("max_attempts harus int >= 1.")
        self._store = store
        self._secret = secret
        self._ttl = ttl
        self._code_length = code_length
        self._max_attempts = max_attempts
        self._clock = clock if clock is not None else _utcnow
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    def _hash_code(self, subject: str, purpose: str, code: str) -> str:
        message = f"{subject}\x00{purpose}\x00{code}".encode()
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def issue(self, subject: str, purpose: str = "mfa") -> str:
        """Terbitkan OTP baru dan simpan hash-nya.

        Args:
            subject: ID pengguna/subjek.
            purpose: Tujuan OTP.

        Returns:
            Kode OTP berupa digit sepanjang ``code_length``.

        Raises:
            ValidationMoonError: Bila subject/purpose kosong.

        Examples:
            >>> from datetime import datetime, UTC
            >>> store: dict[tuple[str, str], OtpChallenge] = {}
            >>> class Store:
            ...     def put(self, r): store[(r.subject, r.purpose)] = r
            ...     def get(self, s, p): return store.get((s, p))
            ...     def record_failure(self, s, p, *, max_attempts): return None
            ...     def consume(self, s, p, *, code_hash): return True
            ...     def delete(self, s, p): store.pop((s, p), None)
            >>> code = OtpService(Store(), b"s" * 32).issue("u")
            >>> len(code)
            6

        """
        if not isinstance(subject, str) or not subject:
            raise ValidationMoonError("Subject OTP tidak boleh kosong.")
        if not isinstance(purpose, str) or not purpose:
            raise ValidationMoonError("Purpose OTP tidak boleh kosong.")
        code = f"{secrets.randbelow(10**self._code_length):0{self._code_length}d}"
        now = self._now()
        record = OtpChallenge(
            subject=subject,
            purpose=purpose,
            code_hash=self._hash_code(subject, purpose, code),
            expires_at=now + self._ttl,
        )
        self._store.put(record)
        return code

    def verify(self, subject: str, code: str, purpose: str = "mfa") -> None:
        """Verifikasi OTP single-use; sukses menghapus challenge.

        Args:
            subject: ID pengguna/subjek.
            code: Kode OTP dari pengguna.
            purpose: Tujuan OTP.

        Raises:
            ValidationMoonError: Bila format kode bukan digit sepanjang
                ``code_length``.
            AuthError: Bila OTP salah, kedaluwarsa, atau sudah dipakai.

        """
        if not isinstance(subject, str) or not subject:
            raise ValidationMoonError("Subject OTP tidak boleh kosong.")
        if not isinstance(purpose, str) or not purpose:
            raise ValidationMoonError("Purpose OTP tidak boleh kosong.")
        if not isinstance(code, str) or len(code) != self._code_length or not code.isdigit():
            raise ValidationMoonError("Format OTP tidak valid.")
        now = self._now()
        record = self._store.get(subject, purpose)
        if record is None:
            raise AuthError("OTP tidak valid atau kedaluwarsa.", code="otp_invalid")
        if now >= record.expires_at:
            self._store.delete(subject, purpose)
            raise AuthError("OTP tidak valid atau kedaluwarsa.", code="otp_invalid")
        if record.attempts >= self._max_attempts:
            self._store.delete(subject, purpose)
            raise AuthError("OTP tidak valid atau kedaluwarsa.", code="otp_invalid")
        expected = self._hash_code(subject, purpose, code)
        if not hmac.compare_digest(expected, record.code_hash):
            self._store.record_failure(
                subject,
                purpose,
                max_attempts=self._max_attempts,
            )
            raise AuthError("OTP tidak valid atau kedaluwarsa.", code="otp_invalid")
        if not self._store.consume(subject, purpose, code_hash=expected):
            raise AuthError("OTP tidak valid atau kedaluwarsa.", code="otp_invalid")
