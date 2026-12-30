"""Challenge WebAuthn single-use dengan TTL."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = [
    "VALID_WEBAUTHN_PURPOSES",
    "ChallengeStore",
    "WebAuthnChallenge",
    "WebAuthnChallengeService",
]

VALID_WEBAUTHN_PURPOSES: frozenset[str] = frozenset({"registration", "authentication"})


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


@dataclass(frozen=True, slots=True)
class WebAuthnChallenge:
    """Challenge WebAuthn tersimpan.

    Attributes:
        challenge: Nilai challenge acak base64url.
        subject: ID pengguna atau ``None`` untuk login.
        purpose: ``"registration"`` atau ``"authentication"``.
        expires_at: Batas waktu kedaluwarsa.

    """

    challenge: str
    subject: str | None
    purpose: str
    expires_at: datetime


class ChallengeStore(Protocol):
    """Penyimpanan challenge dengan pengambilan atomik sekali pakai."""

    def put(self, challenge: WebAuthnChallenge) -> None:
        """Simpan challenge."""
        ...

    def pop(self, challenge: str) -> WebAuthnChallenge | None:
        """Ambil dan hapus challenge secara atomik."""
        ...


class WebAuthnChallengeService:
    """Terbitkan dan konsumsi challenge WebAuthn sekali pakai.

    Args:
        store: Penyimpanan challenge eksternal.
        ttl: Umur challenge; default 5 menit.
        clock: Sumber waktu UTC-aware.

    Raises:
        ConfigError: Bila TTL atau clock tidak valid.

    Examples:
        >>> store: dict[str, WebAuthnChallenge] = {}
        >>> class Store:
        ...     def put(self, c): store[c.challenge] = c
        ...     def pop(self, c): return store.pop(c, None)
        >>> service = WebAuthnChallengeService(Store())
        >>> challenge = service.create("user-1", "registration")
        >>> service.consume(challenge).subject
        'user-1'

    """

    __slots__ = ("_clock", "_store", "_ttl")

    def __init__(
        self,
        store: ChallengeStore,
        *,
        ttl: timedelta = timedelta(minutes=5),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
            raise ConfigError("TTL challenge harus timedelta positif.")
        self._store = store
        self._ttl = ttl
        self._clock = clock if clock is not None else _utcnow
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    def create(self, subject: str | None, purpose: str) -> str:
        """Buat challenge baru.

        Args:
            subject: ID pengguna atau ``None`` untuk authentication tanpa akun.
            purpose: ``"registration"`` atau ``"authentication"``.

        Returns:
            Challenge acak 256-bit.

        Raises:
            ValidationMoonError: Bila purpose/subject tidak valid.

        Examples:
            >>> store: dict[str, WebAuthnChallenge] = {}
            >>> class Store:
            ...     def put(self, c): store[c.challenge] = c
            ...     def pop(self, c): return store.pop(c, None)
            >>> len(WebAuthnChallengeService(Store()).create(None, "authentication")) >= 43
            True

        """
        if purpose not in VALID_WEBAUTHN_PURPOSES:
            raise ValidationMoonError("Purpose WebAuthn tidak valid.")
        if subject is not None and (not isinstance(subject, str) or not subject):
            raise ValidationMoonError("Subject WebAuthn tidak valid.")
        challenge = secrets.token_urlsafe(32)
        record = WebAuthnChallenge(
            challenge=challenge,
            subject=subject,
            purpose=purpose,
            expires_at=self._now() + self._ttl,
        )
        self._store.put(record)
        return challenge

    def consume(self, challenge: str) -> WebAuthnChallenge:
        """Ambil challenge sekali pakai dan validasi TTL.

        Args:
            challenge: Nilai challenge dari klien.

        Returns:
            Rekaman challenge yang valid.

        Raises:
            AuthError: Bila challenge tidak ada, sudah dipakai, atau
                kedaluwarsa.

        Examples:
            >>> store: dict[str, WebAuthnChallenge] = {}
            >>> class Store:
            ...     def put(self, c): store[c.challenge] = c
            ...     def pop(self, c): return store.pop(c, None)
            >>> service = WebAuthnChallengeService(Store())
            >>> challenge = service.create("u", "registration")
            >>> service.consume(challenge).purpose
            'registration'
            >>> service.consume(challenge)
            Traceback (most recent call last):
                ...
            PythonMoonAPI.core.errors.AuthError: Challenge tidak valid atau sudah dipakai.

        """
        if not isinstance(challenge, str) or not challenge:
            raise AuthError("Challenge tidak valid atau sudah dipakai.", code="challenge_invalid")
        record = self._store.pop(challenge)
        if record is None:
            raise AuthError("Challenge tidak valid atau sudah dipakai.", code="challenge_invalid")
        if self._now() >= record.expires_at:
            raise AuthError("Challenge kedaluwarsa.", code="challenge_expired")
        return record
