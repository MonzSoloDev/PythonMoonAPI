"""Refresh token opaque server-side dengan rotasi, reuse detection, dan logout family."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = [
    "IssuedRefreshToken",
    "RefreshTokenRecord",
    "RefreshTokenService",
    "RefreshTokenStore",
]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


@dataclass(frozen=True, slots=True)
class RefreshTokenRecord:
    """Rekaman refresh token tersimpan (hanya hash, bukan token asli).

    Attributes:
        token_hash: SHA-256 heksadesimal dari token opaque.
        family_id: ID family rotasi; satu login menghasilkan satu family.
        user_id: Pemilik token.
        expires_at: Batas waktu kedaluwarsa.
        session_id: ID sesi terkait bila ada.
        revoked: Apakah token dicabut.
        replaced_by: Hash token pengganti setelah rotasi.
        revoked_at: Waktu pencabutan.

    """

    token_hash: str
    family_id: str
    user_id: str
    expires_at: datetime
    session_id: str | None = None
    revoked: bool = False
    replaced_by: str | None = None
    revoked_at: datetime | None = None


class RefreshTokenStore(Protocol):
    """Penyimpanan refresh token eksternal dengan operasi atomik."""

    def save(self, record: RefreshTokenRecord) -> None:
        """Simpan token baru."""
        ...

    def get(self, token_hash: str) -> RefreshTokenRecord | None:
        """Ambil rekaman berdasarkan hash."""
        ...

    def mark_rotated(self, old_hash: str, new_record: RefreshTokenRecord) -> bool:
        """Tandai token lama terpakai dan simpan pengganti secara atomik."""
        ...

    def revoke_family(self, family_id: str, *, now: datetime) -> None:
        """Cabut seluruh token dalam family."""
        ...

    def revoke_token(self, token_hash: str, *, now: datetime) -> None:
        """Cabut satu token."""
        ...


@dataclass(frozen=True, slots=True)
class IssuedRefreshToken:
    """Token opaque yang baru diterbitkan beserta rekaman tersimpannya.

    Attributes:
        token: Nilai token untuk klien; hanya boleh dikirim lewat cookie
            ``Secure``/``HttpOnly`` dan tidak pernah disimpan di localStorage.
        record: Rekaman tersimpan yang hanya memuat hash.

    """

    token: str
    record: RefreshTokenRecord


class RefreshTokenService:
    """Kelola refresh token opaque dengan rotasi dan deteksi reuse.

    Token asli hanya ada di klien; server menyimpan SHA-256. Setiap rotasi
    menandai token lama terpakai secara atomik. Bila token lama muncul lagi
    (reuse), seluruh family dicabut. Logout juga mencabut seluruh family.

    Args:
        store: Penyimpanan refresh token eksternal.
        ttl: Umur token; default 30 hari.
        clock: Sumber waktu UTC-aware.

    Raises:
        ConfigError: Bila TTL atau clock tidak valid.

    Examples:
        >>> store: dict[str, RefreshTokenRecord] = {}
        >>> class Store:
        ...     def save(self, r): store[r.token_hash] = r
        ...     def get(self, h): return store.get(h)
        ...     def mark_rotated(self, old, new):
        ...         rec = store.get(old)
        ...         if rec is None or rec.revoked or rec.replaced_by is not None: return False
        ...         from dataclasses import replace
        ...         store[old] = replace(rec, replaced_by=new.token_hash)
        ...         store[new.token_hash] = new
        ...         return True
        ...     def revoke_family(self, family_id, *, now):
        ...         from dataclasses import replace
        ...         for h, rec in list(store.items()):
        ...             if rec.family_id == family_id:
        ...                 store[h] = replace(rec, revoked=True, revoked_at=now)
        ...     def revoke_token(self, h, *, now): pass
        >>> service = RefreshTokenService(Store())
        >>> first = service.issue("user-1")
        >>> service.rotate(first.token).token != first.token
        True

    """

    __slots__ = ("_clock", "_store", "_ttl")

    def __init__(
        self,
        store: RefreshTokenStore,
        *,
        ttl: timedelta = timedelta(days=30),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
            raise ConfigError("TTL refresh token harus timedelta positif.")
        self._store = store
        self._ttl = ttl
        self._clock = clock if clock is not None else _utcnow
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    @staticmethod
    def _hash_token(token: str) -> str:
        try:
            encoded = token.encode("ascii")
        except UnicodeEncodeError as exc:
            raise AuthError("Refresh token tidak valid.", code="invalid_refresh_token") from exc
        return hashlib.sha256(encoded).hexdigest()

    def _build(
        self,
        user_id: str,
        family_id: str,
        session_id: str | None,
        now: datetime,
    ) -> IssuedRefreshToken:
        token = secrets.token_urlsafe(32)
        record = RefreshTokenRecord(
            token_hash=self._hash_token(token),
            family_id=family_id,
            user_id=user_id,
            expires_at=now + self._ttl,
            session_id=session_id,
        )
        return IssuedRefreshToken(token=token, record=record)

    def issue(
        self,
        user_id: str,
        *,
        family_id: str | None = None,
        session_id: str | None = None,
    ) -> IssuedRefreshToken:
        """Terbitkan refresh token baru (awal family bila ``family_id`` kosong).

        Args:
            user_id: Pemilik token.
            family_id: Family yang sudah ada untuk rotasi internal.
            session_id: ID sesi terkait.

        Returns:
            Token opaque dan rekaman hash-nya.

        Raises:
            ValidationMoonError: Bila argumen tidak valid.

        """
        if not isinstance(user_id, str) or not user_id:
            raise ValidationMoonError("user_id tidak boleh kosong.")
        if session_id is not None and (not isinstance(session_id, str) or not session_id):
            raise ValidationMoonError("session_id tidak valid.")
        if family_id is None:
            family = secrets.token_urlsafe(16)
        elif isinstance(family_id, str) and family_id:
            family = family_id
        else:
            raise ValidationMoonError("family_id tidak valid.")
        issued = self._build(user_id, family, session_id, self._now())
        self._store.save(issued.record)
        return issued

    def rotate(self, refresh_token: str) -> IssuedRefreshToken:
        """Rotasi refresh token; deteksi reuse dan cabut seluruh family.

        Args:
            refresh_token: Token opaque dari klien.

        Returns:
            Token baru dalam family yang sama.

        Raises:
            AuthError: Bila token tidak dikenal, kedaluwarsa, dicabut, atau
                terdeteksi dipakai ulang.

        Examples:
            >>> store: dict[str, RefreshTokenRecord] = {}
            >>> class Store:
            ...     def save(self, r): store[r.token_hash] = r
            ...     def get(self, h): return store.get(h)
            ...     def mark_rotated(self, old, new):
            ...         rec = store.get(old)
            ...         if rec is None or rec.revoked or rec.replaced_by is not None: return False
            ...         from dataclasses import replace
            ...         store[old] = replace(rec, replaced_by=new.token_hash)
            ...         store[new.token_hash] = new
            ...         return True
            ...     def revoke_family(self, family_id, *, now): pass
            ...     def revoke_token(self, h, *, now): pass
            >>> service = RefreshTokenService(Store())
            >>> first = service.issue("u")
            >>> second = service.rotate(first.token)
            >>> second.record.family_id == first.record.family_id
            True

        """
        if not isinstance(refresh_token, str) or not refresh_token:
            raise AuthError("Refresh token tidak valid.", code="invalid_refresh_token")
        token_hash = self._hash_token(refresh_token)
        record = self._store.get(token_hash)
        if record is None:
            raise AuthError("Refresh token tidak valid.", code="invalid_refresh_token")
        now = self._now()
        if record.revoked or record.replaced_by is not None:
            self._store.revoke_family(record.family_id, now=now)
            raise AuthError(
                "Refresh token reuse terdeteksi; seluruh sesi dicabut.",
                code="refresh_reuse_detected",
            )
        if now >= record.expires_at:
            self._store.revoke_token(token_hash, now=now)
            raise AuthError("Refresh token kedaluwarsa.", code="refresh_token_expired")
        issued = self._build(record.user_id, record.family_id, record.session_id, now)
        if not self._store.mark_rotated(token_hash, issued.record):
            self._store.revoke_family(record.family_id, now=now)
            raise AuthError(
                "Refresh token reuse terdeteksi; seluruh sesi dicabut.",
                code="refresh_reuse_detected",
            )
        return issued

    def logout(self, refresh_token: str) -> None:
        """Cabut seluruh family refresh token milik token ini.

        Args:
            refresh_token: Token opaque yang sedang logout; token tidak dikenal
                diabaikan agar logout idempoten.

        Examples:
            >>> store: dict[str, RefreshTokenRecord] = {}
            >>> class Store:
            ...     def save(self, r): store[r.token_hash] = r
            ...     def get(self, h): return store.get(h)
            ...     def mark_rotated(self, old, new): return True
            ...     def revoke_family(self, family_id, *, now):
            ...         from dataclasses import replace
            ...         for h, rec in list(store.items()):
            ...             if rec.family_id == family_id:
            ...                 store[h] = replace(rec, revoked=True, revoked_at=now)
            ...     def revoke_token(self, h, *, now): pass
            >>> service = RefreshTokenService(Store())
            >>> issued = service.issue("u")
            >>> service.logout(issued.token)
            >>> store[issued.record.token_hash].revoked
            True

        """
        if not isinstance(refresh_token, str) or not refresh_token:
            return
        try:
            token_hash = self._hash_token(refresh_token)
        except AuthError:
            return
        record = self._store.get(token_hash)
        if record is None:
            return
        self._store.revoke_family(record.family_id, now=self._now())
