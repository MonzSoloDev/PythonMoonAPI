"""Manajemen sesi server-side dengan rotasi ID setelah login."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from PythonMoonAPI.core.errors import ConfigError, ValidationMoonError

__all__ = ["Session", "SessionManager", "SessionStore"]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


@dataclass(frozen=True, slots=True)
class Session:
    """Rekaman sesi server-side.

    Attributes:
        session_id: ID sesi acak 256-bit.
        user_id: ID pengguna terautentikasi atau ``None``.
        authenticated: Apakah sesi sudah login.
        created_at: Waktu pembuatan (UTC aware).
        expires_at: Batas waktu kedaluwarsa.

    """

    session_id: str
    user_id: str | None
    authenticated: bool
    created_at: datetime
    expires_at: datetime


class SessionStore(Protocol):
    """Penyimpanan sesi eksternal (Redis/database)."""

    def save(self, session: Session) -> None:
        """Simpan sesi."""
        ...

    def get(self, session_id: str) -> Session | None:
        """Ambil sesi berdasarkan ID."""
        ...

    def delete(self, session_id: str) -> None:
        """Hapus sesi."""
        ...


class SessionManager:
    """Buat, rotasi, validasi, dan cabut sesi melalui :class:`SessionStore`.

    Args:
        store: Penyimpanan sesi eksternal.
        ttl: Umur sesi; harus positif.
        clock: Sumber waktu UTC-aware; default ``datetime.now(UTC)``.

    Raises:
        ConfigError: Bila TTL atau clock tidak valid.

    Examples:
        >>> from datetime import datetime, UTC
        >>> sessions: dict[str, object] = {}
        >>> class Store:
        ...     def save(self, s): sessions[s.session_id] = s
        ...     def get(self, sid): return sessions.get(sid)
        ...     def delete(self, sid): sessions.pop(sid, None)
        >>> manager = SessionManager(Store())
        >>> anon = manager.create_session()
        >>> authed = manager.rotate_on_login(anon.session_id, "user-1")
        >>> authed.session_id != anon.session_id
        True

    """

    __slots__ = ("_clock", "_store", "_ttl")

    def __init__(
        self,
        store: SessionStore,
        *,
        ttl: timedelta = timedelta(hours=1),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
            raise ConfigError("TTL sesi harus timedelta positif.")
        self._store = store
        self._ttl = ttl
        self._clock = clock if clock is not None else _utcnow
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    def create_session(
        self,
        user_id: str | None = None,
        *,
        authenticated: bool = False,
    ) -> Session:
        """Buat sesi baru dengan ID acak.

        Args:
            user_id: ID pengguna bila ada.
            authenticated: Tandai sesi sudah login.

        Returns:
            Sesi yang tersimpan.

        Raises:
            ValidationMoonError: Bila ``user_id`` tidak valid atau sesi
                terautentikasi tanpa ``user_id``.

        """
        if user_id is not None and (not isinstance(user_id, str) or not user_id):
            raise ValidationMoonError("user_id harus string tidak kosong.")
        if authenticated and user_id is None:
            raise ValidationMoonError("Sesi terautentikasi membutuhkan user_id.")
        now = self._now()
        session_id = secrets.token_urlsafe(32)
        session = Session(
            session_id=session_id,
            user_id=user_id,
            authenticated=authenticated,
            created_at=now,
            expires_at=now + self._ttl,
        )
        self._store.save(session)
        return session

    def rotate_on_login(self, previous_session_id: str | None, user_id: str) -> Session:
        """Rotasi ID sesi setelah login untuk mencegah session fixation.

        Sesi lama selalu dihapus dan ID baru yang tidak pernah dipakai dibuat.

        Args:
            previous_session_id: ID sesi sebelum login (boleh ``None``).
            user_id: ID pengguna yang berhasil login.

        Returns:
            Sesi terautentikasi baru.

        Raises:
            ValidationMoonError: Bila ``user_id`` tidak valid.

        Examples:
            >>> class Store(dict):
            ...     def save(self, s): self[s.session_id] = s
            ...     def get(self, sid): return super().get(sid)
            ...     def delete(self, sid): self.pop(sid, None)
            >>> manager = SessionManager(Store())
            >>> manager.rotate_on_login(None, "u1").authenticated
            True

        """
        if not isinstance(user_id, str) or not user_id:
            raise ValidationMoonError("user_id harus string tidak kosong.")
        if previous_session_id is not None:
            if not isinstance(previous_session_id, str):
                raise ValidationMoonError("previous_session_id harus string atau None.")
            self._store.delete(previous_session_id)
        return self.create_session(user_id, authenticated=True)

    def validate(self, session_id: str) -> Session | None:
        """Validasi sesi dan hapus bila sudah kedaluwarsa.

        Args:
            session_id: ID sesi dari cookie.

        Returns:
            Sesi aktif atau ``None`` bila tidak ada/kedaluwarsa.

        """
        if not isinstance(session_id, str) or not session_id:
            return None
        session = self._store.get(session_id)
        if session is None:
            return None
        if self._now() >= session.expires_at:
            self._store.delete(session_id)
            return None
        return session

    def logout(self, session_id: str) -> None:
        """Cabut sesi.

        Args:
            session_id: ID sesi yang akan dicabut.

        """
        if isinstance(session_id, str) and session_id:
            self._store.delete(session_id)
