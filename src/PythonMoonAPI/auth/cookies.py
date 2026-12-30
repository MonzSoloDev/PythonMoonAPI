"""Cookie sesi aman dan proteksi CSRF berbasis HMAC per sesi."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from typing import Literal

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = [
    "CookieSettings",
    "CsrfProtector",
    "build_session_cookie",
    "clear_session_cookie",
    "generate_csrf_token",
]

_SameSite = Literal["Strict", "Lax", "None"]
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")
_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")


@dataclass(frozen=True, slots=True)
class CookieSettings:
    """Kebijakan cookie sesi dengan default aman.

    Args:
        name: Nama cookie (default ``__Host-session``).
        secure: Wajib ``True``; cookie tanpa ``Secure`` ditolak.
        httponly: Wajib ``True``; cookie tanpa ``HttpOnly`` ditolak.
        samesite: Atribut SameSite ``"Strict"``, ``"Lax"``, atau ``"None"``.
        path: Path cookie, diawali ``/``.
        domain: Domain cookie; ditolak untuk prefiks ``__Host-``.
        max_age: Umur cookie dalam detik, atau ``None`` untuk cookie sesi.

    """

    name: str = "__Host-session"
    secure: bool = True
    httponly: bool = True
    samesite: _SameSite = "Lax"
    path: str = "/"
    domain: str | None = None
    max_age: int | None = None


def _validate_settings(settings: CookieSettings) -> None:
    if not isinstance(settings, CookieSettings):
        raise ConfigError("settings harus CookieSettings.")
    if not isinstance(settings.name, str) or not _COOKIE_NAME_RE.fullmatch(settings.name):
        raise ConfigError("Nama cookie tidak valid.")
    if settings.secure is not True:
        raise ConfigError("Cookie sesi wajib Secure.")
    if settings.httponly is not True:
        raise ConfigError("Cookie sesi wajib HttpOnly.")
    if settings.samesite not in ("Strict", "Lax", "None"):
        raise ConfigError("SameSite harus Strict, Lax, atau None.")
    if settings.samesite == "None" and not settings.secure:
        raise ConfigError("SameSite=None wajib Secure.")
    if (
        not isinstance(settings.path, str)
        or not settings.path.startswith("/")
        or _CONTROL_RE.search(settings.path)
        or ";" in settings.path
    ):
        raise ConfigError("Path cookie tidak valid.")
    if settings.name.startswith("__Host-") and settings.domain is not None:
        raise ConfigError("Cookie __Host- tidak boleh memiliki Domain.")
    if settings.domain is not None and (
        not isinstance(settings.domain, str)
        or not settings.domain
        or _CONTROL_RE.search(settings.domain)
        or ";" in settings.domain
    ):
        raise ConfigError("Domain cookie tidak valid.")
    if settings.max_age is not None and (
        not isinstance(settings.max_age, int)
        or isinstance(settings.max_age, bool)
        or settings.max_age < 0
    ):
        raise ConfigError("max_age harus int >= 0 atau None.")


def _cookie_header(settings: CookieSettings, value: str, *, max_age: int | None) -> str:
    _validate_settings(settings)
    cookie: SimpleCookie[str] = SimpleCookie()
    try:
        cookie[settings.name] = value
    except CookieError as exc:
        raise ConfigError("Nilai cookie tidak valid.") from exc
    morsel = cookie[settings.name]
    morsel["secure"] = True
    morsel["httponly"] = True
    morsel["samesite"] = settings.samesite
    morsel["path"] = settings.path
    if settings.domain is not None:
        morsel["domain"] = settings.domain
    if max_age is not None:
        morsel["max-age"] = str(max_age)
    return morsel.OutputString()


def build_session_cookie(value: str, settings: CookieSettings | None = None) -> str:
    """Bangun header ``Set-Cookie`` sesi dengan atribut keamanan wajib.

    Args:
        value: Nilai sesi berupa token aman (tanpa spasi/kontrol/``;``).
        settings: Kebijakan cookie; default :class:`CookieSettings`.

    Returns:
        Nilai header ``Set-Cookie``.

    Raises:
        ConfigError: Bila pengaturan tidak aman atau nilai tidak valid.

    Examples:
        >>> build_session_cookie("abc", CookieSettings(max_age=60)).split(";")[1:]
        [' HttpOnly', ' Max-Age=60', ' Path=/', ' SameSite=Lax', ' Secure']

    """
    policy = settings if settings is not None else CookieSettings()
    if not isinstance(value, str) or not value or not _COOKIE_VALUE_RE.fullmatch(value):
        raise ConfigError("Nilai cookie sesi tidak valid.")
    return _cookie_header(policy, value, max_age=policy.max_age)


def clear_session_cookie(settings: CookieSettings | None = None) -> str:
    """Bangun header ``Set-Cookie`` untuk menghapus cookie sesi.

    Args:
        settings: Kebijakan cookie yang sama dengan saat cookie dibuat.

    Returns:
        Nilai header ``Set-Cookie`` dengan ``Max-Age=0``.

    Examples:
        >>> "Max-Age=0" in clear_session_cookie()
        True

    """
    policy = settings if settings is not None else CookieSettings()
    header = _cookie_header(policy, "", max_age=0)
    return f"{header}; Expires=Thu, 01 Jan 1970 00:00:00 GMT"


def generate_csrf_token() -> str:
    """Buat token CSRF acak 256-bit.

    Returns:
        Token URL-safe.

    Examples:
        >>> len(generate_csrf_token()) >= 43
        True

    """
    import secrets

    return secrets.token_urlsafe(32)


class CsrfProtector:
    """Token CSRF berbasis HMAC yang terikat pada ID sesi.

    Token dihitung dari ``HMAC-SHA256(secret, domain || session_id)`` sehingga
    berubah otomatis setelah rotasi sesi dan diverifikasi dengan
    :func:`hmac.compare_digest`.

    Args:
        secret: Kunci server minimal 32 byte.

    Raises:
        ConfigError: Bila kunci terlalu pendek atau bukan bytes.

    Examples:
        >>> protector = CsrfProtector(b"k" * 32)
        >>> token = protector.issue("session-1")
        >>> protector.verify("session-1", token)
        True

    """

    __slots__ = ("_secret",)

    def __init__(self, secret: bytes) -> None:
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ConfigError("Secret CSRF minimal 32 byte.")
        self._secret = secret

    def issue(self, session_id: str) -> str:
        """Terbitkan token CSRF untuk ``session_id``.

        Args:
            session_id: ID sesi aktif.

        Returns:
            Token CSRF heksadesimal.

        Raises:
            ValidationMoonError: Bila ``session_id`` kosong atau bukan string.

        """
        if not isinstance(session_id, str) or not session_id:
            raise ValidationMoonError("session_id tidak boleh kosong.")
        message = b"csrf-v1\x00" + session_id.encode("utf-8")
        return hmac.new(self._secret, message, hashlib.sha256).hexdigest()

    def verify(self, session_id: str, token: str | None) -> bool:
        """Verifikasi token CSRF untuk sesi tertentu secara constant-time.

        Args:
            session_id: ID sesi aktif.
            token: Token dari header/formulir.

        Returns:
            ``True`` bila token cocok dengan sesi.

        """
        if not isinstance(session_id, str) or not session_id:
            return False
        if not isinstance(token, str) or not token:
            return False
        expected = self.issue(session_id)
        return hmac.compare_digest(expected, token)

    def require(self, session_id: str, token: str | None) -> None:
        """Wajibkan token CSRF valid atau raise :class:`AuthError`.

        Args:
            session_id: ID sesi aktif.
            token: Token dari header/formulir.

        Raises:
            AuthError: Bila token tidak valid.

        """
        if not self.verify(session_id, token):
            raise AuthError("Token CSRF tidak valid.", code="csrf_invalid")
