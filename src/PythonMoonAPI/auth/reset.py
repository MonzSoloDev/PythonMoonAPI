"""Token reset password dan pembuatan link dari base URL terkonfigurasi."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from urllib.parse import quote, urlsplit

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = [
    "PasswordResetLink",
    "PasswordResetRecord",
    "PasswordResetService",
    "PasswordResetStore",
    "ResetLinkConfig",
    "validate_host_header",
]

_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_ALLOWED_CHARS_RE = re.compile(r"^[^\x00-\x20\x7f/\\@,;?#\"']+$")


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


def _parse_host(host: str) -> tuple[str, str | None]:
    if not isinstance(host, str) or not host or _CONTROL_RE.search(host):
        raise AuthError("Host header tidak valid.", code="invalid_host")
    if not _ALLOWED_CHARS_RE.fullmatch(host):
        raise AuthError("Host header tidak valid.", code="invalid_host")
    port: str | None = None
    if host.startswith("["):
        end = host.find("]")
        if end <= 1:
            raise AuthError("Host header tidak valid.", code="invalid_host")
        hostname = host[: end + 1].lower()
        rest = host[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise AuthError("Host header tidak valid.", code="invalid_host")
            port = rest[1:]
    else:
        if host.count(":") > 1:
            raise AuthError("Host header tidak valid.", code="invalid_host")
        if ":" in host:
            hostname_part, port = host.split(":", 1)
            if not port.isdigit():
                raise AuthError("Host header tidak valid.", code="invalid_host")
        else:
            hostname_part = host
        hostname = hostname_part.lower()
        if not _HOSTNAME_RE.fullmatch(hostname):
            raise AuthError("Host header tidak valid.", code="invalid_host")
    if port is not None and (not port.isdigit() or not 1 <= int(port) <= 65535):
        raise AuthError("Host header tidak valid.", code="invalid_host")
    return hostname, port


def _normalize_allowed_hosts(allowed_hosts: Iterable[str]) -> frozenset[str]:
    if isinstance(allowed_hosts, (str, bytes)):
        raise ConfigError("allowed_hosts harus iterable host, bukan string.")
    normalized: set[str] = set()
    for entry in allowed_hosts:
        try:
            hostname, port = _parse_host(entry)
        except AuthError as exc:
            raise ConfigError(f"Host yang diizinkan tidak valid: {entry!r}.") from exc
        normalized.add(f"{hostname}:{port}" if port is not None else hostname)
    if not normalized:
        raise ConfigError("allowed_hosts tidak boleh kosong.")
    return frozenset(normalized)


def validate_host_header(host_header: str | None, *, allowed_hosts: Iterable[str]) -> str:
    """Validasi header ``Host`` terhadap allowlist untuk mencegah host poisoning.

    Header yang kosong, mengandung kontrol/spasi/koma/userinfo/path, atau host
    yang tidak terdaftar ditolak. Port default ``80``/``443`` dinormalisasi ke
    host tanpa port bila host tersebut diizinkan.

    Args:
        host_header: Nilai header ``Host`` dari request.
        allowed_hosts: Daftar host yang diizinkan (boleh dengan port).

    Returns:
        Host ternormalisasi huruf kecil.

    Raises:
        ConfigError: Bila ``allowed_hosts`` kosong atau tidak valid.
        AuthError: Bila host header tidak valid atau tidak diizinkan.

    Examples:
        >>> validate_host_header("APP.example.com", allowed_hosts=["app.example.com"])
        'app.example.com'
        >>> validate_host_header("evil.example.com", allowed_hosts=["app.example.com"])
        Traceback (most recent call last):
            ...
        PythonMoonAPI.core.errors.AuthError: Host header tidak diizinkan.

    """
    allowed = _normalize_allowed_hosts(allowed_hosts)
    if not isinstance(host_header, str) or not host_header:
        raise AuthError("Host header tidak valid.", code="invalid_host")
    hostname, port = _parse_host(host_header)
    candidate = f"{hostname}:{port}" if port is not None else hostname
    if candidate in allowed:
        return candidate
    if port in ("80", "443") and hostname in allowed:
        return hostname
    raise AuthError("Host header tidak diizinkan.", code="invalid_host")


@dataclass(frozen=True, slots=True)
class ResetLinkConfig:
    """Konfigurasi base URL reset password yang gagal tertutup.

    Args:
        base_url: Origin HTTPS absolut tanpa query/fragment/userinfo.
        allowed_hosts: Allowlist host header yang diizinkan.
        reset_path: Path endpoint reset yang diawali ``/``.

    Raises:
        ConfigError: Bila base URL/path/host tidak valid atau base URL tidak
            termasuk ``allowed_hosts``.

    """

    base_url: str
    allowed_hosts: frozenset[str]
    reset_path: str = "/reset-password"

    def __post_init__(self) -> None:
        if not isinstance(self.base_url, str) or not self.base_url:
            raise ConfigError("base_url tidak boleh kosong.")
        if _CONTROL_RE.search(self.base_url):
            raise ConfigError("base_url mengandung karakter tidak valid.")
        parsed = urlsplit(self.base_url)
        if parsed.scheme != "https":
            raise ConfigError("base_url wajib HTTPS.")
        if not parsed.netloc or parsed.hostname is None:
            raise ConfigError("base_url harus URL absolut.")
        if parsed.username is not None or parsed.password is not None:
            raise ConfigError("base_url tidak boleh mengandung userinfo.")
        if parsed.query or parsed.fragment:
            raise ConfigError("base_url tidak boleh mengandung query/fragment.")
        try:
            base_port = parsed.port
        except ValueError as exc:
            raise ConfigError("Port base_url tidak valid.") from exc
        if not isinstance(self.reset_path, str) or not self.reset_path.startswith("/"):
            raise ConfigError("reset_path harus diawali '/'.")
        if (
            self.reset_path.startswith("//")
            or _CONTROL_RE.search(self.reset_path)
            or "?" in self.reset_path
            or "#" in self.reset_path
        ):
            raise ConfigError("reset_path tidak valid.")
        allowed = _normalize_allowed_hosts(self.allowed_hosts)
        base_host = parsed.hostname.lower()
        if base_port is not None:
            base_host = f"{base_host}:{base_port}"
        if base_host not in allowed and not (
            base_port in (80, 443) and parsed.hostname.lower() in allowed
        ):
            raise ConfigError("Host base_url harus termasuk allowed_hosts.")
        object.__setattr__(self, "allowed_hosts", allowed)
        object.__setattr__(self, "base_url", self.base_url.rstrip("/"))

    def validate_host(self, host_header: str | None) -> str:
        """Validasi header Host terhadap konfigurasi ini.

        Args:
            host_header: Nilai header ``Host``.

        Returns:
            Host ternormalisasi.

        Raises:
            AuthError: Bila host tidak valid atau tidak diizinkan.

        """
        return validate_host_header(host_header, allowed_hosts=self.allowed_hosts)

    def build_link(self, token: str) -> str:
        """Bangun link reset dari base URL konfigurasi, bukan dari header Host.

        Args:
            token: Token reset mentah.

        Returns:
            URL reset lengkap.

        Raises:
            ValidationMoonError: Bila token tidak valid.

        """
        if not isinstance(token, str) or not token:
            raise ValidationMoonError("Token reset tidak valid.")
        return f"{self.base_url}{self.reset_path}?token={quote(token, safe='')}"


@dataclass(frozen=True, slots=True)
class PasswordResetRecord:
    """Rekaman token reset tersimpan (hash saja).

    Attributes:
        token_hash: HMAC-SHA256 token reset.
        user_id: Pemilik reset.
        expires_at: Batas waktu kedaluwarsa.
        used: Apakah token sudah dipakai.
        used_at: Waktu pemakaian.

    """

    token_hash: str
    user_id: str
    expires_at: datetime
    used: bool = False
    used_at: datetime | None = None


class PasswordResetStore(Protocol):
    """Penyimpanan token reset eksternal dengan konsumsi atomik."""

    def save(self, record: PasswordResetRecord) -> None:
        """Simpan rekaman reset."""
        ...

    def consume(self, token_hash: str, *, now: datetime) -> PasswordResetRecord | None:
        """Tandai token terpakai secara atomik; kembalikan record atau ``None``."""
        ...

    def delete_user(self, user_id: str) -> None:
        """Hapus token reset lama milik pengguna."""
        ...


@dataclass(frozen=True, slots=True)
class PasswordResetLink:
    """Hasil penerbitan reset password.

    Attributes:
        token: Token mentah (hanya untuk pengiriman aman, jangan dilog).
        url: Link reset yang dibangun dari base URL terkonfigurasi.
        expires_at: Waktu kedaluwarsa token.
        record: Rekaman tersimpan berisi hash.

    """

    token: str
    url: str
    expires_at: datetime
    record: PasswordResetRecord


class PasswordResetService:
    """Terbitkan dan konsumsi token reset password acak, ber-hash, ber-TTL pendek.

    Args:
        store: Penyimpanan token reset eksternal.
        secret: Secret server minimal 32 byte untuk HMAC token.
        config: Base URL dan allowlist host.
        ttl: Umur token; default 15 menit, maksimal 1 jam.
        clock: Sumber waktu UTC-aware.

    Raises:
        ConfigError: Bila secret, TTL, atau config tidak valid.

    Examples:
        >>> from datetime import UTC, datetime
        >>> store: dict[str, PasswordResetRecord] = {}
        >>> class Store:
        ...     def save(self, r): store[r.token_hash] = r
        ...     def consume(self, h, *, now): return store.get(h)
        ...     def delete_user(self, uid): pass
        >>> config = ResetLinkConfig(
        ...     base_url="https://app.example.com",
        ...     allowed_hosts=frozenset({"app.example.com"}),
        ... )
        >>> service = PasswordResetService(Store(), b"s" * 32, config)
        >>> link = service.issue_for_user("user-1", host_header="app.example.com")
        >>> link.url.startswith("https://app.example.com/reset-password?token=")
        True

    """

    __slots__ = ("_clock", "_config", "_secret", "_store", "_ttl")

    def __init__(
        self,
        store: PasswordResetStore,
        secret: bytes,
        config: ResetLinkConfig,
        *,
        ttl: timedelta = timedelta(minutes=15),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ConfigError("Secret reset minimal 32 byte.")
        if not isinstance(config, ResetLinkConfig):
            raise ConfigError("config harus ResetLinkConfig.")
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0) or ttl > timedelta(hours=1):
            raise ConfigError("TTL reset harus positif dan maksimal 1 jam.")
        self._store = store
        self._secret = secret
        self._config = config
        self._ttl = ttl
        self._clock = clock if clock is not None else _utcnow
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    def _hash_token(self, token: str) -> str:
        try:
            encoded = token.encode("ascii")
        except UnicodeEncodeError as exc:
            raise AuthError("Token reset tidak valid.", code="reset_token_invalid") from exc
        return hmac.new(self._secret, b"password-reset\x00" + encoded, hashlib.sha256).hexdigest()

    def issue_for_user(
        self,
        user_id: str,
        *,
        host_header: str | None,
    ) -> PasswordResetLink:
        """Terbitkan token reset dan link dari base URL terkonfigurasi.

        Header ``Host`` wajib valid dan diizinkan, tetapi tidak pernah dipakai
        untuk membangun link (mencegah host header poisoning).

        Args:
            user_id: ID pengguna yang meminta reset.
            host_header: Nilai header ``Host`` request.

        Returns:
            Token, link, waktu kedaluwarsa, dan rekaman hash.

        Raises:
            ValidationMoonError: Bila ``user_id`` kosong.
            AuthError: Bila header Host tidak valid/tidak diizinkan.

        """
        if not isinstance(user_id, str) or not user_id:
            raise ValidationMoonError("user_id tidak boleh kosong.")
        self._config.validate_host(host_header)
        token = secrets.token_urlsafe(32)
        token_hash = self._hash_token(token)
        now = self._now()
        expires_at = now + self._ttl
        record = PasswordResetRecord(
            token_hash=token_hash,
            user_id=user_id,
            expires_at=expires_at,
        )
        self._store.delete_user(user_id)
        self._store.save(record)
        return PasswordResetLink(
            token=token,
            url=self._config.build_link(token),
            expires_at=expires_at,
            record=record,
        )

    def consume(self, token: str) -> str:
        """Konsumsi token reset sekali pakai dan kembalikan ``user_id``.

        Args:
            token: Token reset mentah dari link.

        Returns:
            ID pengguna pemilik token.

        Raises:
            AuthError: Bila token tidak valid, sudah dipakai, atau kedaluwarsa.

        Examples:
            >>> from datetime import UTC, datetime
            >>> store: dict[str, PasswordResetRecord] = {}
            >>> class Store:
            ...     def save(self, r): store[r.token_hash] = r
            ...     def consume(self, h, *, now):
            ...         from dataclasses import replace
            ...         rec = store.get(h)
            ...         if rec is None or rec.used: return None
            ...         updated = replace(rec, used=True, used_at=now)
            ...         store[h] = updated
            ...         return updated
            ...     def delete_user(self, uid): pass
            >>> config = ResetLinkConfig("https://app.example.com", frozenset({"app.example.com"}))
            >>> service = PasswordResetService(Store(), b"s" * 32, config)
            >>> token = service.issue_for_user("u", host_header="app.example.com").token
            >>> service.consume(token)
            'u'

        """
        if not isinstance(token, str) or not token:
            raise AuthError("Token reset tidak valid.", code="reset_token_invalid")
        token_hash = self._hash_token(token)
        now = self._now()
        record = self._store.consume(token_hash, now=now)
        if record is None:
            raise AuthError(
                "Token reset tidak valid atau sudah dipakai.", code="reset_token_invalid"
            )
        if now >= record.expires_at:
            raise AuthError("Token reset kedaluwarsa.", code="reset_token_expired")
        return record.user_id
