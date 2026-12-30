"""Autentikasi transport HTTP, validasi Origin/Host, dan validasi audience token.

Kebijakan HTTP bersifat fail-closed: hanya HTTPS, Origin/Host harus masuk
allowlist, token wajib memiliki expiry, scope, dan audience yang cocok. Token
klien tidak pernah diteruskan ke tool (tidak ada token passthrough).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.types import ASGIApp, Receive, Scope, Send

from PythonMoonAPI.core.errors import ConfigError
from PythonMoonAPI.mcp.errors import AudienceError, OriginNotAllowedError

__all__ = [
    "HTTPTransportPolicy",
    "OriginGuardMiddleware",
    "StaticTokenVerifier",
    "build_auth_settings",
    "build_transport_security",
    "extract_bearer_token",
    "validate_audience",
]

_MAX_BEARER_LENGTH = 8192
logger = logging.getLogger(__name__)


def _validate_https_url(name: str, value: str) -> None:
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ConfigError(f"{name} harus URL HTTPS yang valid.")


@dataclass(frozen=True)
class HTTPTransportPolicy:
    """Kebijakan transport HTTP untuk server MCP.

    Attributes:
        resource_server_url: URL publik server MCP (audience/resource indicator).
        issuer_url: URL issuer OAuth.
        allowed_origins: Allowlist Origin persis (``https://host[:port]``).
        allowed_hosts: Allowlist header Host persis.
        required_scopes: Scope yang wajib ada pada token.
        require_origin: Bila ``True``, header Origin wajib ada (default ``False``
            agar klien non-browser yang sah tetap dapat terhubung; Origin yang
            ada selalu divalidasi).
        max_request_body_bytes: Batas ukuran body request HTTP.
        validate_token_resource: Wajibkan ``AccessToken.resource`` cocok.

    """

    resource_server_url: str
    issuer_url: str
    allowed_origins: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    required_scopes: tuple[str, ...] = ()
    require_origin: bool = False
    max_request_body_bytes: int = 1024 * 1024
    validate_token_resource: bool = True

    def __post_init__(self) -> None:
        """Validasi kebijakan secara fail-closed.

        Raises:
            ConfigError: Bila URL bukan HTTPS, allowlist kosong, atau Origin
                mengandung karakter liar.

        Examples:
            >>> HTTPTransportPolicy(
            ...     resource_server_url="https://mcp.example.com/mcp",
            ...     issuer_url="https://auth.example.com",
            ...     allowed_origins=("https://app.example.com",),
            ...     allowed_hosts=("mcp.example.com",),
            ... ).validate_origin("https://app.example.com")

        """
        _validate_https_url("resource_server_url", self.resource_server_url)
        _validate_https_url("issuer_url", self.issuer_url)
        if not self.allowed_origins:
            raise ConfigError("allowed_origins tidak boleh kosong.")
        if not self.allowed_hosts:
            raise ConfigError("allowed_hosts tidak boleh kosong.")
        for origin in self.allowed_origins:
            _validate_https_url("allowed_origins", origin)
            parsed = urlsplit(origin)
            if parsed.path not in ("", "/") or parsed.query or parsed.fragment or "*" in origin:
                raise ConfigError(f"Origin tidak valid: {origin!r}.")
        for host in self.allowed_hosts:
            if not host or "/" in host or "*" in host or "://" in host:
                raise ConfigError(f"Host tidak valid: {host!r}.")
        if self.max_request_body_bytes <= 0:
            raise ConfigError("max_request_body_bytes harus > 0.")

    def validate_origin(self, origin: str | None) -> None:
        """Validasi header Origin terhadap allowlist.

        Args:
            origin: Nilai header Origin atau ``None`` bila tidak dikirim.

        Raises:
            OriginNotAllowedError: Bila Origin wajib tetapi tidak ada atau tidak
                masuk allowlist.

        Examples:
            >>> policy = HTTPTransportPolicy(
            ...     "https://mcp.example.com/mcp",
            ...     "https://auth.example.com",
            ...     ("https://app.example.com",),
            ...     ("mcp.example.com",),
            ... )
            >>> policy.validate_origin("https://evil.example.com")
            Traceback (most recent call last):
            ...
            PythonMoonAPI.mcp.errors.OriginNotAllowedError: ...

        """
        if origin is None:
            if self.require_origin:
                raise OriginNotAllowedError("Header Origin wajib ada.")
            return
        allowed = {item.lower().rstrip("/") for item in self.allowed_origins}
        if origin.strip().lower().rstrip("/") not in allowed:
            raise OriginNotAllowedError("Origin tidak diizinkan.")

    def validate_host(self, host: str | None) -> None:
        """Validasi header Host terhadap allowlist.

        Args:
            host: Nilai header Host atau ``None``.

        Raises:
            OriginNotAllowedError: Bila Host tidak ada atau tidak diizinkan.

        Examples:
            >>> policy = HTTPTransportPolicy(
            ...     "https://mcp.example.com/mcp",
            ...     "https://auth.example.com",
            ...     ("https://app.example.com",),
            ...     ("mcp.example.com",),
            ... )
            >>> policy.validate_host("mcp.example.com")

        """
        if host is None:
            raise OriginNotAllowedError("Header Host wajib ada.")
        allowed = {item.lower() for item in self.allowed_hosts}
        if host.strip().lower() not in allowed:
            raise OriginNotAllowedError("Host tidak diizinkan.")


def build_auth_settings(policy: HTTPTransportPolicy) -> AuthSettings:
    """Bangun :class:`AuthSettings` SDK dari kebijakan transport.

    Args:
        policy: Kebijakan transport HTTP.

    Returns:
        Pengaturan autentikasi SDK dengan validasi resource aktif.

    Examples:
        >>> policy = HTTPTransportPolicy(
        ...     "https://mcp.example.com/mcp",
        ...     "https://auth.example.com",
        ...     ("https://app.example.com",),
        ...     ("mcp.example.com",),
        ... )
        >>> build_auth_settings(policy).required_scopes is None
        True

    """
    scopes = list(policy.required_scopes) or None
    return AuthSettings(
        issuer_url=AnyHttpUrl(policy.issuer_url),
        resource_server_url=AnyHttpUrl(policy.resource_server_url),
        required_scopes=scopes,
        scopes_supported=scopes,
        validate_token_resource=policy.validate_token_resource,
    )


def build_transport_security(policy: HTTPTransportPolicy) -> TransportSecuritySettings:
    """Bangun :class:`TransportSecuritySettings` SDK dari kebijakan transport.

    Args:
        policy: Kebijakan transport HTTP.

    Returns:
        Pengaturan keamanan transport dengan proteksi DNS rebinding aktif.

    Examples:
        >>> policy = HTTPTransportPolicy(
        ...     "https://mcp.example.com/mcp",
        ...     "https://auth.example.com",
        ...     ("https://app.example.com",),
        ...     ("mcp.example.com",),
        ... )
        >>> build_transport_security(policy).validate_origin
        True

    """
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(policy.allowed_hosts),
        allowed_origins=list(policy.allowed_origins),
        validate_host=True,
        validate_origin=True,
    )


def extract_bearer_token(header_value: str | None) -> str:
    """Ekstrak token dari header ``Authorization: Bearer ...`` secara ketat.

    Args:
        header_value: Nilai header Authorization mentah.

    Returns:
        Token tanpa prefix.

    Raises:
        AudienceError: Bila header hilang, bukan Bearer, mengandung spasi, atau
            terlalu panjang.

    Examples:
        >>> extract_bearer_token("Bearer abc")
        'abc'

    """
    if not header_value:
        raise AudienceError("Header Authorization tidak ada.")
    value = header_value.strip()
    if len(value) > _MAX_BEARER_LENGTH:
        raise AudienceError("Header Authorization terlalu panjang.")
    scheme, separator, token = value.partition(" ")
    if (
        not separator
        or scheme.lower() != "bearer"
        or not token
        or any(ch.isspace() for ch in token)
    ):
        raise AudienceError("Header Authorization tidak valid.")
    return token


def validate_audience(audience: object, expected: str) -> bool:
    """Periksa apakah klaim ``aud`` cocok dengan audience yang diharapkan.

    Args:
        audience: Nilai klaim ``aud`` (string atau daftar string).
        expected: Audience yang diharapkan; tidak boleh kosong.

    Returns:
        ``True`` hanya bila ``expected`` ada di klaim dan seluruh nilai adalah
        string yang wajar (tanpa wildcard).

    Examples:
        >>> validate_audience(["a", "mcp"], "mcp")
        True
        >>> validate_audience("*", "mcp")
        False

    """
    if not expected or expected == "*":
        return False
    if isinstance(audience, str):
        return bool(audience) and audience == expected
    if isinstance(audience, Iterable) and not isinstance(audience, (bytes, Mapping)):
        values = list(audience)
        if not values:
            return False
        if not all(isinstance(item, str) and item and item != "*" for item in values):
            return False
        return expected in values
    return False


class StaticTokenVerifier:
    """Token verifier statis yang memvalidasi expiry, scope, dan audience.

    Token asli tidak disimpan; hanya digest SHA-256 untuk perbandingan
    constant-time. Token tidak pernah diteruskan ke tool.

    Examples:
        >>> verifier = StaticTokenVerifier(
        ...     tokens={},
        ...     expected_audience="https://mcp.example.com/mcp",
        ... )
        >>> verifier.expected_audience
        'https://mcp.example.com/mcp'

    """

    def __init__(
        self,
        *,
        tokens: Mapping[str, AccessToken],
        expected_audience: str,
        required_scopes: tuple[str, ...] = (),
    ) -> None:
        """Buat verifier dengan daftar token dan audience yang diharapkan.

        Args:
            tokens: Pemetaan token mentah ke :class:`AccessToken`.
            expected_audience: Resource/audience yang wajib cocok.
            required_scopes: Scope yang wajib dimiliki token.

        Raises:
            ConfigError: Bila audience kosong.

        """
        if not expected_audience:
            raise ConfigError("expected_audience wajib diisi.")
        self.expected_audience = expected_audience
        self._required_scopes = tuple(required_scopes)
        self._entries: tuple[tuple[bytes, AccessToken], ...] = tuple(
            (hashlib.sha256(raw.encode("utf-8")).digest(), access)
            for raw, access in tokens.items()
            if raw
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        """Verifikasi token bearer; kembalikan ``None`` bila tidak valid.

        Args:
            token: Token mentah dari header Authorization.

        Returns:
            :class:`AccessToken` yang valid atau ``None``.

        """
        if not token or len(token) > _MAX_BEARER_LENGTH:
            return None
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        matched: AccessToken | None = None
        for candidate_digest, access in self._entries:
            if hmac.compare_digest(candidate_digest, digest):
                matched = access
        if matched is None:
            logger.warning("mcp token verification failed: unknown token")
            return None
        if matched.expires_at is None or matched.expires_at <= int(time.time()):
            logger.warning("mcp token verification failed: expired or no expiry")
            return None
        if not self._has_required_scopes(matched):
            logger.warning("mcp token verification failed: insufficient scope")
            return None
        if not self._audience_ok(matched):
            logger.warning("mcp token verification failed: audience mismatch")
            return None
        return matched

    def _has_required_scopes(self, access: AccessToken) -> bool:
        granted = set(access.scopes)
        return all(scope in granted for scope in self._required_scopes)

    def _audience_ok(self, access: AccessToken) -> bool:
        has_resource = access.resource is not None
        claims_aud = (access.claims or {}).get("aud")
        has_claim = claims_aud is not None
        if not has_resource and not has_claim:
            return False
        if has_resource and not validate_audience(access.resource, self.expected_audience):
            return False
        if has_claim and not validate_audience(claims_aud, self.expected_audience):
            return False
        return True


async def _send_forbidden(send: Send, body: bytes = b"Forbidden") -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 403,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class OriginGuardMiddleware:
    """ASGI middleware yang menolak Origin/Host tidak diizinkan secara fail-closed.

    Args:
        app: Aplikasi ASGI berikutnya.
        allowed_origins: Allowlist Origin.
        allowed_hosts: Allowlist Host.
        require_origin: Wajibkan header Origin.

    Examples:
        >>> middleware = OriginGuardMiddleware(
        ...     lambda scope, receive, send: None,
        ...     allowed_origins=("https://app.example.com",),
        ...     allowed_hosts=("mcp.example.com",),
        ... )
        >>> middleware.allowed_origins
        frozenset({'https://app.example.com'})

    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_origins: tuple[str, ...],
        allowed_hosts: tuple[str, ...],
        require_origin: bool = False,
    ) -> None:
        """Buat middleware dengan allowlist Origin dan Host."""
        if not allowed_origins or not allowed_hosts:
            raise ConfigError("allowed_origins dan allowed_hosts wajib diisi.")
        self.app = app
        self.allowed_origins = frozenset(item.lower().rstrip("/") for item in allowed_origins)
        self.allowed_hosts = frozenset(item.lower() for item in allowed_hosts)
        self.require_origin = require_origin

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Validasi header lalu teruskan request ke aplikasi.

        Args:
            scope: Scope ASGI.
            receive: Callable receive ASGI.
            send: Callable send ASGI.

        """
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        origins = [value.decode("latin-1") for name, value in headers if name.lower() == b"origin"]
        hosts = [value.decode("latin-1") for name, value in headers if name.lower() == b"host"]
        if len(origins) > 1 or len(hosts) != 1:
            await _send_forbidden(send)
            return
        origin = origins[0] if origins else None
        if origin is None:
            if self.require_origin:
                await _send_forbidden(send)
                return
        elif origin.strip().lower().rstrip("/") not in self.allowed_origins:
            await _send_forbidden(send)
            return
        host = hosts[0].strip().lower()
        if host not in self.allowed_hosts:
            await _send_forbidden(send)
            return
        await self.app(scope, receive, send)
