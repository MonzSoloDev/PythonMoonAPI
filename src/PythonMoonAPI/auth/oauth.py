"""Klien OAuth 2.0 authorization code dengan state, PKCE S256, dan redirect_uri eksak."""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from urllib.parse import urlencode, urlsplit

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = [
    "OAuthAuthorizationRequest",
    "OAuthAuthorizationState",
    "OAuthCallbackResult",
    "OAuthClient",
    "OAuthProviderConfig",
    "OAuthStateStore",
]

_CONTROL_RE = __import__("re").compile(r"[\x00-\x20\x7f]")
_RESERVED_AUTHORIZE_PARAMS = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "code_challenge",
        "code_challenge_method",
        "nonce",
    }
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


def _validate_https_url(value: str, *, field: str, allow_query: bool = False) -> None:
    if not isinstance(value, str) or not value or _CONTROL_RE.search(value):
        raise ConfigError(f"{field} tidak valid.")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.hostname is None:
        raise ConfigError(f"{field} wajib URL HTTPS absolut.")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{field} tidak boleh mengandung userinfo.")
    if parsed.fragment:
        raise ConfigError(f"{field} tidak boleh mengandung fragment.")
    if parsed.query and not allow_query:
        raise ConfigError(f"{field} tidak boleh mengandung query.")


@dataclass(frozen=True, slots=True)
class OAuthProviderConfig:
    """Konfigurasi provider OAuth 2.0.

    Args:
        authorization_endpoint: URL HTTPS endpoint otorisasi.
        token_endpoint: URL HTTPS endpoint token.
        client_id: Client ID publik.
        redirect_uri: Redirect URI eksak yang terdaftar.
        scopes: Scope yang diminta.

    Raises:
        ConfigError: Bila endpoint/redirect URI bukan HTTPS absolut yang valid
            atau konfigurasi lain tidak valid.

    """

    authorization_endpoint: str
    token_endpoint: str
    client_id: str
    redirect_uri: str
    scopes: tuple[str, ...] = ("openid",)

    def __post_init__(self) -> None:
        _validate_https_url(
            self.authorization_endpoint,
            field="authorization_endpoint",
            allow_query=True,
        )
        _validate_https_url(self.token_endpoint, field="token_endpoint")
        _validate_https_url(self.redirect_uri, field="redirect_uri")
        if not isinstance(self.client_id, str) or not self.client_id.strip():
            raise ConfigError("client_id tidak boleh kosong.")
        if not isinstance(self.scopes, tuple) or not self.scopes:
            raise ConfigError("scopes harus tuple tidak kosong.")
        for scope in self.scopes:
            if not isinstance(scope, str) or not scope or _CONTROL_RE.search(scope):
                raise ConfigError("Scope OAuth tidak valid.")


@dataclass(frozen=True, slots=True)
class OAuthAuthorizationState:
    """State OAuth tersimpan di server-side store.

    Attributes:
        state: Nilai state acak single-use.
        code_verifier: PKCE code verifier rahasia.
        redirect_uri: Redirect URI eksak yang dipakai saat otorisasi.
        expires_at: Batas waktu state.
        nonce: Nonce OIDC opsional.

    """

    state: str
    code_verifier: str
    redirect_uri: str
    expires_at: datetime
    nonce: str | None = None


class OAuthStateStore(Protocol):
    """Penyimpanan state OAuth dengan pengambilan atomik."""

    def put(self, state: OAuthAuthorizationState) -> None:
        """Simpan state."""
        ...

    def pop(self, state: str) -> OAuthAuthorizationState | None:
        """Ambil dan hapus state secara atomik."""
        ...


@dataclass(frozen=True, slots=True)
class OAuthAuthorizationRequest:
    """Hasil pembuatan URL otorisasi OAuth.

    Attributes:
        url: URL otorisasi lengkap dengan query PKCE dan state.
        state: Nilai state yang disimpan server.
        code_verifier: PKCE verifier yang harus disimpan rahasia.
        code_challenge: PKCE challenge S256.
        redirect_uri: Redirect URI eksak.
        expires_at: Waktu kedaluwarsa state.

    """

    url: str
    state: str
    code_verifier: str
    code_challenge: str
    redirect_uri: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class OAuthCallbackResult:
    """Hasil validasi callback yang siap ditukar dengan token.

    Attributes:
        code: Authorization code dari provider.
        code_verifier: PKCE verifier untuk token exchange.
        redirect_uri: Redirect URI eksak yang dipakai saat otorisasi.
        state: State yang sudah dikonsumsi.

    """

    code: str
    code_verifier: str
    redirect_uri: str
    state: str


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class OAuthClient:
    """Klien authorization code dengan state single-use dan PKCE S256.

    Args:
        config: Konfigurasi provider OAuth.
        store: Penyimpanan state eksternal.
        ttl: Umur state/verifier; default 10 menit.
        clock: Sumber waktu UTC-aware.

    Raises:
        ConfigError: Bila argumen tidak valid.

    Examples:
        >>> store: dict[str, OAuthAuthorizationState] = {}
        >>> class Store:
        ...     def put(self, s): store[s.state] = s
        ...     def pop(self, s): return store.pop(s, None)
        >>> config = OAuthProviderConfig(
        ...     authorization_endpoint="https://provider.example/authorize",
        ...     token_endpoint="https://provider.example/token",
        ...     client_id="client",
        ...     redirect_uri="https://app.example.com/callback",
        ... )
        >>> client = OAuthClient(config, Store())
        >>> request = client.create_authorization_request()
        >>> callback = client.handle_callback(state=request.state, code="code-1")
        >>> callback.redirect_uri
        'https://app.example.com/callback'

    """

    __slots__ = ("_clock", "_config", "_store", "_ttl")

    def __init__(
        self,
        config: OAuthProviderConfig,
        store: OAuthStateStore,
        *,
        ttl: timedelta = timedelta(minutes=10),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(config, OAuthProviderConfig):
            raise ConfigError("config harus OAuthProviderConfig.")
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
            raise ConfigError("TTL state OAuth harus timedelta positif.")
        self._config = config
        self._store = store
        self._ttl = ttl
        self._clock = clock if clock is not None else _utcnow
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    def create_authorization_request(
        self,
        *,
        extra_params: Mapping[str, str] | None = None,
        nonce: str | None = None,
    ) -> OAuthAuthorizationRequest:
        """Buat URL otorisasi dengan ``state`` acak dan PKCE S256.

        Args:
            extra_params: Parameter tambahan; tidak boleh menimpa parameter
                inti (``state``, ``redirect_uri``, ``code_challenge``, dst.).
            nonce: Nonce OIDC opsional.

        Returns:
            Request berisi URL, state, verifier, challenge, dan redirect URI.

        Raises:
            ValidationMoonError: Bila parameter tambahan/nonce tidak valid.

        Examples:
            >>> store: dict[str, OAuthAuthorizationState] = {}
            >>> class Store:
            ...     def put(self, s): store[s.state] = s
            ...     def pop(self, s): return store.pop(s, None)
            >>> config = OAuthProviderConfig(
            ...     "https://p.example/authorize", "https://p.example/token",
            ...     "c", "https://a.example/cb",
            ... )
            >>> "code_challenge_method=S256" in OAuthClient(config, Store()).create_authorization_request().url
            True

        """
        extra: dict[str, str] = {}
        if extra_params is not None:
            if not isinstance(extra_params, Mapping):
                raise ValidationMoonError("extra_params harus mapping.")
            for key, value in extra_params.items():
                if not isinstance(key, str) or not key or not isinstance(value, str):
                    raise ValidationMoonError("Parameter tambahan harus string.")
                if key in _RESERVED_AUTHORIZE_PARAMS:
                    raise ValidationMoonError(f"Parameter '{key}' tidak boleh ditimpa.")
                extra[key] = value
        if nonce is not None and (not isinstance(nonce, str) or not nonce):
            raise ValidationMoonError("nonce tidak valid.")
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(32)
        challenge = _pkce_challenge(verifier)
        now = self._now()
        expires_at = now + self._ttl
        record = OAuthAuthorizationState(
            state=state,
            code_verifier=verifier,
            redirect_uri=self._config.redirect_uri,
            expires_at=expires_at,
            nonce=nonce,
        )
        self._store.put(record)
        params: list[tuple[str, str]] = [
            ("response_type", "code"),
            ("client_id", self._config.client_id),
            ("redirect_uri", self._config.redirect_uri),
            ("scope", " ".join(self._config.scopes)),
            ("state", state),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ]
        if nonce is not None:
            params.append(("nonce", nonce))
        params.extend(extra.items())
        separator = "&" if "?" in self._config.authorization_endpoint else "?"
        url = f"{self._config.authorization_endpoint}{separator}{urlencode(params)}"
        return OAuthAuthorizationRequest(
            url=url,
            state=state,
            code_verifier=verifier,
            code_challenge=challenge,
            redirect_uri=self._config.redirect_uri,
            expires_at=expires_at,
        )

    def handle_callback(
        self,
        *,
        state: str | None,
        code: str | None,
        redirect_uri: str | None = None,
    ) -> OAuthCallbackResult:
        """Validasi callback: state single-use, TTL, code, dan redirect_uri eksak.

        Args:
            state: Parameter ``state`` dari callback.
            code: Authorization code dari provider.
            redirect_uri: Bila callback menyertakan redirect_uri, nilainya
                harus sama persis dengan yang tersimpan.

        Returns:
            Hasil callback siap untuk token exchange.

        Raises:
            AuthError: Bila state tidak valid/kedaluwarsa/sudah dipakai, code
                kosong, atau redirect_uri tidak cocok.

        """
        if not isinstance(state, str) or not state:
            raise AuthError("State OAuth tidak valid.", code="oauth_state_invalid")
        record = self._store.pop(state)
        if record is None:
            raise AuthError(
                "State OAuth tidak valid atau sudah dipakai.", code="oauth_state_invalid"
            )
        if self._now() >= record.expires_at:
            raise AuthError("State OAuth kedaluwarsa.", code="oauth_state_expired")
        if not isinstance(code, str) or not code:
            raise AuthError("Kode otorisasi tidak valid.", code="oauth_code_invalid")
        if record.redirect_uri != self._config.redirect_uri:
            raise AuthError("redirect_uri tidak cocok.", code="oauth_redirect_uri_mismatch")
        if redirect_uri is not None and not (
            isinstance(redirect_uri, str) and redirect_uri == record.redirect_uri
        ):
            raise AuthError(
                "redirect_uri tidak cocok.",
                code="oauth_redirect_uri_mismatch",
            )
        return OAuthCallbackResult(
            code=code,
            code_verifier=record.code_verifier,
            redirect_uri=record.redirect_uri,
            state=state,
        )

    def token_request_form(self, callback: OAuthCallbackResult) -> dict[str, str]:
        """Bangun form token exchange dengan redirect_uri dan verifier eksak.

        Args:
            callback: Hasil :meth:`handle_callback`.

        Returns:
            Mapping parameter form untuk endpoint token.

        Raises:
            ValidationMoonError: Bila ``callback`` bukan
                :class:`OAuthCallbackResult`.

        """
        if not isinstance(callback, OAuthCallbackResult):
            raise ValidationMoonError("callback harus OAuthCallbackResult.")
        return {
            "grant_type": "authorization_code",
            "code": callback.code,
            "redirect_uri": callback.redirect_uri,
            "client_id": self._config.client_id,
            "code_verifier": callback.code_verifier,
        }
