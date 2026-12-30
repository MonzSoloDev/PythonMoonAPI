"""JWT dengan rotasi signing key ber-``kid`` dan validasi klaim ketat."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = [
    "JwtService",
    "SigningKey",
    "SigningKeyRing",
    "VerifiedToken",
]

_ALGORITHM = "HS256"
_MIN_SECRET_BYTES = 32
_REQUIRED_CLAIMS = ["exp", "iat", "aud", "iss", "sub", "jti"]
_RESERVED_CLAIMS = frozenset({"sub", "iss", "aud", "iat", "nbf", "exp", "jti"})


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _require_aware(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ConfigError("Clock harus mengembalikan datetime timezone-aware.")
    return value


@dataclass(frozen=True, slots=True)
class SigningKey:
    """Kunci HMAC signing JWT dengan identitas ``kid``.

    Args:
        kid: Identitas kunci yang tidak kosong.
        secret: Secret HMAC minimal 32 byte.

    Raises:
        ConfigError: Bila ``kid`` atau panjang secret tidak valid.

    """

    kid: str
    secret: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.kid, str) or not self.kid.strip() or len(self.kid) > 128:
            raise ConfigError("kid harus string tidak kosong (maks 128).")
        if not isinstance(self.secret, bytes) or len(self.secret) < _MIN_SECRET_BYTES:
            raise ConfigError(f"Secret signing minimal {_MIN_SECRET_BYTES} byte.")


class SigningKeyRing:
    """Kumpulan signing key berversi; satu kunci aktif untuk menandatangani.

    Key ring immutable: :meth:`rotate` mengembalikan key ring baru yang tetap
    menyimpan kunci lama untuk verifikasi token lama.

    Args:
        keys: Iterable :class:`SigningKey` tanpa duplikat ``kid``.
        active_kid: ``kid`` yang dipakai untuk token baru.

    Raises:
        ConfigError: Bila kosong, duplikat, atau kunci aktif tidak ada.

    Examples:
        >>> ring = SigningKeyRing.from_keys(
        ...     [SigningKey(kid="k1", secret=b"a" * 32)], active_kid="k1"
        ... )
        >>> ring.active_kid
        'k1'

    """

    __slots__ = ("_active_kid", "_keys")

    def __init__(self, keys: Iterable[SigningKey], *, active_kid: str) -> None:
        mapping: dict[str, SigningKey] = {}
        for key in keys:
            if not isinstance(key, SigningKey):
                raise ConfigError("Setiap elemen harus SigningKey.")
            if key.kid in mapping:
                raise ConfigError(f"kid duplikat: {key.kid}")
            mapping[key.kid] = key
        if not mapping:
            raise ConfigError("SigningKeyRing membutuhkan minimal satu kunci.")
        if active_kid not in mapping:
            raise ConfigError("active_kid harus ada di dalam key ring.")
        self._keys = mapping
        self._active_kid = active_kid

    @classmethod
    def from_keys(cls, keys: Iterable[SigningKey], *, active_kid: str) -> SigningKeyRing:
        """Buat key ring dari daftar :class:`SigningKey`.

        Args:
            keys: Daftar kunci.
            active_kid: ``kid`` aktif.

        Returns:
            Key ring baru.

        Raises:
            ConfigError: Bila konfigurasi kunci tidak valid.

        """
        return cls(keys, active_kid=active_kid)

    @property
    def active_kid(self) -> str:
        """Identitas kunci aktif."""
        return self._active_kid

    @property
    def active_key(self) -> SigningKey:
        """Kunci aktif untuk signing."""
        return self._keys[self._active_kid]

    def get(self, kid: str) -> SigningKey | None:
        """Ambil kunci berdasarkan ``kid``.

        Args:
            kid: Identitas kunci.

        Returns:
            Kunci atau ``None``.

        """
        return self._keys.get(kid)

    def rotate(self, key: SigningKey) -> SigningKeyRing:
        """Aktifkan kunci baru sambil mempertahankan kunci lama.

        Args:
            key: Kunci baru dengan ``kid`` yang belum ada.

        Returns:
            Key ring baru dengan ``key`` sebagai kunci aktif.

        Raises:
            ConfigError: Bila ``kid`` sudah ada atau bukan :class:`SigningKey`.

        Examples:
            >>> ring = SigningKeyRing.from_keys(
            ...     [SigningKey(kid="k1", secret=b"a" * 32)], active_kid="k1"
            ... )
            >>> ring.rotate(SigningKey(kid="k2", secret=b"b" * 32)).active_kid
            'k2'

        """
        if not isinstance(key, SigningKey):
            raise ConfigError("key harus SigningKey.")
        if key.kid in self._keys:
            raise ConfigError(f"kid '{key.kid}' sudah ada di key ring.")
        rotated = dict(self._keys)
        rotated[key.kid] = key
        return SigningKeyRing(rotated.values(), active_kid=key.kid)


@dataclass(frozen=True, slots=True)
class VerifiedToken:
    """Hasil verifikasi JWT yang tervalidasi.

    Attributes:
        subject: Klaim ``sub``.
        kid: ``kid`` header yang cocok dengan kunci.
        jti: Klaim ``jti`` unik token.
        expires_at: Waktu kedaluwarsa UTC-aware.
        claims: Seluruh klaim terdekode.

    """

    subject: str
    kid: str
    jti: str
    expires_at: datetime
    claims: Mapping[str, Any]


class JwtService:
    """Terbitkan dan verifikasi JWT HS256 dengan validasi klaim ketat.

    Algoritma dikunci ke ``HS256``; ``kid`` wajib ada di header dan terdaftar
    di :class:`SigningKeyRing`; klaim ``aud``, ``iss``, ``exp``, ``iat``,
    ``sub``, dan ``jti`` wajib ada.

    Args:
        keyring: Key ring signing.
        issuer: Nilai ``iss`` yang diharapkan dan diterbitkan.
        audience: Nilai ``aud`` default.
        ttl: Umur token; default 15 menit.
        clock: Sumber waktu UTC-aware.
        leeway: Toleransi kedaluwarsa/not-before.

    Raises:
        ConfigError: Bila konfigurasi tidak valid.

    Examples:
        >>> ring = SigningKeyRing.from_keys(
        ...     [SigningKey(kid="k1", secret=b"a" * 32)], active_kid="k1"
        ... )
        >>> service = JwtService(ring, issuer="https://issuer.example", audience="api")
        >>> token = service.issue("user-1")
        >>> service.verify(token).subject
        'user-1'

    """

    __slots__ = ("_audience", "_clock", "_issuer", "_keyring", "_leeway", "_ttl")

    def __init__(
        self,
        keyring: SigningKeyRing,
        *,
        issuer: str,
        audience: str,
        ttl: timedelta = timedelta(minutes=15),
        clock: Callable[[], datetime] | None = None,
        leeway: timedelta = timedelta(0),
    ) -> None:
        if not isinstance(keyring, SigningKeyRing):
            raise ConfigError("keyring harus SigningKeyRing.")
        if not isinstance(issuer, str) or not issuer.strip():
            raise ConfigError("issuer harus string tidak kosong.")
        if not isinstance(audience, str) or not audience.strip():
            raise ConfigError("audience harus string tidak kosong.")
        if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
            raise ConfigError("TTL token harus timedelta positif.")
        if not isinstance(leeway, timedelta) or leeway < timedelta(0):
            raise ConfigError("leeway harus timedelta >= 0.")
        self._keyring = keyring
        self._issuer = issuer
        self._audience = audience
        self._ttl = ttl
        self._clock = clock if clock is not None else _utcnow
        self._leeway = leeway
        _require_aware(self._clock())

    def _now(self) -> datetime:
        return _require_aware(self._clock())

    def issue(
        self,
        subject: str,
        *,
        audience: str | None = None,
        ttl: timedelta | None = None,
        extra_claims: Mapping[str, object] | None = None,
    ) -> str:
        """Terbitkan JWT bertanda tangan kunci aktif.

        Args:
            subject: Klaim ``sub`` tidak kosong.
            audience: Override audience; default konfigurasi layanan.
            ttl: Override TTL; harus positif.
            extra_claims: Klaim tambahan yang tidak boleh menimpa klaim inti.

        Returns:
            JWT string.

        Raises:
            ValidationMoonError: Bila subjek/klaim tambahan tidak valid.

        Examples:
            >>> ring = SigningKeyRing.from_keys(
            ...     [SigningKey(kid="k1", secret=b"a" * 32)], active_kid="k1"
            ... )
            >>> token = JwtService(ring, issuer="i", audience="a").issue("u")
            >>> token.count(".") == 2
            True

        """
        if not isinstance(subject, str) or not subject:
            raise ValidationMoonError("Subjek token tidak boleh kosong.")
        aud = audience if audience is not None else self._audience
        if not isinstance(aud, str) or not aud.strip():
            raise ValidationMoonError("Audience token tidak valid.")
        lifetime = ttl if ttl is not None else self._ttl
        if not isinstance(lifetime, timedelta) or lifetime <= timedelta(0):
            raise ValidationMoonError("TTL token harus positif.")
        now = self._now()
        expires = now + lifetime
        payload: dict[str, object] = {
            "sub": subject,
            "iss": self._issuer,
            "aud": aud,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": secrets.token_urlsafe(16),
        }
        if extra_claims is not None:
            if not isinstance(extra_claims, Mapping):
                raise ValidationMoonError("extra_claims harus mapping.")
            for key, value in extra_claims.items():
                if not isinstance(key, str) or key in _RESERVED_CLAIMS:
                    raise ValidationMoonError(f"Klaim '{key}' tidak boleh ditimpa.")
                payload[key] = value
        key = self._keyring.active_key
        try:
            encoded = jwt.encode(
                payload,
                key.secret,
                algorithm=_ALGORITHM,
                headers={"kid": key.kid},
            )
        except jwt.PyJWTError as exc:
            raise ValidationMoonError("Gagal menerbitkan token.") from exc
        return encoded

    def verify(
        self,
        token: str,
        *,
        expected_audience: str | None = None,
    ) -> VerifiedToken:
        """Verifikasi tanda tangan, algoritma, ``kid``, dan seluruh klaim.

        Args:
            token: JWT string.
            expected_audience: Override audience yang diharapkan.

        Returns:
            :class:`VerifiedToken` yang tervalidasi.

        Raises:
            AuthError: Bila token tidak valid, kedaluwarsa, salah audience/
                issuer, algoritma tidak diizinkan, atau ``kid`` tidak dikenal.

        Examples:
            >>> ring = SigningKeyRing.from_keys(
            ...     [SigningKey(kid="k1", secret=b"a" * 32)], active_kid="k1"
            ... )
            >>> service = JwtService(ring, issuer="i", audience="a")
            >>> service.verify(service.issue("u")).subject
            'u'

        """
        if not isinstance(token, str) or not token:
            raise AuthError("Token tidak valid.", code="invalid_token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthError("Token tidak valid.", code="invalid_token") from exc
        if header.get("alg") != _ALGORITHM:
            raise AuthError("Algoritma token tidak diizinkan.", code="invalid_token")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AuthError("Token tidak memiliki kid.", code="invalid_token")
        key = self._keyring.get(kid)
        if key is None:
            raise AuthError("Signing key tidak dikenal.", code="invalid_token")
        audience = expected_audience if expected_audience is not None else self._audience
        try:
            decoded: dict[str, Any] = jwt.decode(
                token,
                key.secret,
                algorithms=[_ALGORITHM],
                audience=audience,
                issuer=self._issuer,
                options={
                    "require": _REQUIRED_CLAIMS,
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
                leeway=0,
            )
        except jwt.PyJWTError as exc:
            raise AuthError("Token tidak valid.", code="invalid_token") from exc
        now = self._now()
        exp_value = decoded.get("exp")
        nbf_value = decoded.get("nbf")
        iat_value = decoded.get("iat")
        if not isinstance(exp_value, (int, float)) or isinstance(exp_value, bool):
            raise AuthError("Klaim exp tidak valid.", code="invalid_token")
        try:
            expires_at = datetime.fromtimestamp(float(exp_value), tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise AuthError("Klaim exp tidak valid.", code="invalid_token") from exc
        if now >= expires_at + self._leeway:
            raise AuthError("Token kedaluwarsa.", code="token_expired")
        if nbf_value is not None:
            if not isinstance(nbf_value, (int, float)) or isinstance(nbf_value, bool):
                raise AuthError("Klaim nbf tidak valid.", code="invalid_token")
            not_before = datetime.fromtimestamp(float(nbf_value), tz=UTC)
            if now + self._leeway < not_before:
                raise AuthError("Token belum berlaku.", code="token_not_active")
        if not isinstance(iat_value, (int, float)) or isinstance(iat_value, bool):
            raise AuthError("Klaim iat tidak valid.", code="invalid_token")
        subject = decoded.get("sub")
        jti = decoded.get("jti")
        if not isinstance(subject, str) or not subject:
            raise AuthError("Klaim sub tidak valid.", code="invalid_token")
        if not isinstance(jti, str) or not jti:
            raise AuthError("Klaim jti tidak valid.", code="invalid_token")
        return VerifiedToken(
            subject=subject,
            kid=kid,
            jti=jti,
            expires_at=expires_at,
            claims=decoded,
        )
