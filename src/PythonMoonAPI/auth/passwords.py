"""Hash password Argon2id dan autentikasi yang tahan account enumeration."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import Protocol

from argon2 import PasswordHasher as _Argon2PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError

__all__ = [
    "Argon2PasswordHasher",
    "CredentialService",
    "PasswordHasher",
]


class PasswordHasher(Protocol):
    """Kontrak hasher password."""

    def hash(self, password: str) -> str:
        """Hash password dan kembalikan representasi tersimpan."""
        ...

    def verify(self, password: str, password_hash: str) -> bool:
        """Verifikasi password terhadap hash tersimpan."""
        ...


class Argon2PasswordHasher:
    """Hash password Argon2id dengan parameter dapat diatur.

    Args:
        time_cost: Jumlah iterasi Argon2 (>=1).
        memory_cost: Memori KiB (>= 8 * parallelism).
        parallelism: Jumlah lane (>=1).

    Raises:
        ConfigError: Bila parameter tidak valid.

    Examples:
        >>> hasher = Argon2PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
        >>> hashed = hasher.hash("secret")
        >>> hashed.startswith("$argon2id$")
        True
        >>> hasher.verify("secret", hashed)
        True

    """

    __slots__ = ("_hasher",)

    def __init__(
        self,
        *,
        time_cost: int = 2,
        memory_cost: int = 65536,
        parallelism: int = 1,
    ) -> None:
        for name, value in (
            ("time_cost", time_cost),
            ("memory_cost", memory_cost),
            ("parallelism", parallelism),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ConfigError(f"Parameter Argon2 '{name}' harus int >= 1.")
        if memory_cost < 8 * parallelism:
            raise ConfigError("memory_cost minimal 8 * parallelism.")
        try:
            self._hasher = _Argon2PasswordHasher(
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
            )
        except (ValueError, OverflowError) as exc:
            raise ConfigError("Parameter Argon2 tidak valid.") from exc

    def hash(self, password: str) -> str:
        """Hash password dengan Argon2id dan salt acak.

        Args:
            password: Password tidak kosong.

        Returns:
            Hash Argon2id dalam format string.

        Raises:
            ValidationMoonError: Bila password kosong atau bukan string.

        """
        if not isinstance(password, str) or not password:
            raise ValidationMoonError("Password tidak boleh kosong.")
        return self._hasher.hash(password)

    def verify(self, password: str, password_hash: str) -> bool:
        """Verifikasi password terhadap hash Argon2id.

        Args:
            password: Password kandidat.
            password_hash: Hash tersimpan.

        Returns:
            ``True`` bila cocok; ``False`` untuk semua kegagalan.

        """
        if not isinstance(password, str) or not isinstance(password_hash, str):
            return False
        if not password or not password_hash:
            return False
        try:
            return bool(self._hasher.verify(password_hash, password))
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False


class CredentialService:
    """Layanan hash dan verifikasi kredensial tanpa membocorkan keberadaan akun.

    Saat username tidak ditemukan, password tetap diverifikasi terhadap hash
    dummy Argon2id dengan biaya setara sehingga waktu respons tidak membedakan
    akun ada/tidak ada. Pesan dan kode error selalu identik.

    Args:
        hasher: Implementasi :class:`PasswordHasher`.
        dummy_password: Password untuk hash dummy; default acak.

    Raises:
        ConfigError: Bila hasher tidak valid atau gagal membuat hash dummy.

    Examples:
        >>> service = CredentialService(Argon2PasswordHasher(time_cost=1, memory_cost=1024))
        >>> stored = service.hash_password("pw")
        >>> service.authenticate(lambda name: stored if name == "a" else None, "a", "pw")
        'a'

    """

    __slots__ = ("_dummy_hash", "_hasher")

    def __init__(self, hasher: PasswordHasher, *, dummy_password: str | None = None) -> None:
        hash_method = getattr(hasher, "hash", None)
        verify_method = getattr(hasher, "verify", None)
        if not callable(hash_method) or not callable(verify_method):
            raise ConfigError("Hasher harus menyediakan hash() dan verify().")
        self._hasher = hasher
        dummy = dummy_password if dummy_password is not None else secrets.token_urlsafe(32)
        if not isinstance(dummy, str) or not dummy:
            raise ConfigError("dummy_password tidak boleh kosong.")
        try:
            self._dummy_hash = hasher.hash(dummy)
        except Exception as exc:
            raise ConfigError("Gagal membuat hash dummy.") from exc
        if not isinstance(self._dummy_hash, str) or not self._dummy_hash:
            raise ConfigError("Hasher mengembalikan hash dummy tidak valid.")

    def hash_password(self, password: str) -> str:
        """Hash password baru.

        Args:
            password: Password tidak kosong.

        Returns:
            Hash tersimpan.

        Raises:
            ValidationMoonError: Bila password tidak valid.

        """
        if not isinstance(password, str) or not password:
            raise ValidationMoonError("Password tidak boleh kosong.")
        return self._hasher.hash(password)

    def verify_password(self, password: str, password_hash: str) -> bool:
        """Verifikasi password terhadap hash tersimpan.

        Args:
            password: Password kandidat.
            password_hash: Hash tersimpan.

        Returns:
            ``True`` bila cocok.

        """
        if not isinstance(password, str) or not password:
            return False
        if not isinstance(password_hash, str) or not password_hash:
            return False
        return self._hasher.verify(password, password_hash)

    def authenticate(
        self,
        lookup: Callable[[str], str | None],
        username: str,
        password: str,
    ) -> str:
        """Autentikasi username/password dengan respons seragam.

        Args:
            lookup: Fungsi yang mengembalikan hash tersimpan atau ``None``.
            username: Nama pengguna.
            password: Password kandidat.

        Returns:
            Username yang berhasil diautentikasi.

        Raises:
            AuthError: Selalu dengan pesan/kode yang sama untuk kredensial
                salah maupun username tidak dikenal.

        Examples:
            >>> service = CredentialService(Argon2PasswordHasher(time_cost=1, memory_cost=1024))
            >>> service.authenticate(lambda name: None, "ghost", "pw")
            Traceback (most recent call last):
                ...
            PythonMoonAPI.core.errors.AuthError: Invalid credentials

        """
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthError("Invalid credentials", code="invalid_credentials")
        stored = lookup(username)
        candidate = stored if isinstance(stored, str) and stored else self._dummy_hash
        valid = self._hasher.verify(password, candidate)
        if not isinstance(stored, str) or not stored or not valid:
            raise AuthError("Invalid credentials", code="invalid_credentials")
        return username
