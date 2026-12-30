"""Token acak dengan helper constraint unik untuk repository."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import Protocol

from PythonMoonAPI.core.errors import ExternalServiceError, ValidationMoonError

__all__ = [
    "DuplicateValueError",
    "UniqueRepository",
    "UniqueValueGenerator",
    "generate_token",
]

_MIN_TOKEN_BYTES = 16
_MAX_TOKEN_BYTES = 1024


class DuplicateValueError(ExternalServiceError):
    """Nilai unik sudah ada saat repository mencoba menyimpan."""


class UniqueRepository(Protocol):
    """Kontrak repository dengan unique constraint pada kolom nilai."""

    def exists(self, value: str) -> bool:
        """Kembalikan ``True`` bila nilai sudah ada."""

    def insert(self, value: str) -> None:
        """Simpan nilai secara atomik; lempar :class:`DuplicateValueError` bila bentrok."""


def generate_token(nbytes: int = 32) -> str:
    """Buat token acak URL-safe memakai ``secrets``.

    Args:
        nbytes: Jumlah byte entropi (16 sampai 1024).

    Returns:
        Token base64url tanpa padding.

    Raises:
        ValidationMoonError: Panjang entropi di luar batas aman.

    Examples:
        >>> len(generate_token(nbytes=16)) >= 22
        True

    """
    if (
        isinstance(nbytes, bool)
        or not isinstance(nbytes, int)
        or not _MIN_TOKEN_BYTES <= nbytes <= _MAX_TOKEN_BYTES
    ):
        raise ValidationMoonError("nbytes harus 16..1024")
    return secrets.token_urlsafe(nbytes)


class UniqueValueGenerator:
    """Hasilkan nilai unik dengan retry terbatas atas bentrok.

    Pemeriksaan ``exists`` menangani kasus umum, sedangkan penangkapan
    :class:`DuplicateValueError` dari ``insert`` menangani balapan dengan unique
    constraint database.

    Args:
        repository: Repository yang menyimpan nilai unik.
        factory: Pemanggil yang menghasilkan kandidat nilai baru.
        max_attempts: Jumlah maksimum kandidat yang dicoba.

    Raises:
        ValidationMoonError: ``max_attempts`` kurang dari satu.

    Examples:
        >>> callable(generate_token)
        True

    """

    def __init__(
        self,
        repository: UniqueRepository,
        factory: Callable[[], str],
        *,
        max_attempts: int = 5,
    ) -> None:
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValidationMoonError("max_attempts harus >= 1")
        self._repository = repository
        self._factory = factory
        self._max_attempts = max_attempts

    def generate(self) -> str:
        """Buat dan simpan satu nilai unik.

        Returns:
            Nilai unik yang berhasil disimpan.

        Raises:
            ExternalServiceError: Semua percobaan menghabiskan bentrok.

        Examples:
            >>> generator = UniqueValueGenerator(repo, generate_token)
            >>> generator.generate()
            '...'

        """
        for _ in range(self._max_attempts):
            candidate = self._factory()
            if not isinstance(candidate, str) or not candidate:
                raise ValidationMoonError("factory harus menghasilkan string tidak kosong")
            if self._repository.exists(candidate):
                continue
            try:
                self._repository.insert(candidate)
            except DuplicateValueError:
                continue
            return candidate
        raise ExternalServiceError(
            f"Gagal menghasilkan nilai unik setelah {self._max_attempts} percobaan"
        )
