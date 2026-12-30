"""Hierarki exception PythonMoonAPI dan pemetaan ke exit code.

Semua exception publik mewarisi :class:`MoonAPIError`. Exception asli selalu
dipertahankan melalui ``raise ... from exc``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import ClassVar

__all__ = [
    "AuthError",
    "ConfigError",
    "ErrorMoonAPI",
    "ExternalServiceError",
    "MoonAPIError",
    "NotFoundError",
    "RateLimitError",
    "SchemaError",
    "TimeoutMoonError",
    "ValidationMoonError",
    "exit_code_for",
]


class MoonAPIError(Exception):
    """Basis semua error PythonMoonAPI.

    Attributes:
        exit_code: Kode keluar proses yang aman dipakai CLI.
        code: Kode error singkat yang stabil untuk mesin.

    """

    exit_code: ClassVar[int] = 1
    code: str = "moonapi_error"

    def __init__(self, message: str = "", *, code: str | None = None) -> None:
        """Buat error dengan pesan opsional yang ramah pengguna."""
        self.message = message or self.code
        if code is not None:
            self.code = code
        super().__init__(self.message)

    def __str__(self) -> str:
        """Kembalikan representasi pesan yang stabil."""
        return self.message


# Alias kompatibilitas dengan kode lama (`ErrorMoonAPI`).
ErrorMoonAPI = MoonAPIError


class ConfigError(MoonAPIError):
    """Konfigurasi tidak valid atau tidak lengkap."""

    exit_code = 78
    code = "config_error"


class ValidationMoonError(MoonAPIError):
    """Input pengguna atau data tidak valid."""

    exit_code = 2
    code = "validation_error"


class SchemaError(ValidationMoonError):
    """Skema/tipe argumen tidak sesuai kontrak."""

    code = "schema_error"


class AuthError(MoonAPIError):
    """Autentikasi atau otorisasi gagal."""

    exit_code = 77
    code = "auth_error"


class NotFoundError(MoonAPIError):
    """Resource yang diminta tidak ditemukan."""

    exit_code = 66
    code = "not_found"


class TimeoutMoonError(MoonAPIError):
    """Operasi melewati batas waktu."""

    exit_code = 75
    code = "timeout"


class ExternalServiceError(MoonAPIError):
    """Dependensi eksternal gagal atau tidak tersedia."""

    exit_code = 69
    code = "external_service_error"


class RateLimitError(ExternalServiceError):
    """Batas laju terlampaui."""

    exit_code = 75
    code = "rate_limit"


def exit_code_for(exc: BaseException) -> int:
    """Petakan exception ke exit code CLI.

    Args:
        exc: Exception yang akan dipetakan.

    Returns:
        Kode keluar 0..125. ``KeyboardInterrupt`` dipetakan ke 130 dan exception
        tak dikenal ke 1.

    Examples:
        >>> exit_code_for(ConfigError("bad"))
        78

    """
    if isinstance(exc, MoonAPIError):
        return exc.exit_code
    if isinstance(exc, KeyboardInterrupt):
        return 130
    if isinstance(exc, (TimeoutError,)):
        return 75
    if isinstance(exc, PermissionError):
        return 77
    if isinstance(exc, FileNotFoundError):
        return 66
    if isinstance(exc, (ValueError, TypeError)):
        return 2
    if isinstance(exc, OSError):
        return 74
    return 1


def error_payload(exc: BaseException) -> Mapping[str, str]:
    """Payload error aman untuk API (tanpa stack trace internal)."""
    if isinstance(exc, MoonAPIError):
        return {"code": exc.code, "message": exc.message}
    return {"code": "internal_error", "message": "Terjadi kesalahan internal."}
