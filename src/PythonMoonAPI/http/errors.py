"""Error HTTP dan pemetaan status response ke exception PythonMoonAPI."""

from __future__ import annotations

from PythonMoonAPI.core.errors import (
    AuthError,
    ExternalServiceError,
    NotFoundError,
    RateLimitError,
    TimeoutMoonError,
    ValidationMoonError,
)

__all__ = [
    "HttpError",
    "InvalidUrlError",
    "PaginationError",
    "PaginationLimitError",
    "ResponseTooLargeError",
    "TooManyRedirectsError",
    "UnsafeUrlError",
    "raise_for_status",
]


class HttpError(ExternalServiceError):
    """Kegagalan operasi HTTP eksternal."""


class UnsafeUrlError(ValidationMoonError):
    """URL atau tujuan redirect melanggar kebijakan keamanan."""


class InvalidUrlError(UnsafeUrlError):
    """URL tidak valid secara sintaksis."""


class TooManyRedirectsError(HttpError):
    """Jumlah redirect melebihi batas yang diizinkan."""


class ResponseTooLargeError(HttpError):
    """Ukuran response melebihi batas yang diizinkan."""


class PaginationError(HttpError):
    """Pagination tidak valid atau berulang."""


class PaginationLimitError(PaginationError):
    """Batas halaman pagination tercapai sebelum data selesai."""


def raise_for_status(response: object) -> None:
    """Petakan status HTTP gagal ke exception yang sesuai.

    Args:
        response: Response httpx2 yang memiliki ``status_code`` dan ``url``.

    Raises:
        NotFoundError: Status 404.
        AuthError: Status 401 atau 403.
        RateLimitError: Status 429.
        TimeoutMoonError: Status 408.
        ValidationMoonError: Status 4xx lainnya.
        ExternalServiceError: Status 5xx.

    Examples:
        >>> import httpx2
        >>> raise_for_status(httpx2.Response(204)) is None
        True

    """
    status_code = getattr(response, "status_code", 0)
    if not isinstance(status_code, int) or status_code < 400:
        return None
    try:
        url_value = getattr(response, "url", None)
        url = str(url_value) if url_value is not None else ""
    except RuntimeError:
        url = ""
    message = f"HTTP {status_code} untuk {url}"
    if status_code == 404:
        raise NotFoundError(message)
    if status_code in (401, 403):
        raise AuthError(message)
    if status_code == 429:
        raise RateLimitError(message)
    if status_code == 408:
        raise TimeoutMoonError(message)
    if status_code >= 500:
        raise ExternalServiceError(message)
    raise ValidationMoonError(message)
