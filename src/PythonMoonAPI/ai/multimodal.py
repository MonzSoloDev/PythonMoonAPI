"""Validasi MIME dan ukuran input multimodal (AI-10)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from PythonMoonAPI.ai.errors import MediaValidationError

__all__ = [
    "DEFAULT_ALLOWED_MIMES",
    "DEFAULT_MAX_BYTES",
    "MediaValidationError",
    "ValidatedMedia",
    "detect_mime",
    "validate_media",
    "validate_media_batch",
]

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_ALLOWED_MIMES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "application/pdf",
    }
)


@dataclass(frozen=True, slots=True)
class ValidatedMedia:
    """Media yang sudah lolos validasi MIME dan ukuran."""

    data: bytes
    mime_type: str
    size: int


def detect_mime(data: bytes) -> str | None:
    """Deteksi MIME dari magic bytes.

    Args:
        data: Byte awal file.

    Returns:
        MIME yang dikenali atau ``None`` bila tidak dikenal.

    Examples:
        >>> detect_mime(b"GIF89a....")
        'image/gif'

    """
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    return None


def validate_media(
    data: bytes,
    declared_mime: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    allowed_mimes: frozenset[str] = DEFAULT_ALLOWED_MIMES,
) -> ValidatedMedia:
    """Validasi ukuran, allowlist MIME, dan kesesuaian magic bytes.

    Declared MIME yang tidak cocok dengan hasil deteksi ditolak (fail-closed).

    Args:
        data: Isi file.
        declared_mime: MIME yang diklaim klien.
        max_bytes: Ukuran maksimum satu file.
        allowed_mimes: Allowlist MIME.

    Returns:
        ValidatedMedia.

    Raises:
        MediaValidationError: Bila ukuran, tipe, atau isi tidak valid.

    Examples:
        >>> media = validate_media(b"GIF89a....", "image/gif", max_bytes=100)
        >>> media.mime_type
        'image/gif'

    """
    if max_bytes <= 0:
        raise ValueError("max_bytes harus positif.")
    if not data:
        raise MediaValidationError("Media kosong.")
    if len(data) > max_bytes:
        raise MediaValidationError(f"Ukuran media {len(data)} melebihi batas {max_bytes} byte.")
    normalized = declared_mime.split(";", 1)[0].strip().lower()
    if not normalized:
        raise MediaValidationError("MIME wajib diisi.")
    if normalized not in allowed_mimes:
        raise MediaValidationError(f"MIME {normalized!r} tidak diizinkan.")
    detected = detect_mime(data)
    if detected is None:
        raise MediaValidationError("Isi media tidak dikenali.")
    if detected != normalized:
        raise MediaValidationError(f"MIME {normalized!r} tidak cocok dengan isi {detected!r}.")
    return ValidatedMedia(data=data, mime_type=normalized, size=len(data))


def validate_media_batch(
    items: Sequence[tuple[bytes, str]],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_total_bytes: int = DEFAULT_MAX_BYTES * 4,
    allowed_mimes: frozenset[str] = DEFAULT_ALLOWED_MIMES,
) -> tuple[ValidatedMedia, ...]:
    """Validasi sekumpulan media beserta batas total ukuran.

    Args:
        items: Pasangan ``(data, declared_mime)``.
        max_bytes: Batas per item.
        max_total_bytes: Batas total seluruh item.
        allowed_mimes: Allowlist MIME.

    Returns:
        Tuple ValidatedMedia.

    Raises:
        MediaValidationError: Bila salah satu item atau total ukuran tidak valid.

    """
    if max_total_bytes <= 0:
        raise ValueError("max_total_bytes harus positif.")
    validated: list[ValidatedMedia] = []
    total = 0
    for data, declared in items:
        media = validate_media(
            data,
            declared,
            max_bytes=max_bytes,
            allowed_mimes=allowed_mimes,
        )
        total += media.size
        if total > max_total_bytes:
            raise MediaValidationError(
                f"Total ukuran media {total} melebihi batas {max_total_bytes} byte."
            )
        validated.append(media)
    return tuple(validated)
