"""Helper datetime yang selalu timezone-aware (APP-12)."""

from __future__ import annotations

from datetime import UTC, datetime

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = [
    "is_aware",
    "parse_iso_datetime_utc",
    "require_aware",
    "to_utc",
    "utc_now",
]


def utc_now() -> datetime:
    """Kembalikan waktu UTC saat ini yang timezone-aware."""
    return datetime.now(UTC)


def is_aware(dt: datetime) -> bool:
    """Periksa apakah datetime memiliki tzinfo dan utcoffset yang valid."""
    return dt.tzinfo is not None and dt.utcoffset() is not None


def require_aware(dt: datetime) -> datetime:
    """Pastikan datetime timezone-aware; tolak naive datetime."""
    if not is_aware(dt):
        raise ValidationMoonError("Datetime harus timezone-aware, bukan naive.")
    return dt


def to_utc(dt: datetime) -> datetime:
    """Konversi datetime timezone-aware ke UTC."""
    require_aware(dt)
    return dt.astimezone(UTC)


def parse_iso_datetime_utc(value: str) -> datetime:
    """Parse string ISO-8601 menjadi datetime UTC yang timezone-aware."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValidationMoonError(f"Format datetime ISO tidak valid: {value!r}") from exc
    return to_utc(parsed)
