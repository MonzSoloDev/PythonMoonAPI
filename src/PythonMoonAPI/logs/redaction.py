"""Redaksi data sensitif dan sanitasi teks log."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

__all__ = ["REDACTED", "redact_mapping", "redact_sensitive", "sanitize_text"]

REDACTED = "[REDACTED]"

_SENSITIVE_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "session",
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_DEFAULT_MAX_TEXT = 4000


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return any(fragment in lowered for fragment in _SENSITIVE_FRAGMENTS)


def sanitize_text(value: str, *, max_length: int = _DEFAULT_MAX_TEXT) -> str:
    r"""Escape newline/kontrol dan batasi panjang teks agar tidak terjadi log injection.

    Args:
        value: Teks mentah.
        max_length: Panjang maksimum setelah sanitasi.

    Returns:
        Teks satu baris yang aman. Truncation ditandai ``...[truncated]``.

    Examples:
        >>> sanitize_text("halo\\nworld")
        'halo\\\\nworld'

    """
    text = (
        value.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    )
    text = _CONTROL_RE.sub(lambda match: f"\\x{ord(match.group(0)):02x}", text)
    if len(text) > max_length:
        text = text[:max_length] + "...[truncated]"
    return text


def redact_sensitive(value: Any, *, key: str | None = None) -> Any:
    """Redaksi nilai sensitif secara rekursif.

    Args:
        value: Nilai apa pun (dict, list, string, angka).
        key: Nama kunci pemilik nilai bila ada.

    Returns:
        Nilai yang sudah diredaksi bila kunci sensitif atau string mengandung token.

    """
    if key is not None and _is_sensitive_key(key):
        return REDACTED
    if isinstance(value, Mapping):
        return {str(k): redact_sensitive(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, str):
        replaced = _BEARER_RE.sub(lambda match: f"{match.group(1)} {REDACTED}", value)
        return replaced
    if isinstance(value, bytes):
        return REDACTED if _is_sensitive_key(key or "") else value
    return value


def redact_mapping(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Redaksi seluruh mapping tanpa mengubah input."""
    result = redact_sensitive(mapping)
    if isinstance(result, dict):
        return result
    return {}
