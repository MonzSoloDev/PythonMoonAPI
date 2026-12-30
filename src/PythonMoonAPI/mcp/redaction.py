"""Redaksi data sensitif untuk output tool, argumen audit, dan log MCP."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from PythonMoonAPI.logs.redaction import REDACTED, redact_sensitive

__all__ = ["REDACTED", "redact_output", "redact_text"]

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")
_SECRET_TOKEN_RE = re.compile(r"\b(?:sk|ghp|gho|ghu|ghs|ghr|xox[baprs])[-_][A-Za-z0-9_-]{8,}\b")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:access_token|refresh_token|id_token|token|api_key|apikey|password|secret)=)"
    r"([^&#\s]+)"
)
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/@\s:]+):([^/@\s]+)@")
_KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api_key|apikey|authorization)\s*[=:]\s*([^\s,;&]+)"
)
_SENSITIVE_KEYS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "session",
)


def is_sensitive_key(key: str) -> bool:
    """Periksa apakah nama kunci menandakan data sensitif.

    Args:
        key: Nama kunci.

    Returns:
        ``True`` bila kunci mengandung fragmen sensitif.

    Examples:
        >>> is_sensitive_key("access_token")
        True

    """
    lowered = key.lower().replace("-", "_")
    return any(fragment in lowered for fragment in _SENSITIVE_KEYS)


def redact_text(value: str) -> str:
    """Redaksi pola token rahasia di dalam string.

    Args:
        value: Teks mentah.

    Returns:
        Teks yang token JWT, API key, userinfo URL, dan query rahasianya sudah
        diredaksi.

    Examples:
        >>> redact_text("Bearer abc")
        'Bearer [REDACTED]'

    """
    redacted = redact_sensitive(value)
    if not isinstance(redacted, str):
        return REDACTED
    text = _JWT_RE.sub(REDACTED, redacted)
    text = _SECRET_TOKEN_RE.sub(REDACTED, text)
    text = _QUERY_SECRET_RE.sub(lambda match: f"{match.group(1)}{REDACTED}", text)
    return _URL_USERINFO_RE.sub(lambda match: f"{match.group(1)}{REDACTED}@", text)


def redact_output(value: Any) -> Any:
    """Redaksi nilai output tool secara rekursif tanpa memutasi input.

    Args:
        value: Nilai output apa pun (``BaseModel``, mapping, list, string, scalar).

    Returns:
        Struktur JSON-compatible yang sudah diredaksi.

    Examples:
        >>> redact_output({"api_key": "abc", "ok": 1})
        {'api_key': '[REDACTED]', 'ok': 1}

    """
    normalized = _to_jsonable(value)
    return _redact_value(normalized, key=None)


def _to_jsonable(value: Any) -> Any:
    if hasattr(value, "model_dump") and callable(value.model_dump):
        return _to_jsonable(value.model_dump(mode="json"))
    if isinstance(value, Mapping):
        return {str(key): _to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_to_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _redact_value(value: Any, *, key: str | None) -> Any:
    if key is not None and is_sensitive_key(key):
        return REDACTED
    if isinstance(value, Mapping):
        return {str(k): _redact_value(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, key=None) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def bounded_json(value: Any, *, max_bytes: int) -> str:
    """Serialisasi JSON yang dibatasi ukurannya.

    Args:
        value: Nilai yang sudah aman untuk JSON.
        max_bytes: Ukuran maksimum dalam byte UTF-8.

    Returns:
        String JSON.

    Raises:
        ValueError: Bila hasil serialisasi melebihi ``max_bytes``.

    Examples:
        >>> bounded_json({"a": 1}, max_bytes=100)
        '{"a": 1}'

    """
    serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(serialized.encode("utf-8")) > max_bytes:
        raise ValueError("serialized payload exceeds max_bytes")
    return serialized
