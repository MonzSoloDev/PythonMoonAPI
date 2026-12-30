"""Batas input, waktu, output, dan konkurensi untuk pemanggilan tool MCP."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from PythonMoonAPI.core.errors import ConfigError
from PythonMoonAPI.mcp.errors import TokenPassthroughError, ToolInputError

__all__ = ["FORBIDDEN_CREDENTIAL_KEYS", "MCPLimits", "enforce_input_limits", "max_payload_depth"]

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "authorization",
        "proxy_authorization",
        "access_token",
        "refresh_token",
        "id_token",
        "bearer",
        "cookie",
        "set_cookie",
    }
)


def _validate_positive(name: str, value: float) -> None:
    if value <= 0:
        raise ConfigError(f"{name} harus > 0.")


@dataclass(frozen=True)
class MCPLimits:
    """Batas keamanan sumber daya per pemanggilan tool.

    Attributes:
        timeout_seconds: Batas waktu eksekusi satu tool.
        max_input_bytes: Ukuran maksimum argumen JSON dalam byte UTF-8.
        max_input_depth: Kedalaman maksimum struktur argumen.
        max_output_bytes: Ukuran maksimum output JSON dalam byte UTF-8.
        max_concurrent_calls: Jumlah maksimum pemanggilan tool bersamaan.
        max_description_length: Panjang maksimum deskripsi tool.

    """

    timeout_seconds: float = 10.0
    max_input_bytes: int = 64 * 1024
    max_input_depth: int = 16
    max_output_bytes: int = 256 * 1024
    max_concurrent_calls: int = 32
    max_description_length: int = 512

    def __post_init__(self) -> None:
        """Validasi seluruh batas harus positif.

        Raises:
            ConfigError: Bila ada batas yang tidak positif.

        Examples:
            >>> MCPLimits(timeout_seconds=1).timeout_seconds
            1

        """
        _validate_positive("timeout_seconds", self.timeout_seconds)
        _validate_positive("max_input_bytes", self.max_input_bytes)
        _validate_positive("max_input_depth", self.max_input_depth)
        _validate_positive("max_output_bytes", self.max_output_bytes)
        _validate_positive("max_concurrent_calls", self.max_concurrent_calls)
        _validate_positive("max_description_length", self.max_description_length)


def max_payload_depth(value: Any, *, _current: int = 0) -> int:
    """Hitung kedalaman maksimum struktur JSON-like.

    Args:
        value: Nilai yang akan diperiksa.

    Returns:
        Kedalaman maksimum (``0`` untuk scalar).

    Examples:
        >>> max_payload_depth({"a": [1]})
        2

    """
    if isinstance(value, dict):
        if not value:
            return _current
        return max(max_payload_depth(item, _current=_current + 1) for item in value.values())
    if isinstance(value, (list, tuple)):
        if not value:
            return _current
        return max(max_payload_depth(item, _current=_current + 1) for item in value)
    return _current


def reject_credential_arguments(arguments: Any, *, path: str = "") -> None:
    """Tolak argumen yang mencoba meneruskan kredensial/token mentah.

    Args:
        arguments: Argumen mentah yang akan diperiksa.
        path: Prefix path untuk pesan error.

    Raises:
        TokenPassthroughError: Bila ditemukan kunci kredensial.

    Examples:
        >>> reject_credential_arguments({"ok": 1})

    """
    if isinstance(arguments, dict):
        for key, value in arguments.items():
            key_text = str(key)
            normalized = key_text.lower().replace("-", "_")
            if normalized in FORBIDDEN_CREDENTIAL_KEYS:
                location = f"{path}.{key_text}" if path else key_text
                raise TokenPassthroughError(f"Argumen kredensial tidak diizinkan: {location}.")
            reject_credential_arguments(value, path=f"{path}.{key_text}" if path else key_text)
    elif isinstance(arguments, list):
        for index, item in enumerate(arguments):
            reject_credential_arguments(item, path=f"{path}[{index}]")


def enforce_input_limits(arguments: Any, limits: MCPLimits) -> None:
    """Validasi batas ukuran dan kedalaman argumen tool.

    Args:
        arguments: Argumen mentah yang akan divalidasi.
        limits: Batas yang berlaku.

    Raises:
        ToolInputError: Bila argumen bukan objek, terlalu besar, terlalu dalam,
            atau mengandung kredensial mentah.

    Examples:
        >>> enforce_input_limits({"a": 1}, MCPLimits())

    """
    if not isinstance(arguments, dict):
        raise ToolInputError("Argumen tool harus berupa objek.")
    try:
        depth = max_payload_depth(arguments)
    except RecursionError as exc:
        raise ToolInputError("Argumen tool terlalu dalam.") from exc
    if depth > limits.max_input_depth:
        raise ToolInputError("Kedalaman argumen tool melebihi batas.")
    try:
        encoded = json.dumps(arguments, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ToolInputError("Argumen tool tidak dapat diserialisasi sebagai JSON.") from exc
    if len(encoded.encode("utf-8")) > limits.max_input_bytes:
        raise ToolInputError("Ukuran argumen tool melebihi batas.")
    reject_credential_arguments(arguments)
