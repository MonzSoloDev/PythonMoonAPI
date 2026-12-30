"""Exception khusus modul MCP yang mewarisi exception inti PythonMoonAPI."""

from __future__ import annotations

from PythonMoonAPI.core.errors import (
    AuthError,
    ConfigError,
    ExternalServiceError,
    NotFoundError,
    ValidationMoonError,
)

__all__ = [
    "AudienceError",
    "HandleNotFoundError",
    "MCPCompatibilityError",
    "OriginNotAllowedError",
    "TokenPassthroughError",
    "ToolExecutionError",
    "ToolInputError",
    "ToolNotAllowedError",
    "ToolOutputError",
]


class MCPCompatibilityError(ConfigError):
    """Versi atau API SDK MCP tidak kompatibel dengan yang diuji."""

    code = "mcp_incompatible"


class ToolNotAllowedError(AuthError):
    """Nama tool tidak berada dalam allowlist."""

    code = "tool_not_allowed"


class OriginNotAllowedError(AuthError):
    """Header Origin/Host tidak diizinkan oleh kebijakan transport HTTP."""

    code = "origin_not_allowed"


class AudienceError(AuthError):
    """Token bearer tidak valid, kedaluwarsa, atau audience-nya salah."""

    code = "invalid_audience"


class TokenPassthroughError(AuthError):
    """Argumen tool mencoba meneruskan kredensial/token mentah."""

    code = "token_passthrough"


class ToolInputError(ValidationMoonError):
    """Argumen tool melanggar batas ukuran, kedalaman, atau skema."""

    code = "tool_input_invalid"


class ToolOutputError(ValidationMoonError):
    """Output tool melebihi batas memori/ukuran yang diizinkan."""

    code = "output_too_large"


class ToolExecutionError(ExternalServiceError):
    """Eksekusi tool gagal karena error internal yang tidak boleh bocor ke klien."""

    code = "internal_error"


class HandleNotFoundError(NotFoundError):
    """Handle eksplisit tidak ditemukan di store."""

    code = "handle_not_found"
