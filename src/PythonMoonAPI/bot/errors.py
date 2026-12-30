"""Exception modul bot dan re-export error inti yang relevan."""

from __future__ import annotations

from PythonMoonAPI.core.errors import (
    AuthError,
    ConfigError,
    MoonAPIError,
    ValidationMoonError,
)

__all__ = [
    "BotError",
    "CommandArgumentError",
    "CommandAuthorizationError",
    "ConfigError",
    "MediaGroupError",
    "WebhookVerificationError",
]


class BotError(MoonAPIError):
    """Basis error domain bot."""

    code = "bot_error"


class WebhookVerificationError(AuthError):
    """Secret atau signature webhook tidak valid/hilang."""

    code = "webhook_verification"


class CommandArgumentError(ValidationMoonError):
    """Argumen command bot tidak valid."""

    code = "command_argument"


class CommandAuthorizationError(AuthError):
    """Pengguna tidak berwenang menjalankan command admin."""

    code = "command_authorization"


class MediaGroupError(BotError):
    """Media group tidak dapat diproses."""

    code = "media_group"
