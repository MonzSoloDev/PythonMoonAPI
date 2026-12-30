"""Konfigurasi bot: polling timeout/webhook dan Discord intent (BOT-08, BOT-11)."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntFlag, StrEnum
from urllib.parse import urlsplit

from PythonMoonAPI.bot.errors import ConfigError

__all__ = [
    "BotMode",
    "DiscordConfig",
    "DiscordIntents",
    "TelegramBotConfig",
]

_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{16,256}$")


class BotMode(StrEnum):
    """Mode penerimaan update Telegram."""

    POLLING = "polling"
    WEBHOOK = "webhook"


@dataclass(frozen=True, slots=True)
class TelegramBotConfig:
    """Konfigurasi bot Telegram dengan default aman.

    Produksi wajib memakai webhook dengan secret dan URL HTTPS; polling hanya
    diizinkan untuk ``environment`` selain ``production``. Polling timeout harus
    eksplisit dan dibatasi 0..300 detik.

    Args:
        mode: Mode polling atau webhook.
        environment: Nama environment (``production`` mewajibkan webhook).
        polling_timeout: Timeout long-polling dalam detik.
        polling_limit: Jumlah update per poll (1..100).
        webhook_secret: Secret token webhook (16..256 karakter aman URL).
        webhook_url: URL HTTPS endpoint webhook.

    """

    mode: BotMode = BotMode.WEBHOOK
    environment: str = "production"
    polling_timeout: float = 30.0
    polling_limit: int = 100
    webhook_secret: str | None = None
    webhook_url: str | None = None

    def __post_init__(self) -> None:
        environment = self.environment.strip().lower()
        if not environment:
            raise ConfigError("environment wajib diisi.")
        if environment == "production" and self.mode is not BotMode.WEBHOOK:
            raise ConfigError("Mode polling tidak diizinkan di production; gunakan webhook.")
        if self.mode is BotMode.POLLING:
            if not 0 < self.polling_timeout <= 300:
                raise ConfigError("polling_timeout harus di antara 0 dan 300 detik.")
            if not 1 <= self.polling_limit <= 100:
                raise ConfigError("polling_limit harus di antara 1 dan 100.")
        else:
            if self.webhook_secret is None or not _SECRET_RE.fullmatch(self.webhook_secret):
                raise ConfigError(
                    "webhook_secret wajib 16..256 karakter [A-Za-z0-9_-] untuk webhook."
                )
            if self.webhook_url is None:
                raise ConfigError("webhook_url wajib diisi untuk mode webhook.")
            parsed = urlsplit(self.webhook_url)
            if parsed.scheme != "https" or not parsed.netloc:
                raise ConfigError("webhook_url harus URL HTTPS yang valid.")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> TelegramBotConfig:
        """Muat konfigurasi dari environment; gagal-closed bila tidak lengkap."""
        values = os.environ if env is None else env
        environment = values.get("ENVIRONMENT", "production")
        mode_raw = values.get("TELEGRAM_MODE", "webhook").strip().lower()
        try:
            mode = BotMode(mode_raw)
        except ValueError as exc:
            raise ConfigError(f"TELEGRAM_MODE tidak dikenal: {mode_raw!r}.") from exc
        try:
            polling_timeout = float(values.get("POLLING_TIMEOUT", "30"))
            polling_limit = int(values.get("POLLING_LIMIT", "100"))
        except ValueError as exc:
            raise ConfigError("POLLING_TIMEOUT/POLLING_LIMIT harus numerik.") from exc
        return cls(
            mode=mode,
            environment=environment,
            polling_timeout=polling_timeout,
            polling_limit=polling_limit,
            webhook_secret=values.get("WEBHOOK_SECRET"),
            webhook_url=values.get("WEBHOOK_URL"),
        )


class DiscordIntents(IntFlag):
    """Gateway intents Discord yang relevan.

    ``MESSAGE_CONTENT`` adalah privileged intent: harus diaktifkan manual di
    Discord Developer Portal (Bot > Privileged Gateway Intents) sebelum dipakai.
    """

    GUILDS = 1 << 0
    GUILD_MESSAGES = 1 << 9
    DIRECT_MESSAGES = 1 << 12
    MESSAGE_CONTENT = 1 << 15


@dataclass(frozen=True, slots=True)
class DiscordConfig:
    """Konfigurasi Discord yang memvalidasi Message Content Intent.

    Args:
        token: Token bot (wajib, jangan pernah di-log).
        intents: Bitmask intent yang diminta.
        require_message_content: Bila ``True``, ``MESSAGE_CONTENT`` wajib ada
            beserta minimal satu intent pesan (guild/direct) agar bot benar-benar
            menerima isi pesan.

    """

    token: str
    intents: DiscordIntents
    require_message_content: bool = True

    def __post_init__(self) -> None:
        if not self.token.strip():
            raise ConfigError("Token bot Discord wajib diisi.")
        if self.require_message_content:
            if not self.intents & DiscordIntents.MESSAGE_CONTENT:
                raise ConfigError(
                    "Message Content Intent wajib diaktifkan di Developer Portal dan "
                    "disertakan pada DiscordIntents.MESSAGE_CONTENT."
                )
            message_intents = DiscordIntents.GUILD_MESSAGES | DiscordIntents.DIRECT_MESSAGES
            if not self.intents & message_intents:
                raise ConfigError(
                    "Intent pesan (GUILD_MESSAGES atau DIRECT_MESSAGES) wajib ada "
                    "untuk menerima Message Content."
                )

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        require_message_content: bool = True,
    ) -> DiscordConfig:
        """Muat konfigurasi Discord; intent konten pesan harus opt-in eksplisit."""
        values = os.environ if env is None else env
        token = values.get("DISCORD_BOT_TOKEN", "").strip()
        enabled = values.get("DISCORD_MESSAGE_CONTENT_INTENT", "").strip().lower() == "true"
        intents = DiscordIntents.GUILD_MESSAGES
        if enabled:
            intents |= DiscordIntents.MESSAGE_CONTENT
        return cls(
            token=token,
            intents=intents,
            require_message_content=require_message_content,
        )
