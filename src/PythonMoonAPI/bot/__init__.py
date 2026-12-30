"""Modul bot: webhook aman, dedupe, dispatcher, FSM Redis, Discord persistent view."""

from __future__ import annotations

from PythonMoonAPI.bot.config import BotMode, DiscordConfig, DiscordIntents, TelegramBotConfig
from PythonMoonAPI.bot.dedupe import IdempotentHandler, IdempotentResult, UpdateDeduplicator
from PythonMoonAPI.bot.discord import (
    CustomIdCodec,
    DiscordInteraction,
    PersistentViewRegistry,
    decode_custom_id,
    encode_custom_id,
)
from PythonMoonAPI.bot.dispatch import (
    AdminAuthorizer,
    BotDispatcher,
    CallbackQueryContext,
    CommandContext,
    CommandSpec,
    ParsedCommand,
    parse_command,
    validate_command_args,
)
from PythonMoonAPI.bot.errors import (
    BotError,
    CommandArgumentError,
    CommandAuthorizationError,
    ConfigError,
    MediaGroupError,
    WebhookVerificationError,
)
from PythonMoonAPI.bot.escaping import ParseMode, escape_telegram, escape_user_input
from PythonMoonAPI.bot.fsm import FSMConversation, RedisStateStore, StateStore
from PythonMoonAPI.bot.media_group import MediaGroup, MediaGroupCollector
from PythonMoonAPI.bot.runner import BotRunner
from PythonMoonAPI.bot.shutdown import install_signal_handlers
from PythonMoonAPI.bot.transport import ClosableTransport, PollingTransport, TelegramTransport
from PythonMoonAPI.bot.webhook import (
    HmacWebhookVerifier,
    TelegramWebhookVerifier,
    WebhookEndpoint,
    WebhookResponse,
    WebhookVerifier,
)

__all__ = [
    "AdminAuthorizer",
    "BotDispatcher",
    "BotError",
    "BotMode",
    "BotRunner",
    "CallbackQueryContext",
    "ClosableTransport",
    "CommandArgumentError",
    "CommandAuthorizationError",
    "CommandContext",
    "CommandSpec",
    "ConfigError",
    "CustomIdCodec",
    "DiscordConfig",
    "DiscordIntents",
    "DiscordInteraction",
    "FSMConversation",
    "HmacWebhookVerifier",
    "IdempotentHandler",
    "IdempotentResult",
    "MediaGroup",
    "MediaGroupCollector",
    "MediaGroupError",
    "ParseMode",
    "ParsedCommand",
    "PersistentViewRegistry",
    "PollingTransport",
    "RedisStateStore",
    "StateStore",
    "TelegramBotConfig",
    "TelegramTransport",
    "TelegramWebhookVerifier",
    "UpdateDeduplicator",
    "WebhookEndpoint",
    "WebhookResponse",
    "WebhookVerificationError",
    "WebhookVerifier",
    "decode_custom_id",
    "encode_custom_id",
    "escape_telegram",
    "escape_user_input",
    "install_signal_handlers",
    "parse_command",
    "validate_command_args",
]
