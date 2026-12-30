"""Dispatcher bot: command, otorisasi admin, callback, non-blocking (BOT-03/05/07/10)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import shlex
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ValidationError

from PythonMoonAPI.bot.errors import (
    CommandArgumentError,
    CommandAuthorizationError,
    ConfigError,
    ValidationMoonError,
)
from PythonMoonAPI.bot.escaping import ParseMode
from PythonMoonAPI.bot.transport import TelegramTransport

__all__ = [
    "AdminAuthorizer",
    "BotDispatcher",
    "CallbackQueryContext",
    "CommandContext",
    "CommandSpec",
    "ParsedCommand",
    "parse_command",
    "validate_command_args",
]

_COMMAND_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_ERROR_CALLBACK = Callable[[BaseException], None]
_CommandHandler = Callable[["CommandContext", BaseModel], Awaitable[str | None]]
_CallbackHandler = Callable[["CallbackQueryContext"], Awaitable[str | None]]


class _EmptyArgs(BaseModel):
    """Model argumen kosong untuk command tanpa skema."""


@dataclass(frozen=True, slots=True)
class ParsedCommand:
    """Hasil parsing teks command Telegram."""

    name: str
    args: str


def parse_command(text: str) -> ParsedCommand | None:
    """Parse ``/command@bot argumen`` menjadi nama dan argumen.

    Args:
        text: Teks pesan.

    Returns:
        ParsedCommand atau ``None`` bila bukan command valid.

    Examples:
        >>> parse_command("/echo@MoonBot halo dunia")
        ParsedCommand(name='echo', args='halo dunia')

    """
    stripped = text.strip()
    if not stripped.startswith("/") or stripped == "/":
        return None
    body = stripped[1:]
    parts = body.split(maxsplit=1)
    if not parts:
        return None
    raw_name = parts[0].split("@", 1)[0].lower()
    if not _COMMAND_RE.fullmatch(raw_name):
        return None
    args = parts[1].strip() if len(parts) > 1 else ""
    return ParsedCommand(name=raw_name, args=args)


def validate_command_args(model: type[BaseModel], args_text: str) -> BaseModel:
    """Validasi argumen command menggunakan model Pydantic.

    Mendukung JSON object (bila diawali ``{``) atau pasangan ``key=value``
    dipisahkan whitespace/quoted shell.

    Args:
        model: Kelas Pydantic argumen command.
        args_text: Teks argumen setelah nama command.

    Returns:
        Instance model yang tervalidasi.

    Raises:
        CommandArgumentError: Bila format atau nilai argumen tidak valid.

    Examples:
        >>> from pydantic import BaseModel
        >>> class Args(BaseModel):
        ...     n: int
        >>> validate_command_args(Args, "n=3").model_dump()
        {'n': 3}

    """
    stripped = args_text.strip()
    try:
        if not stripped:
            return model.model_validate({})
        if stripped.startswith("{"):
            try:
                loaded: object = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise CommandArgumentError("JSON argumen tidak valid.") from exc
            if not isinstance(loaded, dict):
                raise CommandArgumentError("Argumen JSON harus berupa objek.")
            return model.model_validate(loaded)
        try:
            tokens = shlex.split(stripped)
        except ValueError as exc:
            raise CommandArgumentError("Kutip argumen tidak valid.") from exc
        values: dict[str, str] = {}
        for token in tokens:
            key, separator, value = token.partition("=")
            if not separator or not key:
                raise CommandArgumentError("Format argumen harus key=value.")
            if key in values:
                raise CommandArgumentError(f"Argumen {key!r} duplikat.")
            values[key] = value
        return model.model_validate(values)
    except ValidationError as exc:
        raise CommandArgumentError("Argumen command tidak valid.") from exc


class AdminAuthorizer:
    """Otorisasi command admin berdasarkan allowlist ID pengguna.

    Args:
        admin_ids: Himpunan ID pengguna admin. Kosong berarti semua ditolak.

    """

    def __init__(self, admin_ids: Collection[int]) -> None:
        self._admins = frozenset(admin_ids)

    def is_admin(self, user_id: int | None) -> bool:
        """Apakah ``user_id`` terdaftar sebagai admin."""
        return user_id is not None and user_id in self._admins

    def require_admin(self, user_id: int | None) -> None:
        """Lempar :class:`CommandAuthorizationError` bila bukan admin."""
        if not self.is_admin(user_id):
            raise CommandAuthorizationError("Command ini hanya untuk admin.")


@dataclass(frozen=True, slots=True)
class CommandContext:
    """Konteks yang diberikan ke handler command."""

    update: Mapping[str, Any]
    message: Mapping[str, Any]
    chat_id: int
    user_id: int | None
    text: str
    command: str
    raw_args: str
    args: BaseModel | None


@dataclass(frozen=True, slots=True)
class CallbackQueryContext:
    """Konteks yang diberikan ke handler callback query."""

    callback_query_id: str
    data: str
    chat_id: int | None
    user_id: int | None
    message: Mapping[str, Any] | None


@dataclass(frozen=True, slots=True)
class CommandSpec:
    """Registrasi command bot."""

    name: str
    handler: _CommandHandler
    args_model: type[BaseModel] | None = None
    admin_only: bool = False
    parse_mode: ParseMode | None = None

    def __post_init__(self) -> None:
        if not _COMMAND_RE.fullmatch(self.name):
            raise ConfigError(f"Nama command {self.name!r} tidak valid.")


def _mapping(value: object) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.lstrip("-").isdigit():
        return int(value)
    return None


class BotDispatcher:
    """Dispatcher update bot yang memproses handler di task latar belakang.

    Args:
        transport: Transport pengiriman pesan/callback.
        deduplicator: Deduplikasi update ID (wajib).
        admin_ids: Allowlist admin untuk command ``admin_only``.
        on_error: Callback untuk error handler yang tidak boleh hilang.
        default_on_callback: Handler callback opsional.

    Examples:
        >>> dispatcher = BotDispatcher(
        ...     transport, deduplicator=UpdateDeduplicator(store)
        ... )
        >>> asyncio.run(dispatcher.schedule(update))

    """

    def __init__(
        self,
        transport: TelegramTransport,
        *,
        deduplicator: Any,
        admin_ids: Collection[int] = (),
        on_error: _ERROR_CALLBACK | None = None,
        default_on_callback: _CallbackHandler | None = None,
    ) -> None:
        if deduplicator is None:
            raise ConfigError("deduplicator wajib disediakan agar update idempotent.")
        self._transport = transport
        self._dedupe = deduplicator
        self._authorizer = AdminAuthorizer(admin_ids)
        self._on_error = on_error
        self._callback_handler = default_on_callback
        self._commands: dict[str, CommandSpec] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    def register(self, spec: CommandSpec) -> None:
        """Daftarkan command; nama duplikat ditolak."""
        name = spec.name.lower()
        if name in self._commands:
            raise ConfigError(f"Command {name!r} sudah terdaftar.")
        if name != spec.name:
            spec = CommandSpec(
                name=name,
                handler=spec.handler,
                args_model=spec.args_model,
                admin_only=spec.admin_only,
                parse_mode=spec.parse_mode,
            )
        self._commands[name] = spec

    def set_callback_handler(self, handler: _CallbackHandler) -> None:
        """Daftarkan handler untuk callback query."""
        self._callback_handler = handler

    async def schedule(self, update: Mapping[str, Any]) -> bool:
        """Klaim update dan jadwalkan pemrosesan tanpa memblokir update lain.

        Args:
            update: Payload update Telegram.

        Returns:
            ``True`` bila update baru dijadwalkan, ``False`` bila duplikat.

        Raises:
            ValidationMoonError: Bila ``update_id`` tidak ada/tidak valid.

        """
        update_id = update.get("update_id")
        if isinstance(update_id, bool) or not isinstance(update_id, int):
            raise ValidationMoonError("update_id wajib berupa integer.")
        claimed = await self._dedupe.claim(update_id)
        if not claimed:
            return False
        task = asyncio.get_running_loop().create_task(self._process(update))
        self._tasks.add(task)
        task.add_done_callback(self._task_done)
        return True

    def _task_done(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            return
        exception = task.exception()
        if exception is not None and self._on_error is not None:
            self._on_error(exception)

    async def _process(self, update: Mapping[str, Any]) -> None:
        callback = _mapping(update.get("callback_query"))
        if callback is not None:
            await self._process_callback(callback)
            return
        message = _mapping(update.get("message"))
        if message is not None:
            await self._process_message(message)

    async def _process_callback(self, callback: Mapping[str, Any]) -> None:
        callback_id = str(callback.get("id", ""))
        if not callback_id:
            raise ValidationMoonError("callback_query.id tidak ada.")
        message = _mapping(callback.get("message"))
        chat = _mapping(message.get("chat")) if message is not None else None
        chat_id = _int_or_none(chat.get("id")) if chat is not None else None
        sender = _mapping(callback.get("from"))
        user_id = _int_or_none(sender.get("id")) if sender is not None else None
        # BOT-03: jawab segera sebelum handler apa pun dijalankan.
        await self._transport.answer_callback_query(callback_id)
        handler = self._callback_handler
        if handler is None:
            return
        context = CallbackQueryContext(
            callback_query_id=callback_id,
            data=str(callback.get("data", "")),
            chat_id=chat_id,
            user_id=user_id,
            message=message,
        )
        reply = await handler(context)
        if reply is not None and chat_id is not None:
            await self._transport.send_message(chat_id, reply)

    async def _process_message(self, message: Mapping[str, Any]) -> None:
        text = message.get("text")
        if not isinstance(text, str):
            return
        parsed = parse_command(text)
        if parsed is None:
            return
        spec = self._commands.get(parsed.name)
        if spec is None:
            return
        chat = _mapping(message.get("chat"))
        if chat is None:
            raise ValidationMoonError("message.chat tidak ada.")
        chat_id = _int_or_none(chat.get("id"))
        if chat_id is None:
            raise ValidationMoonError("message.chat.id tidak valid.")
        sender = _mapping(message.get("from"))
        user_id = _int_or_none(sender.get("id")) if sender is not None else None
        if spec.admin_only:
            try:
                self._authorizer.require_admin(user_id)
            except CommandAuthorizationError:
                await self._transport.send_message(chat_id, "Perintah tidak diizinkan.")
                return
        validated: BaseModel | None = None
        if spec.args_model is not None:
            try:
                validated = validate_command_args(spec.args_model, parsed.args)
            except CommandArgumentError:
                await self._transport.send_message(chat_id, "Argumen tidak valid.")
                return
        context = CommandContext(
            update={},
            message=message,
            chat_id=chat_id,
            user_id=user_id,
            text=text,
            command=parsed.name,
            raw_args=parsed.args,
            args=validated,
        )
        reply = await spec.handler(context, validated if validated is not None else _EmptyArgs())
        if reply is not None:
            await self._transport.send_message(
                chat_id,
                reply,
                parse_mode=spec.parse_mode.value if spec.parse_mode is not None else None,
            )

    async def drain(self, timeout: float | None = None) -> bool:
        """Tunggu semua task handler selesai.

        Args:
            timeout: Batas waktu total dalam detik; ``None`` menunggu tanpa batas.

        Returns:
            ``True`` bila semua task selesai, ``False`` bila timeout dan task
            yang tersisa dibatalkan.

        """
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout
        while True:
            pending = {task for task in self._tasks if not task.done()}
            if not pending:
                return True
            if deadline is None:
                await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                continue
            remaining = deadline - loop.time()
            if remaining <= 0:
                for task in pending:
                    task.cancel()
                with contextlib.suppress(Exception):
                    await asyncio.gather(*pending, return_exceptions=True)
                return False
            await asyncio.wait(pending, timeout=remaining, return_when=asyncio.FIRST_COMPLETED)
