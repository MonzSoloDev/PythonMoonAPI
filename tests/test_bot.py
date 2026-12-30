from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import signal
from collections.abc import Mapping, Sequence
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict

from PythonMoonAPI.bot.config import (
    BotMode,
    DiscordConfig,
    DiscordIntents,
    TelegramBotConfig,
)
from PythonMoonAPI.bot.dedupe import IdempotentHandler, UpdateDeduplicator
from PythonMoonAPI.bot.discord import (
    CustomIdCodec,
    DiscordInteraction,
    PersistentViewRegistry,
    decode_custom_id,
    encode_custom_id,
)
from PythonMoonAPI.bot.dispatch import (
    BotDispatcher,
    CommandSpec,
    ParsedCommand,
    parse_command,
    validate_command_args,
)
from PythonMoonAPI.bot.errors import (
    CommandArgumentError,
    ConfigError,
    WebhookVerificationError,
)
from PythonMoonAPI.bot.escaping import ParseMode, escape_telegram, escape_user_input
from PythonMoonAPI.bot.fsm import FSMConversation, RedisStateStore
from PythonMoonAPI.bot.media_group import MediaGroup, MediaGroupCollector
from PythonMoonAPI.bot.runner import BotRunner
from PythonMoonAPI.bot.shutdown import install_signal_handlers
from PythonMoonAPI.bot.webhook import (
    HmacWebhookVerifier,
    TelegramWebhookVerifier,
    WebhookEndpoint,
)


# --------------------------------------------------------------------- test doubles
class FakeStateStore:
    def __init__(self) -> None:
        self.data: dict[str, tuple[str, float | None]] = {}
        self.ttls: dict[str, float | None] = {}

    async def get(self, key: str) -> str | None:
        item = self.data.get(key)
        return item[0] if item else None

    async def set(self, key: str, value: str, *, ttl_seconds: float | None = None) -> None:
        self.data[key] = (value, ttl_seconds)
        self.ttls[key] = ttl_seconds

    async def delete(self, key: str) -> None:
        self.data.pop(key, None)

    async def set_if_absent(
        self, key: str, value: str, *, ttl_seconds: float | None = None
    ) -> bool:
        if key in self.data:
            return False
        await self.set(key, value, ttl_seconds=ttl_seconds)
        return True


class FakeRedis:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}
        self.expires: dict[str, float | None] = {}
        self.deleted: list[tuple[str, ...]] = []

    async def get(self, name: str) -> bytes | str | None:
        value = self.data.get(name)
        return value.encode() if isinstance(value, str) else value

    async def set(
        self, name: str, value: str, *, ex: float | None = None, nx: bool = False
    ) -> bool | None:
        if nx and name in self.data:
            return None
        self.data[name] = value
        self.expires[name] = ex
        return True

    async def delete(self, *names: str) -> int:
        self.deleted.append(names)
        count = 0
        for name in names:
            if self.data.pop(name, None) is not None:
                count += 1
        return count


class FakeTransport:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.answered: list[dict[str, Any]] = []
        self.events: list[str] = []
        self.closed = False
        self.updates: list[list[Mapping[str, Any]]] = []
        self.get_updates_calls: list[dict[str, Any]] = []
        self.block_after_first = False
        self.sleep_time = 0.0
        self.hang = False

    async def send_message(
        self,
        chat_id: int,
        text: str,
        *,
        parse_mode: str | None = None,
        reply_markup: Mapping[str, Any] | None = None,
    ) -> None:
        self.events.append("send_message")
        self.sent.append(
            {
                "chat_id": chat_id,
                "text": text,
                "parse_mode": parse_mode,
                "reply_markup": reply_markup,
            }
        )

    async def answer_callback_query(
        self, callback_query_id: str, *, text: str | None = None
    ) -> None:
        self.events.append("answer_callback_query")
        self.answered.append({"id": callback_query_id, "text": text})

    async def get_updates(
        self, *, offset: int | None, timeout: float, limit: int
    ) -> Sequence[Mapping[str, Any]]:
        self.get_updates_calls.append({"offset": offset, "timeout": timeout, "limit": limit})
        if self.updates:
            batch = self.updates.pop(0)
            if self.block_after_first and not self.updates:
                await asyncio.sleep(self.sleep_time)
            return batch
        if self.hang:
            await asyncio.sleep(60)
        await asyncio.sleep(self.sleep_time)
        return []

    async def close(self) -> None:
        self.closed = True


def _message_update(
    update_id: int,
    text: str,
    *,
    user_id: int = 10,
    chat_id: int = 100,
    username: str = "alice",
) -> dict[str, Any]:
    return {
        "update_id": update_id,
        "message": {
            "message_id": update_id,
            "date": 0,
            "chat": {"id": chat_id, "type": "private"},
            "from": {"id": user_id, "is_bot": False, "first_name": "A", "username": username},
            "text": text,
        },
    }


def _dispatcher(
    transport: FakeTransport,
    *,
    admins: frozenset[int] = frozenset(),
    error_sink: list[BaseException] | None = None,
) -> tuple[BotDispatcher, UpdateDeduplicator]:
    store = FakeStateStore()
    dedupe = UpdateDeduplicator(store, ttl_seconds=60.0)
    errors: list[BaseException] = error_sink if error_sink is not None else []
    dispatcher = BotDispatcher(
        transport,
        deduplicator=dedupe,
        admin_ids=admins,
        on_error=errors.append,
    )
    return dispatcher, dedupe


# ----------------------------------------------------------------------- BOT-01
def test_telegram_webhook_verifier_fails_closed() -> None:
    with pytest.raises(ConfigError):
        TelegramWebhookVerifier("")
    verifier = TelegramWebhookVerifier("secret-token")
    body = b'{"update_id": 1}'
    verifier.verify({"X-Telegram-Bot-Api-Secret-Token": "secret-token"}, body)
    verifier.verify({"x-telegram-bot-api-secret-token": "secret-token"}, body)
    with pytest.raises(WebhookVerificationError):
        verifier.verify({}, body)
    with pytest.raises(WebhookVerificationError):
        verifier.verify({"X-Telegram-Bot-Api-Secret-Token": "wrong"}, body)


def test_hmac_webhook_verifier_with_timestamp() -> None:
    secret = b"super-secret"
    verifier = HmacWebhookVerifier(
        secret,
        signature_header="X-Signature",
        timestamp_header="X-Timestamp",
        max_skew_seconds=300,
        prefix="sha256=",
    )
    body = b'{"event": "push"}'
    timestamp = "1700000000"
    signature = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    headers = {"X-Signature": f"sha256={signature}", "X-Timestamp": timestamp}
    verifier.verify(headers, body, now=1_700_000_100.0)
    with pytest.raises(WebhookVerificationError):
        verifier.verify(
            {"X-Signature": f"sha256={signature}", "X-Timestamp": timestamp},
            body,
            now=1_700_001_000.0,
        )
    with pytest.raises(WebhookVerificationError):
        verifier.verify({"X-Signature": f"sha256={signature}"}, body)
    with pytest.raises(WebhookVerificationError):
        verifier.verify({"X-Signature": "sha256=deadbeef", "X-Timestamp": timestamp}, body)
    with pytest.raises(ConfigError):
        HmacWebhookVerifier(b"")


@pytest.mark.asyncio
async def test_webhook_endpoint_verifies_before_dispatch() -> None:
    transport = FakeTransport()
    dispatcher, _ = _dispatcher(transport)
    handler_called = False

    async def echo(ctx: Any, args: BaseModel) -> str:
        nonlocal handler_called
        handler_called = True
        return "ok"

    class _Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        text: str

    dispatcher.register(CommandSpec(name="echo", args_model=_Args, handler=echo))
    verifier = TelegramWebhookVerifier("hook-secret")
    endpoint = WebhookEndpoint(verifier, dispatcher, max_body_bytes=1024)
    body = b'{"update_id": 5, "message": {"chat": {"id": 1}, "from": {"id": 2}, "text": "/echo text=hi"}}'

    response = await endpoint.handle({}, body)
    assert response.status_code == 401
    assert handler_called is False

    response = await endpoint.handle(
        {"X-Telegram-Bot-Api-Secret-Token": "hook-secret"}, b"x" * 2000
    )
    assert response.status_code == 413

    response = await endpoint.handle(
        {"X-Telegram-Bot-Api-Secret-Token": "hook-secret"}, b"not-json"
    )
    assert response.status_code == 400

    response = await endpoint.handle({"X-Telegram-Bot-Api-Secret-Token": "hook-secret"}, body)
    assert response.status_code == 202
    await dispatcher.drain()
    assert handler_called is True

    # Duplicate delivery is accepted (2xx) but not processed twice.
    response = await endpoint.handle({"X-Telegram-Bot-Api-Secret-Token": "hook-secret"}, body)
    assert response.status_code == 202
    await dispatcher.drain()
    assert len(transport.sent) == 1


# ----------------------------------------------------------------------- BOT-02
@pytest.mark.asyncio
async def test_update_deduplicator_claims_once_with_ttl() -> None:
    store = FakeStateStore()
    dedupe = UpdateDeduplicator(store, ttl_seconds=30.0)
    assert await dedupe.claim(1001) is True
    assert await dedupe.claim(1001) is False
    assert store.ttls["dedupe:1001"] == 30.0
    assert await dedupe.claim(1002) is True


@pytest.mark.asyncio
async def test_idempotent_handler_executes_once_and_releases_on_failure() -> None:
    store = FakeStateStore()
    dedupe = UpdateDeduplicator(store, ttl_seconds=30.0)
    handler = IdempotentHandler(dedupe)
    calls = 0

    async def work() -> str:
        nonlocal calls
        calls += 1
        return "done"

    first = await handler.handle(7, work)
    second = await handler.handle(7, work)
    assert first.executed is True
    assert first.value == "done"
    assert second.executed is False
    assert second.value is None
    assert calls == 1

    attempts = 0

    async def flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("fail")
        return "recovered"

    with pytest.raises(RuntimeError):
        await handler.handle(8, flaky)
    recovered = await handler.handle(8, flaky)
    assert recovered.executed is True
    assert recovered.value == "recovered"
    assert attempts == 2


@pytest.mark.asyncio
async def test_idempotent_handler_blocks_concurrent_duplicates() -> None:
    store = FakeStateStore()
    handler = IdempotentHandler(UpdateDeduplicator(store))
    calls = 0
    release = asyncio.Event()

    async def slow() -> str:
        nonlocal calls
        calls += 1
        await release.wait()
        return "ok"

    first = asyncio.create_task(handler.handle(9, slow))
    second = asyncio.create_task(handler.handle(9, slow))
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(first, second)
    assert calls == 1
    assert sum(1 for result in results if result.executed) == 1


# ----------------------------------------------------------------------- BOT-03
@pytest.mark.asyncio
async def test_callback_query_is_answered_immediately_before_handler() -> None:
    transport = FakeTransport()
    dispatcher, _ = _dispatcher(transport)
    handler_done = asyncio.Event()

    async def on_callback(callback: Any) -> str | None:
        assert transport.events == ["answer_callback_query"]
        await asyncio.sleep(0.05)
        handler_done.set()
        return "diproses"

    dispatcher.set_callback_handler(on_callback)
    update = {
        "update_id": 20,
        "callback_query": {
            "id": "cb-1",
            "from": {"id": 10},
            "data": "approve:1",
            "message": {"chat": {"id": 100}, "message_id": 5},
        },
    }
    assert await dispatcher.schedule(update) is True
    await asyncio.wait_for(handler_done.wait(), timeout=1.0)
    await dispatcher.drain()
    assert transport.answered == [{"id": "cb-1", "text": None}]
    assert transport.sent[0]["text"] == "diproses"
    assert transport.events[0] == "answer_callback_query"


@pytest.mark.asyncio
async def test_callback_answered_even_when_handler_fails() -> None:
    transport = FakeTransport()
    errors: list[BaseException] = []
    dispatcher, _ = _dispatcher(transport, error_sink=errors)

    async def failing(callback: Any) -> str | None:
        raise RuntimeError("handler boom")

    dispatcher.set_callback_handler(failing)
    update = {
        "update_id": 21,
        "callback_query": {
            "id": "cb-2",
            "from": {"id": 10},
            "data": "x",
            "message": {"chat": {"id": 100}, "message_id": 5},
        },
    }
    await dispatcher.schedule(update)
    await dispatcher.drain()
    assert len(transport.answered) == 1
    assert len(errors) == 1


# ----------------------------------------------------------------------- BOT-04
@pytest.mark.asyncio
async def test_bot_runner_graceful_shutdown_drains_inflight() -> None:
    transport = FakeTransport()
    transport.sleep_time = 0.01
    dispatcher, _ = _dispatcher(transport)
    started = asyncio.Event()
    finished = asyncio.Event()

    async def slow(ctx: Any, args: BaseModel) -> str:
        started.set()
        await asyncio.sleep(0.1)
        finished.set()
        return "done"

    class _Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        text: str

    dispatcher.register(CommandSpec(name="slow", args_model=_Args, handler=slow))
    config = TelegramBotConfig(
        mode=BotMode.POLLING,
        environment="development",
        polling_timeout=0.05,
        polling_limit=10,
    )
    transport.updates = [[_message_update(1, "/slow text=hi")]]
    runner = BotRunner(
        config,
        transport,
        dispatcher,
        shutdown_timeout=2.0,
        install_signal_handlers=False,
    )
    task = asyncio.create_task(runner.run())
    await asyncio.wait_for(started.wait(), timeout=1.0)
    await runner.request_shutdown()
    await asyncio.wait_for(task, timeout=1.0)
    assert finished.is_set()
    assert transport.closed is True
    assert runner.stopped is True
    assert transport.get_updates_calls[0]["timeout"] == 0.05
    assert transport.get_updates_calls[0]["limit"] == 10


@pytest.mark.asyncio
async def test_bot_runner_cancels_polling_and_drains_late_handler() -> None:
    transport = FakeTransport()
    transport.hang = True
    dispatcher, _ = _dispatcher(transport)
    config = TelegramBotConfig(
        mode=BotMode.POLLING,
        environment="development",
        polling_timeout=1.0,
    )
    runner = BotRunner(
        config,
        transport,
        dispatcher,
        shutdown_timeout=0.2,
        install_signal_handlers=False,
    )
    task = asyncio.create_task(runner.run())
    await asyncio.sleep(0.02)
    await asyncio.wait_for(runner.request_shutdown(), timeout=1.0)
    await asyncio.wait_for(task, timeout=1.0)
    assert transport.closed is True


@pytest.mark.asyncio
async def test_signal_handler_requests_shutdown() -> None:
    if not hasattr(signal, "SIGTERM"):
        pytest.skip("SIGTERM not available")
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    installed = install_signal_handlers(loop, stop_event)
    try:
        assert installed is True
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(stop_event.wait(), timeout=1.0)
    finally:
        loop.remove_signal_handler(signal.SIGTERM)


# ----------------------------------------------------------------------- BOT-05
@pytest.mark.asyncio
async def test_admin_command_requires_authorized_admin() -> None:
    transport = FakeTransport()
    dispatcher, _ = _dispatcher(transport, admins=frozenset({42}))
    calls: list[int] = []

    async def ban(ctx: Any, args: BaseModel) -> str:
        calls.append(ctx.user_id)
        return "banned"

    class _BanArgs(BaseModel):
        model_config = ConfigDict(extra="forbid")
        user_id: int

    dispatcher.register(CommandSpec(name="ban", args_model=_BanArgs, handler=ban, admin_only=True))

    await dispatcher.schedule(_message_update(1, "/ban user_id=7", user_id=10))
    await dispatcher.drain()
    assert calls == []
    assert transport.sent[-1]["text"] == "Perintah tidak diizinkan."

    missing_from = {"update_id": 2, "message": {"chat": {"id": 100}, "text": "/ban user_id=7"}}
    await dispatcher.schedule(missing_from)
    await dispatcher.drain()
    assert calls == []

    await dispatcher.schedule(_message_update(3, "/ban user_id=7", user_id=42))
    await dispatcher.drain()
    assert calls == [42]
    assert transport.sent[-1]["text"] == "banned"


def test_validate_command_args_and_parse_command() -> None:
    class _SearchArgs(BaseModel):
        model_config = ConfigDict(extra="forbid")
        query: str
        limit: int = 5

    parsed = parse_command("/search@MoonBot query=hello limit=3")
    assert parsed == ParsedCommand(name="search", args="query=hello limit=3")
    assert parse_command("hello") is None
    assert parse_command("/start") == ParsedCommand(name="start", args="")
    assert parse_command("/") is None

    args = validate_command_args(_SearchArgs, "query=hello limit=3")
    assert args.model_dump() == {"query": "hello", "limit": 3}
    assert validate_command_args(_SearchArgs, '{"query": "json"}').model_dump() == {
        "query": "json",
        "limit": 5,
    }
    with pytest.raises(CommandArgumentError):
        validate_command_args(_SearchArgs, "limit=3")
    with pytest.raises(CommandArgumentError):
        validate_command_args(_SearchArgs, "query=hi limit=abc")
    with pytest.raises(CommandArgumentError):
        validate_command_args(_SearchArgs, "query=hi extra=1")
    with pytest.raises(CommandArgumentError):
        validate_command_args(_SearchArgs, "not-a-pair")


@pytest.mark.asyncio
async def test_dispatcher_invalid_arguments_do_not_call_handler() -> None:
    transport = FakeTransport()
    dispatcher, _ = _dispatcher(transport)
    called = False

    class _Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        count: int

    async def handler(ctx: Any, args: BaseModel) -> str:
        nonlocal called
        called = True
        return "ok"

    dispatcher.register(CommandSpec(name="count", args_model=_Args, handler=handler))
    await dispatcher.schedule(_message_update(1, "/count count=abc"))
    await dispatcher.drain()
    assert called is False
    assert "Argumen tidak valid." in transport.sent[-1]["text"]

    await dispatcher.schedule(_message_update(2, "/count count=2"))
    await dispatcher.drain()
    assert called is True


# ----------------------------------------------------------------------- BOT-06
@pytest.mark.asyncio
async def test_media_group_collector_combines_items_and_flushes() -> None:
    groups: list[MediaGroup] = []
    done = asyncio.Event()

    async def on_group(group: MediaGroup) -> None:
        groups.append(group)
        done.set()

    collector = MediaGroupCollector(on_group, window_seconds=0.05, max_items=10)
    msg1 = {"message_id": 1, "media_group_id": "g1", "chat": {"id": 5}, "photo": [{}]}
    msg2 = {"message_id": 2, "media_group_id": "g1", "chat": {"id": 5}, "photo": [{}]}
    plain = {"message_id": 3, "chat": {"id": 5}, "text": "hi"}
    assert collector.add_message(msg1) is True
    assert collector.add_message(msg2) is True
    assert collector.add_message(plain) is False
    await asyncio.wait_for(done.wait(), timeout=1.0)
    await collector.aclose()
    assert len(groups) == 1
    assert groups[0].group_id == "g1"
    assert groups[0].chat_id == 5
    assert [item["message_id"] for item in groups[0].items] == [1, 2]


@pytest.mark.asyncio
async def test_media_group_flushes_at_max_items_and_on_close() -> None:
    groups: list[MediaGroup] = []
    event = asyncio.Event()

    async def on_group(group: MediaGroup) -> None:
        groups.append(group)
        event.set()

    collector = MediaGroupCollector(on_group, window_seconds=10.0, max_items=2)
    collector.add_message({"message_id": 1, "media_group_id": "big", "chat": {"id": 5}})
    collector.add_message({"message_id": 2, "media_group_id": "big", "chat": {"id": 5}})
    await asyncio.sleep(0)
    assert len(groups) == 1
    assert len(groups[0].items) == 2

    event.clear()
    collector.add_message({"message_id": 3, "media_group_id": "pending", "chat": {"id": 6}})
    await collector.aclose()
    assert len(groups) == 2
    assert groups[1].group_id == "pending"
    assert groups[1].chat_id == 6


# ----------------------------------------------------------------------- BOT-08
def test_telegram_config_requires_webhook_in_production() -> None:
    with pytest.raises(ConfigError):
        TelegramBotConfig(
            mode=BotMode.POLLING,
            environment="production",
            polling_timeout=5.0,
        )
    with pytest.raises(ConfigError):
        TelegramBotConfig(mode=BotMode.POLLING, environment="development", polling_timeout=0)
    with pytest.raises(ConfigError):
        TelegramBotConfig(mode=BotMode.POLLING, environment="development", polling_timeout=999)
    polling = TelegramBotConfig(
        mode=BotMode.POLLING,
        environment="development",
        polling_timeout=7.5,
        polling_limit=25,
    )
    assert polling.polling_timeout == 7.5

    with pytest.raises(ConfigError):
        TelegramBotConfig(mode=BotMode.WEBHOOK)
    with pytest.raises(ConfigError):
        TelegramBotConfig(
            mode=BotMode.WEBHOOK,
            webhook_secret="short",
            webhook_url="https://bot.example.com/hook",
        )
    with pytest.raises(ConfigError):
        TelegramBotConfig(
            mode=BotMode.WEBHOOK,
            webhook_secret="a-very-long-secret-token",
            webhook_url="http://insecure.example.com/hook",
        )
    webhook = TelegramBotConfig(
        mode=BotMode.WEBHOOK,
        webhook_secret="a-very-long-secret-token",
        webhook_url="https://bot.example.com/hook",
    )
    assert webhook.mode is BotMode.WEBHOOK


def test_telegram_config_from_env() -> None:
    polling = TelegramBotConfig.from_env(
        {
            "TELEGRAM_MODE": "polling",
            "ENVIRONMENT": "development",
            "POLLING_TIMEOUT": "12",
            "POLLING_LIMIT": "50",
        }
    )
    assert polling.polling_timeout == 12.0
    assert polling.polling_limit == 50
    with pytest.raises(ConfigError):
        TelegramBotConfig.from_env({})
    with pytest.raises(ConfigError):
        TelegramBotConfig.from_env(
            {
                "TELEGRAM_MODE": "webhook",
                "WEBHOOK_SECRET": "a-very-long-secret-token",
            }
        )
    production = TelegramBotConfig.from_env(
        {
            "ENVIRONMENT": "production",
            "TELEGRAM_MODE": "webhook",
            "WEBHOOK_SECRET": "a-very-long-secret-token",
            "WEBHOOK_URL": "https://bot.example.com/hook",
        }
    )
    assert production.mode is BotMode.WEBHOOK


# ----------------------------------------------------------------------- BOT-09
@pytest.mark.asyncio
async def test_redis_state_store_adapter_uses_prefix_and_ttl() -> None:
    client = FakeRedis()
    store = RedisStateStore(client, prefix="moon:bot:")
    await store.set("k", "v", ttl_seconds=15.0)
    assert client.data == {"moon:bot:k": "v"}
    assert client.expires["moon:bot:k"] == 15.0
    assert await store.get("k") == "v"
    assert await store.set_if_absent("k", "other", ttl_seconds=5.0) is False
    assert await store.set_if_absent("new", "x", ttl_seconds=5.0) is True
    await store.delete("k")
    assert await store.get("k") is None
    assert client.deleted == [("moon:bot:k",)]


@pytest.mark.asyncio
async def test_fsm_conversation_persists_state_and_data() -> None:
    store = FakeStateStore()
    fsm = FSMConversation(store, namespace="checkout", ttl_seconds=120.0)
    scope = {"chat_id": 10, "user_id": 20}
    assert await fsm.get_state(scope) is None
    await fsm.set_state(scope, "awaiting_address")
    assert await fsm.get_state(scope) == "awaiting_address"
    assert store.ttls["fsm:checkout:10:20"] == 120.0
    await fsm.update_data(scope, {"city": "Jakarta"})
    await fsm.update_data(scope, {"zip": "10110"})
    assert await fsm.get_data(scope) == {"city": "Jakarta", "zip": "10110"}
    assert await fsm.get_state(scope) == "awaiting_address"
    await fsm.clear(scope)
    assert await fsm.get_state(scope) is None
    assert await fsm.get_data(scope) == {}

    redis_store = RedisStateStore(FakeRedis(), prefix="p:")
    redis_fsm = FSMConversation(redis_store, namespace="flow")
    await redis_fsm.set_state({"chat_id": 1, "user_id": 2}, "started")
    assert await redis_fsm.get_state({"chat_id": 1, "user_id": 2}) == "started"


# ---------------------------------------------------------------------- BOT-10
@pytest.mark.asyncio
async def test_dispatcher_handlers_do_not_block_other_updates() -> None:
    transport = FakeTransport()
    dispatcher, _ = _dispatcher(transport)
    first_started = asyncio.Event()
    release = asyncio.Event()
    starts: list[int] = []

    class _Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        text: str

    async def slow(ctx: Any, args: BaseModel) -> str:
        assert isinstance(args, _Args)
        starts.append(1)
        if args.text == "slow":
            first_started.set()
            await release.wait()
        return args.text

    dispatcher.register(CommandSpec(name="do", args_model=_Args, handler=slow))
    start = asyncio.get_running_loop().time()
    assert await dispatcher.schedule(_message_update(1, "/do text=slow")) is True
    await asyncio.wait_for(first_started.wait(), timeout=1.0)
    assert await dispatcher.schedule(_message_update(2, "/do text=fast")) is True
    assert await dispatcher.schedule(_message_update(2, "/do text=fast")) is False
    elapsed = asyncio.get_running_loop().time() - start
    assert elapsed < 0.5
    await asyncio.sleep(0.02)
    assert any(message["text"] == "fast" for message in transport.sent)
    release.set()
    assert await dispatcher.drain(timeout=1.0) is True
    assert len(starts) == 2
    assert any(message["text"] == "slow" for message in transport.sent)


@pytest.mark.asyncio
async def test_dispatcher_errors_are_reported_and_do_not_stop_processing() -> None:
    transport = FakeTransport()
    errors: list[BaseException] = []
    dispatcher, _ = _dispatcher(transport, error_sink=errors)

    class _Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        mode: str

    async def handler(ctx: Any, args: BaseModel) -> str:
        assert isinstance(args, _Args)
        if args.mode == "fail":
            raise RuntimeError("boom")
        return "ok"

    dispatcher.register(CommandSpec(name="op", args_model=_Args, handler=handler))
    await dispatcher.schedule(_message_update(1, "/op mode=fail"))
    await dispatcher.schedule(_message_update(2, "/op mode=ok"))
    await dispatcher.drain()
    assert len(errors) == 1
    assert isinstance(errors[0], RuntimeError)
    assert transport.sent[-1]["text"] == "ok"


@pytest.mark.asyncio
async def test_dispatcher_drain_timeout_cancels_pending_tasks() -> None:
    transport = FakeTransport()
    dispatcher, _ = _dispatcher(transport)
    started = asyncio.Event()

    class _Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        text: str

    async def never(ctx: Any, args: BaseModel) -> str:
        started.set()
        await asyncio.sleep(10)
        return "never"

    dispatcher.register(CommandSpec(name="wait", args_model=_Args, handler=never))
    await dispatcher.schedule(_message_update(1, "/wait text=x"))
    await asyncio.wait_for(started.wait(), timeout=1.0)
    assert await dispatcher.drain(timeout=0.05) is False
    assert await dispatcher.drain(timeout=1.0) is True


# ---------------------------------------------------------------------- BOT-11
def test_discord_config_requires_message_content_intent() -> None:
    with pytest.raises(ConfigError):
        DiscordConfig(
            token="", intents=DiscordIntents.GUILD_MESSAGES | DiscordIntents.MESSAGE_CONTENT
        )
    with pytest.raises(ConfigError):
        DiscordConfig(token="tok", intents=DiscordIntents.GUILD_MESSAGES)
    valid = DiscordConfig(
        token="tok",
        intents=DiscordIntents.GUILD_MESSAGES | DiscordIntents.MESSAGE_CONTENT,
    )
    assert DiscordIntents.MESSAGE_CONTENT in valid.intents
    without_content = DiscordConfig(
        token="tok",
        intents=DiscordIntents.GUILD_MESSAGES,
        require_message_content=False,
    )
    assert DiscordIntents.MESSAGE_CONTENT not in without_content.intents
    with pytest.raises(ConfigError):
        DiscordConfig(
            token="tok",
            intents=DiscordIntents.MESSAGE_CONTENT,
        )
    with pytest.raises(ConfigError):
        DiscordConfig.from_env({"DISCORD_BOT_TOKEN": "tok"})
    enabled = DiscordConfig.from_env(
        {
            "DISCORD_BOT_TOKEN": "tok",
            "DISCORD_MESSAGE_CONTENT_INTENT": "true",
        }
    )
    assert DiscordIntents.MESSAGE_CONTENT in enabled.intents
    assert DiscordIntents.GUILD_MESSAGES in enabled.intents
    disabled = DiscordConfig.from_env(
        {"DISCORD_BOT_TOKEN": "tok"},
        require_message_content=False,
    )
    assert DiscordIntents.MESSAGE_CONTENT not in disabled.intents


# ---------------------------------------------------------------------- BOT-12
def test_custom_id_encoding_and_validation() -> None:
    custom_id = encode_custom_id("ticket", "close", "42")
    assert custom_id == "ticket:close:42"
    assert decode_custom_id(custom_id) == ("ticket", "close", "42")
    assert decode_custom_id("ticket:close") == ("ticket", "close", "")
    with pytest.raises(ConfigError):
        encode_custom_id("bad:ns", "action")
    with pytest.raises(ConfigError):
        encode_custom_id("ns", "action", "bad payload")
    with pytest.raises(ConfigError):
        encode_custom_id("ns", "a" * 101)
    assert decode_custom_id("not-valid") is None
    assert decode_custom_id("a:b:c:d") is None
    assert decode_custom_id("bad ns:action") is None


@pytest.mark.asyncio
async def test_persistent_view_registry_survives_restart() -> None:
    duplicate_error = None
    registry = PersistentViewRegistry()
    received: list[DiscordInteraction] = []

    async def handler(interaction: DiscordInteraction) -> None:
        received.append(interaction)

    registry.register("ticket", "close", handler)
    try:
        registry.register("ticket", "close", handler)
    except ConfigError as exc:
        duplicate_error = exc
    assert duplicate_error is not None

    custom_id = encode_custom_id("ticket", "close", "42")
    restarted = PersistentViewRegistry()
    restarted.register("ticket", "close", handler)
    interaction = DiscordInteraction(
        interaction_id="i1",
        custom_id=custom_id,
        user_id="u1",
        data={},
    )
    assert await restarted.dispatch(interaction) is True
    assert len(received) == 1
    assert received[0].namespace == "ticket"
    assert received[0].action == "close"
    assert received[0].payload == "42"

    unknown = DiscordInteraction(
        interaction_id="i2",
        custom_id=encode_custom_id("ticket", "open", "42"),
        user_id="u1",
        data={},
    )
    assert await restarted.dispatch(unknown) is False
    malformed = DiscordInteraction(
        interaction_id="i3",
        custom_id="broken",
        user_id="u1",
        data={},
    )
    assert await restarted.dispatch(malformed) is False

    codec = CustomIdCodec(namespace="menu", version=2)
    encoded = codec.encode("select", "home")
    assert codec.decode(encoded) == ("select", "home")
    assert codec.matches(encoded) is True
    assert codec.matches("other:select:home") is False


# ---------------------------------------------------------------------- BOT-13
def test_escape_html_input() -> None:
    escaped = escape_telegram('<b>& "x"</b>', ParseMode.HTML)
    assert escaped == '&lt;b&gt;&amp; "x"&lt;/b&gt;'
    assert escape_user_input("<script>", "HTML") == "&lt;script&gt;"
    html_escaped = escape_telegram("<i>x</i>", "html")
    assert html_escaped == "&lt;i&gt;x&lt;/i&gt;"


def test_escape_markdown_v2_input() -> None:
    raw = "_*[]()~`>#+-=|{}.!\\"
    escaped = escape_telegram(raw, ParseMode.MARKDOWN_V2)
    assert escaped == r"\_\*\[\]\(\)\~\`\>\#\+\-\=\|\{\}\.\!\\"
    assert escape_user_input("a.b!", "MarkdownV2") == r"a\.b\!"
    with pytest.raises(Exception):
        escape_user_input("x", "invalid")


@pytest.mark.asyncio
async def test_dispatcher_passes_parse_mode_and_escaped_user_input() -> None:
    transport = FakeTransport()
    dispatcher, _ = _dispatcher(transport)

    async def echo(ctx: Any, args: BaseModel) -> str:
        return escape_telegram(ctx.raw_args, ParseMode.HTML)

    dispatcher.register(CommandSpec(name="say", handler=echo, parse_mode=ParseMode.HTML))
    await dispatcher.schedule(_message_update(1, "/say <b>hi</b>"))
    await dispatcher.drain()
    assert transport.sent[-1]["text"] == "&lt;b&gt;hi&lt;/b&gt;"
    assert transport.sent[-1]["parse_mode"] == "HTML"
