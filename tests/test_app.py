from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import time
import tomllib
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from babel.messages.catalog import Catalog
from babel.messages.mofile import write_mo
from sqlalchemy.ext.asyncio import (
    async_sessionmaker,
    create_async_engine,
)
from starlette.testclient import TestClient

from PythonMoonAPI.app.circuit_breaker import CircuitBreaker, CircuitState
from PythonMoonAPI.app.cli import cli
from PythonMoonAPI.app.di import Container, Scope
from PythonMoonAPI.app.factory import create_app
from PythonMoonAPI.app.feature_flags import OpenFeatureFlags
from PythonMoonAPI.app.health import DependencyCheck, Readiness
from PythonMoonAPI.app.i18n import Translator
from PythonMoonAPI.app.jobs import (
    DistributedLock,
    LockToken,
    RedisLock,
    ScheduledJobRunner,
)
from PythonMoonAPI.app.lifecycle import run_initializers
from PythonMoonAPI.app.queue import DatabaseQueue, QueueTables, RedisQueue
from PythonMoonAPI.app.settings import (
    ConfigError,
    MoonConfig,
    ensure_directories,
    load_settings,
)
from PythonMoonAPI.app.shutdown import ShutdownController
from PythonMoonAPI.app.time_utils import (
    is_aware,
    parse_iso_datetime_utc,
    require_aware,
    to_utc,
    utc_now,
)
from PythonMoonAPI.core.errors import ExternalServiceError, TimeoutMoonError, ValidationMoonError


@pytest.fixture(autouse=True)
def _isolate_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in list(os.environ):
        if key.startswith("MOON_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def clean_openfeature() -> Any:
    from openfeature.api import clear_providers

    clear_providers()
    yield
    clear_providers()


# --------------------------------------------------------------------------- APP-11


def test_app11_settings_migrated_defaults_and_nested_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    defaults = load_settings(env_file=None)
    assert isinstance(defaults, MoonConfig)
    assert defaults.app.name == "MoonAPI"
    assert defaults.database.url == "sqlite:///moon.db"
    assert defaults.logs.level == "INFO"
    assert defaults.http.verify_ssl is True

    monkeypatch.setenv("MOON_APP__NAME", "Custom")
    monkeypatch.setenv("MOON_DATABASE__POOL_SIZE", "7")
    monkeypatch.setenv("MOON_HTTP__TIMEOUT", "12")
    monkeypatch.setenv("MOON_AUTH__SECRET_KEY", "s" * 40)
    loaded = load_settings(env_file=None)
    assert loaded.app.name == "Custom"
    assert loaded.database.pool_size == 7
    assert loaded.http.timeout == 12
    assert loaded.auth.secret_key.get_secret_value() == "s" * 40

    safe = loaded.to_safe_dict()
    assert "secret_key" not in json.dumps(safe)
    assert "s" * 40 not in json.dumps(safe)


def test_app11_no_mutable_defaults_and_no_directory_creation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    first = MoonConfig()
    second = MoonConfig()
    assert first.exec.allowed_dirs is not second.exec.allowed_dirs
    assert first.exec.allowed_dirs == second.exec.allowed_dirs

    logs_dir = tmp_path / "logs-dir"
    downloads = tmp_path / "downloads-dir"
    out_dir = tmp_path / "out-dir"
    temp_dir = tmp_path / "temp-dir"
    monkeypatch.setenv("MOON_LOGS__DIR", str(logs_dir))
    monkeypatch.setenv("MOON_DOWNLOADER__DIR", str(downloads))
    monkeypatch.setenv("MOON_CONVERTER__OUTPUT_DIR", str(out_dir))
    monkeypatch.setenv("MOON_CONVERTER__TEMP_DIR", str(temp_dir))
    settings = load_settings(env_file=None)
    assert not logs_dir.exists()
    assert not downloads.exists()
    ensure_directories(settings)
    assert logs_dir.is_dir() and downloads.is_dir() and out_dir.is_dir() and temp_dir.is_dir()


def test_app11_invalid_env_fails_with_config_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MOON_DATABASE__POOL_SIZE", "not-an-int")
    with pytest.raises(ConfigError) as excinfo:
        load_settings(env_file=None)
    assert excinfo.value.__cause__ is not None


@pytest.mark.parametrize(
    "overrides",
    [
        {"MOON_APP__ENV": "prod"},  # default debug=True + default secrets
        {
            "MOON_APP__ENV": "prod",
            "MOON_APP__DEBUG": "false",
            "MOON_AUTH__SECRET_KEY": "change-me-in-production",
            "MOON_ENCRYPTOR__KEY": "k" * 40,
        },
        {
            "MOON_APP__ENV": "prod",
            "MOON_APP__DEBUG": "false",
            "MOON_AUTH__SECRET_KEY": "",
            "MOON_ENCRYPTOR__KEY": "k" * 40,
        },
        {
            "MOON_APP__ENV": "prod",
            "MOON_APP__DEBUG": "false",
            "MOON_AUTH__SECRET_KEY": "s" * 40,
            "MOON_ENCRYPTOR__KEY": "change-me-32-bytes-key",
        },
        {
            "MOON_APP__ENV": "prod",
            "MOON_APP__DEBUG": "false",
            "MOON_AUTH__SECRET_KEY": "short",
            "MOON_ENCRYPTOR__KEY": "k" * 40,
        },
        {
            "MOON_APP__ENV": "prod",
            "MOON_APP__DEBUG": "false",
            "MOON_AUTH__SECRET_KEY": "s" * 40,
            "MOON_ENCRYPTOR__KEY": "k" * 40,
            "MOON_HTTP__VERIFY_SSL": "false",
        },
    ],
)
def test_app11_production_fail_closed_checks(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str]
) -> None:
    for key, value in overrides.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(ConfigError):
        load_settings(env_file=None)


def test_app11_production_accepts_secure_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MOON_APP__ENV", "prod")
    monkeypatch.setenv("MOON_APP__DEBUG", "false")
    monkeypatch.setenv("MOON_AUTH__SECRET_KEY", "s" * 40)
    monkeypatch.setenv("MOON_ENCRYPTOR__KEY", "k" * 40)
    settings = load_settings(env_file=None)
    assert settings.app.env == "prod"
    assert settings.app.debug is False


# --------------------------------------------------------------------------- APP-12


def test_app12_datetime_helpers_require_timezone_awareness() -> None:
    now = utc_now()
    assert now.tzinfo is UTC
    assert is_aware(now) is True
    assert is_aware(datetime(2026, 1, 1)) is False

    with pytest.raises(ValidationMoonError):
        require_aware(datetime(2026, 1, 1))
    assert require_aware(now) is now

    jakarta = timezone(timedelta(hours=7))
    local = datetime(2026, 1, 1, 10, 0, tzinfo=jakarta)
    assert to_utc(local) == datetime(2026, 1, 1, 3, 0, tzinfo=UTC)
    with pytest.raises(ValidationMoonError):
        to_utc(datetime(2026, 1, 1, 10, 0))

    parsed = parse_iso_datetime_utc("2026-01-01T10:00:00+07:00")
    assert parsed == datetime(2026, 1, 1, 3, 0, tzinfo=UTC)
    assert parse_iso_datetime_utc("2026-01-01T03:00:00Z") == datetime(2026, 1, 1, 3, 0, tzinfo=UTC)
    with pytest.raises(ValidationMoonError):
        parse_iso_datetime_utc("2026-01-01T10:00:00")
    with pytest.raises(ValidationMoonError):
        parse_iso_datetime_utc("not-a-date")


# --------------------------------------------------------------------------- APP-05


def test_app05_openfeature_flags_centralized_and_fail_closed(clean_openfeature: Any) -> None:
    from openfeature.evaluation_context import EvaluationContext
    from openfeature.flag_evaluation import FlagResolutionDetails, Reason
    from openfeature.provider.in_memory_provider import InMemoryFlag, InMemoryProvider

    def evaluator(flag: InMemoryFlag[bool], ctx: EvaluationContext) -> FlagResolutionDetails[bool]:
        if ctx.attributes.get("plan") == "pro":
            return FlagResolutionDetails(value=True, reason=Reason.TARGETING_MATCH)
        return FlagResolutionDetails(value=False, reason=Reason.DEFAULT)

    provider = InMemoryProvider(
        {
            "new_ui": InMemoryFlag(default_variant="on", variants={"on": True, "off": False}),
            "legacy": InMemoryFlag(default_variant="off", variants={"on": True, "off": False}),
            "pro_only": InMemoryFlag(
                default_variant="off",
                variants={"on": True, "off": False},
                context_evaluator=evaluator,
            ),
            "banner": InMemoryFlag(default_variant="hi", variants={"hi": "Hello"}),
        }
    )
    flags = OpenFeatureFlags(provider=provider, domain="moon-test")
    assert flags.get_bool("new_ui", default=False) is True
    assert flags.get_bool("legacy", default=True) is False
    assert flags.get_bool("missing", default=False) is False
    assert flags.get_bool("pro_only", default=False, attributes={"plan": "free"}) is False
    assert flags.get_bool("pro_only", default=False, attributes={"plan": "pro"}) is True
    assert flags.get_string("banner", default="fallback") == "Hello"
    assert flags.get_int("banner", default=7) == 7


# --------------------------------------------------------------------------- APP-06


def _write_catalog(localedir: Path, locale: str, domain: str, messages: Mapping[str, str]) -> None:
    catalog = Catalog(locale=locale)
    for msgid, msgstr in messages.items():
        catalog.add(msgid, msgstr)
    folder = localedir / locale / "LC_MESSAGES"
    folder.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    write_mo(buffer, catalog)
    (folder / f"{domain}.mo").write_bytes(buffer.getvalue())


def test_app06_translator_uses_compiled_catalogs_and_fallback(tmp_path: Path) -> None:
    localedir = tmp_path / "locale"
    _write_catalog(
        localedir,
        "fr",
        "messages",
        {"Hello": "Bonjour", "Hello {name}": "Bonjour {name}"},
    )
    translator = Translator(localedir, domain="messages", default_locale="en")
    assert translator.translate("Hello", locale="fr") == "Bonjour"
    assert translator.translate("Hello {name}", locale="fr", name="Moon") == "Bonjour Moon"
    assert translator.translate("Hello", locale="en") == "Hello"
    assert translator.translate("Hello", locale="de") == "Hello"
    assert translator.translate("Missing", locale="fr") == "Missing"
    with pytest.raises(ValidationMoonError):
        translator.translate("Hello", locale="../../etc/passwd")
    with pytest.raises(ValidationMoonError):
        translator.translate("Hello {name}", locale="fr")


# --------------------------------------------------------------------------- APP-07


async def test_app07_di_scopes_lifetimes_async_factories_and_disposal() -> None:
    container = Container()
    singleton_calls = 0
    request_calls = 0
    transient_calls = 0
    disposed: list[str] = []

    class Singleton:
        pass

    class RequestThing:
        def __init__(self, n: int) -> None:
            self.n = n

    class Transient:
        def __init__(self, n: int) -> None:
            self.n = n

    async def build_singleton() -> Singleton:
        nonlocal singleton_calls
        await asyncio.sleep(0)
        singleton_calls += 1
        return Singleton()

    async def build_request() -> RequestThing:
        nonlocal request_calls
        request_calls += 1
        return RequestThing(request_calls)

    def build_transient() -> Transient:
        nonlocal transient_calls
        transient_calls += 1
        return Transient(transient_calls)

    async def dispose_request(obj: RequestThing) -> None:
        disposed.append(f"request-{obj.n}")

    container.register(Singleton, build_singleton, scope=Scope.SINGLETON)
    container.register(RequestThing, build_request, scope=Scope.REQUEST, dispose=dispose_request)
    container.register(Transient, build_transient, scope=Scope.TRANSIENT)

    a, b = await asyncio.gather(container.resolve(Singleton), container.resolve(Singleton))
    assert a is b
    assert singleton_calls == 1
    assert await container.resolve(Transient) is not await container.resolve(Transient)
    assert transient_calls == 2

    with pytest.raises(ConfigError):
        await container.resolve(RequestThing)

    async with container.request_scope() as scope1:
        first = await scope1.resolve(RequestThing)
        again = await scope1.resolve(RequestThing)
        assert first is again
        assert await scope1.resolve(Singleton) is a
        await scope1.resolve(Transient)
        assert transient_calls == 3
    assert disposed == ["request-1"]

    with pytest.raises(RuntimeError):
        async with container.request_scope() as scope2:
            second = await scope2.resolve(RequestThing)
            assert second.n == 2
            raise RuntimeError("boom")
    assert disposed == ["request-1", "request-2"]

    with pytest.raises(ConfigError):
        container.register(Singleton, build_singleton)
    with pytest.raises(ConfigError):
        await container.resolve(str)


# --------------------------------------------------------------------------- APP-03


async def test_app03_database_queue_is_durable_and_ack_based(tmp_path: Path) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'queue.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(QueueTables.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        queue = DatabaseQueue(factory)
        first_id = await queue.enqueue("emails", {"to": "a@example.com"})
        second_id = await queue.enqueue("emails", {"to": "b@example.com"})
        assert first_id != second_id

        # A fresh adapter sees the same durable rows.
        restarted = DatabaseQueue(factory)
        first = await restarted.dequeue("emails", consumer="worker-1")
        assert first is not None
        assert first.id == first_id
        assert first.payload == {"to": "a@example.com"}
        assert first.attempts == 1

        second = await restarted.dequeue("emails", consumer="worker-2")
        assert second is not None
        assert second.id == second_id
        assert await restarted.dequeue("emails", consumer="worker-1") is None

        await restarted.nack(first, requeue=True)
        retried = await restarted.dequeue("emails", consumer="worker-2")
        assert retried is not None
        assert retried.id == first_id
        assert retried.attempts == 2

        await restarted.ack(retried)
        assert await restarted.dequeue("emails", consumer="worker-2") is None
        assert await restarted.dequeue("other", consumer="worker-2") is None
        with pytest.raises(ValidationMoonError):
            await restarted.enqueue("emails", {"bad": object()})
    finally:
        await engine.dispose()


class _FakeRedisListClient:
    def __init__(self) -> None:
        self.lists: dict[str, list[str]] = {}

    async def lpush(self, name: str, *values: str) -> int:
        bucket = self.lists.setdefault(name, [])
        for value in values:
            bucket.insert(0, value)
        return len(bucket)

    async def lmove(
        self, first_list: str, second_list: str, src: str = "LEFT", dest: str = "RIGHT"
    ) -> str | None:
        source = self.lists.setdefault(first_list, [])
        if not source:
            return None
        value = source.pop(0 if src == "LEFT" else -1)
        target = self.lists.setdefault(second_list, [])
        if dest == "LEFT":
            target.insert(0, value)
        else:
            target.append(value)
        return value

    async def lrem(self, name: str, count: int, value: str) -> int:
        bucket = self.lists.get(name, [])
        if value not in bucket:
            return 0
        bucket.remove(value)
        return 1


async def test_app03_redis_queue_ack_and_nack() -> None:
    client = _FakeRedisListClient()
    queue = RedisQueue(client, prefix="test:queue:")
    job_id = await queue.enqueue("reports", {"id": 42})
    job = await queue.dequeue("reports", consumer="w1")
    assert job is not None
    assert job.id == job_id
    assert job.payload == {"id": 42}
    assert await queue.dequeue("reports", consumer="w2") is None

    await queue.nack(job, requeue=True)
    retried = await queue.dequeue("reports", consumer="w2")
    assert retried is not None
    assert retried.id == job_id
    assert retried.attempts == 1

    await queue.ack(retried)
    assert await queue.dequeue("reports", consumer="w2") is None
    with pytest.raises(ValidationMoonError):
        await queue.enqueue("reports", {"bad": object()})


# --------------------------------------------------------------------------- APP-02 / APP-04


async def _healthy() -> bool:
    return True


async def _unhealthy() -> bool:
    return False


async def _slow_health() -> bool:
    await asyncio.sleep(5)
    return True


def _default_settings() -> MoonConfig:
    return load_settings(env_file=None)


def test_app02_liveness_and_readiness_are_separate() -> None:
    app = create_app(
        settings=_default_settings(),
        checks=[DependencyCheck("database", _healthy)],
    )
    with TestClient(app) as client:
        live = client.get("/live")
        ready = client.get("/ready")
    assert live.status_code == 200
    assert live.json()["status"] == "alive"
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"
    assert ready.json()["checks"][0]["name"] == "database"


def test_app02_readiness_fails_when_dependency_fails_or_times_out() -> None:
    failing = create_app(
        settings=_default_settings(),
        checks=[DependencyCheck("database", _healthy), DependencyCheck("cache", _unhealthy)],
    )
    with TestClient(failing) as client:
        live = client.get("/live")
        ready = client.get("/ready")
    assert live.status_code == 200
    assert ready.status_code == 503
    payload = ready.json()
    assert payload["status"] == "not_ready"
    by_name = {item["name"]: item for item in payload["checks"]}
    assert by_name["database"]["healthy"] is True
    assert by_name["cache"]["healthy"] is False

    slow = create_app(
        settings=_default_settings(),
        checks=[DependencyCheck("slow", _slow_health)],
        readiness_timeout=0.05,
    )
    with TestClient(slow) as client:
        started = time.monotonic()
        response = client.get("/ready")
        elapsed = time.monotonic() - started
    assert response.status_code == 503
    assert elapsed < 1.0


async def test_app02_readiness_checks_run_concurrently() -> None:
    started = asyncio.Event()
    count = 0

    async def gate() -> bool:
        nonlocal count
        count += 1
        if count == 2:
            started.set()
        await asyncio.wait_for(started.wait(), timeout=0.5)
        return True

    readiness = Readiness([DependencyCheck("a", gate), DependencyCheck("b", gate)], timeout=1.0)
    report = await readiness.check()
    assert report.ready is True


def test_app04_lifespan_initializers_are_concurrent_nonblocking_and_cleaned_up() -> None:
    events: list[str] = []
    ticks = 0

    async def init_a() -> None:
        await asyncio.sleep(0.05)
        events.append("init-a")

    async def init_b() -> None:
        await asyncio.sleep(0.05)
        events.append("init-b")

    async def cleanup() -> None:
        events.append("cleanup")

    async def ticker() -> None:
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0.01)

    app = create_app(
        settings=_default_settings(),
        initializers=[init_a, init_b],
        cleanups=[cleanup],
        init_timeout=1.0,
        shutdown_timeout=1.0,
    )

    async def run_with_ticker() -> float:
        tick_task = asyncio.create_task(ticker())
        started = time.monotonic()
        try:
            async with app.router.lifespan_context(app):
                elapsed = time.monotonic() - started
        finally:
            tick_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await tick_task
        return elapsed

    elapsed = asyncio.run(run_with_ticker())
    assert elapsed < 0.09
    assert sorted(events[:2]) == ["init-a", "init-b"]
    assert events[-1] == "cleanup"
    assert ticks >= 2


def test_app04_lifespan_initializer_failure_is_fail_closed() -> None:
    async def broken() -> None:
        raise RuntimeError("db unavailable")

    app = create_app(settings=_default_settings(), initializers=[broken], init_timeout=1.0)
    with pytest.raises(Exception):

        async def run() -> None:
            async with app.router.lifespan_context(app):
                pass

        asyncio.run(run())
    with pytest.raises(Exception):
        with TestClient(app):
            pass


async def test_app04_run_initializers_enforces_timeout() -> None:
    async def slow() -> None:
        await asyncio.sleep(5)

    with pytest.raises(TimeoutError):
        await run_initializers([slow], timeout=0.02)


# --------------------------------------------------------------------------- APP-01


async def test_app01_sigterm_triggers_shutdown_event() -> None:
    controller = ShutdownController(timeout=1.0)
    loop = asyncio.get_running_loop()
    installed = controller.install_signal_handlers(loop, signals=(signal.SIGTERM,))
    try:
        assert installed == (signal.SIGTERM,)
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(controller.wait(), timeout=1.0)
        assert controller.stopping is True
    finally:
        controller.remove_signal_handlers(loop)


async def test_app01_graceful_shutdown_waits_inflight_then_runs_cleanup() -> None:
    controller = ShutdownController(timeout=1.0)
    events: list[str] = []

    async def in_flight_request() -> None:
        async with controller.track():
            await asyncio.sleep(0.03)
            events.append("request-done")

    async def cleanup() -> None:
        events.append("cleanup")

    request_task = asyncio.create_task(in_flight_request())
    await asyncio.sleep(0.005)
    shutdown_task = asyncio.create_task(controller.shutdown(cleanup=cleanup))
    await asyncio.sleep(0.005)
    assert events == []
    assert await shutdown_task is True
    await request_task
    assert events == ["request-done", "cleanup"]


async def test_app01_graceful_shutdown_times_out() -> None:
    controller = ShutdownController(timeout=0.03)
    release = asyncio.Event()
    cleanup_called = False

    async def cleanup() -> None:
        nonlocal cleanup_called
        cleanup_called = True

    async def stuck_request() -> None:
        async with controller.track():
            await release.wait()

    task = asyncio.create_task(stuck_request())
    await asyncio.sleep(0.005)
    started = time.monotonic()
    result = await controller.shutdown(cleanup=cleanup, timeout=0.03)
    elapsed = time.monotonic() - started
    assert result is False
    assert elapsed < 0.5
    assert cleanup_called is False
    release.set()
    await task


# --------------------------------------------------------------------------- APP-08


def test_app08_cli_returns_meaningful_exit_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    out = io.StringIO()
    err = io.StringIO()
    assert cli(["version"], stdout=out, stderr=err) == 0
    assert out.getvalue().strip()

    out = io.StringIO()
    assert cli(["check-config"], stdout=out, stderr=io.StringIO()) == 0
    assert "valid" in out.getvalue().lower()

    monkeypatch.setenv("MOON_APP__ENV", "prod")
    monkeypatch.setenv("MOON_APP__DEBUG", "false")
    err = io.StringIO()
    code = cli(["check-config"], stdout=io.StringIO(), stderr=err)
    assert code == 78
    assert "config_error" in err.getvalue()

    monkeypatch.delenv("MOON_APP__ENV")
    monkeypatch.delenv("MOON_APP__DEBUG")
    monkeypatch.setenv("MOON_DATABASE__POOL_SIZE", "bad")
    assert cli(["check-config"], stdout=io.StringIO(), stderr=io.StringIO()) == 78
    monkeypatch.delenv("MOON_DATABASE__POOL_SIZE")

    assert cli(["unknown-command"], stdout=io.StringIO(), stderr=io.StringIO()) == 2
    assert cli([], stdout=io.StringIO(), stderr=io.StringIO()) == 2


# --------------------------------------------------------------------------- APP-09


def test_app09_packaging_declares_src_layout_and_typed_package() -> None:
    root = Path(__file__).resolve().parents[1]
    with (root / "pyproject.toml").open("rb") as handle:
        data = tomllib.load(handle)
    assert data["build-system"]["build-backend"] == "hatchling.build"
    assert data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == ["src/PythonMoonAPI"]
    package_dir = root / "src" / "PythonMoonAPI"
    assert (package_dir / "py.typed").is_file()
    for module in data["project"]["optional-dependencies"]:
        module_dir = package_dir / module
        if module in {"logs", "database", "app"}:
            assert (module_dir / "__init__.py").is_file()
    assert (package_dir / "database" / "__init__.py").is_file()
    assert (package_dir / "app" / "__init__.py").is_file()


@pytest.mark.skipif(
    importlib.util.find_spec("hatchling") is None,
    reason="hatchling build backend tidak terpasang di environment",
)
def test_app09_wheel_build_and_import_from_installed_wheel(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    wheel_dir = tmp_path / "wheels"
    wheel_dir.mkdir()
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "-w",
            str(wheel_dir),
            str(root),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    wheels = list(wheel_dir.glob("python_moon_api-*.whl"))
    assert len(wheels) == 1
    target = tmp_path / "site"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--no-index",
            "--target",
            str(target),
            str(wheels[0]),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    script = (
        "import pathlib, PythonMoonAPI, PythonMoonAPI.database, PythonMoonAPI.app;"
        "root = pathlib.Path(PythonMoonAPI.__file__).resolve();"
        "assert 'site' in root.parts, root;"
        "print('ok')"
    )
    env = {**os.environ, "PYTHONPATH": str(target)}
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert result.stdout.strip() == "ok"


# --------------------------------------------------------------------------- APP-10


async def test_app10_circuit_breaker_opens_falls_back_and_recovers() -> None:
    now = [0.0]

    def clock() -> float:
        return now[0]

    breaker = CircuitBreaker(
        name="payments", failure_threshold=2, recovery_timeout=10.0, clock=clock
    )
    calls = 0

    async def failing() -> str:
        nonlocal calls
        calls += 1
        raise RuntimeError("down")

    async def healthy() -> str:
        nonlocal calls
        calls += 1
        return "ok"

    with pytest.raises(RuntimeError):
        await breaker.call(failing)
    assert breaker.state is CircuitState.CLOSED
    with pytest.raises(RuntimeError):
        await breaker.call(failing)
    assert breaker.state is CircuitState.OPEN
    assert calls == 2

    with pytest.raises(ExternalServiceError):
        await breaker.call(healthy)
    assert calls == 2
    assert await breaker.call(healthy, fallback=lambda: "cached") == "cached"
    assert calls == 2

    now[0] = 10.0
    assert await breaker.call(healthy) == "ok"
    assert breaker.state is CircuitState.CLOSED
    assert calls == 3

    with pytest.raises(RuntimeError):
        await breaker.call(failing)
    with pytest.raises(RuntimeError):
        await breaker.call(failing)
    assert breaker.state is CircuitState.OPEN
    now[0] = 20.0
    with pytest.raises(RuntimeError):
        await breaker.call(failing)
    assert breaker.state is CircuitState.OPEN
    assert now[0] == 20.0


async def test_app10_circuit_breaker_timeout_and_async_fallback() -> None:
    breaker = CircuitBreaker(name="slow", failure_threshold=1, recovery_timeout=5.0)

    async def slow() -> str:
        await asyncio.sleep(1)
        return "late"

    async def fallback() -> str:
        return "fallback"

    result = await breaker.call(slow, timeout=0.01, fallback=fallback)
    assert result == "fallback"
    assert breaker.state is CircuitState.OPEN

    breaker2 = CircuitBreaker(name="slow2", failure_threshold=1, recovery_timeout=5.0)
    with pytest.raises(TimeoutMoonError):
        await breaker2.call(slow, timeout=0.01)
    assert breaker2.state is CircuitState.OPEN


# --------------------------------------------------------------------------- APP-13


class _FakeLock:
    def __init__(self) -> None:
        self.held: dict[str, LockToken] = {}
        self.acquire_calls = 0

    async def acquire(self, key: str, *, ttl: float, owner: str | None = None) -> LockToken | None:
        self.acquire_calls += 1
        if key in self.held:
            return None
        token = LockToken(key=key, owner=owner or "worker", value=f"token-{self.acquire_calls}")
        self.held[key] = token
        return token

    async def release(self, key: str, token: LockToken) -> bool:
        current = self.held.get(key)
        if current is None or current.value != token.value:
            return False
        del self.held[key]
        return True


async def test_app13_scheduled_job_runs_once_across_workers() -> None:
    lock = _FakeLock()
    executions = 0

    async def job() -> str:
        nonlocal executions
        executions += 1
        await asyncio.sleep(0.01)
        return "done"

    worker_a = ScheduledJobRunner(lock, owner="worker-a")
    worker_b = ScheduledJobRunner(lock, owner="worker-b")
    results = await asyncio.gather(
        worker_a.run("nightly-cleanup", job, ttl=30.0),
        worker_b.run("nightly-cleanup", job, ttl=30.0),
    )
    assert executions == 1
    assert sum(result.ran for result in results) == 1
    assert {result.ran for result in results} == {True, False}
    assert lock.held == {}

    # Lock released after completion, so the next schedule can run again.
    assert (await worker_a.run("nightly-cleanup", job, ttl=30.0)).ran is True
    assert executions == 2

    async def broken() -> None:
        raise RuntimeError("job failed")

    with pytest.raises(RuntimeError):
        await worker_a.run("broken-job", broken, ttl=30.0)
    assert lock.held == {}


class _FakeRedisLockClient:
    def __init__(self) -> None:
        self.values: dict[str, tuple[str, int | None]] = {}

    async def set(
        self,
        name: str,
        value: str,
        *,
        nx: bool = False,
        px: int | None = None,
    ) -> bool:
        if nx and name in self.values:
            return False
        self.values[name] = (value, px)
        return True

    async def eval(self, script: str, numkeys: int, *keys_and_args: str) -> int:
        assert numkeys == 1
        assert "del" in script.lower()
        key, token = keys_and_args[0], keys_and_args[1]
        current = self.values.get(key)
        if current is not None and current[0] == token:
            del self.values[key]
            return 1
        return 0


async def test_app13_redis_lock_acquire_release_and_ownership() -> None:
    client = _FakeRedisLockClient()
    lock = RedisLock(client, key_prefix="moon:lock:")
    token_a = await lock.acquire("daily-report", ttl=12.5, owner="worker-a")
    assert token_a is not None
    stored = client.values["moon:lock:daily-report"]
    assert stored[1] == 12500

    assert await lock.acquire("daily-report", ttl=12.5, owner="worker-b") is None
    wrong = LockToken(key="daily-report", owner="worker-b", value="wrong")
    assert await lock.release("daily-report", wrong) is False
    assert await lock.release("daily-report", token_a) is True
    token_b = await lock.acquire("daily-report", ttl=12.5, owner="worker-b")
    assert token_b is not None
    assert token_b.value != token_a.value


def test_app13_distributed_lock_protocol_is_runtime_checkable() -> None:
    lock = _FakeLock()
    assert isinstance(lock, DistributedLock)
