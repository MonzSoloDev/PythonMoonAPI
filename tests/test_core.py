from __future__ import annotations

import asyncio
import contextvars
import importlib
import inspect
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from PythonMoonAPI import __version__
from PythonMoonAPI.core import (
    AuthError,
    ConfigError,
    ExternalServiceError,
    LazyModule,
    NotFoundError,
    RateLimitError,
    TaskSupervisor,
    TimeoutMoonError,
    ValidationMoonError,
    cleanup_stack,
    copy_context_vars,
    discover_plugins,
    exit_code_for,
    get_process_context,
    get_version,
    load_attr,
    read_resource_text,
    require_extra,
    resource_path,
    run_in_process,
    run_in_thread,
    scoped_patch,
)
from PythonMoonAPI.core.context import apply_context_map, gather_with_context
from PythonMoonAPI.core.errors import error_payload
from PythonMoonAPI.core.plugins import PluginLoad, load_plugins, require_plugin
from PythonMoonAPI.core.resources import ensure_directory, register_cleanup


def _top_level_add(a: int, b: int) -> int:
    return a + b


def _top_level_fail() -> None:
    raise ValueError("boom")


# CORE-01
def test_lazy_module_does_not_import_until_access() -> None:
    sys.modules.pop("fractions", None)
    lazy = LazyModule("fractions")
    assert "fractions" not in sys.modules
    assert "loaded=False" in repr(lazy)
    assert lazy.Fraction(1, 2) == lazy.Fraction(1, 2)
    assert "fractions" in sys.modules
    assert lazy.__name__ == "fractions"


def test_lazy_load_attr_and_extra_errors() -> None:
    assert load_attr("json", "dumps")({"a": 1}) == '{"a": 1}'
    with pytest.raises(ConfigError, match="tidak tersedia") as excinfo:
        load_attr("modul_yang_tidak_ada_xyz", "x")
    assert isinstance(excinfo.value.__cause__, ImportError)
    with pytest.raises(ConfigError, match="Atribut"):
        load_attr("json", "tidak_ada")
    with pytest.raises(ConfigError, match=r"python-moon-api\[ai\]"):
        require_extra("modul_yang_tidak_ada_xyz", extra="ai")


def test_core_import_time_below_100ms() -> None:
    code = (
        "import time; t=time.perf_counter(); import PythonMoonAPI.core; "
        "print(time.perf_counter()-t)"
    )
    start = time.perf_counter()
    completed = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    elapsed = float(completed.stdout.strip())
    assert elapsed < 0.1, f"import PythonMoonAPI.core terlalu lama: {elapsed:.3f}s"
    assert time.perf_counter() - start < 5


def test_core_importtime_flag_shows_no_heavy_deps() -> None:
    completed = subprocess.run(
        [sys.executable, "-X", "importtime", "-c", "import PythonMoonAPI.core"],
        capture_output=True,
        text=True,
        check=True,
    )
    stderr = completed.stderr
    assert "structlog" not in stderr
    assert "pydantic" not in stderr
    assert "PythonMoonAPI.core" in stderr


# CORE-02
class _FakeEP:
    def __init__(self, name: str, value: str, obj: object | None = None, fail: bool = False):
        self.name = name
        self.value = value
        self._obj = obj
        self._fail = fail

    def load(self) -> object:
        if self._fail:
            raise RuntimeError("rusak")
        return self._obj


def test_discover_plugins_sorted_and_load_isolated() -> None:
    eps = [_FakeEP("b", "x:b", "B"), _FakeEP("a", "x:a", fail=True), _FakeEP("c", "x:c", "C")]
    discovered = discover_plugins("group", entry_points=eps)
    assert [ep.name for ep in discovered] == ["a", "b", "c"]
    loaded = load_plugins("group", entry_points=eps)
    assert [item.ok for item in loaded] == [False, True, True]
    assert loaded[0].error is not None and "RuntimeError" in loaded[0].error
    assert isinstance(loaded[0], PluginLoad)


def test_load_plugins_allowlist_factory_and_require() -> None:
    eps = [_FakeEP("a", "x:a", 1), _FakeEP("b", "x:b", 2)]
    loaded = load_plugins("g", allowlist=["b"], factory=lambda obj: int(obj) * 10, entry_points=eps)
    assert [item.name for item in loaded] == ["b"]
    assert loaded[0].plugin == 20
    assert require_plugin("g", "a", entry_points=eps) == 1
    with pytest.raises(ConfigError):
        require_plugin("g", "z", entry_points=eps)
    failing = [_FakeEP("x", "x:x", fail=True)]
    with pytest.raises(ConfigError) as excinfo:
        require_plugin("g", "x", entry_points=failing)
    assert isinstance(excinfo.value.__cause__, RuntimeError)


# CORE-03
def test_cleanup_stack_runs_lifo_even_on_interrupt() -> None:
    events: list[str] = []
    with pytest.raises(KeyboardInterrupt):
        with cleanup_stack() as stack:
            register_cleanup(stack, lambda: events.append("first"))
            stack.callback(events.append, "second")
            raise KeyboardInterrupt
    assert events == ["second", "first"]


def test_ensure_directory(tmp_path: Path) -> None:
    target = ensure_directory(tmp_path / "a" / "b")
    assert target.is_dir()


# CORE-04
def test_scoped_patch_restores_even_on_error() -> None:
    class Holder:
        value = "asli"

    with pytest.raises(RuntimeError):
        with scoped_patch(Holder, "value", "sementara"):
            assert Holder.value == "sementara"
            raise RuntimeError("x")
    assert Holder.value == "asli"

    with scoped_patch(Holder, "baru", 1):
        assert Holder.baru == 1
    assert not hasattr(Holder, "baru")


def test_import_does_not_monkeypatch_globals() -> None:
    import logging

    before = (json.dumps, logging.getLogger, os.getpid)
    module = importlib.import_module("PythonMoonAPI.core")
    importlib.reload(module)
    after = (json.dumps, logging.getLogger, os.getpid)
    assert before == after


# CORE-05
def test_exception_chain_preserved_and_payload_safe() -> None:
    original = ValueError("asli")
    try:
        try:
            raise original
        except ValueError as exc:
            raise ConfigError("config salah") from exc
    except ConfigError as exc:
        assert exc.__cause__ is original
        payload = error_payload(exc)
        assert payload == {"code": "config_error", "message": "config salah"}
    try:
        raise RuntimeError("rahasia internal")
    except RuntimeError as exc:
        assert error_payload(exc) == {
            "code": "internal_error",
            "message": "Terjadi kesalahan internal.",
        }


# CORE-06
def test_contextvars_propagate_to_thread_and_task() -> None:
    var: contextvars.ContextVar[str] = contextvars.ContextVar("var_test", default="default")

    async def main() -> None:
        var.set("dari-main")
        ctx = copy_context_vars()

        def read() -> str:
            return var.get()

        assert await run_in_thread(read) == "dari-main"
        task = asyncio.create_task(asyncio.sleep(0, result=read()), context=ctx)
        assert await task == "dari-main"
        var.set("berubah")
        assert await run_in_thread(read) == "berubah"
        # Context salinan tidak ikut berubah setelah disalin
        assert ctx.run(var.get) == "dari-main"
        results = await gather_with_context(
            [asyncio.sleep(0, result=1), asyncio.sleep(0, result=2)]
        )
        assert results == [1, 2]
        mapped = apply_context_map({var: "dipetakan"})
        assert mapped.run(var.get) == "dipetakan"

    asyncio.run(main())


# CORE-08, CORE-09
def test_exit_codes_and_version() -> None:
    assert exit_code_for(ConfigError("x")) == 78
    assert exit_code_for(AuthError("x")) == 77
    assert exit_code_for(NotFoundError("x")) == 66
    assert exit_code_for(TimeoutMoonError("x")) == 75
    assert exit_code_for(RateLimitError("x")) == 75
    assert exit_code_for(ExternalServiceError("x")) == 69
    assert exit_code_for(ValidationMoonError("x")) == 2
    assert exit_code_for(KeyboardInterrupt()) == 130
    assert exit_code_for(TimeoutError()) == 75
    assert exit_code_for(PermissionError()) == 77
    assert exit_code_for(FileNotFoundError()) == 66
    assert exit_code_for(ValueError()) == 2
    assert exit_code_for(OSError()) == 74
    assert exit_code_for(RuntimeError()) == 1
    assert exit_code_for(ErrorMoonAPI()) == 1
    assert get_version() == __version__
    assert get_version("paket-tidak-ada-xyz") == "0.0.0+unknown"


from PythonMoonAPI.core.errors import ErrorMoonAPI  # noqa: E402


# CORE-10
def test_resources_readable_via_importlib_resources() -> None:
    path = resource_path("PythonMoonAPI.core", "err_note.txt")
    assert path.is_file()
    text = read_resource_text("PythonMoonAPI.core", "err_note.txt")
    assert "CORE-10" in text
    with pytest.raises(FileNotFoundError):
        read_resource_text("PythonMoonAPI.core", "tidak_ada.txt")


# CORE-11
def test_task_supervisor_retains_tasks_and_cancels() -> None:
    async def main() -> None:
        started = asyncio.Event()

        async def worker() -> int:
            started.set()
            await asyncio.sleep(10)
            return 1

        async with TaskSupervisor(name="t") as supervisor:
            task = supervisor.spawn(worker())
            await started.wait()
            assert task in supervisor.tasks
            assert len(supervisor.tasks) == 1
        assert task.cancelled()

        async with TaskSupervisor() as supervisor2:
            task2 = supervisor2.spawn(asyncio.sleep(0, result=5))
            await supervisor2.drain()
            assert task2.result() == 5
            assert supervisor2.tasks == frozenset()

    asyncio.run(main())


# CORE-12
def test_no_mutable_default_arguments_and_hypothesis_add() -> None:
    import PythonMoonAPI.core as core_pkg

    modules = [
        core_pkg.errors,
        core_pkg.lazy,
        core_pkg.resources,
        core_pkg.tasks,
        core_pkg.plugins,
        core_pkg.context,
        core_pkg.multiprocessing,
        core_pkg.version,
    ]
    for module in modules:
        for name, obj in inspect.getmembers(module, inspect.isfunction):
            if name.startswith("_"):
                continue
            for param in inspect.signature(obj).parameters.values():
                if param.default is not inspect.Parameter.empty:
                    assert not isinstance(param.default, (list, dict, set)), f"{name}.{param.name}"

    @given(st.integers(), st.integers())
    def prop(a: int, b: int) -> None:
        assert _top_level_add(a, b) == a + b

    prop()


# CORE-13
@pytest.mark.parametrize("method", ["spawn", "forkserver"])
def test_multiprocessing_spawn_and_forkserver(method: str) -> None:
    assert run_in_process(_top_level_add, 2, 3, method=method, timeout=20) == 5
    with pytest.raises(ValueError):
        get_process_context("fork")
    with pytest.raises(TimeoutError):
        run_in_process(time.sleep, 5, method=method, timeout=0.2)


def test_multiprocessing_error_is_propagated() -> None:
    with pytest.raises(ValueError, match="boom"):
        run_in_process(_top_level_fail, method="spawn", timeout=20)
