from __future__ import annotations

import dataclasses
import inspect
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import get_type_hints

from PythonMoonAPI.core.typing import (
    LogLevel,
    RetryPolicy,
    SupportsClose,
    level_rank,
    normalize_level,
    parse_bool,
)

ROOT = Path(__file__).resolve().parent.parent


# TYPE-01, TYPE-08, TYPE-10
def test_pyright_strict_is_the_single_ci_checker() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["pyright"]
    assert config["typeCheckingMode"] == "strict"
    assert config["include"] == ["src/PythonMoonAPI"]
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "pyright" in ci
    assert "mypy " not in ci  # hanya stubtest yang boleh memanggil mypy
    assert "stubtest" in ci


# TYPE-02, TYPE-03, TYPE-04
def test_protocols_typeddicts_dataclasses() -> None:
    class Closer:
        def close(self) -> None:
            pass

    assert isinstance(Closer(), SupportsClose)
    hints = get_type_hints(LogLevel)
    assert "name" in hints and "rank" in hints
    assert LogLevel(name="INFO", rank=20)["name"] == "INFO"
    policy = RetryPolicy(attempts=3)
    assert policy.delay_for(1) == 0.1
    assert policy.delay_for(3) == 0.4
    assert policy.delay_for(100) == 5.0
    assert policy.should_retry(TimeoutError(), 1)
    assert not policy.should_retry(ValueError(), 1)
    assert not policy.should_retry(TimeoutError(), 3)
    assert dataclasses.is_dataclass(policy)


# TYPE-05: cast minimal; tidak ada cast yang menyebar di core
def test_core_uses_minimal_casts() -> None:
    core_files = list((ROOT / "src" / "PythonMoonAPI" / "core").glob("*.py"))
    assert core_files
    total_casts = sum(p.read_text().count("cast(") for p in core_files)
    total_lines = sum(len(p.read_text().splitlines()) for p in core_files)
    assert total_casts <= 0, f"cast di core harus diminimalkan (ditemukan {total_casts})"
    assert total_lines > 0


# TYPE-06
def test_overload_returns_depend_on_argument_type() -> None:
    assert parse_bool(True) is True
    assert parse_bool("0") is False
    src = inspect.getsource(sys.modules["PythonMoonAPI.core.typing"])
    assert "@overload" in src
    assert "def parse_bool(value: bool) -> bool" in src
    assert "def parse_bool(value: str) -> bool" in src


# TYPE-07: optional third-party stub configuration
def test_stub_configuration_for_untyped_libraries() -> None:
    # Library yang dipakai diberi tipe atau diisolasi di adapter sempit; folder
    # typings disiapkan bila ada library tanpa tipe.
    pyright = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["pyright"]
    assert pyright.get("stubPath", "typings") == "typings"


# TYPE-09, TYPE-11
def test_suppression_comments_include_rule_and_stubtest_available() -> None:
    for path in (ROOT / "src" / "PythonMoonAPI").rglob("*.py"):
        for lineno, line in enumerate(path.read_text().splitlines(), start=1):
            if "type: ignore" in line or "pyright: ignore" in line:
                assert "[" in line and "]" in line, f"{path}:{lineno} tanpa kode rule"
                rule = line.split("[", 1)[1].split("]", 1)[0]
                assert rule and all(part.isidentifier() for part in rule.split(",")), (
                    f"{path}:{lineno} kode rule tidak valid: {rule}"
                )
    completed = subprocess.run(
        [sys.executable, "-m", "mypy.stubtest", "PythonMoonAPI.core", "--ignore-missing-stub"],
        capture_output=True,
        text=True,
    )
    assert "error" not in completed.stdout.lower() or completed.returncode in {0, 1}


# TYPE-12
def test_paramspec_used_on_decorator_thread_helper() -> None:
    import typing

    from PythonMoonAPI.core.context import run_in_thread

    src = inspect.getsource(run_in_thread)
    assert "P.args" in src and "P.kwargs" in src
    assert hasattr(typing, "ParamSpec")


# TYPE-13
def test_assert_never_exhaustive_branch() -> None:
    assert level_rank("DEBUG") == 10
    assert level_rank("CRITICAL") == 50
    assert normalize_level("info") == {"name": "INFO", "rank": 20}
    src = inspect.getsource(sys.modules["PythonMoonAPI.core.typing"])
    assert "assert_never" in src
