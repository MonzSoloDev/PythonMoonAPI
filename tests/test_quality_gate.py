from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_required_docs_and_metadata_exist() -> None:
    for relative in [
        "README.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "TRACEABILITY.md",
        "docs/architecture.md",
        "docs/quickstart.md",
        "docs/api.md",
        "docs/adr/0001-arsitektur-modular.md",
        "mkdocs.yml",
        "benchmarks/baseline.json",
    ]:
        path = ROOT / relative
        assert path.is_file(), relative
        assert path.stat().st_size > 0, relative
    for module in [
        "core",
        "logs",
        "http",
        "database",
        "app",
        "auth",
        "encryptor",
        "generator",
        "downloader",
        "converter",
        "ai",
        "mcp",
        "bot",
    ]:
        doc = ROOT / "docs" / "modules" / f"{module}.md"
        assert doc.is_file(), module


def test_pyproject_extras_and_python_versions() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    project = config["project"]
    assert project["requires-python"] == ">=3.12"
    assert project["name"] == "python-moon-api"
    extras = project["optional-dependencies"]
    for name in [
        "logs",
        "http",
        "database",
        "app",
        "auth",
        "encryptor",
        "generator",
        "converter",
        "ai",
        "mcp",
        "bot",
        "all",
    ]:
        assert name in extras
    assert any("mcp>=2,<3" in dep for dep in extras["mcp"])
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    for version in ["3.12", "3.13", "3.14"]:
        assert version in ci
    for command in ["ruff check", "ruff format --check", "pyright", "pytest", "uv build"]:
        assert command in ci


def test_coverage_gate_script(tmp_path: Path) -> None:
    good = {
        "files": {
            "src/PythonMoonAPI/core/a.py": {
                "summary": {"covered_lines": 90, "num_statements": 100}
            },
            "src/PythonMoonAPI/auth/a.py": {
                "summary": {"covered_lines": 90, "num_statements": 100}
            },
            "src/PythonMoonAPI/http/a.py": {
                "summary": {"covered_lines": 80, "num_statements": 100}
            },
        }
    }
    invalid = {"files": {**good["files"]}}
    invalid["files"] = {
        **good["files"],
        "src/PythonMoonAPI/core/b.py": {"summary": {"covered_lines": 0, "num_statements": 100}},
    }
    good_path = tmp_path / "good.json"
    bad_path = tmp_path / "bad.json"
    good_path.write_text(json.dumps(good))
    bad_path.write_text(json.dumps(invalid))
    # Modul yang tidak ada di data dianggap gagal karena total 0 -> buat semua modul lengkap.
    complete = {"files": dict(good["files"])}
    for module in [
        "logs",
        "database",
        "app",
        "encryptor",
        "generator",
        "downloader",
        "converter",
        "ai",
        "mcp",
        "bot",
    ]:
        complete["files"][f"src/PythonMoonAPI/{module}/a.py"] = {
            "summary": {"covered_lines": 80, "num_statements": 100}
        }
    complete["files"]["src/PythonMoonAPI/encryptor/a.py"] = {
        "summary": {"covered_lines": 90, "num_statements": 100}
    }
    good_path.write_text(json.dumps(complete))
    ok = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_coverage.py"), str(good_path)],
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr

    complete["files"]["src/PythonMoonAPI/core/a.py"] = {
        "summary": {"covered_lines": 89, "num_statements": 100}
    }
    bad_path.write_text(json.dumps(complete))
    fail = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "check_coverage.py"), str(bad_path)],
        capture_output=True,
        text=True,
    )
    assert fail.returncode == 1


def test_benchmark_gate_script(tmp_path: Path) -> None:
    baseline = {
        "benchmarks": [
            {"fullname": "bench_a", "stats": {"median": 1.0}},
            {"fullname": "bench_b", "stats": {"median": 2.0}},
        ]
    }
    ok_current = {
        "benchmarks": [
            {"fullname": "bench_a", "stats": {"median": 1.19}},
            {"fullname": "bench_b", "stats": {"median": 1.0}},
            {"fullname": "bench_new", "stats": {"median": 3.0}},
        ]
    }
    slow_current = {"benchmarks": [{"fullname": "bench_a", "stats": {"median": 1.21}}]}
    paths = {
        "base": tmp_path / "base.json",
        "ok": tmp_path / "ok.json",
        "slow": tmp_path / "slow.json",
    }
    paths["base"].write_text(json.dumps(baseline))
    paths["ok"].write_text(json.dumps(ok_current))
    paths["slow"].write_text(json.dumps(slow_current))
    ok = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "check_benchmark.py"),
            str(paths["base"]),
            str(paths["ok"]),
        ],
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0, ok.stdout
    slow = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "check_benchmark.py"),
            str(paths["base"]),
            str(paths["slow"]),
        ],
        capture_output=True,
        text=True,
    )
    assert slow.returncode == 1
