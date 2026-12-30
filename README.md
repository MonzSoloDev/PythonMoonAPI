# PythonMoonAPI

Library Python modular untuk kebutuhan produksi: inti ringan, modul terpisah dengan
optional extras, I/O async, keamanan fail-closed, dan type checking strict.

- Python 3.12+ (diuji 3.12, 3.13, 3.14)
- `uv` + `pyproject.toml`, layout `src/`
- `ruff`, `pyright` strict, `pytest` + `hypothesis` + `pytest-benchmark`
- Dokumentasi MkDocs + mkdocstrings

## Modul

| Modul | Isi | Extra |
| --- | --- | --- |
| `PythonMoonAPI.core` | error + exit code, lazy import, plugin, contextvars, tasks, resource, multiprocessing | — |
| `PythonMoonAPI.logs` | logging terpusat JSON, redaksi, sampling, non-blocking | `[logs]` |
| `PythonMoonAPI.http` | HTTP client async: timeout, retry aman, SSRF guard, pagination | `[http]` |
| `PythonMoonAPI.database` | engine async, keyset pagination, soft delete, bulk, lock | `[database]` |
| `PythonMoonAPI.app` | FastAPI factory, lifespan, readiness, DI, flag, i18n, CLI | `[app]` |
| `PythonMoonAPI.auth` | cookie/CSRF, session, JWT `kid`, OTP/MFA, OAuth PKCE, WebAuthn | `[auth]` |
| `PythonMoonAPI.encryptor` | AES-GCM, HKDF, chunked AEAD, rotasi kunci, KDF password | `[encryptor]` |
| `PythonMoonAPI.generator` | UUIDv7, ULID, password, slug, QR, OTP, template, invoice | `[generator]` |
| `PythonMoonAPI.downloader` | download aman, resume, checksum, extract aman, SSRF | `[http]` |
| `PythonMoonAPI.converter` | PDF, OCR, Excel, CSV, Markdown, tanggal, angka, gambar, arsip | `[converter]` |
| `PythonMoonAPI.ai` | budget token, prompt injection, embedding, streaming, tool, PII, RAG | `[ai]` |
| `PythonMoonAPI.mcp` | server MCP v2 stateless, allowlist, audit, sanitasi | `[mcp]` |
| `PythonMoonAPI.bot` | webhook aman, dedupe, FSM Redis, media group, escape | `[bot]` |

## Instalasi

```bash
uv pip install -e ".[all,dev]"
```

Atau per extra, misalnya `pip install "python-moon-api[auth,encryptor]"`.

## Quickstart

```python
from PythonMoonAPI.core import ConfigError, exit_code_for
from PythonMoonAPI.logs import configure_logging, get_logger

handle = configure_logging("INFO", json_output=True)
log = get_logger("app")
log.info("siap", module="quickstart")

try:
    raise ConfigError("env tidak valid")
except ConfigError as exc:
    assert exit_code_for(exc) == 78
finally:
    handle.close()
```

Lihat [docs/quickstart.md](docs/quickstart.md) dan [docs/api.md](docs/api.md).

## Quality Gate

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/pyright
.venv/bin/python -m pytest --cov=PythonMoonAPI --cov-branch
.venv/bin/python -m pytest benchmarks --benchmark-json=benchmark.json
.venv/bin/python scripts/check_benchmark.py benchmarks/baseline.json benchmark.json
.venv/bin/mkdocs build --strict
```

Coverage minimum: 90% untuk `core`, `auth`, `encryptor`; 80% untuk modul lain
(dijaga `scripts/check_coverage.py` di CI). Import `PythonMoonAPI.core` < 100 ms.
Benchmark jalur kritis dibandingkan dengan `benchmarks/baseline.json`; regresi > 20%
menggagalkan CI.

## Keamanan

Lihat [SECURITY.md](SECURITY.md). Laporkan celah secara privat, jangan lewat issue publik.

## Lisensi

MIT.
