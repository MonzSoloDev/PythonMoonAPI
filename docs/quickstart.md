# Quickstart

## Instalasi

```bash
uv sync --all-extras --dev
# atau
pip install "python-moon-api[all]"
```

Untuk produksi, pasang hanya extra yang dipakai:

```bash
pip install "python-moon-api[auth,encryptor,logs]"
```

## 1. Error dan Exit Code

```python
from PythonMoonAPI.core import ConfigError, exit_code_for

try:
    raise ConfigError("MOON_AUTH__SECRET_KEY wajib diisi")
except ConfigError as exc:
    print(exc.code, exit_code_for(exc))  # config_error 78
```

## 2. Logging Terpusat

```python
from PythonMoonAPI.logs import configure_logging, get_logger

handle = configure_logging("INFO", json_output=True, file_path="logs/app.log")
log = get_logger("quickstart")
log.info("aplikasi siap", password="tidak-boleh-bocor")
handle.close()
```

Output JSON satu baris dengan `password` diredaksi menjadi `[REDACTED]`.

## 3. HTTP Client

```python
import asyncio
from PythonMoonAPI.http import HttpClient

async def main() -> None:
    async with HttpClient() as client:
        response = await client.get("https://example.com/data")
        print(response.status_code, response.json())

asyncio.run(main())
```

Semua request memiliki timeout eksplisit, redirect dibatasi dan divalidasi, serta
proteksi SSRF aktif secara default.

## 4. Enkripsi

```python
from PythonMoonAPI.encryptor import encrypt_text, decrypt_text, derive_key

key = derive_key(b"master-secret", purpose="quickstart", length=32)
token = encrypt_text("rahasia", key=key, aad=b"metadata")
assert decrypt_text(token, key=key, aad=b"metadata") == "rahasia"
```

## 5. Menjalankan Quality Gate

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/pyright
.venv/bin/python -m pytest --cov=PythonMoonAPI --cov-branch
```

Lihat panduan tiap modul di `docs/modules/` dan pemetaan checklist di
`TRACEABILITY.md`.
