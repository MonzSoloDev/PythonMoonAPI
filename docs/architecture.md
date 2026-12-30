# Arsitektur PythonMoonAPI

Dokumen ini adalah hasil Langkah 1 pada `AI_AGENT.md`: struktur folder, rencana fase,
asumsi, dan keputusan arsitektur. Implementasi mengikuti dokumen ini dan checklist wajib
di `TRACEABILITY.md`.

## Tujuan

PythonMoonAPI adalah library Python modular dan API tipis di atasnya untuk kebutuhan
produksi. Urutan prioritas saat ada konflik:

1. Keamanan
2. Kebenaran
3. Maintainability
4. Skalabilitas
5. Kecepatan

## Keputusan yang Disetujui

| Topik | Keputusan |
| --- | --- |
| Kode lama | Dilanjutkan dan dimigrasikan ke struktur baru. Konsep `MoonConfig`, hierarki error, dan fungsi HTTP lama dipertahankan sebagai bahan migrasi; salinan kode lama yang tidak terpakai disimpan di `legacy/` dan tidak diimpor. |
| Nama paket | Distribution `python-moon-api`, paket import `PythonMoonAPI` (`src/PythonMoonAPI/`). |
| Cakupan sesi ini | Langkah 1 + seluruh fase 1–5, dengan TDD dan `TRACEABILITY.md`. |
| Versi Python | 3.12+, diuji di 3.12, 3.13, 3.14 (venv lokal: 3.14). |
| Type checker | `pyright` strict satu-satunya type checker. |
| Lint/format | `ruff`. |

## Struktur Folder

```text
.
├── AI_AGENT.md
├── CHANGELOG.md
├── README.md
├── SECURITY.md
├── TRACEABILITY.md
├── pyproject.toml
├── mkdocs.yml
├── docs/
│   ├── architecture.md
│   ├── quickstart.md
│   ├── api.md
│   ├── adr/
│   │   └── 0001-arsitektur-modular.md
│   └── modules/
│       ├── core.md
│       ├── logs.md
│       ├── http.md
│       ├── database.md
│       ├── app.md
│       ├── auth.md
│       ├── encryptor.md
│       ├── generator.md
│       ├── downloader.md
│       ├── converter.md
│       ├── ai.md
│       ├── mcp.md
│       └── bot.md
├── src/PythonMoonAPI/
│   ├── __init__.py
│   ├── py.typed
│   ├── core/
│   ├── logs/
│   ├── http/
│   ├── database/
│   ├── app/
│   ├── auth/
│   ├── encryptor/
│   ├── generator/
│   ├── downloader/
│   ├── converter/
│   ├── ai/
│   ├── mcp/
│   └── bot/
├── tests/
├── benchmarks/
├── .github/workflows/ci.yml
└── legacy/            # salinan kode lama, tidak diimpor/di-lint
```

## Prinsip Arsitektur

- Modul: `core`, `logs`, `http`, `database`, `app`, `auth`, `encryptor`, `generator`,
  `downloader`, `converter`, `ai`, `mcp`, `bot`.
- `core` ringan dan tidak bergantung pada modul lain. Dependensi berat masuk optional
  extras (`python-moon-api[ai]`, `[bot]`, `[converter]`, `[mcp]`, dan seterusnya) dan
  diimpor secara lazy.
- Domain dipisahkan dari adapter. Kontrak antar modul memakai `Protocol`; dependensi
  disuntikkan eksplisit, tanpa global state yang bisa berubah.
- API tidak menyimpan state di memori proses. State bersama ada di Redis/database; kerja
  berat di queue durable.
- I/O async; kerja CPU berat di process pool/worker, bukan `to_thread`.
- Semua operasi eksternal punya timeout, batas ukuran, batas concurrency, dan retry
  terbatas yang hanya dilakukan bila aman.
- Default aman dan fail-closed.
- Hierarki exception sendiri dengan rantai `raise ... from exc`.
- Tidak ada TODO, stub kosong, atau mock di kode produksi.

## Dependensi Inti vs Optional

| Extra | Isi |
| --- | --- |
| `http` | `httpx2` |
| `database` | `sqlalchemy[asyncio]`, `alembic`, `aiosqlite`, `asyncpg`, `redis` |
| `app` | `fastapi`, `uvicorn`, `pydantic`, `pydantic-settings`, `openfeature-sdk`, `babel` |
| `auth` | `PyJWT`, `cryptography` |
| `encryptor` | `cryptography`, `argon2-cffi` |
| `generator` | `qrcode`, `faker` |
| `converter` | `openpyxl`, `pdfplumber`, `pillow`, `nh3`, `python-dateutil`, `babel` |
| `ai` | `httpx2`, `pydantic` |
| `mcp` | `mcp>=2,<3` |
| `bot` | (stdlib; adapter SDK diinjeksi lewat Protocol) |
| `logs` | `structlog` |
| `all` | gabungan semua extra |

Extras di atas diverifikasi terpasang di venv pengembangan (lihat `pyproject.toml`).

## Rencana Fase

| Fase | Modul/Area | Checklist |
| --- | --- | --- |
| 1 | `core`, `logs`, type check, CI | CORE-01..13, LOG-01..13, TYPE-01..13 |
| 2 | `http`, `database`, `app` | HTTP-01..13, DB-01..13, APP-01..13 |
| 3 | `auth`, `encryptor`, `generator` | AUTH-01..13, ENC-01..13, GEN-01..13 |
| 4 | `downloader`, `converter` | DL-01..13, CONV-01..13 |
| 5 | `ai`, `mcp`, `bot` | AI-01..13, MCP-01..13, BOT-01..13 |

Setiap item dikerjakan dengan siklus red-green-refactor: test gagal ditulis lebih dulu,
implementasi dibuat, test dipastikan lulus. Setiap ID dicatat di `TRACEABILITY.md`.

## Asumsi

- Nama `pykit` di `AI_AGENT.md` ditafsirkan sebagai `PythonMoonAPI` sesuai keputusan
  pengguna; `import pykit.core` menjadi `import PythonMoonAPI.core`.
- `httpx2` dipakai sebagai HTTP client async (sesuai stack dan paket terpasang);
  `httpx2` menyediakan API `AsyncClient`/`Timeout`/`Limits` yang setara dengan `httpx`.
- SDK `mcp>=2,<3` menyediakan `mcp.server.MCPServer`; spec MCP yang ditargetkan adalah
  `2026-07-28` sejauh didukung SDK terpasang.
- `openfeature-sdk` dipakai untuk feature flag. Bila API spesifik berbeda dari asumsi,
  implementasi membungkusnya di adapter sempit dan diberi catatan `[perlu dicek]` di
  dokumentasi modul.
- Konfigurasi env memakai prefix `MOON_` dengan delimiter nested `__`, melanjutkan
  konfigurasi lama. Kunci default yang tidak aman ditolak saat `env=prod`.
- Test tidak membutuhkan server PostgreSQL/Redis eksternal: database diuji dengan
  SQLite async (`aiosqlite`), Redis diuji dengan fake in-memory di sisi test.
- Semua tanggal/waktu memakai `datetime` timezone-aware (UTC).
- Konkurensi dan timeout selalu eksplisit pada batas modul; default aman.
- Benchmark memakai `pytest-benchmark` dan ambang regresi >20% terhadap baseline yang
  disimpan di repo (dengan toleransi noise di CI).

## ADR

Keputusan penting dicatat di `docs/adr/`.
