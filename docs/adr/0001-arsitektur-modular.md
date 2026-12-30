# ADR 0001: Arsitektur Modular dengan `core` Ringan dan Optional Extras

- Status: Diterima
- Tanggal: 2026-12-30

## Konteks

Kode lama `moon-api` mencampur konfigurasi, exception, HTTP sinkron, dan modul kosong
`*_mod` tanpa batas dependensi. `AI_AGENT.md` meminta modul terpisah, `core` ringan,
dependensi berat lazy, dan import `core` < 100 ms.

## Keputusan

1. Nama paket import `PythonMoonAPI` (distribution `python-moon-api`), layout
   `src/PythonMoonAPI/<modul>`.
2. `PythonMoonAPI.core` hanya memakai stdlib dan mengekspor atribut secara lazy melalui
   `__getattr__` sehingga `importlib.metadata`, `multiprocessing`, dan modul berat lain
   tidak dimuat saat `import PythonMoonAPI.core`.
3. Dependensi pihak ketiga berada di optional extras (`logs`, `http`, `database`,
   `app`, `auth`, `encryptor`, `generator`, `converter`, `ai`, `mcp`). Subpaket yang
   membutuhkan extra mengimpornya di dalam subpaket tersebut; `core` tidak pernah
   mengimpornya.
4. Kontrak antar modul memakai `Protocol` dan dependensi disuntikkan eksplisit; tidak
   ada global state bersama selain konfigurasi logging proses yang bersifat idempoten.
5. Kode lama dipindahkan ke `legacy/` (tidak di-lint/diimpor) setelah konsep yang
   berguna (`MoonConfig`, hierarki error, fungsi HTTP) dimigrasikan.

## Konsekuensi

- Pengguna dapat memasang hanya extra yang dibutuhkan.
- Import `PythonMoonAPI.core` cepat dan aman di lingkungan minim.
- Type checker strict (`pyright`) memerlukan stub/adapter sempit untuk library pihak
  ketiga yang tidak lengkap tipenya.
- Test untuk fitur eksternal menggunakan adapter/protokol yang disuntik, bukan server
  eksternal nyata.
