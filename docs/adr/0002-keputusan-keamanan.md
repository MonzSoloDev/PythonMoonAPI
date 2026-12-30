# ADR 0002: Fail-Closed dan Validasi Berlapis untuk Operasi Eksternal

- Status: Diterima
- Tanggal: 2026-12-30

## Konteks

Checklist `AI_AGENT.md` menuntut banyak kontrol keamanan: SSRF, cookie/CSRF, JWT,
criptografi, prompt injection, webhook, path traversal, zip bomb, formula injection,
dan MCP yang tidak memercayai tool pihak ketiga.

## Keputusan

- Semua operasi eksternal (HTTP, downloader, AI, bot, MCP) memiliki timeout eksplisit,
  batas ukuran, batas concurrency, dan retry terbatas hanya bila aman.
- Validasi dilakukan berlapis: sebelum request (scheme/host/DNS), saat redirect
  (setiap hop divalidasi ulang), dan setelah respons (batas ukuran/MIME).
- Enkripsi memakai AES-GCM dengan nonce unik, HKDF per tujuan, AAD metadata, header
  berversi diautentikasi, dan penulisan file atomik.
- Rahasia dibandingkan dengan `hmac.compare_digest`; token reset disimpan dalam bentuk
  hash; JWT memakai algoritma terkunci dan validasi `aud`/`iss`/`exp`/`kid`.
- Log diredaksi dan disanitasi sebelum keluar dari proses; error ke klien tidak memuat
  detail internal.
- Kegagalan validasi/konfigurasi selalu menolak operasi (fail-closed).

## Konsekuensi

- Lebih banyak kode validasi dan test negatif, tetapi perilaku aman secara default.
- Beberapa fitur memerlukan adapter eksplisit (KMS, Redis, queue) yang disuntikkan.
