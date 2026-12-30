# Modul Downloader

Mencakup DL-01..13: sanitasi filename `Content-Disposition`, batas redirect + validasi
scheme/host, SSL selalu aktif, dukungan proxy, cek ruang disk + temp lalu rename
atomik, batas concurrency + `Retry-After`, verifikasi checksum, ekstraksi arsip aman,
anti decompression bomb, stream selalu ditutup, resume `Range` + `If-Range`, proteksi
SSRF tiap redirect + DNS rebinding, dan adapter `yt-dlp` + `yt-dlp-ejs` + JS runtime.

::: PythonMoonAPI.downloader
