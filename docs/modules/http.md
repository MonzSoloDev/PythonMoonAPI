# Modul HTTP

Client HTTP async di atas `httpx2`.

Mencakup HTTP-01..13: reuse/close client, SSL + CA kustom, redirect terbatas dan
validasi host, streaming, dekompresi, proxy, HTTP/2 opsional, isolasi header
`Authorization`, cookie jar, retry non-idempoten hanya dengan `Idempotency-Key`, timeout
eksplisit, retry koneksi idle tertutup, dan pagination dengan batas halaman.

::: PythonMoonAPI.http
