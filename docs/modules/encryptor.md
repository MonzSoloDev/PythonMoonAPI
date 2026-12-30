# Modul Encryptor

Mencakup ENC-01..13: AES-GCM nonce unik, rotasi kunci, HKDF per tujuan, format
ciphertext memuat nonce+tag, `hmac.compare_digest`, kunci dari KMS/secret manager,
hanya authenticated encryption, chunked encryption untuk file besar, Argon2id/scrypt
dengan salt acak, metadata sebagai AAD, deteksi chunk hilang/ditukar/terpotong, header
berversi diautentikasi, dan penulisan file atomik.

::: PythonMoonAPI.encryptor
