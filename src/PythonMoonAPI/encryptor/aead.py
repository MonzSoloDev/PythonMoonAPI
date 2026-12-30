"""AEAD AES-256-GCM, binding metadata sebagai AAD, dan envelope ber-``kid``."""

from __future__ import annotations

import hmac
import json
import secrets
import struct
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError
from PythonMoonAPI.encryptor.keys import KeyRing

__all__ = [
    "ENVELOPE_MAGIC",
    "KEY_SIZE",
    "NONCE_SIZE",
    "TAG_SIZE",
    "DecryptionError",
    "EncryptionError",
    "EnvelopeEncryptor",
    "canonical_aad",
    "constant_time_equals",
    "decrypt_bytes",
    "encrypt_bytes",
]

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
FORMAT_VERSION = 1
ENVELOPE_MAGIC = b"PMEN"
_ENVELOPE_VERSION = 1
_AAD_DOMAIN = b"PythonMoonAPI.aad.v1\x00"


class EncryptionError(AuthError):
    """Operasi enkripsi gagal."""

    code = "encryption_error"


class DecryptionError(EncryptionError):
    """Autentikasi/dekripsi gagal (tamper, kunci salah, atau data rusak)."""

    code = "decryption_error"


def constant_time_equals(left: str | bytes, right: str | bytes) -> bool:
    """Bandingkan dua secret dengan waktu konstan.

    Args:
        left: Nilai pertama (``str`` atau ``bytes``).
        right: Nilai kedua dengan tipe yang sama.

    Returns:
        ``True`` bila nilainya sama.

    Raises:
        ValidationMoonError: Bila tipe tidak didukung atau berbeda.

    Examples:
        >>> constant_time_equals("abc", "abc")
        True
        >>> constant_time_equals(b"abc", b"abd")
        False

    """
    if isinstance(left, str):
        left_bytes = left.encode("utf-8")
    elif isinstance(left, bytes):
        left_bytes = left
    else:
        raise ValidationMoonError("Nilai pembanding harus str atau bytes.")
    if isinstance(right, str):
        right_bytes = right.encode("utf-8")
    elif isinstance(right, bytes):
        right_bytes = right
    else:
        raise ValidationMoonError("Nilai pembanding harus str atau bytes.")
    return hmac.compare_digest(left_bytes, right_bytes)


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValidationMoonError(f"Kunci AES-256 harus {KEY_SIZE} byte.")


def canonical_aad(metadata: Mapping[str, str]) -> bytes:
    """Serialisasi metadata menjadi AAD kanonik yang deterministik.

    Args:
        metadata: Mapping string ke string; kunci tidak boleh kosong.

    Returns:
        Byte AAD kanonik (urutan kunci tidak memengaruhi hasil).

    Raises:
        ValidationMoonError: Bila metadata bukan mapping string atau berisi
            kunci kosong.

    Examples:
        >>> canonical_aad({"b": "2", "a": "1"}) == canonical_aad({"a": "1", "b": "2"})
        True

    """
    if not isinstance(metadata, Mapping):
        raise ValidationMoonError("Metadata harus berupa mapping.")
    normalized: dict[str, str] = {}
    for key, value in metadata.items():
        if not isinstance(key, str) or not key or len(key) > 256:
            raise ValidationMoonError("Kunci metadata harus string tidak kosong (maks 256).")
        if not isinstance(value, str) or len(value) > 4096:
            raise ValidationMoonError("Nilai metadata harus string (maks 4096).")
        normalized[key] = value
    payload = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return _AAD_DOMAIN + payload


def encrypt_bytes(
    key: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    """Enkripsi data dengan AES-256-GCM dan nonce acak 96-bit.

    Format ciphertext: ``version(1) || nonce(12) || tag(16) || ciphertext``.

    Args:
        key: Kunci AES-256 sepanjang 32 byte.
        plaintext: Data yang akan dienkripsi.
        aad: Associated authenticated data opsional.

    Returns:
        Ciphertext terversi yang memuat nonce dan tag.

    Raises:
        ValidationMoonError: Bila kunci, plaintext, atau AAD tidak valid.

    Examples:
        >>> import os
        >>> key = os.urandom(32)
        >>> blob = encrypt_bytes(key, b"data", aad=b"meta")
        >>> decrypt_bytes(key, blob, aad=b"meta")
        b'data'

    """
    _validate_key(key)
    if not isinstance(plaintext, bytes):
        raise ValidationMoonError("Plaintext harus bytes.")
    if not isinstance(aad, bytes):
        raise ValidationMoonError("AAD harus bytes.")
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext, aad)
    tag = ciphertext_and_tag[-TAG_SIZE:]
    ciphertext = ciphertext_and_tag[:-TAG_SIZE]
    return bytes([FORMAT_VERSION]) + nonce + tag + ciphertext


def decrypt_bytes(
    key: bytes,
    blob: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    """Dekripsi dan autentikasi ciphertext AES-256-GCM.

    Args:
        key: Kunci AES-256 sepanjang 32 byte.
        blob: Ciphertext format :func:`encrypt_bytes`.
        aad: AAD yang harus sama persis dengan saat enkripsi.

    Returns:
        Plaintext asli.

    Raises:
        ValidationMoonError: Bila parameter bukan bytes atau kunci salah panjang.
        DecryptionError: Bila format salah, tag tidak cocok, atau data diubah.

    Examples:
        >>> import os
        >>> key = os.urandom(32)
        >>> decrypt_bytes(key, encrypt_bytes(key, b"ok"))
        b'ok'

    """
    _validate_key(key)
    if not isinstance(blob, bytes) or not isinstance(aad, bytes):
        raise ValidationMoonError("Ciphertext dan AAD harus bytes.")
    minimum = 1 + NONCE_SIZE + TAG_SIZE
    if len(blob) < minimum:
        raise DecryptionError("Ciphertext terlalu pendek.")
    version = blob[0]
    if version != FORMAT_VERSION:
        raise DecryptionError("Versi ciphertext tidak didukung.")
    nonce = blob[1 : 1 + NONCE_SIZE]
    tag = blob[1 + NONCE_SIZE : minimum]
    ciphertext = blob[minimum:]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag as exc:
        raise DecryptionError("Autentikasi ciphertext gagal.") from exc
    return plaintext


class EnvelopeEncryptor:
    """Enkripsi envelope yang menempelkan ``kid`` dan mengikat metadata.

    Format envelope: ``ENVELOPE_MAGIC || version(1) || kid_len(2) || kid ||
    blob`` dengan ``blob`` dari :func:`encrypt_bytes`. AAD mengikat ``kid`` dan
    metadata kanonik.

    Args:
        keyring: Sumber kunci berversi.
        purpose: Label tujuan turunan subkunci HKDF.

    Raises:
        ValidationMoonError: Bila purpose kosong.

    Examples:
        >>> import os
        >>> ring = KeyRing({"k1": os.urandom(32)}, active_key_id="k1")
        >>> enc = EnvelopeEncryptor(ring, purpose="docs")
        >>> enc.decrypt(enc.encrypt(b"secret", metadata={"a": "b"}), metadata={"a": "b"})
        b'secret'

    """

    __slots__ = ("_keyring", "_purpose")

    def __init__(self, keyring: KeyRing, *, purpose: str) -> None:
        if not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 256:
            raise ValidationMoonError("Purpose harus string tidak kosong (maks 256).")
        self._keyring = keyring
        self._purpose = purpose

    def _aad(self, key_id_bytes: bytes, metadata: Mapping[str, str]) -> bytes:
        return (
            ENVELOPE_MAGIC
            + bytes([_ENVELOPE_VERSION])
            + struct.pack(">H", len(key_id_bytes))
            + key_id_bytes
            + canonical_aad(metadata)
        )

    def encrypt(
        self,
        plaintext: bytes,
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> bytes:
        """Enkripsi plaintext memakai kunci aktif dan metadata sebagai AAD.

        Args:
            plaintext: Data yang dienkripsi.
            metadata: Metadata yang diikat sebagai AAD.

        Returns:
            Envelope ciphertext yang memuat ``kid``.

        Raises:
            ValidationMoonError: Bila plaintext/metadata tidak valid.

        """
        meta = dict(metadata) if metadata is not None else {}
        key_id = self._keyring.active_key_id
        key_id_bytes = key_id.encode("utf-8")
        key = self._keyring.derive(self._purpose, key_id=key_id)
        aad = self._aad(key_id_bytes, meta)
        body = encrypt_bytes(key, plaintext, aad=aad)
        return (
            ENVELOPE_MAGIC
            + bytes([_ENVELOPE_VERSION])
            + struct.pack(">H", len(key_id_bytes))
            + key_id_bytes
            + body
        )

    def decrypt(
        self,
        envelope: bytes,
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> bytes:
        """Dekripsi envelope dengan kunci sesuai ``kid`` di header.

        Args:
            envelope: Envelope ciphertext.
            metadata: Metadata yang harus sama dengan saat enkripsi.

        Returns:
            Plaintext asli.

        Raises:
            DecryptionError: Bila format rusak, kunci tidak dikenal, atau
                autentikasi gagal.
            ValidationMoonError: Bila metadata tidak valid.

        Examples:
            >>> import os
            >>> ring = KeyRing({"k1": os.urandom(32)}, active_key_id="k1")
            >>> enc = EnvelopeEncryptor(ring, purpose="docs")
            >>> enc.decrypt(enc.encrypt(b"x"))
            b'x'

        """
        if not isinstance(envelope, bytes):
            raise DecryptionError("Envelope harus bytes.")
        prefix_len = len(ENVELOPE_MAGIC) + 1 + 2
        if len(envelope) < prefix_len + 1 or not envelope.startswith(ENVELOPE_MAGIC):
            raise DecryptionError("Format envelope tidak dikenal.")
        version = envelope[len(ENVELOPE_MAGIC)]
        if version != _ENVELOPE_VERSION:
            raise DecryptionError("Versi envelope tidak didukung.")
        key_len = struct.unpack(
            ">H",
            envelope[len(ENVELOPE_MAGIC) + 1 : prefix_len],
        )[0]
        if key_len == 0:
            raise DecryptionError("kid envelope kosong.")
        body_start = prefix_len + key_len
        if len(envelope) <= body_start:
            raise DecryptionError("Envelope terpotong.")
        key_id_bytes = envelope[prefix_len:body_start]
        try:
            key_id = key_id_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DecryptionError("kid envelope tidak valid.") from exc
        meta = dict(metadata) if metadata is not None else {}
        try:
            key = self._keyring.derive(self._purpose, key_id=key_id)
        except ConfigError as exc:
            raise DecryptionError(f"Kunci '{key_id}' tidak tersedia.") from exc
        aad = self._aad(key_id_bytes, meta)
        return decrypt_bytes(key, envelope[body_start:], aad=aad)
