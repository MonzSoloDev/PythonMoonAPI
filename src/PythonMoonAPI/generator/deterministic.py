"""ID dan token deterministik yang diturunkan dengan HMAC-SHA256."""

from __future__ import annotations

import base64
import hashlib
import hmac
import uuid

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["deterministic_token", "deterministic_uuid"]

_MIN_TOKEN_BYTES = 16
_MAX_TOKEN_BYTES = 64
_UUID_BYTES = 16


def _key_bytes(key: str | bytes) -> bytes:
    if isinstance(key, str):
        encoded = key.encode("utf-8")
    elif isinstance(key, bytes):
        encoded = key
    else:
        raise ValidationMoonError("key harus str atau bytes")
    if not encoded:
        raise ValidationMoonError("key tidak boleh kosong")
    return encoded


def _digest(key: str | bytes, name: str, namespace: str) -> bytes:
    if not isinstance(name, str) or not name:
        raise ValidationMoonError("name harus string tidak kosong")
    if not isinstance(namespace, str):
        raise ValidationMoonError("namespace harus string")
    namespace_bytes = namespace.encode("utf-8")
    name_bytes = name.encode("utf-8")
    message = (
        f"{len(namespace_bytes):08d}".encode("ascii")
        + namespace_bytes
        + f"{len(name_bytes):08d}".encode("ascii")
        + name_bytes
    )
    return hmac.new(_key_bytes(key), message, hashlib.sha256).digest()


def deterministic_uuid(
    key: str | bytes,
    name: str,
    *,
    namespace: str = "",
) -> uuid.UUID:
    """Turunkan UUID deterministik dari HMAC-SHA256.

    Args:
        key: Kunci rahasia non-kosong (``str`` UTF-8 atau ``bytes``).
        name: Nama unik yang akan diturunkan.
        namespace: Pemisah domain opsional agar kunci yang sama tidak bentrok
            antar domain.

    Returns:
        ``uuid.UUID`` versi 8 dengan bit acak berasal dari HMAC-SHA256.

    Raises:
        ValidationMoonError: Kunci kosong, nama kosong, atau tipe salah.

    Examples:
        >>> deterministic_uuid("secret", "user:1") == deterministic_uuid("secret", "user:1")
        True

    """
    digest = _digest(key, name, namespace)
    return uuid.UUID(bytes=digest[:_UUID_BYTES], version=8)


def deterministic_token(
    key: str | bytes,
    name: str,
    *,
    namespace: str = "",
    nbytes: int = 32,
) -> str:
    """Turunkan token URL-safe deterministik dari HMAC-SHA256.

    Args:
        key: Kunci rahasia non-kosong.
        name: Nama unik yang akan diturunkan.
        namespace: Pemisah domain opsional.
        nbytes: Jumlah byte digest yang dipakai (16 sampai 64).

    Returns:
        Token base64url tanpa padding.

    Raises:
        ValidationMoonError: Argumen tidak valid.

    Examples:
        >>> deterministic_token("secret", "invoice:1", nbytes=16)
        '...'

    """
    if (
        isinstance(nbytes, bool)
        or not isinstance(nbytes, int)
        or not _MIN_TOKEN_BYTES <= nbytes <= _MAX_TOKEN_BYTES
    ):
        raise ValidationMoonError("nbytes harus 16..64")
    digest = _digest(key, name, namespace)
    token = base64.urlsafe_b64encode(digest[:nbytes]).rstrip(b"=")
    return token.decode("ascii")
