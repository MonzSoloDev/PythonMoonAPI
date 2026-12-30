"""Derivasi kunci berbasis password dengan Argon2id dan salt acak."""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = [
    "ARGON2_TYPE_NAME",
    "DerivedKey",
    "KdfParams",
    "derive_key_argon2id",
]

ARGON2_TYPE_NAME = "argon2id"
_MIN_HASH_LEN = 16
_MAX_HASH_LEN = 64
_MIN_SALT_SIZE = 8
_MAX_SALT_SIZE = 64
_MAX_TIME_COST = 10
_MAX_MEMORY_COST = 4 * 1024 * 1024
_MAX_PARALLELISM = 16


@dataclass(frozen=True, slots=True)
class KdfParams:
    """Parameter Argon2id yang disimpan/diautentikasi di header.

    Args:
        time_cost: Jumlah iterasi Argon2id (1..10).
        memory_cost: Memori dalam KiB (minimal ``8 * parallelism``).
        parallelism: Jumlah lane (1..16).
        hash_len: Panjang kunci turunan dalam byte (16..64).
        salt_size: Ukuran salt acak dalam byte (8..64).

    Raises:
        ValidationMoonError: Bila salah satu parameter di luar batas aman.

    """

    time_cost: int = 3
    memory_cost: int = 65536
    parallelism: int = 1
    hash_len: int = 32
    salt_size: int = 16

    def __post_init__(self) -> None:
        for name in ("time_cost", "memory_cost", "parallelism", "hash_len", "salt_size"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValidationMoonError(f"Parameter KDF '{name}' harus int.")
        if not 1 <= self.time_cost <= _MAX_TIME_COST:
            raise ValidationMoonError(f"time_cost harus 1..{_MAX_TIME_COST}.")
        if not 1 <= self.parallelism <= _MAX_PARALLELISM:
            raise ValidationMoonError(f"parallelism harus 1..{_MAX_PARALLELISM}.")
        if self.memory_cost < 8 * self.parallelism or self.memory_cost > _MAX_MEMORY_COST:
            raise ValidationMoonError("memory_cost di luar batas aman.")
        if not _MIN_HASH_LEN <= self.hash_len <= _MAX_HASH_LEN:
            raise ValidationMoonError(f"hash_len harus {_MIN_HASH_LEN}..{_MAX_HASH_LEN}.")
        if not _MIN_SALT_SIZE <= self.salt_size <= _MAX_SALT_SIZE:
            raise ValidationMoonError(f"salt_size harus {_MIN_SALT_SIZE}..{_MAX_SALT_SIZE}.")


@dataclass(frozen=True, slots=True)
class DerivedKey:
    """Hasil derivasi kunci beserta salt dan parameter yang dipakai.

    Attributes:
        key: Kunci turunan.
        salt: Salt acak yang digunakan.
        params: Parameter Argon2id yang digunakan.

    """

    key: bytes
    salt: bytes
    params: KdfParams


def derive_key_argon2id(
    password: str | bytes,
    *,
    salt: bytes | None = None,
    params: KdfParams | None = None,
) -> DerivedKey:
    """Derivasi kunci dengan Argon2id dan salt acak.

    Args:
        password: Password berupa ``str`` (UTF-8) atau ``bytes`` tidak kosong.
        salt: Salt eksplisit untuk verifikasi/dekripsi; default salt acak baru.
        params: Parameter Argon2id; default :class:`KdfParams`.

    Returns:
        :class:`DerivedKey` berisi kunci, salt, dan parameter.

    Raises:
        ValidationMoonError: Bila password, salt, atau parameter tidak valid.

    Examples:
        >>> derived = derive_key_argon2id("secret", params=KdfParams(time_cost=1, memory_cost=1024))
        >>> len(derived.key)
        32
        >>> len(derived.salt)
        16

    """
    p = params if params is not None else KdfParams()
    if isinstance(password, str):
        secret = password.encode("utf-8")
    elif isinstance(password, bytes):
        secret = password
    else:
        raise ValidationMoonError("Password harus str atau bytes.")
    if not secret:
        raise ValidationMoonError("Password tidak boleh kosong.")
    if salt is None:
        salt_bytes = secrets.token_bytes(p.salt_size)
    elif isinstance(salt, bytes) and len(salt) == p.salt_size:
        salt_bytes = salt
    else:
        raise ValidationMoonError(f"Salt harus bytes sepanjang {p.salt_size}.")
    try:
        key = hash_secret_raw(
            secret=secret,
            salt=salt_bytes,
            time_cost=p.time_cost,
            memory_cost=p.memory_cost,
            parallelism=p.parallelism,
            hash_len=p.hash_len,
            type=Type.ID,
        )
    except (HashingError, ValueError) as exc:
        raise ValidationMoonError("Derivasi Argon2id gagal.") from exc
    return DerivedKey(key=key, salt=salt_bytes, params=p)
