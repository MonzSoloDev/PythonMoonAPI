"""Sumber kunci master dari KMS/secret manager (fail-closed).

Kunci tidak pernah ditulis di repository. Implementasi produksi dapat berupa
adapter KMS yang mengimplementasikan :class:`KeyProvider`; adapter environment
disertakan untuk deployment berbasis secret manager yang menyuntikkan nilai ke
environment.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from PythonMoonAPI.core.errors import ConfigError

__all__ = ["MIN_KEY_BYTES", "EnvKeyProvider", "KeyProvider"]

MIN_KEY_BYTES = 32


@runtime_checkable
class KeyProvider(Protocol):
    """Kontrak sumber kunci master per ``key_id``.

    Implementasi harus mengambil kunci dari KMS/secret manager, bukan dari kode
    atau repository, dan wajib gagal (raise) bila kunci tidak tersedia.
    """

    def fetch_key(self, key_id: str) -> bytes:
        """Ambil material kunci untuk ``key_id``.

        Args:
            key_id: Identitas versi kunci.

        Returns:
            Material kunci mentah minimal 32 byte.

        """
        ...


class EnvKeyProvider:
    """Ambil kunci master dari satu environment variable berisi JSON base64.

    Format nilai environment: ``{"key-id": "<base64 32+ byte>"}``. Semua
    kesalahan konfigurasi gagal tertutup dengan :class:`ConfigError`.

    Args:
        env_var: Nama environment variable yang menyimpan mapping kunci.
        environ: Mapping environment yang dipakai; default ``os.environ``.

    Examples:
        >>> import base64, json, os
        >>> env = {"MOON_KEYS": json.dumps({"k1": base64.b64encode(os.urandom(32)).decode()})}
        >>> provider = EnvKeyProvider("MOON_KEYS", environ=env)
        >>> len(provider.fetch_key("k1"))
        32

    """

    def __init__(self, env_var: str, *, environ: Mapping[str, str] | None = None) -> None:
        if not isinstance(env_var, str) or not env_var.strip():
            raise ConfigError("Nama environment variable kunci tidak boleh kosong.")
        self._env_var = env_var
        self._environ = environ if environ is not None else os.environ

    def fetch_key(self, key_id: str) -> bytes:
        """Ambil dan validasi kunci base64 untuk ``key_id``.

        Args:
            key_id: Identitas versi kunci.

        Returns:
            Material kunci minimal 32 byte.

        Raises:
            ConfigError: Bila environment tidak ada, JSON tidak valid, kunci
                tidak ditemukan, base64 rusak, atau panjang kunci kurang.

        """
        raw = self._environ.get(self._env_var)
        if not raw:
            raise ConfigError(f"Environment variable '{self._env_var}' tidak tersedia.")
        try:
            parsed: object = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Environment variable '{self._env_var}' bukan JSON valid.") from exc
        if not isinstance(parsed, dict):
            raise ConfigError(f"Environment variable '{self._env_var}' harus berupa object JSON.")
        mapping = dict(parsed)
        encoded = mapping.get(key_id)
        if not isinstance(encoded, str) or not encoded:
            raise ConfigError(f"Kunci '{key_id}' tidak ditemukan di '{self._env_var}'.")
        try:
            material = base64.b64decode(encoded.encode("ascii"), validate=True)
        except (UnicodeEncodeError, ValueError, binascii.Error) as exc:
            raise ConfigError(f"Kunci '{key_id}' bukan base64 valid.") from exc
        if len(material) < MIN_KEY_BYTES:
            raise ConfigError(f"Kunci '{key_id}' minimal {MIN_KEY_BYTES} byte.")
        return material
