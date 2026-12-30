"""Turunan subkunci HKDF dan key ring untuk rotasi kunci."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from PythonMoonAPI.core.errors import ConfigError, ValidationMoonError
from PythonMoonAPI.encryptor.kms import MIN_KEY_BYTES, KeyProvider

__all__ = ["KeyRing", "derive_subkey"]

_HKDF_DOMAIN = b"PythonMoonAPI.encryptor.v1\x00"


def _validate_master_key(material: bytes) -> None:
    if not isinstance(material, bytes) or len(material) < MIN_KEY_BYTES:
        raise ValidationMoonError(f"Kunci master minimal {MIN_KEY_BYTES} byte.")
    if not isinstance(material, bytes):
        raise ValidationMoonError("Kunci master harus bytes.")


def derive_subkey(
    master_key: bytes,
    purpose: str,
    *,
    salt: bytes | None = None,
    length: int = 32,
) -> bytes:
    """Turunkan subkunci terpisah per tujuan dengan HKDF-SHA256.

    Args:
        master_key: Kunci master minimal 32 byte.
        purpose: Label tujuan yang tidak boleh kosong, misalnya ``"sessions"``.
        salt: Salt opsional; default kosong (deterministik per tujuan).
        length: Panjang kunci turunan 16..64 byte.

    Returns:
        Kunci turunan sepanjang ``length`` byte.

    Raises:
        ValidationMoonError: Bila input tidak valid.

    Examples:
        >>> import os
        >>> master = os.urandom(32)
        >>> len(derive_subkey(master, "sessions"))
        32
        >>> derive_subkey(master, "a") != derive_subkey(master, "b")
        True

    """
    if not isinstance(master_key, bytes) or len(master_key) < MIN_KEY_BYTES:
        raise ValidationMoonError(f"Kunci master minimal {MIN_KEY_BYTES} byte.")
    if not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 256:
        raise ValidationMoonError("Purpose HKDF harus string tidak kosong (maks 256 karakter).")
    if salt is not None and not isinstance(salt, bytes):
        raise ValidationMoonError("Salt HKDF harus bytes.")
    if not isinstance(length, int) or isinstance(length, bool) or not 16 <= length <= 64:
        raise ValidationMoonError("Panjang kunci turunan harus 16..64 byte.")
    info = _HKDF_DOMAIN + purpose.encode("utf-8")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt or b"", info=info)
    return hkdf.derive(master_key)


class KeyRing:
    """Kumpulan kunci master berversi dengan satu kunci aktif untuk enkripsi.

    Key ring bersifat immutable; rotasi mengembalikan key ring baru sambil
    mempertahankan kunci lama agar ciphertext lama tetap dapat didekripsi.

    Args:
        keys: Mapping ``key_id -> material kunci`` minimal 32 byte.
        active_key_id: ``key_id`` yang dipakai untuk enkripsi baru.

    Raises:
        ConfigError: Bila mapping kosong, kunci pendek, atau kunci aktif tidak ada.

    Examples:
        >>> import os
        >>> ring = KeyRing({"k1": os.urandom(32)}, active_key_id="k1")
        >>> len(ring.derive("messages"))
        32

    """

    __slots__ = ("_active_key_id", "_keys")

    def __init__(self, keys: Mapping[str, bytes], *, active_key_id: str) -> None:
        if not keys:
            raise ConfigError("KeyRing membutuhkan minimal satu kunci.")
        copied: dict[str, bytes] = {}
        for key_id, material in keys.items():
            if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128:
                raise ConfigError("key_id harus string tidak kosong (maks 128 karakter).")
            if not isinstance(material, bytes) or len(material) < MIN_KEY_BYTES:
                raise ConfigError(f"Kunci '{key_id}' minimal {MIN_KEY_BYTES} byte.")
            copied[key_id] = material
        if not isinstance(active_key_id, str) or active_key_id not in copied:
            raise ConfigError("active_key_id harus ada di dalam KeyRing.")
        self._keys = copied
        self._active_key_id = active_key_id

    @classmethod
    def from_provider(
        cls,
        provider: KeyProvider,
        key_ids: Iterable[str],
        *,
        active_key_id: str,
    ) -> KeyRing:
        """Muat kunci-kunci dari :class:`KeyProvider`.

        Args:
            provider: Sumber kunci dari KMS/secret manager.
            key_ids: Daftar versi kunci yang dimuat (termasuk kunci aktif).
            active_key_id: Versi kunci untuk enkripsi baru.

        Returns:
            Key ring berisi semua kunci yang dimuat.

        Raises:
            ConfigError: Bila daftar kosong, kunci aktif tidak termasuk, atau
                provider mengembalikan material tidak valid.

        Examples:
            >>> import os
            >>> provider = EnvKeyProvider("KEYS", environ={"KEYS": "{}"})
            >>> KeyRing.from_provider(provider, ["k1"], active_key_id="k1")
            Traceback (most recent call last):
                ...
            PythonMoonAPI.core.errors.ConfigError: ...

        """
        ids = list(key_ids)
        if not ids:
            raise ConfigError("Daftar key_id tidak boleh kosong.")
        if len(set(ids)) != len(ids):
            raise ConfigError("Daftar key_id mengandung duplikat.")
        if active_key_id not in ids:
            raise ConfigError("active_key_id harus termasuk dalam key_ids.")
        loaded: dict[str, bytes] = {}
        for key_id in ids:
            if not isinstance(key_id, str) or not key_id.strip():
                raise ConfigError("key_id harus string tidak kosong.")
            material = provider.fetch_key(key_id)
            if not isinstance(material, bytes) or len(material) < MIN_KEY_BYTES:
                raise ConfigError(f"Provider mengembalikan kunci '{key_id}' yang tidak valid.")
            loaded[key_id] = material
        return cls(loaded, active_key_id=active_key_id)

    @property
    def active_key_id(self) -> str:
        """Versi kunci yang dipakai untuk enkripsi baru."""
        return self._active_key_id

    @property
    def key_ids(self) -> tuple[str, ...]:
        """Daftar versi kunci yang tersedia untuk dekripsi."""
        return tuple(self._keys)

    def derive(
        self,
        purpose: str,
        *,
        key_id: str | None = None,
        salt: bytes | None = None,
    ) -> bytes:
        """Turunkan subkunci dari versi kunci yang dipilih.

        Args:
            purpose: Label tujuan HKDF.
            key_id: Versi kunci; default kunci aktif.
            salt: Salt HKDF opsional.

        Returns:
            Kunci turunan 32 byte.

        Raises:
            ConfigError: Bila ``key_id`` tidak dikenal.
            ValidationMoonError: Bila parameter HKDF tidak valid.

        """
        selected = self._active_key_id if key_id is None else key_id
        if selected not in self._keys:
            raise ConfigError(f"Versi kunci '{selected}' tidak tersedia.")
        return derive_subkey(self._keys[selected], purpose, salt=salt)

    def with_rotated_key(self, provider: KeyProvider, new_key_id: str) -> KeyRing:
        """Rotasi kunci aktif dengan memuat versi baru dari provider.

        Args:
            provider: Sumber kunci untuk versi baru.
            new_key_id: Identitas versi kunci baru yang belum ada di ring.

        Returns:
            Key ring baru dengan kunci aktif ``new_key_id`` dan kunci lama tetap ada.

        Raises:
            ConfigError: Bila ``new_key_id`` sudah ada atau material tidak valid.

        Examples:
            >>> import os
            >>> class P:
            ...     def fetch_key(self, key_id: str) -> bytes:
            ...         return os.urandom(32)
            >>> ring = KeyRing({"k1": os.urandom(32)}, active_key_id="k1")
            >>> ring.with_rotated_key(P(), "k2").active_key_id
            'k2'

        """
        if not isinstance(new_key_id, str) or not new_key_id.strip():
            raise ConfigError("new_key_id harus string tidak kosong.")
        if new_key_id in self._keys:
            raise ConfigError(f"Versi kunci '{new_key_id}' sudah ada di KeyRing.")
        material = provider.fetch_key(new_key_id)
        if not isinstance(material, bytes) or len(material) < MIN_KEY_BYTES:
            raise ConfigError(f"Provider mengembalikan kunci '{new_key_id}' yang tidak valid.")
        rotated = dict(self._keys)
        rotated[new_key_id] = material
        return KeyRing(rotated, active_key_id=new_key_id)
