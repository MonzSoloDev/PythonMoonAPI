"""Enkripsi file besar per chunk dengan header berversi terautentikasi.

Format file::

    FILE_MAGIC || version(1) || header_len(4, big-endian) || header_json
    record* : length(4) || flag(1: 0=data, 1=final) || blob(AES-GCM)
    final   : record flag=1 berisi plaintext kosong

AAD setiap record mengikat hash header, indeks chunk, dan flag. Perubahan
header, penghapusan/penukaran/duplikasi chunk, pemotongan, atau data tambahan
setelah penanda final akan menggagalkan autentikasi.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
import struct
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from PythonMoonAPI.core.errors import ConfigError, ValidationMoonError
from PythonMoonAPI.encryptor.aead import (
    NONCE_SIZE,
    TAG_SIZE,
    DecryptionError,
    canonical_aad,
    decrypt_bytes,
    encrypt_bytes,
)
from PythonMoonAPI.encryptor.kdf import KdfParams, derive_key_argon2id
from PythonMoonAPI.encryptor.keys import KeyRing

__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "FILE_MAGIC",
    "FORMAT_VERSION",
    "MAX_CHUNK_SIZE",
    "FileCipher",
    "FileHeader",
    "decrypt_file",
    "encrypt_file",
]

FILE_MAGIC = b"PMEF"
FORMAT_VERSION = 1
DEFAULT_CHUNK_SIZE = 64 * 1024
MAX_CHUNK_SIZE = 4 * 1024 * 1024
MAX_HEADER_SIZE = 64 * 1024
_MAX_METADATA_SIZE = 32 * 1024
_MIN_HKDF_SALT = 16
_MAX_HKDF_SALT = 64
_HKDF_SALT_SIZE = 32
_FLAG_DATA = 0
_FLAG_FINAL = 1
_BLOB_OVERHEAD = 1 + NONCE_SIZE + TAG_SIZE
_CHUNK_AAD_DOMAIN = b"PythonMoonAPI.encryptor.chunk.v1\x00"
_ALGORITHM = "AES-256-GCM"
_KDF_ARGON2ID = "argon2id"
_KDF_HKDF = "hkdf-sha256"


@dataclass(frozen=True, slots=True)
class FileHeader:
    """Header file terautentikasi yang dikembalikan operasi file.

    Attributes:
        version: Versi format file.
        kdf: Nama KDF (``"argon2id"`` atau ``"hkdf-sha256"``).
        chunk_size: Ukuran plaintext maksimum per chunk.
        metadata: Metadata yang diikat ke autentikasi file.
        key_id: Versi kunci master (mode key ring) atau ``None``.
        kdf_params: Parameter Argon2id (mode password) atau ``None``.

    """

    version: int
    kdf: str
    chunk_size: int
    metadata: Mapping[str, str]
    key_id: str | None = None
    kdf_params: KdfParams | None = None


@dataclass(frozen=True, slots=True)
class _ParsedHeader:
    raw: bytes
    header: FileHeader
    salt: bytes
    info: str | None
    argon_params: KdfParams | None


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(value: object, *, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValidationMoonError(f"Field header '{field}' harus base64 string.")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError, binascii.Error) as exc:
        raise ValidationMoonError(f"Field header '{field}' bukan base64 valid.") from exc


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_metadata_size(metadata: Mapping[str, str]) -> None:
    aad = canonical_aad(metadata)
    if len(aad) > _MAX_METADATA_SIZE:
        raise ValidationMoonError("Metadata melebihi batas ukuran header.")


def _serialize_header(header: FileHeader, salt: bytes, info: str | None) -> bytes:
    metadata = dict(header.metadata)
    _validate_metadata_size(metadata)
    obj: dict[str, object] = {
        "v": FORMAT_VERSION,
        "alg": _ALGORITHM,
        "kdf": header.kdf,
        "chunk_size": header.chunk_size,
        "metadata": metadata,
    }
    if header.kdf == _KDF_ARGON2ID:
        if header.kdf_params is None:
            raise ConfigError("Parameter Argon2id wajib untuk mode password.")
        params = header.kdf_params
        obj["kdf_params"] = {
            "salt": _b64encode(salt),
            "time_cost": params.time_cost,
            "memory_cost": params.memory_cost,
            "parallelism": params.parallelism,
            "hash_len": params.hash_len,
        }
    elif header.kdf == _KDF_HKDF:
        if header.key_id is None or info is None:
            raise ConfigError("key_id dan info HKDF wajib untuk mode key ring.")
        obj["key_id"] = header.key_id
        obj["kdf_params"] = {"salt": _b64encode(salt), "info": info}
    else:
        raise ConfigError(f"KDF tidak didukung: {header.kdf}")
    payload = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(payload) > MAX_HEADER_SIZE:
        raise ValidationMoonError("Header file melebihi batas ukuran.")
    return FILE_MAGIC + bytes([FORMAT_VERSION]) + struct.pack(">I", len(payload)) + payload


def _validate_metadata_obj(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValidationMoonError("Metadata header harus object.")
    metadata: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise ValidationMoonError("Metadata header harus string ke string.")
        metadata[key] = item
    canonical_aad(metadata)
    _validate_metadata_size(metadata)
    return metadata


def _parse_header_bytes(raw: bytes) -> _ParsedHeader:
    prefix_len = len(FILE_MAGIC) + 1 + 4
    if len(raw) < prefix_len or not raw.startswith(FILE_MAGIC):
        raise ValidationMoonError("Header file tidak valid.")
    if raw[len(FILE_MAGIC)] != FORMAT_VERSION:
        raise ValidationMoonError("Versi file tidak didukung.")
    length = struct.unpack(">I", raw[len(FILE_MAGIC) + 1 : prefix_len])[0]
    if length == 0 or length > MAX_HEADER_SIZE:
        raise ValidationMoonError("Panjang header file tidak valid.")
    payload = raw[prefix_len:]
    if len(payload) != length:
        raise ValidationMoonError("Header file terpotong.")
    try:
        parsed: object = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationMoonError("Header file bukan JSON valid.") from exc
    if not isinstance(parsed, dict):
        raise ValidationMoonError("Header file harus object JSON.")
    obj = dict(parsed)
    if not _is_plain_int(obj.get("v")) or obj.get("v") != FORMAT_VERSION:
        raise ValidationMoonError("Versi header tidak didukung.")
    if obj.get("alg") != _ALGORITHM:
        raise ValidationMoonError("Algoritma header tidak didukung.")
    chunk_size = obj.get("chunk_size")
    if not _is_plain_int(chunk_size) or not 1 <= int(chunk_size) <= MAX_CHUNK_SIZE:
        raise ValidationMoonError("chunk_size header tidak valid.")
    metadata = _validate_metadata_obj(obj.get("metadata"))
    kdf = obj.get("kdf")
    if kdf == _KDF_ARGON2ID:
        expected = {"v", "alg", "kdf", "chunk_size", "metadata", "kdf_params"}
        if set(obj) != expected:
            raise ValidationMoonError("Field header tidak dikenal atau hilang.")
        params_obj = obj.get("kdf_params")
        if not isinstance(params_obj, dict):
            raise ValidationMoonError("kdf_params harus object.")
        params_map = dict(params_obj)
        if set(params_map) != {"salt", "time_cost", "memory_cost", "parallelism", "hash_len"}:
            raise ValidationMoonError("Field kdf_params tidak valid.")
        salt = _b64decode(params_map.get("salt"), field="salt")
        if not 8 <= len(salt) <= 64:
            raise ValidationMoonError("Panjang salt Argon2id tidak valid.")
        for name in ("time_cost", "memory_cost", "parallelism", "hash_len"):
            if not _is_plain_int(params_map.get(name)):
                raise ValidationMoonError(f"Parameter KDF '{name}' harus int.")
        params = KdfParams(
            time_cost=int(params_map["time_cost"]),
            memory_cost=int(params_map["memory_cost"]),
            parallelism=int(params_map["parallelism"]),
            hash_len=int(params_map["hash_len"]),
            salt_size=len(salt),
        )
        header = FileHeader(
            version=FORMAT_VERSION,
            kdf=_KDF_ARGON2ID,
            chunk_size=int(chunk_size),
            metadata=metadata,
            key_id=None,
            kdf_params=params,
        )
        return _ParsedHeader(
            raw=raw,
            header=header,
            salt=salt,
            info=None,
            argon_params=params,
        )
    if kdf == _KDF_HKDF:
        expected = {"v", "alg", "kdf", "chunk_size", "metadata", "kdf_params", "key_id"}
        if set(obj) != expected:
            raise ValidationMoonError("Field header tidak dikenal atau hilang.")
        key_id = obj.get("key_id")
        if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > 128:
            raise ValidationMoonError("key_id header tidak valid.")
        params_obj = obj.get("kdf_params")
        if not isinstance(params_obj, dict):
            raise ValidationMoonError("kdf_params harus object.")
        params_map = dict(params_obj)
        if set(params_map) != {"salt", "info"}:
            raise ValidationMoonError("Field kdf_params tidak valid.")
        salt = _b64decode(params_map.get("salt"), field="salt")
        if not _MIN_HKDF_SALT <= len(salt) <= _MAX_HKDF_SALT:
            raise ValidationMoonError("Panjang salt HKDF tidak valid.")
        info = params_map.get("info")
        if not isinstance(info, str) or not info.strip() or len(info) > 256:
            raise ValidationMoonError("info HKDF header tidak valid.")
        header = FileHeader(
            version=FORMAT_VERSION,
            kdf=_KDF_HKDF,
            chunk_size=int(chunk_size),
            metadata=metadata,
            key_id=key_id,
            kdf_params=None,
        )
        return _ParsedHeader(
            raw=raw,
            header=header,
            salt=salt,
            info=info,
            argon_params=None,
        )
    raise ValidationMoonError("KDF header tidak didukung.")


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    chunks = bytearray()
    remaining = count
    while remaining > 0:
        piece = stream.read(remaining)
        if not piece:
            break
        chunks.extend(piece)
        remaining -= len(piece)
    return bytes(chunks)


def _read_header(stream: BinaryIO) -> _ParsedHeader:
    prefix_len = len(FILE_MAGIC) + 1 + 4
    prefix = _read_exact(stream, prefix_len)
    if len(prefix) < prefix_len:
        raise ValidationMoonError("Header file terpotong.")
    if not prefix.startswith(FILE_MAGIC):
        raise ValidationMoonError("Magic file tidak dikenal.")
    if prefix[len(FILE_MAGIC)] != FORMAT_VERSION:
        raise ValidationMoonError("Versi file tidak didukung.")
    length = struct.unpack(">I", prefix[len(FILE_MAGIC) + 1 : prefix_len])[0]
    if length == 0 or length > MAX_HEADER_SIZE:
        raise ValidationMoonError("Panjang header file tidak valid.")
    payload = _read_exact(stream, length)
    if len(payload) != length:
        raise ValidationMoonError("Header file terpotong.")
    return _parse_header_bytes(prefix + payload)


def _chunk_aad(header_digest: bytes, index: int, flag: int) -> bytes:
    return _CHUNK_AAD_DOMAIN + header_digest + struct.pack(">Q", index) + bytes([flag])


def _write_record(destination: BinaryIO, flag: int, blob: bytes) -> None:
    destination.write(struct.pack(">I", len(blob)))
    destination.write(bytes([flag]))
    destination.write(blob)


class FileCipher:
    """Enkripsi/dekripsi file per chunk dengan password atau :class:`KeyRing`.

    Mode password memakai Argon2id dengan salt acak per file; mode key ring
    memakai HKDF dengan salt acak per file dan mencatat ``key_id`` di header
    sehingga rotasi kunci tetap dapat mendekripsi file lama.

    Args:
        password: Password mode password (``str`` atau ``bytes``).
        keyring: Key ring mode kunci terkelola.
        kdf_params: Parameter Argon2id untuk mode password.
        chunk_size: Ukuran plaintext maksimum per chunk (1..4 MiB).
        purpose: Label tujuan untuk mode key ring.

    Raises:
        ConfigError: Bila bukan tepat satu dari ``password``/``keyring``,
            ``chunk_size`` tidak valid, atau konfigurasi lain salah.
        ValidationMoonError: Bila password kosong.

    Examples:
        >>> import io
        >>> cipher = FileCipher(password="pw", kdf_params=KdfParams(time_cost=1, memory_cost=1024))
        >>> out = io.BytesIO()
        >>> _ = cipher.encrypt_stream(io.BytesIO(b"hello"), out)
        >>> cipher.decrypt_stream(io.BytesIO(out.getvalue()), io.BytesIO()).kdf
        'argon2id'

    """

    __slots__ = ("_chunk_size", "_kdf_params", "_keyring", "_password", "_purpose")

    def __init__(
        self,
        *,
        password: str | bytes | None = None,
        keyring: KeyRing | None = None,
        kdf_params: KdfParams | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        purpose: str = "file-stream",
    ) -> None:
        if (password is None) == (keyring is None):
            raise ConfigError("Pilih tepat satu: password atau keyring.")
        if not _is_plain_int(chunk_size) or not 1 <= chunk_size <= MAX_CHUNK_SIZE:
            raise ConfigError(f"chunk_size harus 1..{MAX_CHUNK_SIZE}.")
        self._chunk_size = chunk_size
        self._password: bytes | None = None
        self._keyring: KeyRing | None = None
        self._kdf_params: KdfParams | None = None
        self._purpose = purpose
        if password is not None:
            if isinstance(password, str):
                secret = password.encode("utf-8")
            elif isinstance(password, bytes):
                secret = password
            else:
                raise ValidationMoonError("Password harus str atau bytes.")
            if not secret:
                raise ValidationMoonError("Password tidak boleh kosong.")
            if kdf_params is not None and not isinstance(kdf_params, KdfParams):
                raise ConfigError("kdf_params harus KdfParams.")
            self._password = secret
            self._kdf_params = kdf_params if kdf_params is not None else KdfParams()
        else:
            if kdf_params is not None:
                raise ConfigError("kdf_params hanya untuk mode password.")
            if not isinstance(keyring, KeyRing):
                raise ConfigError("keyring harus KeyRing.")
            if not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 200:
                raise ValidationMoonError("purpose harus string tidak kosong (maks 200).")
            self._keyring = keyring

    def _derive_encrypt_key(self) -> tuple[bytes, bytes, FileHeader]:
        metadata_placeholder: dict[str, str] = {}
        if self._password is not None:
            params = self._kdf_params
            assert params is not None
            derived = derive_key_argon2id(self._password, params=params)
            header = FileHeader(
                version=FORMAT_VERSION,
                kdf=_KDF_ARGON2ID,
                chunk_size=self._chunk_size,
                metadata=metadata_placeholder,
                key_id=None,
                kdf_params=params,
            )
            return derived.key, derived.salt, header
        assert self._keyring is not None
        salt = secrets.token_bytes(_HKDF_SALT_SIZE)
        info = f"file-chunk:{self._purpose}"
        key_id = self._keyring.active_key_id
        key = self._keyring.derive(info, key_id=key_id, salt=salt)
        header = FileHeader(
            version=FORMAT_VERSION,
            kdf=_KDF_HKDF,
            chunk_size=self._chunk_size,
            metadata=metadata_placeholder,
            key_id=key_id,
            kdf_params=None,
        )
        return key, salt, header

    def _derive_decrypt_key(self, parsed: _ParsedHeader) -> bytes:
        header = parsed.header
        if self._password is not None:
            if header.kdf != _KDF_ARGON2ID or parsed.argon_params is None:
                raise DecryptionError("File tidak memakai KDF Argon2id.")
            try:
                derived = derive_key_argon2id(
                    self._password,
                    salt=parsed.salt,
                    params=parsed.argon_params,
                )
            except ValidationMoonError as exc:
                raise DecryptionError("Parameter KDF file tidak valid.") from exc
            return derived.key
        if self._keyring is None:
            raise DecryptionError("Key ring tidak tersedia.")
        if header.kdf != _KDF_HKDF or header.key_id is None or parsed.info is None:
            raise DecryptionError("File tidak memakai KDF HKDF.")
        try:
            return self._keyring.derive(parsed.info, key_id=header.key_id, salt=parsed.salt)
        except (ConfigError, ValidationMoonError) as exc:
            raise DecryptionError("Kunci untuk file ini tidak tersedia.") from exc

    def encrypt_stream(
        self,
        source: BinaryIO,
        destination: BinaryIO,
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> FileHeader:
        """Enkripsi stream per chunk dan tulis header terautentikasi.

        Args:
            source: Stream biner sumber.
            destination: Stream biner tujuan (tidak ditutup).
            metadata: Metadata yang diikat ke autentikasi file.

        Returns:
            Header file yang ditulis.

        Raises:
            ValidationMoonError: Bila metadata tidak valid atau stream
                mengembalikan data yang tidak masuk akal.

        """
        meta = dict(metadata) if metadata is not None else {}
        _validate_metadata_size(meta)
        key, salt, template = self._derive_encrypt_key()
        header = FileHeader(
            version=template.version,
            kdf=template.kdf,
            chunk_size=template.chunk_size,
            metadata=meta,
            key_id=template.key_id,
            kdf_params=template.kdf_params,
        )
        raw_header = _serialize_header(
            header, salt, f"file-chunk:{self._purpose}" if self._keyring else None
        )
        destination.write(raw_header)
        digest = hashlib.sha256(raw_header).digest()
        index = 0
        while True:
            chunk = source.read(self._chunk_size)
            if not chunk:
                break
            if not isinstance(chunk, bytes) or len(chunk) > self._chunk_size:
                raise ValidationMoonError("Stream sumber mengembalikan chunk tidak valid.")
            blob = encrypt_bytes(key, chunk, aad=_chunk_aad(digest, index, _FLAG_DATA))
            _write_record(destination, _FLAG_DATA, blob)
            index += 1
        final_blob = encrypt_bytes(key, b"", aad=_chunk_aad(digest, index, _FLAG_FINAL))
        _write_record(destination, _FLAG_FINAL, final_blob)
        return header

    def decrypt_stream(
        self,
        source: BinaryIO,
        destination: BinaryIO,
        *,
        expected_metadata: Mapping[str, str] | None = None,
    ) -> FileHeader:
        """Verifikasi header dan dekripsi chunk ke stream tujuan.

        Args:
            source: Stream biner berisi file terenkripsi.
            destination: Stream biner tujuan (tidak ditutup).
            expected_metadata: Metadata yang diharapkan; bila diberikan harus
                sama persis dengan metadata di header.

        Returns:
            Header file yang terautentikasi.

        Raises:
            ValidationMoonError: Bila header tidak valid.
            DecryptionError: Bila autentikasi gagal, chunk hilang/ditukar/
                terpotong, atau metadata tidak cocok.

        """
        parsed = _read_header(source)
        header = parsed.header
        if expected_metadata is not None:
            expected = dict(expected_metadata)
            if canonical_aad(expected) != canonical_aad(header.metadata):
                raise DecryptionError("Metadata tidak cocok dengan header file.")
        key = self._derive_decrypt_key(parsed)
        digest = hashlib.sha256(parsed.raw).digest()
        expected_index = 0
        while True:
            length_bytes = _read_exact(source, 4)
            if not length_bytes:
                raise DecryptionError("Penanda akhir chunk tidak ditemukan.")
            if len(length_bytes) != 4:
                raise DecryptionError("Panjang chunk terpotong.")
            length = struct.unpack(">I", length_bytes)[0]
            max_blob = header.chunk_size + _BLOB_OVERHEAD
            if length < _BLOB_OVERHEAD or length > max_blob:
                raise DecryptionError("Panjang chunk tidak valid.")
            flag_bytes = _read_exact(source, 1)
            if len(flag_bytes) != 1:
                raise DecryptionError("Flag chunk terpotong.")
            flag = flag_bytes[0]
            if flag not in (_FLAG_DATA, _FLAG_FINAL):
                raise DecryptionError("Flag chunk tidak dikenal.")
            blob = _read_exact(source, length)
            if len(blob) != length:
                raise DecryptionError("Data chunk terpotong.")
            plaintext = decrypt_bytes(
                key,
                blob,
                aad=_chunk_aad(digest, expected_index, flag),
            )
            if flag == _FLAG_FINAL:
                if plaintext != b"":
                    raise DecryptionError("Penanda akhir memiliki plaintext.")
                if source.read(1):
                    raise DecryptionError("Terdapat data setelah penanda akhir.")
                break
            if not plaintext or len(plaintext) > header.chunk_size:
                raise DecryptionError("Ukuran plaintext chunk tidak valid.")
            destination.write(plaintext)
            expected_index += 1
        return header

    def encrypt_file(
        self,
        source_path: str | Path,
        destination_path: str | Path,
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> FileHeader:
        """Enkripsi file dengan penulisan tujuan atomik.

        Args:
            source_path: Path file plaintext.
            destination_path: Path file ciphertext tujuan.
            metadata: Metadata yang diikat ke autentikasi file.

        Returns:
            Header file yang ditulis.

        Raises:
            OSError: Bila file sumber tidak dapat dibaca/ditulis.
            ValidationMoonError: Bila metadata tidak valid.

        """
        source_file = Path(source_path)
        destination_file = Path(destination_path)
        with source_file.open("rb") as source:
            with _atomic_output(destination_file) as destination:
                return self.encrypt_stream(source, destination, metadata=metadata)

    def decrypt_file(
        self,
        source_path: str | Path,
        destination_path: str | Path,
        *,
        expected_metadata: Mapping[str, str] | None = None,
    ) -> FileHeader:
        """Dekripsi file dengan verifikasi penuh dan penulisan tujuan atomik.

        Tujuan lama tidak diubah bila dekripsi gagal; file sementara selalu
        dibersihkan.

        Args:
            source_path: Path file ciphertext.
            destination_path: Path file plaintext tujuan.
            expected_metadata: Metadata yang diharapkan.

        Returns:
            Header file yang terautentikasi.

        Raises:
            OSError: Bila file tidak dapat dibaca/ditulis.
            ValidationMoonError: Bila header tidak valid.
            DecryptionError: Bila autentikasi gagal.

        """
        source_file = Path(source_path)
        destination_file = Path(destination_path)
        with source_file.open("rb") as source:
            with _atomic_output(destination_file) as destination:
                return self.decrypt_stream(
                    source,
                    destination,
                    expected_metadata=expected_metadata,
                )


def _fsync_directory(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        directory_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(directory_fd)
    except OSError:
        pass
    finally:
        os.close(directory_fd)


@contextmanager
def _atomic_output(destination: Path) -> Iterator[BinaryIO]:
    parent = destination.parent if str(destination.parent) else Path(".")
    fd = -1
    temp_path: Path | None = None
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=str(parent),
        )
        temp_path = Path(temp_name)
        os.fchmod(fd, 0o600)
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, destination)
        temp_path = None
        _fsync_directory(parent)
    except BaseException:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def encrypt_file(
    source_path: str | Path,
    destination_path: str | Path,
    *,
    password: str | bytes | None = None,
    keyring: KeyRing | None = None,
    kdf_params: KdfParams | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    metadata: Mapping[str, str] | None = None,
) -> FileHeader:
    """Helper enkripsi file atomik dengan password atau key ring.

    Args:
        source_path: Path file plaintext.
        destination_path: Path file ciphertext tujuan.
        password: Password mode password.
        keyring: Key ring mode kunci terkelola.
        kdf_params: Parameter Argon2id opsional untuk mode password.
        chunk_size: Ukuran chunk plaintext.
        metadata: Metadata yang diikat ke autentikasi file.

    Returns:
        Header file yang ditulis.

    Raises:
        ConfigError: Bila argumen kunci tidak valid.
        OSError: Bila file tidak dapat diakses.

    Examples:
        >>> import pathlib, tempfile
        >>> with tempfile.TemporaryDirectory() as tmp:
        ...     src = pathlib.Path(tmp, "a.txt"); dst = pathlib.Path(tmp, "a.enc")
        ...     _ = src.write_text("hi")
        ...     encrypt_file(src, dst, password="pw", kdf_params=KdfParams(time_cost=1, memory_cost=1024)).kdf
        'argon2id'

    """
    cipher = FileCipher(
        password=password,
        keyring=keyring,
        kdf_params=kdf_params,
        chunk_size=chunk_size,
    )
    return cipher.encrypt_file(source_path, destination_path, metadata=metadata)


def decrypt_file(
    source_path: str | Path,
    destination_path: str | Path,
    *,
    password: str | bytes | None = None,
    keyring: KeyRing | None = None,
    expected_metadata: Mapping[str, str] | None = None,
) -> FileHeader:
    """Helper dekripsi file atomik dengan password atau key ring.

    Args:
        source_path: Path file ciphertext.
        destination_path: Path file plaintext tujuan.
        password: Password mode password.
        keyring: Key ring mode kunci terkelola.
        expected_metadata: Metadata yang diharapkan.

    Returns:
        Header file yang terautentikasi.

    Raises:
        ConfigError: Bila argumen kunci tidak valid.
        DecryptionError: Bila autentikasi gagal.
        OSError: Bila file tidak dapat diakses.

    Examples:
        >>> import io
        >>> from PythonMoonAPI.encryptor import FileCipher
        >>> cipher = FileCipher(password="pw", kdf_params=KdfParams(time_cost=1, memory_cost=1024))
        >>> out = io.BytesIO(); _ = cipher.encrypt_stream(io.BytesIO(b"x"), out)
        >>> cipher.decrypt_stream(io.BytesIO(out.getvalue()), io.BytesIO()).chunk_size > 0
        True

    """
    cipher = FileCipher(password=password, keyring=keyring)
    return cipher.decrypt_file(
        source_path,
        destination_path,
        expected_metadata=expected_metadata,
    )
