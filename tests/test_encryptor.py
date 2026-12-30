from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import struct
from collections.abc import Mapping
from pathlib import Path

import pytest

from PythonMoonAPI.core.errors import AuthError, ConfigError, ValidationMoonError
from PythonMoonAPI.encryptor import (
    DEFAULT_CHUNK_SIZE,
    ENVELOPE_MAGIC,
    FILE_MAGIC,
    FORMAT_VERSION,
    DecryptionError,
    DerivedKey,
    EnvelopeEncryptor,
    EnvKeyProvider,
    FileCipher,
    KdfParams,
    KeyRing,
    canonical_aad,
    constant_time_equals,
    decrypt_bytes,
    decrypt_file,
    derive_key_argon2id,
    derive_subkey,
    encrypt_bytes,
    encrypt_file,
)
from PythonMoonAPI.encryptor import kdf as kdf_module

KDF = KdfParams(time_cost=1, memory_cost=1024, parallelism=1, hash_len=32, salt_size=16)


class FakeKeyProvider:
    def __init__(self, keys: Mapping[str, bytes]) -> None:
        self.keys = dict(keys)
        self.requested: list[str] = []

    def fetch_key(self, key_id: str) -> bytes:
        self.requested.append(key_id)
        if key_id not in self.keys:
            raise ConfigError(f"unknown key: {key_id}")
        return self.keys[key_id]


def _keys() -> dict[str, bytes]:
    return {"k1": bytes(range(32)), "k2": bytes(range(32, 64))}


def _cipher(password: str = "correct horse", *, chunk_size: int = 16) -> FileCipher:
    return FileCipher(password=password, kdf_params=KDF, chunk_size=chunk_size)


def _keyring_cipher(chunk_size: int = 16) -> tuple[KeyRing, FileCipher]:
    provider = FakeKeyProvider(_keys())
    ring = KeyRing.from_provider(provider, ["k1"], active_key_id="k1")
    return ring, FileCipher(keyring=ring, chunk_size=chunk_size)


def _split_records(data: bytes) -> tuple[bytes, list[tuple[int, bytes]]]:
    assert data.startswith(FILE_MAGIC)
    offset = len(FILE_MAGIC) + 1
    length = struct.unpack(">I", data[offset : offset + 4])[0]
    offset += 4
    header_bytes = data[: offset + length]
    offset += length
    records: list[tuple[int, bytes]] = []
    while offset < len(data):
        size = struct.unpack(">I", data[offset : offset + 4])[0]
        offset += 4
        flag = data[offset]
        offset += 1
        blob = data[offset : offset + size]
        offset += size
        records.append((flag, blob))
    return header_bytes, records


def _pack(header_bytes: bytes, records: list[tuple[int, bytes]]) -> bytes:
    out = bytearray(header_bytes)
    for flag, blob in records:
        out += struct.pack(">I", len(blob))
        out.append(flag)
        out += blob
    return bytes(out)


# ENC-01
def test_aes_gcm_nonces_are_never_reused() -> None:
    key = b"k" * 32
    nonces: set[bytes] = set()
    ciphertexts: set[bytes] = set()
    for _ in range(500):
        blob = encrypt_bytes(key, b"same plaintext", aad=b"meta")
        nonce = blob[1:13]
        assert len(nonce) == 12
        nonces.add(nonce)
        ciphertexts.add(blob)
        assert decrypt_bytes(key, blob, aad=b"meta") == b"same plaintext"
    assert len(nonces) == 500
    assert len(ciphertexts) == 500


# ENC-02
def test_key_rotation_keeps_old_ciphertext_decryptable() -> None:
    provider = FakeKeyProvider(_keys())
    ring = KeyRing.from_provider(provider, ["k1"], active_key_id="k1")
    encryptor = EnvelopeEncryptor(ring, purpose="messages")
    old_blob = encryptor.encrypt(b"secret", metadata={"tenant": "acme"})

    rotated = ring.with_rotated_key(provider, "k2")
    assert rotated.active_key_id == "k2"
    assert ring.active_key_id == "k1"
    rotated_encryptor = EnvelopeEncryptor(rotated, purpose="messages")
    assert rotated_encryptor.decrypt(old_blob, metadata={"tenant": "acme"}) == b"secret"
    new_blob = rotated_encryptor.encrypt(b"secret", metadata={"tenant": "acme"})
    assert new_blob != old_blob
    assert b"k1" in old_blob
    assert b"k2" in new_blob

    only_new = KeyRing({"k2": _keys()["k2"]}, active_key_id="k2")
    with pytest.raises(DecryptionError):
        EnvelopeEncryptor(only_new, purpose="messages").decrypt(
            old_blob, metadata={"tenant": "acme"}
        )
    with pytest.raises(ConfigError):
        ring.with_rotated_key(provider, "k1")
    with pytest.raises(ConfigError):
        ring.with_rotated_key(provider, "missing")


# ENC-03
def test_hkdf_separates_keys_by_purpose() -> None:
    master = b"m" * 32
    keys = {
        derive_subkey(master, "sessions"),
        derive_subkey(master, "email"),
        derive_subkey(master, "backups"),
    }
    assert len(keys) == 3
    assert all(len(key) == 32 for key in keys)
    assert derive_subkey(master, "sessions") == derive_subkey(master, "sessions")
    assert derive_subkey(master, "sessions") != derive_subkey(
        master, "sessions", salt=b"another-salt"
    )
    with pytest.raises(ValidationMoonError):
        derive_subkey(b"short", "sessions")
    with pytest.raises(ValidationMoonError):
        derive_subkey(master, "")
    ring = KeyRing({"k1": master}, active_key_id="k1")
    assert ring.derive("a") != ring.derive("b")


# ENC-04
def test_ciphertext_format_contains_nonce_tag_version_and_rejects_tampering() -> None:
    key = b"z" * 32
    blob = encrypt_bytes(key, b"hello world", aad=b"associated")
    assert blob[0] == FORMAT_VERSION
    assert len(blob) == 1 + 12 + 16 + len(b"hello world")
    nonce = blob[1:13]
    tag = blob[13:29]
    assert nonce != b"\0" * 12
    assert tag != b"\0" * 16

    for index in (0, 5, 15, 31, len(blob) - 1):
        tampered = bytearray(blob)
        tampered[index] ^= 0x01
        with pytest.raises(DecryptionError):
            decrypt_bytes(key, bytes(tampered), aad=b"associated")
    with pytest.raises(DecryptionError):
        decrypt_bytes(key, blob[:-1], aad=b"associated")
    with pytest.raises(DecryptionError):
        decrypt_bytes(key, b"short", aad=b"associated")
    with pytest.raises(DecryptionError):
        decrypt_bytes(b"wrong-key-wrong-key-wrong-key-32", blob, aad=b"associated")
    assert decrypt_bytes(key, encrypt_bytes(key, b"", aad=b"x"), aad=b"x") == b""
    with pytest.raises(ValidationMoonError):
        encrypt_bytes(b"short", b"data")


# ENC-05
def test_secret_comparison_uses_hmac_compare_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str | bytes, str | bytes]] = []
    original = hmac.compare_digest

    def tracked(a: str | bytes, b: str | bytes) -> bool:
        calls.append((a, b))
        return original(a, b)

    monkeypatch.setattr(hmac, "compare_digest", tracked)
    assert constant_time_equals("secret-a", "secret-a")
    assert not constant_time_equals("secret-a", "secret-b")
    assert len(calls) == 2


# ENC-06
def test_env_key_provider_fails_closed_and_loads_base64() -> None:
    encoded = base64.b64encode(b"k" * 32).decode("ascii")
    provider = EnvKeyProvider(
        "MOON_KEYS", environ={"MOON_KEYS": json.dumps({"k1": encoded, "k2": encoded})}
    )
    assert provider.fetch_key("k1") == b"k" * 32
    with pytest.raises(ConfigError):
        provider.fetch_key("missing")

    with pytest.raises(ConfigError):
        EnvKeyProvider("MOON_KEYS", environ={}).fetch_key("k1")
    with pytest.raises(ConfigError):
        EnvKeyProvider("MOON_KEYS", environ={"MOON_KEYS": "not json"}).fetch_key("k1")
    with pytest.raises(ConfigError):
        EnvKeyProvider("MOON_KEYS", environ={"MOON_KEYS": "[]"}).fetch_key("k1")
    with pytest.raises(ConfigError):
        EnvKeyProvider(
            "MOON_KEYS",
            environ={"MOON_KEYS": json.dumps({"k1": "!!!notbase64!!!"})},
        ).fetch_key("k1")
    with pytest.raises(ConfigError):
        EnvKeyProvider(
            "MOON_KEYS",
            environ={"MOON_KEYS": json.dumps({"k1": base64.b64encode(b"short").decode()})},
        ).fetch_key("k1")


def test_keyring_from_provider_validates_keys() -> None:
    provider = FakeKeyProvider(_keys())
    ring = KeyRing.from_provider(provider, ["k1", "k2"], active_key_id="k2")
    assert ring.active_key_id == "k2"
    assert provider.requested == ["k1", "k2"]
    with pytest.raises(ConfigError):
        KeyRing.from_provider(provider, ["k1"], active_key_id="k2")
    with pytest.raises(ConfigError):
        KeyRing.from_provider(provider, [], active_key_id="k2")
    with pytest.raises(ConfigError):
        KeyRing({"k1": b"short"}, active_key_id="k1")
    with pytest.raises(ConfigError):
        KeyRing({"k1": b"a" * 32}, active_key_id="k2")


# ENC-07
def test_only_authenticated_encryption_is_implemented() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "PythonMoonAPI" / "encryptor"
    for path in root.glob("*.py"):
        source = path.read_text(encoding="utf-8")
        upper = source.upper()
        assert "CBC" not in upper
        assert "MODE_ECB" not in upper
    assert "AESGCM" in (root / "aead.py").read_text(encoding="utf-8")
    with pytest.raises(AuthError):
        decrypt_bytes(b"k" * 32, encrypt_bytes(b"k" * 32, b"data") + b"\0")


# ENC-08
def test_chunked_file_encryption_roundtrip_and_segment_count(tmp_path: Path) -> None:
    plaintext = bytes(range(256)) * 1000  # 256 KiB
    source = tmp_path / "plain.bin"
    encrypted = tmp_path / "cipher.bin"
    restored = tmp_path / "restored.bin"
    source.write_bytes(plaintext)

    cipher = _cipher(chunk_size=32 * 1024)
    header = cipher.encrypt_file(source, encrypted)
    assert header.chunk_size == 32 * 1024
    assert header.version == FORMAT_VERSION
    assert header.kdf == "argon2id"
    assert encrypted.stat().st_size > len(plaintext)

    _, records = _split_records(encrypted.read_bytes())
    data_records = [r for r in records if r[0] == 0]
    final_records = [r for r in records if r[0] == 1]
    assert len(data_records) == 8
    assert len(final_records) == 1
    assert all(len(blob) <= 32 * 1024 + 29 for _, blob in data_records)

    decrypted_header = cipher.decrypt_file(encrypted, restored)
    assert decrypted_header.metadata == header.metadata
    assert restored.read_bytes() == plaintext

    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    empty_enc = tmp_path / "empty.enc"
    empty_out = tmp_path / "empty.out"
    cipher.encrypt_file(empty, empty_enc)
    cipher.decrypt_file(empty_enc, empty_out)
    assert empty_out.read_bytes() == b""


def test_stream_encryption_and_keyring_mode() -> None:
    _, cipher = _keyring_cipher(chunk_size=64)
    plaintext = os.urandom(1000)
    src = io.BytesIO(plaintext)
    dest = io.BytesIO()
    header = cipher.encrypt_stream(src, dest, metadata={"name": "file", "owner": "u1"})
    assert header.kdf == "hkdf-sha256"
    assert header.key_id == "k1"
    assert header.metadata == {"name": "file", "owner": "u1"}

    out = io.BytesIO()
    decrypted_header = cipher.decrypt_stream(
        io.BytesIO(dest.getvalue()), out, expected_metadata={"owner": "u1", "name": "file"}
    )
    assert decrypted_header.key_id == "k1"
    assert out.getvalue() == plaintext

    corrupt = bytearray(dest.getvalue())
    corrupt[-5] ^= 0xFF
    with pytest.raises(DecryptionError):
        cipher.decrypt_stream(io.BytesIO(bytes(corrupt)), io.BytesIO())

    wrong_cipher = FileCipher(password="wrong", kdf_params=KDF, chunk_size=64)
    with pytest.raises(DecryptionError):
        wrong_cipher.decrypt_stream(io.BytesIO(dest.getvalue()), io.BytesIO())


# ENC-09
def test_argon2id_random_salt_and_parameters() -> None:
    first = derive_key_argon2id("password", params=KDF)
    second = derive_key_argon2id("password", params=KDF)
    assert isinstance(first, DerivedKey)
    assert first.salt != second.salt
    assert first.key != second.key
    assert len(first.salt) == 16
    assert len(first.key) == 32
    assert first.params == KDF

    deterministic = derive_key_argon2id("password", salt=first.salt, params=KDF)
    assert deterministic.key == first.key
    assert deterministic.salt == first.salt
    other_password = derive_key_argon2id("other", salt=first.salt, params=KDF)
    assert other_password.key != first.key
    smaller = KdfParams(time_cost=2, memory_cost=1024, parallelism=1, hash_len=32, salt_size=16)
    assert first.key != derive_key_argon2id("password", salt=first.salt, params=smaller).key

    with pytest.raises(ValidationMoonError):
        derive_key_argon2id("", params=KDF)
    with pytest.raises(ValidationMoonError):
        derive_key_argon2id("password", salt=b"short", params=KDF)
    with pytest.raises(ValidationMoonError):
        KdfParams(time_cost=0)
    with pytest.raises(ValidationMoonError):
        KdfParams(memory_cost=1)
    with pytest.raises(ValidationMoonError):
        KdfParams(parallelism=0)
    with pytest.raises(ValidationMoonError):
        KdfParams(hash_len=8)
    assert kdf_module.ARGON2_TYPE_NAME == "argon2id"


# ENC-10
def test_metadata_bound_as_aad() -> None:
    assert canonical_aad({"b": "2", "a": "1"}) == canonical_aad({"a": "1", "b": "2"})
    key = b"a" * 32
    meta = {"tenant": "t1", "kind": "invoice"}
    blob = encrypt_bytes(key, b"payload", aad=canonical_aad(meta))
    assert decrypt_bytes(key, blob, aad=canonical_aad(dict(meta))) == b"payload"
    with pytest.raises(DecryptionError):
        decrypt_bytes(key, blob, aad=canonical_aad({"tenant": "t2", "kind": "invoice"}))
    with pytest.raises(DecryptionError):
        decrypt_bytes(key, blob)

    provider = FakeKeyProvider(_keys())
    ring = KeyRing.from_provider(provider, ["k1"], active_key_id="k1")
    envelope = EnvelopeEncryptor(ring, purpose="docs")
    sealed = envelope.encrypt(b"payload", metadata=meta)
    assert envelope.decrypt(sealed, metadata=dict(meta)) == b"payload"
    with pytest.raises(DecryptionError):
        envelope.decrypt(sealed, metadata={"tenant": "t2", "kind": "invoice"})
    with pytest.raises(DecryptionError):
        envelope.decrypt(sealed)

    _, cipher = _keyring_cipher(chunk_size=64)
    dest = io.BytesIO()
    cipher.encrypt_stream(io.BytesIO(b"data"), dest, metadata=meta)
    with pytest.raises(DecryptionError):
        cipher.decrypt_stream(
            io.BytesIO(dest.getvalue()), io.BytesIO(), expected_metadata={"tenant": "t2"}
        )
    with pytest.raises(ValidationMoonError):
        canonical_aad({"": "x"})


# ENC-11
def test_chunk_deletion_swap_truncation_and_duplication_detected() -> None:
    cipher = _cipher(chunk_size=16)
    dest = io.BytesIO()
    cipher.encrypt_stream(io.BytesIO(b"A" * 50), dest)  # 4 data chunks + final
    header_bytes, records = _split_records(dest.getvalue())
    assert len(records) == 5

    cases = {
        "deleted": records[:1] + records[2:],
        "swapped": records[:1] + [records[2], records[1]] + records[3:],
        "truncated_chunks": records[:2],
        "truncated_last": records[:4],
        "duplicated": records[:2] + [records[1]] + records[2:],
    }
    for name, mutated in cases.items():
        with pytest.raises(DecryptionError, match="") as excinfo:
            cipher.decrypt_stream(io.BytesIO(_pack(header_bytes, mutated)), io.BytesIO())
        assert isinstance(excinfo.value, DecryptionError), name


def test_truncation_at_every_boundary_and_trailing_data_rejected() -> None:
    cipher = _cipher(chunk_size=16)
    dest = io.BytesIO()
    cipher.encrypt_stream(io.BytesIO(b"B" * 40), dest)
    raw = dest.getvalue()
    header_bytes, records = _split_records(raw)
    header_end = len(header_bytes)

    for cut in (header_end - 1, header_end + 2, header_end + 6, len(raw) - 1, len(raw) - 5):
        with pytest.raises((DecryptionError, ValidationMoonError)):
            cipher.decrypt_stream(io.BytesIO(raw[:cut]), io.BytesIO())

    trailing = raw + _pack(b"", [records[-1]])  # extra record after authenticated final marker
    with pytest.raises(DecryptionError):
        cipher.decrypt_stream(io.BytesIO(trailing), io.BytesIO())
    with pytest.raises(DecryptionError):
        cipher.decrypt_stream(io.BytesIO(raw + b"\x00"), io.BytesIO())


# ENC-12
def test_versioned_header_contains_kdf_params_and_is_authenticated() -> None:
    cipher = _cipher(chunk_size=16)
    dest = io.BytesIO()
    cipher.encrypt_stream(io.BytesIO(b"C" * 40), dest, metadata={"m": "v"})
    raw = dest.getvalue()
    assert raw.startswith(FILE_MAGIC + bytes([FORMAT_VERSION]))
    header_bytes, records = _split_records(raw)
    length = struct.unpack(">I", header_bytes[len(FILE_MAGIC) + 1 : len(FILE_MAGIC) + 5])[0]
    header_json = json.loads(header_bytes[len(FILE_MAGIC) + 5 :].decode("utf-8"))
    assert header_json["v"] == FORMAT_VERSION
    assert header_json["alg"] == "AES-256-GCM"
    assert header_json["kdf"] == "argon2id"
    assert set(header_json["kdf_params"]) == {
        "salt",
        "time_cost",
        "memory_cost",
        "parallelism",
        "hash_len",
    }
    assert header_json["metadata"] == {"m": "v"}
    assert len(header_bytes) == len(FILE_MAGIC) + 1 + 4 + length

    tampered = bytearray(raw)
    index = raw.index(b'"v"')
    tampered[index + 1] = ord("x")
    with pytest.raises((DecryptionError, ValidationMoonError)):
        cipher.decrypt_stream(io.BytesIO(bytes(tampered)), io.BytesIO())

    bad_version = bytearray(raw)
    bad_version[len(FILE_MAGIC)] = 2
    with pytest.raises(ValidationMoonError):
        cipher.decrypt_stream(io.BytesIO(bytes(bad_version)), io.BytesIO())

    modified_header = json.loads(header_bytes[len(FILE_MAGIC) + 5 :].decode("utf-8"))
    modified_header["kdf_params"]["time_cost"] = 9
    new_json = json.dumps(modified_header, sort_keys=True, separators=(",", ":")).encode()
    rebuilt = FILE_MAGIC + bytes([FORMAT_VERSION]) + struct.pack(">I", len(new_json)) + new_json
    with pytest.raises(DecryptionError):
        cipher.decrypt_stream(io.BytesIO(_pack(rebuilt, records)), io.BytesIO())

    _, keyring_cipher = _keyring_cipher(chunk_size=16)
    with pytest.raises(DecryptionError):
        keyring_cipher.decrypt_stream(io.BytesIO(raw), io.BytesIO())
    with pytest.raises((ValidationMoonError, DecryptionError)):
        cipher.decrypt_stream(io.BytesIO(b"not-a-file"), io.BytesIO())
    bad_json_header = FILE_MAGIC + bytes([FORMAT_VERSION]) + struct.pack(">I", 4) + b"{bad"
    with pytest.raises(ValidationMoonError):
        cipher.decrypt_stream(io.BytesIO(bad_json_header + raw[len(header_bytes) :]), io.BytesIO())
    oversized = FILE_MAGIC + bytes([FORMAT_VERSION]) + struct.pack(">I", 10_000_000)
    with pytest.raises(ValidationMoonError):
        cipher.decrypt_stream(io.BytesIO(oversized), io.BytesIO())
    assert ENVELOPE_MAGIC
    assert DEFAULT_CHUNK_SIZE >= 4096


# ENC-13
def test_atomic_file_writes_preserve_existing_destination_on_failure(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"hello atomic world" * 100)
    encrypted = tmp_path / "data.enc"
    encrypted.write_bytes(b"existing-ciphertext")
    cipher = _cipher(chunk_size=64)

    cipher.encrypt_file(source, encrypted)
    envelope = encrypted.read_bytes()
    assert envelope != b"existing-ciphertext"
    assert oct(encrypted.stat().st_mode & 0o777) == "0o600"
    leftovers = [p.name for p in tmp_path.iterdir() if p.name not in {"source.bin", "data.enc"}]
    assert leftovers == []

    restored = tmp_path / "restored.bin"
    restored.write_bytes(b"precious-existing-data")
    tampered = bytearray(envelope)
    tampered[-10] ^= 0xFF
    tampered_path = tmp_path / "tampered.enc"
    tampered_path.write_bytes(bytes(tampered))
    with pytest.raises(DecryptionError):
        cipher.decrypt_file(tampered_path, restored)
    assert restored.read_bytes() == b"precious-existing-data"
    leftovers = [
        p.name
        for p in tmp_path.iterdir()
        if p.name not in {"source.bin", "data.enc", "restored.bin", "tampered.enc"}
    ]
    assert leftovers == []

    missing_out = tmp_path / "out.bin"
    missing_out.write_bytes(b"stay")
    with pytest.raises(OSError):
        cipher.encrypt_file(tmp_path / "does-not-exist", missing_out)
    assert missing_out.read_bytes() == b"stay"
    assert [
        p.name
        for p in tmp_path.iterdir()
        if p.name not in {"source.bin", "data.enc", "restored.bin", "tampered.enc", "out.bin"}
    ] == []


def test_module_level_file_helpers_roundtrip(tmp_path: Path) -> None:
    source = tmp_path / "plain.txt"
    source.write_bytes(b"module helper data")
    encrypted = tmp_path / "plain.enc"
    output = tmp_path / "plain.out"

    header = encrypt_file(source, encrypted, password="pw", kdf_params=KDF, chunk_size=32)
    assert header.key_id is None
    decrypt_file(encrypted, output, password="pw")
    assert output.read_bytes() == b"module helper data"
    with pytest.raises(DecryptionError):
        decrypt_file(encrypted, tmp_path / "wrong.out", password="bad")
    assert not (tmp_path / "wrong.out").exists()
    assert issubclass(DecryptionError, AuthError)
    assert decrypt_bytes(b"k" * 32, encrypt_bytes(b"k" * 32, b"x")) == b"x"
    assert hashlib.sha256(b"x").hexdigest()
