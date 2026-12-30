"""Verifikasi checksum file unduhan secara streaming."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["ChecksumMismatchError", "compute_checksum", "verify_checksum"]

_CHUNK_SIZE = 1024 * 1024


class ChecksumMismatchError(ValidationMoonError):
    """Checksum file tidak cocok dengan nilai yang diharapkan."""


def _new_hash(algorithm: str) -> hashlib._Hash:
    try:
        return hashlib.new(algorithm)
    except ValueError as exc:
        raise ValidationMoonError(f"Algoritma checksum tidak didukung: {algorithm}") from exc


def _normalize_expected(expected: str, algorithm: str) -> str:
    value = expected.strip().lower()
    prefix = f"{algorithm.lower()}:"
    if value.startswith(prefix):
        value = value[len(prefix) :]
    if not value or any(ch not in "0123456789abcdef" for ch in value):
        raise ValidationMoonError("Format checksum yang diharapkan tidak valid.")
    return value


def compute_checksum(path: Path, algorithm: str = "sha256") -> str:
    """Hitung checksum file tanpa memuat seluruh isi ke memori.

    Args:
        path: Path file yang akan dihitung.
        algorithm: Nama algoritma ``hashlib`` (misalnya ``sha256``).

    Returns:
        Digest heksadesimal huruf kecil.

    Raises:
        ValidationMoonError: Algoritma tidak didukung.

    Examples:
        >>> import tempfile
        >>> from pathlib import Path
        >>> with tempfile.TemporaryDirectory() as d:
        ...     p = Path(d) / "f.bin"
        ...     _ = p.write_bytes(b"abc")
        ...     compute_checksum(p)
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'

    """
    digest = _new_hash(algorithm)
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def verify_checksum(path: Path, expected: str, algorithm: str = "sha256") -> bool:
    """Verifikasi checksum file dengan perbandingan constant-time.

    Args:
        path: Path file.
        expected: Digest heksadesimal yang diharapkan, opsional berawalan
            ``algorithm:``.
        algorithm: Nama algoritma ``hashlib``.

    Returns:
        ``True`` bila cocok.

    Raises:
        ValidationMoonError: Algoritma atau format digest tidak valid.
        ChecksumMismatchError: Digest tidak cocok.

    Examples:
        >>> verify_checksum.__name__
        'verify_checksum'

    """
    normalized = _normalize_expected(expected, algorithm)
    actual = compute_checksum(path, algorithm)
    if not hmac.compare_digest(actual, normalized):
        raise ChecksumMismatchError(f"Checksum {algorithm} tidak cocok untuk {path.name}.")
    return True
