"""Ekstraksi arsip aman dari path traversal, symlink, dan decompression bomb."""

from __future__ import annotations

import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["ArchiveExtractionError", "extract_archive"]

_CHUNK_SIZE = 64 * 1024
_DEFAULT_MAX_ENTRIES = 1000
_DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
_DEFAULT_MAX_RATIO = 100.0


class ArchiveExtractionError(ValidationMoonError):
    """Arsip tidak aman atau melanggar batas ekstraksi."""


def _validate_member_name(name: str) -> PurePosixPath:
    if not name or "\x00" in name:
        raise ArchiveExtractionError("Nama entry arsip kosong atau mengandung NUL.")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or (
        len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha()
    ):
        raise ArchiveExtractionError(f"Path absolut tidak diizinkan: {name}")
    path = PurePosixPath(normalized)
    if any(part == ".." for part in path.parts):
        raise ArchiveExtractionError(f"Path traversal ditolak: {name}")
    parts = [part for part in path.parts if part not in ("", ".")]
    if not parts:
        raise ArchiveExtractionError(f"Nama entry arsip tidak valid: {name}")
    return PurePosixPath(*parts)


def _ensure_safe_parent(dest_root: Path, target: Path) -> None:
    if not target.resolve(strict=False).is_relative_to(dest_root):
        raise ArchiveExtractionError(f"Target keluar dari direktori ekstraksi: {target}")
    current = target.parent
    while current != dest_root:
        if current.is_symlink():
            raise ArchiveExtractionError(f"Symlink pada path ekstraksi: {current}")
        if not current.exists():
            current = current.parent
            continue
        current = current.parent
    if target.is_symlink():
        raise ArchiveExtractionError(f"Target ekstraksi adalah symlink: {target}")


def _open_target(dest_root: Path, target: Path) -> None:
    _ensure_safe_parent(dest_root, target)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ArchiveExtractionError(f"Gagal membuat direktori {target.parent}: {exc}") from exc
    _ensure_safe_parent(dest_root, target)


def _copy_limited(
    source: object,
    target: Path,
    dest_root: Path,
    *,
    max_file_bytes: int,
    remaining_total: int,
) -> int:
    written = 0
    _open_target(dest_root, target)
    try:
        with target.open("wb") as handle:
            while True:
                chunk = source.read(_CHUNK_SIZE)  # pyright: ignore[reportAttributeAccessIssue]
                if not chunk:
                    break
                if not isinstance(chunk, bytes):
                    chunk = bytes(chunk)
                written += len(chunk)
                if written > max_file_bytes:
                    raise ArchiveExtractionError(
                        f"File {target.name} melebihi batas ukuran {max_file_bytes} byte."
                    )
                if written > remaining_total:
                    raise ArchiveExtractionError("Total ukuran ekstraksi melebihi batas.")
                handle.write(chunk)
    except ArchiveExtractionError:
        target.unlink(missing_ok=True)
        raise
    except (OSError, EOFError, zipfile.BadZipFile, tarfile.TarError) as exc:
        target.unlink(missing_ok=True)
        raise ArchiveExtractionError(f"Gagal mengekstrak {target.name}: {exc}") from exc
    return written


def _extract_zip(
    archive: Path,
    dest_root: Path,
    *,
    max_entries: int,
    max_total_bytes: int,
    max_file_bytes: int,
    max_ratio: float,
) -> None:
    try:
        with zipfile.ZipFile(archive) as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                raise ArchiveExtractionError(
                    f"Jumlah entry {len(infos)} melebihi batas {max_entries}."
                )
            declared_total = 0
            planned: list[tuple[zipfile.ZipInfo, Path, bool]] = []
            for info in infos:
                rel = _validate_member_name(info.filename)
                target = dest_root / Path(*rel.parts)
                _ensure_safe_parent(dest_root, target)
                mode = (info.external_attr >> 16) & 0o170000
                is_dir = info.is_dir() or info.filename.endswith("/")
                if mode == stat.S_IFLNK:
                    raise ArchiveExtractionError(
                        f"Symlink tidak diizinkan dalam arsip: {info.filename}"
                    )
                if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ArchiveExtractionError(
                        f"Tipe entry arsip tidak diizinkan: {info.filename}"
                    )
                if info.flag_bits & 0x1:
                    raise ArchiveExtractionError(f"Entry terenkripsi ditolak: {info.filename}")
                if is_dir:
                    planned.append((info, target, True))
                    continue
                if info.file_size > max_file_bytes:
                    raise ArchiveExtractionError(
                        f"Entry {info.filename} melebihi batas ukuran file."
                    )
                ratio = info.file_size / max(info.compress_size, 1)
                if info.file_size > 0 and ratio > max_ratio:
                    raise ArchiveExtractionError(
                        f"Rasio kompresi {info.filename} ({ratio:.1f}) melebihi batas."
                    )
                declared_total += info.file_size
                if declared_total > max_total_bytes:
                    raise ArchiveExtractionError("Total ukuran arsip melebihi batas.")
                planned.append((info, target, False))
            extracted_total = 0
            for info, target, is_dir in planned:
                if is_dir:
                    _open_target(dest_root, target)
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                remaining = max_total_bytes - extracted_total
                with zf.open(info) as source:
                    written = _copy_limited(
                        source,
                        target,
                        dest_root,
                        max_file_bytes=max_file_bytes,
                        remaining_total=remaining,
                    )
                extracted_total += written
    except ArchiveExtractionError:
        raise
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ArchiveExtractionError(f"Arsip zip tidak valid: {archive.name}: {exc}") from exc


def _extract_tar(
    archive: Path,
    dest_root: Path,
    *,
    max_entries: int,
    max_total_bytes: int,
    max_file_bytes: int,
    max_ratio: float,
) -> None:
    try:
        with tarfile.open(archive, mode="r:*") as tf:
            members = tf.getmembers()
            if len(members) > max_entries:
                raise ArchiveExtractionError(
                    f"Jumlah entry {len(members)} melebihi batas {max_entries}."
                )
            archive_size = max(archive.stat().st_size, 1)
            declared_total = 0
            planned: list[tuple[tarfile.TarInfo, Path, bool]] = []
            for member in members:
                rel = _validate_member_name(member.name)
                target = dest_root / Path(*rel.parts)
                _ensure_safe_parent(dest_root, target)
                if member.issym() or member.islnk():
                    raise ArchiveExtractionError(
                        f"Hardlink/symlink tidak diizinkan dalam arsip: {member.name}"
                    )
                if member.isdir():
                    planned.append((member, target, True))
                    continue
                if not member.isfile():
                    raise ArchiveExtractionError(f"Tipe entry tar tidak diizinkan: {member.name}")
                if member.size > max_file_bytes:
                    raise ArchiveExtractionError(f"Entry {member.name} melebihi batas ukuran file.")
                declared_total += member.size
                if declared_total > max_total_bytes:
                    raise ArchiveExtractionError("Total ukuran arsip melebihi batas.")
                if declared_total / archive_size > max_ratio:
                    raise ArchiveExtractionError("Rasio dekompresi arsip tar melebihi batas.")
                planned.append((member, target, False))
            extracted_total = 0
            for member, target, is_dir in planned:
                if is_dir:
                    _open_target(dest_root, target)
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                source = tf.extractfile(member)
                if source is None:
                    raise ArchiveExtractionError(f"Tidak dapat membaca entry tar: {member.name}")
                with source:
                    written = _copy_limited(
                        source,
                        target,
                        dest_root,
                        max_file_bytes=max_file_bytes,
                        remaining_total=max_total_bytes - extracted_total,
                    )
                extracted_total += written
                if extracted_total / archive_size > max_ratio:
                    target.unlink(missing_ok=True)
                    raise ArchiveExtractionError("Rasio dekompresi arsip tar melebihi batas.")
    except ArchiveExtractionError:
        raise
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise ArchiveExtractionError(f"Arsip tar tidak valid: {archive.name}: {exc}") from exc


def extract_archive(
    archive_path: Path,
    destination_dir: Path,
    *,
    max_entries: int = _DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = _DEFAULT_MAX_TOTAL_BYTES,
    max_file_bytes: int | None = None,
    max_compression_ratio: float = _DEFAULT_MAX_RATIO,
) -> list[Path]:
    """Ekstrak arsip zip/tar ke direktori tujuan dengan batas keamanan.

    Menolak path traversal, path absolut, symlink/hardlink/device, entry
    terenkripsi, jumlah entry berlebih, rasio kompresi berlebih, dan ukuran
    total/file yang melebihi batas.

    Args:
        archive_path: Path arsip zip atau tar (termasuk tar terkompresi).
        destination_dir: Direktori tujuan ekstraksi.
        max_entries: Jumlah entry maksimum.
        max_total_bytes: Total byte hasil ekstraksi maksimum.
        max_file_bytes: Batas per file; default sama dengan ``max_total_bytes``.
        max_compression_ratio: Rasio hasil/terkompresi maksimum.

    Returns:
        Daftar path file yang diekstrak.

    Raises:
        ArchiveExtractionError: Arsip tidak aman, rusak, atau melebihi batas.
        ValidationMoonError: Argumen batas tidak valid.

    Examples:
        >>> extract_archive.__name__
        'extract_archive'

    """
    if max_entries < 1 or max_total_bytes < 1 or max_compression_ratio <= 0:
        raise ValidationMoonError("Batas ekstraksi arsip harus positif.")
    per_file = max_file_bytes if max_file_bytes is not None else max_total_bytes
    if per_file < 1:
        raise ValidationMoonError("max_file_bytes harus positif.")
    source = Path(archive_path)
    if not source.is_file():
        raise ArchiveExtractionError(f"Arsip tidak ditemukan: {source}")
    destination_dir.mkdir(parents=True, exist_ok=True)
    dest_root = destination_dir.resolve()
    before = {p for p in dest_root.rglob("*") if p.is_file()}
    if zipfile.is_zipfile(source):
        _extract_zip(
            source,
            dest_root,
            max_entries=max_entries,
            max_total_bytes=max_total_bytes,
            max_file_bytes=per_file,
            max_ratio=max_compression_ratio,
        )
    elif tarfile.is_tarfile(source):
        _extract_tar(
            source,
            dest_root,
            max_entries=max_entries,
            max_total_bytes=max_total_bytes,
            max_file_bytes=per_file,
            max_ratio=max_compression_ratio,
        )
    else:
        raise ArchiveExtractionError(f"Format arsip tidak dikenal: {source.name}")
    after = {p for p in dest_root.rglob("*") if p.is_file()}
    return sorted(after - before)
