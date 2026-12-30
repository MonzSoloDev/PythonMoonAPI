"""Ekstraksi arsip ZIP dan TAR yang aman dari path traversal, symlink, dan zip bomb (CONV-06, CONV-07)."""

from __future__ import annotations

import io
import os
import stat
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["ArchiveLimits", "safe_extract_tar", "safe_extract_zip"]


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    """Batas keamanan ekstraksi arsip untuk mencegah decompression bomb."""

    max_entries: int = 1000
    max_total_bytes: int = 100 * 1024 * 1024
    max_file_bytes: int = 50 * 1024 * 1024
    max_entry_bytes: int | None = None
    max_ratio: float = 100.0
    max_compression_ratio: float | None = None

    @property
    def effective_file_bytes(self) -> int:
        """Batas ukuran per entry yang efektif."""
        return self.max_entry_bytes if self.max_entry_bytes is not None else self.max_file_bytes

    @property
    def effective_ratio(self) -> float:
        """Batas rasio kompresi yang efektif."""
        return (
            self.max_compression_ratio if self.max_compression_ratio is not None else self.max_ratio
        )


def _validate_member_path(name: str, dest_root: Path) -> Path:
    if not name or "\x00" in name:
        raise ValidationMoonError(f"Nama entry arsip tidak valid: {name!r}")
    normalized = name.replace("\\", "/")
    pure = PurePosixPath(normalized)
    if pure.is_absolute() or normalized.startswith("/"):
        raise ValidationMoonError(f"Path absolut dalam arsip ditolak: {name!r}")
    if ".." in pure.parts:
        raise ValidationMoonError(f"Path traversal dalam arsip ditolak: {name!r}")
    target = (dest_root / Path(*pure.parts)).resolve()
    try:
        target.relative_to(dest_root.resolve())
    except ValueError as exc:
        raise ValidationMoonError(f"Entry arsip keluar dari direktori tujuan: {name!r}") from exc
    return target


def safe_extract_zip(
    archive: Path | bytes,
    destination: Path,
    limits: ArchiveLimits | None = None,
) -> list[Path]:
    """Ekstrak arsip ZIP dengan validasi path, symlink, duplikat, dan batas ukuran."""
    cfg = limits if limits is not None else ArchiveLimits()
    destination.mkdir(parents=True, exist_ok=True)
    dest_root = destination.resolve()
    extracted: list[Path] = []
    seen: set[Path] = set()
    total_bytes = 0

    source_arg: Path | io.BytesIO = io.BytesIO(archive) if isinstance(archive, bytes) else archive
    try:
        zf_ctx = zipfile.ZipFile(source_arg)
    except zipfile.BadZipFile as exc:
        raise ValidationMoonError(f"File ZIP tidak valid: {exc}") from exc
    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > cfg.max_entries:
            raise ValidationMoonError("Jumlah entry ZIP melebihi batas.")
        for info in infos:
            target = _validate_member_path(info.filename, dest_root)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValidationMoonError(f"Symlink dalam ZIP ditolak: {info.filename}")
            if info.is_dir() or info.filename.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            if target in seen:
                raise ValidationMoonError(f"Entry duplikat dalam ZIP ditolak: {info.filename}")
            seen.add(target)
            if info.file_size > cfg.effective_file_bytes:
                raise ValidationMoonError(f"Ukuran file ZIP melebihi batas: {info.filename}")
            if (
                info.compress_size > 0
                and (info.file_size / info.compress_size) > cfg.effective_ratio
            ):
                raise ValidationMoonError(f"Rasio kompresi ZIP melebihi batas: {info.filename}")
            total_bytes += info.file_size
            if total_bytes > cfg.max_total_bytes:
                raise ValidationMoonError("Total ukuran ekstraksi ZIP melebihi batas.")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while chunk := src.read(65536):
                    dst.write(chunk)
            extracted.append(target)
    return extracted


def safe_extract_tar(
    archive: Path | bytes,
    destination: Path,
    limits: ArchiveLimits | None = None,
) -> list[Path]:
    """Ekstrak arsip TAR dengan validasi path, symlink/hardlink, dan batas ukuran."""
    cfg = limits if limits is not None else ArchiveLimits()
    destination.mkdir(parents=True, exist_ok=True)
    dest_root = destination.resolve()
    extracted: list[Path] = []
    seen: set[Path] = set()
    total_bytes = 0

    try:
        if isinstance(archive, bytes):
            tar_ctx = tarfile.open(fileobj=io.BytesIO(archive), mode="r:*")
        else:
            tar_ctx = tarfile.open(archive, "r:*")
    except tarfile.TarError as exc:
        raise ValidationMoonError(f"File TAR tidak valid: {exc}") from exc
    archive_size = len(archive) if isinstance(archive, bytes) else archive.stat().st_size
    with tar_ctx as tf:
        members = tf.getmembers()
        if len(members) > cfg.max_entries:
            raise ValidationMoonError("Jumlah entry TAR melebihi batas.")
        for member in members:
            target = _validate_member_path(member.name, dest_root)
            if member.issym() or member.islnk():
                raise ValidationMoonError(f"Link dalam TAR ditolak: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isreg():
                raise ValidationMoonError(f"Tipe entry TAR tidak diizinkan: {member.name}")
            if target in seen:
                raise ValidationMoonError(f"Entry duplikat dalam TAR ditolak: {member.name}")
            seen.add(target)
            if member.size > cfg.effective_file_bytes:
                raise ValidationMoonError(f"Ukuran file TAR melebihi batas: {member.name}")
            total_bytes += member.size
            if total_bytes > cfg.max_total_bytes:
                raise ValidationMoonError("Total ukuran ekstraksi TAR melebihi batas.")
            if archive_size > 0 and (total_bytes / archive_size) > cfg.effective_ratio:
                raise ValidationMoonError("Rasio kompresi TAR melebihi batas.")
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                raise ValidationMoonError(f"Gagal membaca entry TAR: {member.name}")
            with src, target.open("wb") as dst:
                while chunk := src.read(65536):
                    dst.write(chunk)
            os.chmod(target, 0o644)
            extracted.append(target)
    return extracted
