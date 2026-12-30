"""Koreksi orientasi EXIF gambar (CONV-05)."""

from __future__ import annotations

import io
from pathlib import Path
from typing import overload

from PIL import Image, ImageOps, UnidentifiedImageError

from PythonMoonAPI.core.errors import NotFoundError, ValidationMoonError

__all__ = ["fix_image_orientation"]


@overload
def fix_image_orientation(source: bytes, destination: None = None) -> bytes: ...


@overload
def fix_image_orientation(source: Path, destination: Path | None = None) -> Path: ...


def fix_image_orientation(
    source: Path | bytes,
    destination: Path | None = None,
) -> Path | bytes:
    """Terapkan orientasi EXIF pada gambar dan kembalikan bytes atau Path."""
    if isinstance(source, bytes):
        try:
            img_ctx = Image.open(io.BytesIO(source))
        except UnidentifiedImageError as exc:
            raise ValidationMoonError(f"Data gambar tidak valid: {exc}") from exc
        with img_ctx as img:
            fmt = img.format or "PNG"
            corrected = ImageOps.exif_transpose(img)
            out = io.BytesIO()
            corrected.save(out, format=fmt)
            data = out.getvalue()
            if destination is not None:
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
            return data
    target = source if destination is None else destination
    if not source.exists():
        raise NotFoundError(f"File gambar tidak ditemukan: {source}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with Image.open(source) as img:
        corrected = ImageOps.exif_transpose(img)
        corrected.save(target)
    return target
