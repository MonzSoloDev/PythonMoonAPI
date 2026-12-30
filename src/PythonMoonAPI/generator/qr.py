"""Pembuatan QR code dengan error correction tinggi dan encoder PNG mandiri."""

from __future__ import annotations

import struct
import zlib

import qrcode
from qrcode import constants as qr_constants
from qrcode.exceptions import DataOverflowError

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["generate_qr_png", "qr_matrix"]

_ALLOWED_ERROR_CORRECTION = frozenset({qr_constants.ERROR_CORRECT_Q, qr_constants.ERROR_CORRECT_H})


def _validate_qr_arguments(
    data: str,
    error_correction: int,
    border: int,
) -> None:
    if not isinstance(data, str) or not data:
        raise ValidationMoonError("data QR harus string tidak kosong")
    if isinstance(error_correction, bool) or error_correction not in _ALLOWED_ERROR_CORRECTION:
        raise ValidationMoonError("error_correction harus Q atau H")
    if isinstance(border, bool) or not isinstance(border, int) or border < 0:
        raise ValidationMoonError("border harus bilangan bulat >= 0")


def _build_matrix(data: str, error_correction: int, border: int) -> list[list[bool]]:
    _validate_qr_arguments(data, error_correction, border)
    qr = qrcode.QRCode(
        version=None,
        error_correction=error_correction,
        box_size=1,
        border=border,
    )
    qr.add_data(data)
    try:
        qr.make(fit=True)
    except (DataOverflowError, ValueError) as exc:
        raise ValidationMoonError("data terlalu panjang untuk QR code") from exc
    return [[bool(cell) for cell in row] for row in qr.get_matrix()]


def qr_matrix(
    data: str,
    *,
    error_correction: int = qr_constants.ERROR_CORRECT_H,
    border: int = 4,
) -> list[list[bool]]:
    """Bangun matriks modul QR (termasuk quiet zone) dengan koreksi error tinggi.

    Args:
        data: Teks yang dienkode.
        error_correction: Level koreksi error; hanya ``Q`` atau ``H`` (default ``H``).
        border: Jumlah modul quiet zone di setiap sisi.

    Returns:
        Matriks boolean ``True`` untuk modul gelap.

    Raises:
        ValidationMoonError: Data kosong, level tidak cukup tinggi, border
            negatif, atau data melebihi kapasitas QR.

    Examples:
        >>> matrix = qr_matrix("hello")
        >>> len(matrix) == len(matrix[0])
        True

    """
    return _build_matrix(data, error_correction, border)


def _png_chunk(chunk_type: bytes, payload: bytes) -> bytes:
    body = chunk_type + payload
    return struct.pack(">I", len(payload)) + body + struct.pack(">I", zlib.crc32(body))


def _matrix_to_png(matrix: list[list[bool]], box_size: int) -> bytes:
    size = len(matrix)
    pixel_size = size * box_size
    rows = bytearray()
    for row in matrix:
        pixels = bytearray()
        for module in row:
            pixels.extend((0 if module else 255,) * box_size)
        packed_row = b"\x00" + bytes(pixels)
        rows.extend(packed_row * box_size)

    header = struct.pack(">IIBBBBB", pixel_size, pixel_size, 8, 0, 0, 0, 0)
    compressed = zlib.compress(bytes(rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", header)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def generate_qr_png(
    data: str,
    *,
    error_correction: int = qr_constants.ERROR_CORRECT_H,
    box_size: int = 10,
    border: int = 4,
) -> bytes:
    """Buat QR code PNG dengan error correction tinggi.

    Args:
        data: Teks yang dienkode.
        error_correction: Level koreksi error; hanya ``Q`` atau ``H`` (default ``H``).
        box_size: Ukuran tiap modul dalam piksel (>= 1).
        border: Jumlah modul quiet zone di setiap sisi (>= 0).

    Returns:
        Byte PNG grayscale yang valid.

    Raises:
        ValidationMoonError: Argumen tidak valid atau data melebihi kapasitas.

    Examples:
        >>> generate_qr_png("hello").startswith(b"\\x89PNG")
        True

    """
    if isinstance(box_size, bool) or not isinstance(box_size, int) or box_size < 1:
        raise ValidationMoonError("box_size harus bilangan bulat >= 1")
    matrix = _build_matrix(data, error_correction, border)
    return _matrix_to_png(matrix, box_size)
