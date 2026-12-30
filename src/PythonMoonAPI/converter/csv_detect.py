"""Deteksi encoding dan delimiter CSV (CONV-08)."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass

import charset_normalizer

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["CsvDetectionResult", "detect_csv"]


@dataclass(frozen=True, slots=True)
class CsvDetectionResult:
    """Hasil deteksi encoding, delimiter, dan baris CSV."""

    encoding: str
    delimiter: str
    rows: list[list[str]]


def detect_csv(
    data: bytes,
    *,
    delimiters: str = ",;\t|",
) -> CsvDetectionResult:
    """Deteksi encoding dan delimiter dari byte CSV secara aman."""
    if not data:
        raise ValidationMoonError("Data CSV kosong.")
    if data.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
    else:
        match = charset_normalizer.from_bytes(data).best()
        encoding = match.encoding if match is not None else "utf-8"
        if encoding in ("ascii", "utf_8"):
            encoding = "utf-8"
        elif encoding == "cp1006":
            encoding = "cp1252"
        elif encoding == "cp1125":
            encoding = "latin-1"
        else:
            encoding = encoding.replace("_", "-")
    text = data.decode(encoding, errors="replace")
    sample = "\n".join(text.splitlines()[:20])
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=delimiters)
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = ","
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = [row for row in reader]
    return CsvDetectionResult(encoding=encoding, delimiter=delimiter, rows=rows)
