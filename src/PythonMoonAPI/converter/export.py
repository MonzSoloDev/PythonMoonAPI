"""Ekspor CSV dan Excel yang aman dari formula injection dan menjaga nol di depan (CONV-11, CONV-12)."""

from __future__ import annotations

import csv
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

import openpyxl

__all__ = [
    "export_csv",
    "export_excel",
    "sanitize_formula_value",
    "write_csv_safe",
    "write_excel_safe",
]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_formula_value(value: Any) -> str:
    """Cegah formula injection pada nilai string sebelum diekspor ke CSV/Excel."""
    text = str(value)
    stripped = text.lstrip()
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        return f"'{text}"
    return text


def write_csv_safe(destination: Path | TextIO, rows: Sequence[Sequence[Any]]) -> Path | None:
    """Ekspor baris ke CSV dengan sanitasi formula dan mempertahankan nol di depan."""
    if isinstance(destination, Path):
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            for row in rows:
                writer.writerow([sanitize_formula_value(cell) for cell in row])
        return destination
    writer = csv.writer(destination)
    for row in rows:
        writer.writerow([sanitize_formula_value(cell) for cell in row])
    return None


def write_excel_safe(
    destination: Path,
    rows: Sequence[Sequence[Any]],
    *,
    sheet_name: str = "Sheet1",
) -> Path:
    """Ekspor baris ke Excel sebagai teks eksplisit agar nol di depan tetap terjaga."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    try:
        ws = wb.active
        assert ws is not None
        ws.title = sheet_name
        for r_idx, row in enumerate(rows, start=1):
            for c_idx, cell_val in enumerate(row, start=1):
                if isinstance(cell_val, (int, float)) and not isinstance(cell_val, bool):
                    ws.cell(row=r_idx, column=c_idx, value=cell_val)
                else:
                    cell = ws.cell(row=r_idx, column=c_idx, value=sanitize_formula_value(cell_val))
                    cell.number_format = "@"
        wb.save(destination)
    finally:
        wb.close()
    return destination


export_csv = write_csv_safe
export_excel = write_excel_safe
