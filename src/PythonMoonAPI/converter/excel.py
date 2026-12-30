"""Pembacaan dan penyalinan workbook Excel dengan mempertahankan formula dan nilai (CONV-03)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import openpyxl
from openpyxl.utils.exceptions import InvalidFileException

from PythonMoonAPI.core.errors import NotFoundError, ValidationMoonError

__all__ = ["ExcelCell", "ExcelSheet", "ExcelWorkbook", "copy_excel_formulas", "read_excel"]


@dataclass(frozen=True, slots=True)
class ExcelCell:
    """Representasi sel Excel beserta koordinat, formula, dan nilai cached-nya."""

    coordinate: str
    formula: str | None
    value: Any
    cached_value: Any = None


@dataclass(frozen=True, slots=True)
class ExcelSheet:
    """Representasi satu sheet Excel."""

    name: str
    rows: tuple[tuple[ExcelCell, ...], ...]


@dataclass(frozen=True, slots=True)
class ExcelWorkbook:
    """Representasi workbook Excel."""

    sheets: tuple[ExcelSheet, ...]


def read_excel(path: Path) -> ExcelWorkbook:
    """Baca workbook Excel dengan mempertahankan formula dan cached value."""
    try:
        wb_formulas = openpyxl.load_workbook(path, data_only=False)
        wb_values = openpyxl.load_workbook(path, data_only=True)
    except FileNotFoundError as exc:
        raise NotFoundError(f"File Excel tidak ditemukan: {path}") from exc
    except (InvalidFileException, OSError, TypeError) as exc:
        raise ValidationMoonError(f"File Excel tidak valid: {exc}") from exc
    try:
        sheets: list[ExcelSheet] = []
        for sheet_name in wb_formulas.sheetnames:
            ws_f = wb_formulas[sheet_name]
            ws_v = wb_values[sheet_name]
            rows: list[tuple[ExcelCell, ...]] = []
            for row_f, row_v in zip(ws_f.iter_rows(), ws_v.iter_rows(), strict=True):
                cells: list[ExcelCell] = []
                for cell_f, cell_v in zip(row_f, row_v, strict=True):
                    f_val = cell_f.value
                    v_val = cell_v.value
                    if isinstance(f_val, str) and f_val.startswith("="):
                        cells.append(
                            ExcelCell(
                                coordinate=cell_f.coordinate,
                                formula=f_val,
                                value=None,
                                cached_value=v_val,
                            )
                        )
                    else:
                        cells.append(
                            ExcelCell(
                                coordinate=cell_f.coordinate,
                                formula=None,
                                value=v_val if v_val is not None else f_val,
                                cached_value=v_val if v_val is not None else f_val,
                            )
                        )
                rows.append(tuple(cells))
            sheets.append(ExcelSheet(name=sheet_name, rows=tuple(rows)))
        return ExcelWorkbook(sheets=tuple(sheets))
    finally:
        wb_formulas.close()
        wb_values.close()


def copy_excel_formulas(source: Path, destination: Path) -> Path:
    """Salin workbook Excel dengan mempertahankan formula."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.load_workbook(source, data_only=False)
    try:
        wb.save(destination)
    finally:
        wb.close()
    return destination
