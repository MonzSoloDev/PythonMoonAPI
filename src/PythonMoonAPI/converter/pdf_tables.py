"""Ekstraksi tabel PDF bergaris dan tidak beraturan menggunakan pdfplumber (CONV-01)."""

from __future__ import annotations

import io
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pdfplumber

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["PdfTable", "extract_pdf_tables"]


@dataclass(frozen=True, slots=True)
class PdfTable:
    """Representasi satu tabel hasil ekstraksi dari halaman PDF."""

    page_number: int
    rows: tuple[tuple[str, ...], ...]


def extract_pdf_tables(
    pdf_source: Path | bytes,
    *,
    strategy: str = "auto",
    pages: Sequence[int] | None = None,
) -> list[PdfTable]:
    """Ekstrak seluruh tabel dari file PDF dengan strategi lines atau text."""
    if strategy not in ("auto", "lines", "text"):
        raise ValidationMoonError(f"Strategi ekstraksi PDF tidak valid: {strategy!r}")
    tables: list[PdfTable] = []
    source: Path | io.BytesIO = (
        io.BytesIO(pdf_source) if isinstance(pdf_source, bytes) else pdf_source
    )
    try:
        pdf_ctx = pdfplumber.open(source)
    except Exception as exc:
        raise ValidationMoonError(f"File PDF tidak valid: {exc}") from exc
    with pdf_ctx as pdf:
        total_pages = len(pdf.pages)
        selected_pages = list(range(1, total_pages + 1)) if pages is None else list(pages)
        for page_idx in selected_pages:
            if page_idx < 1 or page_idx > total_pages:
                raise ValidationMoonError(f"Nomor halaman PDF tidak valid: {page_idx}")
            page = pdf.pages[page_idx - 1]
            if strategy == "lines":
                settings: dict[str, Any] = {
                    "vertical_strategy": "lines",
                    "horizontal_strategy": "lines",
                }
                extracted = page.extract_tables(table_settings=settings)
            elif strategy == "text":
                settings = {
                    "vertical_strategy": "text",
                    "horizontal_strategy": "text",
                }
                extracted = page.extract_tables(table_settings=settings)
            else:
                extracted = page.extract_tables()
                if not extracted:
                    extracted = page.extract_tables(
                        table_settings={
                            "vertical_strategy": "text",
                            "horizontal_strategy": "text",
                        }
                    )
            for raw_table in extracted:
                cleaned_rows = tuple(
                    row_tuple
                    for row in raw_table
                    if any(
                        row_tuple := tuple(
                            "" if cell is None else str(cell).strip() for cell in row
                        )
                    )
                )
                tables.append(PdfTable(page_number=page_idx, rows=cleaned_rows))
    return tables
