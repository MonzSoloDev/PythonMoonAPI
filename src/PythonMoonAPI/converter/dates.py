"""Parsing tanggal ambigu secara eksplisit (CONV-04)."""

from __future__ import annotations

from datetime import date

from dateutil import parser as dateutil_parser

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["parse_date"]


def parse_date(
    value: str,
    *,
    dayfirst: bool,
    yearfirst: bool = False,
) -> date:
    """Parse string tanggal dengan kebijakan ambiguitas eksplisit (dayfirst wajib)."""
    text = value.strip()
    if not text:
        raise ValidationMoonError("String tanggal tidak boleh kosong.")
    try:
        return date.fromisoformat(text)
    except ValueError:
        pass
    try:
        parsed = dateutil_parser.parse(text, dayfirst=dayfirst, yearfirst=yearfirst)
    except (ValueError, OverflowError) as exc:
        raise ValidationMoonError(f"Tanggal tidak valid: {value!r}") from exc
    return parsed.date()
