"""Parsing dan formatting angka sesuai locale menggunakan Babel (CONV-10)."""

from __future__ import annotations

from decimal import Decimal

from babel import Locale, UnknownLocaleError
from babel.numbers import NumberFormatError, format_decimal, get_group_symbol, parse_decimal

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["format_localized_number", "parse_localized_number"]


def _validate_locale(locale: str) -> Locale:
    try:
        return Locale.parse(locale)
    except (UnknownLocaleError, ValueError) as exc:
        raise ValidationMoonError(f"Locale tidak valid: {locale!r}") from exc


def parse_localized_number(text: str, locale: str) -> Decimal:
    """Parse string angka sesuai locale menjadi Decimal."""
    cleaned = text.strip()
    if not cleaned:
        raise ValidationMoonError("String angka tidak boleh kosong.")
    loc = _validate_locale(locale)
    group_sep = get_group_symbol(loc)
    if group_sep in ("\xa0", "\u202f") and " " in cleaned:
        cleaned = cleaned.replace(" ", group_sep)
    try:
        return parse_decimal(cleaned, locale=loc, strict=True)
    except NumberFormatError as exc:
        raise ValidationMoonError(f"Angka tidak valid untuk locale {locale}: {text!r}") from exc


def format_localized_number(value: Decimal | int | float, locale: str) -> str:
    """Format angka menjadi string sesuai locale."""
    loc = _validate_locale(locale)
    return format_decimal(value, locale=loc)
