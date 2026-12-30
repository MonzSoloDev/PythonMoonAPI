"""Escape input pengguna sesuai ``parse_mode`` Telegram (BOT-13)."""

from __future__ import annotations

import html
from enum import StrEnum

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["ParseMode", "escape_telegram", "escape_user_input"]

_MARKDOWN_V2_SPECIAL = frozenset("\\_*[]()~`>#+-=|{}.!")


class ParseMode(StrEnum):
    """Mode parsing teks Telegram yang didukung."""

    HTML = "HTML"
    MARKDOWN_V2 = "MarkdownV2"


def _normalize_parse_mode(parse_mode: ParseMode | str) -> ParseMode:
    if isinstance(parse_mode, ParseMode):
        return parse_mode
    normalized = parse_mode.strip().lower().replace("_", "")
    if normalized == "html":
        return ParseMode.HTML
    if normalized == "markdownv2":
        return ParseMode.MARKDOWN_V2
    raise ValidationMoonError(f"parse_mode {parse_mode!r} tidak didukung.")


def escape_telegram(text: str, parse_mode: ParseMode | str) -> str:
    """Escape teks pengguna untuk mode parsing Telegram.

    Pada HTML, ``<``, ``>``, dan ``&`` di-escape. Pada MarkdownV2, seluruh
    karakter reserved di-escape dengan backslash.

    Args:
        text: Teks mentah dari pengguna.
        parse_mode: :class:`ParseMode` atau string ``HTML``/``MarkdownV2``.

    Returns:
        Teks aman untuk dimasukkan ke pesan Telegram.

    Raises:
        ValidationMoonError: Bila ``parse_mode`` tidak didukung.

    Examples:
        >>> escape_telegram("<b>x</b>", ParseMode.HTML)
        '&lt;b&gt;x&lt;/b&gt;'
        >>> escape_telegram("a.b!", ParseMode.MARKDOWN_V2)
        'a\\.b\\!'

    """
    mode = _normalize_parse_mode(parse_mode)
    if mode is ParseMode.HTML:
        return html.escape(text, quote=False)
    pieces: list[str] = []
    for char in text:
        if char in _MARKDOWN_V2_SPECIAL:
            pieces.append("\\")
        pieces.append(char)
    return "".join(pieces)


def escape_user_input(text: str, parse_mode: ParseMode | str) -> str:
    """Alias eksplisit :func:`escape_telegram` untuk input pengguna."""
    return escape_telegram(text, parse_mode)
