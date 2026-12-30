"""Konversi Markdown ke HTML aman menggunakan nh3 (CONV-09)."""

from __future__ import annotations

import re

import markdown
import nh3

__all__ = ["markdown_to_safe_html"]

_BLOCKQUOTE_P_RE = re.compile(r"<blockquote>\s*<p>(.*?)</p>\s*</blockquote>", re.DOTALL)


_ALLOWED_TAGS = nh3.ALLOWED_TAGS - {"img"}


def markdown_to_safe_html(
    text: str,
    *,
    allowed_tags: set[str] | frozenset[str] | None = None,
) -> str:
    """Render Markdown menjadi HTML lalu sanitasi dengan nh3."""
    raw_html = markdown.markdown(text, extensions=["tables", "fenced_code"])
    tags = _ALLOWED_TAGS if allowed_tags is None else set(allowed_tags)
    cleaned = nh3.clean(raw_html, tags=tags, link_rel="noopener noreferrer")
    return _BLOCKQUOTE_P_RE.sub(r"<blockquote>\1</blockquote>", cleaned)
