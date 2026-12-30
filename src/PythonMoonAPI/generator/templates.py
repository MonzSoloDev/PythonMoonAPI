"""Render template HTML/XML dengan autoescape untuk seluruh nilai."""

from __future__ import annotations

import html
import string
from collections.abc import Mapping
from xml.sax.saxutils import escape as xml_escape

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["render_html", "render_xml"]

_XML_ENTITIES = {'"': "&quot;", "'": "&apos;"}


def _render(
    template: str,
    context: Mapping[str, object],
    escaper: object,
) -> str:
    if not isinstance(template, str):
        raise ValidationMoonError("template harus string")
    if not isinstance(context, Mapping):
        raise ValidationMoonError("context harus mapping")
    escaped: dict[str, str] = {}
    for key, value in context.items():
        if not isinstance(key, str):
            raise ValidationMoonError("kunci context harus string")
        if callable(escaper):
            escaped[key] = str(escaper(str(value)))
        else:
            raise ValidationMoonError("escaper tidak valid")
    try:
        return string.Template(template).substitute(escaped)
    except KeyError as exc:
        raise ValidationMoonError(f"placeholder tidak ditemukan: {exc.args[0]}") from exc
    except ValueError as exc:
        raise ValidationMoonError("sintaks template tidak valid") from exc


def render_html(template: str, context: Mapping[str, object]) -> str:
    """Render template ``$name``/``${name}`` dengan escape HTML pada semua nilai.

    Args:
        template: Template tepercaya dengan placeholder :class:`string.Template`.
        context: Nilai yang akan di-escape dengan ``html.escape(quote=True)``.

    Returns:
        HTML hasil render dengan nilai ter-escape.

    Raises:
        ValidationMoonError: Placeholder hilang/tidak valid atau argumen salah.

    Examples:
        >>> render_html("<p>$name</p>", {"name": "<b>"})
        '<p>&lt;b&gt;</p>'

    """
    return _render(template, context, lambda value: html.escape(value, quote=True))


def render_xml(template: str, context: Mapping[str, object]) -> str:
    """Render template ``$name``/``${name}`` dengan escape XML pada semua nilai.

    Args:
        template: Template tepercaya dengan placeholder :class:`string.Template`.
        context: Nilai yang akan di-escape termasuk kutip tunggal dan ganda.

    Returns:
        XML hasil render dengan nilai ter-escape.

    Raises:
        ValidationMoonError: Placeholder hilang/tidak valid atau argumen salah.

    Examples:
        >>> render_xml("<x>$v</x>", {"v": "a&b"})
        '<x>a&amp;b</x>'

    """
    return _render(
        template,
        context,
        lambda value: xml_escape(value, _XML_ENTITIES),
    )
