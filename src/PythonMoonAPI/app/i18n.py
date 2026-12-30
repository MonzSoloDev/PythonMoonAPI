"""Dukungan internasionalisasi (i18n) berbasis gettext/Babel (APP-06)."""

from __future__ import annotations

import gettext
import re
from pathlib import Path
from typing import Any

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["Translator"]

_LOCALE_PATTERN = re.compile(r"^[A-Za-z]{2,3}(?:[_-][A-Za-z0-9]{2,8})*$")


class Translator:
    """Translator berbasis katalog .mo gettext dengan validasi locale ketat."""

    def __init__(
        self,
        localedir: Path,
        *,
        domain: str = "messages",
        default_locale: str = "en",
    ) -> None:
        self._localedir = localedir
        self._domain = domain
        self._default_locale = self._validate_locale(default_locale)
        self._cache: dict[str, gettext.NullTranslations] = {}

    def _validate_locale(self, locale: str) -> str:
        if not _LOCALE_PATTERN.match(locale):
            raise ValidationMoonError(f"Format locale tidak valid: {locale!r}")
        return locale

    def _get_translation(self, locale: str) -> gettext.NullTranslations:
        if locale not in self._cache:
            self._cache[locale] = gettext.translation(
                self._domain,
                localedir=str(self._localedir),
                languages=[locale],
                fallback=True,
            )
        return self._cache[locale]

    def translate(self, message: str, *, locale: str | None = None, **kwargs: Any) -> str:
        """Terjemahkan pesan untuk locale tertentu dan format placeholder jika ada."""
        target = self._default_locale if locale is None else self._validate_locale(locale)
        translated = self._get_translation(target).gettext(message)
        if kwargs:
            try:
                return translated.format(**kwargs)
            except (KeyError, IndexError, ValueError) as exc:
                raise ValidationMoonError(
                    f"Parameter format terjemahan tidak lengkap atau tidak valid: {exc}"
                ) from exc
        if "{" in translated and "}" in translated:
            # Cek apakah masih ada placeholder yang belum diisi.
            try:
                translated.format()
            except (KeyError, IndexError, ValueError) as exc:
                raise ValidationMoonError(
                    f"Placeholder terjemahan membutuhkan argumen: {exc}"
                ) from exc
        return translated
