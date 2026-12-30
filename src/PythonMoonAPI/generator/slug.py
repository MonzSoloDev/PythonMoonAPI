"""Pembuatan slug dengan normalisasi Unicode dan penanganan unik."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Collection

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["slugify", "unique_slug"]

_TRANSLITERATION = str.maketrans(
    {
        "ß": "ss",
        "æ": "ae",
        "œ": "oe",
        "ø": "o",
        "ł": "l",
        "đ": "d",
        "ð": "d",
        "þ": "th",
        "ı": "i",
    }
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _validate_max_length(max_length: int) -> None:
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 1:
        raise ValidationMoonError("max_length harus bilangan bulat >= 1")


def slugify(text: str, *, max_length: int = 80) -> str:
    """Ubah teks menjadi slug ASCII huruf kecil dengan normalisasi NFKD.

    Args:
        text: Teks sumber.
        max_length: Panjang maksimum slug.

    Returns:
        Slug huruf kecil yang hanya berisi ``a-z``, ``0-9``, dan tanda hubung;
        string kosong bila tidak ada karakter yang tersisa.

    Raises:
        ValidationMoonError: Tipe teks salah atau ``max_length`` < 1.

    Examples:
        >>> slugify("Café Münster")
        'cafe-munster'

    """
    if not isinstance(text, str):
        raise ValidationMoonError("text harus string")
    _validate_max_length(max_length)
    normalized = unicodedata.normalize("NFKD", text.casefold().translate(_TRANSLITERATION))
    ascii_text = normalized.encode("ascii", "ignore").decode("ascii")
    slug = _NON_ALNUM_RE.sub("-", ascii_text.lower()).strip("-")
    if len(slug) > max_length:
        slug = slug[:max_length].rstrip("-")
    return slug


def unique_slug(
    text: str,
    existing: Collection[str] | Callable[[str], bool],
    *,
    max_length: int = 80,
) -> str:
    """Buat slug yang belum dipakai dengan suffix numerik ``-2``, ``-3``, dst.

    Args:
        text: Teks sumber.
        existing: Koleksi slug yang sudah dipakai atau callable predikat
            ``taken(candidate) -> bool``.
        max_length: Panjang maksimum slug termasuk suffix.

    Returns:
        Slug unik yang belum ada di ``existing``.

    Raises:
        ValidationMoonError: ``max_length`` tidak cukup untuk suffix unik atau
            argumen tidak valid.

    Examples:
        >>> unique_slug("Hello World", {"hello-world"})
        'hello-world-2'

    """
    _validate_max_length(max_length)
    if isinstance(existing, str):
        raise ValidationMoonError("existing tidak boleh berupa string tunggal")
    if callable(existing):
        is_taken = existing
    else:
        taken = set(existing)
        is_taken = lambda candidate: candidate in taken

    base = slugify(text, max_length=max_length) or "item"
    if not is_taken(base):
        return base

    counter = 2
    while True:
        suffix = f"-{counter}"
        if len(suffix) >= max_length:
            raise ValidationMoonError("max_length terlalu kecil untuk suffix unik")
        prefix = base[: max_length - len(suffix)].rstrip("-")
        if not prefix:
            fallback = "item"[: max_length - len(suffix)].rstrip("-")
            if not fallback:
                raise ValidationMoonError("max_length terlalu kecil untuk suffix unik")
            prefix = fallback
        candidate = f"{prefix}{suffix}"
        if not is_taken(candidate):
            return candidate
        counter += 1
