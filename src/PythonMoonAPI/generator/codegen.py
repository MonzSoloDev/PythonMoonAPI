"""Generator identifier dan kode dataclass Python yang valid serta deterministik."""

from __future__ import annotations

import ast
import keyword
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = [
    "CodeField",
    "IdentifierStyle",
    "generate_dataclass_code",
    "is_valid_identifier",
    "to_identifier",
]

_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_WORD_RE = re.compile(r"[a-z0-9]+")


class IdentifierStyle(str, Enum):
    """Gaya penamaan identifier Python yang didukung."""

    SNAKE = "snake"
    CAMEL = "camel"
    PASCAL = "pascal"
    SCREAMING_SNAKE = "screaming_snake"


def is_valid_identifier(value: str) -> bool:
    """Periksa apakah nilai adalah identifier Python yang valid dan bukan keyword.

    Args:
        value: Kandidat identifier.

    Returns:
        ``True`` bila valid sebagai nama variabel/kelas Python.

    Examples:
        >>> is_valid_identifier("class")
        False
        >>> is_valid_identifier("class_")
        True

    """
    return isinstance(value, str) and value.isidentifier() and not keyword.iskeyword(value)


def _split_words(raw: str) -> list[str]:
    normalized = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode("ascii")
    separated = _CAMEL_BOUNDARY_RE.sub(" ", normalized)
    return _WORD_RE.findall(separated.lower())


def to_identifier(
    raw: str,
    *,
    style: IdentifierStyle = IdentifierStyle.SNAKE,
    fallback: str = "value",
) -> str:
    """Ubah teks bebas menjadi identifier Python yang valid.

    Args:
        raw: Teks sumber.
        style: Gaya penamaan yang diinginkan.
        fallback: Identifier valid yang dipakai bila ``raw`` tidak menyisakan
            karakter alfanumerik.

    Returns:
        Identifier Python valid yang bukan keyword.

    Raises:
        ValidationMoonError: Argumen tidak valid atau fallback bukan identifier valid.

    Examples:
        >>> to_identifier("123 foo-bar")
        '_123_foo_bar'
        >>> to_identifier("class")
        'class_'

    """
    if not isinstance(raw, str):
        raise ValidationMoonError("raw harus string")
    if not isinstance(style, IdentifierStyle):
        try:
            style = IdentifierStyle(style)
        except ValueError as exc:
            raise ValidationMoonError("style identifier tidak dikenal") from exc
    if not isinstance(fallback, str) or not is_valid_identifier(fallback):
        raise ValidationMoonError("fallback harus identifier Python valid")

    words = _split_words(raw)
    if not words:
        words = _split_words(fallback) or [fallback]
    if style is IdentifierStyle.SNAKE:
        identifier = "_".join(words)
    elif style is IdentifierStyle.SCREAMING_SNAKE:
        identifier = "_".join(word.upper() for word in words)
    elif style is IdentifierStyle.PASCAL:
        identifier = "".join(word.capitalize() for word in words)
    else:
        identifier = words[0] + "".join(word.capitalize() for word in words[1:])

    if not identifier or identifier[0].isdigit():
        identifier = f"_{identifier}"
    if keyword.iskeyword(identifier):
        identifier = f"{identifier}_"
    if not is_valid_identifier(identifier):
        raise ValidationMoonError("gagal membentuk identifier Python yang valid")
    return identifier


@dataclass(frozen=True)
class CodeField:
    """Definisi field dataclass.

    Attributes:
        name: Nama field sumber (akan dinormalisasi menjadi identifier snake_case).
        type_name: Ekspresi anotasi tipe Python yang valid.
        default: Ekspresi default Python opsional.

    """

    name: str
    type_name: str = "str"
    default: str | None = None


def _validate_annotation(type_name: str, default: str | None) -> None:
    if not isinstance(type_name, str) or not type_name.strip():
        raise ValidationMoonError("type_name harus string tidak kosong")
    if "\n" in type_name or "\r" in type_name:
        raise ValidationMoonError("type_name tidak boleh mengandung baris baru")
    source = f"_value: {type_name}"
    if default is not None:
        if not isinstance(default, str) or not default:
            raise ValidationMoonError("default harus string tidak kosong")
        if "\n" in default or "\r" in default:
            raise ValidationMoonError("default tidak boleh mengandung baris baru")
        source = f"{source} = {default}"
    try:
        tree = ast.parse(source, mode="exec")
    except SyntaxError as exc:
        raise ValidationMoonError("anotasi atau default bukan sintaks Python yang valid") from exc
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.AnnAssign):
        raise ValidationMoonError("anotasi atau default bukan ekspresi Python yang valid")


def _normalize_fields(
    fields: Sequence[CodeField | tuple[str, str] | tuple[str, str, str | None]],
) -> list[tuple[str, str, str | None]]:
    normalized: list[tuple[str, str, str | None]] = []
    seen: set[str] = set()
    for item in fields:
        if isinstance(item, CodeField):
            name, type_name, default = item.name, item.type_name, item.default
        elif isinstance(item, tuple):
            if len(item) == 2:
                raw_name, raw_type = item
                name, type_name, default = raw_name, raw_type, None
            elif len(item) == 3:
                name, type_name, default = item
            else:
                raise ValidationMoonError("tuple field harus berisi 2 atau 3 elemen")
            if not all(isinstance(value, str) for value in (name, type_name)):
                raise ValidationMoonError("nama dan tipe field harus string")
            if default is not None and not isinstance(default, str):
                raise ValidationMoonError("default field harus string atau None")
        else:
            raise ValidationMoonError("field harus CodeField atau tuple")

        identifier = to_identifier(name, style=IdentifierStyle.SNAKE)
        if identifier in seen:
            raise ValidationMoonError(f"field duplikat setelah normalisasi: {identifier}")
        seen.add(identifier)
        _validate_annotation(type_name, default)
        normalized.append((identifier, type_name, default))
    return normalized


def generate_dataclass_code(
    class_name: str,
    fields: Sequence[CodeField | tuple[str, str] | tuple[str, str, str | None]],
    *,
    frozen: bool = True,
) -> str:
    """Hasilkan kode sumber dataclass Python yang deterministik dan valid.

    Args:
        class_name: Nama kelas yang harus sudah berupa identifier Python valid.
        fields: Urutan field berupa :class:`CodeField` atau tuple ``(nama, tipe)``
            / ``(nama, tipe, default)``.
        frozen: Gunakan ``@dataclass(frozen=True)``.

    Returns:
        Kode sumber Python yang berakhir dengan newline.

    Raises:
        ValidationMoonError: Nama kelas, field, anotasi, atau default tidak valid.

    Examples:
        >>> print(generate_dataclass_code("User", [("first name", "str")]))
        from __future__ import annotations
        <BLANKLINE>
        from dataclasses import dataclass
        <BLANKLINE>
        @dataclass(frozen=True)
        class User:
            first_name: str
        <BLANKLINE>

    """
    if not isinstance(class_name, str) or not is_valid_identifier(class_name):
        raise ValidationMoonError("class_name harus identifier Python yang valid")
    normalized = _normalize_fields(fields)

    lines = [
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass",
        "",
        "@dataclass(frozen=True)" if frozen else "@dataclass",
        f"class {class_name}:",
    ]
    if normalized:
        for identifier, type_name, default in normalized:
            suffix = f" = {default}" if default is not None else ""
            lines.append(f"    {identifier}: {type_name}{suffix}")
    else:
        lines.append("    pass")
    return "\n".join(lines) + "\n"
