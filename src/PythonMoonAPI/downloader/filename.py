"""Sanitasi nama file dari header Content-Disposition dan input pengguna."""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import unquote

__all__ = ["filename_from_content_disposition", "sanitize_filename"]

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_WINDOWS_FORBIDDEN = re.compile(r'[<>:"|?*]')
_RESERVED_WINDOWS = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_EXT_STAR = re.compile(r"filename\*\s*=\s*([^;]+)", re.IGNORECASE)
_FILENAME = re.compile(r'filename\s*=\s*(?:"((?:\\.|[^"])*)"|([^;]*))', re.IGNORECASE)


def sanitize_filename(name: str, *, fallback: str = "download", max_length: int = 200) -> str:
    """Bersihkan nama file dari path traversal, karakter kontrol, dan nama terlarang.

    Args:
        name: Nama file mentah.
        fallback: Nama pengganti bila hasil kosong atau tidak valid.
        max_length: Panjang maksimum nama hasil dalam karakter.

    Returns:
        Nama file relatif yang aman dipakai di direktori tujuan.

    Examples:
        >>> sanitize_filename("../../etc/passwd")
        'passwd'
        >>> sanitize_filename("bad\\x00name.txt")
        'badname.txt'

    """
    if max_length < 1:
        raise ValueError("max_length harus >= 1")
    cleaned = unicodedata.normalize("NFC", name)
    cleaned = _CONTROL_CHARS.sub("", cleaned)
    # Ambil komponen terakhir dari path POSIX maupun Windows.
    cleaned = cleaned.replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = _WINDOWS_FORBIDDEN.sub("_", cleaned)
    cleaned = cleaned.strip().rstrip(" .")
    while cleaned.startswith("."):
        cleaned = cleaned[1:]
    cleaned = cleaned.strip().rstrip(" .")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = fallback
        cleaned = _CONTROL_CHARS.sub("", cleaned).replace("/", "_").replace("\\", "_")
        cleaned = _WINDOWS_FORBIDDEN.sub("_", cleaned).strip().rstrip(" .") or "download"
    stem_name = cleaned.split(".", 1)[0].upper()
    if stem_name in _RESERVED_WINDOWS:
        cleaned = f"_{cleaned}"
    if len(cleaned) > max_length:
        suffix = ""
        if "." in cleaned:
            candidate_suffix = "." + cleaned.rsplit(".", 1)[1]
            if 0 < len(candidate_suffix) < max_length // 2:
                suffix = candidate_suffix
                stem = cleaned[: -(len(candidate_suffix))]
            else:
                stem = cleaned
        else:
            stem = cleaned
        cleaned = stem[: max_length - len(suffix)].rstrip(" .") + suffix
        if not cleaned:
            cleaned = fallback[:max_length] or "download"
    return cleaned


def _decode_ext_value(raw: str) -> str | None:
    value = raw.strip().strip('"')
    if "''" not in value:
        return None
    charset, _, rest = value.partition("'")
    _language, _, encoded = rest.partition("'")
    if not charset:
        charset = "utf-8"
    try:
        return unquote(encoded, encoding=charset, errors="strict")
    except (LookupError, UnicodeDecodeError):
        try:
            return unquote(encoded, encoding="utf-8", errors="replace")
        except Exception:  # pragma: no cover - unquote jarang gagal
            return None


def filename_from_content_disposition(
    header: str | None, *, fallback: str | None = None
) -> str | None:
    """Ambil dan sanitasi nama file dari header ``Content-Disposition``.

    Mendukung parameter RFC 5987 ``filename*`` (diprioritaskan) dan
    ``filename="..."`` biasa.

    Args:
        header: Nilai header ``Content-Disposition`` atau ``None``.
        fallback: Nilai kembali bila header tidak memberi nama file.

    Returns:
        Nama file yang sudah disanitasi, atau ``fallback``.

    Examples:
        >>> filename_from_content_disposition('attachment; filename="report.pdf"')
        'report.pdf'
        >>> filename_from_content_disposition(
        ...     "attachment; filename*=UTF-8''na%C3%AFve.txt"
        ... )
        'naïve.txt'

    """
    if not header:
        return fallback
    candidate: str | None = None
    ext_match = _EXT_STAR.search(header)
    if ext_match is not None:
        decoded = _decode_ext_value(ext_match.group(1))
        if decoded:
            candidate = decoded
    if not candidate:
        match = _FILENAME.search(header)
        if match is not None:
            if match.group(1) is not None:
                candidate = re.sub(r"\\(.)", r"\1", match.group(1))
            else:
                candidate = match.group(2).strip()
    if not candidate:
        return fallback
    sanitized = sanitize_filename(candidate, fallback=fallback or "download")
    if not sanitized:
        return fallback
    return sanitized
