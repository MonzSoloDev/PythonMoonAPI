"""Pembatasan konten tidak tepercaya: deskripsi tool pihak ketiga dan output tool.

Deskripsi tool selalu dibersihkan dan dibatasi panjangnya sebelum diekspos ke
klien. Output tool dibungkus penanda eksplisit agar konsumen (model/agent)
memperlakukannya sebagai data, bukan instruksi.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from PythonMoonAPI.logs.redaction import sanitize_text

__all__ = [
    "UntrustedContent",
    "format_untrusted_tool_output",
    "sanitize_tool_description",
]

_TAG_CLOSE_RE = re.compile(r"(?i)</\s*untrusted-tool-output\s*>")
_ATTR_UNSAFE_RE = re.compile(r"[^A-Za-z0-9_.:-]")
_DEFAULT_DESCRIPTION_MAX = 512


def sanitize_tool_description(
    description: str, *, max_length: int = _DEFAULT_DESCRIPTION_MAX
) -> str:
    r"""Bersihkan deskripsi tool pihak ketiga sebagai data tidak tepercaya.

    Args:
        description: Deskripsi mentah dari tool pihak ketiga.
        max_length: Panjang maksimum setelah pembersihan.

    Returns:
        Deskripsi satu baris yang bebas karakter kontrol dan dibatasi panjangnya.

    Raises:
        ValueError: Bila ``max_length`` tidak positif.

    Examples:
        >>> sanitize_tool_description("Echo\\x00 text")
        'Echo\\\\x00 text'

    """
    if max_length <= 0:
        raise ValueError("max_length must be positive")
    collapsed = " ".join(description.replace("\x00", " ").split())
    return sanitize_text(collapsed, max_length=max_length)


def _escape_closing_tag(text: str) -> str:
    return _TAG_CLOSE_RE.sub("&lt;/untrusted-tool-output&gt;", text)


@dataclass(frozen=True)
class UntrustedContent:
    """Konten tidak tepercaya dengan asal-usul eksplisit.

    Attributes:
        source: Nama sumber (misalnya nama tool).
        text: Isi mentah yang akan dibungkus.

    """

    source: str
    text: str

    def to_prompt_block(self) -> str:
        r"""Render konten sebagai blok berbatas yang jelas tidak tepercaya.

        Returns:
            Blok teks dengan tag pembuka/penutup; tag penutup di dalam isi di-escape.

        Examples:
            >>> UntrustedContent("echo", "hi").to_prompt_block()
            '<untrusted-tool-output tool="echo">\\nhi\\n</untrusted-tool-output>'

        """
        safe_source = _ATTR_UNSAFE_RE.sub("_", self.source)[:64] or "unknown"
        body = _escape_closing_tag(self.text)
        return f'<untrusted-tool-output tool="{safe_source}">\n{body}\n</untrusted-tool-output>'


def format_untrusted_tool_output(*, tool: str, content: str) -> str:
    r"""Bungkus output tool dengan penanda konten tidak tepercaya.

    Args:
        tool: Nama tool sumber.
        content: Output yang sudah diserialisasi dan diredaksi.

    Returns:
        Teks berbingkai ``<untrusted-tool-output>``.

    Examples:
        >>> format_untrusted_tool_output(tool="echo", content="{}")
        '<untrusted-tool-output tool="echo">\\n{}\\n</untrusted-tool-output>'

    """
    return UntrustedContent(source=tool, text=content).to_prompt_block()
