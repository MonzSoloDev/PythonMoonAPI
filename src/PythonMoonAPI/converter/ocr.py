"""OCR untuk PDF scan menggunakan Tesseract dan pdfplumber/Pillow (CONV-02)."""

from __future__ import annotations

import io
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pdfplumber

from PythonMoonAPI.converter._process import SubprocessRunner
from PythonMoonAPI.core.errors import ExternalServiceError, ValidationMoonError

__all__ = ["SubprocessTesseractEngine", "ocr_pdf"]


class SubprocessTesseractEngine:
    """Engine OCR berbasis CLI tesseract dengan runner yang dapat disuntikkan."""

    def __init__(
        self,
        *,
        command: str = "tesseract",
        language: str = "eng",
        timeout: float = 30.0,
        runner: Any = None,
    ) -> None:
        if runner is None:
            resolved = shutil.which(command) if "/" not in command else command
            if resolved is None or not Path(resolved).exists():
                raise ExternalServiceError(f"Binary tesseract tidak ditemukan: {command}")
            self._command = resolved
            self._runner = SubprocessRunner()
        else:
            self._command = command
            self._runner = runner
        self._language = language
        self._timeout = timeout

    def extract_text(self, image_bytes: bytes, *, language: str | None = None) -> str:
        """Jalankan OCR pada byte gambar melalui stdin/stdout."""
        if not image_bytes:
            raise ValidationMoonError("Data gambar OCR tidak boleh kosong.")
        lang = self._language if language is None else language
        cmd = [self._command, "stdin", "stdout", "-l", lang]
        result = self._runner.run(cmd, input_data=image_bytes, timeout=self._timeout)
        if result.returncode != 0:
            raise ExternalServiceError(
                f"Tesseract gagal (exit {result.returncode}): "
                f"{result.stderr.decode('utf-8', errors='replace')}"
            )
        return result.stdout.decode("utf-8", errors="replace")


def _default_render_pdf(
    pdf_bytes: bytes,
    pages: Sequence[int] | None,
    *,
    dpi: int = 150,
) -> list[bytes]:
    rendered: list[bytes] = []
    with pdfplumber.open(io.BytesIO(pdf_bytes)) as pdf:
        total = len(pdf.pages)
        selected = list(range(1, total + 1)) if pages is None else list(pages)
        for page_num in selected:
            if page_num < 1 or page_num > total:
                raise ValidationMoonError(f"Nomor halaman PDF di luar jangkauan: {page_num}")
            page = pdf.pages[page_num - 1]
            buf = io.BytesIO()
            page.to_image(resolution=dpi).original.save(buf, format="PNG")
            rendered.append(buf.getvalue())
    return rendered


def ocr_pdf(
    pdf_source: Path | bytes,
    engine: SubprocessTesseractEngine | None = None,
    *,
    renderer: Any = None,
    pages: Sequence[int] | None = None,
    dpi: int = 150,
    language: str = "eng",
) -> str:
    """Ekstrak teks dari PDF scan per halaman."""
    pdf_bytes = pdf_source.read_bytes() if isinstance(pdf_source, Path) else pdf_source
    if not pdf_bytes:
        raise ValidationMoonError("Data PDF OCR tidak boleh kosong.")
    if dpi <= 0:
        raise ValidationMoonError("DPI OCR harus lebih besar dari 0.")
    if pages is not None and len(pages) == 0:
        raise ValidationMoonError("Daftar halaman OCR tidak boleh kosong.")
    ocr_engine = engine if engine is not None else SubprocessTesseractEngine(language=language)
    if renderer is not None:
        if hasattr(renderer, "render_png") and hasattr(renderer, "page_count"):
            total = renderer.page_count(pdf_bytes)
            selected = list(range(1, total + 1)) if pages is None else list(pages)
            images = []
            for page_num in selected:
                if page_num < 1 or page_num > total:
                    raise ValidationMoonError(f"Nomor halaman PDF di luar jangkauan: {page_num}")
                images.append(renderer.render_png(pdf_bytes, page_num - 1, dpi=dpi))
        elif hasattr(renderer, "render_pages"):
            images = renderer.render_pages(pdf_bytes, pages=pages, dpi=dpi)
        elif hasattr(renderer, "render"):
            images = renderer.render(pdf_bytes, pages=pages, dpi=dpi)
        else:
            images = renderer(pdf_bytes, pages, dpi=dpi)
    else:
        images = _default_render_pdf(pdf_bytes, pages, dpi=dpi)
    return "\n".join(ocr_engine.extract_text(img) for img in images)
