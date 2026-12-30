from __future__ import annotations

import codecs
import csv
import io
import os
import re
import stat
import sys
import tarfile
import types
import zipfile
from datetime import date
from decimal import Decimal
from pathlib import Path
from urllib.parse import unquote, urlparse

import openpyxl
import pytest
from PIL import Image

from PythonMoonAPI.converter._process import SubprocessRunner
from PythonMoonAPI.converter.archives import ArchiveLimits, safe_extract_tar, safe_extract_zip
from PythonMoonAPI.converter.csv_detect import detect_csv
from PythonMoonAPI.converter.dates import parse_date
from PythonMoonAPI.converter.excel import copy_excel_formulas, read_excel
from PythonMoonAPI.converter.export import (
    sanitize_formula_value,
    write_csv_safe,
    write_excel_safe,
)
from PythonMoonAPI.converter.images import fix_image_orientation
from PythonMoonAPI.converter.libreoffice import LibreOfficeConverter
from PythonMoonAPI.converter.markdown_safe import markdown_to_safe_html
from PythonMoonAPI.converter.numbers import (
    format_localized_number,
    parse_localized_number,
)
from PythonMoonAPI.converter.ocr import SubprocessTesseractEngine, ocr_pdf
from PythonMoonAPI.converter.pdf_tables import extract_pdf_tables
from PythonMoonAPI.core.errors import (
    ExternalServiceError,
    NotFoundError,
    TimeoutMoonError,
    ValidationMoonError,
)


def _pdf_bytes(content: str) -> bytes:
    stream = content.encode("utf-8")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
        ),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length "
        + str(len(stream)).encode("ascii")
        + b" >>\nstream\n"
        + stream
        + b"\nendstream",
    ]
    output = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for number, body in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode("ascii"))
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref_position = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_position}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)


def _pdf_text(x: float, y: float, text: str) -> str:
    return f"BT /F1 10 Tf {x} {y} Td ({text}) Tj ET\n"


def _pdf_line(x1: float, y1: float, x2: float, y2: float) -> str:
    return f"{x1} {y1} m {x2} {y2} l S\n"


def _bordered_table_pdf() -> bytes:
    content = []
    for y in (715, 685, 655, 625):
        content.append(_pdf_line(72, y, 400, y))
    for x in (72, 200, 280, 400):
        content.append(_pdf_line(x, 625, x, 715))
    rows = [
        (693, ("Name", "Qty", "Price")),
        (663, ("Apple", "2", "3.50")),
        (633, ("Banana", "10", "12.00")),
    ]
    for y, (first, second, third) in rows:
        content.append(_pdf_text(78, y, first))
        content.append(_pdf_text(206, y, second))
        content.append(_pdf_text(286, y, third))
    return _pdf_bytes("".join(content))


def _irregular_table_pdf() -> bytes:
    content = []
    rows = [
        (500, ("Item", "Qty", "Total")),
        (475, ("Alpha", "2", "10.00")),
        (450, ("Beta", "10", "20.00")),
    ]
    for y, (first, second, third) in rows:
        content.append(_pdf_text(72, y, first))
        content.append(_pdf_text(220, y, second))
        content.append(_pdf_text(330, y, third))
    return _pdf_bytes("".join(content))


# CONV-01


def test_extract_bordered_pdf_table() -> None:
    pdf = _bordered_table_pdf()
    tables = extract_pdf_tables(pdf, strategy="auto")
    assert len(tables) == 1
    assert tables[0].page_number == 1
    assert [list(row) for row in tables[0].rows] == [
        ["Name", "Qty", "Price"],
        ["Apple", "2", "3.50"],
        ["Banana", "10", "12.00"],
    ]

    lines = extract_pdf_tables(pdf, strategy="lines")
    assert len(lines) == 1
    assert lines[0].rows == tables[0].rows

    with pytest.raises(ValidationMoonError):
        extract_pdf_tables(pdf, pages=[2])
    with pytest.raises(ValidationMoonError):
        extract_pdf_tables(b"not a pdf")


def test_extract_irregular_pdf_table() -> None:
    pdf = _irregular_table_pdf()
    tables = extract_pdf_tables(pdf, strategy="auto")
    assert len(tables) == 1
    assert [list(row) for row in tables[0].rows] == [
        ["Item", "Qty", "Total"],
        ["Alpha", "2", "10.00"],
        ["Beta", "10", "20.00"],
    ]

    text_tables = extract_pdf_tables(pdf, strategy="text")
    assert text_tables
    assert [list(row) for row in text_tables[0].rows] == [
        ["Item", "Qty", "Total"],
        ["Alpha", "2", "10.00"],
        ["Beta", "10", "20.00"],
    ]

    empty_pdf = _pdf_bytes(_pdf_text(72, 700, "No tables here"))
    assert extract_pdf_tables(empty_pdf) == []
    with pytest.raises(ValidationMoonError):
        extract_pdf_tables(pdf, strategy="bogus")  # type: ignore[arg-type]


# CONV-02


class _FakeTesseractRunner:
    def __init__(
        self,
        *,
        result: types.SimpleNamespace | None = None,
        error: BaseException | None = None,
    ) -> None:
        self.result = result or types.SimpleNamespace(
            returncode=0, stdout=b"recognized text\n", stderr=b""
        )
        self.error = error
        self.calls: list[tuple[list[str], bytes | None, float]] = []

    def run(
        self,
        args: list[str],
        *,
        input_data: bytes | None = None,
        timeout: float,
    ) -> types.SimpleNamespace:
        self.calls.append((list(args), input_data, timeout))
        if self.error is not None:
            raise self.error
        return self.result


def test_tesseract_engine_uses_injected_runner() -> None:
    runner = _FakeTesseractRunner()
    engine = SubprocessTesseractEngine(
        command="tesseract",
        language="ind",
        timeout=12.5,
        runner=runner,
    )
    text = engine.extract_text(b"\x89PNG-image")
    assert text == "recognized text\n"
    assert len(runner.calls) == 1
    args, input_data, timeout = runner.calls[0]
    assert args[:4] == ["tesseract", "stdin", "stdout", "-l"]
    assert "ind" in args
    assert input_data == b"\x89PNG-image"
    assert timeout == 12.5

    with pytest.raises(ValidationMoonError):
        engine.extract_text(b"")


def test_tesseract_engine_fail_closed() -> None:
    with pytest.raises(ExternalServiceError):
        SubprocessTesseractEngine(command="/nonexistent/tesseract-binary")

    failing = SubprocessTesseractEngine(
        runner=_FakeTesseractRunner(
            result=types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"bad image")
        )
    )
    with pytest.raises(ExternalServiceError):
        failing.extract_text(b"png")

    timeout_runner = _FakeTesseractRunner(error=TimeoutMoonError("tesseract timed out"))
    engine = SubprocessTesseractEngine(runner=timeout_runner)
    with pytest.raises(TimeoutMoonError):
        engine.extract_text(b"png")


class _FakeRenderer:
    def __init__(self) -> None:
        self.calls: list[tuple[bytes, int, int]] = []

    def page_count(self, pdf: bytes) -> int:
        return 2

    def render_png(self, pdf: bytes, page_index: int, dpi: int = 200) -> bytes:
        self.calls.append((pdf, page_index, dpi))
        return b"png-" + b"x" * page_index


class _FakeOcrEngine:
    def __init__(self) -> None:
        self.images: list[bytes] = []

    def extract_text(self, image_png: bytes) -> str:
        self.images.append(image_png)
        return f"text:{len(image_png)}"


def test_ocr_pdf_adapter_and_page_selection() -> None:
    renderer = _FakeRenderer()
    engine = _FakeOcrEngine()
    pdf = _bordered_table_pdf()
    result = ocr_pdf(pdf, engine, renderer=renderer, pages=[2], dpi=150)
    assert result == "text:5"
    assert engine.images == [b"png-x"]
    assert renderer.calls == [(pdf, 1, 150)]

    renderer = _FakeRenderer()
    engine = _FakeOcrEngine()
    full = ocr_pdf(pdf, engine, renderer=renderer)
    assert "text:4" in full and "text:5" in full
    assert full.index("text:4") < full.index("text:5")
    assert [call[1] for call in renderer.calls] == [0, 1]

    with pytest.raises(ValidationMoonError):
        ocr_pdf(pdf, engine, renderer=renderer, pages=[3])
    with pytest.raises(ValidationMoonError):
        ocr_pdf(pdf, engine, renderer=renderer, pages=[0])
    with pytest.raises(ValidationMoonError):
        ocr_pdf(b"", engine, renderer=renderer)


def test_ocr_pdf_default_renderer_produces_png() -> None:
    engine = _FakeOcrEngine()
    result = ocr_pdf(_bordered_table_pdf(), engine)
    assert result.startswith("text:")
    assert len(engine.images) == 1
    assert engine.images[0].startswith(b"\x89PNG\r\n\x1a\n")


# CONV-03


def _inject_cached_formula_value(
    source: Path, destination: Path, cell_ref: str, cached: str
) -> None:
    with (
        zipfile.ZipFile(source) as source_zip,
        zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as target_zip,
    ):
        for item in source_zip.infolist():
            payload = source_zip.read(item.filename)
            if item.filename == "xl/worksheets/sheet1.xml":
                text = payload.decode("utf-8")
                pattern = re.compile(rf'(<c r="{cell_ref}"[^>]*>)(.*?)(</c>)', re.DOTALL)

                def _replace(match: re.Match[str]) -> str:
                    inner = match.group(2)
                    inner = inner.replace("</f>", f"</f><v>{cached}</v>", 1)
                    return match.group(1) + inner + match.group(3)

                text, count = pattern.subn(_replace, text)
                assert count == 1
                payload = text.encode("utf-8")
            target_zip.writestr(item, payload)


def test_excel_preserves_formulas_and_cached_values(tmp_path) -> None:
    original = tmp_path / "original.xlsx"
    workbook = openpyxl.Workbook()
    sheet = workbook.active
    assert sheet is not None
    sheet.title = "Data"
    sheet["A1"] = 2
    sheet["A2"] = 3
    sheet["A3"] = "=SUM(A1:A2)"
    sheet["B1"] = "00123"
    workbook.save(original)

    patched = tmp_path / "patched.xlsx"
    _inject_cached_formula_value(original, patched, "A3", "5")

    parsed = read_excel(patched)
    assert parsed.sheets[0].name == "Data"
    cells = {cell.coordinate: cell for row in parsed.sheets[0].rows for cell in row}
    assert cells["A1"].value == 2
    assert cells["A1"].formula is None
    assert cells["A3"].formula == "=SUM(A1:A2)"
    assert cells["A3"].cached_value == 5
    assert cells["A3"].value is None
    assert cells["B1"].value == "00123"

    copy_path = tmp_path / "copy.xlsx"
    copy_excel_formulas(patched, copy_path)
    copied_wb = openpyxl.load_workbook(copy_path, data_only=False)
    copied_sheet = copied_wb["Data"]
    assert copied_sheet["A3"].value == "=SUM(A1:A2)"
    assert copied_sheet["A1"].value == 2
    copied_wb.close()

    with pytest.raises(ValidationMoonError):
        read_excel(b"not an xlsx")  # type: ignore[arg-type]
    with pytest.raises(NotFoundError):
        read_excel(tmp_path / "missing.xlsx")


# CONV-04


def test_parse_date_requires_explicit_ambiguity_policy() -> None:
    assert parse_date("03/04/2025", dayfirst=True) == date(2025, 4, 3)
    assert parse_date("03/04/2025", dayfirst=False) == date(2025, 3, 4)
    assert parse_date("25/03/04", dayfirst=False, yearfirst=True) == date(2025, 3, 4)
    assert parse_date("2025-01-02", dayfirst=True) == date(2025, 1, 2)

    with pytest.raises(TypeError):
        parse_date("03/04/2025")  # type: ignore[call-arg]
    with pytest.raises(ValidationMoonError):
        parse_date("31/02/2025", dayfirst=True)
    with pytest.raises(ValidationMoonError):
        parse_date("", dayfirst=True)
    with pytest.raises(ValidationMoonError):
        parse_date("not a date", dayfirst=False)


# CONV-05


def _make_exif_image() -> bytes:
    image = Image.new("RGB", (40, 20), (255, 0, 0))
    pixels = image.load()
    assert pixels is not None
    for x in range(20, 40):
        for y in range(20):
            pixels[x, y] = (0, 0, 255)
    exif = Image.Exif()
    exif[0x0112] = 6  # Rotate 90 CW for display
    buffer = io.BytesIO()
    image.save(buffer, format="JPEG", quality=100, exif=exif)
    return buffer.getvalue()


def test_fix_image_orientation_corrects_exif(tmp_path) -> None:
    source = _make_exif_image()
    fixed_bytes = fix_image_orientation(source)
    fixed = Image.open(io.BytesIO(fixed_bytes))
    assert fixed.size == (20, 40)
    orientation = fixed.getexif().get(0x0112)
    assert orientation in (None, 1)
    top = fixed.convert("RGB").getpixel((5, 5))
    bottom = fixed.convert("RGB").getpixel((5, 35))
    assert top[0] > 200 and top[2] < 50
    assert bottom[2] > 200 and bottom[0] < 50

    destination = tmp_path / "fixed.jpg"
    returned = fix_image_orientation(source, destination=destination)
    assert destination.read_bytes() == returned
    assert Image.open(destination).size == (20, 40)

    # Image without orientation metadata stays unchanged in size.
    plain = Image.new("RGB", (30, 10), (0, 255, 0))
    plain_buffer = io.BytesIO()
    plain.save(plain_buffer, format="PNG")
    untouched = Image.open(io.BytesIO(fix_image_orientation(plain_buffer.getvalue())))
    assert untouched.size == (30, 10)

    with pytest.raises(ValidationMoonError):
        fix_image_orientation(b"not an image")
    with pytest.raises(NotFoundError):
        fix_image_orientation(tmp_path / "missing.png")


# CONV-06 and CONV-07


def _zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buffer.getvalue()


def _tar_bytes(
    members: list[tuple[tarfile.TarInfo, bytes | None]], *, compressed: bool = True
) -> bytes:
    buffer = io.BytesIO()
    mode = "w:gz" if compressed else "w"
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for info, data in members:
            if data is not None:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                archive.addfile(info)
    return buffer.getvalue()


def _tar_member(
    name: str, payload: bytes | None = None, kind: bytes = tarfile.REGTYPE
) -> tuple[tarfile.TarInfo, bytes | None]:
    info = tarfile.TarInfo(name)
    info.type = kind
    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        info.linkname = "../outside.txt"
    return info, payload


def test_safe_extract_zip_accepts_regular_archive(tmp_path) -> None:
    archive = _zip_bytes([("folder/hello.txt", b"hello"), ("root.txt", b"root")])
    destination = tmp_path / "out"
    paths = safe_extract_zip(archive, destination)
    relative = sorted(path.relative_to(destination).as_posix() for path in paths)
    assert relative == ["folder/hello.txt", "root.txt"]
    assert (destination / "folder" / "hello.txt").read_bytes() == b"hello"
    assert (destination / "root.txt").read_bytes() == b"root"


def test_safe_extract_zip_rejects_traversal_symlink_and_duplicates(tmp_path) -> None:
    destination = tmp_path / "safe"
    for name in ("../evil.txt", "/abs.txt", "a/../../evil.txt", "a\\..\\evil.txt"):
        archive = _zip_bytes([(name, b"bad")])
        with pytest.raises(ValidationMoonError):
            safe_extract_zip(archive, destination)
        assert not (tmp_path / "evil.txt").exists()
        assert not Path("/abs.txt").exists()

    link_buffer = io.BytesIO()
    with zipfile.ZipFile(link_buffer, "w") as archive:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "../outside.txt")
    with pytest.raises(ValidationMoonError):
        safe_extract_zip(link_buffer.getvalue(), destination)

    duplicate_entries = [("same.txt", b"one"), ("same.txt", b"two")]
    with pytest.raises(ValidationMoonError):
        safe_extract_zip(_zip_bytes(duplicate_entries), destination)

    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    with pytest.raises(ValidationMoonError):
        safe_extract_zip(bad, destination)


def test_safe_extract_zip_enforces_bomb_limits(tmp_path) -> None:
    destination = tmp_path / "out"

    three_files = _zip_bytes([("a.txt", b"a"), ("b.txt", b"b"), ("c.txt", b"c")])
    with pytest.raises(ValidationMoonError):
        safe_extract_zip(three_files, destination, ArchiveLimits(max_entries=2))

    with pytest.raises(ValidationMoonError):
        safe_extract_zip(
            _zip_bytes([("a.txt", b"0123456789")]), destination, ArchiveLimits(max_entry_bytes=5)
        )

    two_files = _zip_bytes([("a.txt", b"123456"), ("b.txt", b"123456")])
    with pytest.raises(ValidationMoonError):
        safe_extract_zip(two_files, destination, ArchiveLimits(max_total_bytes=10))

    bomb = _zip_bytes([("zeros.txt", b"0" * 1_000_000)])
    with pytest.raises(ValidationMoonError):
        safe_extract_zip(bomb, destination, ArchiveLimits(max_compression_ratio=50.0))
    # The 1 MB entry also exceeds a tight absolute entry limit.
    with pytest.raises(ValidationMoonError):
        safe_extract_zip(bomb, destination, ArchiveLimits(max_entry_bytes=1024))
    # Sanity: generous limits accept the archive.
    paths = safe_extract_zip(
        bomb,
        destination,
        ArchiveLimits(
            max_compression_ratio=5000.0, max_entry_bytes=2_000_000, max_total_bytes=2_000_000
        ),
    )
    assert len(paths) == 1
    assert paths[0].stat().st_size == 1_000_000


def test_safe_extract_tar_accepts_and_rejects_links(tmp_path) -> None:
    destination = tmp_path / "tarout"
    valid = _tar_bytes(
        [
            _tar_member("dir/hello.txt", b"hello tar"),
            _tar_member("dir", kind=tarfile.DIRTYPE),
        ]
    )
    paths = safe_extract_tar(valid, destination)
    relative = sorted(path.relative_to(destination).as_posix() for path in paths)
    assert "dir/hello.txt" in relative
    assert (destination / "dir" / "hello.txt").read_bytes() == b"hello tar"

    for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE):
        malicious = _tar_bytes([_tar_member("danger", kind=kind)])
        with pytest.raises(ValidationMoonError):
            safe_extract_tar(malicious, destination)

    traversal = _tar_bytes([_tar_member("../escape.txt", b"bad")])
    with pytest.raises(ValidationMoonError):
        safe_extract_tar(traversal, destination)
    assert not (tmp_path / "escape.txt").exists()

    with pytest.raises(ValidationMoonError):
        safe_extract_tar(b"not a tar", destination)


def test_safe_extract_tar_enforces_limits(tmp_path) -> None:
    destination = tmp_path / "tarout"
    with pytest.raises(ValidationMoonError):
        safe_extract_tar(
            _tar_bytes([_tar_member("a.txt", b"a"), _tar_member("b.txt", b"b")]),
            destination,
            ArchiveLimits(max_entries=1),
        )
    with pytest.raises(ValidationMoonError):
        safe_extract_tar(
            _tar_bytes([_tar_member("a.txt", b"0123456789")]),
            destination,
            ArchiveLimits(max_entry_bytes=5),
        )
    with pytest.raises(ValidationMoonError):
        safe_extract_tar(
            _tar_bytes([_tar_member("a.txt", b"123456"), _tar_member("b.txt", b"123456")]),
            destination,
            ArchiveLimits(max_total_bytes=10),
        )
    bomb = _tar_bytes([_tar_member("zeros.txt", b"0" * 1_000_000)], compressed=True)
    with pytest.raises(ValidationMoonError):
        safe_extract_tar(bomb, destination, ArchiveLimits(max_compression_ratio=10.0))
    with pytest.raises(ValidationMoonError):
        safe_extract_tar(bomb, destination, ArchiveLimits(max_entry_bytes=1024))


# CONV-08


def test_detect_csv_delimiters_and_encodings() -> None:
    cases = [
        (b"name,age\nAlice,30\nBob,25\n", "utf-8", ","),
        (b"name;price\nA;1,5\nB;2,5\n", "utf-8", ";"),
        (b"name\tage\nAlice\t30\nBob\t25\n", "utf-8", "\t"),
        (b"name|age\nAlice|30\nBob|25\n", "utf-8", "|"),
        (codecs.BOM_UTF8 + b"name,age\nAlice,30\nBob,25\n", "utf-8-sig", ","),
        ("name,age\nAlice,30\nBob,25\n".encode("utf-16"), "utf-16", ","),
        ("café,prix\n1,2\n".encode("cp1252"), "cp1252", ","),
        (b'name;value\n"A;B";1\n"C";2\n', "utf-8", ";"),
        (b"name\nAlice\nBob\n", "utf-8", ","),
    ]
    for raw, expected_encoding, expected_delimiter in cases:
        dialect = detect_csv(raw)
        assert dialect.encoding == expected_encoding
        assert dialect.delimiter == expected_delimiter
        decoded = raw.decode(dialect.encoding)
        assert decoded

    latin = detect_csv(b"name,value\nA,\x81\n")
    assert latin.encoding == "latin-1"
    assert latin.delimiter == ","

    with pytest.raises(ValidationMoonError):
        detect_csv(b"")


# CONV-09


def test_markdown_sanitization() -> None:
    html = markdown_to_safe_html(
        "# Title\n\nHello **bold** and *italic* and `code`.\n\n"
        "- one\n- two\n\n"
        "> quote\n\n"
        "[Example](https://example.com)\n"
    )
    assert "<h1>Title</h1>" in html
    assert "<strong>bold</strong>" in html
    assert "<em>italic</em>" in html
    assert "<code>code</code>" in html
    assert "<ul>\n<li>one</li>" in html or "<ul><li>one</li>" in html
    assert "<blockquote>quote</blockquote>" in html
    assert 'href="https://example.com"' in html
    assert 'rel="noopener noreferrer"' in html


def test_markdown_removes_dangerous_content() -> None:
    payload = (
        "<script>alert(1)</script>\n\n"
        "<img src=x onerror=alert(1)>\n\n"
        "[click](javascript:alert(1))\n\n"
        '<a href="javascript:alert(2)">raw</a>\n'
    )
    html = markdown_to_safe_html(payload)
    lowered = html.lower()
    assert "<script" not in lowered
    assert "<img" not in lowered
    assert "javascript:" not in lowered
    assert "onerror=" not in lowered or "&lt;img" in lowered
    assert "<a" not in lowered or "javascript" not in lowered

    restricted = markdown_to_safe_html(
        "# Title\n\nHello **bold** [x](https://example.com)",
        allowed_tags={"p", "strong"},
    )
    assert "<h1>" not in restricted
    assert "<a " not in restricted
    assert "<strong>bold</strong>" in restricted
    assert markdown_to_safe_html("") == ""


# CONV-10


def test_parse_localized_numbers() -> None:
    assert parse_localized_number("1,234.56", "en_US") == Decimal("1234.56")
    assert parse_localized_number("1.234,56", "de_DE") == Decimal("1234.56")
    assert parse_localized_number("1.234,56", "id_ID") == Decimal("1234.56")
    assert parse_localized_number("1 234,56", "fr_FR") == Decimal("1234.56")
    assert parse_localized_number("-1.234,56", "de_DE") == Decimal("-1234.56")
    assert parse_localized_number("0.10", "en_US") == Decimal("0.10")
    assert format_localized_number(Decimal("1234.56"), "de_DE") == "1.234,56"
    assert format_localized_number(Decimal("1234.5"), "en_US") == "1,234.5"

    with pytest.raises(ValidationMoonError):
        parse_localized_number("", "en_US")
    with pytest.raises(ValidationMoonError):
        parse_localized_number("abc", "en_US")
    with pytest.raises(ValidationMoonError):
        parse_localized_number("1,234.56", "not-a-locale")


# CONV-11 and CONV-12


def test_sanitize_formula_value() -> None:
    for dangerous in ("=1+1", "+cmd", "-2+3", "@SUM(A1)", "\t=1", "\r=1", " =1+1"):
        sanitized = sanitize_formula_value(dangerous)
        assert sanitized == "'" + dangerous
    for safe in ("hello", "00123", "", "normal text", "a+b"):
        assert sanitize_formula_value(safe) == safe


def test_csv_export_prevents_injection_and_preserves_zeros(tmp_path) -> None:
    rows = [
        ["name", "code", "note"],
        ["Alice", "00123", "=2+2"],
        ["Bob", "00007", "+cmd"],
        ["Carol", "00000", "plain"],
    ]
    stream = io.StringIO()
    write_csv_safe(stream, rows)
    parsed = list(csv.reader(io.StringIO(stream.getvalue())))
    assert parsed[1] == ["Alice", "00123", "'=2+2"]
    assert parsed[2] == ["Bob", "00007", "'+cmd"]
    assert parsed[3] == ["Carol", "00000", "plain"]

    path = tmp_path / "out.csv"
    write_csv_safe(path, rows)
    assert path.read_text(encoding="utf-8").splitlines()[1] == "Alice,00123,'=2+2"


def test_excel_export_prevents_injection_and_preserves_zeros(tmp_path) -> None:
    path = tmp_path / "safe.xlsx"
    rows = [
        ["name", "code", "formula", "amount"],
        ["Alice", "00123", '=HYPERLINK("http://evil")', 42],
        ["Bob", "00007", "@SUM(A1)", 3.5],
    ]
    write_excel_safe(path, rows)

    workbook = openpyxl.load_workbook(path, data_only=False)
    sheet = workbook.active
    assert sheet is not None
    assert sheet["A2"].value == "Alice"
    assert sheet["B2"].value == "00123"
    assert sheet["B2"].data_type == "s"
    assert sheet["B2"].number_format == "@"
    assert sheet["C2"].value == '\'=HYPERLINK("http://evil")'
    assert sheet["C2"].data_type == "s"
    assert sheet["D2"].value == 42
    assert sheet["D3"].value == 3.5
    workbook.close()

    parsed = read_excel(path)
    cells = {cell.coordinate: cell for row in parsed.sheets[0].rows for cell in row}
    assert cells["B2"].value == "00123"
    assert cells["B2"].formula is None
    assert cells["C2"].value == '\'=HYPERLINK("http://evil")'
    assert cells["C2"].formula is None


# CONV-13


def _profile_path(profile_arg: str) -> Path:
    uri = profile_arg.split("=", 1)[1]
    return Path(unquote(urlparse(uri).path))


class _FakeLibreOfficeRunner:
    def __init__(self, *, returncode: int = 0, error: BaseException | None = None) -> None:
        self.returncode = returncode
        self.error = error
        self.calls: list[tuple[list[str], float, bool]] = []

    def run(
        self,
        args: list[str],
        *,
        input_data: bytes | None = None,
        timeout: float,
    ) -> types.SimpleNamespace:
        assert input_data is None
        profile_arg = next(arg for arg in args if arg.startswith("-env:UserInstallation="))
        profile_path = _profile_path(profile_arg)
        profile_exists = profile_path.exists()
        self.calls.append((list(args), timeout, profile_exists))
        if self.error is not None:
            raise self.error
        outdir = Path(args[args.index("--outdir") + 1])
        source = Path(args[-1])
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / f"{source.stem}.pdf").write_bytes(b"%PDF-fake")
        return types.SimpleNamespace(returncode=self.returncode, stdout=b"", stderr=b"failure")


def test_libreoffice_uses_unique_profile_and_cleans_up(tmp_path) -> None:
    source = tmp_path / "document.txt"
    source.write_text("hello", encoding="utf-8")
    outdir = tmp_path / "out"
    runner = _FakeLibreOfficeRunner()
    converter = LibreOfficeConverter(
        binary="soffice",
        timeout=15.0,
        runner=runner,
        profile_root=tmp_path / "profiles",
    )
    first = converter.convert(source, "pdf", outdir=outdir)
    second = converter.convert(source, "pdf", outdir=outdir)
    assert first == outdir / "document.pdf"
    assert second == outdir / "document.pdf"
    assert first.exists()
    assert len(runner.calls) == 2

    profile_args = []
    for args, timeout, profile_exists in runner.calls:
        assert profile_exists is True
        assert timeout == 15.0
        assert args[0] == "soffice"
        assert "--headless" in args
        assert "--norestore" in args
        assert args[args.index("--convert-to") + 1] == "pdf"
        assert args[-1] == str(source)
        profile_arg = next(arg for arg in args if arg.startswith("-env:UserInstallation="))
        assert str(os.getpid()) in profile_arg
        profile_args.append(profile_arg)
        profile_path = _profile_path(profile_arg)
        assert not profile_path.exists()
    assert len(set(profile_args)) == 2

    failure = LibreOfficeConverter(
        binary="soffice",
        runner=_FakeLibreOfficeRunner(returncode=1),
        profile_root=tmp_path / "profiles",
    )
    with pytest.raises(ExternalServiceError):
        failure.convert(source, "pdf", outdir=outdir)

    timeout_converter = LibreOfficeConverter(
        binary="soffice",
        runner=_FakeLibreOfficeRunner(error=TimeoutMoonError("timeout")),
        profile_root=tmp_path / "profiles",
    )
    with pytest.raises(TimeoutMoonError):
        timeout_converter.convert(source, "pdf", outdir=outdir)

    with pytest.raises(NotFoundError):
        converter.convert(tmp_path / "missing.txt", "pdf", outdir=outdir)
    with pytest.raises(ValidationMoonError):
        converter.convert(source, "../evil", outdir=outdir)
    with pytest.raises(ValidationMoonError):
        LibreOfficeConverter(timeout=0)
    with pytest.raises(ExternalServiceError):
        LibreOfficeConverter(binary="/nonexistent/libreoffice-binary")


def test_subprocess_runner_timeout_and_result() -> None:
    runner = SubprocessRunner()
    result = runner.run([sys.executable, "-c", "print('ok')"], timeout=10.0)
    assert result.returncode == 0
    assert result.stdout.strip() == b"ok"

    with pytest.raises(TimeoutMoonError):
        runner.run(
            [sys.executable, "-c", "import time; time.sleep(2)"],
            timeout=0.05,
        )
    with pytest.raises(ValidationMoonError):
        runner.run([sys.executable, "-c", "pass"], timeout=0)
    with pytest.raises(ExternalServiceError):
        runner.run(["/nonexistent/binary-xyz"], timeout=1.0)
