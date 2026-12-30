from __future__ import annotations

import hashlib
import hmac
import io
import keyword
import random
import re
import sqlite3
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from faker import Faker
from PIL import Image
from qrcode import constants as qr_constants
from qrcode.base import rs_blocks
from qrcode.main import precomputed_qr_blanks
from qrcode.util import mask_func

from PythonMoonAPI.core.errors import ExternalServiceError, ValidationMoonError
from PythonMoonAPI.generator.codegen import (
    CodeField,
    IdentifierStyle,
    generate_dataclass_code,
    is_valid_identifier,
    to_identifier,
)
from PythonMoonAPI.generator.deterministic import (
    deterministic_token,
    deterministic_uuid,
)
from PythonMoonAPI.generator.faker_data import FakeDataFactory, FakeOrder, FakeUser
from PythonMoonAPI.generator.ids import uuid7
from PythonMoonAPI.generator.invoice import (
    InvoiceNumberGenerator,
    SqliteAtomicSequence,
)
from PythonMoonAPI.generator.otp import generate_otp, verify_otp
from PythonMoonAPI.generator.passwords import (
    PasswordPolicy,
    generate_password,
    password_satisfies_policy,
)
from PythonMoonAPI.generator.qr import generate_qr_png, qr_matrix
from PythonMoonAPI.generator.randomness import create_rng
from PythonMoonAPI.generator.slug import slugify, unique_slug
from PythonMoonAPI.generator.templates import render_html, render_xml
from PythonMoonAPI.generator.tokens import (
    DuplicateValueError,
    UniqueValueGenerator,
    generate_token,
)


def _decode_qr_matrix(matrix: list[list[bool]], border: int = 4) -> tuple[str, int]:
    """Decode a byte-mode QR matrix and verify its Reed-Solomon syndromes.

    Returns the decoded text and the numeric error-correction format value.
    """
    size = len(matrix) - 2 * border
    assert size >= 21 and (size - 17) % 4 == 0
    version = (size - 17) // 4
    modules = [row[border : border + size] for row in matrix[border : border + size]]

    # Read format information from the copy along the top-left.
    format_bits = 0
    coords = (
        [(i, 8) for i in range(6)]
        + [(i + 1, 8) for i in range(6, 8)]
        + [(size - 15 + i, 8) for i in range(8, 15)]
    )
    for bit_index, (row, col) in enumerate(coords):
        if modules[row][col]:
            format_bits |= 1 << bit_index
    # Horizontal copy (bit 0 is the LSB of the 15-bit format value).
    format_bits = 0
    for bit_index in range(15):
        if bit_index < 8:
            col = size - bit_index - 1
        elif bit_index < 9:
            col = 15 - bit_index - 1 + 1
        else:
            col = 15 - bit_index - 1
        if modules[8][col]:
            format_bits |= 1 << bit_index
    unmasked = format_bits ^ 0x5412
    ec_level = (unmasked >> 13) & 0b11
    mask_pattern = (unmasked >> 10) & 0b111

    # Rebuild the blank module layout for this version to locate data modules.
    probe = __import__("qrcode").QRCode(
        version=version,
        error_correction=qr_constants.ERROR_CORRECT_H,
        box_size=1,
        border=0,
    )
    probe.add_data("x")
    probe.make(fit=False)
    blank = precomputed_qr_blanks[version]
    is_data = [[cell is None for cell in row] for row in blank]
    for bit_index in range(15):
        if bit_index < 6:
            row, col = bit_index, 8
        elif bit_index < 8:
            row, col = bit_index + 1, 8
        else:
            row, col = size - 15 + bit_index, 8
        is_data[row][col] = False
        if bit_index < 8:
            col = size - bit_index - 1
        elif bit_index < 9:
            col = 15 - bit_index - 1 + 1
        else:
            col = 15 - bit_index - 1
        is_data[8][col] = False
    is_data[size - 8][8] = False
    if version >= 7:
        for bit_index in range(18):
            is_data[bit_index // 3][bit_index % 3 + size - 8 - 3] = False
            is_data[bit_index % 3 + size - 8 - 3][bit_index // 3] = False

    blocks = rs_blocks(version, qr_constants.ERROR_CORRECT_H)
    total_codewords = sum(block.total_count for block in blocks)
    data_codewords = sum(block.data_count for block in blocks)

    mask = mask_func(mask_pattern)
    raw_bits: list[int] = []
    row = size - 1
    inc = -1
    for col in range(size - 1, 0, -2):
        if col <= 6:
            col -= 1
        while True:
            for c in (col, col - 1):
                if is_data[row][c]:
                    dark = modules[row][c]
                    if mask(row, c):
                        dark = not dark
                    raw_bits.append(1 if dark else 0)
            row += inc
            if row < 0 or row >= size:
                row -= inc
                inc = -inc
                break

    assert len(raw_bits) >= total_codewords * 8
    codewords = [
        int("".join(str(b) for b in raw_bits[i * 8 : i * 8 + 8]), 2) for i in range(total_codewords)
    ]

    max_data = max(block.data_count for block in blocks)
    max_ec = max(block.total_count - block.data_count for block in blocks)
    data_blocks: list[list[int]] = [[] for _ in blocks]
    index = 0
    for i in range(max_data):
        for block_index, block in enumerate(blocks):
            if i < block.data_count:
                data_blocks[block_index].append(codewords[index])
                index += 1
    ec_blocks: list[list[int]] = [[] for _ in blocks]
    for i in range(max_ec):
        for block_index, block in enumerate(blocks):
            ec_count = blocks[block_index].total_count - blocks[block_index].data_count
            if i < ec_count:
                ec_blocks[block_index].append(codewords[index])
                index += 1

    # Validate Reed-Solomon parity for every block.
    def gf_mul(a: int, b: int) -> int:
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            high = a & 0x80
            a = (a << 1) & 0xFF
            if high:
                a ^= 0x1D
            b >>= 1
        return result

    for block_index, block in enumerate(blocks):
        codeword_block = data_blocks[block_index] + ec_blocks[block_index]
        ec_count = len(ec_blocks[block_index])
        for root in range(ec_count):
            alpha = 1
            for _ in range(root):
                alpha = gf_mul(alpha, 2)
            value = 0
            for codeword in codeword_block:
                value = gf_mul(value, alpha) ^ codeword
            assert value == 0, "invalid Reed-Solomon parity"

    stream = [byte for block in data_blocks for byte in block]
    bits = "".join(f"{byte:08b}" for byte in stream)
    position = 0
    mode = bits[position : position + 4]
    assert mode == "0100"
    position += 4
    count_bits = 8 if version < 10 else 16
    length = int(bits[position : position + count_bits], 2)
    position += count_bits
    payload = bytearray()
    for _ in range(length):
        payload.append(int(bits[position : position + 8], 2))
        position += 8
    return payload.decode("utf-8"), ec_level


# GEN-01


def test_uuid7_is_time_ordered_and_valid() -> None:
    early = uuid7(1_700_000_000_000)
    late = uuid7(1_700_000_001_000)
    assert isinstance(early, uuid.UUID)
    assert early.version == 7
    assert early.variant == uuid.RFC_4122
    assert late.version == 7
    assert early < late
    assert uuid7(0).version == 7
    with pytest.raises(ValidationMoonError):
        uuid7(-1)
    with pytest.raises(ValidationMoonError):
        uuid7(1 << 48)

    started_ms = time.time_ns() // 1_000_000
    generated = [uuid7() for _ in range(200)]
    finished_ms = time.time_ns() // 1_000_000
    assert len(set(generated)) == 200
    assert all(item.version == 7 for item in generated)
    timestamps = [item.int >> 80 for item in generated]
    assert all(started_ms <= stamp <= finished_ms + 1 for stamp in timestamps)
    assert timestamps == sorted(timestamps)


def test_uuid7_accepts_injected_random_bytes() -> None:
    value = uuid7(1234, random_bytes=bytes.fromhex("00112233445566778899"))
    assert value.version == 7
    assert value.variant == uuid.RFC_4122
    raw = value.int
    assert (raw >> 80) == 1234
    assert (raw >> 64) & 0xFFF == 0x011  # rand_a from first two bytes
    with pytest.raises(ValidationMoonError):
        uuid7(1, random_bytes=b"short")


# GEN-02


def test_generate_token_is_secret_and_high_entropy() -> None:
    tokens = {generate_token() for _ in range(200)}
    assert len(tokens) == 200
    assert all(len(token) >= 43 for token in tokens)
    with pytest.raises(ValidationMoonError):
        generate_token(nbytes=4)


class _MemoryRepository:
    def __init__(self) -> None:
        self.values: set[str] = set()
        self.insert_calls = 0

    def exists(self, value: str) -> bool:
        return value in self.values

    def insert(self, value: str) -> None:
        self.insert_calls += 1
        if value in self.values:
            raise DuplicateValueError("duplicate")
        self.values.add(value)


def test_unique_value_generator_retries_collisions() -> None:
    repository = _MemoryRepository()
    repository.values.add("fixed")
    candidates = iter(["fixed", "fixed", "fresh-1", "fresh-2"])
    generator = UniqueValueGenerator(repository, lambda: next(candidates), max_attempts=4)
    assert generator.generate() == "fresh-1"
    assert repository.values == {"fixed", "fresh-1"}
    assert repository.insert_calls == 1  # exists() prevented inserting duplicates

    # Insert-time unique constraint race is also retried.
    class RacingRepository(_MemoryRepository):
        def exists(self, value: str) -> bool:
            return False

    racing = RacingRepository()
    racing.values.add("taken")
    racing_candidates = iter(["taken", "winner"])
    generator = UniqueValueGenerator(racing, lambda: next(racing_candidates), max_attempts=3)
    assert generator.generate() == "winner"
    assert racing.insert_calls == 2

    exhausted = UniqueValueGenerator(repository, lambda: "fixed", max_attempts=2)
    with pytest.raises(ExternalServiceError):
        exhausted.generate()

    with pytest.raises(ValidationMoonError):
        UniqueValueGenerator(repository, lambda: "x", max_attempts=0)


def test_unique_generator_with_token_factory() -> None:
    repository = _MemoryRepository()
    generator = UniqueValueGenerator(repository, generate_token)
    generated = {generator.generate() for _ in range(100)}
    assert len(generated) == 100
    assert repository.values == generated


# GEN-03


def test_create_rng_is_isolated_and_deterministic() -> None:
    random.seed(12345)
    expected_global = [random.random() for _ in range(3)]

    random.seed(12345)
    rng_a = create_rng(42)
    rng_b = create_rng(42)
    rng_c = create_rng(43)
    assert isinstance(rng_a, random.Random)
    assert rng_a is not rng_b
    assert [rng_a.random() for _ in range(5)] == [rng_b.random() for _ in range(5)]
    assert create_rng("seed").random() == create_rng("seed").random()
    assert create_rng(b"seed").random() == create_rng(b"seed").random()
    assert create_rng(42).random() != rng_c.random() or rng_a.random() != rng_c.random()
    # Drawing from isolated instances must not advance global random state.
    assert [random.random() for _ in range(3)] == expected_global


def test_create_rng_none_is_independent() -> None:
    first = create_rng()
    second = create_rng()
    assert first is not second
    assert isinstance(first, random.Random)


# GEN-04


def test_password_policy_generation() -> None:
    policy = PasswordPolicy(
        length=20,
        min_lower=2,
        min_upper=2,
        min_digits=2,
        min_symbols=2,
    )
    for _ in range(50):
        password = generate_password(policy)
        assert len(password) == 20
        assert password_satisfies_policy(password, policy)
        assert sum(ch.islower() for ch in password) >= 2
        assert sum(ch.isupper() for ch in password) >= 2
        assert sum(ch.isdigit() for ch in password) >= 2
        assert sum(ch in policy.symbols for ch in password) >= 2

    assert password_satisfies_policy(generate_password(), PasswordPolicy())
    assert len({generate_password() for _ in range(50)}) == 50


def test_password_policy_validation_and_fail_closed() -> None:
    with pytest.raises(ValidationMoonError):
        PasswordPolicy(length=3, min_lower=1, min_upper=1, min_digits=1, min_symbols=1)
    with pytest.raises(ValidationMoonError):
        PasswordPolicy(length=10, min_symbols=2, symbols="!")
    with pytest.raises(ValidationMoonError):
        generate_password(PasswordPolicy(length=8, min_lower=9))
    with pytest.raises(ValidationMoonError):
        PasswordPolicy(length=0)
    policy = PasswordPolicy(length=12, min_symbols=2, symbols="!@")
    assert not password_satisfies_policy("lowercaseonly", policy)
    assert not password_satisfies_policy("Short1!", policy)


def test_password_generation_does_not_use_global_random(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("global random must not be used")

    monkeypatch.setattr(random, "choice", _forbidden)
    monkeypatch.setattr(random, "shuffle", _forbidden)
    assert password_satisfies_policy(generate_password(), PasswordPolicy())


# GEN-05


def test_qr_png_and_high_error_correction() -> None:
    matrix = qr_matrix("https://example.com/hello?x=1", border=4)
    assert len(matrix) == len(matrix[0])
    # Finder pattern check at top-left including quiet zone.
    for row, col in ((4, 4), (10, 4), (4, 10)):
        assert matrix[row][col] is True
    assert matrix[5][5] is False

    payload, ec_level = _decode_qr_matrix(matrix, border=4)
    assert payload == "https://example.com/hello?x=1"
    # Error correction format indicator: H == 0b10.
    assert ec_level == 0b10

    png = generate_qr_png("https://example.com/hello?x=1")
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    image = Image.open(io.BytesIO(png))
    assert image.size == (len(matrix) * 10, len(matrix) * 10)

    other = qr_matrix("different payload", border=4)
    assert other != matrix


def test_qr_rejects_invalid_inputs() -> None:
    with pytest.raises(ValidationMoonError):
        qr_matrix("")
    with pytest.raises(ValidationMoonError):
        generate_qr_png("x" * 5000)
    with pytest.raises(ValidationMoonError):
        qr_matrix("x", border=-1)
    with pytest.raises(ValidationMoonError):
        qr_matrix("x", error_correction=999)


# GEN-06


def test_fake_data_is_deterministic_and_relationally_consistent() -> None:
    first = FakeDataFactory(seed=2024)
    users = first.users(20)
    orders = first.orders(users, 60)
    assert len(users) == 20
    assert len({user.id for user in users}) == 20
    assert len({user.email for user in users}) == 20
    assert all(isinstance(user, FakeUser) for user in users)
    assert all(isinstance(order, FakeOrder) for order in orders)
    user_ids = {user.id for user in users}
    assert all(order.user_id in user_ids for order in orders)
    assert all(order.amount > 0 for order in orders)
    assert all(order.currency == "USD" for order in orders)

    second = FakeDataFactory(seed=2024)
    assert second.users(20) == users
    assert second.orders(users, 60) == orders

    different = FakeDataFactory(seed=2025)
    assert different.users(20) != users

    with pytest.raises(ValidationMoonError):
        first.orders([], 1)
    with pytest.raises(ValidationMoonError):
        first.users(-1)


def test_fake_data_does_not_touch_global_faker_seed() -> None:
    global_fake = Faker()
    Faker.seed(777)
    expected = global_fake.name()
    Faker.seed(777)
    factory = FakeDataFactory(seed=99)
    factory.users(10)
    factory.orders(factory.users(3), 30)
    assert global_fake.name() == expected


# GEN-07


def test_slugify_normalizes_unicode() -> None:
    assert slugify("Café Münster") == "cafe-munster"
    assert slugify("  Hello,   World!  ") == "hello-world"
    assert slugify("Crème brûlée") == "creme-brulee"
    assert slugify("Straße") == "strasse"
    assert slugify("A/B\\C") == "a-b-c"
    assert slugify("---") == ""
    assert slugify("naïve\télan") == "naive-elan"
    assert slugify("x" * 100, max_length=10) == "x" * 10
    assert slugify("hello world", max_length=5) == "hello"
    with pytest.raises(ValidationMoonError):
        slugify("abc", max_length=0)


def test_unique_slug_handles_collisions_and_limit() -> None:
    existing: set[str] = set()
    slugs = []
    for source in ("Hello World", "hello-world", "hello world!", "Héllo Wörld"):
        slug = unique_slug(source, existing, max_length=20)
        slugs.append(slug)
        existing.add(slug)
    assert slugs == ["hello-world", "hello-world-2", "hello-world-3", "hello-world-4"]
    assert len(set(slugs)) == 4

    # Suffix is truncated to respect max_length.
    long_existing = {"aaaaa"}
    assert unique_slug("aaaaa", long_existing, max_length=7) == "aaaaa-2"
    assert unique_slug("!!!", set()) == "item"
    assert unique_slug("!!!", {"item"}) == "item-2"
    assert unique_slug("x", lambda candidate: candidate in {"x", "x-2"}) == "x-3"
    with pytest.raises(ValidationMoonError):
        unique_slug("abc", {"a"}, max_length=1)


# GEN-08


def test_otp_six_digits_with_ttl() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    otp = generate_otp(now=now)
    assert len(otp.code) == 6
    assert otp.code.isdigit()
    assert otp.expires_at == now + timedelta(seconds=300)
    assert verify_otp(otp, otp.code, now=now) is True
    assert verify_otp(otp, otp.code, now=now + timedelta(seconds=299)) is True
    assert verify_otp(otp, otp.code, now=now + timedelta(seconds=300)) is False
    assert verify_otp(otp, "000000" if otp.code != "000000" else "111111", now=now) is False

    leading_zero = generate_otp(now=now, randbelow=lambda upper: 42)
    assert leading_zero.code == "000042"
    assert verify_otp(leading_zero, "42", now=now) is False
    assert len({generate_otp(now=now).code for _ in range(500)}) > 100

    with pytest.raises(ValidationMoonError):
        generate_otp(now=datetime(2026, 1, 1))  # naive datetime
    with pytest.raises(ValidationMoonError):
        generate_otp(ttl_seconds=0)
    with pytest.raises(ValidationMoonError):
        generate_otp(length=3)
    with pytest.raises(ValidationMoonError):
        verify_otp(otp, otp.code, now=datetime(2026, 1, 1))


# GEN-09


def test_render_html_escapes_all_values() -> None:
    rendered = render_html(
        '<p>Hello $name</p><a title="${title}">${body}</a>',
        {
            "name": "<script>alert('x')</script>",
            "title": '"><img src=x onerror=1>',
            "body": "A & B",
        },
    )
    assert "<script>" not in rendered
    assert "<img" not in rendered
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in rendered
    assert "&quot;&gt;&lt;img src=x onerror=1&gt;" in rendered
    assert "A &amp; B" in rendered
    assert render_html("Price: $$5 for $item", {"item": "tea"}) == "Price: $5 for tea"
    with pytest.raises(ValidationMoonError):
        render_html("Hello $missing", {})
    with pytest.raises(ValidationMoonError):
        render_html("Broken $", {})


def test_render_xml_escapes_all_values() -> None:
    rendered = render_xml(
        "<user id='${id}'><name>${name}</name><note>${note}</note></user>",
        {"id": '1"2', "name": "<tag>&", "note": "it's"},
    )
    assert rendered == (
        "<user id='1&quot;2'><name>&lt;tag&gt;&amp;</name><note>it&apos;s</note></user>"
    )
    with pytest.raises(ValidationMoonError):
        render_xml("<x>${value}</x>", {})


# GEN-10


def test_deterministic_uuid_uses_hmac() -> None:
    key = b"super-secret-key"
    first = deterministic_uuid(key, "user:42", namespace="app.users")
    second = deterministic_uuid(key, "user:42", namespace="app.users")
    assert isinstance(first, uuid.UUID)
    assert first == second
    assert first.version == 8
    assert first.variant == uuid.RFC_4122
    assert deterministic_uuid("super-secret-key", "user:42", namespace="app.users") == first
    assert deterministic_uuid(key, "user:43", namespace="app.users") != first
    assert deterministic_uuid(key, "user:42", namespace="other") != first
    assert deterministic_uuid(b"other", "user:42", namespace="app.users") != first

    expected_digest = hmac.new(
        key,
        b"00000009app.users" + b"00000007user:42",
        hashlib.sha256,
    ).digest()[:16]
    assert first.bytes == uuid.UUID(bytes=expected_digest, version=8).bytes

    with pytest.raises(ValidationMoonError):
        deterministic_uuid(b"", "user:42")
    with pytest.raises(ValidationMoonError):
        deterministic_uuid(key, "")


def test_deterministic_token_is_deterministic_and_keyed() -> None:
    token = deterministic_token("key", "invoice:1", namespace="billing", nbytes=24)
    assert token == deterministic_token("key", "invoice:1", namespace="billing", nbytes=24)
    assert token != deterministic_token("key2", "invoice:1", namespace="billing", nbytes=24)
    assert token != deterministic_token("key", "invoice:2", namespace="billing", nbytes=24)
    assert len(token) == 32
    assert re.fullmatch(r"[A-Za-z0-9_-]+", token)
    with pytest.raises(ValidationMoonError):
        deterministic_token("key", "x", nbytes=8)
    with pytest.raises(ValidationMoonError):
        deterministic_token("", "x")


# GEN-11


def test_sqlite_invoice_numbers_are_race_free(tmp_path) -> None:
    db_path = tmp_path / "invoices.sqlite3"
    generator = InvoiceNumberGenerator(prefix="INV", width=6)
    period = "202601"

    def allocate(_: int) -> str:
        sequence = SqliteAtomicSequence(db_path)
        return generator.next_number(sequence, period=period)

    with ThreadPoolExecutor(max_workers=8) as pool:
        numbers = list(pool.map(allocate, range(200)))

    assert len(set(numbers)) == 200
    suffixes = sorted(int(number.rsplit("-", 1)[1]) for number in numbers)
    assert suffixes == list(range(1, 201))
    assert all(number.startswith("INV-202601-") for number in numbers)
    assert all(len(number) == len("INV-202601-000001") for number in numbers)

    # Separate sequence scopes are independent.
    sequence = SqliteAtomicSequence(db_path)
    assert generator.next_number(sequence, period="202602") == "INV-202602-000001"
    assert generator.next_number(sequence, period="202601") == "INV-202601-000201"


def test_invoice_generator_validates_inputs(tmp_path) -> None:
    generator = InvoiceNumberGenerator(prefix="INV", width=4)
    sequence = SqliteAtomicSequence(tmp_path / "seq.db")

    class BadAllocator:
        def allocate(self, scope: str) -> int:
            return 0

    with pytest.raises(ValidationMoonError):
        generator.next_number(BadAllocator(), period="202601")
    with pytest.raises(ValidationMoonError):
        generator.next_number(sequence, period="../escape")
    with pytest.raises(ValidationMoonError):
        InvoiceNumberGenerator(prefix="", width=4)
    with pytest.raises(ValidationMoonError):
        InvoiceNumberGenerator(prefix="INV", width=0)

    class FailingAllocator:
        def allocate(self, scope: str) -> int:
            raise sqlite3.OperationalError("locked")

    with pytest.raises(ExternalServiceError):
        SqliteAtomicSequence("/nonexistent-directory-xyz/db.sqlite3").allocate("scope")


# GEN-12


def test_to_identifier_styles_and_validity() -> None:
    assert to_identifier("123 foo-bar", style=IdentifierStyle.SNAKE) == "_123_foo_bar"
    assert to_identifier("HelloWorld", style=IdentifierStyle.SNAKE) == "hello_world"
    assert to_identifier("hello world", style=IdentifierStyle.CAMEL) == "helloWorld"
    assert to_identifier("hello-world", style=IdentifierStyle.PASCAL) == "HelloWorld"
    assert to_identifier("hello world", style=IdentifierStyle.SCREAMING_SNAKE) == "HELLO_WORLD"
    assert to_identifier("class", style=IdentifierStyle.SNAKE) == "class_"
    assert to_identifier("class", style=IdentifierStyle.PASCAL) == "Class"
    assert to_identifier("café naïve", style=IdentifierStyle.SNAKE) == "cafe_naive"
    assert to_identifier("!!!", style=IdentifierStyle.SNAKE) == "value"
    assert to_identifier("!!!", style=IdentifierStyle.SNAKE, fallback="item") == "item"
    assert to_identifier("hello", style=IdentifierStyle.SNAKE) == "hello"

    for raw in ("123 foo-bar", "class", "def", "for", "café", "!!!", "a-b.c", "None", "x  y"):
        for style in IdentifierStyle:
            result = to_identifier(raw, style=style)
            assert is_valid_identifier(result), (raw, style, result)
            assert not keyword.iskeyword(result)


def test_to_identifier_rejects_invalid_fallback() -> None:
    with pytest.raises(ValidationMoonError):
        to_identifier("!!!", fallback="123 bad")
    with pytest.raises(ValidationMoonError):
        to_identifier("!!!", fallback="class")


# GEN-13


def test_dataclass_code_generator_is_deterministic_and_valid() -> None:
    fields = [
        CodeField("user id", "int"),
        CodeField("first-name", "str"),
        CodeField("active", "bool", "True"),
    ]
    code = generate_dataclass_code("UserRecord", fields, frozen=True)
    assert code == generate_dataclass_code("UserRecord", fields, frozen=True)
    assert "from __future__ import annotations" in code
    assert "@dataclass(frozen=True)" in code
    assert "class UserRecord:" in code
    assert "    user_id: int" in code
    assert "    first_name: str" in code
    assert "    active: bool = True" in code
    assert code.endswith("\n")

    namespace: dict[str, object] = {}
    exec(compile(code, "<generated>", "exec"), namespace)
    cls = namespace["UserRecord"]
    instance = cls(user_id=1, first_name="A", active=False)  # type: ignore[operator]
    assert instance.user_id == 1  # type: ignore[attr-defined]

    unfrozen = generate_dataclass_code("UserRecord", [("name", "str")], frozen=False)
    assert "@dataclass" in unfrozen
    assert "@dataclass(frozen=True)" not in unfrozen

    empty = generate_dataclass_code("Empty", [])
    assert "    pass" in empty

    with pytest.raises(ValidationMoonError):
        generate_dataclass_code("class", fields)
    with pytest.raises(ValidationMoonError):
        generate_dataclass_code("Bad Name", fields)
    with pytest.raises(ValidationMoonError):
        generate_dataclass_code("", fields)
    with pytest.raises(ValidationMoonError):
        generate_dataclass_code("Thing", [("a b", "int"), ("a-b", "str")])
    with pytest.raises(ValidationMoonError):
        generate_dataclass_code("Thing", [CodeField("a", "not valid type!")])
    with pytest.raises(ValidationMoonError):
        generate_dataclass_code("Thing", [CodeField("x", "int", "line\nbreak")])


def test_dataclass_code_generator_does_not_depend_on_hash_seed() -> None:
    import os
    import subprocess
    import sys

    script = (
        "from PythonMoonAPI.generator.codegen import CodeField, generate_dataclass_code\n"
        "print(generate_dataclass_code('Item', [CodeField('x', 'int'), "
        "CodeField('y', 'str', 'a')]), end='')\n"
    )
    outputs = []
    for seed in ("1", "987654"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        outputs.append(result.stdout)
    assert outputs[0] == outputs[1]
    assert outputs[0] == generate_dataclass_code(
        "Item", [CodeField("x", "int"), CodeField("y", "str", "a")]
    )
