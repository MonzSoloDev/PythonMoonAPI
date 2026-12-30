"""Generator: ID, token, password, QR, fake data, slug, OTP, template, dan kode."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "CodeField": ("PythonMoonAPI.generator.codegen", "CodeField"),
    "DuplicateValueError": ("PythonMoonAPI.generator.tokens", "DuplicateValueError"),
    "FakeDataFactory": ("PythonMoonAPI.generator.faker_data", "FakeDataFactory"),
    "FakeOrder": ("PythonMoonAPI.generator.faker_data", "FakeOrder"),
    "FakeUser": ("PythonMoonAPI.generator.faker_data", "FakeUser"),
    "IdentifierStyle": ("PythonMoonAPI.generator.codegen", "IdentifierStyle"),
    "InvoiceNumberGenerator": ("PythonMoonAPI.generator.invoice", "InvoiceNumberGenerator"),
    "OtpCode": ("PythonMoonAPI.generator.otp", "OtpCode"),
    "PasswordPolicy": ("PythonMoonAPI.generator.passwords", "PasswordPolicy"),
    "SequenceAllocator": ("PythonMoonAPI.generator.invoice", "SequenceAllocator"),
    "SqliteAtomicSequence": ("PythonMoonAPI.generator.invoice", "SqliteAtomicSequence"),
    "UniqueRepository": ("PythonMoonAPI.generator.tokens", "UniqueRepository"),
    "UniqueValueGenerator": ("PythonMoonAPI.generator.tokens", "UniqueValueGenerator"),
    "create_rng": ("PythonMoonAPI.generator.randomness", "create_rng"),
    "deterministic_token": ("PythonMoonAPI.generator.deterministic", "deterministic_token"),
    "deterministic_uuid": ("PythonMoonAPI.generator.deterministic", "deterministic_uuid"),
    "generate_dataclass_code": ("PythonMoonAPI.generator.codegen", "generate_dataclass_code"),
    "generate_otp": ("PythonMoonAPI.generator.otp", "generate_otp"),
    "generate_password": ("PythonMoonAPI.generator.passwords", "generate_password"),
    "generate_qr_png": ("PythonMoonAPI.generator.qr", "generate_qr_png"),
    "generate_token": ("PythonMoonAPI.generator.tokens", "generate_token"),
    "is_valid_identifier": ("PythonMoonAPI.generator.codegen", "is_valid_identifier"),
    "password_satisfies_policy": (
        "PythonMoonAPI.generator.passwords",
        "password_satisfies_policy",
    ),
    "qr_matrix": ("PythonMoonAPI.generator.qr", "qr_matrix"),
    "render_html": ("PythonMoonAPI.generator.templates", "render_html"),
    "render_xml": ("PythonMoonAPI.generator.templates", "render_xml"),
    "slugify": ("PythonMoonAPI.generator.slug", "slugify"),
    "to_identifier": ("PythonMoonAPI.generator.codegen", "to_identifier"),
    "unique_slug": ("PythonMoonAPI.generator.slug", "unique_slug"),
    "uuid7": ("PythonMoonAPI.generator.ids", "uuid7"),
    "verify_otp": ("PythonMoonAPI.generator.otp", "verify_otp"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(target[0])
    value: Any = getattr(module, target[1])
    globals()[name] = value
    return value
