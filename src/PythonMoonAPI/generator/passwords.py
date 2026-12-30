"""Pembuatan dan validasi password sesuai kebijakan dengan ``secrets``."""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = [
    "DEFAULT_SYMBOLS",
    "PasswordPolicy",
    "generate_password",
    "password_satisfies_policy",
]

DEFAULT_SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?"


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class PasswordPolicy:
    """Kebijakan password minimum.

    Attributes:
        length: Panjang minimum password.
        min_lower: Jumlah minimum huruf kecil.
        min_upper: Jumlah minimum huruf besar.
        min_digits: Jumlah minimum digit.
        min_symbols: Jumlah minimum simbol dari ``symbols``.
        symbols: Kumpulan karakter simbol yang diizinkan.

    """

    length: int = 16
    min_lower: int = 1
    min_upper: int = 1
    min_digits: int = 1
    min_symbols: int = 1
    symbols: str = DEFAULT_SYMBOLS

    def __post_init__(self) -> None:
        counts = {
            "length": self.length,
            "min_lower": self.min_lower,
            "min_upper": self.min_upper,
            "min_digits": self.min_digits,
            "min_symbols": self.min_symbols,
        }
        for name, value in counts.items():
            if not _is_int(value):
                raise ValidationMoonError(f"{name} harus bilangan bulat")
        if self.length < 1:
            raise ValidationMoonError("length harus >= 1")
        if any(
            value < 0
            for value in (
                self.min_lower,
                self.min_upper,
                self.min_digits,
                self.min_symbols,
            )
        ):
            raise ValidationMoonError("jumlah minimum tidak boleh negatif")
        if not isinstance(self.symbols, str):
            raise ValidationMoonError("symbols harus string")
        if self.min_symbols > 0:
            if not self.symbols:
                raise ValidationMoonError("symbols tidak boleh kosong bila min_symbols > 0")
            if any(char.isalnum() or char.isspace() for char in self.symbols):
                raise ValidationMoonError("symbols hanya boleh karakter simbol non-spasi")
            if len(set(self.symbols)) < self.min_symbols:
                raise ValidationMoonError("jumlah simbol unik kurang dari min_symbols")
        required = self.min_lower + self.min_upper + self.min_digits + self.min_symbols
        if required > self.length:
            raise ValidationMoonError("total kebutuhan minimum melebihi length")


def password_satisfies_policy(password: str, policy: PasswordPolicy) -> bool:
    """Periksa apakah password memenuhi kebijakan.

    Args:
        password: Password yang akan diperiksa.
        policy: Kebijakan yang berlaku.

    Returns:
        ``True`` bila semua syarat terpenuhi.

    Examples:
        >>> password_satisfies_policy("Abcdef1!", PasswordPolicy(length=8))
        True

    """
    if len(password) < policy.length:
        return False
    lower = sum(char.islower() for char in password)
    upper = sum(char.isupper() for char in password)
    digits = sum(char.isdigit() for char in password)
    symbols = sum(char in policy.symbols for char in password)
    return (
        lower >= policy.min_lower
        and upper >= policy.min_upper
        and digits >= policy.min_digits
        and symbols >= policy.min_symbols
    )


def generate_password(policy: PasswordPolicy | None = None) -> str:
    """Buat password acak kriptografis yang memenuhi kebijakan.

    Args:
        policy: Kebijakan password. Bila ``None``, pakai :class:`PasswordPolicy` default.

    Returns:
        Password yang memenuhi seluruh syarat kebijakan.

    Raises:
        ValidationMoonError: Kebijakan tidak valid atau tidak dapat dipenuhi.

    Examples:
        >>> policy = PasswordPolicy(length=12)
        >>> password_satisfies_policy(generate_password(policy), policy)
        True

    """
    active_policy = policy if policy is not None else PasswordPolicy()
    pools: list[tuple[int, str]] = [
        (active_policy.min_lower, string.ascii_lowercase),
        (active_policy.min_upper, string.ascii_uppercase),
        (active_policy.min_digits, string.digits),
        (active_policy.min_symbols, active_policy.symbols),
    ]

    characters: list[str] = []
    for count, pool in pools:
        if count > 0 and not pool:
            raise ValidationMoonError("pool karakter kosong untuk kebijakan ini")
        for _ in range(count):
            characters.append(secrets.choice(pool))

    all_characters = "".join(pool for _, pool in pools if pool)
    if not all_characters:
        raise ValidationMoonError("tidak ada karakter yang dapat dipakai")
    while len(characters) < active_policy.length:
        characters.append(secrets.choice(all_characters))

    secrets.SystemRandom().shuffle(characters)
    password = "".join(characters)
    if not password_satisfies_policy(password, active_policy):
        raise ValidationMoonError("password yang dihasilkan tidak memenuhi kebijakan")
    return password
