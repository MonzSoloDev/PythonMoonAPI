"""Pembuatan instance ``random.Random`` terisolasi tanpa menyentuh seed global."""

from __future__ import annotations

import random

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["create_rng"]


def create_rng(seed: int | str | bytes | None = None) -> random.Random:
    """Buat instance ``random.Random`` baru yang terpisah dari generator global.

    Args:
        seed: Seed deterministik. Bila ``None``, instance di-seed dari sumber
            sistem oleh ``random.Random`` tanpa memengaruhi modul ``random`` global.

    Returns:
        Instance ``random.Random`` yang independen.

    Raises:
        ValidationMoonError: Tipe seed tidak didukung.

    Examples:
        >>> create_rng(7).random() == create_rng(7).random()
        True

    """
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, (int, str, bytes))):
        raise ValidationMoonError("seed harus int, str, bytes, atau None")
    try:
        return random.Random(seed)
    except (TypeError, ValueError) as exc:
        raise ValidationMoonError("seed tidak valid") from exc
