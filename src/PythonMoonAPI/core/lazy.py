"""Lazy import modul berat dan pengecekan optional extra."""

from __future__ import annotations

import importlib
from types import ModuleType
from typing import TYPE_CHECKING

from PythonMoonAPI.core.errors import ConfigError

if TYPE_CHECKING:
    from collections.abc import Iterable

__all__ = ["LazyModule", "load_attr", "require_extra"]


class LazyModule:
    """Proksi modul yang baru mengimpor modul asli saat atribut diakses.

    Args:
        name: Nama modul absolut yang diimpor secara lazy.

    Examples:
        >>> lazy = LazyModule("json")
        >>> lazy.dumps({"a": 1})
        '{"a": 1}'

    """

    __slots__ = ("_module", "_name")

    def __init__(self, name: str) -> None:
        self._name = name
        self._module: ModuleType | None = None

    @property
    def __name__(self) -> str:
        """Nama modul tanpa memicu impor."""
        return self._name

    def _load(self) -> ModuleType:
        if self._module is None:
            self._module = importlib.import_module(self._name)
        return self._module

    def __getattr__(self, item: str) -> object:
        """Teruskan akses atribut ke modul asli yang dimuat lazy."""
        if item.startswith("__") and item.endswith("__"):
            raise AttributeError(item)
        return getattr(self._load(), item)

    def __repr__(self) -> str:
        """Representasi ringkas tanpa memicu impor."""
        loaded = self._module is not None
        return f"LazyModule({self._name!r}, loaded={loaded})"


def load_attr(module: str, attr: str) -> object:
    """Impor modul lalu ambil atributnya.

    Args:
        module: Nama modul absolut.
        attr: Nama atribut di modul.

    Returns:
        Atribut yang diminta.

    Raises:
        ConfigError: Bila modul atau atribut tidak tersedia.

    """
    try:
        imported = importlib.import_module(module)
    except ImportError as exc:
        raise ConfigError(
            f"Modul '{module}' tidak tersedia. Pasang optional extra yang sesuai."
        ) from exc
    try:
        return getattr(imported, attr)
    except AttributeError as exc:
        raise ConfigError(f"Atribut '{attr}' tidak ada di modul '{module}'.") from exc


def require_extra(module_name: str, *, extra: str, packages: Iterable[str] = ()) -> ModuleType:
    """Impor modul dependensi dan gagal dengan pesan instalasi yang jelas.

    Args:
        module_name: Nama modul yang dibutuhkan.
        extra: Nama optional extra, misalnya ``"ai"``.
        packages: Nama paket yang harus dipasang (default ``module_name``).

    Returns:
        Modul yang berhasil diimpor.

    Raises:
        ConfigError: Bila modul tidak terpasang.

    """
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        install = " ".join(packages) or module_name
        raise ConfigError(
            f"Dependensi '{module_name}' tidak terpasang. Jalankan: "
            f"pip install 'python-moon-api[{extra}]' (paket: {install})."
        ) from exc
