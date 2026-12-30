"""PythonMoonAPI: library Python modular untuk kebutuhan produksi.

Modul inti tersedia tanpa dependensi pihak ketiga. Modul lain diimpor secara lazy
melalui subpaket masing-masing (contoh: ``import PythonMoonAPI.http``).

``__version__`` dibaca lazy agar impor paket tetap di bawah 100 ms.
"""

from __future__ import annotations

from typing import Any

__all__ = ["__version__"]


def __getattr__(name: str) -> Any:
    if name == "__version__":
        from PythonMoonAPI.core.version import get_version

        return get_version()
    raise AttributeError(name)
