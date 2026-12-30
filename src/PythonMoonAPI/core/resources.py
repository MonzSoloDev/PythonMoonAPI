"""Akses resource paket lewat ``importlib.resources`` dan cleanup stack."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from importlib import resources as importlib_resources
from importlib.resources.abc import Traversable
from pathlib import Path

__all__ = ["cleanup_stack", "read_resource_text", "resource_path"]


def resource_path(package: str, resource: str) -> Traversable:
    """Dapatkan resource paket tanpa asumsi filesystem konvensional.

    Args:
        package: Nama paket (mis. ``"PythonMoonAPI.core"``).
        resource: Nama file resource relatif di dalam paket.

    Returns:
        Objek :class:`Traversable` yang mendukung zip/wheel.

    """
    return importlib_resources.files(package).joinpath(resource)


def read_resource_text(package: str, resource: str, *, encoding: str = "utf-8") -> str:
    """Baca resource teks dari paket.

    Args:
        package: Nama paket.
        resource: Nama file resource.
        encoding: Encoding teks.

    Returns:
        Isi resource.

    """
    return resource_path(package, resource).read_text(encoding=encoding)


@contextmanager
def cleanup_stack() -> Generator[ExitStack, None, None]:
    """Context manager stack yang menjalankan semua cleanup saat interrupt/exit.

    Yields:
        :class:`contextlib.ExitStack` untuk mendaftarkan ``callback``.

    Examples:
        >>> events: list[str] = []
        >>> with cleanup_stack() as stack:
        ...     _ = stack.callback(events.append, "closed")
        ...     _ = stack.callback(events.append, "flushed")
        >>> events
        ['flushed', 'closed']

    """
    with ExitStack() as stack:
        yield stack


def register_cleanup(stack: ExitStack, callback: Callable[[], object]) -> None:
    """Daftarkan callback cleanup (LIFO) pada stack."""
    stack.callback(callback)


def ensure_directory(path: Path) -> Path:
    """Buat direktori jika belum ada dan kembalikan path-nya."""
    path.mkdir(parents=True, exist_ok=True)
    return path
