"""Transport stdio MCP yang tidak pernah menulis noise ke stdout."""

from __future__ import annotations

import sys
from collections.abc import Generator
from contextlib import contextmanager, redirect_stdout
from typing import Protocol

import anyio

from PythonMoonAPI.logs import LoggingHandle, configure_logging

__all__ = [
    "StdioRunnable",
    "configure_stdio_logging",
    "run_stdio",
    "stdio_stdout_guard",
]


class StdioRunnable(Protocol):
    """Kontrak server yang dapat dijalankan di atas transport stdio."""

    async def run_stdio_async(self) -> None:
        """Jalankan server memakai stdio sampai koneksi selesai."""
        ...


@contextmanager
def stdio_stdout_guard() -> Generator[None, None, None]:
    """Alihkan seluruh ``print()``/penulisan ``sys.stdout`` ke ``sys.stderr``.

    Protokol stdio memakai stdout sebagai kanal frame JSON-RPC; menulis teks
    lain ke stdout akan merusak protokol. Guard ini adalah lapis pertahanan
    kedua di samping pengalihan file descriptor oleh SDK.

    Yields:
        ``None`` selama blok aktif.

    Examples:
        >>> with stdio_stdout_guard():
        ...     pass

    """
    with redirect_stdout(sys.stderr):
        yield


def configure_stdio_logging(level: str = "INFO") -> LoggingHandle:
    """Konfigurasi logging terpusat yang menulis ke ``sys.stderr``.

    Args:
        level: Level log root.

    Returns:
        Handle logging yang harus ditutup setelah server berhenti.

    Examples:
        >>> handle = configure_stdio_logging(level="WARNING")
        >>> handle.close()

    """
    return configure_logging(level, stream=sys.stderr, non_blocking=False)


def run_stdio(server: StdioRunnable, *, level: str = "INFO") -> None:
    """Jalankan server MCP melalui transport stdio dengan stdout terlindungi.

    Semua log terstruktur dikirim ke stderr dan ``sys.stdout`` dialihkan ke
    stderr selama server berjalan sehingga ``print()`` yang tidak sengaja tidak
    merusak protokol.

    Args:
        server: Server dengan method async ``run_stdio_async``.
        level: Level logging.

    Examples:
        >>> from mcp.server import MCPServer
        >>> run_stdio(MCPServer("demo"))  # doctest: +SKIP

    """
    handle = configure_stdio_logging(level)
    try:
        with stdio_stdout_guard():
            anyio.run(server.run_stdio_async)
    finally:
        handle.close()
