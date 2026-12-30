"""Utilitas shutdown graceful berbasis sinyal (BOT-04)."""

from __future__ import annotations

import asyncio
import signal

__all__ = ["install_signal_handlers"]


def install_signal_handlers(
    loop: asyncio.AbstractEventLoop,
    stop_event: asyncio.Event,
    *,
    signals: tuple[signal.Signals, ...] | None = None,
) -> bool:
    """Pasang handler SIGTERM/SIGINT yang meng-set ``stop_event``.

    Args:
        loop: Event loop yang berjalan.
        stop_event: Event yang di-set saat sinyal diterima.
        signals: Daftar sinyal; default SIGTERM dan SIGINT yang tersedia.

    Returns:
        ``True`` bila semua handler terpasang, ``False`` bila platform tidak
        mendukung (misal Windows) atau gagal.

    Examples:
        >>> event = asyncio.Event()
        >>> install_signal_handlers(asyncio.get_running_loop(), event)  # doctest: +SKIP

    """
    candidates = signals
    if candidates is None:
        names = ("SIGTERM", "SIGINT")
        candidates = tuple(
            value for name in names if (value := getattr(signal, name, None)) is not None
        )
    installed: list[signal.Signals] = []
    for sig in candidates:
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except (NotImplementedError, RuntimeError, ValueError):
            for added in installed:
                loop.remove_signal_handler(added)
            return False
        installed.append(sig)
    return bool(installed)
