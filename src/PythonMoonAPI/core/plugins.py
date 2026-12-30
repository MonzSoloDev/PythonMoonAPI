"""Plugin discovery melalui ``importlib.metadata`` entry points."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from PythonMoonAPI.core.errors import ConfigError

__all__ = ["PluginLoad", "discover_plugins", "load_plugins"]


class EntryPointLike(Protocol):
    """Kontrak minimal entry point agar mudah disuntik di test."""

    name: str
    value: str

    def load(self) -> Any:
        """Muat objek plugin."""
        ...


@dataclass(frozen=True, slots=True)
class PluginLoad:
    """Hasil pemuatan satu plugin."""

    name: str
    value: str
    plugin: object
    ok: bool
    error: str | None = None


def _entry_points(group: str, eps: Iterable[EntryPointLike] | None) -> list[EntryPointLike]:
    if eps is not None:
        return list(eps)
    from importlib import metadata

    selected = metadata.entry_points(group=group)
    return [ep for ep in selected]


def discover_plugins(
    group: str,
    *,
    entry_points: Iterable[EntryPointLike] | None = None,
) -> list[EntryPointLike]:
    """Temukan entry point plugin tanpa memuatnya.

    Args:
        group: Nama entry point group, mis. ``"pythonmoonapi.plugins"``.
        entry_points: Override untuk test/DI.

    Returns:
        Daftar entry point terurut berdasarkan nama.

    """
    eps = _entry_points(group, entry_points)
    return sorted(eps, key=lambda ep: ep.name)


def load_plugins[T](
    group: str,
    *,
    allowlist: Iterable[str] | None = None,
    factory: Callable[[object], T] | None = None,
    entry_points: Iterable[EntryPointLike] | None = None,
) -> list[PluginLoad]:
    """Muat plugin; plugin gagal tidak menghentikan plugin lain.

    Args:
        group: Entry point group.
        allowlist: Bila diisi, hanya nama plugin dalam allowlist yang dimuat.
        factory: Validator/konstruktor opsional untuk objek plugin.
        entry_points: Override untuk test/DI.

    Returns:
        Daftar hasil pemuatan.

    Examples:
        >>> load_plugins("x", entry_points=[])
        []

    """
    allowed = set(allowlist) if allowlist is not None else None
    results: list[PluginLoad] = []
    for ep in discover_plugins(group, entry_points=entry_points):
        if allowed is not None and ep.name not in allowed:
            continue
        try:
            loaded: object = ep.load()
            if factory is not None:
                loaded = factory(loaded)
        except Exception as exc:  # plugin pihak ketiga tidak boleh dipercaya
            results.append(
                PluginLoad(ep.name, ep.value, None, False, f"{type(exc).__name__}: {exc}")
            )
        else:
            results.append(PluginLoad(ep.name, ep.value, loaded, True))
    return results


def require_plugin(
    group: str,
    name: str,
    *,
    entry_points: Iterable[EntryPointLike] | None = None,
) -> object:
    """Muat tepat satu plugin berdasarkan nama atau gagal dengan ConfigError."""
    for ep in discover_plugins(group, entry_points=entry_points):
        if ep.name == name:
            try:
                return ep.load()
            except Exception as exc:
                raise ConfigError(f"Plugin '{name}' gagal dimuat: {exc}") from exc
    raise ConfigError(f"Plugin '{name}' tidak ditemukan di group '{group}'.")
