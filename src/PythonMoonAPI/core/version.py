"""Versi runtime PythonMoonAPI via ``importlib.metadata``."""

from __future__ import annotations

__all__ = ["get_version"]

_DISTRIBUTION_NAME = "python-moon-api"


def get_version(distribution: str = _DISTRIBUTION_NAME) -> str:
    """Baca versi paket saat runtime tanpa hardcode.

    ``importlib.metadata`` diimpor lazy agar impor ``PythonMoonAPI.core`` tetap ringan.

    Args:
        distribution: Nama distribution di metadata paket.

    Returns:
        Versi package, atau ``"0.0.0+unknown"`` bila metadata tidak tersedia.

    Examples:
        >>> isinstance(get_version(), str)
        True

    """
    from importlib import metadata

    try:
        return metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return "0.0.0+unknown"
