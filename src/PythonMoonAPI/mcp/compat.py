"""Pemeriksaan kompatibilitas dan pin versi SDK MCP.

Modul ini memverifikasi bahwa SDK ``mcp`` yang terpasang berada dalam rentang
yang diuji (``mcp>=2.4.1,<3``) dan menyediakan API v2 ``MCPServer`` serta
dukungan spesifikasi ``2026-07-28`` yang dipakai oleh wrapper.
"""

from __future__ import annotations

import importlib.metadata
import re
from dataclasses import dataclass

from mcp_types.version import KNOWN_PROTOCOL_VERSIONS, LATEST_PROTOCOL_VERSION

from PythonMoonAPI.mcp.errors import MCPCompatibilityError

__all__ = [
    "PROTOCOL_VERSION",
    "SDK_MAX_VERSION_EXCLUSIVE",
    "SDK_MIN_VERSION",
    "SDKCompatibility",
    "verify_sdk_compatibility",
]

SDK_MIN_VERSION = "2.4.1"
SDK_MAX_VERSION_EXCLUSIVE = "3.0.0"
PROTOCOL_VERSION = "2026-07-28"

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")
_REQUIRED_SERVER_ATTRS = (
    "add_tool",
    "call_tool",
    "list_tools",
    "streamable_http_app",
    "run_stdio_async",
)


@dataclass(frozen=True)
class SDKCompatibility:
    """Hasil pemeriksaan kompatibilitas SDK.

    Attributes:
        sdk_version: Versi SDK ``mcp`` yang terpasang.
        protocol_version: Versi spesifikasi yang ditargetkan wrapper.
        protocol_versions: Seluruh versi protokol yang didukung SDK.

    """

    sdk_version: str
    protocol_version: str
    protocol_versions: tuple[str, ...]


def _parse_version(version: str) -> tuple[int, int, int]:
    match = _VERSION_RE.match(version.strip())
    if match is None:
        raise MCPCompatibilityError(f"Format versi SDK MCP tidak dikenal: {version!r}.")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def verify_sdk_compatibility(installed_version: str | None = None) -> SDKCompatibility:
    """Verifikasi versi dan permukaan API SDK MCP yang terpasang.

    Args:
        installed_version: Versi opsional untuk pengujian; bila ``None`` versi
            dibaca dari metadata paket ``mcp``.

    Returns:
        Informasi kompatibilitas SDK.

    Raises:
        MCPCompatibilityError: Bila versi di luar rentang yang diuji, format
            tidak dikenal, atau API v2 yang diwajibkan tidak tersedia.

    Examples:
        >>> verify_sdk_compatibility().protocol_version
        '2026-07-28'

    """
    version = installed_version
    if version is None:
        try:
            version = importlib.metadata.version("mcp")
        except importlib.metadata.PackageNotFoundError as exc:
            raise MCPCompatibilityError("Paket SDK 'mcp' tidak terpasang.") from exc

    parsed = _parse_version(version)
    minimum = _parse_version(SDK_MIN_VERSION)
    maximum = _parse_version(SDK_MAX_VERSION_EXCLUSIVE)
    if parsed < minimum or parsed >= maximum:
        raise MCPCompatibilityError(
            f"Versi SDK MCP {version} di luar rentang yang didukung "
            f"({SDK_MIN_VERSION} <= x < {SDK_MAX_VERSION_EXCLUSIVE})."
        )

    try:
        from mcp.server import MCPServer
    except ImportError as exc:
        raise MCPCompatibilityError("MCPServer v2 tidak tersedia pada SDK MCP.") from exc

    missing = [name for name in _REQUIRED_SERVER_ATTRS if not hasattr(MCPServer, name)]
    if missing:
        raise MCPCompatibilityError(
            f"MCPServer tidak menyediakan API yang diwajibkan: {', '.join(missing)}."
        )

    if PROTOCOL_VERSION not in KNOWN_PROTOCOL_VERSIONS:
        raise MCPCompatibilityError(
            f"SDK MCP tidak mendukung spesifikasi {PROTOCOL_VERSION} "
            f"(terbaru: {LATEST_PROTOCOL_VERSION})."
        )

    return SDKCompatibility(
        sdk_version=version,
        protocol_version=PROTOCOL_VERSION,
        protocol_versions=tuple(KNOWN_PROTOCOL_VERSIONS),
    )
