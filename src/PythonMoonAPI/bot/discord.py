"""Discord persistent view: custom_id deterministik dan registry dispatch (BOT-12)."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from PythonMoonAPI.bot.errors import ConfigError

__all__ = [
    "CustomIdCodec",
    "DiscordInteraction",
    "PersistentViewRegistry",
    "decode_custom_id",
    "encode_custom_id",
]

_PART_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_PAYLOAD_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_MAX_CUSTOM_ID = 100


def encode_custom_id(namespace: str, action: str, payload: str = "") -> str:
    """Buat custom_id Discord yang deterministik dan pendek.

    Format: ``namespace:action`` atau ``namespace:action:payload``. Semua bagian
    hanya boleh berisi ``[A-Za-z0-9_-]`` dan total panjang maksimum 100 karakter.

    Args:
        namespace: Namespace fitur/view.
        action: Aksi tombol/select.
        payload: Data tambahan opsional.

    Returns:
        Custom ID siap dipakai komponen persistent view.

    Raises:
        ConfigError: Bila format atau panjang tidak valid.

    Examples:
        >>> encode_custom_id("ticket", "close", "42")
        'ticket:close:42'

    """
    if not _PART_RE.fullmatch(namespace):
        raise ConfigError("Namespace custom_id tidak valid.")
    if not _PART_RE.fullmatch(action):
        raise ConfigError("Action custom_id tidak valid.")
    if not _PAYLOAD_RE.fullmatch(payload):
        raise ConfigError("Payload custom_id tidak valid.")
    custom_id = f"{namespace}:{action}" if payload == "" else f"{namespace}:{action}:{payload}"
    if len(custom_id) > _MAX_CUSTOM_ID:
        raise ConfigError("custom_id melebihi 100 karakter.")
    return custom_id


def decode_custom_id(custom_id: str) -> tuple[str, str, str] | None:
    """Decode custom_id; kembalikan ``None`` bila malformed.

    Args:
        custom_id: Nilai custom_id dari interaksi Discord.

    Returns:
        Tuple ``(namespace, action, payload)`` atau ``None``.

    """
    if not custom_id or len(custom_id) > _MAX_CUSTOM_ID:
        return None
    parts = custom_id.split(":")
    if len(parts) == 2:
        namespace, action = parts
        payload = ""
    elif len(parts) == 3:
        namespace, action, payload = parts
    else:
        return None
    if not _PART_RE.fullmatch(namespace) or not _PART_RE.fullmatch(action):
        return None
    if not _PAYLOAD_RE.fullmatch(payload):
        return None
    return namespace, action, payload


@dataclass(frozen=True, slots=True)
class DiscordInteraction:
    """Data interaksi komponen Discord yang sudah dinormalisasi."""

    interaction_id: str
    custom_id: str
    user_id: str
    data: Mapping[str, Any]
    namespace: str = ""
    action: str = ""
    payload: str = ""


ViewHandler = Callable[[DiscordInteraction], Awaitable[None]]


class CustomIdCodec:
    """Codec custom_id berversi untuk namespace tertentu.

    Args:
        namespace: Namespace view.
        version: Versi skema custom_id (>= 1).

    """

    def __init__(self, namespace: str, *, version: int = 1) -> None:
        if not _PART_RE.fullmatch(namespace):
            raise ConfigError("Namespace codec tidak valid.")
        if version < 1:
            raise ConfigError("Versi codec minimal 1.")
        self._namespace = namespace
        self._version = version
        self._prefix = f"{namespace}_v{version}"

    @property
    def prefix(self) -> str:
        """Token namespace berversi yang dipakai di custom_id."""
        return self._prefix

    def encode(self, action: str, payload: str = "") -> str:
        """Encode action/payload untuk namespace dan versi ini."""
        return encode_custom_id(self._prefix, action, payload)

    def decode(self, custom_id: str) -> tuple[str, str] | None:
        """Decode menjadi ``(action, payload)`` bila namespace/versi cocok."""
        decoded = decode_custom_id(custom_id)
        if decoded is None:
            return None
        namespace, action, payload = decoded
        if namespace != self._prefix:
            return None
        return action, payload

    def matches(self, custom_id: str) -> bool:
        """Apakah custom_id dimiliki namespace/versi codec ini."""
        return self.decode(custom_id) is not None


class PersistentViewRegistry:
    """Registry handler komponen persistent view berbasis custom_id.

    Registry tidak menyimpan state per interaksi sehingga view tetap berfungsi
    setelah proses restart selama handler didaftarkan ulang dengan namespace dan
    action yang sama.

    Examples:
        >>> registry = PersistentViewRegistry()
        >>> registry.register("ticket", "close", handler)  # doctest: +SKIP

    """

    def __init__(self) -> None:
        self._handlers: dict[tuple[str, str], ViewHandler] = {}

    def register(self, namespace: str, action: str, handler: ViewHandler) -> None:
        """Daftarkan handler untuk ``(namespace, action)``."""
        encode_custom_id(namespace, action)
        key = (namespace, action)
        if key in self._handlers:
            raise ConfigError(f"Handler untuk {namespace}:{action} sudah terdaftar.")
        self._handlers[key] = handler

    async def dispatch(self, interaction: DiscordInteraction) -> bool:
        """Dispatch interaksi ke handler berdasarkan custom_id.

        Args:
            interaction: Interaksi komponen.

        Returns:
            ``True`` bila handler ditemukan dan dipanggil; ``False`` untuk
            custom_id malformed atau tidak terdaftar (fail-closed).

        """
        decoded = decode_custom_id(interaction.custom_id)
        if decoded is None:
            return False
        namespace, action, payload = decoded
        handler = self._handlers.get((namespace, action))
        if handler is None:
            return False
        enriched = replace(
            interaction,
            namespace=namespace,
            action=action,
            payload=payload,
        )
        await handler(enriched)
        return True
