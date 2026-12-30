"""FSM state di Redis melalui Protocol + adapter (BOT-09)."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from typing import Any, Protocol, cast

from PythonMoonAPI.core.errors import ConfigError, SchemaError

__all__ = [
    "FSMConversation",
    "RedisLike",
    "RedisStateStore",
    "StateStore",
]


class StateStore(Protocol):
    """Kontrak penyimpanan key-value async untuk state bot."""

    async def get(self, key: str) -> str | None:
        """Ambil nilai string atau ``None``."""
        ...

    async def set(self, key: str, value: str, *, ttl_seconds: float | None = None) -> None:
        """Simpan nilai dengan TTL opsional."""
        ...

    async def delete(self, key: str) -> None:
        """Hapus key."""
        ...

    async def set_if_absent(
        self, key: str, value: str, *, ttl_seconds: float | None = None
    ) -> bool:
        """Set nilai secara atomik hanya bila key belum ada."""
        ...


class RedisLike(Protocol):
    """Subset klien Redis async yang dibutuhkan adapter."""

    async def get(self, name: str) -> bytes | str | None:
        """Ambil nilai mentah."""
        ...

    async def set(
        self,
        name: str,
        value: str,
        *,
        ex: int | None = None,
        nx: bool = False,
    ) -> Any:
        """Set nilai dengan opsi expiry dan NX."""
        ...

    async def delete(self, *names: str) -> Any:
        """Hapus satu atau lebih key."""
        ...


def _ttl_seconds(value: float | None) -> int | None:
    if value is None:
        return None
    if value <= 0:
        raise ValueError("ttl_seconds harus positif.")
    return max(1, math.ceil(value))


class RedisStateStore:
    """Adapter :class:`StateStore` di atas klien Redis async.

    Klien disuntikkan agar dapat memakai pool yang dikelola aplikasi; state
    tidak pernah disimpan di memori proses.

    Args:
        client: Klien Redis async (misal ``redis.asyncio.Redis``).
        prefix: Prefix key untuk namespace aplikasi.

    Examples:
        >>> store = RedisStateStore(client, prefix="moon:bot:")  # doctest: +SKIP

    """

    def __init__(self, client: RedisLike, *, prefix: str = "moonapi:bot:") -> None:
        if not prefix:
            raise ConfigError("Prefix Redis tidak boleh kosong.")
        self._client = client
        self._prefix = prefix

    def _key(self, key: str) -> str:
        if not key:
            raise ValueError("key tidak boleh kosong.")
        return f"{self._prefix}{key}"

    async def get(self, key: str) -> str | None:
        """Ambil nilai dan decode bytes menjadi UTF-8."""
        raw = await self._client.get(self._key(key))
        if raw is None:
            return None
        if isinstance(raw, bytes):
            return raw.decode("utf-8")
        return raw

    async def set(self, key: str, value: str, *, ttl_seconds: float | None = None) -> None:
        """Simpan nilai dengan TTL opsional."""
        await self._client.set(self._key(key), value, ex=_ttl_seconds(ttl_seconds))
        return None

    async def delete(self, key: str) -> None:
        """Hapus key."""
        await self._client.delete(self._key(key))
        return None

    async def set_if_absent(
        self, key: str, value: str, *, ttl_seconds: float | None = None
    ) -> bool:
        """Set nilai secara atomik hanya bila key belum ada (``SET NX``)."""
        result = await self._client.set(
            self._key(key), value, ex=_ttl_seconds(ttl_seconds), nx=True
        )
        return bool(result)

    @classmethod
    def from_url(cls, url: str, *, prefix: str = "moonapi:bot:") -> RedisStateStore:
        """Buat adapter dengan mengimpor ``redis.asyncio`` secara lazy.

        Args:
            url: URL koneksi Redis.
            prefix: Prefix key.

        Returns:
            RedisStateStore baru.

        """
        try:
            import redis.asyncio as aioredis  # pyright: ignore[reportMissingTypeStubs]
        except ImportError as exc:
            raise ConfigError("Paket redis belum terpasang untuk bot.") from exc
        client = cast(RedisLike, aioredis.from_url(url))
        return cls(client, prefix=prefix)


class FSMConversation:
    """State machine percakapan per chat/user yang persisten di store.

    Args:
        store: State store (Redis adapter di produksi).
        namespace: Namespace FSM untuk memisahkan alur.
        ttl_seconds: TTL default state/data.

    Examples:
        >>> fsm = FSMConversation(store, namespace="checkout")
        >>> asyncio.run(fsm.set_state({"chat_id": 1, "user_id": 2}, "start"))

    """

    def __init__(self, store: StateStore, *, namespace: str, ttl_seconds: float = 300.0) -> None:
        if not namespace or ":" in namespace:
            raise ValueError("namespace tidak valid.")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds harus positif.")
        self._store = store
        self._namespace = namespace
        self._ttl = ttl_seconds

    def _key(self, scope: Mapping[str, object]) -> str:
        try:
            chat_id = scope["chat_id"]
            user_id = scope["user_id"]
        except KeyError as exc:
            raise ValueError("scope wajib memiliki chat_id dan user_id.") from exc
        if chat_id is None or user_id is None:
            raise ValueError("chat_id dan user_id tidak boleh None.")
        return f"fsm:{self._namespace}:{chat_id}:{user_id}"

    async def _load(self, key: str) -> tuple[str | None, dict[str, Any]]:
        raw = await self._store.get(key)
        if raw is None:
            return None, {}
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SchemaError("State FSM tidak valid.") from exc
        if not isinstance(payload, dict):
            raise SchemaError("State FSM harus berupa objek.")
        state = payload.get("state")
        data = payload.get("data", {})
        if state is not None and not isinstance(state, str):
            raise SchemaError("State FSM harus string.")
        if not isinstance(data, dict):
            raise SchemaError("Data FSM harus objek.")
        return state, dict(data)

    async def get_state(self, scope: Mapping[str, object]) -> str | None:
        """Ambil state saat ini atau ``None``."""
        state, _data = await self._load(self._key(scope))
        return state

    async def set_state(
        self, scope: Mapping[str, object], state: str, *, ttl_seconds: float | None = None
    ) -> None:
        """Set state dengan mempertahankan data yang ada."""
        key = self._key(scope)
        _old_state, data = await self._load(key)
        payload = json.dumps({"state": state, "data": data}, ensure_ascii=False)
        await self._store.set(key, payload, ttl_seconds=ttl_seconds or self._ttl)

    async def get_data(self, scope: Mapping[str, object]) -> dict[str, Any]:
        """Ambil salinan data FSM."""
        _state, data = await self._load(self._key(scope))
        return data

    async def update_data(
        self,
        scope: Mapping[str, object],
        values: Mapping[str, Any],
        *,
        ttl_seconds: float | None = None,
    ) -> None:
        """Gabungkan ``values`` ke data FSM dengan mempertahankan state."""
        key = self._key(scope)
        state, data = await self._load(key)
        data.update(values)
        payload = json.dumps({"state": state, "data": data}, ensure_ascii=False)
        await self._store.set(key, payload, ttl_seconds=ttl_seconds or self._ttl)

    async def clear(self, scope: Mapping[str, object]) -> None:
        """Hapus state dan data."""
        await self._store.delete(self._key(scope))
