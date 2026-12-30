"""Dependency injection container dengan scope lifetime yang jelas (APP-07)."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, TypeVar

from PythonMoonAPI.core.errors import ConfigError

__all__ = ["Container", "RequestScope", "Scope"]

T = TypeVar("T")


class Scope(StrEnum):
    """Lifetime scope untuk dependency yang didaftarkan."""

    SINGLETON = "singleton"
    REQUEST = "request"
    TRANSIENT = "transient"


@dataclass(slots=True)
class _Registration:
    factory: Callable[[], Any]
    scope: Scope
    dispose: Callable[[Any], Any] | None = None


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class RequestScope:
    """Scope per-request yang menyimpan instance Scope.REQUEST dan membersihkannya saat keluar."""

    def __init__(self, container: Container) -> None:
        self._container = container
        self._instances: dict[type[Any], Any] = {}
        self._disposers: list[tuple[Callable[[Any], Any], Any]] = []

    async def resolve(self, key: type[T]) -> T:
        """Resolve dependency pada konteks request ini."""
        reg = self._container.get_registration(key)
        if reg.scope is Scope.REQUEST:
            if key not in self._instances:
                instance = await _maybe_await(reg.factory())
                self._instances[key] = instance
                if reg.dispose is not None:
                    self._disposers.append((reg.dispose, instance))
            return self._instances[key]
        return await self._container.resolve(key)

    async def close(self) -> None:
        """Jalankan disposer secara terbalik untuk seluruh instance request."""
        for dispose, instance in reversed(self._disposers):
            await _maybe_await(dispose(instance))
        self._disposers.clear()
        self._instances.clear()


class Container:
    """Container DI ringan dengan dukungan async factory dan disposal."""

    def __init__(self) -> None:
        self._registrations: dict[type[Any], _Registration] = {}
        self._singletons: dict[type[Any], Any] = {}
        self._singleton_locks: dict[type[Any], asyncio.Lock] = {}

    def register(
        self,
        key: type[T],
        factory: Callable[[], Any],
        *,
        scope: Scope = Scope.SINGLETON,
        dispose: Callable[[T], Any] | None = None,
    ) -> None:
        """Daftarkan factory untuk tipe tertentu."""
        if key in self._registrations:
            raise ConfigError(f"Dependency {key.__name__} sudah terdaftar.")
        self._registrations[key] = _Registration(factory=factory, scope=scope, dispose=dispose)

    def get_registration(self, key: type[Any]) -> _Registration:
        reg = self._registrations.get(key)
        if reg is None:
            raise ConfigError(f"Dependency {key.__name__} belum terdaftar.")
        return reg

    async def resolve(self, key: type[T]) -> T:
        """Resolve dependency di luar request scope (SINGLETON atau TRANSIENT)."""
        reg = self.get_registration(key)
        if reg.scope is Scope.REQUEST:
            raise ConfigError(
                f"Dependency {key.__name__} bertipe REQUEST dan harus di-resolve dalam request_scope()."
            )
        if reg.scope is Scope.TRANSIENT:
            return await _maybe_await(reg.factory())
        if key in self._singletons:
            return self._singletons[key]
        lock = self._singleton_locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._singletons:
                self._singletons[key] = await _maybe_await(reg.factory())
            return self._singletons[key]

    @asynccontextmanager
    async def request_scope(self) -> AsyncGenerator[RequestScope]:
        """Buat request scope baru dan pastikan seluruh resource dibersihkan."""
        scope = RequestScope(self)
        try:
            yield scope
        finally:
            await scope.close()

    async def close(self) -> None:
        """Bersihkan seluruh singleton yang memiliki disposer."""
        for key, instance in list(self._singletons.items()):
            reg = self._registrations.get(key)
            if reg is not None and reg.dispose is not None:
                await _maybe_await(reg.dispose(instance))
        self._singletons.clear()
