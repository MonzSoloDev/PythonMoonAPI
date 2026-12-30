"""Validasi argumen tool call, retry terbatas, dan fallback (AI-06)."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ValidationError

from PythonMoonAPI.ai.errors import ToolArgumentError, ToolExecutionError
from PythonMoonAPI.ai.types import ToolCall

__all__ = [
    "ToolCall",
    "ToolDefinition",
    "ToolRegistry",
    "ToolResult",
    "execute_tool_call",
]

ToolHandler = Callable[[BaseModel], Awaitable[Any]]
ToolFallback = Callable[[ToolCall, Exception], Awaitable[Any]]


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    """Definisi tool dengan model argumen Pydantic.

    Args:
        name: Nama unik tool.
        description: Deskripsi untuk model.
        args_model: Kelas Pydantic untuk memvalidasi argumen.
        handler: Fungsi async yang menerima instance ``args_model``.

    """

    name: str
    description: str
    args_model: type[BaseModel]
    handler: ToolHandler

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("Nama tool wajib diisi.")


@dataclass(frozen=True, slots=True)
class ToolResult:
    """Hasil eksekusi tool."""

    value: Any
    attempts: int
    used_fallback: bool


def _parse_arguments(call: ToolCall, args_model: type[BaseModel]) -> BaseModel:
    raw = call.arguments
    try:
        if isinstance(raw, str):
            loaded: object = json.loads(raw)
        else:
            loaded = dict(raw)
        if not isinstance(loaded, Mapping):
            raise ValueError("Argumen tool harus berupa objek.")
        return args_model.model_validate(loaded)
    except (json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise ToolArgumentError(f"Argumen tool {call.name!r} tidak valid.") from exc


class ToolRegistry:
    """Registry tool yang memvalidasi argumen dan mengeksekusi dengan aman."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, definition: ToolDefinition) -> None:
        """Daftarkan tool; nama ganda ditolak."""
        if definition.name in self._tools:
            raise ValueError(f"Tool {definition.name!r} sudah terdaftar.")
        self._tools[definition.name] = definition

    def get(self, name: str) -> ToolDefinition | None:
        """Ambil definisi tool berdasarkan nama."""
        return self._tools.get(name)

    def names(self) -> tuple[str, ...]:
        """Daftar nama tool yang terdaftar."""
        return tuple(self._tools)

    async def execute(
        self,
        call: ToolCall,
        *,
        max_attempts: int = 1,
        fallback: ToolFallback | None = None,
        retry_delay: float = 0.0,
    ) -> ToolResult:
        """Validasi dan jalankan tool call dengan retry terbatas.

        Args:
            call: Tool call dari model.
            max_attempts: Jumlah maksimum percobaan handler.
            fallback: Fungsi async cadangan bila seluruh percobaan gagal.
            retry_delay: Jeda dasar antar percobaan (detik).

        Returns:
            ToolResult berisi nilai, jumlah percobaan, dan status fallback.

        Raises:
            ToolExecutionError: Tool tidak dikenal atau gagal tanpa fallback.
            ToolArgumentError: Argumen tidak valid dan tidak ada fallback.
            ValueError: ``max_attempts`` kurang dari satu.

        """
        return await execute_tool_call(
            call,
            self,
            max_attempts=max_attempts,
            fallback=fallback,
            retry_delay=retry_delay,
        )


async def _invoke_fallback(
    call: ToolCall,
    error: Exception,
    fallback: ToolFallback | None,
) -> ToolResult:
    if fallback is None:
        raise error
    try:
        value = await fallback(call, error)
    except Exception as exc:
        raise ToolExecutionError("Fallback tool gagal.") from exc
    return ToolResult(value=value, attempts=0, used_fallback=True)


async def execute_tool_call(
    call: ToolCall,
    registry: ToolRegistry,
    *,
    max_attempts: int = 1,
    fallback: ToolFallback | None = None,
    retry_delay: float = 0.0,
) -> ToolResult:
    """Validasi argumen dengan Pydantic lalu eksekusi tool secara terbatas.

    Kesalahan argumen tidak di-retry (tidak akan berubah tanpa model baru),
    tetapi dapat diarahkan ke ``fallback``. Kesalahan handler di-retry hingga
    ``max_attempts`` lalu memakai ``fallback`` atau melempar error.

    Args:
        call: Tool call dari model.
        registry: Registry tool.
        max_attempts: Batas percobaan handler (minimal 1).
        fallback: Callback cadangan ``(call, error) -> value``.
        retry_delay: Jeda antar percobaan dalam detik.

    Returns:
        ToolResult.

    Raises:
        ValueError: ``max_attempts`` kurang dari satu atau ``retry_delay`` negatif.
        ToolExecutionError: Tool tidak dikenal, gagal, atau fallback gagal.
        ToolArgumentError: Argumen tidak valid dan tidak ada fallback.

    Examples:
        >>> import asyncio
        >>> from pydantic import BaseModel
        >>> class Args(BaseModel):
        ...     x: int
        >>> async def handler(args: Args) -> int:
        ...     return args.x * 2
        >>> registry = ToolRegistry()
        >>> registry.register(ToolDefinition("double", "x2", Args, handler))
        >>> asyncio.run(registry.execute(ToolCall("1", "double", {"x": 2}))).value
        4

    """
    if max_attempts < 1:
        raise ValueError("max_attempts minimal 1.")
    if retry_delay < 0:
        raise ValueError("retry_delay tidak boleh negatif.")

    definition = registry.get(call.name)
    if definition is None:
        error = ToolExecutionError(f"Tool {call.name!r} tidak dikenal.")
        return await _invoke_fallback(call, error, fallback)

    try:
        validated = _parse_arguments(call, definition.args_model)
    except ToolArgumentError as exc:
        if fallback is None:
            raise
        value = await _checked_fallback(call, exc, fallback)
        return ToolResult(value=value, attempts=0, used_fallback=True)

    last_error: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            value = await definition.handler(validated)
        except Exception as exc:
            last_error = exc
            if attempt >= max_attempts:
                break
            if retry_delay > 0:
                await asyncio.sleep(retry_delay * (2 ** (attempt - 1)))
            continue
        return ToolResult(value=value, attempts=attempt, used_fallback=False)

    error = ToolExecutionError(f"Tool {call.name!r} gagal setelah {max_attempts} percobaan.")
    error.__cause__ = last_error
    if fallback is None:
        raise error from last_error
    value = await _checked_fallback(call, error, fallback)
    return ToolResult(value=value, attempts=max_attempts, used_fallback=True)


async def _checked_fallback(call: ToolCall, error: Exception, fallback: ToolFallback) -> Any:
    try:
        return await fallback(call, error)
    except Exception as exc:
        raise ToolExecutionError("Fallback tool gagal.") from exc


# Pastikan modul tidak membawa helper yang tidak terpakai.
_ = contextlib
