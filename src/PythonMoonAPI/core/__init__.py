"""Modul inti ringan PythonMoonAPI (stdlib saja).

Seluruh atribut publik diekspor lazy agar ``import PythonMoonAPI.core`` tetap jauh di
bawah 100 ms dan tidak menarik modul berat seperti ``importlib.metadata`` atau
``multiprocessing`` sampai benar-benar dipakai.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from PythonMoonAPI.core.context import copy_context_vars, run_in_thread, scoped_patch
    from PythonMoonAPI.core.errors import (
        AuthError,
        ConfigError,
        ErrorMoonAPI,
        ExternalServiceError,
        MoonAPIError,
        NotFoundError,
        RateLimitError,
        SchemaError,
        TimeoutMoonError,
        ValidationMoonError,
        exit_code_for,
    )
    from PythonMoonAPI.core.lazy import LazyModule, load_attr, require_extra
    from PythonMoonAPI.core.multiprocessing import get_process_context, run_in_process
    from PythonMoonAPI.core.plugins import discover_plugins
    from PythonMoonAPI.core.resources import cleanup_stack, read_resource_text, resource_path
    from PythonMoonAPI.core.tasks import TaskSupervisor
    from PythonMoonAPI.core.version import get_version

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AuthError": ("PythonMoonAPI.core.errors", "AuthError"),
    "ConfigError": ("PythonMoonAPI.core.errors", "ConfigError"),
    "ErrorMoonAPI": ("PythonMoonAPI.core.errors", "MoonAPIError"),
    "ExternalServiceError": ("PythonMoonAPI.core.errors", "ExternalServiceError"),
    "MoonAPIError": ("PythonMoonAPI.core.errors", "MoonAPIError"),
    "NotFoundError": ("PythonMoonAPI.core.errors", "NotFoundError"),
    "RateLimitError": ("PythonMoonAPI.core.errors", "RateLimitError"),
    "SchemaError": ("PythonMoonAPI.core.errors", "SchemaError"),
    "TimeoutMoonError": ("PythonMoonAPI.core.errors", "TimeoutMoonError"),
    "ValidationMoonError": ("PythonMoonAPI.core.errors", "ValidationMoonError"),
    "exit_code_for": ("PythonMoonAPI.core.errors", "exit_code_for"),
    "get_version": ("PythonMoonAPI.core.version", "get_version"),
    "LazyModule": ("PythonMoonAPI.core.lazy", "LazyModule"),
    "load_attr": ("PythonMoonAPI.core.lazy", "load_attr"),
    "require_extra": ("PythonMoonAPI.core.lazy", "require_extra"),
    "cleanup_stack": ("PythonMoonAPI.core.resources", "cleanup_stack"),
    "read_resource_text": ("PythonMoonAPI.core.resources", "read_resource_text"),
    "resource_path": ("PythonMoonAPI.core.resources", "resource_path"),
    "TaskSupervisor": ("PythonMoonAPI.core.tasks", "TaskSupervisor"),
    "discover_plugins": ("PythonMoonAPI.core.plugins", "discover_plugins"),
    "get_process_context": ("PythonMoonAPI.core.multiprocessing", "get_process_context"),
    "run_in_process": ("PythonMoonAPI.core.multiprocessing", "run_in_process"),
    "copy_context_vars": ("PythonMoonAPI.core.context", "copy_context_vars"),
    "run_in_thread": ("PythonMoonAPI.core.context", "run_in_thread"),
    "scoped_patch": ("PythonMoonAPI.core.context", "scoped_patch"),
}

_SUBMODULES = frozenset(
    {
        "context",
        "errors",
        "lazy",
        "multiprocessing",
        "plugins",
        "resources",
        "tasks",
        "typing",
        "version",
    }
)

__all__ = [
    "AuthError",
    "ConfigError",
    "ErrorMoonAPI",
    "ExternalServiceError",
    "LazyModule",
    "MoonAPIError",
    "NotFoundError",
    "RateLimitError",
    "SchemaError",
    "TaskSupervisor",
    "TimeoutMoonError",
    "ValidationMoonError",
    "cleanup_stack",
    "copy_context_vars",
    "discover_plugins",
    "exit_code_for",
    "get_process_context",
    "get_version",
    "load_attr",
    "read_resource_text",
    "require_extra",
    "resource_path",
    "run_in_process",
    "run_in_thread",
    "scoped_patch",
]


def __getattr__(name: str) -> Any:
    if name in _SUBMODULES:
        module = importlib.import_module(f"{__name__}.{name}")
        globals()[name] = module
        return module
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(target[0])
    value: Any = getattr(module, target[1])
    globals()[name] = value
    return value
