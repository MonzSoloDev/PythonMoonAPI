"""CLI aplikasi dengan pemetaan exit code yang bermakna (APP-08)."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import TextIO

from PythonMoonAPI.app.settings import ConfigError, load_settings
from PythonMoonAPI.core.errors import MoonAPIError, exit_code_for
from PythonMoonAPI.core.version import get_version

__all__ = ["cli"]


def cli(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Jalankan perintah CLI dan kembalikan exit code standar."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    args = list(sys.argv[1:] if argv is None else argv)

    if not args:
        err.write("Perintah CLI dibutuhkan.\n")
        return 2

    command = args[0]
    if command == "version":
        out.write(f"{get_version()}\n")
        return 0

    if command == "check-config":
        try:
            load_settings(env_file=None)
        except ConfigError as exc:
            err.write(f"config_error: {exc}\n")
            return exit_code_for(exc)
        except MoonAPIError as exc:
            err.write(f"{exc.code}: {exc}\n")
            return exit_code_for(exc)
        out.write("Konfigurasi valid.\n")
        return 0

    err.write(f"Perintah tidak dikenal: {command}\n")
    return 2
