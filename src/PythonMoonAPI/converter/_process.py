"""Subprocess runner aman dengan timeout untuk modul converter."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from PythonMoonAPI.core.errors import ExternalServiceError, TimeoutMoonError, ValidationMoonError

__all__ = ["ProcessResult", "SubprocessRunner"]


@dataclass(frozen=True, slots=True)
class ProcessResult:
    """Hasil eksekusi subprocess."""

    returncode: int
    stdout: bytes
    stderr: bytes


class SubprocessRunner:
    """Menjalankan proses eksternal dengan validasi timeout dan error chaining."""

    def run(
        self,
        command: Sequence[str],
        *,
        input_data: bytes | None = None,
        timeout: float = 30.0,
        cwd: Path | None = None,
    ) -> ProcessResult:
        """Jalankan command eksternal dengan batas timeout."""
        if timeout <= 0:
            raise ValidationMoonError("Timeout subprocess harus lebih besar dari 0.")
        if not command:
            raise ValidationMoonError("Command subprocess tidak boleh kosong.")
        try:
            completed = subprocess.run(
                list(command),
                input=input_data,
                capture_output=True,
                timeout=timeout,
                cwd=cwd,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutMoonError(f"Subprocess timeout setelah {timeout}s.") from exc
        except OSError as exc:
            raise ExternalServiceError(f"Gagal menjalankan subprocess: {exc}") from exc
        return ProcessResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
