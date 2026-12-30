"""Konversi dokumen melalui LibreOffice dengan profil unik per proses dan timeout (CONV-13)."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from PythonMoonAPI.converter._process import SubprocessRunner
from PythonMoonAPI.core.errors import (
    ConfigError,
    ExternalServiceError,
    NotFoundError,
    ValidationMoonError,
)

__all__ = ["LibreOfficeConverter"]


class LibreOfficeConverter:
    """Wrapper LibreOffice headless dengan UserInstallation terisolasi."""

    def __init__(
        self,
        *,
        binary: str = "soffice",
        runner: SubprocessRunner | None = None,
        timeout: float = 60.0,
        profile_root: Path | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValidationMoonError("Timeout LibreOffice harus lebih besar dari 0.")
        if runner is None:
            resolved = shutil.which(binary) if "/" not in binary else binary
            if resolved is None or not Path(resolved).exists():
                raise ExternalServiceError(f"Binary LibreOffice tidak ditemukan: {binary}")
            self._binary = resolved
            self._runner = SubprocessRunner()
        else:
            self._binary = binary
            self._runner = runner
        self._timeout = timeout
        self._profile_root = profile_root

    def convert(
        self,
        source: Path,
        target_format: str = "pdf",
        *,
        outdir: Path,
        timeout: float | None = None,
    ) -> Path:
        """Konversi dokumen menggunakan profil LibreOffice sementara yang unik."""
        outdir.mkdir(parents=True, exist_ok=True)
        if not target_format.strip() or not target_format.isalnum():
            raise ValidationMoonError(f"Format target tidak valid: {target_format!r}")
        if not source.exists():
            raise NotFoundError(f"File sumber tidak ditemukan: {source}")
        effective_timeout = self._timeout if timeout is None else timeout
        if self._profile_root is not None:
            self._profile_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix=f"lo_profile_{os.getpid()}_",
            dir=str(self._profile_root) if self._profile_root is not None else None,
        ) as profile_dir:
            profile_uri = Path(profile_dir).resolve().as_uri()
            cmd = [
                self._binary,
                "--headless",
                "--nologo",
                "--nodefault",
                "--norestore",
                f"-env:UserInstallation={profile_uri}",
                "--convert-to",
                target_format,
                "--outdir",
                str(outdir),
                str(source),
            ]
            result = self._runner.run(cmd, timeout=effective_timeout)
            if result.returncode != 0:
                raise ExternalServiceError(
                    f"LibreOffice gagal dengan exit code {result.returncode}: "
                    f"{result.stderr.decode('utf-8', errors='replace')}"
                )
        expected = outdir / f"{source.stem}.{target_format}"
        return expected
