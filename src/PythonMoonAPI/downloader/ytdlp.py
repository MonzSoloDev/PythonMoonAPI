"""Adapter opsional lazy untuk yt-dlp dengan yt-dlp-ejs dan JavaScript runtime.

Persyaratan yang dipin dan didokumentasikan:

* ``yt-dlp[default]>=2025.11.12`` (versi 2025.11.12 adalah versi yang
  mewajibkan JavaScript runtime eksternal untuk dukungan penuh YouTube).
* ``yt-dlp-ejs>=0.1.0`` untuk solver challenge EJS.
* JavaScript runtime yang didukung: ``deno`` (default, >= 2.3), ``node``
  (>= 22), ``bun``, atau ``quickjs``. Bila paket ``yt-dlp-ejs`` tidak
  terpasang dan ``allow_remote_components`` aktif, adapter menambahkan
  ``--remote-components ejs:github`` sebagai fallback terkontrol.

Modul ini tidak mengimpor ``yt_dlp`` sama sekali; eksekusi dilakukan lewat
subprocess ``python -m yt_dlp`` sehingga impor modul tetap ringan dan aman bila
yt-dlp tidak terpasang.
"""

from __future__ import annotations

import asyncio
import importlib.util
import re
import shutil
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from PythonMoonAPI.core.errors import (
    ConfigError,
    ExternalServiceError,
    TimeoutMoonError,
    ValidationMoonError,
)
from PythonMoonAPI.downloader.filename import sanitize_filename

__all__ = [
    "MIN_YTDLP_VERSION",
    "YTDLP_EJS_REQUIREMENT",
    "YTDLP_REQUIREMENT",
    "CommandResult",
    "CommandRunner",
    "YtDlpAdapter",
    "YtDlpConfig",
]

MIN_YTDLP_VERSION = "2025.11.12"
YTDLP_EJS_REQUIREMENT = "yt-dlp-ejs>=0.1.0"
YTDLP_REQUIREMENT = f"yt-dlp[default]>={MIN_YTDLP_VERSION}, {YTDLP_EJS_REQUIREMENT}"
_SUPPORTED_RUNTIMES = frozenset({"deno", "node", "bun", "quickjs", "quickjs-ng"})
_VERSION_PATTERN = re.compile(r"(\d{4})\.(\d{1,2})\.(\d{1,2})")


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Hasil eksekusi subprocess.

    Examples:
        >>> CommandResult(returncode=0, stdout="ok\\n", stderr="").returncode
        0

    """

    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """Kontrak runner subprocess async yang dapat disuntikkan."""

    async def __call__(self, args: Sequence[str], *, timeout: float) -> CommandResult:
        """Jalankan ``args`` dengan batas waktu ``timeout`` detik."""
        ...


@dataclass(frozen=True, slots=True)
class YtDlpConfig:
    """Konfigurasi adapter yt-dlp.

    Attributes:
        runtime: JavaScript runtime utama (misalnya ``deno`` atau
            ``node:/usr/bin/node``).
        fallback_runtimes: Runtime cadangan berurutan bila runtime utama tidak
            ditemukan.
        allow_remote_components: Izinkan fallback ``--remote-components
            ejs:github`` saat ``yt-dlp-ejs`` tidak terpasang.
        output_template: Template nama file yt-dlp.
        timeout: Batas waktu satu eksekusi yt-dlp dalam detik.
        extra_args: Argumen tambahan yang diteruskan ke yt-dlp.
        validate_version: Periksa versi yt-dlp sebelum mengunduh.

    Examples:
        >>> YtDlpConfig().runtime
        'deno'

    """

    runtime: str = "deno"
    fallback_runtimes: tuple[str, ...] = ("node", "bun", "quickjs")
    allow_remote_components: bool = True
    output_template: str = "%(title)s.%(ext)s"
    timeout: float = 300.0
    extra_args: tuple[str, ...] = ()
    validate_version: bool = True

    def __post_init__(self) -> None:
        """Validasi konfigurasi runtime dan timeout."""
        if self.timeout <= 0:
            raise ConfigError("timeout yt-dlp harus > 0.")
        if not self.runtime or any(ch in self.runtime for ch in "\r\n\x00"):
            raise ConfigError("runtime yt-dlp tidak valid.")
        base = self.runtime.split(":", 1)[0]
        if base not in _SUPPORTED_RUNTIMES:
            raise ConfigError(f"Runtime JavaScript tidak didukung: {base}")
        for runtime in self.fallback_runtimes:
            name = runtime.split(":", 1)[0]
            if name not in _SUPPORTED_RUNTIMES:
                raise ConfigError(f"Runtime fallback tidak didukung: {runtime}")
        if any("\x00" in arg or "\n" in arg or "\r" in arg for arg in self.extra_args):
            raise ConfigError("extra_args yt-dlp mengandung karakter kontrol.")


async def _run_subprocess(args: Sequence[str], *, timeout: float) -> CommandResult:
    """Jalankan subprocess tanpa shell dan kumpulkan output terbatas."""
    process = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except TimeoutError:
        process.kill()
        await process.wait()
        raise
    return CommandResult(
        returncode=process.returncode if process.returncode is not None else 1,
        stdout=stdout_bytes.decode("utf-8", errors="replace"),
        stderr=stderr_bytes.decode("utf-8", errors="replace"),
    )


def _parse_version(value: str) -> tuple[int, int, int] | None:
    match = _VERSION_PATTERN.search(value.strip())
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _default_module_finder(name: str) -> object | None:
    return importlib.util.find_spec(name)


class YtDlpAdapter:
    """Adapter lazy untuk menjalankan yt-dlp sebagai subprocess.

    Args:
        config: Konfigurasi adapter; default aman.
        command_runner: Runner subprocess async yang dapat disuntikkan.
        which: Fungsi pencarian binary runtime (default ``shutil.which``).
        module_finder: Fungsi pengecekan modul tanpa impor.

    Examples:
        >>> YtDlpAdapter().config.runtime
        'deno'

    """

    def __init__(
        self,
        config: YtDlpConfig | None = None,
        *,
        command_runner: CommandRunner | None = None,
        which: Callable[[str], str | None] | None = None,
        module_finder: Callable[[str], object | None] | None = None,
    ) -> None:
        """Simpan konfigurasi dan dependensi tanpa mengimpor yt_dlp."""
        self._config = config or YtDlpConfig()
        self._runner: CommandRunner = command_runner or _run_subprocess
        self._which: Callable[[str], str | None] = which or shutil.which
        self._module_finder: Callable[[str], object | None] = (
            module_finder or _default_module_finder
        )

    @property
    def config(self) -> YtDlpConfig:
        """Konfigurasi adapter."""
        return self._config

    def _available(self, module: str) -> bool:
        return self._module_finder(module) is not None

    async def _run(self, args: Sequence[str], *, timeout: float) -> CommandResult:
        try:
            return await self._runner(args, timeout=timeout)
        except TimeoutError as exc:
            raise TimeoutMoonError(f"yt-dlp melebihi batas waktu {timeout:.0f} detik.") from exc
        except OSError as exc:
            raise ExternalServiceError(f"Gagal menjalankan yt-dlp: {exc}") from exc

    async def validate(self) -> str:
        """Pastikan yt-dlp terpasang dan versinya memenuhi batas minimum.

        Returns:
            String versi yt-dlp yang terdeteksi.

        Raises:
            ConfigError: yt-dlp tidak terpasang atau versinya terlalu lama.
            ExternalServiceError: Perintah ``--version`` gagal.
            TimeoutMoonError: Pemeriksaan versi melebihi batas waktu.

        """
        if not self._available("yt_dlp"):
            raise ConfigError(
                "yt-dlp tidak terpasang. Pasang dependensi berikut: "
                f"pip install '{YTDLP_REQUIREMENT}' serta JavaScript runtime "
                "(deno/node/bun/quickjs)."
            )
        result = await self._run(
            [sys.executable, "-m", "yt_dlp", "--version"],
            timeout=min(self._config.timeout, 30.0),
        )
        if result.returncode != 0:
            raise ExternalServiceError(
                f"yt-dlp --version gagal (kode {result.returncode}): {result.stderr.strip()[:300]}"
            )
        version_line = next(
            (line.strip() for line in result.stdout.splitlines() if line.strip()), ""
        )
        parsed = _parse_version(version_line)
        minimum = _parse_version(MIN_YTDLP_VERSION)
        if parsed is None or minimum is None:
            raise ExternalServiceError(
                f"Tidak dapat membaca versi yt-dlp dari output: {version_line!r}"
            )
        if parsed < minimum:
            raise ConfigError(
                f"versi yt-dlp {version_line} terlalu lama; butuh >= "
                f"{MIN_YTDLP_VERSION} dengan yt-dlp-ejs dan JavaScript runtime."
            )
        return version_line

    def _select_runtime(self) -> str:
        candidates = (self._config.runtime, *self._config.fallback_runtimes)
        seen: set[str] = set()
        for candidate in candidates:
            if candidate in seen:
                continue
            seen.add(candidate)
            binary = candidate.split(":", 1)[0]
            if self._which(binary):
                return candidate
        raise ConfigError(
            "JavaScript runtime tidak ditemukan. Pasang deno (disarankan), "
            "node >= 22, bun, atau quickjs dan pastikan ada di PATH."
        )

    async def download(
        self,
        url: str,
        destination_dir: Path,
        *,
        filename: str | None = None,
        extra_args: Sequence[str] = (),
    ) -> Path:
        """Unduh media memakai yt-dlp ke direktori tujuan.

        Args:
            url: URL http/https yang akan diunduh.
            destination_dir: Direktori output.
            filename: Nama file opsional yang akan disanitasi.
            extra_args: Argumen yt-dlp tambahan untuk pemanggilan ini.

        Returns:
            Path file media hasil unduhan.

        Raises:
            ValidationMoonError: URL tidak valid.
            ConfigError: yt-dlp/yt-dlp-ejs/runtime tidak tersedia atau versi
                terlalu lama.
            ExternalServiceError: yt-dlp gagal atau output tidak valid.
            TimeoutMoonError: Unduhan melebihi batas waktu.

        """
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValidationMoonError(f"URL yt-dlp tidak valid: {url}")
        if any("\x00" in arg or "\n" in arg or "\r" in arg for arg in extra_args):
            raise ValidationMoonError("extra_args yt-dlp mengandung karakter kontrol.")
        if self._config.validate_version:
            await self.validate()
        elif not self._available("yt_dlp"):
            raise ConfigError(f"yt-dlp tidak terpasang. Pasang: pip install '{YTDLP_REQUIREMENT}'")
        runtime = self._select_runtime()
        dest = Path(destination_dir)
        dest.mkdir(parents=True, exist_ok=True)
        dest_resolved = dest.resolve()
        if filename is not None:
            safe_name = sanitize_filename(filename)
            template = f"{Path(safe_name).stem or 'video'}.%(ext)s"
        else:
            template = self._config.output_template
        args: list[str] = [
            sys.executable,
            "-m",
            "yt_dlp",
            "--no-playlist",
            "--no-progress",
            "--newline",
            "--no-simulate",
            "--js-runtimes",
            runtime,
        ]
        if not self._available("yt_dlp_ejs"):
            if not self._config.allow_remote_components:
                raise ConfigError(
                    "Paket yt-dlp-ejs tidak terpasang dan remote components "
                    f"dinonaktifkan. Pasang '{YTDLP_EJS_REQUIREMENT}'."
                )
            args.extend(["--remote-components", "ejs:github"])
        args.extend(
            [
                "--print",
                "after_move:filepath",
                "--output",
                str(dest / template),
                *self._config.extra_args,
                *extra_args,
                url,
            ]
        )
        result = await self._run(args, timeout=self._config.timeout)
        if result.returncode != 0:
            raise ExternalServiceError(
                f"yt-dlp gagal (kode {result.returncode}): {result.stderr.strip()[:500]}"
            )
        output_line = next(
            (line.strip() for line in reversed(result.stdout.splitlines()) if line.strip()),
            "",
        )
        if not output_line:
            raise ExternalServiceError("yt-dlp tidak melaporkan path file hasil unduhan.")
        output_path = Path(output_line).expanduser().resolve()
        if not output_path.is_file():
            raise ExternalServiceError(f"File hasil yt-dlp tidak ditemukan: {output_path}")
        if not output_path.is_relative_to(dest_resolved):
            raise ExternalServiceError(
                f"Path hasil yt-dlp keluar dari direktori tujuan: {output_path}"
            )
        return output_path
