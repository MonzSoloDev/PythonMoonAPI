"""Pengunduh file async dengan SSRF guard, resume aman, dan penulisan atomik."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import ssl
import urllib.request
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

import httpx2

from PythonMoonAPI.core.errors import (
    ConfigError,
    ExternalServiceError,
    RateLimitError,
    TimeoutMoonError,
    ValidationMoonError,
)
from PythonMoonAPI.downloader.checksum import (
    ChecksumMismatchError,
    compute_checksum,
    verify_checksum,
)
from PythonMoonAPI.downloader.filename import (
    filename_from_content_disposition,
    sanitize_filename,
)
from PythonMoonAPI.downloader.ssrf import (
    DnsResolver,
    SsrfError,
    SsrfPolicy,
    SystemDnsResolver,
    validate_url,
)
from PythonMoonAPI.downloader.transport import SafeHttpTransport
from PythonMoonAPI.http.client import parse_retry_after
from PythonMoonAPI.http.config import HttpConfig, build_ssl_context

__all__ = [
    "AsyncDownloader",
    "DownloadConfig",
    "DownloadError",
    "DownloadResult",
    "InsufficientDiskSpaceError",
]

_DownloadSleeper = Callable[[float], Awaitable[None]]
_DiskUsage = Callable[[Path], tuple[int, int, int]]
_REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})
_RETRYABLE_STATUS = frozenset({408, 429, 502, 503, 504})


class DownloadError(ExternalServiceError):
    """Kegagalan proses unduhan eksternal."""


class InsufficientDiskSpaceError(ExternalServiceError):
    """Ruang disk tidak cukup untuk file yang akan diunduh."""


class _IncompleteBodyError(Exception):
    """Body response terpotong sebelum Content-Length terpenuhi."""


@dataclass(frozen=True, slots=True)
class DownloadConfig:
    """Konfigurasi :class:`AsyncDownloader`.

    Attributes:
        timeout: Timeout read/write default dalam detik.
        connect_timeout: Timeout koneksi dalam detik.
        pool_timeout: Timeout pool koneksi dalam detik.
        max_redirects: Jumlah redirect maksimum.
        max_retries: Jumlah retry maksimum untuk kegagalan sementara.
        retry_backoff: Basis backoff eksponensial dalam detik.
        max_retry_after: Batas maksimum penantian ``Retry-After``.
        max_concurrency: Jumlah unduhan paralel maksimum.
        max_file_bytes: Ukuran maksimum satu file.
        chunk_size: Ukuran buffer streaming.
        ca_bundle: Path CA kustom.
        ssl_context: ``SSLContext`` dengan verifikasi wajib aktif.
        proxy: URL proxy http/https eksplisit.
        trust_env: Hormati proxy dari environment.
        http2: Aktifkan HTTP/2 bila ``h2`` tersedia.
        user_agent: Header ``User-Agent``.
        keepalive_expiry: Umur koneksi idle pool.

    Examples:
        >>> DownloadConfig().max_concurrency
        4

    """

    timeout: float = 30.0
    connect_timeout: float = 10.0
    pool_timeout: float = 5.0
    max_redirects: int = 5
    max_retries: int = 3
    retry_backoff: float = 0.5
    max_retry_after: float = 120.0
    max_concurrency: int = 4
    max_file_bytes: int = 2 * 1024 * 1024 * 1024
    chunk_size: int = 65536
    ca_bundle: str | Path | None = None
    ssl_context: ssl.SSLContext | None = None
    proxy: str | None = None
    trust_env: bool = True
    http2: bool = False
    user_agent: str = "PythonMoonAPI-Downloader/0.2"
    keepalive_expiry: float = 30.0
    _resolved_ssl: ssl.SSLContext = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validasi konfigurasi dan bangun ``SSLContext`` fail-closed."""
        for name in (
            "timeout",
            "connect_timeout",
            "pool_timeout",
            "keepalive_expiry",
        ):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise ConfigError(f"{name} harus angka positif.")
        if self.max_redirects < 0 or self.max_retries < 0:
            raise ConfigError("max_redirects dan max_retries harus >= 0.")
        if self.max_concurrency < 1:
            raise ConfigError("max_concurrency harus >= 1.")
        if self.max_file_bytes < 1 or self.chunk_size < 1:
            raise ConfigError("max_file_bytes dan chunk_size harus positif.")
        if self.retry_backoff < 0 or self.max_retry_after < 0:
            raise ConfigError("retry_backoff dan max_retry_after tidak boleh negatif.")
        if self.proxy is not None:
            parsed = urlsplit(self.proxy)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ConfigError("Proxy harus berupa URL http/https yang valid.")
        try:
            context = build_ssl_context(
                HttpConfig(
                    ca_bundle=self.ca_bundle,
                    ssl_context=self.ssl_context,
                    trust_env=self.trust_env,
                )
            )
        except ConfigError:
            raise
        object.__setattr__(self, "_resolved_ssl", context)

    @property
    def resolved_ssl_context(self) -> ssl.SSLContext:
        """``SSLContext`` tervalidasi yang dipakai transport."""
        return self._resolved_ssl


@dataclass(frozen=True, slots=True)
class DownloadResult:
    """Hasil unduhan yang berhasil.

    Attributes:
        path: Path file final.
        filename: Nama file tersanitasi.
        size: Ukuran file dalam byte.
        checksum: Digest checksum bila diminta.
        resumed: Apakah unduhan melanjutkan file parsial.
        content_type: Nilai ``Content-Type`` response.
        etag: Nilai ``ETag`` response.
        last_modified: Nilai ``Last-Modified`` response.

    """

    path: Path
    filename: str
    size: int
    checksum: str | None
    resumed: bool
    content_type: str | None
    etag: str | None
    last_modified: str | None


def _environment_proxy(url: str) -> str | None:
    try:
        proxies = urllib.request.getproxies()
        host = urlsplit(url).hostname
        if host and urllib.request.proxy_bypass(host):
            return None
        scheme = urlsplit(url).scheme.lower()
        proxy = proxies.get(scheme) or proxies.get("all")
        if proxy:
            if "://" not in proxy:
                proxy = f"http://{proxy}"
            return str(proxy)
    except (OSError, ValueError):
        return None
    return None


class AsyncDownloader:
    """Pengunduh file async yang reusable dan thread-safe per event loop.

    Args:
        config: Konfigurasi unduhan; default aman.
        policy: Kebijakan SSRF default; default menolak alamat privat.
        resolver: Resolver DNS yang dapat disuntikkan.
        sleep: Fungsi sleep async untuk retry/``Retry-After``.
        disk_usage: Fungsi pemeriksa ruang disk, default ``shutil.disk_usage``.
        transport: Transport httpx2 kustom untuk pengujian.

    Examples:
        >>> AsyncDownloader().config.max_concurrency
        4

    """

    def __init__(
        self,
        config: DownloadConfig | None = None,
        *,
        policy: SsrfPolicy | None = None,
        resolver: DnsResolver | None = None,
        sleep: _DownloadSleeper | None = None,
        disk_usage: _DiskUsage | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        """Simpan konfigurasi dan dependensi yang disuntikkan."""
        self._config = config or DownloadConfig()
        self._policy = policy or SsrfPolicy()
        self._resolver: DnsResolver = resolver or SystemDnsResolver()
        self._sleep: _DownloadSleeper = sleep or asyncio.sleep
        self._disk_usage: _DiskUsage = disk_usage or self._safe_disk_usage
        self._injected_transport = transport
        self._semaphore = asyncio.Semaphore(self._config.max_concurrency)
        self._client: httpx2.AsyncClient | None = None
        self._closed = False

    @property
    def config(self) -> DownloadConfig:
        """Konfigurasi unduhan."""
        return self._config

    @staticmethod
    def _safe_disk_usage(path: Path) -> tuple[int, int, int]:
        usage = shutil.disk_usage(path)
        return usage.total, usage.used, usage.free

    async def __aenter__(self) -> AsyncDownloader:
        """Masuk async context manager."""
        return self

    async def __aexit__(self, *exc: object) -> None:
        """Tutup klien saat keluar async context manager."""
        await self.aclose()

    async def aclose(self) -> None:
        """Tutup klien dan transport; aman dipanggil berulang."""
        if self._closed:
            return
        self._closed = True
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _get_client(self, url: str, policy: SsrfPolicy) -> httpx2.AsyncClient:
        if self._client is not None:
            return self._client
        timeout = httpx2.Timeout(
            connect=self._config.connect_timeout,
            read=self._config.timeout,
            write=self._config.timeout,
            pool=self._config.pool_timeout,
        )
        if self._injected_transport is not None:
            self._client = httpx2.AsyncClient(
                transport=self._injected_transport,
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
                headers={"User-Agent": self._config.user_agent},
            )
            return self._client
        proxy = self._config.proxy
        if proxy is None and self._config.trust_env:
            proxy = _environment_proxy(url)
        transport = SafeHttpTransport(
            ssl_context=self._config.resolved_ssl_context,
            resolver=self._resolver,
            policy=policy,
            proxy=proxy,
            http2=self._config.http2,
            max_connections=max(self._config.max_concurrency * 2, 10),
            max_keepalive_connections=max(self._config.max_concurrency, 1),
            keepalive_expiry=self._config.keepalive_expiry,
        )
        self._client = httpx2.AsyncClient(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": self._config.user_agent},
        )
        return self._client

    def _timeout(self) -> httpx2.Timeout:
        return httpx2.Timeout(
            connect=self._config.connect_timeout,
            read=self._config.timeout,
            write=self._config.timeout,
            pool=self._config.pool_timeout,
        )

    def _backoff(self, attempt: int) -> float:
        return self._config.retry_backoff * (2**attempt)

    @staticmethod
    def _load_meta_validator(meta_path: Path, url: str) -> str | None:
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        if data.get("url") != url:
            return None
        validator = data.get("validator")
        return validator if isinstance(validator, str) and validator else None

    @staticmethod
    def _write_meta(meta_path: Path, url: str, validator: str | None) -> None:
        if validator is None:
            meta_path.unlink(missing_ok=True)
            return
        try:
            meta_path.write_text(json.dumps({"url": url, "validator": validator}), encoding="utf-8")
        except OSError:
            pass

    @staticmethod
    def _parse_content_range_start(value: str | None) -> int | None:
        if not value:
            return None
        parts = value.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bytes":
            return None
        range_spec = parts[1].split("/", 1)[0]
        start_text, _, _end_text = range_spec.partition("-")
        try:
            return int(start_text)
        except ValueError:
            return None

    def _check_disk(self, directory: Path, needed: int) -> int:
        try:
            _total, _used, free = self._disk_usage(directory)
        except OSError as exc:
            raise DownloadError(f"Gagal memeriksa ruang disk: {exc}") from exc
        if free < needed:
            raise InsufficientDiskSpaceError(
                f"Ruang disk tidak cukup: butuh {needed} byte, tersedia {free} byte."
            )
        return free

    def _resolve_filename(
        self, response: httpx2.Response, current_url: str, filename_arg: str | None
    ) -> str:
        if filename_arg is not None:
            return filename_arg
        from_header = filename_from_content_disposition(response.headers.get("content-disposition"))
        if from_header:
            return from_header
        basename = urlsplit(current_url).path.rsplit("/", 1)[-1]
        decoded = unquote(basename)
        if not decoded:
            return "download"
        return sanitize_filename(decoded)

    async def download(
        self,
        url: str,
        destination_dir: Path,
        *,
        filename: str | None = None,
        headers: Mapping[str, str] | None = None,
        expected_checksum: str | None = None,
        checksum_algorithm: str = "sha256",
        overwrite: bool = False,
        resume: bool = True,
        max_bytes: int | None = None,
        policy: SsrfPolicy | None = None,
    ) -> DownloadResult:
        """Unduh ``url`` ke ``destination_dir`` secara streaming dan aman.

        Args:
            url: URL http/https sumber.
            destination_dir: Direktori tujuan; dibuat bila belum ada.
            filename: Override nama file; disanitasi sebelum dipakai.
            headers: Header request tambahan.
            expected_checksum: Digest yang diharapkan (opsional).
            checksum_algorithm: Algoritma checksum.
            overwrite: Izinkan menimpa file final yang sudah ada.
            resume: Izinkan resume parsial dengan ``Range`` + ``If-Range``.
            max_bytes: Batas ukuran file untuk unduhan ini.
            policy: Override kebijakan SSRF untuk unduhan ini.

        Returns:
            :class:`DownloadResult` berisi path final, ukuran, dan metadata.

        Raises:
            SsrfError: URL/redirect melanggar kebijakan SSRF.
            DownloadError: Kegagalan HTTP/transport/redirect/penulisan.
            InsufficientDiskSpaceError: Ruang disk tidak cukup.
            ChecksumMismatchError: Checksum tidak cocok.
            ValidationMoonError: Argumen atau URL tidak valid.
            TimeoutMoonError: Operasi melebihi batas waktu.

        Examples:
            >>> import asyncio
            >>> from pathlib import Path
            >>> async def run(downloader: AsyncDownloader, url: str, dest: Path):
            ...     return await downloader.download(url, dest)

        """
        if self._closed:
            raise DownloadError("Downloader sudah ditutup.")
        if max_bytes is not None and max_bytes < 1:
            raise ValidationMoonError("max_bytes harus positif.")
        filename_arg = sanitize_filename(filename) if filename is not None else None
        base_headers = dict(headers or {})
        active_policy = policy or self._policy
        async with self._semaphore:
            return await self._download_locked(
                url,
                Path(destination_dir),
                filename_arg=filename_arg,
                headers=base_headers,
                expected_checksum=expected_checksum,
                checksum_algorithm=checksum_algorithm,
                overwrite=overwrite,
                resume=resume,
                max_bytes=max_bytes,
                policy=active_policy,
            )

    async def _download_locked(
        self,
        url: str,
        destination_dir: Path,
        *,
        filename_arg: str | None,
        headers: dict[str, str],
        expected_checksum: str | None,
        checksum_algorithm: str,
        overwrite: bool,
        resume: bool,
        max_bytes: int | None,
        policy: SsrfPolicy,
    ) -> DownloadResult:
        destination_dir.mkdir(parents=True, exist_ok=True)
        dest_root = destination_dir.resolve()
        file_limit = self._config.max_file_bytes
        if max_bytes is not None:
            file_limit = min(file_limit, max_bytes)
        client = self._get_client(url, policy)
        current_url = url
        redirects = 0
        attempt = 0
        filename = filename_arg
        validator: str | None = None
        resumed = False
        target: Path | None = None
        temp: Path | None = None
        meta_path: Path | None = None

        while True:
            await validate_url(current_url, policy=policy, resolver=self._resolver)
            temp_size = 0
            if (
                resume
                and filename is not None
                and target is not None
                and temp is not None
                and temp.is_file()
            ):
                if validator is None and meta_path is not None:
                    validator = self._load_meta_validator(meta_path, current_url)
                if validator is not None:
                    temp_size = temp.stat().st_size
            use_range = temp_size > 0 and validator is not None
            request_headers = dict(headers)
            if use_range:
                request_headers["Range"] = f"bytes={temp_size}-"
                request_headers["If-Range"] = validator
            redirect_target: str | None = None
            retry_delay: float | None = None
            try:
                async with client.stream(
                    "GET",
                    current_url,
                    headers=request_headers,
                    timeout=self._timeout(),
                    follow_redirects=False,
                ) as response:
                    status = response.status_code
                    if status in _REDIRECT_STATUS:
                        location = response.headers.get("location")
                        if not location:
                            raise DownloadError(f"Redirect tanpa Location dari {current_url}.")
                        if redirects >= self._config.max_redirects:
                            raise DownloadError(
                                f"Redirect melebihi batas {self._config.max_redirects}."
                            )
                        redirect_target = urljoin(str(response.url), location)
                    elif status in _RETRYABLE_STATUS:
                        delay = parse_retry_after(response.headers.get("retry-after"))
                        if delay is None:
                            delay = self._backoff(attempt)
                        if delay > self._config.max_retry_after:
                            raise RateLimitError(
                                f"Retry-After {delay:.1f}s melebihi batas "
                                f"{self._config.max_retry_after}s."
                            )
                        if attempt >= self._config.max_retries:
                            if status == 429:
                                raise RateLimitError(
                                    f"HTTP 429 setelah {attempt + 1} percobaan untuk {url}."
                                )
                            raise DownloadError(
                                f"HTTP {status} setelah {attempt + 1} percobaan untuk {url}."
                            )
                        retry_delay = delay
                    elif status >= 400:
                        raise DownloadError(f"HTTP {status} untuk {current_url}.")
                    else:
                        if filename is None:
                            filename = self._resolve_filename(response, current_url, None)
                        target = dest_root / filename
                        if not target.resolve(strict=False).is_relative_to(dest_root):
                            raise SsrfError(f"Nama file keluar dari direktori tujuan: {filename}")
                        temp = dest_root / f".{filename}.part"
                        meta_path = dest_root / f".{filename}.part.meta"
                        if target.exists() and not overwrite:
                            raise ValidationMoonError(
                                f"File tujuan sudah ada: {target} (gunakan overwrite=True)."
                            )
                        append = False
                        offset = 0
                        if status == 206:
                            range_start = self._parse_content_range_start(
                                response.headers.get("content-range")
                            )
                            if not use_range or range_start != temp_size:
                                raise DownloadError(
                                    "Response 206 tidak sesuai offset Range yang diminta."
                                )
                            append = True
                            offset = temp_size
                            resumed = True
                        else:
                            # 200: mulai dari awal; buang parsial lama bila ada.
                            offset = 0
                            if temp.exists():
                                temp.unlink()
                        etag = response.headers.get("etag")
                        last_modified = response.headers.get("last-modified")
                        new_validator = etag or last_modified
                        if new_validator is not None:
                            validator = new_validator
                        elif status == 200:
                            validator = None
                        self._write_meta(meta_path, current_url, validator)
                        content_length_header = response.headers.get("content-length")
                        remaining_expected: int | None = None
                        if content_length_header is not None:
                            try:
                                remaining_expected = int(content_length_header)
                            except ValueError as exc:
                                raise DownloadError("Header Content-Length tidak valid.") from exc
                            if remaining_expected < 0:
                                raise DownloadError("Header Content-Length negatif.")
                        total_expected = (
                            offset + remaining_expected if remaining_expected is not None else None
                        )
                        if total_expected is not None and total_expected > file_limit:
                            raise DownloadError(
                                f"Ukuran file {total_expected} melebihi batas {file_limit} byte."
                            )
                        free_bytes = self._check_disk(dest_root, remaining_expected or 0)
                        mode = "ab" if append else "wb"
                        written = 0
                        with temp.open(mode) as handle:
                            try:
                                async for chunk in response.aiter_bytes():
                                    written += len(chunk)
                                    total = offset + written
                                    if total > file_limit:
                                        raise DownloadError(
                                            f"Ukuran file melebihi batas {file_limit} byte."
                                        )
                                    if written > free_bytes:
                                        raise InsufficientDiskSpaceError(
                                            "Ruang disk habis saat menulis file."
                                        )
                                    if (
                                        remaining_expected is not None
                                        and written > remaining_expected
                                    ):
                                        raise DownloadError(
                                            "Server mengirim data melebihi Content-Length."
                                        )
                                    handle.write(chunk)
                            except Exception as exc:
                                if type(exc).__name__ == "RemoteProtocolError":
                                    raise _IncompleteBodyError(
                                        f"Koneksi terputus saat membaca body: {exc}"
                                    ) from exc
                                raise
                            handle.flush()
                            os.fsync(handle.fileno())
                        if remaining_expected is not None and written < remaining_expected:
                            raise _IncompleteBodyError(
                                f"Body terpotong: {written} dari {remaining_expected} byte."
                            )
                        assert temp is not None and target is not None
                        checksum_value: str | None = None
                        if expected_checksum is not None:
                            try:
                                verify_checksum(
                                    temp, expected_checksum, algorithm=checksum_algorithm
                                )
                            except ChecksumMismatchError:
                                temp.unlink(missing_ok=True)
                                if meta_path is not None:
                                    meta_path.unlink(missing_ok=True)
                                raise
                            checksum_value = compute_checksum(temp, checksum_algorithm)
                        os.replace(temp, target)
                        if meta_path is not None:
                            meta_path.unlink(missing_ok=True)
                        content_type = response.headers.get("content-type")
                        return DownloadResult(
                            path=target,
                            filename=filename,
                            size=target.stat().st_size,
                            checksum=checksum_value,
                            resumed=resumed,
                            content_type=content_type,
                            etag=etag,
                            last_modified=last_modified,
                        )
            except SsrfError:
                raise
            except RateLimitError:
                raise
            except DownloadError:
                raise
            except ChecksumMismatchError:
                raise
            except InsufficientDiskSpaceError:
                raise
            except ValidationMoonError:
                raise
            except TimeoutMoonError:
                raise
            except httpx2.TimeoutException as exc:
                if attempt < self._config.max_retries:
                    attempt += 1
                    await self._sleep(self._backoff(attempt - 1))
                    continue
                raise TimeoutMoonError(
                    f"Unduhan timeout setelah {attempt + 1} percobaan: {url}"
                ) from exc
            except (httpx2.RequestError, _IncompleteBodyError) as exc:
                if attempt < self._config.max_retries:
                    attempt += 1
                    await self._sleep(self._backoff(attempt - 1))
                    continue
                raise DownloadError(
                    f"Unduhan gagal setelah {attempt + 1} percobaan: {exc}"
                ) from exc
            except OSError as exc:
                raise DownloadError(f"Gagal menulis file unduhan: {exc}") from exc

            if redirect_target is not None:
                redirects += 1
                current_url = redirect_target
                continue
            if retry_delay is not None:
                attempt += 1
                await self._sleep(retry_delay)
                continue
            raise DownloadError(f"Unduhan tidak selesai untuk {url}.")
