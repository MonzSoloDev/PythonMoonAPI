"""Klien HTTP async dengan reuse koneksi, redirect aman, retry, dan streaming."""

from __future__ import annotations

import asyncio
import importlib.util
import math
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin

import httpx2

from PythonMoonAPI.core.errors import (
    ConfigError,
    RateLimitError,
    TimeoutMoonError,
    ValidationMoonError,
)
from PythonMoonAPI.http.config import HttpConfig, build_ssl_context
from PythonMoonAPI.http.errors import (
    HttpError,
    PaginationError,
    PaginationLimitError,
    ResponseTooLargeError,
    TooManyRedirectsError,
    UnsafeUrlError,
)

__all__ = ["AsyncHttpClient", "parse_retry_after"]

_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"})
_RETRYABLE_STATUS = frozenset({429, 502, 503, 504})
_REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_Sleeper = Callable[[float], Awaitable[None]]
_NextPage = Callable[[httpx2.Response], str | None]


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> float | None:
    """Parse header ``Retry-After`` berupa detik atau HTTP-date.

    Args:
        value: Nilai header mentah.
        now: Waktu referensi untuk format tanggal; default waktu UTC saat ini.

    Returns:
        Jumlah detik non-negatif, atau ``None`` bila header tidak valid.

    Examples:
        >>> parse_retry_after("2")
        2.0
        >>> parse_retry_after("bukan angka") is None
        True

    """
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
    except ValueError:
        try:
            parsed = parsedate_to_datetime(stripped)
        except (TypeError, ValueError, OverflowError):
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        reference = now or datetime.now(UTC)
        return max(0.0, (parsed - reference).total_seconds())
    if not math.isfinite(seconds):
        return None
    return max(0.0, seconds)


def _validate_url(url: httpx2.URL, config: HttpConfig) -> None:
    scheme = url.scheme.lower()
    host = url.host.lower() if url.host else ""
    if scheme not in _ALLOWED_SCHEMES or not host:
        raise UnsafeUrlError(f"URL tidak diizinkan: {url}")
    if config.allowed_redirect_hosts is not None and host not in config.allowed_redirect_hosts:
        raise UnsafeUrlError(f"Host tidak diizinkan: {host}")


class AsyncHttpClient:
    """Klien HTTP async yang reusable dan aman.

    Satu instance memegang satu ``httpx2.AsyncClient`` beserta cookie jar dan
    pool koneksi. Gunakan sebagai async context manager atau panggil
    :meth:`aclose` secara eksplisit.

    Args:
        config: Konfigurasi klien; default aman bila ``None``.
        transport: Transport httpx2 kustom (misalnya ``MockTransport`` untuk test).
        sleep: Fungsi sleep async yang dapat disuntikkan untuk test retry.

    Examples:
        >>> import asyncio
        >>> async def main() -> None:
        ...     async with AsyncHttpClient() as client:
        ...         response = await client.get("https://example.com")
        ...         print(response.status_code)

    """

    def __init__(
        self,
        config: HttpConfig | None = None,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
        sleep: _Sleeper | None = None,
    ) -> None:
        """Inisialisasi klien dan konteks SSL; klien dibuat sekali untuk reuse."""
        self._config = config or HttpConfig()
        self._ssl_context: ssl.SSLContext = build_ssl_context(self._config)
        if self._config.http2 and importlib.util.find_spec("h2") is None:
            raise ConfigError(
                "HTTP/2 diaktifkan tetapi dependensi 'h2' tidak terpasang. "
                "Pasang paket h2 (extra http2) terlebih dahulu."
            )
        self._sleep: _Sleeper = sleep or asyncio.sleep
        self._timeout = self._build_timeout(None)
        try:
            self._client = httpx2.AsyncClient(
                verify=self._ssl_context,
                http2=self._config.http2,
                proxy=self._config.proxy,
                trust_env=self._config.trust_env,
                timeout=self._timeout,
                follow_redirects=False,
                max_redirects=self._config.max_redirects,
                limits=httpx2.Limits(
                    max_connections=self._config.max_connections,
                    max_keepalive_connections=self._config.max_keepalive_connections,
                    keepalive_expiry=self._config.keepalive_expiry,
                ),
                headers=(
                    {"User-Agent": self._config.user_agent} if self._config.user_agent else None
                ),
                transport=transport,
            )
        except (ValueError, ImportError) as exc:
            raise ConfigError(f"Gagal membuat konfigurasi klien HTTP: {exc}") from exc
        self._closed = False

    @property
    def ssl_context(self) -> ssl.SSLContext:
        """Kembalikan ``SSLContext`` yang dipakai klien."""
        return self._ssl_context

    @property
    def cookies(self) -> httpx2.Cookies:
        """Kembalikan cookie jar milik klien."""
        return self._client.cookies

    @property
    def is_closed(self) -> bool:
        """Apakah klien sudah ditutup."""
        return self._closed

    async def __aenter__(self) -> AsyncHttpClient:
        """Masuk async context manager."""
        return self

    async def __aexit__(self, *exc: object) -> None:
        """Tutup klien saat keluar async context manager."""
        await self.aclose()

    async def aclose(self) -> None:
        """Tutup klien dan pool koneksi; aman dipanggil berulang."""
        if self._closed:
            return
        self._closed = True
        await self._client.aclose()

    def _build_timeout(self, override: float | httpx2.Timeout | None) -> httpx2.Timeout:
        if override is None:
            return httpx2.Timeout(
                connect=self._config.connect_timeout,
                read=self._config.timeout,
                write=self._config.timeout,
                pool=self._config.pool_timeout,
            )
        if isinstance(override, httpx2.Timeout):
            values = override.as_dict()
            if any(value is None for value in values.values()):
                raise ValidationMoonError("Timeout per-request harus eksplisit di semua fase.")
            return override
        if (
            not isinstance(override, (int, float))
            or isinstance(override, bool)
            or not math.isfinite(override)
            or override <= 0
        ):
            raise ValidationMoonError("Timeout per-request harus angka positif.")
        return httpx2.Timeout(
            connect=float(override),
            read=float(override),
            write=float(override),
            pool=float(override),
        )

    @staticmethod
    def _retry_allowed(request: httpx2.Request) -> bool:
        if request.method.upper() in _IDEMPOTENT_METHODS:
            return True
        return any(key.lower() == "idempotency-key" for key in request.headers)

    def _next_redirect_request(
        self, previous: httpx2.Request, response: httpx2.Response
    ) -> httpx2.Request:
        next_request = response.next_request
        if next_request is None:
            raise UnsafeUrlError(f"Redirect tanpa Location valid dari {previous.url}")
        _validate_url(next_request.url, self._config)
        host_changed = (previous.url.host or "").lower() != (next_request.url.host or "").lower()
        downgrade = previous.url.scheme == "https" and next_request.url.scheme == "http"
        if host_changed or downgrade:
            headers = httpx2.Headers(next_request.headers)
            headers.pop("Authorization", None)
            headers.pop("Proxy-Authorization", None)
            headers.pop("Cookie", None)
            return httpx2.Request(
                next_request.method,
                next_request.url,
                headers=headers,
                stream=next_request.stream,
                extensions=next_request.extensions,
            )
        return next_request

    async def _send_with_retries(self, request: httpx2.Request, *, stream: bool) -> httpx2.Response:
        retry_allowed = self._retry_allowed(request)
        attempts = self._config.max_retries + 1
        for attempt in range(attempts):
            can_retry = retry_allowed and attempt + 1 < attempts
            try:
                response = await self._client.send(request, stream=stream, follow_redirects=False)
            except httpx2.TimeoutException as exc:
                if can_retry:
                    await self._sleep(self._backoff(attempt))
                    continue
                raise TimeoutMoonError(f"Timeout saat meminta {request.url}") from exc
            except httpx2.RequestError as exc:
                if can_retry:
                    await self._sleep(self._backoff(attempt))
                    continue
                raise HttpError(f"Gagal meminta {request.url}: {exc}") from exc

            if response.status_code in _RETRYABLE_STATUS and can_retry:
                delay = parse_retry_after(response.headers.get("Retry-After"))
                if delay is None:
                    delay = self._backoff(attempt)
                if delay > self._config.max_retry_after:
                    await response.aclose()
                    raise RateLimitError(
                        f"Retry-After {delay:.1f}s melebihi batas {self._config.max_retry_after}s."
                    )
                await response.aclose()
                await self._sleep(delay)
                continue
            return response
        raise HttpError(f"Gagal meminta {request.url} setelah {attempts} percobaan.")

    def _backoff(self, attempt: int) -> float:
        return self._config.retry_backoff * (2**attempt)

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Any = None,
        headers: Any = None,
        content: Any = None,
        data: Any = None,
        json: Any = None,
        files: Any = None,
        timeout: float | httpx2.Timeout | None = None,
        follow_redirects: bool = True,
        max_redirects: int | None = None,
    ) -> httpx2.Response:
        """Kirim request HTTP dan baca response penuh dengan penanganan redirect.

        Args:
            method: Metode HTTP.
            url: URL absolut http/https.
            params: Query parameter tambahan.
            headers: Header request.
            content: Body mentah.
            data: Form data.
            json: Body JSON.
            files: Upload file.
            timeout: Override timeout eksplisit untuk request ini.
            follow_redirects: Ikuti redirect dengan validasi host/scheme.
            max_redirects: Override batas redirect untuk request ini.

        Returns:
            ``httpx2.Response`` yang sudah dibaca penuh.

        Raises:
            UnsafeUrlError: URL atau redirect tidak diizinkan.
            TooManyRedirectsError: Redirect melebihi batas.
            TimeoutMoonError: Request melewati batas waktu.
            HttpError: Kegagalan transport atau HTTP eksternal.
            ResponseTooLargeError: Body melebihi ``max_response_bytes``.

        """
        timeout_obj = self._build_timeout(timeout)
        request = self._client.build_request(
            method,
            url,
            params=params,
            headers=headers,
            content=content,
            data=data,
            json=json,
            files=files,
            timeout=timeout_obj,
        )
        _validate_url(request.url, self._config)
        limit = self._config.max_redirects if max_redirects is None else max_redirects
        if limit < 0:
            raise ValidationMoonError("max_redirects tidak boleh negatif.")
        redirects = 0
        while True:
            response = await self._send_with_retries(request, stream=False)
            if follow_redirects and response.status_code in _REDIRECT_STATUS:
                if redirects >= limit:
                    await response.aclose()
                    raise TooManyRedirectsError(f"Redirect melebihi batas {limit} untuk {url}.")
                try:
                    next_request = self._next_redirect_request(request, response)
                except BaseException:
                    await response.aclose()
                    raise
                await response.aclose()
                request = next_request
                redirects += 1
                continue
            if (
                self._config.max_response_bytes is not None
                and len(response.content) > self._config.max_response_bytes
            ):
                await response.aclose()
                raise ResponseTooLargeError(
                    f"Response {response.url} melebihi batas {self._config.max_response_bytes} byte."
                )
            return response

    @asynccontextmanager
    async def stream(
        self,
        method: str,
        url: str,
        *,
        params: Any = None,
        headers: Any = None,
        content: Any = None,
        data: Any = None,
        json: Any = None,
        files: Any = None,
        timeout: float | httpx2.Timeout | None = None,
        follow_redirects: bool = True,
        max_redirects: int | None = None,
    ) -> AsyncIterator[httpx2.Response]:
        """Buka response streaming; response selalu ditutup saat keluar blok.

        Args:
            method: Metode HTTP.
            url: URL absolut http/https.
            params: Query parameter.
            headers: Header request.
            content: Body mentah.
            data: Form data.
            json: Body JSON.
            files: Upload file.
            timeout: Override timeout eksplisit.
            follow_redirects: Ikuti redirect dengan validasi.
            max_redirects: Override batas redirect.

        Yields:
            ``httpx2.Response`` dengan body belum dibaca.

        Raises:
            UnsafeUrlError: URL atau redirect tidak diizinkan.
            TooManyRedirectsError: Redirect melebihi batas.

        """
        timeout_obj = self._build_timeout(timeout)
        request = self._client.build_request(
            method,
            url,
            params=params,
            headers=headers,
            content=content,
            data=data,
            json=json,
            files=files,
            timeout=timeout_obj,
        )
        _validate_url(request.url, self._config)
        limit = self._config.max_redirects if max_redirects is None else max_redirects
        if limit < 0:
            raise ValidationMoonError("max_redirects tidak boleh negatif.")
        redirects = 0
        response: httpx2.Response | None = None
        try:
            while True:
                response = await self._send_with_retries(request, stream=True)
                if follow_redirects and response.status_code in _REDIRECT_STATUS:
                    if redirects >= limit:
                        raise TooManyRedirectsError(f"Redirect melebihi batas {limit} untuk {url}.")
                    next_request = self._next_redirect_request(request, response)
                    await response.aclose()
                    response = None
                    request = next_request
                    redirects += 1
                    continue
                break
            yield response
        finally:
            if response is not None:
                await response.aclose()

    async def iter_bytes(
        self, response: httpx2.Response, *, chunk_size: int = 65536
    ) -> AsyncIterator[bytes]:
        """Iterasi potongan body response.

        Args:
            response: Response streaming yang sedang aktif.
            chunk_size: Ukuran potongan byte.

        Yields:
            Potongan byte body yang sudah didekompresi.

        """
        async for chunk in response.aiter_bytes(chunk_size=chunk_size):
            yield chunk

    async def get(self, url: str, **kwargs: Any) -> httpx2.Response:
        """Kirim GET; lihat :meth:`request` untuk parameter."""
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx2.Response:
        """Kirim POST; lihat :meth:`request` untuk parameter."""
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> httpx2.Response:
        """Kirim PUT; lihat :meth:`request` untuk parameter."""
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> httpx2.Response:
        """Kirim PATCH; lihat :meth:`request` untuk parameter."""
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> httpx2.Response:
        """Kirim DELETE; lihat :meth:`request` untuk parameter."""
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> httpx2.Response:
        """Kirim HEAD; lihat :meth:`request` untuk parameter."""
        return await self.request("HEAD", url, **kwargs)

    async def apaginate(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        max_pages: int = 100,
        next_page: _NextPage | None = None,
        timeout: float | None = None,
    ) -> AsyncIterator[httpx2.Response]:
        """Iterasi semua halaman sampai habis dengan batas ``max_pages``.

        Link halaman berikutnya diambil dari header ``Link`` rel ``next`` atau
        dari callback ``next_page``. Bila masih ada halaman setelah ``max_pages``
        tercapai, exception dilempar (tidak berhenti diam-diam).

        Args:
            url: URL halaman pertama.
            params: Query parameter halaman pertama.
            headers: Header untuk setiap halaman.
            max_pages: Jumlah halaman maksimum.
            next_page: Callback yang mengembalikan URL halaman berikutnya.
            timeout: Override timeout per halaman.

        Yields:
            ``httpx2.Response`` untuk tiap halaman secara berurutan.

        Raises:
            ValidationMoonError: ``max_pages`` kurang dari 1.
            PaginationLimitError: Masih ada halaman setelah ``max_pages``.
            PaginationError: URL halaman berikutnya berulang.

        Examples:
            >>> import asyncio
            >>> async def main(client: AsyncHttpClient) -> list[int]:
            ...     pages = []
            ...     async for response in client.apaginate("https://example.com/items"):
            ...         pages.append(response.json()["page"])
            ...     return pages

        """
        if max_pages < 1:
            raise ValidationMoonError("max_pages harus >= 1.")
        current_url = url
        current_params = dict(params) if params is not None else None
        fetch_url = url
        seen: set[str] = set()
        page_count = 0
        while True:
            response = await self.request(
                "GET",
                fetch_url,
                params=current_params,
                headers=headers,
                timeout=timeout,
            )
            page_count += 1
            yield response
            if next_page is None:
                link = response.links.get("next")
                next_url = link.get("url") if link is not None else None
                if not isinstance(next_url, str) or not next_url:
                    return
            else:
                next_url = next_page(response)
                if next_url is None:
                    return
            resolved = urljoin(str(response.url), next_url)
            if page_count >= max_pages:
                raise PaginationLimitError(
                    f"Pagination melebihi batas {max_pages} halaman untuk {url}."
                )
            if resolved in seen:
                raise PaginationError(f"Pagination berulang pada {resolved}.")
            seen.add(resolved)
            current_url = resolved
            fetch_url = current_url
            current_params = None
            _validate_url(httpx2.URL(fetch_url), self._config)
