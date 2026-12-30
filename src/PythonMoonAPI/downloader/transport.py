"""Transport httpx2 dengan network backend yang memvalidasi SSRF dan memin IP."""

from __future__ import annotations

import ssl
from collections.abc import AsyncIterator
from typing import Any

import httpcore2
import httpx2

from PythonMoonAPI.downloader.ssrf import DnsResolver, SafeNetworkBackend, SsrfPolicy

__all__ = ["SafeHttpTransport"]


class _CoreStream(httpx2.AsyncByteStream):
    """Adapter stream httpcore2 ke ``httpx2.AsyncByteStream``."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            if isinstance(chunk, bytes):
                yield chunk
            else:
                yield bytes(chunk)

    async def aclose(self) -> None:
        await self._stream.aclose()


class SafeHttpTransport(httpx2.AsyncBaseTransport):
    """Transport HTTP yang memvalidasi DNS/IP untuk setiap koneksi baru.

    Args:
        ssl_context: ``SSLContext`` dengan verifikasi aktif.
        resolver: Resolver DNS untuk validasi SSRF.
        policy: Kebijakan SSRF.
        proxy: URL proxy opsional; bila diisi, koneksi target divalidasi
            preflight dan koneksi diarahkan ke proxy.
        http2: Aktifkan HTTP/2 bila paket ``h2`` tersedia.
        max_connections: Batas koneksi pool.
        max_keepalive_connections: Batas koneksi keep-alive.
        keepalive_expiry: Umur koneksi idle.

    Examples:
        >>> transport = SafeHttpTransport(
        ...     ssl_context=ssl.create_default_context(),
        ...     resolver=None,
        ...     policy=SsrfPolicy(),
        ... )
        >>> transport  # doctest: +ELLIPSIS
        <PythonMoonAPI.downloader.transport.SafeHttpTransport object at ...>

    """

    def __init__(
        self,
        *,
        ssl_context: ssl.SSLContext,
        resolver: DnsResolver | None,
        policy: SsrfPolicy,
        proxy: str | None = None,
        http2: bool = False,
        max_connections: int = 20,
        max_keepalive_connections: int = 10,
        keepalive_expiry: float = 30.0,
    ) -> None:
        network_backend: httpcore2.AsyncNetworkBackend | None = None
        if proxy is None:
            from PythonMoonAPI.downloader.ssrf import SystemDnsResolver

            active_resolver = resolver or SystemDnsResolver()
            network_backend = SafeNetworkBackend(
                resolver=active_resolver,
                policy=policy,
            )
        if proxy is None:
            self._pool: Any = httpcore2.AsyncConnectionPool(
                ssl_context=ssl_context,
                max_connections=max_connections,
                max_keepalive_connections=max_keepalive_connections,
                keepalive_expiry=keepalive_expiry,
                http1=True,
                http2=http2,
                network_backend=network_backend,
            )
        else:
            proxy_parsed = httpx2.Proxy(proxy)
            proxy_url = proxy_parsed.url
            self._pool = httpcore2.AsyncHTTPProxy(
                proxy_url=httpcore2.URL(
                    scheme=proxy_url.raw_scheme,
                    host=proxy_url.raw_host,
                    port=proxy_url.port,
                    target=proxy_url.raw_path,
                ),
                proxy_auth=proxy_parsed.raw_auth,
                proxy_headers=proxy_parsed.headers.raw,
                proxy_ssl_context=proxy_parsed.ssl_context,
                ssl_context=ssl_context,
                max_connections=max_connections,
                max_keepalive_connections=max_keepalive_connections,
                keepalive_expiry=keepalive_expiry,
                http1=True,
                http2=http2,
            )

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        """Kirim request melalui pool httpcore2 dan petakan error-nya."""
        if not isinstance(request.stream, httpx2.AsyncByteStream):
            raise httpx2.RequestNotRead("Body request harus async stream.")
        core_request = httpcore2.Request(
            method=request.method,
            url=httpcore2.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            core_response = await self._pool.handle_async_request(core_request)
        except httpcore2.ConnectTimeout as exc:
            raise httpx2.ConnectTimeout(str(exc)) from exc
        except httpcore2.ReadTimeout as exc:
            raise httpx2.ReadTimeout(str(exc)) from exc
        except httpcore2.WriteTimeout as exc:
            raise httpx2.WriteTimeout(str(exc)) from exc
        except httpcore2.PoolTimeout as exc:
            raise httpx2.PoolTimeout(str(exc)) from exc
        except httpcore2.TimeoutException as exc:
            raise httpx2.TimeoutException(str(exc)) from exc
        except httpcore2.ProxyError as exc:
            raise httpx2.ProxyError(str(exc)) from exc
        except httpcore2.UnsupportedProtocol as exc:
            raise httpx2.UnsupportedProtocol(str(exc)) from exc
        except httpcore2.ConnectError as exc:
            raise httpx2.ConnectError(str(exc)) from exc
        except httpcore2.ReadError as exc:
            raise httpx2.ReadError(str(exc)) from exc
        except httpcore2.WriteError as exc:
            raise httpx2.WriteError(str(exc)) from exc
        except httpcore2.RemoteProtocolError as exc:
            raise httpx2.RemoteProtocolError(str(exc)) from exc
        except httpcore2.ProtocolError as exc:
            raise httpx2.RemoteProtocolError(str(exc)) from exc
        except httpcore2.NetworkError as exc:
            raise httpx2.NetworkError(str(exc)) from exc
        return httpx2.Response(
            status_code=core_response.status,
            headers=core_response.headers,
            stream=_CoreStream(core_response.stream),
            extensions=core_response.extensions,
        )

    async def aclose(self) -> None:
        """Tutup seluruh koneksi pool."""
        await self._pool.aclose()
