from __future__ import annotations

import asyncio
import gzip
import importlib
import socket
import ssl
import threading
from collections.abc import AsyncIterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from PythonMoonAPI.core.errors import (
    AuthError,
    ConfigError,
    ExternalServiceError,
    NotFoundError,
    RateLimitError,
    TimeoutMoonError,
    ValidationMoonError,
)
from PythonMoonAPI.http import (
    AsyncHttpClient,
    HttpConfig,
    PaginationLimitError,
    ResponseTooLargeError,
    TooManyRedirectsError,
    UnsafeUrlError,
    parse_retry_after,
    raise_for_status,
)


class _LocalServer:
    """Minimal threaded HTTP server for integration-style tests."""

    def __init__(
        self,
        handler: type[BaseHTTPRequestHandler],
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True  # type: ignore[attr-defined]
        if ssl_context is not None:
            self.server.socket = ssl_context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        scheme = "https" if isinstance(self.server.socket, ssl.SSLSocket) else "http"
        host, port = self.server.server_address[:2]
        return f"{scheme}://{host}:{port}"

    def __enter__(self) -> _LocalServer:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _make_self_signed_cert(directory: Path) -> tuple[Path, ssl.SSLContext]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(__import__("datetime").datetime.now(__import__("datetime").UTC))
        .not_valid_after(
            __import__("datetime").datetime.now(__import__("datetime").UTC)
            + __import__("datetime").timedelta(days=1)
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return cert_path, server_ctx


# HTTP-01
async def test_client_reuses_connection_and_closes_cleanly() -> None:
    calls = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        return httpx2.Response(200, text="ok")

    transport = httpx2.MockTransport(handler)
    async with AsyncHttpClient(transport=transport) as client:
        r1 = await client.get("https://example.com/a")
        r2 = await client.get("https://example.com/b")
        assert r1.text == "ok"
        assert r2.text == "ok"
        assert calls == 2
        assert not client.is_closed
    assert client.is_closed
    await client.aclose()  # idempotent close
    assert client.is_closed


# HTTP-02
def test_ssl_verification_on_and_custom_ca(tmp_path: Path) -> None:
    default_ctx = ssl.create_default_context()
    assert default_ctx.verify_mode == ssl.CERT_REQUIRED
    assert default_ctx.check_hostname is True

    cert_path, _ = _make_self_signed_cert(tmp_path)

    async def _check() -> None:
        async with AsyncHttpClient(HttpConfig(ca_bundle=cert_path)) as client:
            assert client.ssl_context.verify_mode == ssl.CERT_REQUIRED
            assert client.ssl_context.check_hostname is True

    asyncio.run(_check())

    with pytest.raises(ConfigError):
        AsyncHttpClient(HttpConfig(ca_bundle=tmp_path / "missing.pem"))

    insecure = ssl.create_default_context()
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE
    with pytest.raises(ConfigError):
        AsyncHttpClient(HttpConfig(ssl_context=insecure))


async def test_https_rejects_untrusted_and_accepts_custom_ca(tmp_path: Path) -> None:
    cert_path, server_ctx = _make_self_signed_cert(tmp_path)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"secure"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    with _LocalServer(Handler, ssl_context=server_ctx) as server:
        url = f"{server.base_url}/file"
        with pytest.raises(ExternalServiceError):
            async with AsyncHttpClient(HttpConfig(trust_env=False)) as client:
                await client.get(url)
        async with AsyncHttpClient(HttpConfig(ca_bundle=cert_path, trust_env=False)) as client:
            response = await client.get(url)
            assert response.text == "secure"


# HTTP-03
async def test_redirect_limit_and_host_validation() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/loop":
            return httpx2.Response(302, headers={"Location": "/loop"})
        if request.url.path == "/cross":
            return httpx2.Response(302, headers={"Location": "https://evil.example/x"})
        if request.url.path == "/bad-scheme":
            return httpx2.Response(302, headers={"Location": "file:///etc/passwd"})
        return httpx2.Response(200, text="done")

    transport = httpx2.MockTransport(handler)
    async with AsyncHttpClient(
        HttpConfig(max_redirects=2, allowed_redirect_hosts=("example.com",), trust_env=False),
        transport=transport,
    ) as client:
        with pytest.raises(TooManyRedirectsError):
            await client.get("https://example.com/loop")
        with pytest.raises(UnsafeUrlError):
            await client.get("https://example.com/cross")
        with pytest.raises(UnsafeUrlError):
            await client.get("https://example.com/bad-scheme")
        response = await client.get("https://example.com/ok")
        assert response.text == "done"


# HTTP-04
class _TrackingStream(httpx2.AsyncByteStream):
    def __init__(self, chunks: list[bytes], *, fail_after: int | None = None) -> None:
        self._chunks = chunks
        self._fail_after = fail_after
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for index, chunk in enumerate(self._chunks):
            if self._fail_after is not None and index >= self._fail_after:
                raise httpx2.RemoteProtocolError("stream broke")
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


async def test_streaming_large_response_and_close_on_error() -> None:
    stream = _TrackingStream([b"a" * 10, b"b" * 10, b"c" * 10])
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200, stream=stream))
    async with AsyncHttpClient(transport=transport) as client:
        chunks: list[bytes] = []
        async with client.stream("GET", "https://example.com/large") as response:
            async for chunk in response.aiter_bytes():
                chunks.append(chunk)
        assert b"".join(chunks) == b"a" * 10 + b"b" * 10 + b"c" * 10
        assert stream.closed

    broken = _TrackingStream([b"a", b"b"], fail_after=1)
    transport2 = httpx2.MockTransport(lambda request: httpx2.Response(200, stream=broken))
    async with AsyncHttpClient(transport=transport2) as client:
        with pytest.raises(httpx2.RemoteProtocolError):
            async with client.stream("GET", "https://example.com/broken") as response:
                async for _ in response.aiter_bytes():
                    pass
        assert broken.closed


async def test_max_response_bytes_rejects_oversized() -> None:
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200, content=b"x" * 100))
    async with AsyncHttpClient(HttpConfig(max_response_bytes=10), transport=transport) as client:
        with pytest.raises(ResponseTooLargeError):
            await client.get("https://example.com/big")


# HTTP-05
async def test_gzip_decompression_is_handled() -> None:
    payload = b"hello compressed world" * 100

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = gzip.compress(payload)
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    with _LocalServer(Handler) as server:
        async with AsyncHttpClient(HttpConfig(trust_env=False)) as client:
            response = await client.get(f"{server.base_url}/gzip")
            assert response.content == payload
            assert response.text == payload.decode()


# HTTP-06
async def test_explicit_proxy_and_environment_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    class ProxyHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(self.path)
            body = b"proxied"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    with _LocalServer(ProxyHandler) as proxy:
        async with AsyncHttpClient(HttpConfig(proxy=proxy.base_url, trust_env=False)) as client:
            response = await client.get("http://example.invalid/path?q=1")
            assert response.text == "proxied"
        assert seen and seen[0] == "http://example.invalid/path?q=1"

        for name in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.setenv("HTTP_PROXY", proxy.base_url)
        async with AsyncHttpClient(HttpConfig(trust_env=True)) as client:
            response = await client.get("http://example.invalid/env")
            assert response.text == "proxied"
        assert seen[-1] == "http://example.invalid/env"


# HTTP-07
def test_http2_is_optional_and_fails_closed_without_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_find_spec = importlib.util.find_spec

    def no_h2(name: str, package: str | None = None) -> Any:
        if name == "h2":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr(importlib.util, "find_spec", no_h2)
    with pytest.raises(ConfigError, match="h2"):
        AsyncHttpClient(HttpConfig(http2=True))
    # Default tetap HTTP/1.1 dan tidak membutuhkan h2.
    client = AsyncHttpClient(HttpConfig())
    asyncio.run(client.aclose())


# HTTP-08
async def test_authorization_not_leaked_to_other_host() -> None:
    captured: list[tuple[str, str | None]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured.append((str(request.url), request.headers.get("authorization")))
        if request.url.host == "a.example":
            return httpx2.Response(302, headers={"Location": "https://b.example/next"})
        return httpx2.Response(200, text="ok")

    transport = httpx2.MockTransport(handler)
    async with AsyncHttpClient(transport=transport) as client:
        response = await client.get(
            "https://a.example/start", headers={"Authorization": "Bearer secret"}
        )
        assert response.json if response.status_code == 200 else True
        assert captured[0] == ("https://a.example/start", "Bearer secret")
        assert captured[1] == ("https://b.example/next", None)

    captured.clear()

    def same_host(request: httpx2.Request) -> httpx2.Response:
        captured.append((str(request.url), request.headers.get("authorization")))
        if request.url.path == "/start":
            return httpx2.Response(302, headers={"Location": "/next"})
        return httpx2.Response(200, text="ok")

    transport2 = httpx2.MockTransport(same_host)
    async with AsyncHttpClient(transport=transport2) as client:
        await client.get("https://a.example/start", headers={"Authorization": "Bearer secret"})
    assert captured[1][1] == "Bearer secret"


# HTTP-09
async def test_cookie_jar_persists_session_cookies() -> None:
    seen_cookies: list[str | None] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen_cookies.append(request.headers.get("cookie"))
        if request.url.path == "/login":
            return httpx2.Response(
                200,
                headers={"Set-Cookie": "sid=abc123; Path=/; HttpOnly"},
                text="ok",
            )
        if request.url.host == "other.example":
            return httpx2.Response(200, text="other")
        return httpx2.Response(200, text="profile")

    transport = httpx2.MockTransport(handler)
    async with AsyncHttpClient(transport=transport) as client:
        await client.get("https://example.com/login")
        await client.get("https://example.com/profile")
        await client.get("https://other.example/profile")
        assert client.cookies.get("sid") == "abc123"
    assert seen_cookies[1] is not None and "sid=abc123" in seen_cookies[1]
    assert seen_cookies[2] is None


# HTTP-10
async def test_retry_idempotent_and_idempotency_key_only() -> None:
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    attempts: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        attempts.append(request.method)
        if len(attempts) <= 1:
            return httpx2.Response(503, headers={"Retry-After": "2"}, text="retry")
        return httpx2.Response(200, text="ok")

    transport = httpx2.MockTransport(handler)
    async with AsyncHttpClient(
        HttpConfig(max_retries=2), transport=transport, sleep=fake_sleep
    ) as client:
        response = await client.get("https://example.com/a")
        assert response.status_code == 200
        assert attempts == ["GET", "GET"]
        assert sleeps == [2.0]

    attempts.clear()
    sleeps.clear()

    def post_handler(request: httpx2.Request) -> httpx2.Response:
        attempts.append(request.method)
        if len(attempts) == 1:
            return httpx2.Response(503, text="retry")
        return httpx2.Response(200, text="ok")

    transport2 = httpx2.MockTransport(post_handler)
    async with AsyncHttpClient(
        HttpConfig(max_retries=2), transport=transport2, sleep=fake_sleep
    ) as client:
        response = await client.post("https://example.com/a", content=b"x")
        assert response.status_code == 503
        assert attempts == ["POST"]

        attempts.clear()
        response = await client.post(
            "https://example.com/a", content=b"x", headers={"Idempotency-Key": "key-1"}
        )
        assert response.status_code == 200
        assert attempts == ["POST", "POST"]


async def test_retry_after_beyond_cap_raises_rate_limit() -> None:
    async def fake_sleep(seconds: float) -> None:
        raise AssertionError("should not sleep")

    transport = httpx2.MockTransport(
        lambda request: httpx2.Response(429, headers={"Retry-After": "999"})
    )
    async with AsyncHttpClient(
        HttpConfig(max_retry_after=5), transport=transport, sleep=fake_sleep
    ) as client:
        with pytest.raises(RateLimitError):
            await client.get("https://example.com/limited")


# HTTP-11
async def test_explicit_timeout_on_every_request() -> None:
    with pytest.raises(ConfigError):
        HttpConfig(timeout=0)
    with pytest.raises(ConfigError):
        HttpConfig(connect_timeout=-1)

    captured: list[dict[str, Any]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured.append(dict(request.extensions["timeout"]))
        return httpx2.Response(200, text="ok")

    transport = httpx2.MockTransport(handler)
    async with AsyncHttpClient(
        HttpConfig(timeout=7, connect_timeout=3, pool_timeout=2), transport=transport
    ) as client:
        await client.get("https://example.com/a")
        await client.get("https://example.com/a", timeout=1.5)
    assert captured[0] == {"connect": 3.0, "read": 7.0, "write": 7.0, "pool": 2.0}
    assert captured[1]["read"] == 1.5
    assert all(value is not None for value in captured[1].values())


# HTTP-12
async def test_stale_keepalive_connection_is_retried() -> None:
    responses = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfresh",
    ]
    first_closed = threading.Event()

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    def server() -> None:
        try:
            conn, _ = listener.accept()
            conn.recv(4096)
            conn.sendall(responses[0])
            conn.close()
            first_closed.set()
            conn2, _ = listener.accept()
            conn2.recv(4096)
            conn2.sendall(responses[1])
            conn2.close()
        finally:
            listener.close()

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    async with AsyncHttpClient(
        HttpConfig(
            keepalive_expiry=60,
            max_retries=2,
            retry_backoff=0,
            trust_env=False,
        )
    ) as client:
        first = await client.get(f"http://127.0.0.1:{port}/one")
        assert first.text == "ok"
        assert first_closed.wait(timeout=2)
        second = await client.get(f"http://127.0.0.1:{port}/two")
        assert second.text == "fresh"
    thread.join(timeout=5)


# HTTP-13
async def test_pagination_complete_and_limited() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        page = int(request.url.params.get("page", "1"))
        headers: dict[str, str] = {}
        if page < 3:
            headers["Link"] = f'<https://example.com/items?page={page + 1}>; rel="next"'
        return httpx2.Response(200, json={"page": page}, headers=headers)

    transport = httpx2.MockTransport(handler)
    async with AsyncHttpClient(transport=transport) as client:
        pages = [
            response.json()
            async for response in client.apaginate("https://example.com/items", max_pages=10)
        ]
        assert [p["page"] for p in pages] == [1, 2, 3]

        with pytest.raises(PaginationLimitError):
            async for _ in client.apaginate("https://example.com/items", max_pages=2):
                pass

        with pytest.raises(ValidationMoonError):
            async for _ in client.apaginate("https://example.com/items", max_pages=0):
                pass


def test_parse_retry_after_and_status_mapping() -> None:
    assert parse_retry_after("2") == 2.0
    assert parse_retry_after("0") == 0.0
    assert parse_retry_after("not-a-date") is None
    assert parse_retry_after(None) is None
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0

    with pytest.raises(NotFoundError):
        raise_for_status(httpx2.Response(404))
    with pytest.raises(AuthError):
        raise_for_status(httpx2.Response(403))
    with pytest.raises(RateLimitError):
        raise_for_status(httpx2.Response(429))
    with pytest.raises(TimeoutMoonError):
        raise_for_status(httpx2.Response(408))
    with pytest.raises(ExternalServiceError):
        raise_for_status(httpx2.Response(500))
    with pytest.raises(ValidationMoonError):
        raise_for_status(httpx2.Response(400))
    assert raise_for_status(httpx2.Response(204)) is None
