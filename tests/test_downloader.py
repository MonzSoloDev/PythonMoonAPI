from __future__ import annotations

import asyncio
import hashlib
import io
import os
import socket
import ssl
import stat
import sys
import tarfile
import threading
import zipfile
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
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
    ConfigError,
    ExternalServiceError,
    TimeoutMoonError,
    ValidationMoonError,
)
from PythonMoonAPI.downloader import (
    ArchiveExtractionError,
    AsyncDownloader,
    ChecksumMismatchError,
    DownloadConfig,
    DownloadError,
    InsufficientDiskSpaceError,
    SsrfError,
    SsrfPolicy,
    compute_checksum,
    extract_archive,
    filename_from_content_disposition,
    sanitize_filename,
    verify_checksum,
)
from PythonMoonAPI.downloader.ssrf import SafeNetworkBackend, validate_url
from PythonMoonAPI.downloader.ytdlp import (
    MIN_YTDLP_VERSION,
    CommandResult,
    YtDlpAdapter,
    YtDlpConfig,
)


class _Server:
    def __init__(
        self,
        handler: type[BaseHTTPRequestHandler],
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        if ssl_context is not None:
            self.server.socket = ssl_context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        scheme = "https" if isinstance(self.server.socket, ssl.SSLSocket) else "http"
        host, port = self.server.server_address[:2]
        return f"{scheme}://{host}:{port}"

    def __enter__(self) -> _Server:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class _FakeResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self.mapping = mapping
        self.calls: list[str] = []

    async def resolve(self, host: str, port: int) -> Sequence[str]:
        self.calls.append(host)
        if host in self.mapping:
            return self.mapping[host]
        return ["93.184.216.34"]


def _silent(handler: type[BaseHTTPRequestHandler]) -> type[BaseHTTPRequestHandler]:
    return handler


def _make_https_cert(directory: Path) -> tuple[Path, ssl.SSLContext]:
    import datetime
    import ipaddress

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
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


class _QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return


def _make_get_handler(
    body: bytes,
    *,
    content_type: str = "application/octet-stream",
    headers: dict[str, str] | None = None,
) -> type[BaseHTTPRequestHandler]:
    class Handler(_QuietHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

    return Handler


# DL-01
def test_filename_sanitization_from_content_disposition() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\windows\\evil.txt") == "evil.txt"
    assert sanitize_filename(".") == "download"
    assert sanitize_filename("..") == "download"
    assert sanitize_filename("a\x00b\nc.txt") == "abc.txt"
    assert sanitize_filename("CON.txt").startswith("_")
    assert len(sanitize_filename("x" * 500, max_length=32)) <= 32
    assert filename_from_content_disposition(None) is None
    assert filename_from_content_disposition('attachment; filename="../evil.txt"') == "evil.txt"
    assert (
        filename_from_content_disposition("attachment; filename*=UTF-8''na%C3%AFve%20file.txt")
        == "naïve file.txt"
    )
    assert (
        filename_from_content_disposition(
            "attachment; filename=\"fallback.txt\"; filename*=UTF-8''real%20name.txt"
        )
        == "real name.txt"
    )
    assert filename_from_content_disposition("attachment; filename=") is None


async def test_download_uses_sanitized_content_disposition_filename(
    tmp_path: Path,
) -> None:
    body = b"file-body"
    handler = _make_get_handler(
        body, headers={"Content-Disposition": 'attachment; filename="../../safe name.txt"'}
    )
    with _Server(handler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False),
            policy=SsrfPolicy(allow_private_addresses=True),
        )
        async with downloader:
            result = await downloader.download(f"{server.base_url}/f", tmp_path)
    assert result.path == tmp_path / "safe name.txt"
    assert result.path.read_bytes() == body
    assert result.path.resolve().is_relative_to(tmp_path.resolve())


# DL-02
async def test_download_redirect_limit_and_url_validation(tmp_path: Path) -> None:
    attempts = 0

    class Handler(_QuietHandler):
        def do_GET(self) -> None:
            nonlocal attempts
            attempts += 1
            self.send_response(302)
            self.send_header("Location", "/again")
            self.end_headers()

    with _Server(Handler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False, max_redirects=2, max_retries=0),
            policy=SsrfPolicy(allow_private_addresses=True),
        )
        async with downloader:
            with pytest.raises(DownloadError):
                await downloader.download(f"{server.base_url}/start", tmp_path)
        assert attempts == 3

    class SchemeHandler(_QuietHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "file:///etc/passwd")
            self.end_headers()

    with _Server(SchemeHandler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False, max_retries=0),
            policy=SsrfPolicy(allow_private_addresses=True),
        )
        async with downloader:
            with pytest.raises(SsrfError):
                await downloader.download(f"{server.base_url}/start", tmp_path)

    class HostHandler(_QuietHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://other.example/file")
            self.end_headers()

    resolver = _FakeResolver({"127.0.0.1": ["127.0.0.1"], "other.example": ["93.184.216.34"]})
    with _Server(HostHandler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False, max_retries=0),
            policy=SsrfPolicy(
                allow_private_addresses=True,
                allowed_hosts=frozenset({"127.0.0.1"}),
            ),
            resolver=resolver,
        )
        async with downloader:
            with pytest.raises(SsrfError):
                await downloader.download(f"{server.base_url}/start", tmp_path)


# DL-03
async def test_ssl_always_verified_and_custom_ca(tmp_path: Path) -> None:
    cert_path, server_ctx = _make_https_cert(tmp_path)
    handler = _make_get_handler(b"tls-ok")
    with _Server(handler, ssl_context=server_ctx) as server:
        policy = SsrfPolicy(allow_private_addresses=True)
        downloader = AsyncDownloader(DownloadConfig(trust_env=False), policy=policy)
        async with downloader:
            with pytest.raises(DownloadError):
                await downloader.download(f"{server.base_url}/file", tmp_path / "no-ca")

        downloader2 = AsyncDownloader(
            DownloadConfig(ca_bundle=cert_path, trust_env=False), policy=policy
        )
        async with downloader2:
            result = await downloader2.download(f"{server.base_url}/file", tmp_path / "with-ca")
    assert result.path.read_bytes() == b"tls-ok"

    insecure = ssl.create_default_context()
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE
    with pytest.raises(ConfigError):
        DownloadConfig(ssl_context=insecure)
    with pytest.raises(ConfigError):
        DownloadConfig(ca_bundle=tmp_path / "missing.pem")


# DL-04
async def test_proxy_support(tmp_path: Path) -> None:
    seen: list[str] = []

    class ProxyHandler(_QuietHandler):
        def do_GET(self) -> None:
            seen.append(self.path)
            body = b"via-proxy"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    resolver = _FakeResolver({"example.invalid": ["93.184.216.34"]})
    with _Server(ProxyHandler) as proxy:
        downloader = AsyncDownloader(
            DownloadConfig(proxy=proxy.base_url, trust_env=False),
            resolver=resolver,
        )
        async with downloader:
            result = await downloader.download("http://example.invalid/file.bin", tmp_path)
    assert result.path.read_bytes() == b"via-proxy"
    assert seen == ["http://example.invalid/file.bin"]

    # Environment proxy is honored when trust_env=True and no explicit proxy is set.
    seen.clear()
    with _Server(ProxyHandler) as proxy:
        old = {k: os.environ.get(k) for k in ("HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy")}
        try:
            for key in old:
                os.environ.pop(key, None)
            os.environ["HTTP_PROXY"] = proxy.base_url
            downloader = AsyncDownloader(
                DownloadConfig(proxy=None, trust_env=True), resolver=resolver
            )
            async with downloader:
                result = await downloader.download(
                    "http://example.invalid/env.bin", tmp_path / "env"
                )
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    assert result.path.read_bytes() == b"via-proxy"
    assert seen == ["http://example.invalid/env.bin"]


# DL-05
async def test_disk_space_check_and_atomic_temp_rename(tmp_path: Path) -> None:
    body = b"x" * 100
    with _Server(_make_get_handler(body)) as server:
        policy = SsrfPolicy(allow_private_addresses=True)
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False),
            policy=policy,
            disk_usage=lambda path: (1000, 999, 10),
        )
        async with downloader:
            with pytest.raises(InsufficientDiskSpaceError):
                await downloader.download(f"{server.base_url}/big", tmp_path)
        assert not (tmp_path / "big").exists()

    # Temp file then atomic rename: final file is absent while body is still streaming.
    release = threading.Event()
    entered = threading.Event()

    class SlowHandler(_QuietHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body[:10])
            self.wfile.flush()
            entered.set()
            release.wait(timeout=5)
            self.wfile.write(body[10:])

    old_content = b"old"
    target_existing = tmp_path / "slow.bin"
    target_existing.write_bytes(old_content)
    with _Server(SlowHandler) as server:
        downloader = AsyncDownloader(DownloadConfig(trust_env=False), policy=policy)
        async with downloader:
            task = asyncio.create_task(
                downloader.download(f"{server.base_url}/slow.bin", tmp_path, overwrite=True)
            )
            assert await asyncio.to_thread(entered.wait, 3)
            assert target_existing.read_bytes() == old_content
            release.set()
            result = await task
    assert result.path == target_existing
    assert result.path.read_bytes() == body
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".")] == []
    assert not list(tmp_path.glob("*.part*"))


# DL-06
async def test_concurrency_limit_and_retry_after(tmp_path: Path) -> None:
    lock = threading.Lock()
    state = {"active": 0, "max": 0}
    two_active = threading.Event()
    release = threading.Event()

    class SlowHandler(_QuietHandler):
        def do_GET(self) -> None:
            with lock:
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
                if state["active"] == 2:
                    two_active.set()
            release.wait(timeout=5)
            with lock:
                state["active"] -= 1
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with _Server(SlowHandler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False, max_concurrency=2, max_retries=0),
            policy=SsrfPolicy(allow_private_addresses=True),
        )
        async with downloader:
            tasks = [
                asyncio.create_task(
                    downloader.download(f"{server.base_url}/f{i}", tmp_path / f"d{i}")
                )
                for i in range(4)
            ]
            assert await asyncio.to_thread(two_active.wait, 3)
            await asyncio.sleep(0)
            assert state["max"] == 2
            release.set()
            await asyncio.gather(*tasks)
    assert state["max"] == 2

    attempts = 0
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    class RetryHandler(_QuietHandler):
        def do_GET(self) -> None:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                self.send_response(429)
                self.send_header("Retry-After", "2")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"done"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with _Server(RetryHandler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False, max_retries=2),
            policy=SsrfPolicy(allow_private_addresses=True),
            sleep=fake_sleep,
        )
        async with downloader:
            result = await downloader.download(f"{server.base_url}/r", tmp_path / "retry")
    assert result.path.read_bytes() == b"done"
    assert attempts == 2
    assert sleeps == [2.0]


# DL-07
async def test_checksum_verification(tmp_path: Path) -> None:
    body = b"checksum-body"
    good = hashlib.sha256(body).hexdigest()
    with _Server(_make_get_handler(body)) as server:
        policy = SsrfPolicy(allow_private_addresses=True)
        downloader = AsyncDownloader(DownloadConfig(trust_env=False), policy=policy)
        async with downloader:
            result = await downloader.download(
                f"{server.base_url}/f", tmp_path / "good", expected_checksum=good
            )
            assert result.checksum == good
            assert result.path.read_bytes() == body

            with pytest.raises(ChecksumMismatchError):
                await downloader.download(
                    f"{server.base_url}/f",
                    tmp_path / "bad",
                    expected_checksum="0" * 64,
                )
    assert not (tmp_path / "bad" / "f").exists()
    assert not (tmp_path / "bad" / "f.part").exists()
    with pytest.raises(ValidationMoonError):
        verify_checksum(tmp_path / "good" / "f", "abc", algorithm="not-a-hash")
    path = tmp_path / "good" / "f"
    assert compute_checksum(path, "sha256") == good
    assert verify_checksum(path, good) is True


# DL-08 / DL-09
def _make_zip(path: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def test_archive_extract_prevents_traversal_symlink_and_bomb(tmp_path: Path) -> None:
    archive_dir = tmp_path / "archives"
    archive_dir.mkdir()
    valid_zip = archive_dir / "valid.zip"
    _make_zip(valid_zip, {"a/b.txt": b"hello"})
    dest = tmp_path / "out"
    extract_archive(valid_zip, dest)
    assert (dest / "a" / "b.txt").read_bytes() == b"hello"

    traversal = archive_dir / "traversal.zip"
    _make_zip(traversal, {"../evil.txt": b"evil"})
    with pytest.raises(ArchiveExtractionError):
        extract_archive(traversal, tmp_path / "out2")
    assert not (tmp_path / "evil.txt").exists()

    symlink_zip = archive_dir / "symlink.zip"
    with zipfile.ZipFile(symlink_zip, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(ArchiveExtractionError):
        extract_archive(symlink_zip, tmp_path / "out3")

    bomb = archive_dir / "bomb.zip"
    _make_zip(bomb, {"big.bin": b"\0" * (1024 * 1024)})
    with pytest.raises(ArchiveExtractionError):
        extract_archive(bomb, tmp_path / "out4", max_total_bytes=1024)
    assert not (tmp_path / "out4" / "big.bin").exists()
    with pytest.raises(ArchiveExtractionError):
        extract_archive(bomb, tmp_path / "out5", max_compression_ratio=5)
    assert not (tmp_path / "out5" / "big.bin").exists()

    many = archive_dir / "many.zip"
    _make_zip(many, {"a": b"a", "b": b"b"})
    with pytest.raises(ArchiveExtractionError):
        extract_archive(many, tmp_path / "out6", max_entries=1)

    malicious_tar = archive_dir / "evil.tar"
    with tarfile.open(malicious_tar, "w") as tf:
        data = b"evil"
        info = tarfile.TarInfo("../evil.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    with pytest.raises(ArchiveExtractionError):
        extract_archive(malicious_tar, tmp_path / "out7")
    assert not (tmp_path / "evil.txt").exists()

    symlink_tar = archive_dir / "link.tar"
    with tarfile.open(symlink_tar, "w") as tf:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    with pytest.raises(ArchiveExtractionError):
        extract_archive(symlink_tar, tmp_path / "out8")

    valid_tar = archive_dir / "valid.tar"
    with tarfile.open(valid_tar, "w") as tf:
        data = b"tar-data"
        info = tarfile.TarInfo("dir/file.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    extract_archive(valid_tar, tmp_path / "out9")
    assert (tmp_path / "out9" / "dir" / "file.txt").read_bytes() == b"tar-data"


# DL-10
class _BrokenStream(httpx2.AsyncByteStream):
    def __init__(self) -> None:
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"partial"
        raise httpx2.RemoteProtocolError("connection dropped")

    async def aclose(self) -> None:
        self.closed = True


async def test_streams_always_closed_on_error(tmp_path: Path) -> None:
    stream = _BrokenStream()
    transport = httpx2.MockTransport(lambda request: httpx2.Response(200, stream=stream))
    downloader = AsyncDownloader(
        DownloadConfig(trust_env=False, max_retries=0),
        resolver=_FakeResolver({"example.invalid": ["93.184.216.34"]}),
        transport=transport,
    )
    async with downloader:
        with pytest.raises(DownloadError):
            await downloader.download("http://example.invalid/file.bin", tmp_path)
    assert stream.closed
    assert not (tmp_path / "file.bin").exists()


# DL-11
async def test_safe_resume_with_range_and_if_range(tmp_path: Path) -> None:
    full = b"0123456789abcdef"
    requests_seen: list[dict[str, str | None]] = []

    class ResumeHandler(_QuietHandler):
        def do_GET(self) -> None:
            range_header = self.headers.get("Range")
            if_range = self.headers.get("If-Range")
            requests_seen.append({"range": range_header, "if-range": if_range})
            if range_header is None:
                self.send_response(200)
                self.send_header("Content-Length", str(len(full)))
                self.send_header("ETag", '"v1"')
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                self.wfile.write(full[:5])
                self.wfile.flush()
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            start = int(range_header.removeprefix("bytes=").split("-", 1)[0])
            body = full[start:]
            self.send_response(206)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Range", f"bytes {start}-{len(full) - 1}/{len(full)}")
            self.send_header("ETag", '"v1"')
            self.end_headers()
            self.wfile.write(body)

    with _Server(ResumeHandler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False, max_retries=2, retry_backoff=0),
            policy=SsrfPolicy(allow_private_addresses=True),
        )
        async with downloader:
            result = await downloader.download(f"{server.base_url}/file", tmp_path)
    assert result.path.read_bytes() == full
    assert result.resumed is True
    assert len(requests_seen) == 2
    assert requests_seen[0] == {"range": None, "if-range": None}
    assert requests_seen[1] == {"range": "bytes=5-", "if-range": '"v1"'}

    # Server ignoring If-Range (changed resource) returns 200 full body and we restart.
    second_dir = tmp_path / "changed"
    new_full = b"changed-content"

    class ChangedHandler(_QuietHandler):
        def do_GET(self) -> None:
            if self.headers.get("Range") is None:
                self.send_response(200)
                self.send_header("Content-Length", str(len(full)))
                self.send_header("ETag", '"v1"')
                self.end_headers()
                self.wfile.write(full[:4])
                self.wfile.flush()
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.connection.close()
                return
            body = new_full
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", '"v2"')
            self.end_headers()
            self.wfile.write(body)

    with _Server(ChangedHandler) as server:
        downloader = AsyncDownloader(
            DownloadConfig(trust_env=False, max_retries=2, retry_backoff=0),
            policy=SsrfPolicy(allow_private_addresses=True),
        )
        async with downloader:
            result = await downloader.download(f"{server.base_url}/file", second_dir)
    assert result.path.read_bytes() == new_full


# DL-12
def test_ssrf_validation_blocks_private_ranges_and_bad_urls() -> None:
    resolver = _FakeResolver(
        {
            "private.test": ["10.0.0.5"],
            "loop.test": ["127.0.0.1"],
            "meta.test": ["169.254.169.254"],
            "v6.test": ["::1"],
            "mapped.test": ["::ffff:127.0.0.1"],
            "zero.test": ["0.0.0.0"],
            "cgnat.test": ["100.64.0.1"],
            "multi.test": ["224.0.0.1"],
            "public.test": ["93.184.216.34"],
        }
    )
    policy = SsrfPolicy()
    for host in (
        "private.test",
        "loop.test",
        "meta.test",
        "v6.test",
        "mapped.test",
        "zero.test",
        "cgnat.test",
        "multi.test",
    ):
        with pytest.raises(SsrfError):
            asyncio.run(validate_url(f"http://{host}/x", policy=policy, resolver=resolver))

    allowed = asyncio.run(validate_url("http://public.test/x", policy=policy, resolver=resolver))
    assert allowed == ("93.184.216.34",)

    for bad in (
        "file:///etc/passwd",
        "ftp://public.test/x",
        "gopher://public.test/",
        "http://user:pass@public.test/x",
        "http:///nohost",
    ):
        with pytest.raises(SsrfError):
            asyncio.run(validate_url(bad, policy=policy, resolver=resolver))

    assert asyncio.run(
        validate_url("http://93.184.216.34/x", policy=policy, resolver=resolver)
    ) == ("93.184.216.34",)


async def test_ssrf_blocks_every_redirect(tmp_path: Path) -> None:
    resolver = _FakeResolver({"public.test": ["93.184.216.34"], "internal.test": ["10.0.0.1"]})
    calls: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(str(request.url))
        return httpx2.Response(302, headers={"Location": "http://internal.test/secret"})

    transport = httpx2.MockTransport(handler)
    downloader = AsyncDownloader(
        DownloadConfig(trust_env=False, max_retries=0),
        resolver=resolver,
        transport=transport,
    )
    async with downloader:
        with pytest.raises(SsrfError):
            await downloader.download("http://public.test/start", tmp_path)
    assert calls == ["http://public.test/start"]


async def test_dns_rebinding_prevented_by_pinning() -> None:
    calls: list[str] = []

    class FakeBackend:
        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> object:
            calls.append(host)
            return object()

        async def connect_unix_socket(self, *args: Any, **kwargs: Any) -> object:
            raise AssertionError

        async def sleep(self, seconds: float) -> None:
            return

    sequence = iter([["93.184.216.34"], ["127.0.0.1"]])
    resolver = _FakeResolver({})
    resolver.resolve = lambda host, port: asyncio.sleep(0, result=next(sequence))  # type: ignore[method-assign]
    backend = SafeNetworkBackend(
        resolver=resolver,
        policy=SsrfPolicy(),
        backend=FakeBackend(),  # type: ignore[arg-type]
    )
    stream = await backend.connect_tcp("rebind.test", 80, timeout=1)
    assert stream is not None
    assert calls == ["93.184.216.34"]
    with pytest.raises(SsrfError):
        await backend.connect_tcp("rebind.test", 80, timeout=1)
    assert calls == ["93.184.216.34"]


# DL-13
@dataclass
class _FakeCommandRunner:
    calls: list[list[str]]
    version: str = MIN_YTDLP_VERSION
    fail: bool = False
    timeout: bool = False
    output_path: Path | None = None

    async def __call__(self, args: Sequence[str], *, timeout: float) -> CommandResult:
        self.calls.append(list(args))
        if self.timeout:
            raise TimeoutError("yt-dlp timed out")
        if "--version" in args:
            if self.fail:
                return CommandResult(returncode=1, stdout="", stderr="boom")
            return CommandResult(returncode=0, stdout=self.version + "\n", stderr="")
        if self.fail:
            return CommandResult(returncode=1, stdout="", stderr="failed")
        output_index = args.index("--output")
        template = Path(args[output_index + 1])
        out = Path(str(template).replace("%(ext)s", "mp4"))
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"video")
        self.output_path = out
        return CommandResult(returncode=0, stdout=f"{out}\n", stderr="")


def test_ytdlp_module_is_imported_lazily() -> None:
    sys.modules.pop("yt_dlp", None)
    import PythonMoonAPI.downloader.ytdlp as mod

    assert "yt_dlp" not in sys.modules
    assert mod.MIN_YTDLP_VERSION
    assert "yt-dlp-ejs" in mod.YTDLP_REQUIREMENT
    assert "yt-dlp" in mod.YTDLP_REQUIREMENT


async def test_ytdlp_adapter_args_and_runtime_fallback(tmp_path: Path) -> None:
    runner = _FakeCommandRunner(calls=[])
    finder = lambda name: object()  # noqa: E731
    adapter = YtDlpAdapter(
        YtDlpConfig(runtime="deno"),
        command_runner=runner,
        which=lambda name: "/usr/bin/deno" if name == "deno" else None,
        module_finder=finder,
    )
    out = await adapter.download("https://example.com/video", tmp_path)
    assert out.exists() and out.read_bytes() == b"video"
    assert runner.output_path == out
    dl_args = runner.calls[-1]
    assert dl_args[:3] == [sys.executable, "-m", "yt_dlp"]
    assert "--js-runtimes" in dl_args
    assert dl_args[dl_args.index("--js-runtimes") + 1] == "deno"
    assert dl_args[-1] == "https://example.com/video"
    assert runner.calls[0][-1] == "--version"

    # Missing deno falls back to next available runtime.
    runner2 = _FakeCommandRunner(calls=[])
    adapter2 = YtDlpAdapter(
        YtDlpConfig(runtime="deno", fallback_runtimes=("node", "bun")),
        command_runner=runner2,
        which=lambda name: "/usr/bin/node" if name == "node" else None,
        module_finder=finder,
    )
    await adapter2.download("https://example.com/video", tmp_path / "fallback")
    args2 = runner2.calls[-1]
    assert args2[args2.index("--js-runtimes") + 1] == "node"

    # No runtime available fails closed.
    adapter3 = YtDlpAdapter(
        YtDlpConfig(runtime="deno", fallback_runtimes=("node",)),
        command_runner=_FakeCommandRunner(calls=[]),
        which=lambda name: None,
        module_finder=finder,
    )
    with pytest.raises(ConfigError, match="JavaScript runtime"):
        await adapter3.download("https://example.com/video", tmp_path / "none")


async def test_ytdlp_adapter_ejs_remote_fallback_and_errors(tmp_path: Path) -> None:
    runner = _FakeCommandRunner(calls=[])
    adapter = YtDlpAdapter(
        YtDlpConfig(runtime="deno", allow_remote_components=True),
        command_runner=runner,
        which=lambda name: "/usr/bin/deno",
        module_finder=lambda name: object() if name == "yt_dlp" else None,
    )
    await adapter.download("https://example.com/video", tmp_path)
    args = runner.calls[-1]
    assert args[args.index("--remote-components") + 1] == "ejs:github"

    strict = YtDlpAdapter(
        YtDlpConfig(runtime="deno", allow_remote_components=False),
        command_runner=_FakeCommandRunner(calls=[]),
        which=lambda name: "/usr/bin/deno",
        module_finder=lambda name: object() if name == "yt_dlp" else None,
    )
    with pytest.raises(ConfigError, match="yt-dlp-ejs"):
        await strict.download("https://example.com/video", tmp_path / "strict")

    missing = YtDlpAdapter(
        YtDlpConfig(runtime="deno"),
        command_runner=_FakeCommandRunner(calls=[]),
        which=lambda name: "/usr/bin/deno",
        module_finder=lambda name: None,
    )
    with pytest.raises(ConfigError, match="yt-dlp"):
        await missing.download("https://example.com/video", tmp_path / "missing")

    old = YtDlpAdapter(
        YtDlpConfig(runtime="deno"),
        command_runner=_FakeCommandRunner(calls=[], version="2024.01.01"),
        which=lambda name: "/usr/bin/deno",
        module_finder=lambda name: object(),
    )
    with pytest.raises(ConfigError, match="versi"):
        await old.download("https://example.com/video", tmp_path / "old")

    failing = YtDlpAdapter(
        YtDlpConfig(runtime="deno"),
        command_runner=_FakeCommandRunner(calls=[], fail=True),
        which=lambda name: "/usr/bin/deno",
        module_finder=lambda name: object(),
    )
    with pytest.raises(ExternalServiceError):
        await failing.download("https://example.com/video", tmp_path / "fail")

    timing_out = YtDlpAdapter(
        YtDlpConfig(runtime="deno"),
        command_runner=_FakeCommandRunner(calls=[], timeout=True),
        which=lambda name: "/usr/bin/deno",
        module_finder=lambda name: object(),
    )
    with pytest.raises(TimeoutMoonError):
        await timing_out.download("https://example.com/video", tmp_path / "timeout")

    bad_url = YtDlpAdapter(
        YtDlpConfig(runtime="deno"),
        command_runner=_FakeCommandRunner(calls=[]),
        which=lambda name: "/usr/bin/deno",
        module_finder=lambda name: object(),
    )
    with pytest.raises(ValidationMoonError):
        await bad_url.download("file:///etc/passwd", tmp_path / "bad")
