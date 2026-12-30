"""Proteksi SSRF, validasi URL, dan resolusi DNS yang dipin."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

import httpcore2

from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = [
    "DnsResolver",
    "SafeNetworkBackend",
    "SsrfError",
    "SsrfPolicy",
    "SystemDnsResolver",
    "validate_url",
]


class SsrfError(ValidationMoonError):
    """URL atau alamat IP tujuan melanggar kebijakan SSRF."""


@dataclass(frozen=True, slots=True)
class SsrfPolicy:
    """Kebijakan keamanan SSRF untuk unduhan.

    Attributes:
        allow_private_addresses: Izinkan loopback/privat; default ``False``.
        allowed_hosts: Allowlist host (huruf kecil); ``None`` berarti semua host
            publik yang lolos validasi IP.
        allowed_schemes: Skema URL yang diizinkan.

    Examples:
        >>> SsrfPolicy().allow_private_addresses
        False

    """

    allow_private_addresses: bool = False
    allowed_hosts: frozenset[str] | None = None
    allowed_schemes: tuple[str, ...] = ("http", "https")


class DnsResolver(Protocol):
    """Kontrak resolver DNS async yang dapat disuntikkan."""

    async def resolve(self, host: str, port: int) -> Sequence[str]:
        """Kembalikan daftar alamat IP untuk ``host``."""
        ...


class SystemDnsResolver:
    """Resolver DNS berbasis ``getaddrinfo`` event loop.

    Examples:
        >>> SystemDnsResolver().resolve
        <bound method SystemDnsResolver.resolve ...>

    """

    async def resolve(self, host: str, port: int) -> Sequence[str]:
        """Resolve ``host`` menjadi alamat IP unik."""
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                host,
                port,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
        except OSError as exc:
            raise SsrfError(f"Gagal resolve DNS untuk {host}: {exc}") from exc
        addresses: list[str] = []
        for info in infos:
            address = str(info[4][0]).split("%", 1)[0]
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise SsrfError(f"Tidak ada alamat IP untuk {host}.")
        return tuple(addresses)


def _check_ip(
    address: str,
    policy: SsrfPolicy,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError as exc:
        raise SsrfError(f"Alamat IP tidak valid: {address}") from exc
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if not policy.allow_private_addresses:
        forbidden = (
            parsed.is_private
            or parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_multicast
            or parsed.is_reserved
            or parsed.is_unspecified
        )
        if isinstance(parsed, ipaddress.IPv4Address) and parsed in ipaddress.ip_network(
            "100.64.0.0/10"
        ):
            forbidden = True
        if forbidden or not parsed.is_global:
            raise SsrfError(f"Alamat IP diblokir oleh kebijakan SSRF: {address}")
    return str(parsed), parsed


async def validate_url(
    url: str,
    *,
    policy: SsrfPolicy | None = None,
    resolver: DnsResolver | None = None,
) -> tuple[str, ...]:
    """Validasi scheme, host, port, dan semua alamat IP hasil resolve.

    Args:
        url: URL yang akan divalidasi.
        policy: Kebijakan SSRF; default menolak alamat privat.
        resolver: Resolver DNS yang dapat disuntikkan.

    Returns:
        Tuple alamat IP tervalidasi yang boleh dihubungi.

    Raises:
        SsrfError: URL tidak aman, host terlarang, atau resolve gagal.

    Examples:
        >>> import asyncio
        >>> asyncio.run(validate_url("file:///etc/passwd"))
        Traceback (most recent call last):
            ...
        PythonMoonAPI.downloader.ssrf.SsrfError: ...

    """
    active_policy = policy or SsrfPolicy()
    active_resolver: DnsResolver = resolver or SystemDnsResolver()
    if not isinstance(url, str) or not url.strip() or any(ch in url for ch in ("\r", "\n", "\x00")):
        raise SsrfError("URL tidak valid.")
    try:
        parsed = urlsplit(url.strip())
    except ValueError as exc:
        raise SsrfError(f"URL tidak valid: {url}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in active_policy.allowed_schemes:
        raise SsrfError(f"Skema URL tidak diizinkan: {scheme or '(kosong)'}")
    if parsed.username is not None or parsed.password is not None:
        raise SsrfError("URL dengan kredensial userinfo tidak diizinkan.")
    host = parsed.hostname
    if not host:
        raise SsrfError("URL tidak memiliki host.")
    try:
        host = host.rstrip(".").lower()
        if not host:
            raise SsrfError("Host URL kosong.")
        if any(ord(ch) > 127 for ch in host):
            host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise SsrfError(f"Host URL tidak valid: {parsed.hostname}") from exc
    try:
        port = parsed.port
    except ValueError as exc:
        raise SsrfError(f"Port URL tidak valid: {url}") from exc
    effective_port = port or (443 if scheme == "https" else 80)
    if not 1 <= effective_port <= 65535:
        raise SsrfError(f"Port URL tidak valid: {effective_port}")
    if active_policy.allowed_hosts is not None and host not in active_policy.allowed_hosts:
        raise SsrfError(f"Host tidak ada dalam allowlist: {host}")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    candidate_addresses: Iterable[str]
    if literal is not None:
        candidate_addresses = (str(literal),)
    else:
        try:
            candidate_addresses = await active_resolver.resolve(host, effective_port)
        except SsrfError:
            raise
        except OSError as exc:
            raise SsrfError(f"Gagal resolve DNS untuk {host}: {exc}") from exc
    if not candidate_addresses:
        raise SsrfError(f"Tidak ada alamat IP untuk {host}.")
    validated: list[str] = []
    for address in candidate_addresses:
        normalized, _ = _check_ip(address, active_policy)
        if normalized not in validated:
            validated.append(normalized)
    if not validated:
        raise SsrfError(f"Tidak ada alamat IP valid untuk {host}.")
    return tuple(validated)


class SafeNetworkBackend(httpcore2.AsyncNetworkBackend):
    """Network backend yang me-resolve, memvalidasi, lalu memin alamat IP.

    Setiap koneksi baru melewati resolver dan validasi ulang sehingga DNS
    rebinding ke alamat privat tetap tertolak. Host asli tetap dipakai untuk
    header ``Host`` dan SNI TLS karena hanya target TCP yang diganti IP.

    Args:
        resolver: Resolver DNS.
        policy: Kebijakan SSRF.
        backend: Backend httpcore2 tujuan; default ``AutoBackend``.

    Examples:
        >>> backend = SafeNetworkBackend(resolver=SystemDnsResolver(), policy=SsrfPolicy())
        >>> backend.policy.allow_private_addresses
        False

    """

    def __init__(
        self,
        *,
        resolver: DnsResolver,
        policy: SsrfPolicy,
        backend: httpcore2.AsyncNetworkBackend | None = None,
    ) -> None:
        self._resolver = resolver
        self._policy = policy
        self._backend = backend or httpcore2.AutoBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        """Hubungi IP tervalidasi, bukan hostname hasil resolve berikutnya."""
        addresses = await validate_url(
            f"http://{host}:{port}",
            policy=self._policy,
            resolver=self._resolver,
        )
        return await self._backend.connect_tcp(
            addresses[0],
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,  # pyright: ignore[reportArgumentType]
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: object | None = None,
    ) -> httpcore2.AsyncNetworkStream:  # pragma: no cover - tidak dipakai
        raise SsrfError("Unix socket tidak diizinkan untuk unduhan.")

    async def sleep(self, seconds: float) -> None:
        """Delegasikan sleep ke backend."""
        await self._backend.sleep(seconds)
