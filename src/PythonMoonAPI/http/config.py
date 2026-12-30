"""Konfigurasi klien HTTP dengan default aman."""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from pathlib import Path

from PythonMoonAPI.core.errors import ConfigError

__all__ = ["HttpConfig", "build_ssl_context"]


@dataclass(frozen=True, slots=True)
class HttpConfig:
    """Konfigurasi :class:`~PythonMoonAPI.http.AsyncHttpClient`.

    Verifikasi SSL selalu aktif; untuk CA kustom gunakan ``ca_bundle`` atau
    ``ssl_context`` yang sudah terverifikasi. Semua timeout wajib eksplisit dan
    bernilai positif.

    Attributes:
        timeout: Timeout read/write default dalam detik.
        connect_timeout: Timeout koneksi TCP/TLS dalam detik.
        pool_timeout: Timeout menunggu koneksi dari pool dalam detik.
        max_connections: Batas koneksi simultan pada pool.
        max_keepalive_connections: Batas koneksi keep-alive.
        keepalive_expiry: Umur koneksi idle dalam detik.
        max_redirects: Jumlah redirect maksimum yang diikuti.
        max_retries: Jumlah retry maksimum untuk operasi yang aman diulang.
        retry_backoff: Basis backoff eksponensial dalam detik.
        max_retry_after: Batas maksimum nilai ``Retry-After`` yang ditunggu.
        allowed_redirect_hosts: Allowlist host tujuan redirect; ``None`` berarti
            semua host publik diizinkan setelah validasi scheme.
        ca_bundle: Path file CA PEM untuk verifikasi server.
        ssl_context: ``SSLContext`` kustom dengan verifikasi wajib aktif.
        proxy: URL proxy eksplisit (http/https/socks5).
        trust_env: Hormati variabel environment proxy/CA.
        http2: Aktifkan negosiasi HTTP/2 (butuh paket ``h2``).
        user_agent: Nilai header ``User-Agent`` default.
        max_response_bytes: Batas ukuran body untuk request non-streaming.

    Examples:
        >>> config = HttpConfig(timeout=10, max_retries=2)
        >>> config.timeout
        10

    """

    timeout: float = 30.0
    connect_timeout: float = 10.0
    pool_timeout: float = 5.0
    max_connections: int = 100
    max_keepalive_connections: int = 20
    keepalive_expiry: float = 30.0
    max_redirects: int = 10
    max_retries: int = 2
    retry_backoff: float = 0.25
    max_retry_after: float = 60.0
    allowed_redirect_hosts: tuple[str, ...] | None = None
    ca_bundle: str | Path | None = None
    ssl_context: ssl.SSLContext | None = None
    proxy: str | None = None
    trust_env: bool = True
    http2: bool = False
    user_agent: str = "PythonMoonAPI/0.2"
    max_response_bytes: int | None = None

    def __post_init__(self) -> None:
        """Validasi nilai konfigurasi secara fail-closed."""
        for name in ("timeout", "connect_timeout", "pool_timeout", "keepalive_expiry"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise ConfigError(f"{name} harus berupa angka positif.")
        for name in ("max_retries", "max_redirects"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ConfigError(f"{name} harus berupa integer >= 0.")
        if self.retry_backoff < 0:
            raise ConfigError("retry_backoff tidak boleh negatif.")
        if self.max_retry_after < 0:
            raise ConfigError("max_retry_after tidak boleh negatif.")
        if self.max_connections <= 0 or self.max_keepalive_connections < 0:
            raise ConfigError("Konfigurasi batas koneksi tidak valid.")
        if self.max_response_bytes is not None and self.max_response_bytes <= 0:
            raise ConfigError("max_response_bytes harus > 0 bila diisi.")
        if self.allowed_redirect_hosts is not None:
            normalized = tuple(host.strip().lower() for host in self.allowed_redirect_hosts)
            if any(not host for host in normalized):
                raise ConfigError("allowed_redirect_hosts tidak boleh berisi host kosong.")
            object.__setattr__(self, "allowed_redirect_hosts", normalized)
        if self.user_agent and ("\r" in self.user_agent or "\n" in self.user_agent):
            raise ConfigError("user_agent tidak boleh mengandung newline.")
        if self.ca_bundle is not None and self.ssl_context is not None:
            raise ConfigError("Pilih salah satu ca_bundle atau ssl_context, bukan keduanya.")
        if self.proxy is not None and not self.proxy.strip():
            raise ConfigError("proxy tidak boleh kosong.")


def build_ssl_context(config: HttpConfig) -> ssl.SSLContext:
    """Bangun ``SSLContext`` yang selalu memverifikasi sertifikat dan hostname.

    Args:
        config: Konfigurasi HTTP.

    Returns:
        ``SSLContext`` dengan ``CERT_REQUIRED`` dan ``check_hostname=True``.

    Raises:
        ConfigError: Bila CA tidak dapat dibaca atau konteks tidak aman.

    Examples:
        >>> ctx = build_ssl_context(HttpConfig())
        >>> ctx.verify_mode.name
        'CERT_REQUIRED'

    """
    if config.ssl_context is not None:
        context = config.ssl_context
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise ConfigError("ssl_context wajib memakai CERT_REQUIRED dan check_hostname=True.")
        return context
    if config.ca_bundle is not None:
        ca_path = Path(config.ca_bundle)
        if not ca_path.is_file():
            raise ConfigError(f"ca_bundle tidak ditemukan: {ca_path}")
        try:
            return ssl.create_default_context(cafile=str(ca_path))
        except (OSError, ssl.SSLError) as exc:
            raise ConfigError(f"Gagal memuat ca_bundle {ca_path}: {exc}") from exc
    return ssl.create_default_context()
