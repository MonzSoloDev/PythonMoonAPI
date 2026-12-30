"""Modul downloader PythonMoonAPI."""

from __future__ import annotations

from PythonMoonAPI.downloader.archive import ArchiveExtractionError, extract_archive
from PythonMoonAPI.downloader.checksum import (
    ChecksumMismatchError,
    compute_checksum,
    verify_checksum,
)
from PythonMoonAPI.downloader.downloader import (
    AsyncDownloader,
    DownloadConfig,
    DownloadError,
    DownloadResult,
    InsufficientDiskSpaceError,
)
from PythonMoonAPI.downloader.filename import (
    filename_from_content_disposition,
    sanitize_filename,
)
from PythonMoonAPI.downloader.ssrf import (
    DnsResolver,
    SafeNetworkBackend,
    SsrfError,
    SsrfPolicy,
    SystemDnsResolver,
    validate_url,
)
from PythonMoonAPI.downloader.ytdlp import (
    MIN_YTDLP_VERSION,
    YTDLP_EJS_REQUIREMENT,
    YTDLP_REQUIREMENT,
    CommandResult,
    CommandRunner,
    YtDlpAdapter,
    YtDlpConfig,
)

__all__ = [
    "MIN_YTDLP_VERSION",
    "YTDLP_EJS_REQUIREMENT",
    "YTDLP_REQUIREMENT",
    "ArchiveExtractionError",
    "AsyncDownloader",
    "ChecksumMismatchError",
    "CommandResult",
    "CommandRunner",
    "DnsResolver",
    "DownloadConfig",
    "DownloadError",
    "DownloadResult",
    "InsufficientDiskSpaceError",
    "SafeNetworkBackend",
    "SsrfError",
    "SsrfPolicy",
    "SystemDnsResolver",
    "YtDlpAdapter",
    "YtDlpConfig",
    "compute_checksum",
    "extract_archive",
    "filename_from_content_disposition",
    "sanitize_filename",
    "validate_url",
    "verify_checksum",
]
