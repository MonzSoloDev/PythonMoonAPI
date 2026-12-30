"""Dukungan MCP (Model Context Protocol) aman untuk PythonMoonAPI.

Modul ini menyediakan wrapper server MCP v2 (``MCPServer``) dengan allowlist
tool, validasi input Pydantic, batas waktu/ukuran/konkurensi, redaksi data
sensitif, audit log, error tersanitasi, transport stdio tanpa stdout noise,
serta kebijakan HTTP (auth bearer, validasi Origin/Host, validasi audience).

Catatan spesifikasi: SDK ``mcp`` 2.4.1 mengekspos versi protokol
``2026-07-28`` melalui ``mcp_types.version.KNOWN_PROTOCOL_VERSIONS`` dan
``LATEST_PROTOCOL_VERSION``; kompatibilitas diverifikasi saat server dibuat.
"""

from __future__ import annotations

from PythonMoonAPI.mcp.audit import AuditEvent, AuditSink, StructuredLogAuditSink
from PythonMoonAPI.mcp.compat import (
    PROTOCOL_VERSION,
    SDK_MAX_VERSION_EXCLUSIVE,
    SDK_MIN_VERSION,
    SDKCompatibility,
    verify_sdk_compatibility,
)
from PythonMoonAPI.mcp.handles import HandleStore, is_handle_store, require_handle
from PythonMoonAPI.mcp.http import (
    HTTPTransportPolicy,
    OriginGuardMiddleware,
    StaticTokenVerifier,
    build_auth_settings,
    build_transport_security,
    extract_bearer_token,
    validate_audience,
)
from PythonMoonAPI.mcp.limits import MCPLimits, enforce_input_limits, max_payload_depth
from PythonMoonAPI.mcp.redaction import REDACTED, redact_output, redact_text
from PythonMoonAPI.mcp.server import SecureMCPServer, ToolContext, ToolSpec
from PythonMoonAPI.mcp.stdio import (
    StdioRunnable,
    configure_stdio_logging,
    run_stdio,
    stdio_stdout_guard,
)
from PythonMoonAPI.mcp.untrusted import (
    UntrustedContent,
    format_untrusted_tool_output,
    sanitize_tool_description,
)

__all__ = [
    "PROTOCOL_VERSION",
    "REDACTED",
    "SDK_MAX_VERSION_EXCLUSIVE",
    "SDK_MIN_VERSION",
    "AuditEvent",
    "AuditSink",
    "HTTPTransportPolicy",
    "HandleStore",
    "MCPLimits",
    "OriginGuardMiddleware",
    "SDKCompatibility",
    "SecureMCPServer",
    "StaticTokenVerifier",
    "StdioRunnable",
    "StructuredLogAuditSink",
    "ToolContext",
    "ToolSpec",
    "UntrustedContent",
    "build_auth_settings",
    "build_transport_security",
    "configure_stdio_logging",
    "enforce_input_limits",
    "extract_bearer_token",
    "format_untrusted_tool_output",
    "is_handle_store",
    "max_payload_depth",
    "redact_output",
    "redact_text",
    "require_handle",
    "run_stdio",
    "sanitize_tool_description",
    "stdio_stdout_guard",
    "validate_audience",
    "verify_sdk_compatibility",
]
