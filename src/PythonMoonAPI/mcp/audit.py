"""Audit log terstruktur untuk setiap pemanggilan tool MCP."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Protocol

from PythonMoonAPI.mcp.redaction import redact_output

__all__ = ["AuditEvent", "AuditSink", "StructuredLogAuditSink"]


@dataclass(frozen=True)
class AuditEvent:
    """Catatan audit satu pemanggilan tool.

    Attributes:
        timestamp: Waktu ISO-8601 UTC.
        call_id: ID unik per pemanggilan.
        tool: Nama tool.
        status: ``ok``, ``denied``, ``error``, atau ``timeout``.
        duration_ms: Durasi pemanggilan dalam milidetik.
        arguments: Argumen yang sudah diredaksi.
        error_code: Kode error stabil tanpa detail internal.

    """

    timestamp: str
    call_id: str
    tool: str
    status: str
    duration_ms: float
    arguments: dict[str, Any]
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Konversi event ke mapping yang aman untuk logging.

        Examples:
            >>> AuditEvent("t", "c", "echo", "ok", 1.0, {}).to_dict()["status"]
            'ok'

        """
        return {
            "timestamp": self.timestamp,
            "call_id": self.call_id,
            "tool": self.tool,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 3),
            "arguments": self.arguments,
            "error_code": self.error_code,
        }


class AuditSink(Protocol):
    """Kontrak tujuan penyimpanan audit log (dapat diimplementasikan ke SIEM/file)."""

    def record(self, event: AuditEvent) -> None:
        """Simpan satu event audit."""
        ...


class StructuredLogAuditSink:
    """Audit sink yang menulis event JSON terstruktur ke logger PythonMoonAPI."""

    def __init__(self, *, logger_name: str = "PythonMoonAPI.mcp.audit") -> None:
        """Buat sink dengan nama logger tertentu."""
        self._logger = logging.getLogger(logger_name)

    def record(self, event: AuditEvent) -> None:
        """Catat event audit dengan argumen yang diredaksi.

        Examples:
            >>> sink = StructuredLogAuditSink()
            >>> sink.record(AuditEvent("t", "c", "echo", "ok", 1.0, {"token": "x"}))

        """
        payload = event.to_dict()
        redacted = redact_output(payload.get("arguments", {}))
        payload["arguments"] = redacted if isinstance(redacted, dict) else {}
        self._logger.info(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str))
