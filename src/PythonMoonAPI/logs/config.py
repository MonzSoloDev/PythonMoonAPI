"""Konfigurasi logging terpusat: idempoten, non-blocking, JSON, dan aman multiprocessing."""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import queue
import threading
import time
from collections.abc import MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from PythonMoonAPI.core.errors import ConfigError
from PythonMoonAPI.logs.context import get_request_id
from PythonMoonAPI.logs.redaction import redact_sensitive, sanitize_text

__all__ = ["LoggingHandle", "configure_logging", "get_logger", "set_level"]

_HANDLER_TAG = "_moonapi_root_handler"
_LOCK = threading.Lock()
_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def _require_structlog() -> Any:
    try:
        import structlog
    except ImportError as exc:
        raise ConfigError(
            "structlog tidak terpasang. Jalankan: pip install 'python-moon-api[logs]'."
        ) from exc
    return structlog


def _add_request_id(_logger: Any, _method: str, event_dict: MutableMapping[str, Any]) -> Any:
    request_id = get_request_id()
    if request_id is not None:
        event_dict.setdefault("request_id", request_id)
    return event_dict


def _add_pid(_logger: Any, _method: str, event_dict: MutableMapping[str, Any]) -> Any:
    event_dict.setdefault("pid", os.getpid())
    return event_dict


def _redaction_processor(
    _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    redacted = redact_sensitive(dict(event_dict))
    assert isinstance(redacted, dict)
    return redacted


def _sanitize_processor(
    _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    for key in list(event_dict):
        value = event_dict[key]
        if isinstance(value, str) and key != "event":
            event_dict[key] = sanitize_text(value)
        elif key == "event" and isinstance(value, str):
            event_dict[key] = sanitize_text(value, max_length=1000)
    return event_dict


class _SamplingProcessor:
    """Ambil sampel event secara deterministik berdasarkan hash event + urutan."""

    def __init__(self, rate: float) -> None:
        if not 0.0 <= rate <= 1.0:
            raise ConfigError("sampling_rate harus antara 0.0 dan 1.0.")
        self._rate = rate
        self._lock = threading.Lock()
        self._seen = 0

    def __call__(
        self, _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
    ) -> MutableMapping[str, Any]:
        if self._rate >= 1.0:
            return event_dict
        structlog = _require_structlog()
        if self._rate <= 0.0:
            raise structlog.DropEvent
        with self._lock:
            self._seen += 1
            index = self._seen
        # Deterministik per proses; bukan memakai random global.
        bucket = (index * 2654435761) % 10000 / 10000.0
        if bucket >= self._rate:
            raise structlog.DropEvent
        return event_dict


class _VolumeLimiter:
    """Token bucket sederhana untuk membatasi jumlah event per detik."""

    def __init__(self, max_events_per_second: int) -> None:
        if max_events_per_second <= 0:
            raise ConfigError("max_events_per_second harus > 0.")
        self._capacity = float(max_events_per_second)
        self._tokens = self._capacity
        self._updated = time.monotonic()
        self._lock = threading.Lock()
        self.dropped = 0
        self.structlog: Any = None

    def __call__(
        self, _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
    ) -> MutableMapping[str, Any]:
        now = time.monotonic()
        with self._lock:
            elapsed = now - self._updated
            self._tokens = min(self._capacity, self._tokens + elapsed * self._capacity)
            self._updated = now
            if self._tokens < 1.0:
                self.dropped += 1
                assert self.structlog is not None
                raise self.structlog.DropEvent
            self._tokens -= 1.0
        return event_dict


@dataclass
class LoggingHandle:
    """Handle konfigurasi logging untuk mengubah level dan menutup resource."""

    handlers: list[logging.Handler] = field(default_factory=list)
    listener: logging.handlers.QueueListener | None = None
    level: str = "INFO"

    def set_level(self, level: str, *, logger_name: str | None = None) -> None:
        """Ubah level log saat runtime."""
        normalized = level.upper()
        if normalized not in _LEVELS:
            raise ConfigError(f"Level log tidak valid: {level}")
        logging.getLogger(logger_name).setLevel(normalized)
        if logger_name is None:
            self.level = normalized

    def close(self) -> None:
        """Hentikan listener dan tutup semua handler yang dibuat."""
        if self.listener is not None:
            self.listener.stop()
            self.listener = None
        root = logging.getLogger()
        for handler in list(self.handlers):
            if handler in root.handlers:
                root.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass
        self.handlers.clear()


class _DictQueueHandler(logging.handlers.QueueHandler):
    """QueueHandler yang mempertahankan dict event structlog apa adanya."""

    def prepare(self, record: logging.LogRecord) -> logging.LogRecord:
        if isinstance(record.msg, dict):
            copied = logging.makeLogRecord(record.__dict__)
            copied.args = None
            copied.exc_info = None
            copied.exc_text = None
            copied.stack_info = None
            return copied
        return super().prepare(record)


def _json_serializer(obj: Any) -> str:
    return str(obj)


def _json_dumps(obj: Any, **_kwargs: Any) -> str:
    return json.dumps(obj, default=_json_serializer, separators=(",", ":"))


def _single_line_json() -> Any:
    structlog = _require_structlog()
    return structlog.processors.JSONRenderer(serializer=_json_dumps)


def _console_renderer() -> Any:
    structlog = _require_structlog()
    return structlog.dev.ConsoleRenderer(colors=False)


def _timestamper() -> Any:
    structlog = _require_structlog()
    return structlog.processors.TimeStamper(fmt="iso", utc=True)


def _format_exc_info() -> Any:
    structlog = _require_structlog()
    return structlog.processors.format_exc_info


def configure_logging(
    level: str = "INFO",
    *,
    json_output: bool = True,
    stream: TextIO | None = None,
    file_path: str | Path | None = None,
    non_blocking: bool = True,
    sampling_rate: float = 1.0,
    max_events_per_second: int | None = None,
) -> LoggingHandle:
    """Konfigurasi logging terpusat, idempoten, dan aman untuk produksi.

    Args:
        level: Level root logger.
        json_output: ``True`` menghasilkan JSON satu baris (produksi).
        stream: Stream untuk log console. Default ``sys.stderr`` (stdout aman untuk
            protokol seperti stdio MCP).
        file_path: Opsional, path file log yang kompatibel logrotate
            (``WatchedFileHandler``).
        non_blocking: Bila ``True``, event loop hanya menaruh log ke queue dan
            ditulis oleh listener thread.
        sampling_rate: Proporsi event yang dipertahankan (0.0..1.0).
        max_events_per_second: Batas volume event per detik (token bucket).

    Returns:
        :class:`LoggingHandle` untuk ``set_level``/``close``.

    Raises:
        ConfigError: Bila level/parameter tidak valid.

    Examples:
        >>> import io
        >>> handle = configure_logging("INFO", stream=io.StringIO(), non_blocking=False)
        >>> handle.close()

    """
    normalized = level.upper()
    if normalized not in _LEVELS:
        raise ConfigError(f"Level log tidak valid: {level}")
    structlog = _require_structlog()

    if stream is None:
        import sys

        stream = sys.stderr

    with _LOCK:
        root = logging.getLogger()
        root.setLevel(normalized)
        # Hanya handler milik kita yang dilepas/ditutup -> tidak ada handler ganda.
        for existing in list(root.handlers):
            if getattr(existing, _HANDLER_TAG, False):
                root.removeHandler(existing)
                existing.close()
            else:
                root.removeHandler(existing)
                existing.close()

        sampling: _SamplingProcessor = _SamplingProcessor(sampling_rate)
        pre_chain: list[Any] = [
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            _add_pid,
            _add_request_id,
            _timestamper(),
            _redaction_processor,
            _sanitize_processor,
            sampling,
        ]
        limiter: _VolumeLimiter | None = None
        if max_events_per_second is not None:
            limiter = _VolumeLimiter(max_events_per_second)
            limiter.structlog = structlog
            pre_chain.append(limiter)
        pre_chain.extend(
            [
                structlog.processors.StackInfoRenderer(),
                _format_exc_info(),
                structlog.processors.UnicodeDecoder(),
            ]
        )

        renderer = _single_line_json() if json_output else _console_renderer()
        formatter = structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=pre_chain,
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                renderer,
            ],
        )

        console_handler = logging.StreamHandler(stream)
        console_handler.setLevel(normalized)
        console_handler.setFormatter(formatter)
        setattr(console_handler, _HANDLER_TAG, True)
        built_handlers: list[logging.Handler] = [console_handler]

        if file_path is not None:
            path = Path(file_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.handlers.WatchedFileHandler(path, encoding="utf-8")
            file_handler.setLevel(normalized)
            file_handler.setFormatter(formatter)
            setattr(file_handler, _HANDLER_TAG, True)
            built_handlers.append(file_handler)

        listener: logging.handlers.QueueListener | None = None
        if non_blocking:
            log_queue: queue.SimpleQueue[logging.LogRecord] = queue.SimpleQueue()
            queue_handler = _DictQueueHandler(log_queue)
            queue_handler.setLevel(normalized)
            setattr(queue_handler, _HANDLER_TAG, True)
            root.addHandler(queue_handler)
            listener = logging.handlers.QueueListener(
                log_queue, *built_handlers, respect_handler_level=True
            )
            listener.start()
            registered_handlers = [queue_handler, *built_handlers]
        else:
            for handler in built_handlers:
                root.addHandler(handler)
            registered_handlers = built_handlers

        structlog.configure(
            processors=[
                *pre_chain,
                # wrap_for_formatter harus terakhir: handler ProcessorFormatter yang render.
                structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
            ],
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=False,
        )
        # Penting: existing loggers TIDAK dinonaktifkan (setara
        # disable_existing_loggers=False); mereka tetap propagate ke root.
        handle = LoggingHandle(
            handlers=registered_handlers,
            listener=listener,
            level=normalized,
        )
        handle._limiter = limiter  # pyright: ignore[reportAttributeAccessIssue]
        return handle


def set_level(level: str, *, logger_name: str | None = None) -> None:
    """Ubah level log root/named logger saat runtime.

    Args:
        level: Level baru.
        logger_name: Nama logger; ``None`` untuk root.

    """
    normalized = level.upper()
    if normalized not in _LEVELS:
        raise ConfigError(f"Level log tidak valid: {level}")
    logger = logging.getLogger(logger_name)
    logger.setLevel(normalized)
    for handler in logger.handlers:
        handler.setLevel(normalized)


def get_logger(name: str | None = None) -> Any:
    """Ambil structlog logger yang memakai konfigurasi terpusat."""
    structlog = _require_structlog()
    return structlog.get_logger(name)
