from __future__ import annotations

import io
import json
import logging
import logging.handlers
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from PythonMoonAPI.core.errors import ConfigError
from PythonMoonAPI.logs import (
    REDACTED,
    LoggingHandle,
    bind_request_id,
    configure_logging,
    get_logger,
    get_request_id,
    redact_mapping,
    redact_sensitive,
    request_id_var,
    reset_request_id,
    sanitize_text,
    set_level,
    set_request_id,
)


def _lines(stream: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


@pytest.fixture
def handle_cleanup():
    handles: list[LoggingHandle] = []
    yield handles
    for handle in handles:
        handle.close()


# LOG-01
def test_log_injection_is_escaped() -> None:
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, non_blocking=False)
    log = get_logger("test")
    log.info("halo\nbaris palsu", detail="x\r\nlevel=fake")
    handle.close()
    raw_lines = stream.getvalue().splitlines()
    assert len(raw_lines) == 1
    event = json.loads(raw_lines[0])
    assert "\\n" in event["event"]
    assert "\\r\\n" in event["detail"]
    assert sanitize_text("a\x00b\nc") == "a\\x00b\\nc"
    assert sanitize_text("x" * 10, max_length=3) == "xxx...[truncated]"
    # backslash escaped agar tidak ambigu
    assert sanitize_text("a\\b") == "a\\\\b"


# LOG-02 multiprocessing safety: proses anak menulis file log yang sama
def test_logging_is_multiprocessing_safe(tmp_path: Path) -> None:
    log_file = tmp_path / "mp.log"
    child_code = (
        "from PythonMoonAPI.logs import configure_logging as cfg, get_logger\n"
        f"h = cfg('INFO', json_output=True, file_path=r'{log_file}', non_blocking=False)\n"
        "get_logger('child').info('dari anak', worker='child')\n"
        "h.close()\n"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")}
    procs = [
        subprocess.Popen([sys.executable, "-c", child_code], env=env),
        subprocess.Popen([sys.executable, "-c", child_code], env=env),
    ]
    for proc in procs:
        assert proc.wait(timeout=30) == 0
    lines = [json.loads(line) for line in log_file.read_text().splitlines()]
    assert len(lines) == 2
    assert all("pid" in line and line["worker"] == "child" for line in lines)


# LOG-03
def test_default_logging_non_blocking_uses_queue_handler() -> None:
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, non_blocking=True)
    root = logging.getLogger()
    assert any(isinstance(h, logging.handlers.QueueHandler) for h in root.handlers)
    assert handle.listener is not None
    thread = getattr(handle.listener, "_thread", None)
    assert thread is not None and thread.is_alive()
    get_logger("async").info("via queue")
    time.sleep(0.1)
    handle.close()
    assert handle.listener is None
    events = _lines(stream)
    assert events and events[0]["event"] == "via queue"


# LOG-04 & CORE-07
def test_configure_logging_idempotent_no_duplicate_handlers(
    handle_cleanup: list[LoggingHandle],
) -> None:
    stream = io.StringIO()
    root = logging.getLogger()
    h1 = configure_logging("INFO", stream=stream, non_blocking=False)
    handle_cleanup.append(h1)
    count1 = len(root.handlers)
    h2 = configure_logging("INFO", stream=stream, non_blocking=False)
    handle_cleanup.append(h2)
    count2 = len(root.handlers)
    assert count1 == 1
    assert count2 == 1
    get_logger("dup").info("sekali")
    text = stream.getvalue()
    assert len(text.splitlines()) == 1


# LOG-05
def test_request_id_survives_async_logs() -> None:
    import asyncio

    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, non_blocking=False)
    log = get_logger("req")

    async def child() -> None:
        await asyncio.sleep(0)
        log.info("di task")

    async def main() -> None:
        token = bind_request_id("req-123")
        try:
            assert get_request_id() == "req-123"
            await asyncio.gather(child(), asyncio.sleep(0))
            log.info("di main")
        finally:
            reset_request_id(token)
        assert get_request_id() is None
        log.info("setelah reset")

    asyncio.run(main())
    handle.close()
    events = _lines(stream)
    assert events[0]["request_id"] == "req-123"
    assert events[1]["request_id"] == "req-123"
    assert "request_id" not in events[2]


def test_set_request_id_contextvar() -> None:
    token = set_request_id("abc")
    try:
        assert request_id_var.get() == "abc"
    finally:
        reset_request_id(token)


# LOG-06
def test_sampling_and_volume_limit() -> None:
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, non_blocking=False, sampling_rate=0.5)
    log = get_logger("sample")
    for i in range(100):
        log.info("event", i=i)
    handle.close()
    events = _lines(stream)
    assert 20 <= len(events) <= 80

    stream2 = io.StringIO()
    handle2 = configure_logging("INFO", stream=stream2, non_blocking=False, max_events_per_second=5)
    log2 = get_logger("limit")
    for i in range(50):
        log2.info("event", i=i)
    handle2.close()
    assert 5 <= len(_lines(stream2)) < 20

    with pytest.raises(ConfigError):
        configure_logging(sampling_rate=2.0)
    with pytest.raises(ConfigError):
        configure_logging(max_events_per_second=0)


# LOG-07
def test_default_stream_is_stderr_not_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys as real_sys

    stream = io.StringIO()
    monkeypatch.setattr(real_sys, "stderr", stream)
    handle = configure_logging("INFO", non_blocking=False)
    get_logger("out").info("ke stderr")
    handle.close()
    assert "ke stderr" in stream.getvalue()


# LOG-08
def test_exception_log_includes_traceback() -> None:
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, non_blocking=False)
    log = get_logger("exc")
    try:
        raise ValueError("gagal")
    except ValueError:
        log.exception("terjadi error", detail="x")
    handle.close()
    event = _lines(stream)[0]
    assert "exception" in event
    assert "ValueError: gagal" in str(event["exception"])
    assert "Traceback" in str(event["exception"])


# LOG-09
def test_production_json_is_single_line(handle_cleanup: list[LoggingHandle]) -> None:
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, json_output=True, non_blocking=False)
    handle_cleanup.append(handle)
    get_logger("json").info("multi\nline\r\nmessage", nested={"a": [1, 2], "b": None})
    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    event = json.loads(lines[0])
    assert event["level"] == "info"
    assert event["logger"] == "json"
    assert event["nested"] == {"a": [1, 2], "b": None}
    assert "timestamp" in event
    assert "pid" in event


def test_console_output_mode_is_not_json() -> None:
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, json_output=False, non_blocking=False)
    get_logger("console").info("halo")
    handle.close()
    assert "halo" in stream.getvalue()
    assert not stream.getvalue().lstrip().startswith("{")


# LOG-10
def test_runtime_level_change(handle_cleanup: list[LoggingHandle]) -> None:
    stream = io.StringIO()
    handle = configure_logging("WARNING", stream=stream, non_blocking=False)
    handle_cleanup.append(handle)
    log = get_logger("rt")
    log.info("tidak muncul")
    log.warning("muncul")
    handle.set_level("ERROR")
    log.warning("tidak muncul lagi")
    log.error("muncul error")
    set_level("INFO")
    log.info("muncul info")
    handle.close()
    events = _lines(stream)
    assert [e["event"] for e in events] == ["muncul", "muncul error", "muncul info"]
    with pytest.raises(ConfigError):
        set_level("NOPE")
    with pytest.raises(ConfigError):
        configure_logging("NOPE")


# LOG-11
def test_redaction_of_tokens_passwords_and_headers() -> None:
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, non_blocking=False)
    log = get_logger("redact")
    log.info(
        "login",
        password="supersecret",
        token="abc123",
        headers={"Authorization": "Bearer rahasia", "X-Request-Id": "ok"},
        nested={"api_key": "k", "ok": "aman"},
        raw="Bearer abc.def",
        session_id="sess",
    )
    handle.close()
    event = _lines(stream)[0]
    assert event["password"] == REDACTED
    assert event["token"] == REDACTED
    assert event["headers"]["Authorization"] == REDACTED
    assert event["headers"]["X-Request-Id"] == "ok"
    assert event["nested"]["api_key"] == REDACTED
    assert event["nested"]["ok"] == "aman"
    assert event["raw"] == f"Bearer {REDACTED}"
    assert event["session_id"] == REDACTED
    assert redact_sensitive({"a": [{"password": "x"}]}) == {"a": [{"password": REDACTED}]}
    assert redact_mapping({"secret": "y", "b": 1}) == {"secret": REDACTED, "b": 1}
    assert redact_sensitive(b"raw", key="password") == REDACTED
    assert redact_sensitive(b"raw") == b"raw"


# LOG-12
def test_file_handler_logrotate_compatible(tmp_path: Path) -> None:
    log_path = tmp_path / "app.log"
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, file_path=log_path, non_blocking=False)
    log = get_logger("rotate")
    log.info("sebelum rotate")
    rotated = tmp_path / "app.log.1"
    log_path.rename(rotated)
    log_path.touch()
    log.info("setelah rotate")
    assert any(isinstance(h, logging.handlers.WatchedFileHandler) for h in handle.handlers)
    handle.close()
    assert "sebelum rotate" in rotated.read_text()
    assert "setelah rotate" in log_path.read_text()


# LOG-13
def test_existing_loggers_are_not_disabled() -> None:
    existing = logging.getLogger("preexisting.logger")
    existing.disabled = False
    stream = io.StringIO()
    handle = configure_logging("INFO", stream=stream, non_blocking=False)
    existing.info("masih hidup")
    handle.close()
    assert existing.disabled is False
    assert any(e["logger"] == "preexisting.logger" for e in _lines(stream))


def test_handle_close_is_idempotent() -> None:
    handle = configure_logging("INFO", stream=io.StringIO(), non_blocking=True)
    handle.close()
    handle.close()
    assert handle.handlers == []
