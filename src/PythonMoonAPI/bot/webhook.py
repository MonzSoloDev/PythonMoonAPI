"""Verifikasi webhook fail-closed dan endpoint webhook (BOT-01, BOT-08)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from PythonMoonAPI.bot.dispatch import BotDispatcher
from PythonMoonAPI.bot.errors import ConfigError, WebhookVerificationError
from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = [
    "HmacWebhookVerifier",
    "TelegramWebhookVerifier",
    "WebhookEndpoint",
    "WebhookResponse",
    "WebhookVerifier",
]


def _header(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


class WebhookVerifier(Protocol):
    """Kontrak verifikasi request webhook."""

    def verify(self, headers: Mapping[str, str], body: bytes) -> None:
        """Verifikasi header/body atau lempar :class:`WebhookVerificationError`."""
        ...


class TelegramWebhookVerifier:
    """Verifikasi header secret token webhook Telegram.

    Args:
        secret_token: Secret token yang dikonfigurasi di ``setWebhook``.

    Examples:
        >>> verifier = TelegramWebhookVerifier("secret-token")
        >>> verifier.verify(
        ...     {"X-Telegram-Bot-Api-Secret-Token": "secret-token"}, b"{}"
        ... )

    """

    def __init__(self, secret_token: str) -> None:
        if not secret_token:
            raise ConfigError("secret_token webhook tidak boleh kosong.")
        self._secret = secret_token.encode("utf-8")

    def verify(self, headers: Mapping[str, str], body: bytes) -> None:
        """Bandingkan secret token secara constant-time; fail-closed."""
        del body
        provided = _header(headers, "X-Telegram-Bot-Api-Secret-Token")
        if not provided:
            raise WebhookVerificationError("Header secret token webhook tidak ada.")
        if not hmac.compare_digest(provided.encode("utf-8"), self._secret):
            raise WebhookVerificationError("Secret token webhook tidak valid.")


class HmacWebhookVerifier:
    """Verifikasi signature HMAC-SHA256 generik dengan proteksi replay opsional.

    Args:
        secret: Secret key minimal 1 byte.
        signature_header: Nama header signature.
        timestamp_header: Nama header timestamp Unix (opsional).
        max_skew_seconds: Toleransi selisih timestamp (default 300 bila header
            timestamp dipakai).
        prefix: Prefix algoritma pada nilai header (default ``sha256=``).

    """

    def __init__(
        self,
        secret: bytes,
        *,
        signature_header: str = "X-Signature",
        timestamp_header: str | None = None,
        max_skew_seconds: float | None = None,
        prefix: str = "sha256=",
    ) -> None:
        if not secret:
            raise ConfigError("Secret HMAC webhook tidak boleh kosong.")
        if timestamp_header is not None:
            if max_skew_seconds is None:
                max_skew_seconds = 300.0
            if max_skew_seconds <= 0:
                raise ConfigError("max_skew_seconds harus positif.")
        self._secret = secret
        self._signature_header = signature_header
        self._timestamp_header = timestamp_header
        self._max_skew = max_skew_seconds
        self._prefix = prefix

    def verify(
        self,
        headers: Mapping[str, str],
        body: bytes,
        *,
        now: float | None = None,
    ) -> None:
        """Verifikasi signature HMAC dan timestamp bila dikonfigurasi."""
        signature = _header(headers, self._signature_header)
        if not signature:
            raise WebhookVerificationError("Header signature tidak ada.")
        if not signature.startswith(self._prefix):
            raise WebhookVerificationError("Format signature tidak dikenali.")
        provided = signature[len(self._prefix) :]
        signed_payload = body
        if self._timestamp_header is not None:
            timestamp_raw = _header(headers, self._timestamp_header)
            if not timestamp_raw:
                raise WebhookVerificationError("Header timestamp tidak ada.")
            try:
                timestamp = int(timestamp_raw)
            except ValueError as exc:
                raise WebhookVerificationError("Timestamp tidak valid.") from exc
            current = time.time() if now is None else now
            if self._max_skew is not None and abs(current - timestamp) > self._max_skew:
                raise WebhookVerificationError("Timestamp di luar toleransi.")
            signed_payload = f"{timestamp}.".encode() + body
        expected = hmac.new(self._secret, signed_payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, provided):
            raise WebhookVerificationError("Signature webhook tidak valid.")


@dataclass(frozen=True, slots=True)
class WebhookResponse:
    """Respons HTTP minimal untuk webhook."""

    status_code: int
    body: str = ""


class WebhookEndpoint:
    """Handler webhook fail-closed: verifikasi, batasi ukuran, jadwalkan update.

    Args:
        verifier: Verifier secret/signature.
        dispatcher: Dispatcher update bot.
        max_body_bytes: Ukuran body maksimum.

    """

    def __init__(
        self,
        verifier: WebhookVerifier,
        dispatcher: BotDispatcher,
        *,
        max_body_bytes: int = 1_000_000,
    ) -> None:
        if max_body_bytes <= 0:
            raise ConfigError("max_body_bytes harus positif.")
        self._verifier = verifier
        self._dispatcher = dispatcher
        self._max_body = max_body_bytes

    async def handle(self, headers: Mapping[str, str], body: bytes) -> WebhookResponse:
        """Proses request webhook dan kembalikan status HTTP.

        Status: ``202`` diterima (termasuk duplikat), ``401`` verifikasi gagal,
        ``413`` body terlalu besar, ``400`` payload tidak valid.
        """
        try:
            self._verifier.verify(headers, body)
        except WebhookVerificationError:
            return WebhookResponse(401, "unauthorized")
        if len(body) > self._max_body:
            return WebhookResponse(413, "payload too large")
        try:
            payload: object = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return WebhookResponse(400, "invalid json")
        if not isinstance(payload, dict):
            return WebhookResponse(400, "invalid payload")
        try:
            await self._dispatcher.schedule(payload)
        except ValidationMoonError:
            return WebhookResponse(400, "invalid update")
        return WebhookResponse(202, "accepted")
