"""Redaksi PII sebelum data dikirim ke provider dan sebelum logging (AI-08)."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from PythonMoonAPI.ai.providers import ProviderAdapter
from PythonMoonAPI.ai.types import (
    ChatMessage,
    ChatRequest,
    ChatResponse,
    EmbedResponse,
    StreamChunk,
)

__all__ = [
    "PIIKind",
    "PIIRedactor",
    "RedactingProvider",
    "RedactionResult",
    "redact_for_log",
]


class PIIKind(StrEnum):
    """Jenis data pribadi yang dideteksi."""

    EMAIL = "EMAIL"
    PHONE = "PHONE"
    CREDIT_CARD = "CREDIT_CARD"
    IP_ADDRESS = "IP_ADDRESS"


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PHONE_RE = re.compile(
    r"(?<![\w+])(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4}"
    r"|0\d{2,3}[\s-]?\d{3,4}[\s-]?\d{3,4})(?!\d)"
)
_SENSITIVE_LOG_RE = re.compile(
    r"(?i)\b(token|password|passwd|secret|api[_-]?key|authorization)\s*=\s*[^\s,;]+"
)

_REDACTED = "[REDACTED]"


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        value = ord(char) - ord("0")
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _valid_ipv4(match: str) -> bool:
    parts = match.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Hasil redaksi berisi teks bersih dan jumlah per jenis PII."""

    text: str
    counts: Mapping[PIIKind, int]


class PIIRedactor:
    """Deteksi dan ganti PII dengan placeholder bernomor.

    Placeholder berbentuk ``<EMAIL_1>``, ``<PHONE_2>``, dan seterusnya. Nomor
    dimulai ulang per pemanggilan ``redact`` sehingga hasil deterministik dan
    tidak menyimpan state global.

    Examples:
        >>> PIIRedactor().redact("email a@b.co").text
        'email <EMAIL_1>'

    """

    def redact(self, text: str) -> RedactionResult:
        """Redaksi PII dalam satu string.

        Args:
            text: Teks mentah.

        Returns:
            RedactionResult dengan teks yang sudah diganti dan hitungan per jenis.

        """
        counts: dict[PIIKind, int] = {}

        def replace(kind: PIIKind, match: re.Match[str]) -> str:
            counts[kind] = counts.get(kind, 0) + 1
            return f"<{kind.value}_{counts[kind]}>"

        def replace_card(match: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", match.group(0))
            if not 13 <= len(digits) <= 19 or not _luhn_valid(digits):
                return match.group(0)
            return replace(PIIKind.CREDIT_CARD, match)

        def replace_ip(match: re.Match[str]) -> str:
            if not _valid_ipv4(match.group(0)):
                return match.group(0)
            return replace(PIIKind.IP_ADDRESS, match)

        result = _CARD_RE.sub(replace_card, text)
        result = _EMAIL_RE.sub(lambda m: replace(PIIKind.EMAIL, m), result)
        result = _IPV4_RE.sub(replace_ip, result)
        result = _PHONE_RE.sub(lambda m: replace(PIIKind.PHONE, m), result)
        return RedactionResult(text=result, counts=counts)

    def redact_messages(self, messages: Sequence[ChatMessage]) -> tuple[ChatMessage, ...]:
        """Redaksi seluruh isi pesan tanpa mengubah peran."""
        return tuple(
            ChatMessage(
                role=message.role,
                content=self.redact(message.content).text,
                name=message.name,
            )
            for message in messages
        )

    def redact_mapping(self, value: Any) -> Any:
        """Redaksi string di dalam mapping/list secara rekursif pada salinan baru."""
        if isinstance(value, str):
            return self.redact(value).text
        if isinstance(value, Mapping):
            return {key: self.redact_mapping(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.redact_mapping(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_mapping(item) for item in value)
        return value


def redact_for_log(
    text: str, *, redactor: PIIRedactor | None = None, max_length: int = 2000
) -> str:
    """Siapkan teks aman untuk log: PII dan nilai sensitif selalu diredaksi.

    Args:
        text: Teks mentah yang akan dicatat.
        redactor: Redactor opsional.
        max_length: Panjang maksimum teks hasil.

    Returns:
        Teks tanpa PII/token mentah, dipotong bila terlalu panjang.

    Examples:
        >>> redact_for_log("email a@b.co")
        'email <EMAIL_1>'

    """
    active = redactor or PIIRedactor()
    cleaned = active.redact(text).text
    cleaned = _SENSITIVE_LOG_RE.sub(lambda match: f"{match.group(1)}={_REDACTED}", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + "...[truncated]"
    return cleaned


class RedactingProvider:
    """Wrapper provider yang meredaksi request sebelum dikirim dan respons keluar.

    Args:
        inner: Adapter provider sebenarnya.
        redactor: Redactor PII yang dipakai.

    """

    def __init__(self, inner: ProviderAdapter, redactor: PIIRedactor | None = None) -> None:
        self._inner = inner
        self._redactor = redactor or PIIRedactor()

    def _redact_request(self, request: ChatRequest) -> ChatRequest:
        return ChatRequest(
            messages=self._redactor.redact_messages(request.messages),
            model=request.model,
            max_tokens=request.max_tokens,
            temperature=request.temperature,
            metadata=self._redactor.redact_mapping(request.metadata),
        )

    async def generate(self, request: ChatRequest) -> ChatResponse:
        """Redaksi request, panggil provider, lalu redaksi konten respons."""
        response = await self._inner.generate(self._redact_request(request))
        return ChatResponse(
            content=self._redactor.redact(response.content).text,
            model=response.model,
            finish_reason=response.finish_reason,
            usage=response.usage,
            model_revision=response.model_revision,
            tool_calls=response.tool_calls,
        )

    async def stream(self, request: ChatRequest) -> AsyncIterator[StreamChunk]:
        """Redaksi setiap potongan streaming sebelum diteruskan ke pemanggil."""
        async for chunk in self._inner.stream(self._redact_request(request)):
            yield StreamChunk(
                text=self._redactor.redact(chunk.text).text,
                finish_reason=chunk.finish_reason,
            )

    async def embed(self, texts: Sequence[str], *, model: str) -> EmbedResponse:
        """Redaksi teks sebelum dikirim ke provider embedding."""
        redacted = tuple(self._redactor.redact(text).text for text in texts)
        return await self._inner.embed(redacted, model=model)


# Callable hanya untuk dokumentasi tipe fungsi pengganti internal.
_Replacer = Callable[[re.Match[str]], str]
