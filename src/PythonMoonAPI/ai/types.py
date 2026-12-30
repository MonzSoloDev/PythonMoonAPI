"""Tipe data bersama untuk adapter dan domain AI."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

from PythonMoonAPI.ai.errors import TruncatedOutputError

__all__ = [
    "ChatMessage",
    "ChatRequest",
    "ChatResponse",
    "EmbedResponse",
    "FinishReason",
    "ModelPin",
    "StreamChunk",
    "TokenUsage",
    "ToolCall",
    "finish_reason_from_provider",
]

Role = Literal["system", "user", "assistant", "tool"]


class FinishReason(StrEnum):
    """Alasan provider menghentikan generasi."""

    STOP = "stop"
    LENGTH = "length"
    CONTENT_FILTER = "content_filter"
    TOOL_CALLS = "tool_calls"
    ERROR = "error"
    UNKNOWN = "unknown"

    @property
    def is_complete(self) -> bool:
        """Apakah output dianggap selesai tanpa terpotong."""
        return self in {FinishReason.STOP, FinishReason.TOOL_CALLS}

    @property
    def is_truncated(self) -> bool:
        """Apakah output tidak lengkap dan harus ditolak (fail-closed)."""
        return not self.is_complete


def finish_reason_from_provider(raw: str | None) -> FinishReason:
    """Normalisasi finish/stop reason dari provider.

    Nilai yang tidak dikenal dipetakan ke :attr:`FinishReason.UNKNOWN` agar
    pemanggil gagal secara aman.

    Args:
        raw: Nilai finish reason mentah dari provider.

    Returns:
        FinishReason yang sudah dinormalisasi.

    Examples:
        >>> finish_reason_from_provider("length")
        <FinishReason.LENGTH: 'length'>

    """
    if raw is None:
        return FinishReason.UNKNOWN
    normalized = raw.strip().lower()
    mapping: dict[str, FinishReason] = {
        "stop": FinishReason.STOP,
        "end_turn": FinishReason.STOP,
        "length": FinishReason.LENGTH,
        "max_tokens": FinishReason.LENGTH,
        "max_output_tokens": FinishReason.LENGTH,
        "content_filter": FinishReason.CONTENT_FILTER,
        "tool_calls": FinishReason.TOOL_CALLS,
        "tool_use": FinishReason.TOOL_CALLS,
        "error": FinishReason.ERROR,
    }
    return mapping.get(normalized, FinishReason.UNKNOWN)


@dataclass(frozen=True, slots=True)
class ChatMessage:
    """Satu pesan dalam percakapan.

    Args:
        role: Peran pesan (``system``, ``user``, ``assistant``, ``tool``).
        content: Isi pesan.
        name: Nama opsional pengirim/tool.

    """

    role: Role
    content: str
    name: str | None = None


@dataclass(frozen=True, slots=True)
class ToolCall:
    """Permintaan pemanggilan tool dari model.

    Args:
        id: ID unik tool call.
        name: Nama tool yang terdaftar.
        arguments: Argumen berupa mapping atau string JSON.

    """

    id: str
    name: str
    arguments: Mapping[str, Any] | str


@dataclass(frozen=True, slots=True)
class TokenUsage:
    """Jumlah token input dan output."""

    input_tokens: int
    output_tokens: int

    def __post_init__(self) -> None:
        if self.input_tokens < 0 or self.output_tokens < 0:
            raise ValueError("Token usage tidak boleh negatif.")

    @property
    def total_tokens(self) -> int:
        """Total token input ditambah output."""
        return self.input_tokens + self.output_tokens


@dataclass(frozen=True, slots=True)
class ChatRequest:
    """Permintaan generasi ke provider.

    Args:
        messages: Daftar pesan.
        model: Nama model yang diminta; boleh kosong bila adapter mem-pin model.
        max_tokens: Batas token output opsional.
        temperature: Suhu sampling opsional.
        metadata: Metadata tambahan yang tidak dikirim sebagai instruksi.

    """

    messages: tuple[ChatMessage, ...]
    model: str = ""
    max_tokens: int | None = None
    temperature: float | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ChatResponse:
    """Respons generasi dari provider."""

    content: str
    model: str
    finish_reason: FinishReason
    usage: TokenUsage
    model_revision: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()

    @property
    def is_truncated(self) -> bool:
        """Apakah respons terpotong menurut finish reason."""
        return self.finish_reason.is_truncated

    def require_complete(self) -> ChatResponse:
        """Pastikan respons selesai atau lempar :class:`TruncatedOutputError`.

        Returns:
            Respons itu sendiri bila selesai.

        Raises:
            TruncatedOutputError: Bila finish reason menandakan output tidak lengkap.

        Examples:
            >>> response = ChatResponse(
            ...     content="ok", model="m", finish_reason=FinishReason.STOP,
            ...     usage=TokenUsage(1, 1),
            ... )
            >>> response.require_complete().content
            'ok'

        """
        if self.is_truncated:
            raise TruncatedOutputError(
                f"Output tidak lengkap: finish_reason={self.finish_reason.value}."
            )
        return self


@dataclass(frozen=True, slots=True)
class StreamChunk:
    """Potongan teks hasil streaming."""

    text: str = ""
    finish_reason: FinishReason | None = None


@dataclass(frozen=True, slots=True)
class EmbedResponse:
    """Respons embedding untuk sekumpulan teks."""

    embeddings: tuple[tuple[float, ...], ...]
    model: str
    dimensions: int


@dataclass(frozen=True, slots=True)
class ModelPin:
    """Pin provider, model, dan revisi agar perilaku dapat direproduksi.

    Args:
        provider: Nama adapter/provider.
        model: Nama model yang dipin.
        version: Revisi/versi model yang dipin.
        dimensions: Dimensi embedding yang diharapkan (khusus model embedding).

    """

    provider: str
    model: str
    version: str
    dimensions: int | None = None

    def __post_init__(self) -> None:
        if not self.provider.strip():
            raise ValueError("provider wajib diisi.")
        if not self.model.strip():
            raise ValueError("model wajib diisi.")
        if not self.version.strip():
            raise ValueError("version wajib diisi.")
        if self.dimensions is not None and self.dimensions <= 0:
            raise ValueError("dimensions harus positif.")


def ensure_complete(response: ChatResponse) -> ChatResponse:
    """Pastikan respons lengkap; lempar bila terpotong.

    Args:
        response: Respons provider.

    Returns:
        Respons yang sama bila lengkap.

    Raises:
        TruncatedOutputError: Bila finish reason tidak menandakan selesai.

    Examples:
        >>> response = ChatResponse(
        ...     content="x", model="m", finish_reason=FinishReason.LENGTH,
        ...     usage=TokenUsage(1, 1),
        ... )
        >>> ensure_complete(response)
        Traceback (most recent call last):
        ...
        PythonMoonAPI.ai.errors.TruncatedOutputError: Output terpotong: finish_reason=length.

    """
    if response.is_truncated:
        raise TruncatedOutputError(
            f"Output terpotong: finish_reason={response.finish_reason.value}."
        )
    return response
