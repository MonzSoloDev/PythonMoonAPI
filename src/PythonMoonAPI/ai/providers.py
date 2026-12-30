"""Kontrak adapter provider, pin model, dan pemeriksaan output terpotong (AI-04, AI-11)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from typing import Protocol, runtime_checkable

from PythonMoonAPI.ai.errors import ModelPinError
from PythonMoonAPI.ai.types import (
    ChatMessage,
    ChatRequest,
    ChatResponse,
    EmbedResponse,
    FinishReason,
    ModelPin,
    StreamChunk,
    TokenUsage,
    ensure_complete,
    finish_reason_from_provider,
)

__all__ = [
    "ChatMessage",
    "ChatRequest",
    "ChatResponse",
    "EmbedResponse",
    "FinishReason",
    "PinnedProviderAdapter",
    "ProviderAdapter",
    "StreamChunk",
    "TokenUsage",
    "ensure_complete",
    "finish_reason_from_provider",
]


@runtime_checkable
class ProviderAdapter(Protocol):
    """Kontrak adapter provider AI tanpa mengikat SDK tertentu."""

    async def generate(self, request: ChatRequest) -> ChatResponse:
        """Hasilkan respons chat lengkap."""
        ...

    def stream(self, request: ChatRequest) -> AsyncIterator[StreamChunk]:
        """Hasilkan potongan streaming."""
        ...

    async def embed(self, texts: Sequence[str], *, model: str) -> EmbedResponse:
        """Hasilkan embedding untuk sekumpulan teks."""
        ...


class PinnedProviderAdapter:
    """Wrapper yang memin model, revisi, dan dimensi embedding (AI-04).

    Adapter membungkus :class:`ProviderAdapter` lain, menyuntikkan nama model
    yang dipin ke request, dan menolak respons dengan model/revisi/dimensi yang
    berbeda (fail-closed).

    Args:
        inner: Adapter provider sebenarnya.
        pin: Pin provider, model, versi, dan dimensi.

    Examples:
        >>> pin = ModelPin(provider="local", model="m", version="v1")
        >>> adapter = PinnedProviderAdapter(inner, pin)  # doctest: +SKIP

    """

    def __init__(self, inner: ProviderAdapter, pin: ModelPin) -> None:
        self._inner = inner
        self._pin = pin

    @property
    def pin(self) -> ModelPin:
        """Pin yang digunakan adapter."""
        return self._pin

    def _prepare(self, request: ChatRequest) -> ChatRequest:
        if request.model and request.model != self._pin.model:
            raise ModelPinError(
                f"Request meminta model {request.model!r}, bukan pin {self._pin.model!r}."
            )
        if request.model == self._pin.model:
            return request
        return ChatRequest(
            messages=request.messages,
            model=self._pin.model,
            max_tokens=request.max_tokens,
            temperature=request.temperature,
            metadata=request.metadata,
        )

    def _validate_chat(self, response: ChatResponse) -> ChatResponse:
        if response.model != self._pin.model:
            raise ModelPinError(
                f"Provider mengembalikan model {response.model!r}, bukan {self._pin.model!r}."
            )
        if response.model_revision != self._pin.version:
            raise ModelPinError(
                f"Provider mengembalikan revisi {response.model_revision!r}, "
                f"bukan {self._pin.version!r}."
            )
        return response

    async def generate(self, request: ChatRequest) -> ChatResponse:
        """Hasilkan respons dan validasi model serta revisinya."""
        response = await self._inner.generate(self._prepare(request))
        return self._validate_chat(response)

    async def stream(self, request: ChatRequest) -> AsyncIterator[StreamChunk]:
        """Teruskan streaming dengan request yang sudah dipin."""
        async for chunk in self._inner.stream(self._prepare(request)):
            yield chunk

    async def embed(self, texts: Sequence[str], *, model: str) -> EmbedResponse:
        """Hasilkan embedding dan validasi model serta dimensinya."""
        if model != self._pin.model:
            raise ModelPinError(
                f"Request embedding meminta model {model!r}, bukan {self._pin.model!r}."
            )
        response = await self._inner.embed(texts, model=model)
        if response.model != self._pin.model:
            raise ModelPinError(f"Provider embedding mengembalikan model {response.model!r}.")
        expected_dims = self._pin.dimensions
        if expected_dims is not None and response.dimensions != expected_dims:
            raise ModelPinError(
                f"Dimensi embedding {response.dimensions} tidak cocok dengan {expected_dims}."
            )
        if any(len(vector) != response.dimensions for vector in response.embeddings):
            raise ModelPinError("Panjang vektor tidak konsisten dengan dimensi respons.")
        return response
