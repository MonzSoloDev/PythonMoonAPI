"""Penghitung token dan pemotong context berdasarkan budget (AI-01).

Tidak ada nama API provider yang dikarang: tokenizer provider dapat disuntikkan
melalui :class:`FunctionTokenCounter` atau adapter HTTP yang dikonfigurasi
pemanggil.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from PythonMoonAPI.ai.errors import TokenBudgetError
from PythonMoonAPI.ai.types import ChatMessage

__all__ = [
    "ApproximateTokenCounter",
    "ChatMessage",
    "FunctionTokenCounter",
    "HttpTokenCounter",
    "TokenCounter",
    "TokenCounterRegistry",
    "TrimResult",
    "trim_messages",
]


@runtime_checkable
class TokenCounter(Protocol):
    """Kontrak penghitung token."""

    def count(self, text: str) -> int:
        """Hitung token untuk satu teks."""
        ...

    def count_messages(self, messages: Sequence[ChatMessage]) -> int:
        """Hitung token untuk daftar pesan."""
        ...


@dataclass(frozen=True, slots=True)
class ApproximateTokenCounter:
    """Penghitung token lokal berbasis panjang karakter (konservatif).

    Args:
        chars_per_token: Rata-rata karakter per token.
        message_overhead: Overhead token per pesan untuk role/format.

    Examples:
        >>> ApproximateTokenCounter(chars_per_token=4.0).count("abcdefgh")
        2

    """

    chars_per_token: float = 4.0
    message_overhead: int = 4

    def __post_init__(self) -> None:
        if self.chars_per_token <= 0:
            raise ValueError("chars_per_token harus positif.")
        if self.message_overhead < 0:
            raise ValueError("message_overhead tidak boleh negatif.")

    def count(self, text: str) -> int:
        """Hitung token perkiraan dari panjang teks."""
        if not text:
            return 0
        return math.ceil(len(text) / self.chars_per_token)

    def count_messages(self, messages: Sequence[ChatMessage]) -> int:
        """Hitung token perkiraan seluruh pesan."""
        total = 0
        for message in messages:
            total += self.message_overhead + self.count(message.content)
            if message.name:
                total += self.count(message.name)
        return total


@dataclass(frozen=True, slots=True)
class FunctionTokenCounter:
    """Adapter tokenizer lokal dari fungsi yang disediakan pemanggil.

    Args:
        tokenizer: Fungsi yang mengembalikan daftar token untuk sebuah teks.
        message_overhead: Overhead token per pesan.

    """

    tokenizer: Callable[[str], Sequence[object]]
    message_overhead: int = 4

    def count(self, text: str) -> int:
        """Hitung token dengan memanggil tokenizer."""
        if not text:
            return 0
        return len(self.tokenizer(text))

    def count_messages(self, messages: Sequence[ChatMessage]) -> int:
        """Hitung token seluruh pesan."""
        total = 0
        for message in messages:
            total += self.message_overhead + self.count(message.content)
            if message.name:
                total += self.count(message.name)
        return total


@dataclass(frozen=True, slots=True)
class HttpTokenCounter:
    """Adapter tokenizer via endpoint HTTP yang dikonfigurasi pemanggil.

    Kontrak endpoint adalah milik pemanggil (bukan API provider tertentu):
    mengirim ``POST {"model": ..., "text": ...}`` dan menerima
    ``{"tokens": <int>}``. Klien ``httpx2.AsyncClient`` disuntikkan agar
    transport dapat diganti dan diuji.

    Args:
        client: Instance ``httpx2.AsyncClient``.
        url: URL endpoint tokenizer.
        model: Nama model yang dikirim ke endpoint.
        timeout: Timeout request dalam detik.

    """

    client: object
    url: str
    model: str
    timeout: float = 5.0

    async def count_async(self, text: str) -> int:
        """Hitung token secara asynchronous melalui endpoint."""
        if not text:
            return 0
        response = await self.client.post(  # pyright: ignore[reportAttributeAccessIssue]
            self.url,
            json={"model": self.model, "text": text},
            timeout=self.timeout,
        )
        response.raise_for_status()
        payload = response.json()
        tokens = payload.get("tokens")
        if not isinstance(tokens, int) or tokens < 0:
            raise ValueError("Respons tokenizer tidak valid.")
        return tokens


class TokenCounterRegistry:
    """Registry counter per provider/model dengan fallback lokal.

    Args:
        default: Counter fallback ketika model belum terdaftar.

    """

    def __init__(self, *, default: TokenCounter | None = None) -> None:
        self._default: TokenCounter = default or ApproximateTokenCounter()
        self._counters: dict[tuple[str, str], TokenCounter] = {}

    def register(self, provider: str, model: str, counter: TokenCounter) -> None:
        """Daftarkan counter spesifik untuk pasangan provider dan model."""
        if not provider or not model:
            raise ValueError("provider dan model wajib diisi.")
        self._counters[(provider, model)] = counter

    def for_model(self, provider: str, model: str, *, require_exact: bool = False) -> TokenCounter:
        """Ambil counter untuk model; opsional wajib exact.

        Args:
            provider: Nama provider.
            model: Nama model.
            require_exact: Bila ``True``, jangan pakai fallback.

        Returns:
            TokenCounter yang sesuai.

        Raises:
            TokenBudgetError: Bila ``require_exact`` dan counter tidak terdaftar.

        """
        counter = self._counters.get((provider, model))
        if counter is not None:
            return counter
        if require_exact:
            raise TokenBudgetError(f"Counter token untuk {provider}/{model} tidak terdaftar.")
        return self._default


@dataclass(frozen=True, slots=True)
class TrimResult:
    """Hasil pemotongan context."""

    messages: tuple[ChatMessage, ...]
    tokens: int
    dropped: int
    truncated: bool


def _truncate_content(
    message: ChatMessage,
    allowed_tokens: int,
    counter: TokenCounter,
) -> ChatMessage:
    overhead = counter.count_messages(
        [ChatMessage(role=message.role, content="", name=message.name)]
    )
    target = allowed_tokens - overhead
    if target <= 0:
        return ChatMessage(role=message.role, content="", name=message.name)
    low = 0
    high = len(message.content)
    best = 0
    while low <= high:
        mid = (low + high) // 2
        candidate = message.content[:mid]
        if counter.count(candidate) <= target:
            best = mid
            low = mid + 1
        else:
            high = mid - 1
    return ChatMessage(role=message.role, content=message.content[:best], name=message.name)


def trim_messages(
    messages: Sequence[ChatMessage],
    *,
    budget_tokens: int,
    counter: TokenCounter,
    keep_system: bool = True,
    truncate_last: bool = True,
) -> TrimResult:
    """Potong context agar muat dalam budget token.

    Pesan system dipertahankan di awal, lalu pesan terbaru dipertahankan lebih
    dulu. Bila pesan terbaru tunggal terlalu panjang, isinya dipotong.

    Args:
        messages: Daftar pesan asli berurutan.
        budget_tokens: Budget token maksimum.
        counter: Penghitung token sesuai provider.
        keep_system: Pertahankan pesan system di awal.
        truncate_last: Potong isi pesan terbaru bila perlu.

    Returns:
        TrimResult berisi pesan final, jumlah token, dan pesan yang dibuang.

    Raises:
        TokenBudgetError: Bila pesan system saja sudah melebihi budget.

    Examples:
        >>> counter = ApproximateTokenCounter(chars_per_token=4.0, message_overhead=0)
        >>> result = trim_messages(
        ...     [ChatMessage("user", "a" * 40), ChatMessage("user", "b" * 4)],
        ...     budget_tokens=4,
        ...     counter=counter,
        ... )
        >>> [m.content for m in result.messages]
        ['bbbb']

    """
    if budget_tokens < 0:
        raise ValueError("budget_tokens tidak boleh negatif.")
    if not messages:
        return TrimResult(messages=(), tokens=0, dropped=0, truncated=False)

    system_messages: list[ChatMessage] = []
    conversation: list[ChatMessage] = []
    for message in messages:
        if keep_system and message.role == "system":
            system_messages.append(message)
        else:
            conversation.append(message)

    system_tokens = counter.count_messages(system_messages)
    if system_tokens > budget_tokens:
        raise TokenBudgetError("Budget token lebih kecil dari pesan system.")

    kept_reversed: list[ChatMessage] = []
    remaining = budget_tokens - system_tokens
    dropped = 0
    truncated = False

    for index in range(len(conversation) - 1, -1, -1):
        message = conversation[index]
        cost = counter.count_messages([message])
        if cost <= remaining:
            kept_reversed.append(message)
            remaining -= cost
            continue
        is_newest = index == len(conversation) - 1
        if is_newest and truncate_last and remaining > 0:
            shortened = _truncate_content(message, remaining, counter)
            truncated = True
            kept_reversed.append(shortened)
            dropped += index
            remaining = 0
        else:
            dropped += index + 1
        break

    if len(kept_reversed) == len(conversation):
        dropped = 0

    kept = list(reversed(kept_reversed))
    final = [*system_messages, *kept]
    tokens = counter.count_messages(final)
    return TrimResult(
        messages=tuple(final),
        tokens=tokens,
        dropped=dropped,
        truncated=truncated,
    )


def request_cache_key(payload: object) -> str:
    """Buat kunci cache deterministik untuk payload JSON-like."""
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return serialized
