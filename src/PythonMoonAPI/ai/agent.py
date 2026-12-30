"""Loop agent dengan batas iterasi, token, dan biaya (AI-12)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from PythonMoonAPI.ai.errors import BudgetExceededError
from PythonMoonAPI.ai.providers import ProviderAdapter
from PythonMoonAPI.ai.tools import ToolRegistry
from PythonMoonAPI.ai.types import (
    ChatMessage,
    ChatRequest,
    TokenUsage,
)

__all__ = [
    "AgentBudget",
    "AgentRun",
    "BudgetTracker",
    "ModelPricing",
    "run_agent",
]


@dataclass(frozen=True, slots=True)
class ModelPricing:
    """Harga model per satu juta token."""

    input_per_million: float
    output_per_million: float

    def __post_init__(self) -> None:
        if self.input_per_million < 0 or self.output_per_million < 0:
            raise ValueError("Harga tidak boleh negatif.")

    def cost(self, usage: TokenUsage) -> float:
        """Hitung biaya USD untuk sejumlah penggunaan token."""
        return (
            usage.input_tokens / 1_000_000 * self.input_per_million
            + usage.output_tokens / 1_000_000 * self.output_per_million
        )


@dataclass(frozen=True, slots=True)
class AgentBudget:
    """Batas sumber daya satu eksekusi agent."""

    max_iterations: int
    max_tokens: int
    max_cost_usd: float

    def __post_init__(self) -> None:
        if self.max_iterations < 1:
            raise ValueError("max_iterations minimal 1.")
        if self.max_tokens < 1:
            raise ValueError("max_tokens minimal 1.")
        if self.max_cost_usd < 0:
            raise ValueError("max_cost_usd tidak boleh negatif.")


class BudgetTracker:
    """Pelacak pemakaian iterasi, token, dan biaya yang fail-closed."""

    def __init__(self, budget: AgentBudget, pricing: ModelPricing) -> None:
        self._budget = budget
        self._pricing = pricing
        self._iterations = 0
        self._input_tokens = 0
        self._output_tokens = 0
        self._cost = 0.0

    @property
    def iterations(self) -> int:
        """Jumlah iterasi yang sudah dimulai."""
        return self._iterations

    @property
    def usage(self) -> TokenUsage:
        """Akumulasi token."""
        return TokenUsage(input_tokens=self._input_tokens, output_tokens=self._output_tokens)

    @property
    def total_tokens(self) -> int:
        """Total token terpakai."""
        return self._input_tokens + self._output_tokens

    @property
    def cost_usd(self) -> float:
        """Total biaya terpakai dalam USD."""
        return self._cost

    def start_iteration(self) -> int:
        """Mulai iterasi baru atau lempar bila batas iterasi tercapai."""
        if self._iterations + 1 > self._budget.max_iterations:
            raise BudgetExceededError(
                f"Batas iterasi agent ({self._budget.max_iterations}) terlampaui."
            )
        self._iterations += 1
        return self._iterations

    def record(self, usage: TokenUsage) -> None:
        """Catat pemakaian token atau lempar bila token/biaya melampaui batas."""
        next_tokens = self.total_tokens + usage.total_tokens
        if next_tokens > self._budget.max_tokens:
            raise BudgetExceededError(f"Batas token agent ({self._budget.max_tokens}) terlampaui.")
        next_cost = self._cost + self._pricing.cost(usage)
        if next_cost > self._budget.max_cost_usd:
            raise BudgetExceededError(f"Batas biaya agent (${self._budget.max_cost_usd}) terlampaui.")
        self._input_tokens += usage.input_tokens
        self._output_tokens += usage.output_tokens
        self._cost = next_cost


@dataclass(frozen=True, slots=True)
class AgentRun:
    """Hasil akhir eksekusi agent."""

    content: str
    messages: tuple[ChatMessage, ...]
    iterations: int
    usage: TokenUsage
    cost_usd: float


async def run_agent(
    provider: ProviderAdapter,
    request: ChatRequest,
    *,
    registry: ToolRegistry,
    budget: AgentBudget,
    pricing: ModelPricing,
    max_tool_attempts: int = 1,
) -> AgentRun:
    """Jalankan loop tool-calling dengan batas iterasi, token, dan biaya.

    Args:
        provider: Adapter provider AI.
        request: Request awal berisi pesan pengguna.
        registry: Registry tool yang boleh dipanggil model.
        budget: Batas iterasi, token, dan biaya.
        pricing: Harga model untuk menghitung biaya.
        max_tool_attempts: Batas retry per tool call.

    Returns:
        AgentRun berisi jawaban akhir, riwayat pesan, dan pemakaian.

    Raises:
        BudgetExceededError: Bila iterasi, token, atau biaya habis.
        TruncatedOutputError: Bila provider mengembalikan output terpotong.
        ToolExecutionError: Bila tool gagal.

    """
    tracker = BudgetTracker(budget, pricing)
    messages: list[ChatMessage] = list(request.messages)

    while True:
        tracker.start_iteration()
        current_request = ChatRequest(
            messages=tuple(messages),
            model=request.model,
            max_tokens=request.max_tokens,
            temperature=request.temperature,
            metadata=request.metadata,
        )
        response = await provider.generate(current_request)
        response = response.require_complete()
        tracker.record(response.usage)

        if response.tool_calls:
            messages.append(ChatMessage(role="assistant", content=response.content))
            for call in response.tool_calls:
                result = await registry.execute(call, max_attempts=max_tool_attempts)
                messages.append(
                    ChatMessage(role="tool", content=_stringify(result.value), name=call.name)
                )
            continue

        messages.append(ChatMessage(role="assistant", content=response.content))
        return AgentRun(
            content=response.content,
            messages=tuple(messages),
            iterations=tracker.iterations,
            usage=tracker.usage,
            cost_usd=tracker.cost_usd,
        )


def _stringify(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)) or value is None:
        return str(value)
    return repr(value)


def _unused(_: Sequence[object]) -> None:
    """Placeholder tipe untuk mencegah impor yang tidak terpakai."""
