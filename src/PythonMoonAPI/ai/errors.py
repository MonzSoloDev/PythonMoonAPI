"""Exception khusus modul AI.

Semua exception mewarisi exception inti :mod:`PythonMoonAPI.core.errors` agar
pemetaan exit code dan payload error tetap konsisten.
"""

from __future__ import annotations

from PythonMoonAPI.core.errors import (
    AuthError,
    MoonAPIError,
    RateLimitError,
    SchemaError,
    TimeoutMoonError,
    ValidationMoonError,
)

__all__ = [
    "AIError",
    "BudgetExceededError",
    "EmbeddingMismatchError",
    "MediaValidationError",
    "ModelPinError",
    "OutputValidationError",
    "ProviderRateLimitError",
    "RAGAccessError",
    "StreamCancelledError",
    "StreamLimitError",
    "TokenBudgetError",
    "ToolArgumentError",
    "ToolExecutionError",
    "TruncatedOutputError",
]


class AIError(MoonAPIError):
    """Basis error domain AI."""

    code = "ai_error"


class TokenBudgetError(AIError):
    """Context tidak dapat dipotong lagi tanpa melewati budget token."""

    code = "token_budget"


class OutputValidationError(ValidationMoonError):
    """Output model tidak sesuai skema yang diharapkan."""

    code = "output_validation"


class EmbeddingMismatchError(AIError):
    """Model atau dimensi embedding tidak cocok dengan yang tersimpan."""

    code = "embedding_mismatch"


class ModelPinError(AIError):
    """Model atau revisi yang dikembalikan provider tidak sesuai pin."""

    code = "model_pin"


class StreamCancelledError(AIError):
    """Streaming dibatalkan karena client terputus."""

    code = "stream_cancelled"


class StreamLimitError(TimeoutMoonError):
    """Streaming melewati batas durasi yang diizinkan."""

    code = "stream_limit"


class ToolArgumentError(SchemaError):
    """Argumen tool call tidak valid menurut model Pydantic."""

    code = "tool_argument"


class ToolExecutionError(AIError):
    """Tool call gagal setelah retry terbatas."""

    code = "tool_execution"


class TruncatedOutputError(AIError):
    """Output model terpotong atau tidak selesai sesuai finish reason."""

    code = "truncated_output"


class BudgetExceededError(AIError):
    """Budget iterasi, token, atau biaya agent terlampaui."""

    code = "budget_exceeded"


class ProviderRateLimitError(RateLimitError):
    """Provider membatasi laju; ``retry_after`` berisi saran detik bila ada."""

    code = "provider_rate_limit"

    def __init__(self, message: str = "", *, retry_after: float | None = None) -> None:
        """Simpan saran jeda ``Retry-After`` dalam detik."""
        super().__init__(message)
        self.retry_after = retry_after


class RAGAccessError(AuthError):
    """Retriever mengembalikan dokumen di luar hak akses principal."""

    code = "rag_access_denied"


class MediaValidationError(ValidationMoonError):
    """Input multimodal tidak valid (MIME atau ukuran)."""

    code = "media_validation"
