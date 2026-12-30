"""Modul AI: context budget, prompt aman, provider, tool, eval, privasi, RAG."""

from __future__ import annotations

from PythonMoonAPI.ai.agent import AgentBudget, AgentRun, BudgetTracker, ModelPricing, run_agent
from PythonMoonAPI.ai.embeddings import Embedding, EmbeddingIndex, EmbeddingModelSpec
from PythonMoonAPI.ai.errors import (
    AIError,
    BudgetExceededError,
    EmbeddingMismatchError,
    MediaValidationError,
    ModelPinError,
    OutputValidationError,
    ProviderRateLimitError,
    RAGAccessError,
    StreamCancelledError,
    StreamLimitError,
    TokenBudgetError,
    ToolArgumentError,
    ToolExecutionError,
    TruncatedOutputError,
)
from PythonMoonAPI.ai.evals import EvalCase, EvalReport, ExactContainsEvaluator, run_eval_suite
from PythonMoonAPI.ai.multimodal import validate_media, validate_media_batch
from PythonMoonAPI.ai.privacy import PIIKind, PIIRedactor, RedactingProvider, redact_for_log
from PythonMoonAPI.ai.prompts import (
    PromptEnvelope,
    UntrustedData,
    build_prompt_messages,
    validate_output,
)
from PythonMoonAPI.ai.providers import PinnedProviderAdapter, ProviderAdapter
from PythonMoonAPI.ai.rag import (
    Document,
    Principal,
    RAGContext,
    Retriever,
    can_access,
    retrieve_for_prompt,
)
from PythonMoonAPI.ai.ratelimit import (
    MemoryTTLCache,
    ResilientProvider,
    TokenBucketRateLimiter,
    compose_backoff,
    parse_retry_after,
)
from PythonMoonAPI.ai.streaming import guarded_stream
from PythonMoonAPI.ai.tokens import (
    ApproximateTokenCounter,
    FunctionTokenCounter,
    TokenCounter,
    TokenCounterRegistry,
    trim_messages,
)
from PythonMoonAPI.ai.tools import ToolCall, ToolDefinition, ToolRegistry, execute_tool_call
from PythonMoonAPI.ai.types import (
    ChatMessage,
    ChatRequest,
    ChatResponse,
    FinishReason,
    ModelPin,
    TokenUsage,
)

__all__ = [
    "AIError",
    "AgentBudget",
    "AgentRun",
    "ApproximateTokenCounter",
    "BudgetExceededError",
    "BudgetTracker",
    "ChatMessage",
    "ChatRequest",
    "ChatResponse",
    "Document",
    "Embedding",
    "EmbeddingIndex",
    "EmbeddingMismatchError",
    "EmbeddingModelSpec",
    "EvalCase",
    "EvalReport",
    "ExactContainsEvaluator",
    "FinishReason",
    "FunctionTokenCounter",
    "MediaValidationError",
    "MemoryTTLCache",
    "ModelPin",
    "ModelPinError",
    "ModelPricing",
    "OutputValidationError",
    "PIIKind",
    "PIIRedactor",
    "PinnedProviderAdapter",
    "Principal",
    "PromptEnvelope",
    "ProviderAdapter",
    "ProviderRateLimitError",
    "RAGAccessError",
    "RAGContext",
    "RedactingProvider",
    "ResilientProvider",
    "Retriever",
    "StreamCancelledError",
    "StreamLimitError",
    "TokenBucketRateLimiter",
    "TokenBudgetError",
    "TokenCounter",
    "TokenCounterRegistry",
    "TokenUsage",
    "ToolArgumentError",
    "ToolCall",
    "ToolDefinition",
    "ToolExecutionError",
    "ToolRegistry",
    "TruncatedOutputError",
    "UntrustedData",
    "build_prompt_messages",
    "can_access",
    "compose_backoff",
    "execute_tool_call",
    "guarded_stream",
    "parse_retry_after",
    "redact_for_log",
    "retrieve_for_prompt",
    "run_agent",
    "run_eval_suite",
    "trim_messages",
    "validate_media",
    "validate_media_batch",
    "validate_output",
]
