"""Adapter feature flag terpusat berbasis OpenFeature SDK (APP-05)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from openfeature import api
from openfeature.evaluation_context import EvaluationContext
from openfeature.provider import AbstractProvider

__all__ = ["OpenFeatureFlags"]


class OpenFeatureFlags:
    """Wrapper OpenFeature yang fail-closed ke nilai default saat provider gagal."""

    def __init__(
        self,
        *,
        provider: AbstractProvider | None = None,
        domain: str = "moon-api",
    ) -> None:
        self._domain = domain
        if provider is not None:
            api.set_provider(provider, domain=domain)
        self._client = api.get_client(domain=domain)

    def _build_context(
        self,
        attributes: Mapping[str, Any] | None = None,
        targeting_key: str | None = None,
    ) -> EvaluationContext | None:
        if attributes is None and targeting_key is None:
            return None
        return EvaluationContext(
            targeting_key=targeting_key,
            attributes=dict(attributes) if attributes is not None else {},
        )

    def get_bool(
        self,
        flag_key: str,
        *,
        default: bool,
        attributes: Mapping[str, Any] | None = None,
        targeting_key: str | None = None,
    ) -> bool:
        """Evaluasi flag boolean dengan fallback ke default."""
        ctx = self._build_context(attributes, targeting_key)
        return self._client.get_boolean_value(flag_key, default, ctx)

    def get_string(
        self,
        flag_key: str,
        *,
        default: str,
        attributes: Mapping[str, Any] | None = None,
        targeting_key: str | None = None,
    ) -> str:
        """Evaluasi flag string dengan fallback ke default."""
        ctx = self._build_context(attributes, targeting_key)
        return self._client.get_string_value(flag_key, default, ctx)

    def get_int(
        self,
        flag_key: str,
        *,
        default: int,
        attributes: Mapping[str, Any] | None = None,
        targeting_key: str | None = None,
    ) -> int:
        """Evaluasi flag integer dengan fallback ke default."""
        ctx = self._build_context(attributes, targeting_key)
        return self._client.get_integer_value(flag_key, default, ctx)
