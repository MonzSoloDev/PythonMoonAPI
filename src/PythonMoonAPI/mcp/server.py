"""Wrapper server MCP v2 dengan allowlist, validasi, timeout, redaksi, dan audit.

Modul ini membungkus :class:`mcp.server.MCPServer` (API v2) menjadi
:class:`SecureMCPServer` yang:
- hanya mengekspos tool dalam allowlist sempit;
- memvalidasi argumen dengan Pydantic dan batas ukuran/kedalaman;
- membatasi waktu, output, dan konkurensi;
- meredaksi data sensitif dan membungkus output sebagai konten tidak tepercaya;
- mencatat audit setiap pemanggilan;
- tidak menyimpan state lintas panggilan (state hanya lewat handle eksplisit);
- mengembalikan error tersanitasi ke klien tanpa detail internal.
"""

from __future__ import annotations

import inspect
import json
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any

import anyio
from mcp.server import MCPServer
from mcp.server.auth.provider import TokenVerifier
from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS, ToolAnnotations
from pydantic import BaseModel, Field, ValidationError
from starlette.types import ASGIApp

from PythonMoonAPI.core.errors import (
    ConfigError,
    MoonAPIError,
    TimeoutMoonError,
)
from PythonMoonAPI.mcp.audit import AuditEvent, AuditSink, StructuredLogAuditSink
from PythonMoonAPI.mcp.compat import verify_sdk_compatibility
from PythonMoonAPI.mcp.errors import (
    ToolExecutionError,
    ToolInputError,
    ToolNotAllowedError,
    ToolOutputError,
)
from PythonMoonAPI.mcp.handles import HandleStore
from PythonMoonAPI.mcp.http import (
    HTTPTransportPolicy,
    OriginGuardMiddleware,
    build_auth_settings,
    build_transport_security,
)
from PythonMoonAPI.mcp.limits import FORBIDDEN_CREDENTIAL_KEYS, MCPLimits, enforce_input_limits
from PythonMoonAPI.mcp.redaction import redact_output, redact_text
from PythonMoonAPI.mcp.untrusted import format_untrusted_tool_output, sanitize_tool_description

__all__ = ["SecureMCPServer", "ToolContext", "ToolSpec"]

logger = logging.getLogger(__name__)

_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_MAX_AUDIT_ARGUMENT_BYTES = 4096


@dataclass(frozen=True)
class ToolContext:
    """Konteks per-pemanggilan yang diberikan ke handler tool.

    Attributes:
        call_id: ID unik pemanggilan (bukan state lintas panggilan).
        handles: Store handle eksplisit yang diinjeksikan; ``None`` bila tidak
            dikonfigurasi. Token/header HTTP tidak pernah dimasukkan ke sini.

    """

    call_id: str
    handles: HandleStore | None = None


@dataclass(frozen=True)
class ToolSpec[InputT: BaseModel]:
    """Definisi tool sempit yang dapat didaftarkan ke :class:`SecureMCPServer`.

    Attributes:
        name: Nama tool (huruf kecil, angka, ``_``, ``-``; maksimal 64 karakter).
        description: Deskripsi yang akan dibersihkan sebelum diekspos.
        input_model: Model Pydantic untuk validasi argumen.
        handler: Fungsi async ``(input_model, context) -> output``.
        annotations: Anotasi tool MCP opsional.

    """

    name: str
    description: str
    input_model: type[InputT]
    handler: Callable[[InputT, ToolContext], Awaitable[Any]]
    annotations: ToolAnnotations | None = None


def _build_input_signature(model: type[BaseModel]) -> inspect.Signature:
    parameters: list[inspect.Parameter] = []
    seen: set[str] = set()
    for field_name, field in model.model_fields.items():
        param_name = field.alias or field_name
        if param_name in seen:
            raise ConfigError(f"Field alias duplikat pada model {model.__name__}: {param_name!r}.")
        seen.add(param_name)
        if param_name.startswith("_"):
            raise ConfigError(f"Nama argumen tidak boleh diawali '_': {param_name!r}.")
        base_annotation: Any = field.annotation if field.annotation is not None else Any
        field_kwargs: dict[str, Any] = {}
        if field.description is not None:
            field_kwargs["description"] = field.description
        if field.title is not None:
            field_kwargs["title"] = field.title
        annotated: Any = Annotated[(base_annotation, *field.metadata, Field(**field_kwargs))]
        default: Any = (
            inspect.Parameter.empty
            if field.is_required()
            else field.get_default(call_default_factory=True)
        )
        parameters.append(
            inspect.Parameter(
                param_name,
                inspect.Parameter.KEYWORD_ONLY,
                default=default,
                annotation=annotated,
            )
        )
    return inspect.Signature(parameters, return_annotation=str)


def _validate_arguments(model: type[BaseModel], raw_arguments: Mapping[str, Any]) -> BaseModel:
    allowed = {field.alias or name for name, field in model.model_fields.items()}
    if not set(raw_arguments).issubset(allowed):
        raise ToolInputError("Argumen tool berisi field yang tidak dikenal.")
    try:
        return model.model_validate(dict(raw_arguments))
    except ValidationError as exc:
        details = []
        for error in exc.errors(include_url=False, include_input=False):
            location = ".".join(str(part) for part in error.get("loc", ())) or "arguments"
            details.append(f"{location}: {error.get('msg', 'invalid')}")
        summary = "; ".join(details)[:300]
        raise ToolInputError(f"Argumen tool tidak valid: {summary}") from exc


def _select_public_code(exc: MoonAPIError) -> str:
    return exc.code


class SecureMCPServer:
    """Server MCP v2 yang dibatasi allowlist dan kebijakan keamanan.

    Args:
        name: Nama server.
        version: Versi server.
        allowlist: Koleksi nama tool yang boleh didaftarkan.
        limits: Batas input/waktu/output/konkurensi.
        audit_sink: Tujuan audit log; default log terstruktur stdlib.
        handle_store: Store handle eksplisit untuk tool yang butuh state lintas
            panggilan. Server tidak menyimpan state di memori proses.
        http_policy: Kebijakan transport HTTP; wajib disertai ``token_verifier``.
        token_verifier: Verifier token bearer (audience, expiry, scope).

    Raises:
        ConfigError: Bila konfigurasi HTTP tidak lengkap atau tidak aman.
        MCPCompatibilityError: Bila SDK tidak kompatibel.

    Examples:
        >>> server = SecureMCPServer(allowlist=("echo",))
        >>> server.allowed_tool_names
        ('echo',)

    """

    def __init__(
        self,
        *,
        name: str,
        version: str,
        allowlist: Collection[str],
        limits: MCPLimits | None = None,
        audit_sink: AuditSink | None = None,
        handle_store: HandleStore | None = None,
        http_policy: HTTPTransportPolicy | None = None,
        token_verifier: TokenVerifier | None = None,
    ) -> None:
        """Inisialisasi server dan SDK ``MCPServer`` tanpa global state."""
        verify_sdk_compatibility()
        self._name = name
        self._version = version
        self._allowlist = frozenset(allowlist)
        self._limits = limits or MCPLimits()
        self._audit_sink: AuditSink = audit_sink or StructuredLogAuditSink()
        self._handle_store = handle_store
        self._definitions: dict[str, ToolSpec[Any]] = {}
        self._http_policy = http_policy
        self._external_token_verifier = token_verifier
        self._semaphore = anyio.Semaphore(self._limits.max_concurrent_calls)

        if http_policy is not None and token_verifier is None:
            raise ConfigError("http_policy memerlukan token_verifier (fail-closed).")
        if http_policy is not None:
            self._transport_security = build_transport_security(http_policy)
            auth_settings = build_auth_settings(http_policy)
            self._mcp_server: MCPServer[Any] = MCPServer(
                name=name,
                version=version,
                log_level=None,
                warn_on_duplicate_tools=False,
                middleware=[self._guard_request],
                auth=auth_settings,
                token_verifier=token_verifier,
            )
        else:
            self._transport_security = None
            self._mcp_server = MCPServer(
                name=name,
                version=version,
                log_level=None,
                warn_on_duplicate_tools=False,
                middleware=[self._guard_request],
            )

    @property
    def mcp_server(self) -> MCPServer[Any]:
        """Instance :class:`mcp.server.MCPServer` v2 yang mendasari wrapper."""
        return self._mcp_server

    @property
    def allowed_tool_names(self) -> tuple[str, ...]:
        """Daftar nama tool dalam allowlist (terurut)."""
        return tuple(sorted(self._allowlist))

    @property
    def registered_tool_names(self) -> tuple[str, ...]:
        """Daftar nama tool yang benar-benar terdaftar (terurut)."""
        return tuple(sorted(self._definitions))

    @property
    def limits(self) -> MCPLimits:
        """Batas sumber daya yang berlaku."""
        return self._limits

    @property
    def transport_security(self) -> Any:
        """Pengaturan keamanan transport HTTP, atau ``None`` bila HTTP tidak dikonfigurasi."""
        return self._transport_security

    def register_tool(self, spec: ToolSpec[InputT]) -> None:
        """Daftarkan tool yang masuk allowlist ke server SDK.

        Args:
            spec: Definisi tool.

        Raises:
            ToolNotAllowedError: Bila nama tool tidak ada di allowlist.
            ToolInputError: Bila nama tool tidak valid atau model input bukan
                ``BaseModel``.
            ConfigError: Bila tool dengan nama sama sudah terdaftar.

        Examples:
            >>> from pydantic import BaseModel
            >>> class Args(BaseModel):
            ...     text: str
            >>> async def handler(args: Args, ctx: ToolContext) -> dict[str, str]:
            ...     return {"echo": args.text}
            >>> server = SecureMCPServer(allowlist=("echo",))
            >>> server.register_tool(ToolSpec("echo", "Echo", Args, handler))
            >>> server.registered_tool_names
            ('echo',)

        """
        if not _TOOL_NAME_RE.match(spec.name):
            raise ToolInputError("Nama tool tidak valid.")
        if spec.name not in self._allowlist:
            raise ToolNotAllowedError(f"Tool {spec.name!r} tidak ada dalam allowlist.")
        if spec.name in self._definitions:
            raise ConfigError(f"Tool {spec.name!r} sudah terdaftar.")
        model_candidate: object = spec.input_model
        if not (isinstance(model_candidate, type) and issubclass(model_candidate, BaseModel)):
            raise ToolInputError("input_model harus subclass pydantic.BaseModel.")
        if not callable(spec.handler):
            raise ToolInputError("handler harus callable async.")

        description = sanitize_tool_description(
            spec.description, max_length=self._limits.max_description_length
        )
        wrapper = self._build_wrapper(spec)
        self._definitions[spec.name] = spec
        self._mcp_server.add_tool(
            wrapper,
            name=spec.name,
            description=description,
            annotations=spec.annotations,
            structured_output=False,
        )

    def _build_wrapper(self, spec: ToolSpec[Any]) -> Callable[..., Awaitable[str]]:
        async def wrapper(**kwargs: Any) -> str:
            try:
                _redacted, serialized = await self._run_tool(spec.name, kwargs)
            except TimeoutMoonError as exc:
                raise ToolError("Tool call timed out.") from exc
            except MoonAPIError as exc:
                raise ToolError(f"Tool call failed ({_select_public_code(exc)}).") from exc
            return format_untrusted_tool_output(tool=spec.name, content=serialized)

        wrapper.__name__ = f"mcp_tool_{spec.name}"
        wrapper.__signature__ = _build_input_signature(spec.input_model)
        return wrapper

    async def invoke(self, tool_name: str, arguments: Mapping[str, Any]) -> Any:
        """Panggil tool secara langsung (melewati transport) dengan validasi penuh.

        Args:
            tool_name: Nama tool.
            arguments: Argumen mentah.

        Returns:
            Output tool yang sudah diredaksi.

        Raises:
            ToolNotAllowedError: Bila tool tidak diizinkan/tidak terdaftar.
            ToolInputError: Bila argumen tidak valid atau melewati batas.
            TokenPassthroughError: Bila argumen membawa kredensial.
            ToolOutputError: Bila output melewati batas ukuran.
            TimeoutMoonError: Bila eksekusi melewati batas waktu.
            MoonAPIError: Error domain yang dibangkitkan handler.

        Examples:
            >>> # Lihat test_mcp untuk contoh lengkap dengan model Pydantic.

        """
        redacted, _serialized = await self._run_tool(tool_name, dict(arguments))
        return redacted

    async def _run_tool(self, tool_name: str, raw_arguments: Any) -> tuple[Any, str]:
        started = time.monotonic()
        call_id = uuid.uuid4().hex
        audit_args = self._audit_arguments(raw_arguments)

        if tool_name not in self._allowlist:
            self._record_audit(
                call_id, tool_name, "denied", started, audit_args, "tool_not_allowed"
            )
            raise ToolNotAllowedError(f"Tool {tool_name!r} tidak diizinkan.")
        spec = self._definitions.get(tool_name)
        if spec is None:
            self._record_audit(call_id, tool_name, "denied", started, audit_args, "unknown_tool")
            raise ToolNotAllowedError(f"Tool {tool_name!r} tidak tersedia.")

        if not isinstance(raw_arguments, Mapping):
            self._record_audit(
                call_id, tool_name, "denied", started, audit_args, "tool_input_invalid"
            )
            raise ToolInputError("Argumen tool harus berupa objek.")
        arguments: Mapping[str, Any] = raw_arguments

        try:
            enforce_input_limits(dict(arguments), self._limits)
            validated = _validate_arguments(spec.input_model, arguments)
        except MoonAPIError as exc:
            self._record_audit(call_id, tool_name, "denied", started, audit_args, exc.code)
            raise

        context = ToolContext(call_id=call_id, handles=self._handle_store)
        try:
            async with self._semaphore:
                with anyio.fail_after(self._limits.timeout_seconds):
                    result = await spec.handler(validated, context)
        except TimeoutError as exc:
            self._record_audit(call_id, tool_name, "timeout", started, audit_args, "timeout")
            raise TimeoutMoonError("Tool call timed out.") from exc
        except MoonAPIError as exc:
            self._record_audit(call_id, tool_name, "error", started, audit_args, exc.code)
            raise
        except Exception as exc:
            logger.error(
                "mcp tool execution failed: tool=%s call_id=%s error_type=%s message=%s",
                tool_name,
                call_id,
                type(exc).__name__,
                redact_text(str(exc))[:500],
            )
            self._record_audit(call_id, tool_name, "error", started, audit_args, "internal_error")
            raise ToolExecutionError("Tool call failed.") from exc

        try:
            redacted = redact_output(result)
            serialized = json.dumps(
                redacted,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            )
        except (RecursionError, TypeError, ValueError) as exc:
            self._record_audit(call_id, tool_name, "error", started, audit_args, "output_too_large")
            raise ToolOutputError("Output tool tidak dapat diserialisasi.") from exc

        if len(serialized.encode("utf-8")) > self._limits.max_output_bytes:
            self._record_audit(call_id, tool_name, "error", started, audit_args, "output_too_large")
            raise ToolOutputError("Output tool melebihi batas ukuran.")

        self._record_audit(call_id, tool_name, "ok", started, audit_args, None)
        return redacted, serialized

    async def _guard_request(
        self,
        ctx: ServerRequestContext[Any, Any],
        call_next: CallNext,
    ) -> HandlerResult:
        if ctx.method == "tools/call" and ctx.params is not None:
            params = ctx.params
            tool_name = params.get("name")
            raw_arguments = params.get("arguments", {})
            if isinstance(tool_name, str):
                started = time.monotonic()
                call_id = uuid.uuid4().hex
                audit_args = self._audit_arguments(raw_arguments)
                spec = self._definitions.get(tool_name)
                if spec is None:
                    self._record_audit(
                        call_id, tool_name, "denied", started, audit_args, "unknown_tool"
                    )
                else:
                    try:
                        if not isinstance(raw_arguments, Mapping):
                            raise ToolInputError("Argumen tool harus berupa objek.")
                        enforce_input_limits(dict(raw_arguments), self._limits)
                        self._assert_known_fields(spec.input_model, raw_arguments)
                    except MoonAPIError as exc:
                        self._record_audit(
                            call_id, tool_name, "denied", started, audit_args, exc.code
                        )
                        raise MCPError(INVALID_PARAMS, "Invalid tool arguments.") from exc
        return await call_next(ctx)

    def _assert_known_fields(self, model: type[BaseModel], arguments: Mapping[str, Any]) -> None:
        allowed = {field.alias or name for name, field in model.model_fields.items()}
        if not set(arguments).issubset(allowed):
            raise ToolInputError("Argumen tool berisi field yang tidak dikenal.")
        for key in arguments:
            if key.lower().replace("-", "_") in FORBIDDEN_CREDENTIAL_KEYS:
                raise ToolInputError("Argumen tool berisi field kredensial.")

    def _audit_arguments(self, raw_arguments: Any) -> dict[str, Any]:
        if not isinstance(raw_arguments, Mapping):
            return {"_type": type(raw_arguments).__name__}
        redacted = redact_output(dict(raw_arguments))
        if not isinstance(redacted, dict):
            return {}
        try:
            encoded = json.dumps(redacted, ensure_ascii=False, separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            return {"_truncated": True}
        if len(encoded.encode("utf-8")) > _MAX_AUDIT_ARGUMENT_BYTES:
            return {"_truncated": True, "keys": sorted(str(key) for key in redacted)[:32]}
        return redacted

    def _record_audit(
        self,
        call_id: str,
        tool: str,
        status: str,
        started: float,
        arguments: dict[str, Any],
        error_code: str | None,
    ) -> None:
        event = AuditEvent(
            timestamp=datetime.now(UTC).isoformat(),
            call_id=call_id,
            tool=tool,
            status=status,
            duration_ms=(time.monotonic() - started) * 1000.0,
            arguments=arguments,
            error_code=error_code,
        )
        try:
            self._audit_sink.record(event)
        except Exception as exc:
            logger.error(
                "mcp audit sink failed: tool=%s error_type=%s",
                tool,
                type(exc).__name__,
            )

    def create_http_app(self) -> ASGIApp:
        """Buat aplikasi ASGI HTTP stateless dengan auth dan validasi Origin.

        Returns:
            Aplikasi ASGI Streamable HTTP yang dibungkus
            :class:`OriginGuardMiddleware`.

        Raises:
            ConfigError: Bila ``http_policy`` atau ``token_verifier`` tidak
                dikonfigurasi.

        Examples:
            >>> # Konfigurasikan HTTPTransportPolicy + token verifier lebih dulu.

        """
        if self._http_policy is None or self._transport_security is None:
            raise ConfigError("Transport HTTP memerlukan http_policy dan token_verifier.")
        if self._external_token_verifier is None:
            raise ConfigError("Transport HTTP memerlukan token_verifier.")
        app: ASGIApp = self._mcp_server.streamable_http_app(
            streamable_http_path="/mcp",
            json_response=True,
            stateless_http=True,
            transport_security=self._transport_security,
            max_request_body_size=self._http_policy.max_request_body_bytes,
        )
        return OriginGuardMiddleware(
            app,
            allowed_origins=self._http_policy.allowed_origins,
            allowed_hosts=self._http_policy.allowed_hosts,
            require_origin=self._http_policy.require_origin,
        )
