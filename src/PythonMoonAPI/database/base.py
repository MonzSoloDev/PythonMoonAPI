"""Model dasar, mixin, dan filter ORM otomatis (soft delete dan tenant)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, Integer, MetaData, String, event, inspect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    ORMExecuteState,
    Session,
    declared_attr,
    mapped_column,
    with_loader_criteria,
)

from PythonMoonAPI.database.errors import TenantIsolationError

__all__ = [
    "TENANT_INFO_KEY",
    "Base",
    "FilteredSession",
    "MoonAsyncSession",
    "SoftDeleteMixin",
    "TenantMixin",
    "TimestampMixin",
    "VersionMixin",
    "utc_now",
]

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

TENANT_INFO_KEY = "moonapi_tenant_id"


def utc_now() -> datetime:
    """Kembalikan waktu UTC yang timezone-aware.

    Returns:
        :class:`datetime` dengan ``tzinfo=UTC``.

    Examples:
        >>> utc_now().tzinfo is not None
        True

    """
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Base declarative SQLAlchemy dengan konvensi penamaan constraint."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class TimestampMixin:
    """Kolom ``created_at`` dan ``updated_at`` yang timezone-aware."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class SoftDeleteMixin:
    """Soft delete berbasis ``deleted_at`` yang difilter otomatis saat SELECT."""

    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )

    def soft_delete(self, *, when: datetime | None = None) -> None:
        """Tandai baris sebagai terhapus tanpa ``DELETE`` fisik.

        Args:
            when: Waktu penghapusan; default waktu UTC sekarang.

        Examples:
            >>> from datetime import datetime, UTC
            >>> # objek ORM yang mewarisi SoftDeleteMixin
            >>> callable(SoftDeleteMixin.soft_delete)
            True

        """
        self.deleted_at = when or utc_now()

    def restore(self) -> None:
        """Batalkan soft delete sehingga baris terlihat lagi."""
        self.deleted_at = None


class TenantMixin:
    """Kolom ``tenant_id`` untuk isolasi data multi-tenant."""

    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class VersionMixin:
    """Kolom ``version`` untuk optimistic locking bawaan SQLAlchemy."""

    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    @declared_attr.directive
    def __mapper_args__(cls) -> dict[str, Any]:
        """Hubungkan ``version_id_col`` ke kolom versi milik model."""
        return {"version_id_col": cls.version}


class FilteredSession(Session):
    """Session sinkron internal yang memasang filter soft delete dan tenant."""


class MoonAsyncSession(AsyncSession):
    """AsyncSession yang memakai :class:`FilteredSession` agar filter aktif."""

    sync_session_class = FilteredSession


def _statement_targets_tenant(statement: object) -> bool:
    descriptions = getattr(statement, "column_descriptions", None)
    if not isinstance(descriptions, (list, tuple)):
        return False
    for description in descriptions:
        if not isinstance(description, dict):
            continue
        entity = description.get("entity")
        if isinstance(entity, type) and issubclass(entity, TenantMixin):
            return True
    return False


@event.listens_for(FilteredSession, "do_orm_execute")
def _apply_scoped_filters(state: ORMExecuteState) -> None:
    if not state.is_select:
        return
    statement = state.statement
    tenant_id = state.session.info.get(TENANT_INFO_KEY)
    if isinstance(tenant_id, str) and tenant_id:
        statement = statement.options(
            with_loader_criteria(
                TenantMixin,
                lambda cls: cls.tenant_id == tenant_id,
                include_aliases=True,
            )
        )
    elif _statement_targets_tenant(statement):
        raise TenantIsolationError(
            "Query pada model tenant membutuhkan tenant_scope(session, tenant_id)."
        )
    if not state.execution_options.get("include_deleted", False):
        statement = statement.options(
            with_loader_criteria(
                SoftDeleteMixin,
                lambda cls: cls.deleted_at.is_(None),
                include_aliases=True,
            )
        )
    state.statement = statement


@event.listens_for(FilteredSession, "before_flush")
def _enforce_tenant_writes(
    session: Session,
    _flush_context: object,
    _instances: object,
) -> None:
    tenant_id = session.info.get(TENANT_INFO_KEY)
    for instance in list(session.new):
        if not isinstance(instance, TenantMixin):
            continue
        if not isinstance(tenant_id, str) or not tenant_id:
            raise TenantIsolationError(
                "Insert model tenant membutuhkan tenant_scope(session, tenant_id)."
            )
        current = getattr(instance, "tenant_id", None)
        if current is None:
            instance.tenant_id = tenant_id
        elif current != tenant_id:
            raise TenantIsolationError("tenant_id baris baru tidak cocok dengan konteks tenant.")
    for instance in list(session.dirty):
        if not isinstance(instance, TenantMixin):
            continue
        history = inspect(instance).attrs.tenant_id.history
        if history.has_changes():
            raise TenantIsolationError("tenant_id tidak boleh diubah setelah dibuat.")
