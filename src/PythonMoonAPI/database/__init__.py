"""Modul database: engine aman event loop, transaksi, pagination, dan index."""

from __future__ import annotations

from PythonMoonAPI.database.base import (
    Base,
    FilteredSession,
    MoonAsyncSession,
    SoftDeleteMixin,
    TenantMixin,
    TimestampMixin,
    VersionMixin,
    utc_now,
)
from PythonMoonAPI.database.eager import eager_load
from PythonMoonAPI.database.engine import DatabaseEngineManager, PoolSettings, ping_engine
from PythonMoonAPI.database.errors import (
    DatabaseError,
    DeadlockError,
    OptimisticLockError,
    TenantIsolationError,
)
from PythonMoonAPI.database.filters import (
    enable_row_level_security,
    tenant_scope,
    tenant_setting_statement,
)
from PythonMoonAPI.database.indexes import (
    full_text_index,
    full_text_search,
    gin_jsonb_index,
)
from PythonMoonAPI.database.migrations import (
    create_index_concurrently,
    drop_index_concurrently,
)
from PythonMoonAPI.database.pagination import (
    KeysetPage,
    decode_cursor,
    encode_cursor,
    paginate_keyset,
)
from PythonMoonAPI.database.session import (
    after_commit,
    bulk_insert,
    commit_with_version_check,
    create_session_factory,
    is_deadlock_error,
    lock_rows,
    row_lock_statement,
    run_with_deadlock_retry,
    transaction,
    transaction_with_retry,
    update_versioned,
)

__all__ = [
    "Base",
    "DatabaseEngineManager",
    "DatabaseError",
    "DeadlockError",
    "FilteredSession",
    "KeysetPage",
    "MoonAsyncSession",
    "OptimisticLockError",
    "PoolSettings",
    "SoftDeleteMixin",
    "TenantIsolationError",
    "TenantMixin",
    "TimestampMixin",
    "VersionMixin",
    "after_commit",
    "bulk_insert",
    "commit_with_version_check",
    "create_index_concurrently",
    "create_session_factory",
    "decode_cursor",
    "drop_index_concurrently",
    "eager_load",
    "enable_row_level_security",
    "encode_cursor",
    "full_text_index",
    "full_text_search",
    "gin_jsonb_index",
    "is_deadlock_error",
    "lock_rows",
    "paginate_keyset",
    "ping_engine",
    "row_lock_statement",
    "run_with_deadlock_retry",
    "tenant_scope",
    "tenant_setting_statement",
    "transaction",
    "transaction_with_retry",
    "update_versioned",
    "utc_now",
]
