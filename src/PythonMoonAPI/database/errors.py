"""Exception khusus modul database."""

from __future__ import annotations

from PythonMoonAPI.core.errors import ExternalServiceError

__all__ = [
    "DatabaseError",
    "DeadlockError",
    "OptimisticLockError",
    "TenantIsolationError",
]


class DatabaseError(ExternalServiceError):
    """Operasi database gagal atau tidak tersedia."""

    code = "database_error"


class DeadlockError(DatabaseError):
    """Deadlock atau serialization failure tetap terjadi setelah retry."""

    code = "deadlock"


class OptimisticLockError(DatabaseError):
    """Update ditolak karena versi baris sudah berubah (lost update dicegah)."""

    code = "optimistic_lock"


class TenantIsolationError(DatabaseError):
    """Query atau write tenant dilakukan tanpa konteks tenant yang valid."""

    code = "tenant_isolation"
