"""Nomor invoice unik dan bebas race condition lewat sequence atomik."""

from __future__ import annotations

import re
import sqlite3
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Protocol

from PythonMoonAPI.core.errors import ExternalServiceError, ValidationMoonError

__all__ = ["InvoiceNumberGenerator", "SequenceAllocator", "SqliteAtomicSequence"]

_PREFIX_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_PERIOD_RE = re.compile(r"^[A-Za-z0-9-]+$")


class SequenceAllocator(Protocol):
    """Kontrak backend sequence atomik (database sequence atau row lock)."""

    def allocate(self, scope: str) -> int:
        """Ambil nilai integer berikutnya untuk ``scope`` secara atomik."""


class InvoiceNumberGenerator:
    """Formatter nomor invoice di atas allocator sequence atomik.

    Args:
        prefix: Prefix nomor invoice (huruf, angka, ``_``, ``-``).
        width: Lebar minimum digit sequence.

    Raises:
        ValidationMoonError: Prefix atau width tidak valid.

    Examples:
        >>> generator = InvoiceNumberGenerator(prefix="INV", width=4)
        >>> generator.prefix
        'INV'

    """

    def __init__(self, *, prefix: str = "INV", width: int = 6) -> None:
        if not isinstance(prefix, str) or not _PREFIX_RE.fullmatch(prefix):
            raise ValidationMoonError("prefix invoice tidak valid")
        if isinstance(width, bool) or not isinstance(width, int) or width < 1:
            raise ValidationMoonError("width harus bilangan bulat >= 1")
        self.prefix = prefix
        self.width = width

    def next_number(
        self,
        allocator: SequenceAllocator,
        *,
        period: str | None = None,
        on: date | None = None,
    ) -> str:
        """Ambil nomor invoice berikutnya untuk periode tertentu.

        Args:
            allocator: Backend sequence atomik.
            period: Periode string aman (misalnya ``"202601"``).
            on: Tanggal untuk membentuk periode ``YYYYMM`` bila ``period`` kosong.

        Returns:
            Nomor invoice berformat ``PREFIX-PERIOD-NNNNNN``.

        Raises:
            ValidationMoonError: Periode atau nilai sequence tidak valid.

        Examples:
            >>> generator = InvoiceNumberGenerator(prefix="INV", width=3)
            >>> generator.next_number(allocator, period="202601")
            'INV-202601-001'

        """
        if period is None:
            target_date = datetime.now(UTC).date() if on is None else on
            period = target_date.strftime("%Y%m")
        if not isinstance(period, str) or not _PERIOD_RE.fullmatch(period):
            raise ValidationMoonError("period invoice tidak valid")
        scope = f"{self.prefix}:{period}"
        value = allocator.allocate(scope)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValidationMoonError("allocator harus mengembalikan integer >= 1")
        return f"{self.prefix}-{period}-{value:0{self.width}d}"


class SqliteAtomicSequence:
    """Sequence atomik berbasis SQLite dengan transaksi ``BEGIN IMMEDIATE``.

    Setiap pemanggilan membuka koneksi sendiri dan mengunci tulis lebih awal
    sehingga aman dipakai lintas thread/proses pada file database yang sama.

    Args:
        database: Path file SQLite.
        timeout: Batas tunggu lock SQLite dalam detik (> 0).

    Raises:
        ValidationMoonError: Timeout tidak valid.

    Examples:
        >>> isinstance(SqliteAtomicSequence("invoices.sqlite3"), SqliteAtomicSequence)
        True

    """

    def __init__(self, database: str | Path, *, timeout: float = 30.0) -> None:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValidationMoonError("timeout harus > 0")
        if not isinstance(database, (str, Path)):
            raise ValidationMoonError("database harus path atau string")
        self._database = str(database)
        self._timeout = float(timeout)

    def allocate(self, scope: str) -> int:
        """Naikkan dan kembalikan nilai sequence untuk ``scope`` secara atomik.

        Args:
            scope: Kunci sequence.

        Returns:
            Nilai integer >= 1 yang unik untuk ``scope``.

        Raises:
            ValidationMoonError: ``scope`` kosong atau bukan string.
            ExternalServiceError: Operasi SQLite gagal atau timeout.

        Examples:
            >>> isinstance(SqliteAtomicSequence("invoices.sqlite3"), SqliteAtomicSequence)
            True

        """
        if not isinstance(scope, str) or not scope:
            raise ValidationMoonError("scope harus string tidak kosong")
        connection: sqlite3.Connection | None = None
        try:
            connection = sqlite3.connect(self._database, timeout=self._timeout)
            connection.execute(f"PRAGMA busy_timeout = {int(self._timeout * 1000)}")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS invoice_sequences ("
                "scope TEXT PRIMARY KEY, "
                "value INTEGER NOT NULL)"
            )
            row = connection.execute(
                "INSERT INTO invoice_sequences (scope, value) VALUES (?, 1) "
                "ON CONFLICT(scope) DO UPDATE SET value = value + 1 "
                "RETURNING value",
                (scope,),
            ).fetchone()
            connection.commit()
            if row is None:
                raise ExternalServiceError("sequence tidak mengembalikan nilai")
            return int(row[0])
        except ExternalServiceError:
            raise
        except (sqlite3.Error, OSError) as exc:
            if connection is not None:
                try:
                    connection.rollback()
                except sqlite3.Error:
                    pass
            raise ExternalServiceError("Gagal mengalokasikan sequence invoice") from exc
        finally:
            if connection is not None:
                connection.close()
