"""Contoh migration Alembic: menambah index tanpa memblokir penulisan.

Revision ID: 0001_example
Revises:
Create Date: 2026-12-30
"""

from __future__ import annotations

from typing import Any

from PythonMoonAPI.database.migrations import (
    create_index_concurrently,
    drop_index_concurrently,
)

revision = "0001_example"
down_revision = None
branch_labels = None
depends_on = None


def upgrade(ops: Any) -> None:
    """Buat index GIN/JSONB secara konkuren."""
    create_index_concurrently(
        ops,
        "ix_documents_payload_gin",
        "documents",
        ["payload"],
    )


def downgrade(ops: Any) -> None:
    """Hapus index secara konkuren saat rollback."""
    drop_index_concurrently(ops, "ix_documents_payload_gin", table_name="documents")
