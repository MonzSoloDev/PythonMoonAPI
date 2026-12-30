"""Durable job queue berbasis database dan Redis (APP-03)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy import DateTime, Integer, String, Text, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from PythonMoonAPI.app.time_utils import utc_now
from PythonMoonAPI.core.errors import ValidationMoonError

__all__ = ["DatabaseQueue", "QueueJob", "QueueTables", "RedisQueue"]


class QueueTables(DeclarativeBase):
    """Base deklaratif untuk tabel queue durable."""


class _QueueRow(QueueTables):
    __tablename__ = "moon_queue_jobs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    queue_name: Mapped[str] = mapped_column(String(128), index=True)
    payload_json: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), index=True, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    consumer: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True))


@dataclass(frozen=True, slots=True)
class QueueJob:
    """Representasi satu job yang diambil dari queue."""

    id: str
    queue: str
    payload: dict[str, Any]
    attempts: int
    raw: str | None = None


def _serialize_payload(payload: Mapping[str, Any]) -> str:
    try:
        return json.dumps(dict(payload), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValidationMoonError(
            f"Payload queue tidak dapat diserialisasi ke JSON: {exc}"
        ) from exc


class DatabaseQueue:
    """Queue durable berbasis SQLAlchemy async dengan mekanisme ack/nack."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def enqueue(self, queue: str, payload: Mapping[str, Any]) -> str:
        """Masukkan job baru ke queue dan kembalikan ID job."""
        job_id = str(uuid.uuid4())
        encoded = _serialize_payload(payload)
        async with self._session_factory() as session:
            async with session.begin():
                session.add(
                    _QueueRow(
                        id=job_id,
                        queue_name=queue,
                        payload_json=encoded,
                        status="pending",
                        attempts=0,
                        consumer=None,
                        created_at=utc_now(),
                    )
                )
        return job_id

    async def dequeue(self, queue: str, *, consumer: str) -> QueueJob | None:
        """Ambil satu job pending berikutnya secara atomik."""
        async with self._session_factory() as session:
            async with session.begin():
                stmt = (
                    select(_QueueRow)
                    .where(_QueueRow.queue_name == queue, _QueueRow.status == "pending")
                    .order_by(_QueueRow.created_at.asc(), _QueueRow.id.asc())
                    .limit(1)
                )
                row = (await session.execute(stmt)).scalar_one_or_none()
                if row is None:
                    return None
                row.status = "processing"
                row.consumer = consumer
                row.attempts += 1
                return QueueJob(
                    id=row.id,
                    queue=row.queue_name,
                    payload=json.loads(row.payload_json),
                    attempts=row.attempts,
                )

    async def ack(self, job: QueueJob) -> None:
        """Tandai job selesai diproses."""
        async with self._session_factory() as session:
            async with session.begin():
                await session.execute(
                    update(_QueueRow).where(_QueueRow.id == job.id).values(status="done")
                )

    async def nack(self, job: QueueJob, *, requeue: bool = True) -> None:
        """Kembalikan job ke pending atau tandai gagal permanen."""
        new_status = "pending" if requeue else "failed"
        async with self._session_factory() as session:
            async with session.begin():
                await session.execute(
                    update(_QueueRow)
                    .where(_QueueRow.id == job.id)
                    .values(status=new_status, consumer=None)
                )


class RedisQueue:
    """Queue berbasis Redis list dengan processing list untuk ack/nack."""

    def __init__(self, client: Any, *, prefix: str = "moon:queue:") -> None:
        self._client = client
        self._prefix = prefix

    def _pending_key(self, queue: str) -> str:
        return f"{self._prefix}{queue}:pending"

    def _processing_key(self, queue: str) -> str:
        return f"{self._prefix}{queue}:processing"

    async def enqueue(self, queue: str, payload: Mapping[str, Any]) -> str:
        """Masukkan job baru ke Redis list."""
        job_id = str(uuid.uuid4())
        encoded = _serialize_payload({"id": job_id, "payload": dict(payload), "attempts": 0})
        await self._client.lpush(self._pending_key(queue), encoded)
        return job_id

    async def dequeue(self, queue: str, *, consumer: str) -> QueueJob | None:
        """Pindahkan satu job dari pending ke processing secara atomik."""
        _ = consumer
        raw = await self._client.lmove(
            self._pending_key(queue),
            self._processing_key(queue),
            "RIGHT",
            "LEFT",
        )
        if raw is None:
            return None
        data = json.loads(raw)
        return QueueJob(
            id=data["id"],
            queue=queue,
            payload=data["payload"],
            attempts=int(data.get("attempts", 0)),
            raw=raw,
        )

    async def ack(self, job: QueueJob) -> None:
        """Hapus job dari processing list."""
        if job.raw is not None:
            await self._client.lrem(self._processing_key(job.queue), 1, job.raw)

    async def nack(self, job: QueueJob, *, requeue: bool = True) -> None:
        """Hapus dari processing list dan masukkan kembali ke pending jika requeue=True."""
        if job.raw is not None:
            await self._client.lrem(self._processing_key(job.queue), 1, job.raw)
        if requeue:
            updated = _serialize_payload(
                {"id": job.id, "payload": job.payload, "attempts": job.attempts + 1}
            )
            await self._client.lpush(self._pending_key(job.queue), updated)
