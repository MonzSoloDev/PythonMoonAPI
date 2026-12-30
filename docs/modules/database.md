# Modul Database

SQLAlchemy 2.0 async + Alembic.

Mencakup DB-01..13: transaksi pendek, retry deadlock, pool per worker, engine tidak
lintas event loop, bulk insert per batch, keyset pagination, soft delete otomatis,
isolasi tenant/RLS, GIN index JSONB, full-text search terindeks, pencegahan N+1,
migration index non-blocking, dan optimistic locking (`version`).

::: PythonMoonAPI.database
