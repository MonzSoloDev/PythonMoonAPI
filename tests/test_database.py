from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from sqlalchemy import ForeignKey, String, event, func, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Dialect
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.schema import CreateIndex
from sqlalchemy.sql import Select

from PythonMoonAPI.core.errors import ConfigError, ValidationMoonError
from PythonMoonAPI.database import (
    Base,
    DatabaseEngineManager,
    DeadlockError,
    OptimisticLockError,
    PoolSettings,
    SoftDeleteMixin,
    TenantIsolationError,
    TenantMixin,
    TimestampMixin,
    VersionMixin,
    after_commit,
    bulk_insert,
    commit_with_version_check,
    create_index_concurrently,
    create_session_factory,
    drop_index_concurrently,
    eager_load,
    enable_row_level_security,
    full_text_index,
    full_text_search,
    gin_jsonb_index,
    lock_rows,
    paginate_keyset,
    row_lock_statement,
    run_with_deadlock_retry,
    tenant_scope,
    transaction,
    update_versioned,
)
from PythonMoonAPI.database.base import utc_now
from PythonMoonAPI.database.migrations import MIGRATIONS_DIR


class Widget(SoftDeleteMixin, TimestampMixin, Base):
    __tablename__ = "widgets"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    category: Mapped[str] = mapped_column(String(50), default="general")


class TenantItem(TenantMixin, Base):
    __tablename__ = "tenant_items"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))


class VersionedDoc(VersionMixin, Base):
    __tablename__ = "versioned_docs"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))


class Parent(Base):
    __tablename__ = "parents"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    children: Mapped[list[Child]] = relationship(back_populates="parent")


class Child(Base):
    __tablename__ = "children"

    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("parents.id"))
    name: Mapped[str] = mapped_column(String(100))
    parent: Mapped[Parent] = relationship(back_populates="children")


class JsonDoc(Base):
    __tablename__ = "json_docs"

    id: Mapped[int] = mapped_column(primary_key=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)


class SearchDoc(Base):
    __tablename__ = "search_docs"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(String(2000))


SQLITE_TABLES = [
    Widget.__table__,
    TenantItem.__table__,
    VersionedDoc.__table__,
    Parent.__table__,
    Child.__table__,
]


@pytest.fixture
async def engine(tmp_path: Any) -> AsyncIterator[AsyncEngine]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'database.db'}"
    eng = create_async_engine(url)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all, tables=SQLITE_TABLES)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.fixture
def factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_session_factory(engine)


class _FakeDeadlockOrig(Exception):
    pgcode = "40P01"


def _deadlock_error() -> OperationalError:
    return OperationalError("select 1", {}, _FakeDeadlockOrig("deadlock detected"))


# --------------------------------------------------------------------------- DB-01


async def test_db01_short_transaction_commits_and_runs_after_commit_outside(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    events: list[str] = []

    async def side_effect() -> None:
        async with factory() as check_session:
            count = await check_session.scalar(
                select(func.count()).select_from(Widget).where(Widget.name == "committed")
            )
        events.append(f"callback:{count}")

    async with transaction(factory) as session:
        widget = Widget(name="committed")
        session.add(widget)
        await session.flush()
        after_commit(session, side_effect)
        events.append("inside")
    events.append("after")
    assert events == ["inside", "callback:1", "after"]


async def test_db01_rollback_skips_after_commit(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    called = False

    def side_effect() -> None:
        nonlocal called
        called = True

    with pytest.raises(RuntimeError, match="boom"):
        async with transaction(factory) as session:
            session.add(Widget(name="rolled-back"))
            after_commit(session, side_effect)
            raise RuntimeError("boom")
    assert called is False
    async with factory() as session:
        assert await session.scalar(select(func.count()).select_from(Widget)) == 0


# --------------------------------------------------------------------------- DB-02


async def test_db02_deadlock_retry_recovers_and_backs_off() -> None:
    attempts = 0
    delays: list[float] = []

    async def flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise _deadlock_error()
        return "ok"

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    result = await run_with_deadlock_retry(flaky, retries=3, base_delay=0.01, sleep=fake_sleep)
    assert result == "ok"
    assert attempts == 3
    assert len(delays) == 2
    assert delays[0] <= delays[1]


async def test_db02_deadlock_retry_gives_up_after_limit() -> None:
    async def always_deadlock() -> None:
        raise _deadlock_error()

    async def no_sleep(_: float) -> None:
        return None

    with pytest.raises(DeadlockError) as excinfo:
        await run_with_deadlock_retry(always_deadlock, retries=2, base_delay=0.0, sleep=no_sleep)
    assert isinstance(excinfo.value.__cause__, OperationalError)


async def test_db02_deadlock_retry_does_not_retry_other_errors() -> None:
    attempts = 0

    async def broken() -> None:
        nonlocal attempts
        attempts += 1
        raise OperationalError("select 1", {}, RuntimeError("syntax error"))

    async def no_sleep(_: float) -> None:
        return None

    with pytest.raises(OperationalError):
        await run_with_deadlock_retry(broken, retries=3, base_delay=0.0, sleep=no_sleep)
    assert attempts == 1


async def test_db02_row_locks_are_ordered_and_for_update(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    dialect: Dialect = postgresql.dialect()
    compiled = str(row_lock_statement(Widget, [3, 1, 2]).compile(dialect=dialect))
    assert "ORDER BY widgets.id" in compiled
    assert "FOR UPDATE" in compiled

    async with factory() as session:
        session.add_all([Widget(id=i, name=f"w{i}") for i in (1, 2, 3)])
        await session.commit()
        rows = await lock_rows(session, Widget, [3, 1, 2])
        assert [row.id for row in rows] == [1, 2, 3]


# --------------------------------------------------------------------------- DB-03


def test_db03_pool_settings_sized_per_worker_and_budgeted() -> None:
    settings = PoolSettings(workers=4, pool_size_per_worker=10, max_overflow_per_worker=5)
    assert settings.per_worker() == (10, 5)
    assert settings.total_max_connections == 60

    capped = PoolSettings(
        workers=4,
        pool_size_per_worker=10,
        max_overflow_per_worker=5,
        max_total_connections=30,
    )
    assert capped.per_worker() == (7, 0)
    assert capped.total_max_connections <= 30

    with pytest.raises(ValidationMoonError):
        PoolSettings(workers=0)


def test_db03_engine_kwargs_only_apply_pooling_to_pooled_backends() -> None:
    settings = PoolSettings(
        workers=2,
        pool_size_per_worker=3,
        max_overflow_per_worker=2,
        pool_timeout=12.0,
        pool_recycle=900,
    )
    pg_kwargs = settings.engine_kwargs("postgresql+asyncpg://user:pass@localhost/db")
    assert pg_kwargs == {
        "pool_size": 3,
        "max_overflow": 2,
        "pool_timeout": 12.0,
        "pool_recycle": 900,
    }
    sqlite_kwargs = settings.engine_kwargs("sqlite+aiosqlite:///file.db")
    assert sqlite_kwargs == {}


async def test_db03_engine_created_with_sqlite_url(tmp_path: Any) -> None:
    eng = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'x.db'}")
    assert eng.dialect.name == "sqlite"
    await eng.dispose()


# --------------------------------------------------------------------------- DB-04


def test_db04_engine_is_not_shared_across_event_loops(tmp_path: Any) -> None:
    manager = DatabaseEngineManager(
        f"sqlite+aiosqlite:///{tmp_path / 'loops.db'}",
        pool=PoolSettings(workers=1, pool_size_per_worker=2),
    )
    kept: list[AsyncEngine] = []

    async def use() -> int:
        first = manager.engine_for_loop()
        second = manager.engine_for_loop()
        assert first is second
        kept.append(first)
        async with first.connect() as conn:
            assert (await conn.execute(text("select 1"))).scalar_one() == 1
        await manager.dispose()
        return id(first)

    first_id = asyncio.run(use())
    second_id = asyncio.run(use())
    assert first_id != second_id
    assert len({id(engine) for engine in kept}) == 2


# --------------------------------------------------------------------------- DB-05


async def test_db05_bulk_insert_in_batches(factory: async_sessionmaker[AsyncSession]) -> None:
    statements: list[str] = []

    def capture(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        if statement.lstrip().upper().startswith("INSERT"):
            statements.append(statement)

    engine = factory.kw.get("bind")
    assert isinstance(engine, AsyncEngine)
    event.listen(engine.sync_engine, "before_cursor_execute", capture)
    try:
        rows = [{"name": f"bulk-{i}"} for i in range(205)]
        async with transaction(factory) as session:
            inserted = await bulk_insert(session, Widget, rows, batch_size=100)
        assert inserted == 205
        assert len(statements) == 3
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", capture)

    async with factory() as session:
        assert await session.scalar(select(func.count()).select_from(Widget)) == 205
    with pytest.raises(ValidationMoonError):
        async with factory() as session:
            await bulk_insert(session, Widget, [], batch_size=10)
    with pytest.raises(ValidationMoonError):
        async with factory() as session:
            await bulk_insert(session, Widget, [{"name": "x"}], batch_size=0)


# --------------------------------------------------------------------------- DB-06


async def test_db06_keyset_pagination_walks_all_rows_without_duplicates(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async with transaction(factory) as session:
        session.add_all([Widget(name=f"w{i}", category=f"c{i % 2}") for i in range(10)])

    seen: list[int] = []
    cursor: str | None = None
    pages = 0
    async with factory() as session:
        while True:
            page = await paginate_keyset(
                session, Widget, order_by=[Widget.id], limit=3, cursor=cursor
            )
            pages += 1
            seen.extend(item.id for item in page.items)
            if page.next_cursor is None:
                assert page.has_more is False
                break
            assert page.has_more is True
            cursor = page.next_cursor
    assert seen == list(range(1, 11))
    assert pages == 4


async def test_db06_keyset_pagination_composite_descending_and_validation(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async with transaction(factory) as session:
        session.add_all(
            [
                Widget(name="a1", category="a"),
                Widget(name="a2", category="a"),
                Widget(name="b1", category="b"),
                Widget(name="b2", category="b"),
            ]
        )
    async with factory() as session:
        page = await paginate_keyset(
            session,
            Widget,
            order_by=[Widget.category, Widget.id],
            descending=[True, True],
            limit=2,
        )
        assert [w.name for w in page.items] == ["b2", "b1"]
        assert page.next_cursor is not None
        page2 = await paginate_keyset(
            session,
            Widget,
            order_by=[Widget.category, Widget.id],
            descending=[True, True],
            limit=2,
            cursor=page.next_cursor,
        )
        assert [w.name for w in page2.items] == ["a2", "a1"]
        assert page2.next_cursor is None

        with pytest.raises(ValidationMoonError):
            await paginate_keyset(session, Widget, order_by=[Widget.id], cursor="not-a-cursor")
        with pytest.raises(ValidationMoonError):
            await paginate_keyset(session, Widget, order_by=[Widget.id], limit=0)


# --------------------------------------------------------------------------- DB-07


async def test_db07_soft_delete_filter_is_automatic_and_bypassable(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async with transaction(factory) as session:
        first = Widget(name="first")
        second = Widget(name="second")
        session.add_all([first, second])
    async with transaction(factory) as session:
        widget = await session.scalar(select(Widget).where(Widget.name == "first"))
        assert widget is not None
        widget.soft_delete()

    async with factory() as session:
        active = (await session.scalars(select(Widget))).all()
        assert [w.name for w in active] == ["second"]
        all_rows = (
            await session.scalars(select(Widget).execution_options(include_deleted=True))
        ).all()
        assert sorted(w.name for w in all_rows) == ["first", "second"]
        deleted = await session.scalar(
            select(Widget).where(Widget.name == "first").execution_options(include_deleted=True)
        )
        assert deleted is not None
        deleted.restore()
        await session.commit()
    async with factory() as session:
        active = (await session.scalars(select(Widget))).all()
        assert sorted(w.name for w in active) == ["first", "second"]


# --------------------------------------------------------------------------- DB-08


async def test_db08_tenant_scope_filters_reads_and_assigns_writes(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async with factory() as session:
        with tenant_scope(session, "tenant-a"):
            session.add_all([TenantItem(name="a1"), TenantItem(name="a2")])
            await session.flush()
        with tenant_scope(session, "tenant-b"):
            session.add(TenantItem(name="b1"))
            await session.flush()
        await session.commit()

    async with factory() as session:
        with tenant_scope(session, "tenant-a"):
            rows = (await session.scalars(select(TenantItem))).all()
            assert sorted(row.name for row in rows) == ["a1", "a2"]
            assert all(row.tenant_id == "tenant-a" for row in rows)
        with tenant_scope(session, "tenant-b"):
            rows_b = (await session.scalars(select(TenantItem))).all()
            assert [row.name for row in rows_b] == ["b1"]

        with pytest.raises(TenantIsolationError):
            await session.scalars(select(TenantItem))

    async with factory() as session:
        with tenant_scope(session, "tenant-a"):
            with pytest.raises(TenantIsolationError):
                session.add(TenantItem(name="bad", tenant_id="tenant-b"))
                await session.flush()
        await session.rollback()

    with pytest.raises(ValidationMoonError):
        with tenant_scope(session, "") as _:
            pass


def test_db08_row_level_security_ddl() -> None:
    statements = enable_row_level_security("tenant_items", tenant_column="tenant_id")
    joined = "\n".join(statements)
    assert "ENABLE ROW LEVEL SECURITY" in joined
    assert "FORCE ROW LEVEL SECURITY" in joined
    assert "CREATE POLICY" in joined
    assert "current_setting('app.tenant_id'" in joined
    with pytest.raises(ValidationMoonError):
        enable_row_level_security("tenant_items; drop table x")


# --------------------------------------------------------------------------- DB-09


def test_db09_gin_jsonb_index_compiles_for_postgresql() -> None:
    index = gin_jsonb_index("ix_json_docs_payload_gin", JsonDoc.__table__.c.payload)
    ddl = str(CreateIndex(index).compile(dialect=postgresql.dialect()))
    assert "USING gin" in ddl
    assert "jsonb_path_ops" in ddl
    assert "payload" in ddl


# --------------------------------------------------------------------------- DB-10


def test_db10_full_text_index_and_query_use_tsvector_not_like() -> None:
    search_index = full_text_index(
        "ix_search_docs_fts", SearchDoc.__table__, ("title", "body"), config="english"
    )
    ddl = str(CreateIndex(search_index).compile(dialect=postgresql.dialect()))
    assert "USING gin" in ddl
    assert "to_tsvector" in ddl
    assert "english" in ddl

    predicate = full_text_search(SearchDoc.title, SearchDoc.body, "moon", config="english")
    statement: Select[Any] = select(SearchDoc).where(predicate)
    compiled = str(statement.compile(dialect=postgresql.dialect()))
    assert "@@" in compiled
    assert "plainto_tsquery" in compiled
    assert "LIKE" not in compiled.upper()

    with pytest.raises(ValidationMoonError):
        full_text_index("ix_bad", SearchDoc.__table__, ("title",), config="english'); --")


# --------------------------------------------------------------------------- DB-11


async def test_db11_eager_load_prevents_n_plus_one(
    factory: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
) -> None:
    async with transaction(factory) as session:
        for i in range(4):
            parent = Parent(name=f"p{i}")
            parent.children = [Child(name=f"c{i}-{j}") for j in range(2)]
            session.add(parent)

    async with factory() as session:
        parents = (await session.scalars(select(Parent).order_by(Parent.id))).all()
        assert len(parents) == 4

    queries: list[str] = []

    def count_queries(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            queries.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", count_queries)
    try:
        async with factory() as session:
            stmt = eager_load(select(Parent).order_by(Parent.id), Parent.children)
            parents = (await session.scalars(stmt)).all()
            assert sum(len(p.children) for p in parents) == 8
            assert len(queries) == 2
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", count_queries)


# --------------------------------------------------------------------------- DB-12


class _RecordingContext:
    def __init__(self) -> None:
        self.entered = 0

    def __enter__(self) -> None:
        self.entered += 1

    def __exit__(self, *_args: object) -> None:
        return None


class _RecordingOps:
    def __init__(self, dialect_name: str = "postgresql") -> None:
        self.calls: list[tuple[str, str, tuple[Any, ...], dict[str, Any]]] = []
        self.autocommit = _RecordingContext()
        self.dialect = type("_Dialect", (), {"name": dialect_name})()
        self.context = type(
            "_Ctx",
            (),
            {"dialect": self.dialect, "autocommit_block": lambda _self: self.autocommit},
        )()

    def get_context(self) -> Any:
        return self.context

    def create_index(self, name: str, table: str, columns: Any, **kwargs: Any) -> None:
        self.calls.append(("create", name, (table, tuple(columns)), kwargs))

    def drop_index(self, name: str, table: str | None = None, **kwargs: Any) -> None:
        self.calls.append(("drop", name, (table,), kwargs))


def test_db12_concurrent_index_uses_autocommit_block_and_postgresql_flag() -> None:
    ops = _RecordingOps()
    create_index_concurrently(ops, "ix_widgets_name", "widgets", ["name"], unique=True)
    assert ops.autocommit.entered == 1
    assert ops.calls == [
        (
            "create",
            "ix_widgets_name",
            ("widgets", ("name",)),
            {"unique": True, "postgresql_concurrently": True},
        )
    ]
    drop_index_concurrently(ops, "ix_widgets_name", table_name="widgets")
    assert ops.autocommit.entered == 2
    assert ops.calls[-1][0] == "drop"
    assert ops.calls[-1][3] == {"postgresql_concurrently": True}

    sqlite_ops = _RecordingOps("sqlite")
    with pytest.raises(ConfigError):
        create_index_concurrently(sqlite_ops, "ix_x", "widgets", ["name"])


def test_db12_migration_example_and_config_exist() -> None:
    assert MIGRATIONS_DIR.is_dir()
    version_files = list((MIGRATIONS_DIR / "versions").glob("*.py"))
    assert version_files
    source = "\n".join(path.read_text(encoding="utf-8") for path in version_files)
    assert "autocommit_block" in source or "create_index_concurrently" in source
    assert (MIGRATIONS_DIR / "alembic.ini.example").is_file()
    assert (MIGRATIONS_DIR / "env.py.example").is_file()
    init_text = (MIGRATIONS_DIR / "__init__.py").read_text(encoding="utf-8")
    assert "create_index_concurrently" in init_text


# --------------------------------------------------------------------------- DB-13


async def test_db13_versioned_update_rejects_stale_writer(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async with transaction(factory) as session:
        doc = VersionedDoc(name="v1")
        session.add(doc)
        await session.flush()
        doc_id = doc.id

    async with factory() as session:
        updated = await update_versioned(
            session, VersionedDoc, doc_id, expected_version=1, values={"name": "v2"}
        )
        await session.commit()
        assert updated.version == 2
        assert updated.name == "v2"

    async with factory() as session:
        with pytest.raises(OptimisticLockError):
            await update_versioned(
                session, VersionedDoc, doc_id, expected_version=1, values={"name": "stale"}
            )


async def test_db13_orm_version_column_detects_lost_update(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async with transaction(factory) as session:
        doc = VersionedDoc(name="original")
        session.add(doc)
        await session.flush()
        doc_id = doc.id

    async with factory() as first, factory() as second:
        one = await first.get(VersionedDoc, doc_id)
        two = await second.get(VersionedDoc, doc_id)
        assert one is not None and two is not None
        assert one.version == 1 and two.version == 1

        one.name = "first-write"
        await commit_with_version_check(first)

        two.name = "second-write"
        with pytest.raises(OptimisticLockError) as excinfo:
            await commit_with_version_check(second)
        assert excinfo.value.__cause__ is not None

    async with factory() as session:
        final = await session.get(VersionedDoc, doc_id)
        assert final is not None
        assert final.name == "first-write"
        assert final.version == 2


def test_database_utc_now_is_aware() -> None:
    now = utc_now()
    assert now.tzinfo is not None
    assert now.utcoffset() is not None
    assert now.utcoffset().total_seconds() == 0
