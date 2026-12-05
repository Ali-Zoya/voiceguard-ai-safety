from collections.abc import AsyncGenerator, Generator

from sqlalchemy import create_engine, event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from voiceguard.core.config import get_settings


def _configure_sqlite_pragmas(sync_engine_or_pool) -> None:
    @event.listens_for(sync_engine_or_pool, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.close()


def _build_async_engine() -> AsyncEngine:
    settings = get_settings()
    url = settings.DATABASE_URL
    kwargs: dict = {"echo": False, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        engine = create_async_engine(url, **kwargs)
        _configure_sqlite_pragmas(engine.sync_engine)
        return engine
    kwargs["pool_size"] = 20
    kwargs["max_overflow"] = 30
    kwargs["pool_pre_ping"] = True
    return create_async_engine(url, **kwargs)


def _build_sync_engine():
    settings = get_settings()
    url = settings.DATABASE_SYNC_URL
    kwargs: dict = {"echo": False, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        engine = create_engine(url, **kwargs)
        _configure_sqlite_pragmas(engine)
        return engine
    kwargs["pool_size"] = 10
    kwargs["max_overflow"] = 20
    kwargs["pool_pre_ping"] = True
    return create_engine(url, **kwargs)


async_engine = _build_async_engine()
sync_engine = _build_sync_engine()

AsyncSessionLocal = async_sessionmaker(
    bind=async_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)

SyncSessionLocal = sessionmaker(
    bind=sync_engine,
    class_=Session,
    expire_on_commit=False,
    autoflush=False,
)


async def get_async_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


def get_sync_db() -> Generator[Session, None, None]:
    with SyncSessionLocal() as session:
        yield session
