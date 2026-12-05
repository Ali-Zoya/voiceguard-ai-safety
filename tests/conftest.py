import os
import tempfile
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import sessionmaker

# Configure test environment before importing app modules
_TEST_DIR = tempfile.mkdtemp(prefix="voiceguard_test_")
_TEST_DB_PATH = Path(_TEST_DIR) / "test_voiceguard.db"

os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{_TEST_DB_PATH.as_posix()}"
os.environ["DATABASE_SYNC_URL"] = f"sqlite:///{_TEST_DB_PATH.as_posix()}"
os.environ["CELERY_TASK_ALWAYS_EAGER"] = "true"
os.environ["LLM_PROVIDER"] = "mock"
os.environ["SEED_DEMO_DATA"] = "true"
os.environ["JWT_SECRET_KEY"] = "test-jwt-secret-key-at-least-32-characters-long"

from voiceguard.core.config import get_settings  # noqa: E402
from voiceguard.db import Base  # noqa: E402
from voiceguard.db import session as db_session  # noqa: E402
from voiceguard.db.seed import seed_database  # noqa: E402
from voiceguard.db.session import get_async_db  # noqa: E402
from voiceguard.main import app  # noqa: E402


@pytest_asyncio.fixture(scope="function")
async def test_db_engines(tmp_path: Path):
    db_file = tmp_path / "vg_func.db"
    async_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    sync_url = f"sqlite:///{db_file.as_posix()}"

    a_engine = create_async_engine(async_url, connect_args={"check_same_thread": False, "timeout": 30})
    s_engine = create_engine(sync_url, connect_args={"check_same_thread": False, "timeout": 30})
    db_session._configure_sqlite_pragmas(a_engine.sync_engine)
    db_session._configure_sqlite_pragmas(s_engine)

    Base.metadata.create_all(bind=s_engine)
    with s_engine.begin() as conn:
        conn.exec_driver_sql("PRAGMA journal_mode=WAL")

    AsyncSessionTest = async_sessionmaker(bind=a_engine, class_=AsyncSession, expire_on_commit=False)
    SyncSessionTest = sessionmaker(bind=s_engine, expire_on_commit=False)

    # Patch module-level session factories used by Celery eager tasks & seed
    orig_sync_factory = db_session.SyncSessionLocal
    orig_async_factory = db_session.AsyncSessionLocal
    db_session.SyncSessionLocal = SyncSessionTest
    db_session.AsyncSessionLocal = AsyncSessionTest

    # Also patch workers.tasks reference
    import voiceguard.workers.tasks as worker_tasks
    import voiceguard.api.v1.system as system_api

    orig_worker_sync = worker_tasks.SyncSessionLocal
    orig_sys_sync = system_api.SyncSessionLocal
    worker_tasks.SyncSessionLocal = SyncSessionTest
    system_api.SyncSessionLocal = SyncSessionTest

    with SyncSessionTest() as sdb:
        seed_database(sdb)

    async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with AsyncSessionTest() as sess:
            yield sess

    app.dependency_overrides[get_async_db] = _override_get_db

    yield AsyncSessionTest, SyncSessionTest

    app.dependency_overrides.clear()
    db_session.SyncSessionLocal = orig_sync_factory
    db_session.AsyncSessionLocal = orig_async_factory
    worker_tasks.SyncSessionLocal = orig_worker_sync
    system_api.SyncSessionLocal = orig_sys_sync
    await a_engine.dispose()
    s_engine.dispose()


@pytest_asyncio.fixture(scope="function")
async def client(test_db_engines) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest_asyncio.fixture(scope="function")
async def admin_headers(client: AsyncClient) -> dict[str, str]:
    settings = get_settings()
    res = await client.post(
        "/api/v1/auth/login",
        json={"email": settings.ADMIN_EMAIL, "password": settings.ADMIN_PASSWORD},
    )
    assert res.status_code == 200
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture(scope="function")
async def auditor_headers(client: AsyncClient) -> dict[str, str]:
    settings = get_settings()
    res = await client.post(
        "/api/v1/auth/login",
        json={"email": settings.AUDITOR_EMAIL, "password": settings.AUDITOR_PASSWORD},
    )
    assert res.status_code == 200
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
