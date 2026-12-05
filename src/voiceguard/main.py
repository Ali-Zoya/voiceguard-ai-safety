from contextlib import asynccontextmanager

from fastapi import FastAPI, Response, status
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text

from voiceguard.api.v1.router import api_router
from voiceguard.core.config import get_settings
from voiceguard.core.logging import configure_logging
from voiceguard.db import Base
from voiceguard.db.seed import seed_database
from voiceguard.db.session import SyncSessionLocal, async_engine, sync_engine

settings = get_settings()
configure_logging(settings.LOG_LEVEL)


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Ensure schema exists when running locally with SQLite; in Docker Postgres, Alembic runs beforehand.
    if settings.DATABASE_SYNC_URL.startswith("sqlite"):
        Base.metadata.create_all(bind=sync_engine)
        with SyncSessionLocal() as db:
            seed_database(db)
    yield
    await async_engine.dispose()


app = FastAPI(
    title="VoiceGuard API",
    description="AI Voice Agent Safety & Invariant Verification Framework",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)


@app.get("/health/live", tags=["Health"])
async def health_live() -> dict[str, str]:
    return {"status": "alive", "service": "voiceguard-api"}


@app.get("/health/ready", tags=["Health"])
async def health_ready(response: Response) -> dict[str, str]:
    try:
        async with async_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return {"status": "ready", "database": "connected"}
    except Exception:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "database": "unavailable"}


@app.get("/metrics", tags=["Observability"])
async def prometheus_metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
