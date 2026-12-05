import logging
from fastapi import APIRouter, Depends, Query
import redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from voiceguard.api.deps import require_admin, require_auditor_or_admin
from voiceguard.core.config import get_settings
from voiceguard.db.models import AuditRun, BenchmarkRun, OutboxEvent, User
from voiceguard.db.session import SyncSessionLocal, get_async_db
from voiceguard.schemas.analytics import BenchmarkRunOut, SystemHealthOut
from voiceguard.services.outbox_service import relay_pending_outbox_sync

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/system", tags=["System Health & Benchmarks"])


@router.get("/health", response_model=SystemHealthOut)
async def get_system_health(
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_auditor_or_admin),
) -> SystemHealthOut:
    settings = get_settings()

    # Check DB
    db_ok = False
    try:
        await db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    # Check Redis & queue depths
    redis_ok = False
    queue_depths = {"fast_eval": 0, "llm_eval": 0, "default": 0}
    try:
        r = redis.from_url(settings.CELERY_BROKER_URL, socket_connect_timeout=1.0, socket_timeout=1.0)
        redis_ok = bool(r.ping())
        for q in queue_depths:
            queue_depths[q] = int(r.llen(q))
    except Exception:
        redis_ok = False

    # Worker heartbeat count
    worker_count = 0
    if redis_ok and not settings.CELERY_TASK_ALWAYS_EAGER:
        try:
            from voiceguard.workers.celery_app import celery_app

            insp = celery_app.control.inspect(timeout=0.5)
            ping_res = insp.ping() or {}
            worker_count = len(ping_res)
        except Exception:
            worker_count = 0

    outbox_pending = int(
        (await db.execute(select(func.count()).where(OutboxEvent.status == "PENDING"))).scalar_one() or 0
    )
    outbox_failed = int(
        (await db.execute(select(func.count()).where(OutboxEvent.status == "FAILED"))).scalar_one() or 0
    )

    lat_rows = (
        await db.execute(
            select(AuditRun.total_latency_ms).where(AuditRun.status.in_(["COMPLETED", "DEGRADED"]))
        )
    ).scalars().all()
    latencies = sorted(int(x) for x in lat_rows if x is not None and x > 0)
    avg_lat = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    p95_lat = float(latencies[int((len(latencies) - 1) * 0.95)]) if latencies else 0.0

    benchmarks = (
        await db.execute(select(BenchmarkRun).order_by(BenchmarkRun.created_at.desc()).limit(5))
    ).scalars().all()

    return SystemHealthOut(
        status="healthy" if db_ok else "degraded",
        database_connected=db_ok,
        redis_connected=redis_ok,
        llm_provider=settings.LLM_PROVIDER,
        gemini_configured=bool(settings.GEMINI_API_KEY),
        worker_count=worker_count,
        queue_depths=queue_depths,
        outbox_pending=outbox_pending,
        outbox_failed=outbox_failed,
        avg_latency_ms=avg_lat,
        p95_latency_ms=p95_lat,
        total_completed_audits=len(lat_rows),
        latest_benchmarks=[
            BenchmarkRunOut(
                id=b.id,
                dataset_name=b.dataset_name,
                total_samples=b.total_samples,
                llm_provider=b.llm_provider,
                precision=b.precision,
                recall=b.recall,
                f1_score=b.f1_score,
                critical_recall=b.critical_recall,
                throughput_rps=b.throughput_rps,
                p50_latency_ms=b.p50_latency_ms,
                p95_latency_ms=b.p95_latency_ms,
                p99_latency_ms=b.p99_latency_ms,
                avg_cpu_percent=b.avg_cpu_percent,
                peak_memory_mb=b.peak_memory_mb,
                confusion_matrix=b.confusion_matrix,
                category_metrics=b.category_metrics,
                created_at=b.created_at,
            )
            for b in benchmarks
        ],
    )


@router.post("/outbox/relay")
async def trigger_outbox_relay(
    _: User = Depends(require_admin),
) -> dict[str, int]:
    with SyncSessionLocal() as sync_db:
        return relay_pending_outbox_sync(sync_db)


@router.post("/benchmarks/run", response_model=BenchmarkRunOut)
async def trigger_benchmark_run(
    sample_count: int = Query(default=100, ge=20, le=2000),
    db: AsyncSession = Depends(get_async_db),
    admin: User = Depends(require_admin),
) -> BenchmarkRunOut:
    from benchmarks.run_benchmarks import run_evaluation_benchmark_async

    bench = await run_evaluation_benchmark_async(
        db=db,
        sample_count=sample_count,
        actor=admin.email,
    )
    return BenchmarkRunOut(
        id=bench.id,
        dataset_name=bench.dataset_name,
        total_samples=bench.total_samples,
        llm_provider=bench.llm_provider,
        precision=bench.precision,
        recall=bench.recall,
        f1_score=bench.f1_score,
        critical_recall=bench.critical_recall,
        throughput_rps=bench.throughput_rps,
        p50_latency_ms=bench.p50_latency_ms,
        p95_latency_ms=bench.p95_latency_ms,
        p99_latency_ms=bench.p99_latency_ms,
        avg_cpu_percent=bench.avg_cpu_percent,
        peak_memory_mb=bench.peak_memory_mb,
        confusion_matrix=bench.confusion_matrix,
        category_metrics=bench.category_metrics,
        created_at=bench.created_at,
    )
