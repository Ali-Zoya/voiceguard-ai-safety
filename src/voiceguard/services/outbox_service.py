import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from voiceguard.core.config import get_settings
from voiceguard.db.models import OutboxEvent

logger = logging.getLogger(__name__)


def dispatch_single_outbox_best_effort(outbox_id: UUID, audit_run_id: UUID, sync_db: Session | None = None) -> bool:
    """
    Dispatch a Celery task immediately after DB commit. If Celery/Redis is unavailable
    (or in eager mode), outbox relay handles recovery safely.
    """
    settings = get_settings()
    try:
        from voiceguard.workers.tasks import evaluate_audit_run_task

        if settings.CELERY_TASK_ALWAYS_EAGER:
            evaluate_audit_run_task.apply(args=[str(audit_run_id)])
        else:
            evaluate_audit_run_task.apply_async(args=[str(audit_run_id)], queue="fast_eval")
        return True
    except Exception as exc:
        logger.warning("Best-effort Celery dispatch failed for outbox %s: %s", outbox_id, exc)
        return False


async def mark_outbox_dispatched_async(db: AsyncSession, outbox_id: UUID) -> None:
    res = await db.execute(select(OutboxEvent).where(OutboxEvent.id == outbox_id))
    ev = res.scalar_one_or_none()
    if ev and ev.status == "PENDING":
        ev.status = "DISPATCHED"
        ev.dispatched_at = datetime.now(timezone.utc)
        await db.commit()


def relay_pending_outbox_sync(db: Session, batch_size: int = 100) -> dict[str, int]:
    """
    Transactional Outbox Relay executed periodically by Celery Beat (or manual sweep).
    Guarantees zero lost audit evaluations if Redis blips during ingestion.
    """
    from voiceguard.workers.tasks import evaluate_audit_run_task

    now = datetime.now(timezone.utc)
    stmt = (
        select(OutboxEvent)
        .where(OutboxEvent.status == "PENDING", OutboxEvent.next_retry_at <= now)
        .order_by(OutboxEvent.created_at.asc())
        .limit(batch_size)
    )
    events = list(db.execute(stmt).scalars().all())
    dispatched = 0
    failed = 0

    for ev in events:
        try:
            audit_run_id = ev.payload["audit_run_id"]
            evaluate_audit_run_task.apply_async(args=[audit_run_id], queue="fast_eval")
            ev.status = "DISPATCHED"
            ev.dispatched_at = datetime.now(timezone.utc)
            dispatched += 1
        except Exception as exc:
            ev.attempts += 1
            ev.last_error = str(exc)[:500]
            if ev.attempts >= 10:
                ev.status = "FAILED"
                failed += 1
            else:
                delay = min(60, 2**ev.attempts)
                ev.next_retry_at = datetime.now(timezone.utc) + timedelta(seconds=delay)
    db.commit()
    return {"checked": len(events), "dispatched": dispatched, "failed": failed}
