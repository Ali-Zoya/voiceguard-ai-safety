import logging
from datetime import datetime, timezone
from uuid import UUID

from celery import shared_task
from sqlalchemy import select

from voiceguard.db.models import AuditRun, OutboxEvent
from voiceguard.db.session import SyncSessionLocal
from voiceguard.services.audit_service import append_audit_event_sync, execute_audit_run_sync
from voiceguard.services.outbox_service import relay_pending_outbox_sync

logger = logging.getLogger(__name__)


@shared_task(
    name="voiceguard.evaluate_audit_run",
    bind=True,
    max_retries=5,
    default_retry_delay=5,
)
def evaluate_audit_run_task(self, audit_run_id: str) -> dict[str, str]:
    run_uuid = UUID(audit_run_id)
    with SyncSessionLocal() as db:
        try:
            # Mark any matching outbox event dispatched
            ev = db.execute(
                select(OutboxEvent).where(
                    OutboxEvent.aggregate_id == run_uuid,
                    OutboxEvent.status == "PENDING",
                )
            ).scalar_one_or_none()
            if ev is not None:
                ev.status = "DISPATCHED"
                ev.dispatched_at = datetime.now(timezone.utc)
                db.commit()

            audit_run = execute_audit_run_sync(db=db, audit_run_id=run_uuid, actor="celery_worker")
            return {
                "audit_run_id": str(audit_run.id),
                "status": audit_run.status,
                "decision": audit_run.decision or "UNKNOWN",
            }
        except Exception as exc:
            logger.exception("Audit task failed for %s (attempt %s): %s", audit_run_id, self.request.retries, exc)
            db.rollback()
            run_row = db.execute(select(AuditRun).where(AuditRun.id == run_uuid)).scalar_one_or_none()
            if run_row is not None:
                run_row.retry_count = self.request.retries + 1
                run_row.error_detail = str(exc)[:500]
                if self.request.retries >= self.max_retries:
                    # Non-negotiable invariant: failed evaluation can NEVER be PASS
                    run_row.status = "FAILED"
                    run_row.decision = "FLAG_FOR_REVIEW"
                    run_row.risk_score = max(run_row.risk_score, 40.0)
                    run_row.completed_at = datetime.now(timezone.utc)
                    append_audit_event_sync(
                        db=db,
                        audit_run_id=run_row.id,
                        event_type="EVALUATION_FAILED_DLQ",
                        actor="celery_worker",
                        payload={"error": str(exc)[:300], "retries": self.request.retries},
                    )
                db.commit()

            if self.request.retries < self.max_retries:
                raise self.retry(exc=exc, countdown=min(60, 2 ** (self.request.retries + 1)))
            return {"audit_run_id": audit_run_id, "status": "FAILED", "decision": "FLAG_FOR_REVIEW"}


@shared_task(name="voiceguard.relay_outbox")
def relay_outbox_task() -> dict[str, int]:
    with SyncSessionLocal() as db:
        return relay_pending_outbox_sync(db=db)
