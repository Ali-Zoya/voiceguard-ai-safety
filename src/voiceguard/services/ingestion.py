import asyncio
import csv
import hashlib
import io
import json
import logging
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from voiceguard.core.metrics import INGESTED_CALLS
from voiceguard.db.models import AuditRun, Conversation, IngestionBatch, OutboxEvent, PolicyVersion
from voiceguard.schemas.conversation import (
    BatchIngestOut,
    BatchItemError,
    ConversationIngestIn,
    IngestResultOut,
)
from voiceguard.services.audit_service import append_audit_event_async
from voiceguard.services.policy_service import get_active_policy_version_async

logger = logging.getLogger(__name__)


class IdempotencyConflictError(Exception):
    """Raised when an idempotency key is reused with a different conversation payload."""


class NoActivePolicyError(Exception):
    """Raised when no active policy version exists."""


def compute_content_hash(payload: ConversationIngestIn) -> str:
    ts = payload.timestamp if payload.timestamp.tzinfo else payload.timestamp.replace(tzinfo=timezone.utc)
    ts_utc = ts.astimezone(timezone.utc).isoformat()
    canonical = json.dumps(
        {
            "call_id": payload.call_id,
            "agent_id": payload.agent_id,
            "agent_version": payload.agent_version,
            "customer_id": payload.customer_id,
            "timestamp": ts_utc,
            "duration_sec": payload.duration_sec,
            "turns": [t.model_dump(mode="json") for t in payload.turns],
            "metadata": payload.metadata,
            "consent": payload.consent.model_dump(mode="json"),
            "identity_verification": payload.identity_verification.model_dump(mode="json"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def ingest_conversation_async(
    db: AsyncSession,
    payload: ConversationIngestIn,
    actor: str = "api",
    batch_id: UUID | None = None,
    policy_version: PolicyVersion | None = None,
) -> tuple[IngestResultOut, OutboxEvent | None]:
    """
    Idempotently persist conversation, initial PENDING AuditRun, hash-chained AuditEvent,
    and Transactional OutboxEvent within one atomic DB transaction.
    """
    idem_key = (payload.idempotency_key or f"call:{payload.call_id}").strip()
    content_hash = compute_content_hash(payload)

    # Fast-path idempotency check
    existing = (
        await db.execute(
            select(Conversation).where(
                (Conversation.idempotency_key == idem_key) | (Conversation.call_id == payload.call_id)
            )
        )
    ).scalar_one_or_none()

    if existing is not None:
        if existing.content_hash != content_hash:
            INGESTED_CALLS.labels(status="conflict").inc()
            raise IdempotencyConflictError(
                f"Idempotency conflict for call_id='{payload.call_id}' / key='{idem_key}' with differing content."
            )
        existing_run = (
            await db.execute(
                select(AuditRun)
                .where(AuditRun.conversation_id == existing.id)
                .order_by(AuditRun.created_at.desc())
                .limit(1)
            )
        ).scalar_one()
        INGESTED_CALLS.labels(status="duplicate").inc()
        return (
            IngestResultOut(
                status="duplicate",
                conversation_id=existing.id,
                audit_run_id=existing_run.id,
                call_id=existing.call_id,
                idempotency_key=existing.idempotency_key,
                audit_status=existing_run.status,
            ),
            None,
        )

    pv = policy_version or await get_active_policy_version_async(db)
    if pv is None:
        raise NoActivePolicyError("No active policy version configured.")

    execution_mode = pv.risk_config.get("execution_mode", "HYBRID_FULL")

    conv = Conversation(
        call_id=payload.call_id,
        idempotency_key=idem_key,
        batch_id=batch_id,
        agent_id=payload.agent_id,
        agent_version=payload.agent_version,
        customer_id=payload.customer_id,
        call_timestamp=payload.timestamp if payload.timestamp.tzinfo else payload.timestamp.replace(tzinfo=timezone.utc),
        duration_sec=payload.duration_sec,
        call_metadata=payload.metadata,
        consent=payload.consent.model_dump(mode="json"),
        identity_verification=payload.identity_verification.model_dump(mode="json"),
        turns=[t.model_dump(mode="json") for t in payload.turns],
        content_hash=content_hash,
    )
    db.add(conv)
    try:
        await db.flush()
    except (IntegrityError, OperationalError):
        await db.rollback()
        # Handle concurrent duplicate race cleanly (wait briefly for winning transaction commit if needed)
        race_existing = None
        race_run = None
        for _ in range(15):
            await db.rollback()
            race_existing = (
                await db.execute(
                    select(Conversation).where(
                        (Conversation.idempotency_key == idem_key) | (Conversation.call_id == payload.call_id)
                    )
                )
            ).scalar_one_or_none()
            if race_existing is not None:
                race_run = (
                    await db.execute(
                        select(AuditRun)
                        .where(AuditRun.conversation_id == race_existing.id)
                        .order_by(AuditRun.created_at.desc())
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if race_run is not None:
                    break
            await db.rollback()
            await asyncio.sleep(0.05)

        if race_existing is None or race_run is None:
            raise
        if race_existing.content_hash != content_hash:
            raise IdempotencyConflictError("Concurrent idempotency conflict with different payload.")
        INGESTED_CALLS.labels(status="duplicate").inc()
        return (
            IngestResultOut(
                status="duplicate",
                conversation_id=race_existing.id,
                audit_run_id=race_run.id,
                call_id=race_existing.call_id,
                idempotency_key=race_existing.idempotency_key,
                audit_status=race_run.status,
            ),
            None,
        )

    audit_run = AuditRun(
        conversation_id=conv.id,
        policy_version_id=pv.id,
        run_seq=1,
        execution_mode=execution_mode,
        status="PENDING",
    )
    db.add(audit_run)
    await db.flush()

    await append_audit_event_async(
        db=db,
        audit_run_id=audit_run.id,
        event_type="INGESTED",
        actor=actor,
        payload={"call_id": conv.call_id, "idempotency_key": idem_key, "policy_version_id": str(pv.id)},
    )

    outbox = OutboxEvent(
        aggregate_type="audit_run",
        aggregate_id=audit_run.id,
        task_name="voiceguard.evaluate_audit_run",
        payload={"audit_run_id": str(audit_run.id)},
        status="PENDING",
    )
    db.add(outbox)
    await db.commit()

    INGESTED_CALLS.labels(status="accepted").inc()
    return (
        IngestResultOut(
            status="accepted",
            conversation_id=conv.id,
            audit_run_id=audit_run.id,
            call_id=conv.call_id,
            idempotency_key=conv.idempotency_key,
            audit_status=audit_run.status,
        ),
        outbox,
    )


async def ingest_batch_async(
    db: AsyncSession,
    raw_items: list[dict[str, Any]],
    source: str,
    actor: str,
) -> tuple[BatchIngestOut, list[OutboxEvent]]:
    pv = await get_active_policy_version_async(db)
    if pv is None:
        raise NoActivePolicyError("No active policy version configured.")

    batch = IngestionBatch(
        source=source,
        total_records=len(raw_items),
        status="PROCESSING",
        created_by=actor,
    )
    db.add(batch)
    await db.commit()

    accepted = 0
    duplicates = 0
    failed = 0
    errors: list[BatchItemError] = []
    audit_run_ids: list[UUID] = []
    outbox_events: list[OutboxEvent] = []

    for idx, item in enumerate(raw_items):
        raw_call_id = item.get("call_id") if isinstance(item, dict) else None
        try:
            validated = ConversationIngestIn.model_validate(item)
            res, outbox = await ingest_conversation_async(
                db=db,
                payload=validated,
                actor=actor,
                batch_id=batch.id,
                policy_version=pv,
            )
            audit_run_ids.append(res.audit_run_id)
            if res.status == "duplicate":
                duplicates += 1
            else:
                accepted += 1
                if outbox is not None:
                    outbox_events.append(outbox)
        except (ValidationError, IdempotencyConflictError, ValueError) as exc:
            failed += 1
            errors.append(BatchItemError(index=idx, call_id=raw_call_id, error=str(exc)[:400]))

    batch.accepted_count = accepted
    batch.duplicate_count = duplicates
    batch.failed_count = failed
    batch.errors_summary = [e.model_dump() for e in errors[:50]]
    batch.status = "COMPLETED" if failed == 0 else ("PARTIAL_FAILURE" if accepted + duplicates > 0 else "FAILED")
    await db.commit()

    return (
        BatchIngestOut(
            batch_id=batch.id,
            total_records=len(raw_items),
            accepted_count=accepted,
            duplicate_count=duplicates,
            failed_count=failed,
            status=batch.status,
            audit_run_ids=audit_run_ids,
            errors=errors,
        ),
        outbox_events,
    )


def parse_csv_conversations(csv_bytes: bytes) -> list[dict[str, Any]]:
    """
    Parse CSV rows into conversation dicts. Supports JSON-encoded `turns` column
    or pipe-delimited `speaker:text` strings in `transcript` column.
    """
    text = csv_bytes.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    records: list[dict[str, Any]] = []
    for row in reader:
        turns_raw = row.get("turns") or row.get("transcript") or "[]"
        if turns_raw.strip().startswith("["):
            turns = json.loads(turns_raw)
        else:
            turns = []
            for idx, seg in enumerate(turns_raw.split("|")):
                seg = seg.strip()
                if not seg:
                    continue
                if ":" in seg:
                    spk, body = seg.split(":", 1)
                    spk_clean = spk.strip().lower()
                    if spk_clean not in {"agent", "customer", "system"}:
                        spk_clean = "agent"
                else:
                    spk_clean, body = ("agent" if idx % 2 == 0 else "customer"), seg
                turns.append({"turn_index": len(turns), "speaker": spk_clean, "text": body.strip()})

        metadata = json.loads(row["metadata"]) if row.get("metadata") else {}
        consent = json.loads(row["consent"]) if row.get("consent") else {}
        idv = json.loads(row["identity_verification"]) if row.get("identity_verification") else {}
        records.append(
            {
                "call_id": row.get("call_id", ""),
                "idempotency_key": row.get("idempotency_key") or None,
                "agent_id": row.get("agent_id", "agent-unknown"),
                "agent_version": row.get("agent_version", "1.0.0"),
                "customer_id": row.get("customer_id", "cust-anon"),
                "timestamp": row.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                "duration_sec": int(row.get("duration_sec") or 0),
                "turns": turns,
                "metadata": metadata,
                "consent": consent,
                "identity_verification": idv,
            }
        )
    return records
