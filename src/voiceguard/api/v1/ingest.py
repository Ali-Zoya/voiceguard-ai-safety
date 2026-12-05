import asyncio
import json
from uuid import UUID

from fastapi import APIRouter, Depends, File, Header, HTTPException, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from voiceguard.api.deps import require_auditor_or_admin
from voiceguard.core.config import get_settings
from voiceguard.db.models import IngestionBatch, User
from voiceguard.db.session import get_async_db
from voiceguard.schemas.conversation import (
    BatchIngestIn,
    BatchIngestOut,
    ConversationIngestIn,
    IngestResultOut,
)
from voiceguard.services.ingestion import (
    IdempotencyConflictError,
    NoActivePolicyError,
    ingest_batch_async,
    ingest_conversation_async,
    parse_csv_conversations,
)
from voiceguard.services.outbox_service import dispatch_single_outbox_best_effort, mark_outbox_dispatched_async

router = APIRouter(prefix="/ingest", tags=["Conversation Ingestion"])


@router.post("/call", response_model=IngestResultOut)
async def ingest_call(
    payload: ConversationIngestIn,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    db: AsyncSession = Depends(get_async_db),
    user: User = Depends(require_auditor_or_admin),
) -> IngestResultOut:
    if idempotency_key and not payload.idempotency_key:
        payload = payload.model_copy(update={"idempotency_key": idempotency_key})

    try:
        result, outbox = await ingest_conversation_async(db=db, payload=payload, actor=user.email)
    except IdempotencyConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except NoActivePolicyError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    if result.status == "duplicate":
        response.status_code = status.HTTP_200_OK
        return result

    if outbox is not None:
        if get_settings().CELERY_TASK_ALWAYS_EAGER:
            dispatched = await asyncio.to_thread(
                dispatch_single_outbox_best_effort, outbox.id, result.audit_run_id
            )
        else:
            dispatched = dispatch_single_outbox_best_effort(outbox.id, result.audit_run_id)
        if dispatched:
            await mark_outbox_dispatched_async(db, outbox.id)

    response.status_code = status.HTTP_202_ACCEPTED
    return result


@router.post("/batch", response_model=BatchIngestOut, status_code=status.HTTP_202_ACCEPTED)
async def ingest_batch(
    payload: BatchIngestIn,
    db: AsyncSession = Depends(get_async_db),
    user: User = Depends(require_auditor_or_admin),
) -> BatchIngestOut:
    try:
        result, outbox_events = await ingest_batch_async(
            db=db,
            raw_items=payload.conversations,
            source=payload.source,
            actor=user.email,
        )
    except NoActivePolicyError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    eager = get_settings().CELERY_TASK_ALWAYS_EAGER
    for ev in outbox_events:
        if eager:
            ok = await asyncio.to_thread(dispatch_single_outbox_best_effort, ev.id, UUID(ev.payload["audit_run_id"]))
        else:
            ok = dispatch_single_outbox_best_effort(ev.id, UUID(ev.payload["audit_run_id"]))
        if ok:
            await mark_outbox_dispatched_async(db, ev.id)

    return result


@router.post("/upload", response_model=BatchIngestOut, status_code=status.HTTP_202_ACCEPTED)
async def upload_conversations_file(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_async_db),
    user: User = Depends(require_auditor_or_admin),
) -> BatchIngestOut:
    content = await file.read()
    filename = (file.filename or "").lower()
    try:
        if filename.endswith(".csv"):
            records = parse_csv_conversations(content)
        else:
            parsed = json.loads(content.decode("utf-8"))
            if isinstance(parsed, dict) and "conversations" in parsed:
                records = parsed["conversations"]
            elif isinstance(parsed, list):
                records = parsed
            else:
                raise ValueError("JSON upload must be a list of conversations or {'conversations': [...]}")
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Malformed upload file: {exc}") from exc

    if not records:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Uploaded file contains 0 records")

    result, outbox_events = await ingest_batch_async(
        db=db,
        raw_items=records,
        source=f"upload:{file.filename}",
        actor=user.email,
    )
    eager = get_settings().CELERY_TASK_ALWAYS_EAGER
    for ev in outbox_events:
        if eager:
            ok = await asyncio.to_thread(dispatch_single_outbox_best_effort, ev.id, UUID(ev.payload["audit_run_id"]))
        else:
            ok = dispatch_single_outbox_best_effort(ev.id, UUID(ev.payload["audit_run_id"]))
        if ok:
            await mark_outbox_dispatched_async(db, ev.id)
    return result


@router.get("/batches/{batch_id}", response_model=BatchIngestOut)
async def get_batch_status(
    batch_id: UUID,
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_auditor_or_admin),
) -> BatchIngestOut:
    batch = (await db.execute(select(IngestionBatch).where(IngestionBatch.id == batch_id))).scalar_one_or_none()
    if batch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Batch not found")
    return BatchIngestOut(
        batch_id=batch.id,
        total_records=batch.total_records,
        accepted_count=batch.accepted_count,
        duplicate_count=batch.duplicate_count,
        failed_count=batch.failed_count,
        status=batch.status,
        audit_run_ids=[],
        errors=[],
    )
