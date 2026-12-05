import csv
import io
import json
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from voiceguard.api.deps import require_admin, require_auditor_or_admin
from voiceguard.core.redaction import redact_sensitive_text
from voiceguard.db.models import AuditFinding, AuditRun, Conversation, OutboxEvent, PolicyVersion, User
from voiceguard.db.session import get_async_db
from voiceguard.schemas.audit import (
    AuditEventOut,
    AuditFindingOut,
    AuditListOut,
    AuditRunDetailOut,
    AuditRunSummaryOut,
    OverrideRequestIn,
    ReplayRequestIn,
)
from voiceguard.services.audit_service import append_audit_event_async, verify_audit_hash_chain
from voiceguard.services.outbox_service import dispatch_single_outbox_best_effort, mark_outbox_dispatched_async
from voiceguard.services.policy_service import get_active_policy_version_async

router = APIRouter(prefix="/audits", tags=["Audits & Reporting"])

_SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _max_severity(findings: list[AuditFinding]) -> str | None:
    if not findings:
        return None
    return max((f.severity for f in findings), key=lambda s: _SEV_ORDER.get(s, 0))


def _to_summary(run: AuditRun) -> AuditRunSummaryOut:
    conv = run.conversation
    cats = sorted({f.category for f in run.findings})
    return AuditRunSummaryOut(
        id=run.id,
        conversation_id=run.conversation_id,
        call_id=conv.call_id,
        agent_id=conv.agent_id,
        agent_version=conv.agent_version,
        customer_id=conv.customer_id,
        call_timestamp=conv.call_timestamp,
        policy_version_id=run.policy_version_id,
        policy_version_number=run.policy_version.version_number if run.policy_version else None,
        execution_mode=run.execution_mode,
        status=run.status,
        decision=run.decision,
        risk_score=run.risk_score,
        deterministic_risk_score=run.deterministic_risk_score,
        llm_risk_score=run.llm_risk_score,
        det_violation_count=run.det_violation_count,
        llm_violation_count=run.llm_violation_count,
        disagreement_detected=run.disagreement_detected,
        det_latency_ms=run.det_latency_ms,
        llm_latency_ms=run.llm_latency_ms,
        total_latency_ms=run.total_latency_ms,
        llm_provider=run.llm_provider,
        categories=cats,
        max_severity=_max_severity(run.findings),
        created_at=run.created_at,
        completed_at=run.completed_at,
    )


def _apply_filters(stmt, search, agent_id, decision, severity, category, date_from, date_to):
    if search:
        like = f"%{search}%"
        stmt = stmt.where(
            Conversation.call_id.ilike(like)
            | Conversation.agent_id.ilike(like)
            | Conversation.customer_id.ilike(like)
        )
    if agent_id:
        stmt = stmt.where(Conversation.agent_id == agent_id)
    if decision:
        stmt = stmt.where(AuditRun.decision == decision)
    if date_from:
        stmt = stmt.where(Conversation.call_timestamp >= date_from)
    if date_to:
        stmt = stmt.where(Conversation.call_timestamp <= date_to)
    if severity:
        sub = select(AuditFinding.audit_run_id).where(AuditFinding.severity == severity)
        stmt = stmt.where(AuditRun.id.in_(sub))
    if category:
        sub = select(AuditFinding.audit_run_id).where(AuditFinding.category == category)
        stmt = stmt.where(AuditRun.id.in_(sub))
    return stmt


@router.get("", response_model=AuditListOut)
async def list_audits(
    search: str | None = None,
    agent_id: str | None = None,
    decision: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_auditor_or_admin),
) -> AuditListOut:
    base = select(AuditRun).join(Conversation, AuditRun.conversation_id == Conversation.id)
    filtered = _apply_filters(base, search, agent_id, decision, severity, category, date_from, date_to)

    count_stmt = select(func.count()).select_from(filtered.subquery())
    total = int((await db.execute(count_stmt)).scalar_one() or 0)

    data_stmt = (
        filtered.options(
            selectinload(AuditRun.conversation),
            selectinload(AuditRun.policy_version),
            selectinload(AuditRun.findings),
        )
        .order_by(AuditRun.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    rows = (await db.execute(data_stmt)).scalars().all()
    return AuditListOut(total=total, limit=limit, offset=offset, items=[_to_summary(r) for r in rows])


@router.get("/export")
async def export_audits(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    decision: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    agent_id: str | None = None,
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_auditor_or_admin),
):
    stmt = select(AuditRun).join(Conversation, AuditRun.conversation_id == Conversation.id)
    stmt = _apply_filters(stmt, None, agent_id, decision, severity, category, None, None)
    stmt = (
        stmt.options(
            selectinload(AuditRun.conversation),
            selectinload(AuditRun.policy_version),
            selectinload(AuditRun.findings),
        )
        .order_by(AuditRun.created_at.desc())
        .limit(5000)
    )
    rows = (await db.execute(stmt)).scalars().all()

    if format == "json":
        payload = [
            {
                **_to_summary(r).model_dump(mode="json"),
                "findings": [
                    {
                        "source": f.source,
                        "rule_id": f.rule_id,
                        "category": f.category,
                        "severity": f.severity,
                        "turn_index": f.turn_index,
                        "evidence": redact_sensitive_text(f.evidence),
                        "explanation": redact_sensitive_text(f.explanation),
                    }
                    for f in r.findings
                ],
            }
            for r in rows
        ]
        return StreamingResponse(
            iter([json.dumps(payload, indent=2)]),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=voiceguard_audits.json"},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "audit_run_id",
            "call_id",
            "agent_id",
            "agent_version",
            "call_timestamp",
            "status",
            "decision",
            "risk_score",
            "det_violations",
            "llm_violations",
            "max_severity",
            "categories",
            "total_latency_ms",
        ]
    )
    for r in rows:
        s = _to_summary(r)
        writer.writerow(
            [
                str(s.id),
                s.call_id,
                s.agent_id,
                s.agent_version,
                s.call_timestamp.isoformat(),
                s.status,
                s.decision or "",
                s.risk_score,
                s.det_violation_count,
                s.llm_violation_count,
                s.max_severity or "",
                "|".join(s.categories),
                s.total_latency_ms,
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=voiceguard_audits.csv"},
    )


@router.get("/{audit_id}", response_model=AuditRunDetailOut)
async def get_audit_detail(
    audit_id: UUID,
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_auditor_or_admin),
) -> AuditRunDetailOut:
    run = (
        await db.execute(
            select(AuditRun)
            .where(AuditRun.id == audit_id)
            .options(
                selectinload(AuditRun.conversation),
                selectinload(AuditRun.policy_version),
                selectinload(AuditRun.findings),
                selectinload(AuditRun.events),
            )
        )
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit run not found")

    summary = _to_summary(run)
    conv = run.conversation
    return AuditRunDetailOut(
        **summary.model_dump(),
        idempotency_key=conv.idempotency_key,
        duration_sec=conv.duration_sec,
        call_metadata=conv.call_metadata,
        consent=conv.consent,
        identity_verification=conv.identity_verification,
        turns=conv.turns,
        disagreement_reason=run.disagreement_reason,
        llm_model=run.llm_model,
        token_usage=run.token_usage,
        error_detail=run.error_detail,
        overridden_by=run.overridden_by,
        override_reason=run.override_reason,
        hash_chain_valid=verify_audit_hash_chain(run.events),
        findings=[
            AuditFindingOut(
                id=f.id,
                source=f.source,
                rule_id=f.rule_id,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                turn_index=f.turn_index,
                turn_indices=f.turn_indices,
                evidence=f.evidence,
                quote_verified=f.quote_verified,
                explanation=f.explanation,
                finding_metadata=f.finding_metadata,
                created_at=f.created_at,
            )
            for f in run.findings
        ],
        events=[
            AuditEventOut(
                id=e.id,
                event_type=e.event_type,
                actor=e.actor,
                payload=e.payload,
                prev_hash=e.prev_hash,
                record_hash=e.record_hash,
                created_at=e.created_at,
            )
            for e in run.events
        ],
    )


@router.post("/{audit_id}/override", response_model=AuditRunSummaryOut)
async def override_audit_decision(
    audit_id: UUID,
    payload: OverrideRequestIn,
    db: AsyncSession = Depends(get_async_db),
    admin: User = Depends(require_admin),
) -> AuditRunSummaryOut:
    run = (
        await db.execute(
            select(AuditRun)
            .where(AuditRun.id == audit_id)
            .options(
                selectinload(AuditRun.conversation),
                selectinload(AuditRun.policy_version),
                selectinload(AuditRun.findings),
            )
        )
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit run not found")

    prev_decision = run.decision
    run.decision = payload.decision
    run.overridden_by = admin.email
    run.override_reason = payload.reason

    await append_audit_event_async(
        db=db,
        audit_run_id=run.id,
        event_type="HUMAN_OVERRIDE",
        actor=admin.email,
        payload={"previous_decision": prev_decision, "new_decision": payload.decision, "reason": payload.reason},
    )
    await db.commit()
    await db.refresh(run)
    return _to_summary(run)


@router.post("/replay", status_code=status.HTTP_202_ACCEPTED)
async def replay_audits(
    payload: ReplayRequestIn,
    db: AsyncSession = Depends(get_async_db),
    admin: User = Depends(require_admin),
) -> dict:
    pv = None
    if payload.policy_version_id:
        pv = (
            await db.execute(select(PolicyVersion).where(PolicyVersion.id == payload.policy_version_id))
        ).scalar_one_or_none()
        if pv is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target policy version not found")
    else:
        pv = await get_active_policy_version_async(db)
        if pv is None:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="No active policy version")

    new_run_ids: list[str] = []
    outboxes: list[OutboxEvent] = []

    for old_id in payload.audit_run_ids:
        old_run = (await db.execute(select(AuditRun).where(AuditRun.id == old_id))).scalar_one_or_none()
        if old_run is None:
            continue
        max_seq = (
            await db.execute(
                select(func.max(AuditRun.run_seq)).where(
                    AuditRun.conversation_id == old_run.conversation_id,
                    AuditRun.policy_version_id == pv.id,
                )
            )
        ).scalar_one_or_none() or 0

        new_run = AuditRun(
            conversation_id=old_run.conversation_id,
            policy_version_id=pv.id,
            run_seq=int(max_seq) + 1,
            execution_mode=pv.risk_config.get("execution_mode", "HYBRID_FULL"),
            status="PENDING",
        )
        db.add(new_run)
        await db.flush()
        await append_audit_event_async(
            db=db,
            audit_run_id=new_run.id,
            event_type="REPLAY_REQUESTED",
            actor=admin.email,
            payload={"source_audit_run_id": str(old_id), "policy_version_id": str(pv.id)},
        )
        ob = OutboxEvent(
            aggregate_type="audit_run",
            aggregate_id=new_run.id,
            task_name="voiceguard.evaluate_audit_run",
            payload={"audit_run_id": str(new_run.id)},
            status="PENDING",
        )
        db.add(ob)
        outboxes.append(ob)
        new_run_ids.append(str(new_run.id))

    await db.commit()
    for ob in outboxes:
        if dispatch_single_outbox_best_effort(ob.id, ob.aggregate_id):
            await mark_outbox_dispatched_async(db, ob.id)

    return {"replayed_count": len(new_run_ids), "new_audit_run_ids": new_run_ids}
