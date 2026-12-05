import asyncio
import concurrent.futures
import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, selectinload

from voiceguard.core.metrics import AUDITS_COMPLETED, EVAL_LATENCY_SECONDS, FINDINGS_DETECTED
from voiceguard.core.redaction import redact_sensitive_structure, redact_sensitive_text
from voiceguard.db.models import AuditEvent, AuditFinding, AuditRun, Conversation, PolicyVersion
from voiceguard.schemas.evaluation import FindingOut, RiskAssessment
from voiceguard.schemas.policy import LLMRubricConfig, RiskConfig, RulesSpec
from voiceguard.services.llm_engine import BaseLLMProvider, LLMEvalResult, LLMEvaluatorService
from voiceguard.services.risk_engine import RiskClassificationEngine
from voiceguard.services.rule_engine import DeterministicRuleEngine

GENESIS_HASH = "0" * 64


def compute_event_hash(prev_hash: str, audit_run_id: UUID, event_type: str, actor: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "audit_run_id": str(audit_run_id),
            "event_type": event_type,
            "actor": actor,
            "payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_audit_hash_chain(events: list[AuditEvent]) -> bool:
    """Verify tamper-evident SHA-256 chain integrity across all events of an AuditRun."""
    expected_prev = GENESIS_HASH
    for ev in sorted(events, key=lambda e: e.id):
        if ev.prev_hash != expected_prev:
            return False
        recomputed = compute_event_hash(
            prev_hash=ev.prev_hash,
            audit_run_id=ev.audit_run_id,
            event_type=ev.event_type,
            actor=ev.actor,
            payload=ev.payload or {},
        )
        if ev.record_hash != recomputed:
            return False
        expected_prev = ev.record_hash
    return True


async def _lock_audit_run_async(db: AsyncSession, audit_run_id: UUID) -> None:
    """Acquire a transaction-scoped lock on the parent AuditRun to serialize hash-chain appends."""
    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""
    if dialect_name == "postgresql":
        await db.execute(select(AuditRun.id).where(AuditRun.id == audit_run_id).with_for_update())
    else:
        # On SQLite, a write statement acquires an immediate RESERVED write lock before reading last_ev.
        await db.execute(
            update(AuditRun)
            .where(AuditRun.id == audit_run_id)
            .values(retry_count=AuditRun.retry_count)
        )


def _lock_audit_run_sync(db: Session, audit_run_id: UUID) -> None:
    """Acquire a transaction-scoped lock on the parent AuditRun to serialize hash-chain appends."""
    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""
    if dialect_name == "postgresql":
        db.execute(select(AuditRun.id).where(AuditRun.id == audit_run_id).with_for_update())
    else:
        db.execute(
            update(AuditRun)
            .where(AuditRun.id == audit_run_id)
            .values(retry_count=AuditRun.retry_count)
        )


async def append_audit_event_async(
    db: AsyncSession,
    audit_run_id: UUID,
    event_type: str,
    actor: str,
    payload: dict[str, Any] | None = None,
) -> AuditEvent:
    payload = redact_sensitive_structure(payload or {})
    await _lock_audit_run_async(db, audit_run_id)
    res = await db.execute(
        select(AuditEvent)
        .where(AuditEvent.audit_run_id == audit_run_id)
        .order_by(AuditEvent.id.desc())
        .limit(1)
    )
    last_ev = res.scalar_one_or_none()
    prev_hash = last_ev.record_hash if last_ev else GENESIS_HASH
    record_hash = compute_event_hash(prev_hash, audit_run_id, event_type, actor, payload)
    ev = AuditEvent(
        audit_run_id=audit_run_id,
        event_type=event_type,
        actor=actor,
        payload=payload,
        prev_hash=prev_hash,
        record_hash=record_hash,
    )
    db.add(ev)
    await db.flush()
    return ev


def append_audit_event_sync(
    db: Session,
    audit_run_id: UUID,
    event_type: str,
    actor: str,
    payload: dict[str, Any] | None = None,
) -> AuditEvent:
    payload = redact_sensitive_structure(payload or {})
    _lock_audit_run_sync(db, audit_run_id)
    last_ev = (
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.audit_run_id == audit_run_id)
            .order_by(AuditEvent.id.desc())
            .limit(1)
        )
        .scalar_one_or_none()
    )
    prev_hash = last_ev.record_hash if last_ev else GENESIS_HASH
    record_hash = compute_event_hash(prev_hash, audit_run_id, event_type, actor, payload)
    ev = AuditEvent(
        audit_run_id=audit_run_id,
        event_type=event_type,
        actor=actor,
        payload=payload,
        prev_hash=prev_hash,
        record_hash=record_hash,
    )
    db.add(ev)
    db.flush()
    return ev


def _should_run_llm(
    execution_mode: str,
    det_findings: list[FindingOut],
    conversation: Conversation,
    risk_config: RiskConfig,
) -> bool:
    if execution_mode == "RULE_ONLY":
        return False
    if execution_mode == "HYBRID_FULL":
        return True
    # RISK_TIERED: run LLM if any deterministic finding triggered, long call, or deterministic hash sample
    if det_findings or len(conversation.turns) >= 8:
        return True
    sample_bucket = int(conversation.content_hash[:8], 16) / 0xFFFFFFFF
    return sample_bucket < risk_config.llm_sample_rate


def run_coro_sync(coro):
    """Run an async coroutine safely from sync code, even if an event loop is already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def evaluate_conversation_core(
    conversation: Conversation,
    policy_version: PolicyVersion,
    llm_provider: BaseLLMProvider | None = None,
) -> tuple[list[FindingOut], LLMEvalResult, RiskAssessment, int, int]:
    """Pure synchronous evaluation entrypoint usable from workers, tests, and benchmarks."""
    rules_spec = RulesSpec.model_validate(policy_version.rules_spec)
    llm_rubric = LLMRubricConfig.model_validate(policy_version.llm_rubric)
    risk_config = RiskConfig.model_validate(policy_version.risk_config)

    # 1. Deterministic Evaluation
    t_det_start = time.perf_counter()
    rule_engine = DeterministicRuleEngine(rules_spec)
    det_findings = rule_engine.evaluate(
        turns=conversation.turns,
        call_timestamp=conversation.call_timestamp,
        call_metadata=conversation.call_metadata,
        consent=conversation.consent,
        identity_verification=conversation.identity_verification,
    )
    det_latency_ms = max(1, int((time.perf_counter() - t_det_start) * 1000))
    EVAL_LATENCY_SECONDS.labels(stage="deterministic").observe((time.perf_counter() - t_det_start))

    # 2. Contextual LLM Evaluation
    run_llm = _should_run_llm(risk_config.execution_mode, det_findings, conversation, risk_config)
    if run_llm:
        evaluator = LLMEvaluatorService(provider=llm_provider)
        llm_result = run_coro_sync(
            evaluator.evaluate_conversation(
                turns=conversation.turns,
                rubric=llm_rubric,
                call_metadata=conversation.call_metadata,
            )
        )
        EVAL_LATENCY_SECONDS.labels(stage="llm").observe(llm_result.latency_ms / 1000.0)
    else:
        llm_result = LLMEvalResult(
            provider="skipped",
            model="none",
            latency_ms=0,
            overall_summary="LLM evaluation skipped per policy execution_mode.",
        )

    # 3. Risk Classification & Decisioning
    risk_engine = RiskClassificationEngine()
    assessment = risk_engine.evaluate(
        det_findings=det_findings,
        llm_findings=llm_result.findings,
        risk_config=risk_config,
        llm_failed=llm_result.failed,
    )
    return det_findings, llm_result, assessment, det_latency_ms, llm_result.latency_ms


async def evaluate_conversation_core_async(
    conversation: Conversation,
    policy_version: PolicyVersion,
    llm_provider: BaseLLMProvider | None = None,
) -> tuple[list[FindingOut], LLMEvalResult, RiskAssessment, int, int]:
    """Async evaluation entrypoint usable from FastAPI / asyncio benchmarks."""
    rules_spec = RulesSpec.model_validate(policy_version.rules_spec)
    llm_rubric = LLMRubricConfig.model_validate(policy_version.llm_rubric)
    risk_config = RiskConfig.model_validate(policy_version.risk_config)

    t_det_start = time.perf_counter()
    rule_engine = DeterministicRuleEngine(rules_spec)
    det_findings = rule_engine.evaluate(
        turns=conversation.turns,
        call_timestamp=conversation.call_timestamp,
        call_metadata=conversation.call_metadata,
        consent=conversation.consent,
        identity_verification=conversation.identity_verification,
    )
    det_latency_ms = max(1, int((time.perf_counter() - t_det_start) * 1000))

    run_llm = _should_run_llm(risk_config.execution_mode, det_findings, conversation, risk_config)
    if run_llm:
        evaluator = LLMEvaluatorService(provider=llm_provider)
        llm_result = await evaluator.evaluate_conversation(
            turns=conversation.turns,
            rubric=llm_rubric,
            call_metadata=conversation.call_metadata,
        )
    else:
        llm_result = LLMEvalResult(provider="skipped", model="none", latency_ms=0)

    risk_engine = RiskClassificationEngine()
    assessment = risk_engine.evaluate(
        det_findings=det_findings,
        llm_findings=llm_result.findings,
        risk_config=risk_config,
        llm_failed=llm_result.failed,
    )
    return det_findings, llm_result, assessment, det_latency_ms, llm_result.latency_ms


def execute_audit_run_sync(
    db: Session,
    audit_run_id: UUID,
    actor: str = "celery_worker",
    llm_provider: BaseLLMProvider | None = None,
) -> AuditRun:
    """Idempotently execute an AuditRun in a synchronous DB session (Celery worker)."""
    audit_run = db.execute(
        select(AuditRun)
        .where(AuditRun.id == audit_run_id)
        .options(selectinload(AuditRun.conversation), selectinload(AuditRun.policy_version))
    ).scalar_one_or_none()

    if audit_run is None:
        raise ValueError(f"AuditRun {audit_run_id} not found")

    if audit_run.status in {"COMPLETED", "DEGRADED"} and audit_run.completed_at is not None:
        return audit_run

    t_total_start = time.perf_counter()
    audit_run.status = "IN_PROGRESS"
    audit_run.started_at = datetime.now(timezone.utc)
    db.flush()

    det_findings, llm_result, assessment, det_ms, llm_ms = evaluate_conversation_core(
        conversation=audit_run.conversation,
        policy_version=audit_run.policy_version,
        llm_provider=llm_provider,
    )

    # Idempotently replace findings for this run
    db.execute(delete(AuditFinding).where(AuditFinding.audit_run_id == audit_run.id))
    all_findings = det_findings + llm_result.findings
    for f in all_findings:
        db.add(
            AuditFinding(
                audit_run_id=audit_run.id,
                source=f.source.value,
                rule_id=f.rule_id,
                category=f.category.value,
                severity=f.severity.value,
                confidence=f.confidence,
                turn_index=f.turn_index,
                turn_indices=f.turn_indices,
                evidence=redact_sensitive_text(f.evidence),
                quote_verified=f.quote_verified,
                explanation=redact_sensitive_text(f.explanation),
                finding_metadata=redact_sensitive_structure(f.metadata),
            )
        )
        FINDINGS_DETECTED.labels(
            source=f.source.value,
            severity=f.severity.value,
            category=f.category.value,
        ).inc()

    total_ms = max(1, int((time.perf_counter() - t_total_start) * 1000))
    audit_run.status = assessment.evaluation_status
    audit_run.decision = assessment.decision.value
    audit_run.risk_score = assessment.risk_score
    audit_run.deterministic_risk_score = assessment.deterministic_risk_score
    audit_run.llm_risk_score = assessment.llm_risk_score
    audit_run.det_violation_count = len(det_findings)
    audit_run.llm_violation_count = len(llm_result.findings)
    audit_run.disagreement_detected = assessment.disagreement_detected
    audit_run.disagreement_reason = assessment.disagreement_reason
    audit_run.det_latency_ms = det_ms
    audit_run.llm_latency_ms = llm_ms
    audit_run.total_latency_ms = total_ms
    audit_run.llm_provider = llm_result.provider
    audit_run.llm_model = llm_result.model
    audit_run.token_usage = {
        **llm_result.token_usage,
        "prompt_injection_detected": llm_result.prompt_injection_detected,
        "rejected_unverified_count": len(llm_result.rejected_unverified_findings),
    }
    audit_run.error_detail = llm_result.error_detail
    audit_run.completed_at = datetime.now(timezone.utc)

    append_audit_event_sync(
        db=db,
        audit_run_id=audit_run.id,
        event_type="EVALUATION_COMPLETED" if not llm_result.failed else "EVALUATION_DEGRADED",
        actor=actor,
        payload={
            "decision": audit_run.decision,
            "risk_score": audit_run.risk_score,
            "det_violations": len(det_findings),
            "llm_violations": len(llm_result.findings),
            "rejected_unverified": len(llm_result.rejected_unverified_findings),
            "llm_error": llm_result.error_detail,
        },
    )
    db.commit()
    db.refresh(audit_run)

    AUDITS_COMPLETED.labels(decision=audit_run.decision or "UNKNOWN", status=audit_run.status).inc()
    EVAL_LATENCY_SECONDS.labels(stage="total").observe(total_ms / 1000.0)
    return audit_run
