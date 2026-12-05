from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class AuditFindingOut(BaseModel):
    id: UUID
    source: str
    rule_id: str
    category: str
    severity: str
    confidence: float
    turn_index: int
    turn_indices: list[int]
    evidence: str
    quote_verified: bool
    explanation: str
    finding_metadata: dict[str, Any]
    created_at: datetime


class AuditEventOut(BaseModel):
    id: int
    event_type: str
    actor: str
    payload: dict[str, Any]
    prev_hash: str
    record_hash: str
    created_at: datetime


class ConversationSummaryOut(BaseModel):
    id: UUID
    call_id: str
    agent_id: str
    agent_version: str
    customer_id: str
    call_timestamp: datetime
    duration_sec: int
    turn_count: int


class AuditRunSummaryOut(BaseModel):
    id: UUID
    conversation_id: UUID
    call_id: str
    agent_id: str
    agent_version: str
    customer_id: str
    call_timestamp: datetime
    policy_version_id: UUID
    policy_version_number: int | None = None
    execution_mode: str
    status: str
    decision: str | None
    risk_score: float
    deterministic_risk_score: float
    llm_risk_score: float
    det_violation_count: int
    llm_violation_count: int
    disagreement_detected: bool
    det_latency_ms: int
    llm_latency_ms: int
    total_latency_ms: int
    llm_provider: str
    categories: list[str] = Field(default_factory=list)
    max_severity: str | None = None
    created_at: datetime
    completed_at: datetime | None


class AuditRunDetailOut(AuditRunSummaryOut):
    idempotency_key: str
    duration_sec: int
    call_metadata: dict[str, Any]
    consent: dict[str, Any]
    identity_verification: dict[str, Any]
    turns: list[dict[str, Any]]
    disagreement_reason: str | None
    llm_model: str | None
    token_usage: dict[str, Any]
    error_detail: str | None
    overridden_by: str | None
    override_reason: str | None
    hash_chain_valid: bool
    findings: list[AuditFindingOut]
    events: list[AuditEventOut]


class AuditListOut(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AuditRunSummaryOut]


class OverrideRequestIn(BaseModel):
    decision: str = Field(..., pattern="^(PASS|FLAG_FOR_REVIEW|ESCALATE_COMPLIANCE|CRITICAL_BREACH)$")
    reason: str = Field(..., min_length=5, max_length=1000)


class ReplayRequestIn(BaseModel):
    audit_run_ids: list[UUID] = Field(..., min_length=1, max_length=200)
    policy_version_id: UUID | None = None
