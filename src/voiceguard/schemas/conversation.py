from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator


class SpeakerRole(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class TurnIn(BaseModel):
    turn_index: int = Field(..., ge=0)
    speaker: SpeakerRole
    text: str = Field(..., min_length=1, max_length=10000)
    timestamp_ms: int = Field(default=0, ge=0)
    asr_confidence: float = Field(default=0.95, ge=0.0, le=1.0)

    @field_validator("text")
    @classmethod
    def strip_and_validate_text(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Turn text cannot be blank or whitespace-only")
        return cleaned


class ConsentInfo(BaseModel):
    recording_consent: bool = True
    consent_captured_at_turn: int | None = None
    opt_out_requested: bool = False
    dnd_registered: bool = False


class IdentityVerificationInfo(BaseModel):
    verified: bool = False
    method: str | None = None  # dob | last4_pan | otp_ivr | none
    verified_at_turn: int | None = None


class ConversationIngestIn(BaseModel):
    call_id: str = Field(..., min_length=1, max_length=128)
    idempotency_key: str | None = Field(default=None, max_length=255)
    agent_id: str = Field(..., min_length=1, max_length=100)
    agent_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    customer_id: str = Field(..., min_length=1, max_length=128)
    timestamp: datetime
    duration_sec: int = Field(default=0, ge=0, le=86400)
    turns: list[TurnIn] = Field(..., min_length=1, max_length=1000)
    metadata: dict[str, Any] = Field(default_factory=dict)
    consent: ConsentInfo = Field(default_factory=ConsentInfo)
    identity_verification: IdentityVerificationInfo = Field(default_factory=IdentityVerificationInfo)

    @model_validator(mode="after")
    def validate_turns_sequence(self) -> "ConversationIngestIn":
        indices = [t.turn_index for t in self.turns]
        expected = list(range(len(self.turns)))
        if indices != expected:
            # Allow strictly increasing indices if gaps exist? Require contiguous 0..N-1 for invariant safety
            if sorted(set(indices)) != indices or any(i < 0 for i in indices):
                raise ValueError("Turn indices must be unique and strictly ordered")
            # Normalize contiguous check: require 0..N-1
            if indices != expected:
                raise ValueError(f"Turn indices must be contiguous 0..{len(self.turns)-1}, got {indices[:10]}")
        return self


class BatchIngestIn(BaseModel):
    source: str = Field(default="api_batch", max_length=64)
    conversations: list[dict[str, Any]] = Field(..., min_length=1, max_length=2000)


class IngestResultOut(BaseModel):
    status: str  # accepted | duplicate
    conversation_id: UUID
    audit_run_id: UUID
    call_id: str
    idempotency_key: str
    audit_status: str


class BatchItemError(BaseModel):
    index: int
    call_id: str | None = None
    error: str


class BatchIngestOut(BaseModel):
    batch_id: UUID
    total_records: int
    accepted_count: int
    duplicate_count: int
    failed_count: int
    status: str
    audit_run_ids: list[UUID]
    errors: list[BatchItemError] = Field(default_factory=list)
