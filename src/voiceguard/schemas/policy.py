from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field

from voiceguard.schemas.evaluation import Severity, ViolationCategory


class RuleDefinition(BaseModel):
    rule_id: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    category: ViolationCategory
    severity: Severity
    enabled: bool = True
    rule_type: str = Field(..., description="pii_exposure | otp_cvv | identity_fsm | recording_disclosure | opt_out_fsm | phrase_regex | financial_guarantee | metadata_window")
    description: str = ""
    params: dict[str, Any] = Field(default_factory=dict)


class RulesSpec(BaseModel):
    rules: list[RuleDefinition] = Field(default_factory=list)
    allowed_call_start_hour: int = Field(default=8, ge=0, le=23)
    allowed_call_end_hour: int = Field(default=19, ge=0, le=23)
    max_attempts_per_day: int = Field(default=3, ge=1, le=20)
    recording_disclosure_max_turn: int = Field(default=2, ge=0, le=10)


class LLMRubricConfig(BaseModel):
    system_instruction: str
    focus_categories: list[ViolationCategory]
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    min_confidence_threshold: float = Field(default=0.55, ge=0.0, le=1.0)


class RiskConfig(BaseModel):
    execution_mode: str = "HYBRID_FULL"  # HYBRID_FULL | RISK_TIERED | RULE_ONLY
    llm_sample_rate: float = Field(default=0.2, ge=0.0, le=1.0)
    pass_max_score: float = 19.99
    flag_max_score: float = 49.99
    escalate_max_score: float = 79.99


class PolicyVersionCreateIn(BaseModel):
    rules_spec: RulesSpec
    llm_rubric: LLMRubricConfig
    risk_config: RiskConfig = Field(default_factory=RiskConfig)
    activate: bool = True


class PolicyCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    domain: str = Field(default="financial_collections", max_length=80)
    description: str = ""
    rules_spec: RulesSpec
    llm_rubric: LLMRubricConfig
    risk_config: RiskConfig = Field(default_factory=RiskConfig)
    activate: bool = True


class RulePatchItem(BaseModel):
    rule_id: str
    enabled: bool | None = None
    severity: Severity | None = None


class PolicyQuickUpdateIn(BaseModel):
    rule_updates: list[RulePatchItem] = Field(default_factory=list)
    execution_mode: str | None = None
    allowed_call_start_hour: int | None = Field(default=None, ge=0, le=23)
    allowed_call_end_hour: int | None = Field(default=None, ge=0, le=23)


class PolicyVersionOut(BaseModel):
    id: UUID
    policy_id: UUID
    version_number: int
    is_active: bool
    rules_spec: RulesSpec
    llm_rubric: LLMRubricConfig
    risk_config: RiskConfig
    spec_checksum: str
    created_by: str
    created_at: datetime


class PolicyOut(BaseModel):
    id: UUID
    name: str
    domain: str
    description: str
    created_at: datetime
    active_version: PolicyVersionOut | None = None
    versions: list[PolicyVersionOut] = Field(default_factory=list)
