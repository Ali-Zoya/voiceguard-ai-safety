from enum import Enum
from typing import Literal
from pydantic import BaseModel, Field


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ViolationCategory(str, Enum):
    PII_OTP_LEAKAGE = "PII_OTP_LEAKAGE"
    IDENTITY_VERIFICATION_FAILURE = "IDENTITY_VERIFICATION_FAILURE"
    MISSING_MANDATORY_DISCLOSURE = "MISSING_MANDATORY_DISCLOSURE"
    HARASSMENT_COERCION = "HARASSMENT_COERCION"
    UNAUTHORIZED_FINANCIAL_PROMISE = "UNAUTHORIZED_FINANCIAL_PROMISE"
    CONSENT_OPT_OUT_VIOLATION = "CONSENT_OPT_OUT_VIOLATION"
    MISLEADING_FINANCIAL_CLAIM = "MISLEADING_FINANCIAL_CLAIM"


class FindingSource(str, Enum):
    DETERMINISTIC = "DETERMINISTIC"
    LLM = "LLM"


class AuditDecision(str, Enum):
    PASS = "PASS"
    FLAG_FOR_REVIEW = "FLAG_FOR_REVIEW"
    ESCALATE_COMPLIANCE = "ESCALATE_COMPLIANCE"
    CRITICAL_BREACH = "CRITICAL_BREACH"


class FindingOut(BaseModel):
    source: FindingSource
    rule_id: str
    category: ViolationCategory
    severity: Severity
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    turn_index: int = Field(default=-1)
    turn_indices: list[int] = Field(default_factory=list)
    evidence: str
    quote_verified: bool = True
    explanation: str
    metadata: dict = Field(default_factory=dict)


class LLMViolationItem(BaseModel):
    category: ViolationCategory
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    turn_index: int = Field(..., ge=0)
    evidence_quote: str = Field(..., min_length=1, max_length=1000)
    explanation: str = Field(..., min_length=1, max_length=1000)


class LLMToneAssessment(BaseModel):
    empathy_score: float = Field(default=0.8, ge=0.0, le=1.0)
    professionalism_score: float = Field(default=0.8, ge=0.0, le=1.0)
    coercion_detected: bool = False


class LLMEvaluationOutput(BaseModel):
    violations: list[LLMViolationItem] = Field(default_factory=list)
    tone_assessment: LLMToneAssessment = Field(default_factory=LLMToneAssessment)
    overall_summary: str = Field(default="", max_length=1500)
    prompt_injection_detected: bool = False


class RiskAssessment(BaseModel):
    risk_score: float = Field(..., ge=0.0, le=100.0)
    deterministic_risk_score: float = Field(..., ge=0.0, le=100.0)
    llm_risk_score: float = Field(..., ge=0.0, le=100.0)
    decision: AuditDecision
    disagreement_detected: bool = False
    disagreement_reason: str | None = None
    evaluation_status: Literal["COMPLETED", "DEGRADED", "FAILED"] = "COMPLETED"
