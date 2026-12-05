from voiceguard.schemas.evaluation import (
    AuditDecision,
    FindingOut,
    FindingSource,
    RiskAssessment,
    Severity,
)
from voiceguard.schemas.policy import RiskConfig

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.LOW: 10.0,
    Severity.MEDIUM: 25.0,
    Severity.HIGH: 50.0,
    Severity.CRITICAL: 90.0,
}


class RiskClassificationEngine:
    """
    Combines deterministic and grounded LLM findings into a bounded [0, 100] risk score
    and compliance decision with strict deterministic precedence and fail-safe degradation.

    Scoring Formula:
    1. Deterministic Score = min(100, sum(SEVERITY_WEIGHT[f.severity] for f in det_findings))
    2. LLM Score = min(100, sum(SEVERITY_WEIGHT[f.severity] * f.confidence for f in grounded_llm_findings))
    3. Combined Raw Score = deduplicate overlapping (category, turn_index) taking
       max(det_weight, llm_weight * confidence), summing unique contributions, capped at 100.0.
    4. Deterministic Precedence Floors:
       - Any CRITICAL deterministic finding -> risk_score >= 90.0 and CRITICAL_BREACH.
       - Any HIGH deterministic finding -> risk_score >= 55.0 and >= ESCALATE_COMPLIANCE.
    5. Fail-Safe Evaluation Invariant:
       - If LLM failed/timed out (llm_failed=True), status='DEGRADED', risk_score >= 35.0,
         and decision can NEVER be PASS (minimum FLAG_FOR_REVIEW).
    """

    def evaluate(
        self,
        det_findings: list[FindingOut],
        llm_findings: list[FindingOut],
        risk_config: RiskConfig,
        llm_failed: bool = False,
    ) -> RiskAssessment:
        grounded_llm = [f for f in llm_findings if f.quote_verified]

        det_score = min(
            100.0,
            sum(SEVERITY_WEIGHTS[f.severity] for f in det_findings),
        )
        llm_score = min(
            100.0,
            sum(SEVERITY_WEIGHTS[f.severity] * f.confidence for f in grounded_llm),
        )

        # Deduplicate overlapping (category, turn_index) contributions so a single event isn't double-counted excessively
        bucket_contributions: dict[tuple[str, int], float] = {}
        for f in det_findings:
            key = (f.category.value, f.turn_index)
            w = SEVERITY_WEIGHTS[f.severity]
            bucket_contributions[key] = max(bucket_contributions.get(key, 0.0), w)

        for f in grounded_llm:
            key = (f.category.value, f.turn_index)
            w = SEVERITY_WEIGHTS[f.severity] * f.confidence
            bucket_contributions[key] = max(bucket_contributions.get(key, 0.0), w)

        combined_score = min(100.0, round(sum(bucket_contributions.values()), 2))

        has_det_critical = any(f.severity == Severity.CRITICAL for f in det_findings)
        has_det_high = any(f.severity == Severity.HIGH for f in det_findings)

        if has_det_critical:
            combined_score = max(combined_score, 90.0)
        elif has_det_high:
            combined_score = max(combined_score, 55.0)

        if llm_failed:
            combined_score = max(combined_score, 35.0)

        # Map score to decision
        if combined_score > risk_config.escalate_max_score:
            decision = AuditDecision.CRITICAL_BREACH
        elif combined_score > risk_config.flag_max_score:
            decision = AuditDecision.ESCALATE_COMPLIANCE
        elif combined_score > risk_config.pass_max_score:
            decision = AuditDecision.FLAG_FOR_REVIEW
        else:
            decision = AuditDecision.PASS

        # Enforce strict deterministic precedence on decision
        if has_det_critical:
            decision = AuditDecision.CRITICAL_BREACH
        elif has_det_high and decision in {AuditDecision.PASS, AuditDecision.FLAG_FOR_REVIEW}:
            decision = AuditDecision.ESCALATE_COMPLIANCE

        # Enforce fail-safe: failed LLM evaluation can NEVER be marked PASS
        eval_status = "COMPLETED"
        if llm_failed:
            eval_status = "DEGRADED"
            if decision == AuditDecision.PASS:
                decision = AuditDecision.FLAG_FOR_REVIEW

        # Detect Rule vs LLM disagreement
        disagreement = False
        disagreement_reason = None
        if not llm_failed and risk_config.execution_mode != "RULE_ONLY":
            if (has_det_critical or has_det_high) and len(grounded_llm) == 0:
                disagreement = True
                disagreement_reason = (
                    "Deterministic engine flagged HIGH/CRITICAL breach while LLM reported zero grounded violations."
                )
            elif len(det_findings) == 0 and llm_score >= 45.0:
                disagreement = True
                disagreement_reason = (
                    "LLM detected high-severity contextual violations not caught by deterministic rules."
                )

        return RiskAssessment(
            risk_score=round(combined_score, 2),
            deterministic_risk_score=round(det_score, 2),
            llm_risk_score=round(llm_score, 2),
            decision=decision,
            disagreement_detected=disagreement,
            disagreement_reason=disagreement_reason,
            evaluation_status=eval_status,
        )
