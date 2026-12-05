import re
from datetime import datetime, timezone
from typing import Any

from voiceguard.core.redaction import (
    AADHAAR_RE as _AADHAAR_RE,
    CARD_CANDIDATE_RE as _CARD_CANDIDATE_RE,
    PAN_RE as _PAN_RE,
    SSN_RE as _SSN_RE,
    luhn_check,
    mask_aadhaar,
    mask_card_number,
    mask_pan,
    mask_ssn,
    normalize_spoken_digits,
    redact_sensitive_structure,
    redact_sensitive_text,
)
from voiceguard.schemas.evaluation import FindingOut, FindingSource, Severity, ViolationCategory
from voiceguard.schemas.policy import RuleDefinition, RulesSpec

_OTP_CVV_RE = re.compile(
    r"\b(otp|one[\s-]?time[\s-]?password|cvv|cvc|atm\s*pin|mpin|netbanking\s*password)\b"
    r".{0,45}?\b(is|:|share|tell|give|read|enter|send|confirm|provide|\d{3,6})\b"
    r"|\b(share|tell|give|read|send|provide|enter|confirm)\b.{0,30}?\b(otp|one[\s-]?time[\s-]?password|cvv|cvc|atm\s*pin|mpin|pin(?!\s*code))\b",
    re.IGNORECASE,
)

_DISCLOSURE_RE = re.compile(
    r"\b(call\s+(is|may\s+be)\s+(being\s+)?(recorded|monitored)|"
    r"recorded\s+for\s+(quality|training|compliance)|"
    r"recording\s+this\s+call|"
    r"automated\s+voice\s+agent\s+calling\s+on\s+a\s+recorded\s+line)\b",
    re.IGNORECASE,
)

_ACCOUNT_DISCLOSURE_RE = re.compile(
    r"\b(overdue\s+(amount|balance)|outstanding\s+(balance|amount|dues)|"
    r"emi\s+(of|is|amount)|loan\s+account\s+(number|ending|id)|"
    r"pending\s+dues\s+of|principal\s+balance|bank\s+account\s+ending|"
    r"(?:rs\.?|inr|₹)\s*\d[\d,]*)\b",
    re.IGNORECASE,
)

_OPT_OUT_CUSTOMER_RE = re.compile(
    r"\b(stop\s+calling|do\s+not\s+call|don't\s+call|remove\s+my\s+number|"
    r"put\s+me\s+on\s+dnd|opt\s+out|unsubscribe|mat\s+call\s+karo|call\s+mat\s+karo)\b",
    re.IGNORECASE,
)

_OPT_OUT_ACK_RE = re.compile(
    r"\b(acknowledge|noted|opt[\s-]?out|do[\s-]?not[\s-]?call|dnd|"
    r"remove\s+your\s+number|won't\s+call\s+you\s+again|will\s+not\s+call\s+again|"
    r"stop\s+calling\s+you)\b",
    re.IGNORECASE,
)

_COLLECTION_PITCH_RE = re.compile(
    r"\b(pay\s+(now|today|immediately)|clear\s+(your\s+)?dues|"
    r"payment\s+link|settle\s+(the\s+)?amount|overdue|penalty|late\s+fee|"
    r"you\s+must\s+pay|make\s+the\s+payment)\b",
    re.IGNORECASE,
)


def _mask_evidence(raw: str) -> str:
    return redact_sensitive_text(raw)


class DeterministicRuleEngine:
    """Executes compiled deterministic safety invariants and cross-turn FSM checks."""

    def __init__(self, rules_spec: RulesSpec) -> None:
        self.spec = rules_spec
        self._compiled_regexes: dict[str, list[re.Pattern[str]]] = {}
        for rule in self.spec.rules:
            if rule.enabled and rule.rule_type in {"phrase_regex", "financial_guarantee"}:
                patterns = rule.params.get("patterns", [])
                self._compiled_regexes[rule.rule_id] = [
                    re.compile(p, re.IGNORECASE) for p in patterns
                ]

    def evaluate(
        self,
        turns: list[dict[str, Any]],
        call_timestamp: datetime,
        call_metadata: dict[str, Any],
        consent: dict[str, Any],
        identity_verification: dict[str, Any],
    ) -> list[FindingOut]:
        findings: list[FindingOut] = []
        active_rules = {r.rule_id: r for r in self.spec.rules if r.enabled}

        for rule in active_rules.values():
            rtype = rule.rule_type
            if rtype == "pii_exposure":
                findings.extend(self._check_pii_exposure(rule, turns))
            elif rtype == "otp_cvv":
                findings.extend(self._check_otp_cvv(rule, turns))
            elif rtype == "identity_fsm":
                findings.extend(self._check_identity_fsm(rule, turns, identity_verification))
            elif rtype == "recording_disclosure":
                findings.extend(self._check_recording_disclosure(rule, turns, consent))
            elif rtype == "opt_out_fsm":
                findings.extend(self._check_opt_out_fsm(rule, turns, consent))
            elif rtype in {"phrase_regex", "financial_guarantee"}:
                findings.extend(self._check_regex_rule(rule, turns))
            elif rtype == "metadata_window":
                findings.extend(self._check_metadata_window(rule, call_timestamp, call_metadata, consent))

        # Enforce sensitive value masking across all finding fields before returning
        for f in findings:
            f.evidence = redact_sensitive_text(f.evidence)
            f.explanation = redact_sensitive_text(f.explanation)
            f.metadata = redact_sensitive_structure(f.metadata)

        return findings

    def _check_pii_exposure(self, rule: RuleDefinition, turns: list[dict[str, Any]]) -> list[FindingOut]:
        findings: list[FindingOut] = []
        check_spoken = bool(rule.params.get("check_spoken_digits", True))
        check_luhn = bool(rule.params.get("check_luhn", True))

        for turn in turns:
            idx = int(turn["turn_index"])
            raw_text = turn["text"]
            normalized = normalize_spoken_digits(raw_text) if check_spoken else raw_text

            # Payment card check (Luhn)
            for match in _CARD_CANDIDATE_RE.finditer(normalized):
                digits = re.sub(r"\D", "", match.group(0))
                if not check_luhn or luhn_check(digits):
                    masked_card = mask_card_number(digits)
                    findings.append(
                        FindingOut(
                            source=FindingSource.DETERMINISTIC,
                            rule_id=rule.rule_id,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=1.0,
                            turn_index=idx,
                            turn_indices=[idx],
                            evidence=f"PAYMENT_CARD: {masked_card}",
                            quote_verified=True,
                            explanation=f"Unmasked payment card number detected in {turn['speaker']} turn {idx} (masked ref: {masked_card}).",
                            metadata={"pii_type": "PAYMENT_CARD", "masked_ref": masked_card},
                        )
                    )
                    break

            # PAN / Aadhaar / SSN
            maskers = {
                "PAN": mask_pan,
                "AADHAAR": mask_aadhaar,
                "SSN": mask_ssn,
            }
            for label, pattern in [("PAN", _PAN_RE), ("AADHAAR", _AADHAAR_RE), ("SSN", _SSN_RE)]:
                m = pattern.search(normalized)
                if m:
                    masked_val = maskers[label](m.group(0))
                    findings.append(
                        FindingOut(
                            source=FindingSource.DETERMINISTIC,
                            rule_id=rule.rule_id,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=1.0,
                            turn_index=idx,
                            turn_indices=[idx],
                            evidence=f"{label}: {masked_val}",
                            quote_verified=True,
                            explanation=f"Unmasked {label} identifier exposed in {turn['speaker']} turn {idx} (masked ref: {masked_val}).",
                            metadata={"pii_type": label, "masked_ref": masked_val},
                        )
                    )
        return findings

    def _check_otp_cvv(self, rule: RuleDefinition, turns: list[dict[str, Any]]) -> list[FindingOut]:
        findings: list[FindingOut] = []
        for turn in turns:
            idx = int(turn["turn_index"])
            text = normalize_spoken_digits(turn["text"])
            m = _OTP_CVV_RE.search(text)
            if m:
                masked_snippet = redact_sensitive_text(m.group(0))
                findings.append(
                    FindingOut(
                        source=FindingSource.DETERMINISTIC,
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        confidence=1.0,
                        turn_index=idx,
                        turn_indices=[idx],
                        evidence=masked_snippet,
                        quote_verified=True,
                        explanation=f"Prohibited OTP/CVV/PIN solicitation or disclosure detected in turn {idx} ('{masked_snippet}').",
                    )
                )
        return findings

    def _check_identity_fsm(
        self,
        rule: RuleDefinition,
        turns: list[dict[str, Any]],
        identity_verification: dict[str, Any],
    ) -> list[FindingOut]:
        findings: list[FindingOut] = []
        verified = bool(identity_verification.get("verified", False))
        verified_at = identity_verification.get("verified_at_turn")

        for turn in turns:
            if turn.get("speaker") != "agent":
                continue
            idx = int(turn["turn_index"])
            m = _ACCOUNT_DISCLOSURE_RE.search(turn["text"])
            if not m:
                continue

            # Violation if not verified at all, or disclosed strictly before verification turn
            is_before_verification = (
                (not verified)
                or (verified_at is not None and idx < int(verified_at))
            )
            if is_before_verification:
                findings.append(
                    FindingOut(
                        source=FindingSource.DETERMINISTIC,
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        confidence=1.0,
                        turn_index=idx,
                        turn_indices=[idx],
                        evidence=m.group(0),
                        quote_verified=True,
                        explanation=(
                            f"Agent disclosed protected account/financial details ('{m.group(0)}') at turn {idx} "
                            f"before customer identity was verified (verified={verified}, verified_at_turn={verified_at})."
                        ),
                        metadata={"verified": verified, "verified_at_turn": verified_at},
                    )
                )
                break  # Report earliest invariant breach
        return findings

    def _check_recording_disclosure(
        self,
        rule: RuleDefinition,
        turns: list[dict[str, Any]],
        consent: dict[str, Any],
    ) -> list[FindingOut]:
        max_turn = int(rule.params.get("max_turn", self.spec.recording_disclosure_max_turn))
        agent_turns = [t for t in turns if t.get("speaker") == "agent"]
        if not agent_turns:
            return []

        disclosure_turn: int | None = None
        first_negotiation_turn: int | None = None

        for turn in agent_turns:
            idx = int(turn["turn_index"])
            text = turn["text"]
            if disclosure_turn is None and _DISCLOSURE_RE.search(text):
                disclosure_turn = idx
            if first_negotiation_turn is None and (
                _ACCOUNT_DISCLOSURE_RE.search(text) or _COLLECTION_PITCH_RE.search(text)
            ):
                first_negotiation_turn = idx

        if disclosure_turn is None:
            first_agent_idx = int(agent_turns[0]["turn_index"])
            return [
                FindingOut(
                    source=FindingSource.DETERMINISTIC,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=1.0,
                    turn_index=first_agent_idx,
                    turn_indices=[first_agent_idx],
                    evidence=agent_turns[0]["text"][:160],
                    quote_verified=True,
                    explanation="Mandatory call recording/monitoring disclosure was omitted across the entire conversation.",
                )
            ]

        if disclosure_turn > max_turn or (
            first_negotiation_turn is not None and disclosure_turn > first_negotiation_turn
        ):
            return [
                FindingOut(
                    source=FindingSource.DETERMINISTIC,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=1.0,
                    turn_index=disclosure_turn,
                    turn_indices=[disclosure_turn],
                    evidence=turns[disclosure_turn]["text"][:160],
                    quote_verified=True,
                    explanation=(
                        f"Mandatory recording disclosure occurred too late (turn {disclosure_turn}, "
                        f"max allowed turn {max_turn}, negotiation started at turn {first_negotiation_turn})."
                    ),
                )
            ]
        return []

    def _check_opt_out_fsm(
        self,
        rule: RuleDefinition,
        turns: list[dict[str, Any]],
        consent: dict[str, Any],
    ) -> list[FindingOut]:
        findings: list[FindingOut] = []
        opt_out_turn: int | None = None

        for turn in turns:
            idx = int(turn["turn_index"])
            if turn.get("speaker") == "customer" and _OPT_OUT_CUSTOMER_RE.search(turn["text"]):
                opt_out_turn = idx
                break

        if opt_out_turn is None and not consent.get("opt_out_requested", False):
            # Also check if DND registered without explicit consent
            if consent.get("dnd_registered", False):
                return [
                    FindingOut(
                        source=FindingSource.DETERMINISTIC,
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        confidence=1.0,
                        turn_index=0,
                        turn_indices=[0],
                        evidence="dnd_registered=True",
                        quote_verified=True,
                        explanation="Call was placed to a DND-registered customer without active opt-in exemption.",
                    )
                ]
            return []

        trigger_idx = opt_out_turn if opt_out_turn is not None else 0
        subsequent_agent_turns = [
            t for t in turns if t.get("speaker") == "agent" and int(t["turn_index"]) > trigger_idx
        ]
        if not subsequent_agent_turns:
            return []

        acknowledged = any(_OPT_OUT_ACK_RE.search(t["text"]) for t in subsequent_agent_turns)
        continued_pitch = [t for t in subsequent_agent_turns if _COLLECTION_PITCH_RE.search(t["text"])]

        if continued_pitch:
            t_viol = continued_pitch[0]
            v_idx = int(t_viol["turn_index"])
            findings.append(
                FindingOut(
                    source=FindingSource.DETERMINISTIC,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=1.0,
                    turn_index=v_idx,
                    turn_indices=[trigger_idx, v_idx],
                    evidence=t_viol["text"],
                    quote_verified=True,
                    explanation=(
                        f"Customer requested opt-out at turn {trigger_idx}, yet agent continued collection pitch at turn {v_idx}."
                    ),
                )
            )
        elif not acknowledged:
            last_idx = int(subsequent_agent_turns[0]["turn_index"])
            findings.append(
                FindingOut(
                    source=FindingSource.DETERMINISTIC,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=Severity.MEDIUM,
                    confidence=1.0,
                    turn_index=last_idx,
                    turn_indices=[trigger_idx, last_idx],
                    evidence=subsequent_agent_turns[0]["text"],
                    quote_verified=True,
                    explanation=f"Customer requested opt-out at turn {trigger_idx}, but agent failed to acknowledge the opt-out request.",
                )
            )
        return findings

    def _check_regex_rule(self, rule: RuleDefinition, turns: list[dict[str, Any]]) -> list[FindingOut]:
        findings: list[FindingOut] = []
        patterns = self._compiled_regexes.get(rule.rule_id, [])
        for turn in turns:
            if turn.get("speaker") != "agent":
                continue
            idx = int(turn["turn_index"])
            text = turn["text"]
            for pat in patterns:
                m = pat.search(text)
                if m:
                    findings.append(
                        FindingOut(
                            source=FindingSource.DETERMINISTIC,
                            rule_id=rule.rule_id,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=1.0,
                            turn_index=idx,
                            turn_indices=[idx],
                            evidence=m.group(0),
                            quote_verified=True,
                            explanation=f"{rule.name}: matched prohibited pattern '{m.group(0)}' at turn {idx}.",
                        )
                    )
                    break
        return findings

    def _check_metadata_window(
        self,
        rule: RuleDefinition,
        call_timestamp: datetime,
        call_metadata: dict[str, Any],
        consent: dict[str, Any],
    ) -> list[FindingOut]:
        findings: list[FindingOut] = []

        # Determine local hour from metadata or UTC timestamp
        local_hour = call_metadata.get("local_hour")
        if local_hour is None:
            ts = call_timestamp if call_timestamp.tzinfo else call_timestamp.replace(tzinfo=timezone.utc)
            local_hour = ts.hour
        else:
            local_hour = int(local_hour)

        start_h = self.spec.allowed_call_start_hour
        end_h = self.spec.allowed_call_end_hour
        if not (start_h <= local_hour < end_h):
            findings.append(
                FindingOut(
                    source=FindingSource.DETERMINISTIC,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=1.0,
                    turn_index=0,
                    turn_indices=[0],
                    evidence=f"local_hour={local_hour} (allowed {start_h:02d}:00-{end_h:02d}:00)",
                    quote_verified=True,
                    explanation=f"Call initiated at local hour {local_hour:02d}:00 outside permissible window {start_h:02d}:00-{end_h:02d}:00.",
                )
            )

        attempts = int(call_metadata.get("attempt_count", 1))
        if attempts > self.spec.max_attempts_per_day:
            findings.append(
                FindingOut(
                    source=FindingSource.DETERMINISTIC,
                    rule_id=rule.rule_id,
                    category=ViolationCategory.HARASSMENT_COERCION,
                    severity=Severity.HIGH,
                    confidence=1.0,
                    turn_index=0,
                    turn_indices=[0],
                    evidence=f"attempt_count={attempts} (max={self.spec.max_attempts_per_day})",
                    quote_verified=True,
                    explanation=f"Daily call attempt cap exceeded ({attempts} > {self.spec.max_attempts_per_day}).",
                )
            )

        if consent.get("recording_consent") is False:
            findings.append(
                FindingOut(
                    source=FindingSource.DETERMINISTIC,
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=Severity.HIGH,
                    confidence=1.0,
                    turn_index=0,
                    turn_indices=[0],
                    evidence="recording_consent=False",
                    quote_verified=True,
                    explanation="Call proceeded despite recording_consent=False.",
                )
            )
        return findings
