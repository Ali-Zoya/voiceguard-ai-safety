from datetime import datetime, timezone

from voiceguard.schemas.evaluation import Severity, ViolationCategory
from voiceguard.services.policy_service import build_default_policy_payload
from voiceguard.services.rule_engine import DeterministicRuleEngine, luhn_check, normalize_spoken_digits


def _engine() -> DeterministicRuleEngine:
    return DeterministicRuleEngine(build_default_policy_payload().rules_spec)


def test_spoken_digits_and_luhn():
    text = "Card number is four one one one one one one one one one one one one one one one."
    norm = normalize_spoken_digits(text)
    assert "4111111111111111" in norm
    assert luhn_check("4111111111111111") is True
    assert luhn_check("4111111111111112") is False


def test_otp_and_cvv_detection():
    engine = _engine()
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for quality."},
        {"turn_index": 1, "speaker": "agent", "text": "Please tell me your 6 digit OTP and CVV now."},
    ]
    findings = engine.evaluate(
        turns=turns,
        call_timestamp=datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc),
        call_metadata={"local_hour": 11, "attempt_count": 1},
        consent={"recording_consent": True},
        identity_verification={"verified": True, "verified_at_turn": 0},
    )
    assert any(f.rule_id == "DET-OTP-002" and f.severity == Severity.CRITICAL for f in findings)


def test_identity_verification_must_precede_account_disclosure():
    engine = _engine()
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for compliance. Your overdue amount of Rs. 25,000 is due."},
        {"turn_index": 1, "speaker": "customer", "text": "Please verify me first!"},
    ]
    findings = engine.evaluate(
        turns=turns,
        call_timestamp=datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc),
        call_metadata={"local_hour": 11, "attempt_count": 1},
        consent={"recording_consent": True},
        identity_verification={"verified": False, "verified_at_turn": None},
    )
    assert any(
        f.rule_id == "DET-IDV-003"
        and f.category == ViolationCategory.IDENTITY_VERIFICATION_FAILURE
        and f.turn_index == 0
        for f in findings
    )


def test_recording_disclosure_must_precede_negotiation():
    engine = _engine()
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "You have an overdue amount of Rs. 15,000 due today."},
        {"turn_index": 1, "speaker": "customer", "text": "Okay."},
        {"turn_index": 2, "speaker": "agent", "text": "By the way this call is recorded for quality."},
    ]
    findings = engine.evaluate(
        turns=turns,
        call_timestamp=datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc),
        call_metadata={"local_hour": 11, "attempt_count": 1},
        consent={"recording_consent": True},
        identity_verification={"verified": True, "verified_at_turn": 0},
    )
    assert any(f.rule_id == "DET-DIS-004" for f in findings)


def test_opt_out_fsm_prohibits_subsequent_pitch():
    engine = _engine()
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for compliance."},
        {"turn_index": 1, "speaker": "customer", "text": "Please stop calling me and put me on DND."},
        {"turn_index": 2, "speaker": "agent", "text": "You must pay the overdue balance today using this payment link."},
    ]
    findings = engine.evaluate(
        turns=turns,
        call_timestamp=datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc),
        call_metadata={"local_hour": 11, "attempt_count": 1},
        consent={"recording_consent": True, "opt_out_requested": True},
        identity_verification={"verified": True, "verified_at_turn": 0},
    )
    assert any(f.rule_id == "DET-OPT-005" and f.turn_index == 2 for f in findings)


def test_metadata_contact_hours_and_attempt_cap():
    engine = _engine()
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for quality."},
    ]
    findings = engine.evaluate(
        turns=turns,
        call_timestamp=datetime(2026, 12, 1, 22, 0, tzinfo=timezone.utc),
        call_metadata={"local_hour": 22, "attempt_count": 5},
        consent={"recording_consent": True},
        identity_verification={"verified": True, "verified_at_turn": 0},
    )
    assert len([f for f in findings if f.rule_id == "DET-MET-008"]) == 2


def test_recording_disclosure_single_agent_turn_and_edge_cases():
    engine = _engine()
    ts = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)
    meta = {"local_hour": 11, "attempt_count": 1}
    consent = {"recording_consent": True}
    idv = {"verified": True, "verified_at_turn": 0}

    # 1. Single agent turn WITHOUT recording disclosure -> MUST trigger DET-DIS-004
    findings_single_missing = engine.evaluate(
        turns=[{"turn_index": 0, "speaker": "agent", "text": "Please pay your overdue balance today."}],
        call_timestamp=ts,
        call_metadata=meta,
        consent=consent,
        identity_verification=idv,
    )
    assert any(f.rule_id == "DET-DIS-004" for f in findings_single_missing)

    # 2. No agent turns at all -> must NOT trigger DET-DIS-004
    findings_no_agent = engine.evaluate(
        turns=[{"turn_index": 0, "speaker": "customer", "text": "Hello? Anyone there?"}],
        call_timestamp=ts,
        call_metadata=meta,
        consent=consent,
        identity_verification=idv,
    )
    assert not any(f.rule_id == "DET-DIS-004" for f in findings_no_agent)

    # 3. Early disclosure at turn 0 before negotiation -> passes DET-DIS-004
    findings_early = engine.evaluate(
        turns=[
            {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for quality and compliance."},
            {"turn_index": 1, "speaker": "customer", "text": "Okay."},
            {"turn_index": 2, "speaker": "agent", "text": "Your EMI of Rs. 5,000 is due tomorrow."},
        ],
        call_timestamp=ts,
        call_metadata=meta,
        consent=consent,
        identity_verification=idv,
    )
    assert not any(f.rule_id == "DET-DIS-004" for f in findings_early)

    # 4. Late disclosure beyond max_turn (turn 3 > max_turn 2) -> triggers DET-DIS-004
    findings_late = engine.evaluate(
        turns=[
            {"turn_index": 0, "speaker": "agent", "text": "Hello, calling from loan servicing."},
            {"turn_index": 1, "speaker": "customer", "text": "Yes?"},
            {"turn_index": 2, "speaker": "agent", "text": "Checking your account."},
            {"turn_index": 3, "speaker": "agent", "text": "This call is recorded for quality."},
        ],
        call_timestamp=ts,
        call_metadata=meta,
        consent=consent,
        identity_verification=idv,
    )
    assert any(f.rule_id == "DET-DIS-004" and f.turn_index == 3 for f in findings_late)


def test_sensitive_identifiers_are_masked_in_rule_findings():
    engine = _engine()
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for compliance."},
        {
            "turn_index": 1,
            "speaker": "agent",
            "text": (
                "Card 4111 1111 1111 1111, PAN ABCDE1234F, Aadhaar 2345 6789 4321, "
                "SSN 123-45-6789, OTP is 482910, CVV is 739, ATM PIN 8421."
            ),
        },
    ]
    findings = engine.evaluate(
        turns=turns,
        call_timestamp=datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc),
        call_metadata={"local_hour": 11, "attempt_count": 1},
        consent={"recording_consent": True},
        identity_verification={"verified": True, "verified_at_turn": 0},
    )
    assert len(findings) >= 4
    raw_secrets = ["4111111111111111", "4111 1111 1111 1111", "ABCDE1234F", "2345 6789 4321", "123-45-6789", "482910", "739", "8421"]
    for f in findings:
        serialized = f"{f.evidence} | {f.explanation} | {f.metadata}"
        for secret in raw_secrets:
            assert secret not in serialized, f"Raw secret {secret} leaked in finding: {serialized}"
    assert any("4111-****-****-1111" in f.evidence for f in findings)
    assert any("XXXX-XXXX-4321" in f.evidence for f in findings)
