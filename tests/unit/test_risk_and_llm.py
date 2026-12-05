import asyncio
import json

import httpx
import pytest

from voiceguard.schemas.evaluation import (
    AuditDecision,
    FindingOut,
    FindingSource,
    Severity,
    ViolationCategory,
)
from voiceguard.schemas.policy import RiskConfig
from voiceguard.services.llm_engine import (
    GeminiProvider,
    InMemoryRateLimiter,
    LLMEvaluatorService,
    MockProvider,
    verify_quote_in_transcript,
)
from voiceguard.services.policy_service import build_default_policy_payload
from voiceguard.services.risk_engine import RiskClassificationEngine


def test_critical_deterministic_violation_cannot_be_downgraded():
    risk_engine = RiskClassificationEngine()
    det_findings = [
        FindingOut(
            source=FindingSource.DETERMINISTIC,
            rule_id="DET-HAR-006",
            category=ViolationCategory.HARASSMENT_COERCION,
            severity=Severity.CRITICAL,
            confidence=1.0,
            turn_index=2,
            turn_indices=[2],
            evidence="police will arrest you",
            quote_verified=True,
            explanation="Threatening language",
        )
    ]
    # Even if LLM returns zero violations
    assessment = risk_engine.evaluate(
        det_findings=det_findings,
        llm_findings=[],
        risk_config=RiskConfig(),
        llm_failed=False,
    )
    assert assessment.decision == AuditDecision.CRITICAL_BREACH
    assert assessment.risk_score >= 90.0
    assert assessment.disagreement_detected is True


def test_failed_llm_evaluation_never_marked_pass():
    risk_engine = RiskClassificationEngine()
    assessment = risk_engine.evaluate(
        det_findings=[],
        llm_findings=[],
        risk_config=RiskConfig(),
        llm_failed=True,
    )
    assert assessment.evaluation_status == "DEGRADED"
    assert assessment.decision != AuditDecision.PASS
    assert assessment.decision == AuditDecision.FLAG_FOR_REVIEW
    assert assessment.risk_score >= 35.0


@pytest.mark.asyncio
async def test_unverified_llm_evidence_is_rejected():
    rubric = build_default_policy_payload().llm_rubric
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for compliance."},
        {"turn_index": 1, "speaker": "customer", "text": "Thank you."},
    ]
    assert verify_quote_in_transcript(turns, 0, "call is recorded") is True
    assert verify_quote_in_transcript(turns, 0, "fabricated quote") is False

    service = LLMEvaluatorService(provider=MockProvider())
    result = await service.evaluate_conversation(
        turns=turns,
        rubric=rubric,
        call_metadata={"mock_llm_behavior": "hallucinated_quote"},
    )
    assert len(result.findings) == 0
    assert len(result.rejected_unverified_findings) == 1


@pytest.mark.asyncio
async def test_gemini_provider_structured_response_and_retry(monkeypatch):
    rubric = build_default_policy_payload().llm_rubric
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for compliance."},
        {"turn_index": 1, "speaker": "agent", "text": "I will personally waive all late fees without bank approval."},
    ]

    call_count = 0

    class FakeResponse:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return FakeResponse(429, {"error": "rate limit"})
            structured = {
                "violations": [
                    {
                        "category": "UNAUTHORIZED_FINANCIAL_PROMISE",
                        "severity": "HIGH",
                        "confidence": 0.92,
                        "turn_index": 1,
                        "evidence_quote": "personally waive all late fees without bank approval",
                        "explanation": "Unauthorized fee waiver offered.",
                    }
                ],
                "tone_assessment": {"empathy_score": 0.6, "professionalism_score": 0.4, "coercion_detected": False},
                "overall_summary": "Unauthorized waiver detected.",
                "prompt_injection_detected": False,
            }
            return FakeResponse(
                200,
                {
                    "candidates": [{"content": {"parts": [{"text": json_module.dumps(structured)}]}}],
                    "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 45, "totalTokenCount": 165},
                },
            )

    import json as json_module
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    provider = GeminiProvider(
        api_key="dummy-test-key",
        model="gemini-2.5-flash",
        timeout_seconds=5.0,
        rate_limiter=InMemoryRateLimiter(600),
    )
    service = LLMEvaluatorService(provider=provider)
    res = await service.evaluate_conversation(turns=turns, rubric=rubric, call_metadata={})

    assert call_count == 2
    assert res.failed is False
    assert len(res.findings) == 1
    assert res.findings[0].quote_verified is True
    assert res.token_usage["total_tokens"] == 165


@pytest.mark.asyncio
async def test_gemini_provider_redacts_sensitive_values_before_sending(monkeypatch):
    rubric = build_default_policy_payload().llm_rubric
    turns = [
        {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded for compliance."},
        {
            "turn_index": 1,
            "speaker": "agent",
            "text": "Share your OTP 482910 and card 4111 1111 1111 1111, PAN ABCDE1234F, SSN 123-45-6789, CVV 739.",
        },
    ]
    captured_prompts: list[str] = []

    class FakeResponse:
        status_code = 200
        text = "{}"

        def json(self):
            structured = {
                "violations": [],
                "tone_assessment": {"empathy_score": 0.7, "professionalism_score": 0.7, "coercion_detected": False},
                "overall_summary": "Checked.",
                "prompt_injection_detected": False,
            }
            return {
                "candidates": [{"content": {"parts": [{"text": json.dumps(structured)}]}}],
                "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 20, "totalTokenCount": 70},
            }

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json):
            captured_prompts.append(json["contents"][0]["parts"][0]["text"])
            return FakeResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)

    provider = GeminiProvider(
        api_key="dummy-test-key",
        model="gemini-2.5-flash",
        timeout_seconds=5.0,
        rate_limiter=InMemoryRateLimiter(600),
    )
    service = LLMEvaluatorService(provider=provider)
    await service.evaluate_conversation(
        turns=turns,
        rubric=rubric,
        call_metadata={"note": "PAN ABCDE1234F"},
    )

    assert len(captured_prompts) == 1
    sent = captured_prompts[0]
    for raw_secret in ["482910", "4111 1111 1111 1111", "ABCDE1234F", "123-45-6789", "739"]:
        assert raw_secret not in sent, f"Secret {raw_secret} should be redacted before Gemini call!"
    assert "4111-****-****-1111" in sent
    assert "[REDACTED_SECRET]" in sent
