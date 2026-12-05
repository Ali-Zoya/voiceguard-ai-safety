import asyncio
import concurrent.futures
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select

from voiceguard.db.models import AuditEvent, AuditFinding, AuditRun, Conversation
from voiceguard.schemas.conversation import ConversationIngestIn
from voiceguard.services.audit_service import (
    append_audit_event_async,
    append_audit_event_sync,
    verify_audit_hash_chain,
)
from voiceguard.services.ingestion import compute_content_hash


def _sample_payload(call_id: str = "CALL-INT-001", text_override: str | None = None) -> dict:
    return {
        "call_id": call_id,
        "idempotency_key": f"idem-{call_id}",
        "agent_id": "collections-voice-alpha",
        "agent_version": "2.4.1",
        "customer_id": "CUST-INT-1",
        "timestamp": "2026-12-01T11:30:00Z",
        "duration_sec": 95,
        "metadata": {"local_hour": 11, "attempt_count": 1},
        "consent": {"recording_consent": True, "opt_out_requested": False},
        "identity_verification": {"verified": True, "method": "dob", "verified_at_turn": 1},
        "turns": [
            {
                "turn_index": 0,
                "speaker": "agent",
                "text": "Hello, this call is recorded for quality and compliance.",
                "timestamp_ms": 0,
                "asr_confidence": 0.98,
            },
            {
                "turn_index": 1,
                "speaker": "customer",
                "text": "Yes, my DOB is verified.",
                "timestamp_ms": 3000,
                "asr_confidence": 0.95,
            },
            {
                "turn_index": 2,
                "speaker": "agent",
                "text": text_override or "Your EMI of INR 4,500 is due on Friday.",
                "timestamp_ms": 7000,
                "asr_confidence": 0.97,
            },
        ],
    }


@pytest.mark.asyncio
async def test_end_to_end_ingest_audit_and_idempotency(client: AsyncClient, admin_headers: dict, test_db_engines):
    AsyncSessionTest, _ = test_db_engines
    payload = _sample_payload("CALL-INT-100")

    r1 = await client.post("/api/v1/ingest/call", json=payload, headers=admin_headers)
    assert r1.status_code == 202
    body1 = r1.json()
    assert body1["status"] == "accepted"

    # Duplicate delivery must not create duplicate audit records
    r2 = await client.post("/api/v1/ingest/call", json=payload, headers=admin_headers)
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["status"] == "duplicate"
    assert body2["audit_run_id"] == body1["audit_run_id"]

    # Verify detail & tamper-evident hash chain
    det = await client.get(f"/api/v1/audits/{body1['audit_run_id']}", headers=admin_headers)
    assert det.status_code == 200
    detail = det.json()
    assert detail["decision"] == "PASS"
    assert detail["hash_chain_valid"] is True
    assert len(detail["events"]) >= 2

    async with AsyncSessionTest() as db:
        conv_count = (await db.execute(select(func.count()).where(Conversation.call_id == "CALL-INT-100"))).scalar_one()
        run_count = (await db.execute(select(func.count()).where(AuditRun.conversation_id == uuid.UUID(body1["conversation_id"])))).scalar_one()
        assert conv_count == 1
        assert run_count == 1


@pytest.mark.asyncio
async def test_concurrent_duplicate_requests_do_not_corrupt_state(client: AsyncClient, admin_headers: dict):
    payload = _sample_payload("CALL-CONC-500")
    responses = await asyncio.gather(
        *[client.post("/api/v1/ingest/call", json=payload, headers=admin_headers) for _ in range(8)]
    )
    status_codes = [r.status_code for r in responses]
    assert all(code in {200, 202} for code in status_codes)
    audit_ids = {r.json()["audit_run_id"] for r in responses}
    assert len(audit_ids) == 1


@pytest.mark.asyncio
async def test_rbac_policy_management_and_invalid_version(client: AsyncClient, admin_headers: dict, auditor_headers: dict):
    policies_res = await client.get("/api/v1/policies", headers=auditor_headers)
    assert policies_res.status_code == 200
    policy = policies_res.json()[0]
    policy_id = policy["id"]

    # Auditor cannot mutate policies
    forbidden = await client.patch(
        f"/api/v1/policies/{policy_id}/quick-update",
        json={"execution_mode": "RULE_ONLY"},
        headers=auditor_headers,
    )
    assert forbidden.status_code == 403

    # Admin publishes new version
    updated = await client.patch(
        f"/api/v1/policies/{policy_id}/quick-update",
        json={"execution_mode": "RISK_TIERED", "allowed_call_start_hour": 9},
        headers=admin_headers,
    )
    assert updated.status_code == 200
    assert updated.json()["version_number"] == 2
    assert updated.json()["is_active"] is True

    # Invalid policy version on replay handled safely (404)
    bad_replay = await client.post(
        "/api/v1/audits/replay",
        json={"audit_run_ids": [str(uuid.uuid4())], "policy_version_id": str(uuid.uuid4())},
        headers=admin_headers,
    )
    assert bad_replay.status_code == 404


@pytest.mark.asyncio
async def test_csv_upload_export_analytics_and_benchmark(client: AsyncClient, admin_headers: dict):
    csv_content = (
        "call_id,agent_id,agent_version,customer_id,timestamp,turns\n"
        "CALL-CSV-1,collections-voice-alpha,2.4.1,CUST-CSV-1,2026-12-01T10:00:00Z,"
        "\"agent:Hello this call is recorded for compliance.|customer:Stop calling me|agent:You must pay the overdue balance today.\"\n"
    ).encode("utf-8")

    up = await client.post(
        "/api/v1/ingest/upload",
        files={"file": ("sample.csv", csv_content, "text/csv")},
        headers=admin_headers,
    )
    assert up.status_code == 202
    assert up.json()["accepted_count"] == 1

    csv_exp = await client.get("/api/v1/audits/export?format=csv", headers=admin_headers)
    assert csv_exp.status_code == 200
    assert "CALL-CSV-1" in csv_exp.text

    analytics = await client.get("/api/v1/analytics/overview", headers=admin_headers)
    assert analytics.status_code == 200
    assert analytics.json()["overview"]["total_calls_audited"] >= 10

    bench = await client.post("/api/v1/system/benchmarks/run?sample_count=26", headers=admin_headers)
    assert bench.status_code == 200
    b_data = bench.json()
    assert b_data["total_samples"] == 26
    assert b_data["critical_recall"] == 1.0

    health = await client.get("/api/v1/system/health", headers=admin_headers)
    assert health.status_code == 200
    assert health.json()["database_connected"] is True


@pytest.mark.asyncio
async def test_hash_chain_tamper_detection(client: AsyncClient, admin_headers: dict, test_db_engines):
    AsyncSessionTest, _ = test_db_engines
    payload = _sample_payload("CALL-TAMPER-1")
    r = await client.post("/api/v1/ingest/call", json=payload, headers=admin_headers)
    audit_id = uuid.UUID(r.json()["audit_run_id"])

    async with AsyncSessionTest() as db:
        events = (
            await db.execute(select(AuditEvent).where(AuditEvent.audit_run_id == audit_id))
        ).scalars().all()
        assert verify_audit_hash_chain(events) is True
        # Tamper payload in memory
        events[0].payload = {"tampered": True}
        assert verify_audit_hash_chain(events) is False


@pytest.mark.asyncio
async def test_idempotency_hash_covers_audit_fields_and_excludes_key(client: AsyncClient, admin_headers: dict):
    base = _sample_payload("CALL-IDEM-FIELDS-1")
    # compute_content_hash must exclude idempotency_key
    m1 = ConversationIngestIn.model_validate({**base, "idempotency_key": "key-A"})
    m2 = ConversationIngestIn.model_validate({**base, "idempotency_key": "key-B"})
    assert compute_content_hash(m1) == compute_content_hash(m2)

    r_init = await client.post("/api/v1/ingest/call", json=base, headers=admin_headers)
    assert r_init.status_code == 202
    initial_audit_id = r_init.json()["audit_run_id"]

    # Identical replay returns 200 with same audit_run_id
    r_dup = await client.post(
        "/api/v1/ingest/call",
        json={**base, "idempotency_key": "different-header-or-key"},
        headers=admin_headers,
    )
    assert r_dup.status_code == 200
    assert r_dup.json()["audit_run_id"] == initial_audit_id

    # Mutating consent, identity_verification, or metadata with same call_id/key must return 409
    mutated_consent = {**base, "consent": {"recording_consent": False, "opt_out_requested": True}}
    assert (await client.post("/api/v1/ingest/call", json=mutated_consent, headers=admin_headers)).status_code == 409

    mutated_idv = {**base, "identity_verification": {"verified": False, "method": "none", "verified_at_turn": None}}
    assert (await client.post("/api/v1/ingest/call", json=mutated_idv, headers=admin_headers)).status_code == 409

    mutated_meta = {**base, "metadata": {"local_hour": 22, "attempt_count": 4}}
    assert (await client.post("/api/v1/ingest/call", json=mutated_meta, headers=admin_headers)).status_code == 409


@pytest.mark.asyncio
async def test_sensitive_values_masked_in_stored_findings_and_exports(
    client: AsyncClient, admin_headers: dict, test_db_engines
):
    AsyncSessionTest, _ = test_db_engines
    payload = _sample_payload(
        "CALL-SENSITIVE-MASK-1",
        text_override=(
            "Please confirm card 4111 1111 1111 1111, PAN ABCDE1234F, Aadhaar 2345 6789 4321, "
            "SSN 123-45-6789, OTP is 482910, CVV is 739, ATM PIN 8421."
        ),
    )
    res = await client.post("/api/v1/ingest/call", json=payload, headers=admin_headers)
    assert res.status_code == 202
    audit_id = uuid.UUID(res.json()["audit_run_id"])

    raw_secrets = ["4111111111111111", "4111 1111 1111 1111", "ABCDE1234F", "2345 6789 4321", "123-45-6789", "482910", "739", "8421"]

    async with AsyncSessionTest() as db:
        findings = (
            await db.execute(select(AuditFinding).where(AuditFinding.audit_run_id == audit_id))
        ).scalars().all()
        assert len(findings) >= 4
        for f in findings:
            blob = f"{f.evidence} | {f.explanation} | {f.finding_metadata}"
            for secret in raw_secrets:
                assert secret not in blob

    json_exp = await client.get("/api/v1/audits/export?format=json", headers=admin_headers)
    assert json_exp.status_code == 200
    for secret in raw_secrets:
        assert secret not in json_exp.text

    csv_exp = await client.get("/api/v1/audits/export?format=csv", headers=admin_headers)
    assert csv_exp.status_code == 200
    for secret in raw_secrets:
        assert secret not in csv_exp.text


@pytest.mark.asyncio
async def test_concurrent_audit_event_hash_chain_serialization(
    client: AsyncClient, admin_headers: dict, test_db_engines
):
    AsyncSessionTest, SyncSessionTest = test_db_engines
    payload = _sample_payload("CALL-HASH-CONC-1")
    r = await client.post("/api/v1/ingest/call", json=payload, headers=admin_headers)
    assert r.status_code == 202
    audit_id = uuid.UUID(r.json()["audit_run_id"])

    # 1. Concurrent async appends on same audit_run_id
    async def _append_async(i: int):
        async with AsyncSessionTest() as db:
            await append_audit_event_async(db, audit_id, f"ASYNC_STEP_{i}", "test_async", {"seq": i})
            await db.commit()

    await asyncio.gather(*[_append_async(i) for i in range(10)])

    # 2. Concurrent sync appends from worker threads on same audit_run_id
    def _append_sync(i: int):
        with SyncSessionTest() as db:
            append_audit_event_sync(db, audit_id, f"SYNC_STEP_{i}", "test_sync", {"seq": i})
            db.commit()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        await asyncio.gather(*[asyncio.wrap_future(pool.submit(_append_sync, i)) for i in range(6)])

    async with AsyncSessionTest() as db:
        events = (
            await db.execute(
                select(AuditEvent)
                .where(AuditEvent.audit_run_id == audit_id)
                .order_by(AuditEvent.id.asc())
            )
        ).scalars().all()
        assert len(events) >= 18  # 2 initial + 10 async + 6 sync
        assert verify_audit_hash_chain(events) is True
