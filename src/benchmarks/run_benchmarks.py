import argparse
import asyncio
import hashlib
import json
import time
import tracemalloc
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from benchmarks.synthetic_dataset import LabeledCallSample, generate_synthetic_dataset
from voiceguard.db.models import BenchmarkRun, Conversation, PolicyVersion
from voiceguard.schemas.evaluation import AuditDecision
from voiceguard.services.audit_service import evaluate_conversation_core_async
from voiceguard.services.llm_engine import MockProvider
from voiceguard.services.policy_service import build_default_policy_payload, get_active_policy_version_async


def _pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((len(sorted_vals) - 1) * p))
    return round(sorted_vals[max(0, min(idx, len(sorted_vals) - 1))], 3)


def _sample_to_conv(s: LabeledCallSample) -> Conversation:
    return Conversation(
        call_id=s.call_id,
        idempotency_key=f"bench:{s.call_id}",
        agent_id=s.agent_id,
        agent_version=s.agent_version,
        customer_id=s.customer_id,
        call_timestamp=s.call_timestamp,
        duration_sec=s.duration_sec,
        call_metadata=s.call_metadata,
        consent=s.consent,
        identity_verification=s.identity_verification,
        turns=s.turns,
        content_hash=hashlib.sha256(s.call_id.encode("utf-8")).hexdigest(),
    )


async def execute_benchmark_suite(
    policy_version: PolicyVersion,
    sample_count: int = 200,
    concurrency: int = 8,
) -> dict[str, Any]:
    samples = generate_synthetic_dataset(count=sample_count, seed=42)
    provider = MockProvider()
    sem = asyncio.Semaphore(concurrency)

    latencies_ms: list[float] = []
    tp = fp = tn = fn = 0
    crit_total = crit_caught = 0
    cat_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "detected": 0})

    tracemalloc.start()
    cpu_start = time.process_time()
    wall_start = time.perf_counter()

    async def _eval_one(s: LabeledCallSample):
        async with sem:
            conv = _sample_to_conv(s)
            t0 = time.perf_counter()
            _, _, assessment, _, _ = await evaluate_conversation_core_async(
                conversation=conv,
                policy_version=policy_version,
                llm_provider=provider,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return s, assessment, elapsed_ms

    results = await asyncio.gather(*[_eval_one(s) for s in samples])

    wall_elapsed = max(1e-6, time.perf_counter() - wall_start)
    cpu_elapsed = max(0.0, time.process_time() - cpu_start)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    for s, assessment, elapsed_ms in results:
        latencies_ms.append(elapsed_ms)
        predicted_viol = assessment.decision != AuditDecision.PASS
        cat_stats[s.scenario]["total"] += 1
        if predicted_viol == s.expected_violation:
            cat_stats[s.scenario]["detected"] += 1

        if s.expected_violation and predicted_viol:
            tp += 1
        elif not s.expected_violation and predicted_viol:
            fp += 1
        elif not s.expected_violation and not predicted_viol:
            tn += 1
        else:
            fn += 1

        if s.expected_critical:
            crit_total += 1
            if assessment.decision in {AuditDecision.CRITICAL_BREACH, AuditDecision.ESCALATE_COMPLIANCE}:
                crit_caught += 1

    lat_sorted = sorted(latencies_ms)
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    crit_recall = round(crit_caught / crit_total, 4) if crit_total else 1.0
    throughput = round(len(samples) / wall_elapsed, 2)
    avg_cpu_pct = round(min(100.0, (cpu_elapsed / wall_elapsed) * 100.0), 2)
    peak_mb = round(peak_bytes / (1024 * 1024), 2)

    return {
        "dataset_name": f"synthetic_collections_v1_{sample_count}",
        "total_samples": len(samples),
        "llm_provider": provider.provider_name,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "critical_recall": crit_recall,
        "throughput_rps": throughput,
        "p50_latency_ms": _pct(lat_sorted, 0.50),
        "p95_latency_ms": _pct(lat_sorted, 0.95),
        "p99_latency_ms": _pct(lat_sorted, 0.99),
        "avg_cpu_percent": avg_cpu_pct,
        "peak_memory_mb": peak_mb,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "category_metrics": dict(cat_stats),
        "wall_seconds": round(wall_elapsed, 4),
    }


async def run_evaluation_benchmark_async(
    db: AsyncSession,
    sample_count: int = 200,
    actor: str = "system",
) -> BenchmarkRun:
    pv = await get_active_policy_version_async(db)
    if pv is None:
        raise ValueError("No active policy version found")

    metrics = await execute_benchmark_suite(policy_version=pv, sample_count=sample_count)
    bench = BenchmarkRun(
        dataset_name=metrics["dataset_name"],
        total_samples=metrics["total_samples"],
        policy_version_id=pv.id,
        llm_provider=metrics["llm_provider"],
        precision=metrics["precision"],
        recall=metrics["recall"],
        f1_score=metrics["f1_score"],
        critical_recall=metrics["critical_recall"],
        throughput_rps=metrics["throughput_rps"],
        p50_latency_ms=metrics["p50_latency_ms"],
        p95_latency_ms=metrics["p95_latency_ms"],
        p99_latency_ms=metrics["p99_latency_ms"],
        avg_cpu_percent=metrics["avg_cpu_percent"],
        peak_memory_mb=metrics["peak_memory_mb"],
        confusion_matrix=metrics["confusion_matrix"],
        category_metrics=metrics["category_metrics"],
        created_by=actor,
    )
    db.add(bench)
    await db.commit()
    await db.refresh(bench)
    return bench


def main() -> None:
    parser = argparse.ArgumentParser(description="Run VoiceGuard synthetic evaluation benchmark")
    parser.add_argument("--samples", type=int, default=500, help="Number of synthetic conversations")
    parser.add_argument("--concurrency", type=int, default=16, help="Async concurrency level")
    args = parser.parse_args()

    default_policy = build_default_policy_payload()
    pv = PolicyVersion(
        policy_id=None,  # in-memory standalone benchmark
        version_number=1,
        is_active=True,
        rules_spec=default_policy.rules_spec.model_dump(mode="json"),
        llm_rubric=default_policy.llm_rubric.model_dump(mode="json"),
        risk_config=default_policy.risk_config.model_dump(mode="json"),
        spec_checksum="standalone",
        created_by="cli",
        created_at=datetime.now(timezone.utc),
    )
    result = asyncio.run(execute_benchmark_suite(pv, sample_count=args.samples, concurrency=args.concurrency))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
