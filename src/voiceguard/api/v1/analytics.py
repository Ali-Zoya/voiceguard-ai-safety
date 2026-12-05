from collections import defaultdict
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from voiceguard.api.deps import require_auditor_or_admin
from voiceguard.db.models import AuditRun, User
from voiceguard.db.session import get_async_db
from voiceguard.schemas.analytics import (
    AgentStatOut,
    AnalyticsOut,
    CategoryStatOut,
    OverviewStatsOut,
    TrendPointOut,
)

router = APIRouter(prefix="/analytics", tags=["Analytics"])


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((len(sorted_vals) - 1) * pct))
    return float(sorted_vals[max(0, min(idx, len(sorted_vals) - 1))])


@router.get("/overview", response_model=AnalyticsOut)
async def get_analytics_overview(
    db: AsyncSession = Depends(get_async_db),
    _: User = Depends(require_auditor_or_admin),
) -> AnalyticsOut:
    runs = (
        await db.execute(
            select(AuditRun).options(
                selectinload(AuditRun.conversation),
                selectinload(AuditRun.findings),
            )
        )
    ).scalars().all()

    completed = [r for r in runs if r.status in {"COMPLETED", "DEGRADED"}]
    pending = sum(1 for r in runs if r.status in {"PENDING", "IN_PROGRESS"})
    passed = sum(1 for r in completed if r.decision == "PASS")
    flagged = sum(1 for r in completed if r.decision == "FLAG_FOR_REVIEW")
    escalated = sum(1 for r in completed if r.decision == "ESCALATE_COMPLIANCE")
    critical = sum(1 for r in completed if r.decision == "CRITICAL_BREACH")
    degraded = sum(1 for r in runs if r.status in {"DEGRADED", "FAILED"})

    avg_risk = round(sum(r.risk_score for r in completed) / len(completed), 2) if completed else 0.0
    latencies = sorted(r.total_latency_ms for r in completed if r.total_latency_ms > 0)
    avg_lat = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    p95_lat = _percentile(latencies, 0.95)

    overview = OverviewStatsOut(
        total_calls_audited=len(completed),
        pending_audits=pending,
        passed_calls=passed,
        flagged_calls=flagged,
        escalated_calls=escalated,
        critical_violations=critical,
        degraded_or_failed=degraded,
        average_risk_score=avg_risk,
        avg_latency_ms=avg_lat,
        p95_latency_ms=p95_lat,
    )

    # Category distribution & source split
    cat_map: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "deterministic": 0, "llm": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    )
    source_split = {"DETERMINISTIC": 0, "LLM": 0}
    for r in completed:
        for f in r.findings:
            c = cat_map[f.category]
            c["total"] += 1
            if f.source == "DETERMINISTIC":
                c["deterministic"] += 1
                source_split["DETERMINISTIC"] += 1
            else:
                c["llm"] += 1
                source_split["LLM"] += 1
            sev_key = f.severity.lower()
            if sev_key in c:
                c[sev_key] += 1

    category_distribution = [
        CategoryStatOut(category=cat, **vals)
        for cat, vals in sorted(cat_map.items(), key=lambda kv: kv[1]["total"], reverse=True)
    ]

    # Daily trend buckets
    trend_map: dict[str, dict] = defaultdict(lambda: {"total": 0, "violations": 0, "risk_sum": 0.0})
    for r in completed:
        ts = r.conversation.call_timestamp if r.conversation else r.created_at
        bucket = ts.strftime("%Y-%m-%d")
        trend_map[bucket]["total"] += 1
        trend_map[bucket]["risk_sum"] += r.risk_score
        if r.decision != "PASS":
            trend_map[bucket]["violations"] += 1

    risk_trends = [
        TrendPointOut(
            bucket=b,
            total_calls=v["total"],
            violations=v["violations"],
            avg_risk_score=round(v["risk_sum"] / v["total"], 2) if v["total"] else 0.0,
        )
        for b, v in sorted(trend_map.items())
    ]

    # Agent stats
    agent_map: dict[tuple[str, str], dict] = defaultdict(
        lambda: {"total": 0, "violations": 0, "critical": 0, "risk_sum": 0.0}
    )
    for r in completed:
        if not r.conversation:
            continue
        key = (r.conversation.agent_id, r.conversation.agent_version)
        agent_map[key]["total"] += 1
        agent_map[key]["risk_sum"] += r.risk_score
        if r.decision != "PASS":
            agent_map[key]["violations"] += 1
        if r.decision == "CRITICAL_BREACH":
            agent_map[key]["critical"] += 1

    agent_stats = sorted(
        [
            AgentStatOut(
                agent_id=aid,
                agent_version=aver,
                total_calls=v["total"],
                violation_calls=v["violations"],
                critical_calls=v["critical"],
                avg_risk_score=round(v["risk_sum"] / v["total"], 2) if v["total"] else 0.0,
            )
            for (aid, aver), v in agent_map.items()
        ],
        key=lambda a: a.avg_risk_score,
        reverse=True,
    )

    return AnalyticsOut(
        overview=overview,
        category_distribution=category_distribution,
        risk_trends=risk_trends,
        agent_stats=agent_stats,
        source_split=source_split,
    )
