from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel


class OverviewStatsOut(BaseModel):
    total_calls_audited: int
    pending_audits: int
    passed_calls: int
    flagged_calls: int
    escalated_calls: int
    critical_violations: int
    degraded_or_failed: int
    average_risk_score: float
    avg_latency_ms: float
    p95_latency_ms: float


class CategoryStatOut(BaseModel):
    category: str
    total: int
    deterministic: int
    llm: int
    critical: int
    high: int
    medium: int
    low: int


class TrendPointOut(BaseModel):
    bucket: str
    total_calls: int
    violations: int
    avg_risk_score: float


class AgentStatOut(BaseModel):
    agent_id: str
    agent_version: str
    total_calls: int
    violation_calls: int
    critical_calls: int
    avg_risk_score: float


class AnalyticsOut(BaseModel):
    overview: OverviewStatsOut
    category_distribution: list[CategoryStatOut]
    risk_trends: list[TrendPointOut]
    agent_stats: list[AgentStatOut]
    source_split: dict[str, int]


class BenchmarkRunOut(BaseModel):
    id: UUID
    dataset_name: str
    total_samples: int
    llm_provider: str
    precision: float
    recall: float
    f1_score: float
    critical_recall: float
    throughput_rps: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    avg_cpu_percent: float
    peak_memory_mb: float
    confusion_matrix: dict[str, int]
    category_metrics: dict[str, Any]
    created_at: datetime


class SystemHealthOut(BaseModel):
    status: str
    database_connected: bool
    redis_connected: bool
    llm_provider: str
    gemini_configured: bool
    worker_count: int
    queue_depths: dict[str, int]
    outbox_pending: int
    outbox_failed: int
    avg_latency_ms: float
    p95_latency_ms: float
    total_completed_audits: int
    latest_benchmarks: list[BenchmarkRunOut]
