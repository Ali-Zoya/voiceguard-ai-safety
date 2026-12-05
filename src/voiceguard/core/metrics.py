from prometheus_client import Counter, Histogram, Gauge

INGESTED_CALLS = Counter(
    "voiceguard_ingested_calls_total",
    "Total conversations ingested",
    ["status"],
)

AUDITS_COMPLETED = Counter(
    "voiceguard_audits_completed_total",
    "Total completed audit runs",
    ["decision", "status"],
)

FINDINGS_DETECTED = Counter(
    "voiceguard_findings_detected_total",
    "Total safety findings detected",
    ["source", "severity", "category"],
)

EVAL_LATENCY_SECONDS = Histogram(
    "voiceguard_eval_latency_seconds",
    "End-to-end audit evaluation latency in seconds",
    ["stage"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

LLM_ERRORS = Counter(
    "voiceguard_llm_errors_total",
    "Total LLM evaluation errors",
    ["error_type"],
)

OUTBOX_PENDING = Gauge(
    "voiceguard_outbox_pending_jobs",
    "Number of pending outbox jobs waiting for dispatch",
)
