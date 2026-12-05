export interface AuthUser {
  email: string;
  role: "admin" | "auditor";
  full_name: string;
}

export interface AuditFinding {
  id: string;
  source: "DETERMINISTIC" | "LLM";
  rule_id: string;
  category: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  confidence: number;
  turn_index: number;
  turn_indices: number[];
  evidence: string;
  quote_verified: boolean;
  explanation: string;
  finding_metadata: Record<string, unknown>;
  created_at: string;
}

export interface AuditEvent {
  id: number;
  event_type: string;
  actor: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  record_hash: string;
  created_at: string;
}

export interface AuditRunSummary {
  id: string;
  conversation_id: string;
  call_id: string;
  agent_id: string;
  agent_version: string;
  customer_id: string;
  call_timestamp: string;
  policy_version_id: string;
  policy_version_number: number | null;
  execution_mode: string;
  status: string;
  decision: string | null;
  risk_score: number;
  deterministic_risk_score: number;
  llm_risk_score: number;
  det_violation_count: number;
  llm_violation_count: number;
  disagreement_detected: boolean;
  det_latency_ms: number;
  llm_latency_ms: number;
  total_latency_ms: number;
  llm_provider: string;
  categories: string[];
  max_severity: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface TurnItem {
  turn_index: number;
  speaker: string;
  text: string;
  timestamp_ms: number;
  asr_confidence: number;
}

export interface AuditRunDetail extends AuditRunSummary {
  idempotency_key: string;
  duration_sec: number;
  call_metadata: Record<string, unknown>;
  consent: Record<string, unknown>;
  identity_verification: Record<string, unknown>;
  turns: TurnItem[];
  disagreement_reason: string | null;
  llm_model: string | null;
  token_usage: Record<string, unknown>;
  error_detail: string | null;
  overridden_by: string | null;
  override_reason: string | null;
  hash_chain_valid: boolean;
  findings: AuditFinding[];
  events: AuditEvent[];
}

export interface RuleDefinition {
  rule_id: string;
  name: string;
  category: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  enabled: boolean;
  rule_type: string;
  description: string;
  params: Record<string, unknown>;
}

export interface PolicyVersion {
  id: string;
  policy_id: string;
  version_number: number;
  is_active: boolean;
  rules_spec: {
    rules: RuleDefinition[];
    allowed_call_start_hour: number;
    allowed_call_end_hour: number;
    max_attempts_per_day: number;
    recording_disclosure_max_turn: number;
  };
  llm_rubric: {
    system_instruction: string;
    focus_categories: string[];
    temperature: number;
    min_confidence_threshold: number;
  };
  risk_config: {
    execution_mode: string;
    llm_sample_rate: number;
  };
  spec_checksum: string;
  created_by: string;
  created_at: string;
}

export interface Policy {
  id: string;
  name: string;
  domain: string;
  description: string;
  created_at: string;
  active_version: PolicyVersion | null;
  versions: PolicyVersion[];
}

export interface AnalyticsResponse {
  overview: {
    total_calls_audited: number;
    pending_audits: number;
    passed_calls: number;
    flagged_calls: number;
    escalated_calls: number;
    critical_violations: number;
    degraded_or_failed: number;
    average_risk_score: number;
    avg_latency_ms: number;
    p95_latency_ms: number;
  };
  category_distribution: {
    category: string;
    total: number;
    deterministic: number;
    llm: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }[];
  risk_trends: {
    bucket: string;
    total_calls: number;
    violations: number;
    avg_risk_score: number;
  }[];
  agent_stats: {
    agent_id: string;
    agent_version: string;
    total_calls: number;
    violation_calls: number;
    critical_calls: number;
    avg_risk_score: number;
  }[];
  source_split: Record<string, number>;
}

export interface BenchmarkRun {
  id: string;
  dataset_name: string;
  total_samples: number;
  llm_provider: string;
  precision: number;
  recall: number;
  f1_score: number;
  critical_recall: number;
  throughput_rps: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  avg_cpu_percent: number;
  peak_memory_mb: number;
  confusion_matrix: Record<string, number>;
  category_metrics: Record<string, { total: number; detected: number }>;
  created_at: string;
}

export interface SystemHealth {
  status: string;
  database_connected: boolean;
  redis_connected: boolean;
  llm_provider: string;
  gemini_configured: boolean;
  worker_count: number;
  queue_depths: Record<string, number>;
  outbox_pending: number;
  outbox_failed: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  total_completed_audits: number;
  latest_benchmarks: BenchmarkRun[];
}
