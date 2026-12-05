# VoiceGuard — Yubi Engineering Campus Challenge Submission

- **Problem Number & Title:** Problem 4 – AI Voice Agent Safety & Invariant Verification
- **Candidate Name:** ZOYA ALI
- **Institution & Roll Identifier:** VIT BHOPAL - 23BAI10171
- **GitHub Repository Link:** https://github.com/Ali-Zoya/voiceguard-ai-safety
- **Target Commit Hash:** Pending until the approved commit is created. The full SHA will be written here before push and reported with `git rev-parse HEAD`.

## 1. Problem Definition
Autonomous voice agents in financial collections and loan servicing must obey strict regulatory and safety rules (RBI Fair Practices Code, PCI/PII protection, consent/DND, and non-coercive conduct). At **100,000 daily calls** (~1M+ turns/day), manual QA (<2% sampling) misses tail-risk breaches, while naive LLM-only auditing incurs prohibitive latency/cost, non-determinism, and prompt-injection risk. VoiceGuard continuously audits transcripts and metadata against deterministic invariants and contextual safety rubrics.

## 2. Solution Approach with Use Case
**Domain Use Case:** Financial Collections & Loan Servicing (`collections-voice-*`, `servicing-voice-*`).
VoiceGuard uses a **Two-Stage Hybrid Pipeline**:
1. **Deterministic Rule & FSM Engine:** Runs sub-10ms checks on 100% of calls—detecting card/PAN/Aadhaar/SSN/OTP/CVV/PIN leaks (spoken-digit normalization, Luhn check, masked evidence), cross-turn identity verification before account disclosure, mandatory recording disclosure (including single-agent-turn calls), opt-out/DND FSM, English/Hinglish threats, unauthorized guarantees, and calling-hour limits.
2. **Contextual LLM Judge (`GeminiProvider` + offline `MockProvider`):** Evaluates subtle coercion, unauthorized fee waivers, and misleading credit claims via Pydantic-validated JSON schemas, XML `<transcript_data>` sandboxing, pre-LLM PII redaction, and verbatim quote grounding.

## 3. User Interface Design
React 18, TypeScript, Tailwind CSS, and Recharts dashboard with JWT RBAC (`Admin` / `Auditor`):
- **Overview:** Audited volume, pass/flag/critical counts, average risk score, p95 latency, daily trends, and category distribution.
- **Conversation Explorer:** Search/filter by agent, decision, severity, category; JSON/CSV upload and export; turn-level violation highlights, hash-chain verification, and admin overrides.
- **Policy Management:** Toggle rules, adjust severities/hours, switch modes (`HYBRID_FULL`, `RISK_TIERED`, `RULE_ONLY`), and publish/activate immutable policy versions.
- **Analytics & System Health:** Agent-version risk stats, Rule vs. LLM split, queue/outbox status, and benchmark runs.

## 4. System Architecture & Technical Approach
FastAPI ingests calls (`POST /api/v1/ingest/call`, `/batch`, `/upload`), validates Pydantic v2 schemas, and atomically persists `Conversation`, `AuditRun`, hash-chained `AuditEvent`, and `OutboxEvent` records in PostgreSQL 16. Celery Beat outbox relay and immediate best-effort dispatch push tasks over Redis 7 to Celery workers (`fast_eval`, `llm_eval`, `default`). Deterministic and quote-verified LLM findings feed `RiskClassificationEngine` (`0–100` score; `PASS`, `FLAG_FOR_REVIEW`, `ESCALATE_COMPLIANCE`, `CRITICAL_BREACH`).

## 5. Invariants, Concurrency & Edge Conditions
- **Idempotency:** Unique `call_id`/`idempotency_key` constraints and SHA-256 `content_hash` over all audit-relevant fields (`turns`, `metadata`, `consent`, `identity_verification`, etc., excluding `idempotency_key`) return `200 OK` on replay and `409 Conflict` on mutation.
- **Deterministic Dominance & Fail-Safe:** Critical deterministic breaches force `CRITICAL_BREACH` (`>=90`). Unverified LLM quotes are rejected. LLM failures (`DEGRADED`) never yield `PASS`.
- **Hash-Chain Concurrency & Redaction:** Parent-row locking (`FOR UPDATE` on Postgres; immediate write lock on SQLite) serializes concurrent `audit_events` hash-chain appends. Sensitive IDs are masked in findings, exports, and pre-Gemini prompts.

## 6. Empirical Benchmarks & Performance Metrics
**Automated Tests (`pytest -v`):** **28/28 passed** (unit, invariant, concurrency, API integration, and adversarial suites) on Windows 11 / Python 3.14 using SQLite, `MockProvider`, and mocked `httpx` Gemini transport.
**Synthetic Benchmark (`benchmarks.run_benchmarks --samples 1000 --concurrency 16`):**
- **Setup:** 1,000 synthetic labeled calls across 11 scenarios (`TP=692, TN=308, FP=0, FN=0`), in-process `MockProvider`.
- **Results:** Precision `1.000`, Recall `1.000`, F1 `1.000`, Critical Recall `1.000`; **953.6 calls/s** (`1.0487s` total); **p50 = 0.83 ms**, **p95 = 1.497 ms**, **p99 = 2.178 ms**; CPU `96.85%`, peak traced heap `2.1 MB`.
*Limitation:* Synthetic `MockProvider` metrics measure in-process pipeline overhead, not real-world production accuracy or live Gemini network latency. Docker Compose, Postgres, Redis, and live Gemini API were not executed here (Docker unavailable on host).

## 7. Trade-Off Analysis & Scalability Limits
100k calls/day averages 1.16 RPS (~14 RPS peak). Deterministic checks (~1.5 ms p95) scale on minimal CPU workers, whereas live Gemini calls (~1–2s I/O) require ~30 concurrent worker slots in `HYBRID_FULL`; `RISK_TIERED` mode reduces LLM token cost while preserving 100% deterministic invariant coverage. Local tests use SQLite WAL; production targets PostgreSQL 16 + Redis + Celery.

## 8. AI Assistance Audit Log
**Tools Used:** Google Antigravity AI coding assistant for code scaffolding, rule/service implementation, test authoring, and debugging.
**Observed AI Mistake & Fix:** In `src/voiceguard/core/redaction.py`, the AI initially wrote `AADHAAR_RE` as `\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b` without digit lookarounds. Because spaces inside a 16-digit card (`4111 1111 1111 1111`) create word boundaries, the Aadhaar regex partially matched the first 12 digits of a 16-digit payment card, producing a spurious Aadhaar finding and incorrect `XXXX-XXXX-1111` masking. **Diagnosis & Correction:** Caught via PII-masking unit tests; added negative digit lookbehind/lookahead boundaries (`(?<![\d-])...(?![\s-]?\d)`) and backreferenced separators, then verified with regression tests across findings and exports.
