# VoiceGuard — AI Voice Agent Safety & Invariant Verification Framework

**VoiceGuard** is a production-oriented compliance, safety, and invariant verification platform built for auditing autonomous voice agents operating in **Financial Collections & Loan Servicing** at a target scale of **100,000 daily calls**.

Yubi Engineering Campus Challenge, Problem 4. Candidate: **ZOYA ALI**, VIT Bhopal, roll **23BAI10171**. Repository: [Ali-Zoya/voiceguard-ai-safety](https://github.com/Ali-Zoya/voiceguard-ai-safety).

Instead of relying solely on brittle keyword filters or expensive, non-deterministic LLM-only judges, VoiceGuard implements a **Hybrid Two-Stage Verification Pipeline**:
1. **Deterministic Invariant & Finite-State-Machine (FSM) Engine** — 100% coverage, sub-10ms checks for hard regulatory invariants (PII/PCI/OTP leaks with masked evidence, identity verification before account disclosure, mandatory recording disclosures, opt-out/DND compliance, coercive English/Hinglish threats, unauthorized financial guarantees, and RBI calling-hour caps).
2. **Contextual LLM Safety Engine (`GeminiProvider` + offline `MockProvider`)** — Structured JSON evaluation validated via Pydantic v2, prompt-injection XML sandboxing, pre-LLM sensitive-data redaction, strict verbatim evidence-quote verification, and bounded retries with fail-safe degradation.

---

## Architecture & Execution Flow

```text
Telephony / Batch Uploader
         │  HTTPS JSON / CSV (Idempotency-Key)
         ▼
  FastAPI Ingestion API ──► PostgreSQL 16 (Conversations, AuditRuns, OutboxEvents, Hash-Chained AuditEvents)
         │                         │
         │ Best-Effort Dispatch    │ Transactional Outbox Relay (Celery Beat)
         ▼                         ▼
      Redis 7 Broker ──────► Celery Workers (fast_eval / llm_eval / default)
                                   │
                                   ├─► Stage 1: Deterministic Rule & FSM Engine
                                   ├─► Stage 2: Gemini / Mock Contextual Evaluator
                                   └─► Stage 3: Risk Classification & Decision Engine
         ▲
         │ REST API + JWT RBAC
  React + TypeScript + Tailwind + Recharts Dashboard (Nginx)
```

### Core Modules
- **Conversation Ingestion (`src/voiceguard/services/ingestion.py`)**: Validates single calls, JSON batches, and CSV uploads; enforces `idempotency_key` + SHA-256 `content_hash` deduplication across all audit-relevant fields (`200 OK` on replay, `409 Conflict` on mismatch); atomically writes `AuditRun` and `OutboxEvent`.
- **Policy Management (`src/voiceguard/services/policy_service.py`)**: Versioned, immutable policy snapshots (`PolicyVersion`) supporting rule toggles, severity configuration, execution modes (`HYBRID_FULL`, `RISK_TIERED`, `RULE_ONLY`), and SHA-256 spec checksums.
- **Deterministic Rule Engine (`src/voiceguard/services/rule_engine.py`, `src/voiceguard/core/redaction.py`)**: Spoken-digit normalizer, Luhn card validation, PAN/Aadhaar/SSN/OTP/CVV/PIN detection with masked persisted evidence, cross-turn FSMs (Identity Verification, Recording Disclosure, Opt-Out), English/Hinglish threat regexes, and metadata hour/attempt checks.
- **LLM Contextual Evaluation (`src/voiceguard/services/llm_engine.py`)**: `GeminiProvider` (Gemini REST `v1beta` with `responseSchema` and pre-send PII redaction) and `MockProvider` (zero-API-key deterministic contextual evaluator), chunking for long calls, XML `<transcript_data>` prompt-injection defense, and verbatim quote grounding.
- **Risk Classification Engine (`src/voiceguard/services/risk_engine.py`)**: Bounded `0–100` risk scoring with deterministic precedence (critical deterministic breaches can never be downgraded), Rule/LLM disagreement detection, and fail-safe degradation (LLM failures never yield `PASS`).
- **Audit Trail & Reporting (`src/voiceguard/services/audit_service.py`)**: Append-only `AuditEvent` log with parent-row-locked SHA-256 hash chaining (`prev_hash` -> `record_hash`), integrity verification, admin overrides, and redacted CSV/JSON exports.
- **Monitoring Dashboard (`src/frontend/`)**: React 18 + TypeScript + Tailwind + Recharts UI with JWT RBAC (`Admin` / `Auditor`) across 5 views: Overview, Conversation Explorer, Policy Management, Analytics, and System Health.

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend API** | Python 3.12 (Docker) / 3.14 tested locally, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic |
| **Database** | PostgreSQL 16 (Docker Compose) / SQLite WAL (local dev & Pytest) |
| **Queue & Broker** | Redis 7, Celery (with Transactional Outbox + Celery Beat relay) |
| **AI Evaluation** | Gemini API (`gemini-2.5-flash`) + offline `MockProvider` |
| **Frontend** | React 18, TypeScript, Tailwind CSS, Recharts, Nginx |
| **Testing & Benchmarks** | Pytest (`28 passed`), `pytest-asyncio`, synthetic labeled dataset generator |
| **Deployment** | Docker, Docker Compose (pinned image digests, `pip==26.3`, `package-lock.json`) |

---

## Quick Start (One-Command Docker Execution)

### 1. Configure Environment
**Linux / macOS:**
```bash
cp .env.example .env
```
**Windows (PowerShell):**
```powershell
copy .env.example .env
```
By default, `LLM_PROVIDER=mock` runs the full system with zero external API keys. To enable live Gemini evaluation, set `LLM_PROVIDER=gemini` and provide `GEMINI_API_KEY` in `.env`.

### 2. Launch Full Stack with Docker Compose
```bash
docker compose up --build
```
This configuration:
1. Starts PostgreSQL 16 (`postgres:16.16-alpine`) and Redis 7 (`redis:7.4.12-alpine`) with health checks.
2. Runs Alembic schema migrations (`alembic upgrade head`) and seeds development/demo users, default Policy v1, 10 sample calls, and an initial baseline benchmark.
3. Starts the FastAPI API (`http://localhost:8000`), Celery worker, Celery Beat outbox relay, and React Dashboard (`http://localhost:3000`).

> **Note:** Docker Compose orchestration is configured and dependency-pinned, but `docker compose up --build` has **not yet been executed** in the current environment because Docker Desktop is not installed on the local Windows host.

### Development / Demo Credentials (Configured via `.env.example` & `docker-compose.yml`)
*(For local/demo evaluation only—override via environment variables before any non-local deployment.)*
- **Admin:** `admin@voiceguard.local` / `Admin@VoiceGuard2026!`
- **Auditor:** `auditor@voiceguard.local` / `Auditor@VoiceGuard2026!`

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LLM_PROVIDER` | `mock` | `mock` for offline deterministic evaluation or `gemini` for live API |
| `GEMINI_API_KEY` | `""` | Google Gemini API key (required only when `LLM_PROVIDER=gemini`) |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model ID for contextual evaluation |
| `DEFAULT_AUDIT_MODE` | `HYBRID_FULL` | `HYBRID_FULL`, `RISK_TIERED`, or `RULE_ONLY` |
| `DATABASE_URL` | `postgresql+asyncpg://...` (Compose) / `sqlite+aiosqlite:///./voiceguard.db` (code default) | Async SQLAlchemy database URL |
| `DATABASE_SYNC_URL` | `postgresql+psycopg://...` (Compose) / `sqlite:///./voiceguard.db` (code default) | Sync SQLAlchemy database URL (Alembic & Celery) |
| `REDIS_URL` | `redis://redis:6379/0` | Redis URL for Celery & queue inspection |
| `CELERY_TASK_ALWAYS_EAGER` | `false` | Set `true` when running locally without Redis/Celery worker |
| `JWT_SECRET_KEY` | *(dev fallback)* | Signing key for HS256 JWT tokens |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | See `.env.example` | Seeded demo Admin credentials |
| `AUDITOR_EMAIL` / `AUDITOR_PASSWORD` | See `.env.example` | Seeded demo Auditor credentials |

---

## Key API Endpoints

Interactive OpenAPI documentation is available at `http://localhost:8000/docs`.

- `GET /health/live`, `GET /health/ready`, `GET /metrics` — Health probes and Prometheus metrics.
- `POST /api/v1/auth/login`, `GET /api/v1/auth/me` — Authenticate and receive JWT bearer token.
- `POST /api/v1/ingest/call` — Ingest a single conversation (`202 Accepted`, `200 OK` duplicate, `409 Conflict` payload mismatch).
- `POST /api/v1/ingest/batch`, `POST /api/v1/ingest/upload`, `GET /api/v1/ingest/batches/{batch_id}` — Bulk JSON or CSV ingestion.
- `GET /api/v1/audits`, `GET /api/v1/audits/{id}`, `GET /api/v1/audits/export?format=csv|json` — Query, inspect, and export redacted audits.
- `POST /api/v1/audits/{id}/override`, `POST /api/v1/audits/replay` — Admin override and policy replay.
- `GET /api/v1/policies`, `POST /api/v1/policies`, `PATCH /api/v1/policies/{id}/quick-update`, `POST /api/v1/policies/{id}/versions/{vid}/activate` — Manage rules, severity, and immutable versions.
- `GET /api/v1/analytics/overview` — KPI overview, category distributions, trends, and agent statistics.
- `GET /api/v1/system/health`, `POST /api/v1/system/benchmarks/run`, `POST /api/v1/system/outbox/relay` — Infrastructure status, benchmark runner, and manual outbox relay.

---

## Running Locally, Tests & Benchmarks

### Local Setup (Without Docker)

**Linux / macOS:**
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Terminal 1: Backend (SQLite + eager auditing + MockProvider)
PYTHONPATH=src CELERY_TASK_ALWAYS_EAGER=true LLM_PROVIDER=mock uvicorn voiceguard.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Frontend
cd src/frontend && npm ci && npm run dev
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Terminal 1: Backend (SQLite + eager auditing + MockProvider)
$env:PYTHONPATH = "src"
$env:CELERY_TASK_ALWAYS_EAGER = "true"
$env:LLM_PROVIDER = "mock"
.\.venv\Scripts\uvicorn.exe voiceguard.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Frontend
cd src\frontend
npm ci
npm run dev
```

### Tests, Migrations & Benchmarks

**Linux / macOS:**
```bash
alembic heads
pytest -v
PYTHONPATH=src python -m benchmarks.run_benchmarks --samples 1000 --concurrency 16
cd src/frontend && npm run build
```

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\alembic.exe heads
.\.venv\Scripts\pytest.exe -v
$env:PYTHONPATH = "src"; .\.venv\Scripts\python.exe -m benchmarks.run_benchmarks --samples 1000 --concurrency 16
cd src\frontend; npm run build
```

---

## Important Limitations
- **Docker & Live Services:** `docker compose up --build` (PostgreSQL 16, Redis 7, Celery worker/beat, Nginx container) has not yet been executed because Docker Desktop was unavailable on the verification host.
- **LLM Evaluation Scope:** Automated tests and benchmarks use offline `MockProvider` and mocked `httpx` transport for `GeminiProvider`; live external Gemini API latency and real-world conversational precision/recall require testing with a valid `GEMINI_API_KEY` on real transcripts.
