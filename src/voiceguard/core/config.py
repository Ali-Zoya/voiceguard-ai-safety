from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "VoiceGuard"
    APP_ENV: str = "development"
    LOG_LEVEL: str = "INFO"
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000

    # Security & JWT
    JWT_SECRET_KEY: str = "voiceguard-dev-jwt-secret-change-in-production-32bytes"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    # Seeded Demo Credentials
    SEED_DEMO_DATA: bool = True
    ADMIN_EMAIL: str = "admin@voiceguard.local"
    ADMIN_PASSWORD: str = "Admin@VoiceGuard2026!"
    AUDITOR_EMAIL: str = "auditor@voiceguard.local"
    AUDITOR_PASSWORD: str = "Auditor@VoiceGuard2026!"

    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:///./voiceguard.db"
    DATABASE_SYNC_URL: str = "sqlite:///./voiceguard.db"

    # Redis & Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"
    CELERY_TASK_ALWAYS_EAGER: bool = False

    # LLM Evaluation
    LLM_PROVIDER: str = "mock"  # "mock" | "gemini"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    GEMINI_TIMEOUT_SECONDS: float = 15.0
    GEMINI_MAX_RETRIES: int = 3
    LLM_RATE_LIMIT_RPM: int = 600

    # Policy Defaults (Financial Collections / Loan Servicing)
    DEFAULT_AUDIT_MODE: str = "HYBRID_FULL"  # HYBRID_FULL | RISK_TIERED | RULE_ONLY
    ALLOWED_CALL_START_HOUR: int = 8
    ALLOWED_CALL_END_HOUR: int = 19
    MAX_CALL_ATTEMPTS_PER_DAY: int = 3
    OUTBOX_POLL_INTERVAL_SECONDS: float = 2.0


@lru_cache
def get_settings() -> Settings:
    return Settings()
