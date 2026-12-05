from celery import Celery

from voiceguard.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "voiceguard",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["voiceguard.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_always_eager=settings.CELERY_TASK_ALWAYS_EAGER,
    task_routes={
        "voiceguard.evaluate_audit_run": {"queue": "fast_eval"},
        "voiceguard.relay_outbox": {"queue": "default"},
    },
    beat_schedule={
        "relay-pending-outbox-every-5s": {
            "task": "voiceguard.relay_outbox",
            "schedule": 5.0,
        },
    },
)
