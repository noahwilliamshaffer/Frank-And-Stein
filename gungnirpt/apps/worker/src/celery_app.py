"""Celery application factory.

The worker connects to Redis as both broker and result backend. Tasks
live in ``src.tasks``. Concurrency is set at the CMD layer in the
Dockerfile so we can scale workers horizontally by spawning more
containers, not threads.

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""

from __future__ import annotations

from celery import Celery

from .config import get_settings

_settings = get_settings()

celery_app = Celery(
    "gungnirpt-worker",
    broker=_settings.redis_url,
    backend=_settings.redis_url,
)

celery_app.conf.update(
    task_acks_late=True,           # ack only after success/failure, not on receive
    worker_prefetch_multiplier=1,   # one job at a time per worker process
    task_track_started=True,
    task_default_queue="gungnirpt:executions",
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
)

# Auto-discover task modules so registering a new task is one import.
celery_app.autodiscover_tasks(["src"])

# Ensure tasks module is imported so the decorators register.
from . import tasks as _tasks  # noqa: F401, E402
