"""
Celery Application Factory
Configures Celery with Redis broker and result backend.
"""

from celery import Celery
from kombu import Queue, Exchange
from app.core.config import settings

# Create the Celery application
celery_app = Celery(
    "memforensics",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["app.workers.analysis_worker"]
)

# Define exchanges and queues explicitly
default_exchange = Exchange("default", type="direct")
analysis_exchange = Exchange("analysis", type="direct")

celery_app.conf.update(
    # Serialization
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,

    # ── Queues ────────────────────────────────────────────────────────────────
    # IMPORTANT: define BOTH queues so the worker consumes from both.
    # Without this, tasks sent to 'analysis' queue sit forever if the
    # worker only watches the default 'celery' queue.
    task_queues=(
        Queue("celery",    default_exchange,  routing_key="celery"),
        Queue("analysis",  analysis_exchange, routing_key="analysis"),
    ),
    task_default_queue="celery",
    task_default_exchange="default",
    task_default_routing_key="celery",

    # Route analysis tasks to the dedicated queue
    task_routes={
        "app.workers.analysis_worker.run_analysis": {
            "queue": "analysis",
            "routing_key": "analysis",
        },
    },

    # ── Worker behaviour ──────────────────────────────────────────────────────
    worker_prefetch_multiplier=1,       # Don't prefetch — RAM dumps are heavy
    task_acks_late=True,                # Ack only after completion (safe retry)
    worker_max_tasks_per_child=5,       # Recycle worker process every 5 tasks

    # ── Redis connection resilience ───────────────────────────────────────────
    # Retry connecting to broker on startup — prevents "waiting for worker"
    # when Redis is still initialising
    broker_connection_retry_on_startup=True,
    broker_connection_retry=True,
    broker_connection_max_retries=10,
    broker_transport_options={
        "visibility_timeout": 43200,    # 12 hours (> longest analysis)
        "socket_timeout": 30,
        "socket_connect_timeout": 30,
        "retry_on_timeout": True,
    },
    redis_socket_keepalive=True,
    redis_socket_connect_timeout=30,

    # ── Time limits ───────────────────────────────────────────────────────────
    task_soft_time_limit=settings.ANALYSIS_TIMEOUT,
    task_time_limit=settings.ANALYSIS_TIMEOUT + 120,

    # ── Result backend ────────────────────────────────────────────────────────
    result_expires=86400 * 7,           # Keep results 7 days
    result_backend_transport_options={
        "retry_policy": {
            "timeout": 5.0
        }
    },
)
