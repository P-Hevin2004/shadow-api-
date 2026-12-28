"""
ShadowHunter - Celery Task Application (Phase 2.1-B)
=====================================================
Initializes Celery distributed task queue backed by Redis.
Enforces strict JSON serialization, late task acknowledgements,
worker lost rejection, task timeouts, and graceful shutdown handling.
"""

import os

# Set default Django settings module for celery CLI
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shadow_hunter.settings')

try:
    from celery import Celery, signals
    HAS_CELERY = True
except ImportError:
    HAS_CELERY = False
    Celery = None
    signals = None

if HAS_CELERY:
    app = Celery('shadow_hunter')

    # Load configuration from Django settings using the 'CELERY_' namespace
    app.config_from_object('django.conf:settings', namespace='CELERY')

    # Explicit default overrides for security and reliability
    app.conf.update(
        task_serializer='json',
        result_serializer='json',
        accept_content=['json'],  # Reject pickle, yaml, and unsafe serialized content
        timezone='Asia/Kolkata',
        enable_utc=True,
        task_acks_late=True,  # Task acknowledged only after successful completion
        task_reject_on_worker_lost=True,  # Re-queue task if worker process dies abruptly
        task_track_started=True,  # Record 'STARTED' state immediately
        worker_prefetch_multiplier=1,  # Fair distribution for long-running scan tasks
        task_time_limit=660,  # 11 minutes hard timeout kill
        task_soft_time_limit=600,  # 10 minutes soft warning timeout
        worker_cancel_long_running_tasks_on_connection_loss=True,
    )

    # Autodiscover tasks in installed apps (e.g. scanner/tasks.py)
    app.autodiscover_tasks()

    @signals.worker_shutdown.connect
    def on_worker_shutdown(sender=None, **kwargs):
        """Log graceful worker shutdown."""
        print(f"[Celery] Worker shutdown signal received for sender: {sender}")

else:
    # Graceful shim for local testing and CLI environments where celery package is not installed
    class MockAsyncResult:
        def __init__(self, task_id, status='SUCCESS', result=None):
            self.id = task_id
            self.task_id = task_id
            self.status = status
            self.result = result
            self.state = status

        def get(self, timeout=None):
            return self.result

        def ready(self):
            return True

        def successful(self):
            return self.status == 'SUCCESS'

    class MockCeleryApp:
        def __init__(self, name):
            self.name = name
            self.conf = {
                'task_serializer': 'json',
                'result_serializer': 'json',
                'accept_content': ['json'],
                'task_acks_late': True,
                'task_reject_on_worker_lost': True,
                'task_time_limit': 660,
                'task_soft_time_limit': 600,
            }

        def config_from_object(self, *args, **kwargs):
            pass

        def autodiscover_tasks(self, *args, **kwargs):
            pass

        def task(self, *dargs, **dkwargs):
            def decorator(fn):
                import uuid

                def delay(*args, **kwargs):
                    tid = str(uuid.uuid4())
                    res = fn(*args, **kwargs)
                    return MockAsyncResult(tid, 'SUCCESS', res)

                def apply_async(args=(), kwargs=None, **opt):
                    tid = opt.get('task_id', str(uuid.uuid4()))
                    res = fn(*args, **(kwargs or {}))
                    return MockAsyncResult(tid, 'SUCCESS', res)

                fn.delay = delay
                fn.apply_async = apply_async
                return fn
            return decorator

    app = MockCeleryApp('shadow_hunter')
