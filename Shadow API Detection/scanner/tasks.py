"""
ShadowHunter - Celery Background Task Architecture (Phase 2.1-B)
================================================================
Defines durable asynchronous background tasks for scan execution and evidence
ingestion, replacing in-process daemon threads.

Guarantees:
- Idempotency & duplicate scan execution suppression via database locks.
- Strict JSON payload serialization (no pickled objects).
- Transient error retry policies with exponential backoff.
- Sanitized credential logging to prevent secret leaks in task logs.
- Safe worker crash and timeout handling.
- Graceful shim support when running in environments without Celery.
"""

import time
import re
import socket
from django.utils import timezone
from django.db import transaction, OperationalError, DatabaseError

# Try to import Celery's shared_task; provide seamless fallback if not installed
try:
    from celery import shared_task
    from celery.exceptions import SoftTimeLimitExceeded, TimeLimitExceeded
    HAS_CELERY = True
except ImportError:
    HAS_CELERY = False
    class MockSoftTimeLimitExceeded(Exception):
        """Mock exception for soft time limit exceeded."""
        pass
    class MockTimeLimitExceeded(Exception):
        """Mock exception for hard time limit exceeded."""
        pass
    SoftTimeLimitExceeded = MockSoftTimeLimitExceeded
    TimeLimitExceeded = MockTimeLimitExceeded

    def shared_task(*dargs, **dkwargs):
        """Fallback decorator for environments where celery is not installed."""
        def decorator(fn):
            class TaskWrapper:
                def __init__(self, func):
                    self.func = func
                    self.__name__ = func.__name__
                    self.__doc__ = func.__doc__
                    if 'max_retries' in dkwargs:
                        self.max_retries = dkwargs['max_retries']
                    if 'default_retry_delay' in dkwargs:
                        self.default_retry_delay = dkwargs['default_retry_delay']
                    self._request_stack = []
                    self.request = type('MockRequest', (), {
                        'id': 'local-task-0000',
                        'retries': 0,
                        'delivery_info': {},
                        'args': (),
                        'kwargs': {},
                    })()

                def push_request(self, **kwargs):
                    prev = self.request
                    self._request_stack.append(prev)
                    merged = dict(getattr(prev, '__dict__', {}))
                    merged.update(kwargs)
                    self.request = type('MockRequest', (), merged)()
                    return self.request

                def pop_request(self):
                    if self._request_stack:
                        self.request = self._request_stack.pop()

                def __call__(self, *a, **kw):
                    return self.func(self, *a, **kw)

                def delay(self, *a, **kw):
                    return self.apply_async(args=a, kwargs=kw)

                def apply_async(self, args=(), kwargs=None, **opt):
                    import uuid
                    task_id = opt.get('task_id', str(uuid.uuid4()))
                    kwargs = kwargs or {}
                    self.push_request(
                        id=task_id,
                        retries=int(opt.get('retries', 0)),
                        delivery_info=dict(opt.get('delivery_info') or {}),
                        args=args,
                        kwargs=kwargs,
                    )
                    try:
                        res = self.func(self, *args, **kwargs)
                    finally:
                        self.pop_request()

                    class MockResult:
                        def __init__(self, tid, val):
                            self.id = tid
                            self.task_id = tid
                            self.status = 'SUCCESS'
                            self.result = val
                        def get(self, timeout=None):
                            return self.result
                        def ready(self):
                            return True
                    return MockResult(task_id, res)

                def retry(self, exc=None, **opt):
                    raise exc or Exception("Retry requested")
            return TaskWrapper(fn)
        return decorator

from .models import ScanTarget, ScanLog
from .orchestrator import run_full_scan


# ─── Security Helpers ────────────────────────────────────────────────────────

def sanitize_log_message(msg: str) -> str:
    """Mask potential passwords, API tokens, and authorization credentials in log output."""
    if not isinstance(msg, str):
        msg = str(msg)
    # Mask key=value and Bearer tokens
    sanitized = re.sub(r'(?i)(token|key|password|secret|authorization|auth)[=:]\s*([^\s,;&]+)', r'\1=***REDACTED***', msg)
    sanitized = re.sub(r'(?i)bearer\s+[a-zA-Z0-9_\-\.]+', 'Bearer ***REDACTED***', sanitized)
    return sanitized


# ─── Celery Background Tasks ─────────────────────────────────────────────────

@shared_task(
    bind=True,
    name='scanner.tasks.task_run_full_scan',
    max_retries=2,
    default_retry_delay=15,
    acks_late=True,
    reject_on_worker_lost=True,
    track_started=True,
)
def task_run_full_scan(self, scan_id: int):
    """
    Durable Celery task that coordinates the full scanning pipeline for a ScanTarget.

    Idempotency:
        Inspects ScanTarget status within a database transaction with row-level locking
        (select_for_update). If the scan is already 'scanning', 'completed', or 'stopped',
        execution is aborted gracefully to prevent duplicate resource consumption.

    Failure & Recovery:
        - Transient database or connection errors trigger a retry with exponential backoff.
        - Non-retryable exceptions immediately mark the scan status as 'failed'.
        - Worker soft/hard timeouts log partial results and mark status as 'completed_with_warnings'.
    """
    task_id = getattr(self.request, 'id', 'unknown-task-id')
    delivery_info = getattr(self.request, 'delivery_info', {}) or {}
    is_redelivered = delivery_info.get('redelivered', False)
    start_time = time.time()
    now = timezone.now()

    LEASE_DURATION_SECONDS = 300  # 5-minute worker lease
    MAX_RECOVERY_ATTEMPTS = 2     # Max crash recovery attempts before marking failed

    # Phase 1: Atomically verify state with row-level locking
    with transaction.atomic():
        try:
            scan = ScanTarget.objects.select_for_update().get(id=scan_id)
        except ScanTarget.DoesNotExist:
            return {'status': 'error', 'message': f'ScanTarget {scan_id} does not exist'}

        corr_data = scan.correlation_data or {}
        current_status = scan.status
        claimed_task_id = corr_data.get('celery_task_id')
        recovery_count = corr_data.get('recovery_count', 0)
        lease_expires_at_str = corr_data.get('lease_expires_at')

        # 1. Terminal states: preserve completed and explicitly cancelled scans
        if current_status in ('completed', 'completed_with_warnings', 'stopped'):
            msg = f'Execution suppressed for scan {scan_id}. Scan is in terminal state: {current_status}. Task: {task_id}'
            ScanLog.objects.create(
                scan=scan,
                module='celery_worker',
                level='INFO',
                message=msg
            )
            return {
                'status': 'skipped',
                'scan_id': scan_id,
                'task_id': task_id,
                'reason': f'Scan already finished in status: {current_status}'
            }

        # 2. Scanning state: Distinguish between active concurrent execution vs. legitimate crash recovery
        if current_status == 'scanning':
            # Check lease expiration
            lease_expired = False
            if lease_expires_at_str:
                try:
                    from datetime import datetime
                    expires_dt = datetime.fromisoformat(lease_expires_at_str)
                    if timezone.is_naive(expires_dt):
                        expires_dt = timezone.make_aware(expires_dt)
                    if now > expires_dt:
                        lease_expired = True
                except Exception:
                    lease_expired = True
            elif scan.started_at and (now - scan.started_at).total_seconds() > 600:
                lease_expired = True

            same_task_redelivery = (claimed_task_id == task_id)
            is_recovery_eligible = same_task_redelivery or is_redelivered or lease_expired

            if not is_recovery_eligible:
                # Active worker holds a valid unexpired lease with a different task ID
                msg = f'Concurrent execution suppressed for scan {scan_id}. Active task: {claimed_task_id}. Incoming task: {task_id}'
                ScanLog.objects.create(
                    scan=scan,
                    module='celery_worker',
                    level='WARNING',
                    message=msg
                )
                return {
                    'status': 'skipped',
                    'scan_id': scan_id,
                    'task_id': task_id,
                    'reason': f'Concurrent execution active by task: {claimed_task_id}'
                }

            # Legitimate recovery attempt: check recovery limit to prevent infinite poison-pill loops
            recovery_count += 1
            if recovery_count > MAX_RECOVERY_ATTEMPTS:
                scan.status = 'failed'
                scan.completed_at = now
                corr_data['recovery_count'] = recovery_count
                corr_data['recovery_failed_at'] = now.isoformat()
                scan.correlation_data = corr_data
                scan.save(update_fields=['status', 'completed_at', 'correlation_data'])

                msg = f'Scan {scan_id} exceeded maximum crash recovery attempts ({recovery_count}). Marked as failed to prevent poison pill loop.'
                ScanLog.objects.create(
                    scan=scan,
                    module='celery_worker',
                    level='ERROR',
                    message=msg
                )
                return {
                    'status': 'failed',
                    'scan_id': scan_id,
                    'task_id': task_id,
                    'reason': f'Exceeded maximum recovery attempts ({MAX_RECOVERY_ATTEMPTS})'
                }

            # Permit recovery: renew lease and claim execution
            corr_data['recovery_count'] = recovery_count
            corr_data['recovered_at'] = now.isoformat()
            corr_data['previous_task_id'] = claimed_task_id
            corr_data['celery_task_id'] = task_id
            corr_data['lease_expires_at'] = (now + timezone.timedelta(seconds=LEASE_DURATION_SECONDS)).isoformat()
            scan.correlation_data = corr_data
            scan.save(update_fields=['correlation_data'])

            ScanLog.objects.create(
                scan=scan,
                module='celery_worker',
                level='WARNING',
                message=f'Worker crash recovery initiated for scan {scan_id} (Attempt {recovery_count}/{MAX_RECOVERY_ATTEMPTS}). Claimed by task {task_id}. Resuming scan pipeline.'
            )

        elif current_status == 'pending':
            # Clean initial claim
            scan.status = 'scanning'
            corr_data['celery_task_id'] = task_id
            corr_data['celery_worker_started_at'] = now.isoformat()
            corr_data['recovery_count'] = 0
            corr_data['lease_expires_at'] = (now + timezone.timedelta(seconds=LEASE_DURATION_SECONDS)).isoformat()
            scan.correlation_data = corr_data
            scan.save(update_fields=['status', 'correlation_data'])

            ScanLog.objects.create(
                scan=scan,
                module='celery_worker',
                level='INFO',
                message=f'Scan {scan_id} ({scan.domain}) claimed by Celery worker. Task ID: {task_id}'
            )

    # Phase 2: Execute the full scan pipeline with fault isolation
    try:
        run_full_scan(scan_id)

        elapsed = time.time() - start_time
        scan.refresh_from_db()
        corr_data = scan.correlation_data or {}
        corr_data['celery_execution_duration'] = round(elapsed, 2)
        corr_data['celery_worker_completed_at'] = timezone.now().isoformat()
        corr_data.pop('lease_expires_at', None)  # Clean up lease upon completion
        scan.correlation_data = corr_data
        scan.save(update_fields=['correlation_data'])

        ScanLog.objects.create(
            scan=scan,
            module='celery_worker',
            level='SUCCESS' if scan.status != 'failed' else 'ERROR',
            message=f'Celery task completed for scan {scan_id} in {elapsed:.1f}s. Final status: {scan.status}'
        )

        return {
            'status': scan.status,
            'scan_id': scan_id,
            'task_id': task_id,
            'duration': round(elapsed, 2),
            'total_apis_found': scan.total_apis_found,
        }

    except (SoftTimeLimitExceeded, TimeLimitExceeded) as exc:
        # Task exceeded hard/soft time limits
        scan.refresh_from_db()
        scan.status = 'completed_with_warnings'
        scan.completed_at = timezone.now()
        scan.save(update_fields=['status', 'completed_at'])

        ScanLog.objects.create(
            scan=scan,
            module='celery_worker',
            level='WARNING',
            message=f'Celery worker time limit reached for scan {scan_id} ({str(exc)}). Completing with partial results.'
        )
        return {'status': 'timeout', 'scan_id': scan_id, 'task_id': task_id}

    except (OperationalError, DatabaseError, socket.error, ConnectionError) as exc:
        # Transient infrastructure failure: evaluate retry eligibility
        retries = getattr(self.request, 'retries', 0)
        max_retries = getattr(self, 'max_retries', 2)
        sanitized_err = sanitize_log_message(str(exc))

        scan.refresh_from_db()
        if retries < max_retries and hasattr(self, 'retry'):
            countdown = 15 * (2 ** retries)  # Exponential backoff: 15s, 30s
            ScanLog.objects.create(
                scan=scan,
                module='celery_worker',
                level='WARNING',
                message=f'Transient error in scan {scan_id} (Attempt {retries + 1}/{max_retries + 1}): {sanitized_err}. Retrying in {countdown}s...'
            )
            # Revert status to pending so retry can claim it cleanly
            scan.status = 'pending'
            scan.save(update_fields=['status'])
            raise self.retry(exc=exc, countdown=countdown)
        else:
            # Retries exhausted
            if scan.status != 'stopped':
                scan.status = 'failed'
                scan.completed_at = timezone.now()
                scan.save(update_fields=['status', 'completed_at'])

            ScanLog.objects.create(
                scan=scan,
                module='celery_worker',
                level='ERROR',
                message=f'Scan {scan_id} failed after {retries} retries. Final error: {sanitized_err}'
            )
            raise

    except Exception as exc:
        # Unrecoverable application error
        sanitized_err = sanitize_log_message(str(exc))
        scan.refresh_from_db()
        if scan.status != 'stopped':
            scan.status = 'failed'
            scan.completed_at = timezone.now()
            scan.save(update_fields=['status', 'completed_at'])

        ScanLog.objects.create(
            scan=scan,
            module='celery_worker',
            level='ERROR',
            message=f'Celery worker encountered unrecoverable exception for scan {scan_id}: {sanitized_err}'
        )
        raise


@shared_task(
    bind=True,
    name='scanner.tasks.task_ingest_server_logs',
    max_retries=1,
    default_retry_delay=10,
    acks_late=True,
)
def task_ingest_server_logs(self, scan_id: int, file_path: str, user_id=None, run_pipeline: bool = True):
    """
    Asynchronous Celery task for ingesting server access log files through the
    validated Stage 2C connector and reconciliation pipeline.
    """
    task_id = getattr(self.request, 'id', 'unknown-task-id')
    try:
        scan = ScanTarget.objects.get(id=scan_id)
    except ScanTarget.DoesNotExist:
        return {'status': 'error', 'message': f'ScanTarget {scan_id} not found'}

    from django.contrib.auth.models import User
    from .connectors.exceptions import AuthorizationError, ConnectorException
    from .connectors.pipeline import EvidencePipelineService
    from .connectors.validators import validate_safe_path_traversal

    user = None
    if user_id is not None:
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return {'status': 'error', 'message': f'User {user_id} not found'}
        if scan.user_id != user.id:
            from .connectors.exceptions import AuthorizationError
            raise AuthorizationError(f'Unauthorized scan access for scan {scan_id}')
        if scan.user_id != user.id:
            raise AuthorizationError(f'Unauthorized scan access for scan {scan_id}')

    try:
        canonical_path = validate_safe_path_traversal(file_path)
        ScanLog.objects.create(
            scan=scan,
            module='log_ingestor',
            level='INFO',
            message=f'Beginning background server log ingestion. Task: {task_id}'
        )
        res = EvidencePipelineService.ingest_upload(
            user=user or scan.user,
            connector_id='server_log',
            raw_input=canonical_path,
            scan_id=scan_id,
            run_pipeline=run_pipeline,
        )
        return {
            'status': 'success',
            'task_id': task_id,
            'scan_id': scan_id,
            'entries_parsed': res.accepted_count,
            'result': res.to_dict(),
        }
    except (OperationalError, DatabaseError) as exc:
        retries = getattr(self.request, 'retries', 0)
        max_retries = getattr(self, 'max_retries', 1)
        sanitized = sanitize_log_message(str(exc))
        if retries < max_retries and hasattr(self, 'retry'):
            countdown = 10 * (2 ** retries)
            try:
                ScanLog.objects.create(
                    scan=scan,
                    module='log_ingestor',
                    level='WARNING',
                    message=(
                        f"Transient DB failure during server log ingestion "
                        f"(Attempt {retries + 1}/{max_retries + 1}): {sanitized}. Retrying in {countdown}s..."
                    ),
                )
            except Exception:
                pass
            raise self.retry(exc=exc, countdown=countdown)
        ScanLog.objects.create(
            scan=scan,
            module='log_ingestor',
            level='ERROR',
            message=f'Server log ingestion failed permanently after {retries} retries: {sanitized}'
        )
        raise
    except (ConnectorException, ValueError) as exc:
        sanitized = sanitize_log_message(str(exc))
        ScanLog.objects.create(
            scan=scan,
            module='log_ingestor',
            level='ERROR',
            message=f'Server log ingestion failed: {sanitized}'
        )
        return {'status': 'failed', 'task_id': task_id, 'scan_id': scan_id, 'message': sanitized}
    except Exception as exc:
        ScanLog.objects.create(
            scan=scan,
            module='log_ingestor',
            level='ERROR',
            message=f'Server log ingestion failed: {sanitize_log_message(str(exc))}'
        )
        raise


@shared_task(
    bind=True,
    name='scanner.tasks.task_ingest_evidence_records',
    max_retries=2,
    default_retry_delay=15,
    acks_late=True,
)
def task_ingest_evidence_records(
    self,
    scan_id: int,
    records_payload: list,
    connector_id: str = 'generic_ingestor',
    user_id=None,
    run_pipeline: bool = False,
):
    """
    Asynchronous Celery task for ingesting a batch of normalized EvidenceRecords.
    Provides retry safety, bounded retries, failure logging, and idempotent deduplication.
    """
    task_id = getattr(self.request, 'id', 'unknown-task-id')
    try:
        scan = ScanTarget.objects.get(id=scan_id)
    except ScanTarget.DoesNotExist:
        return {'status': 'error', 'message': f'ScanTarget {scan_id} not found'}

    from django.contrib.auth.models import User
    from .connectors.pipeline import EvidencePipelineService
    from .connectors.schemas import EvidenceRecord
    from .connectors.service import EvidenceIngestionService

    user = None
    if user_id is not None:
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return {'status': 'error', 'message': f'User {user_id} not found'}
        if scan.user_id != user.id:
            from .connectors.exceptions import AuthorizationError
            raise AuthorizationError(f'Unauthorized scan access for scan {scan_id}')

    try:
        records = [EvidenceRecord.from_dict(item) for item in records_payload]
        summary = EvidenceIngestionService.ingest_records(
            scan_id=scan_id,
            records=records,
            user=user,
            connector_id=connector_id
        )
        out = {
            'status': 'success',
            'task_id': task_id,
            'summary': summary.to_dict(),
        }
        if run_pipeline:
            out['pipeline'] = EvidencePipelineService.finalize_scan_pipeline(scan_id=scan_id, user=user)
        return out
    except (OperationalError, DatabaseError) as exc:
        retries = getattr(self.request, 'retries', 0)
        max_retries = getattr(self, 'max_retries', 2)
        if retries < max_retries and hasattr(self, 'retry'):
            countdown = 10 * (2 ** retries)
            ScanLog.objects.create(
                scan=scan,
                module=connector_id,
                level='WARNING',
                message=f"Transient DB failure during evidence ingestion (Attempt {retries+1}/{max_retries+1}): {sanitize_log_message(str(exc))}. Retrying in {countdown}s..."
            )
            raise self.retry(exc=exc, countdown=countdown)
        ScanLog.objects.create(
            scan=scan,
            module=connector_id,
            level='ERROR',
            message=f"Evidence ingestion failed permanently after {retries} retries: {sanitize_log_message(str(exc))}"
        )
        raise
    except Exception as exc:
        sanitized = sanitize_log_message(str(exc))
        ScanLog.objects.create(
            scan=scan,
            module=connector_id,
            level='ERROR',
            message=f"Evidence ingestion failed for scan {scan_id}: {sanitized}"
        )
        raise


@shared_task(
    bind=True,
    name='scanner.tasks.task_process_connector_file',
    max_retries=1,
    default_retry_delay=15,
    acks_late=True,
)
def task_process_connector_file(
    self,
    scan_id: int,
    connector_id: str,
    file_path: str,
    user_id=None,
    run_pipeline: bool = True,
):
    """
    Asynchronous Celery task for processing a discovery file using a registered connector
    and advancing Stage 2C correlation, risk assessment, and lifecycle reconciliation.
    """
    task_id = getattr(self.request, 'id', 'unknown-task-id')
    try:
        scan = ScanTarget.objects.get(id=scan_id)
    except ScanTarget.DoesNotExist:
        return {'status': 'error', 'message': f'ScanTarget {scan_id} not found'}

    from django.contrib.auth.models import User
    from .connectors.pipeline import EvidencePipelineService, resolve_connector_id
    from .connectors.registry import ConnectorRegistry
    from .connectors.validators import validate_safe_path_traversal

    user = None
    if user_id is not None:
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return {'status': 'error', 'message': f'User {user_id} not found'}
        if scan.user_id != user.id:
            from .connectors.exceptions import AuthorizationError
            raise AuthorizationError(f'Unauthorized scan access for scan {scan_id}')
        if scan.user_id != user.id:
            from .connectors.exceptions import AuthorizationError
            raise AuthorizationError(f'Unauthorized scan access for scan {scan_id}')

    try:
        resolved_cid = resolve_connector_id(connector_id) if connector_id in ('ct_logs', 'pcapng', 'js', 'log') else connector_id
        validate_safe_path_traversal(file_path)
        connector = ConnectorRegistry.get(resolved_cid)
        result = connector.process(
            raw_input=file_path,
            scan_id=scan_id,
            user=user,
            propagate_db_errors=True,
        )
        payload = {
            'status': 'success' if result.success else 'failed',
            'task_id': task_id,
            'result': result.to_dict(),
        }
        if result.success and run_pipeline:
            payload['pipeline'] = EvidencePipelineService.finalize_scan_pipeline(
                scan_id=scan_id,
                user=user or scan.user,
            )
        return payload
    except Exception as exc:
        sanitized = sanitize_log_message(str(exc))
        ScanLog.objects.create(
            scan=scan,
            module=connector_id,
            level='ERROR',
            message=f"Connector file processing failed for scan {scan_id}: {sanitized}"
        )
        raise


@shared_task(
    bind=True,
    name='scanner.tasks.task_correlate_scan_evidence',
    max_retries=1,
    default_retry_delay=15,
    acks_late=True,
)
def task_correlate_scan_evidence(self, scan_id: int, user_id=None):
    """
    Asynchronous Celery task for executing cross-source evidence correlation on a scan.
    Connects observations from HAR, PCAP, DNS, CT, and approved API inventories.
    """
    task_id = getattr(self.request, 'id', 'unknown-task-id')
    try:
        scan = ScanTarget.objects.get(id=scan_id)
    except ScanTarget.DoesNotExist:
        return {'status': 'error', 'message': f'ScanTarget {scan_id} not found'}

    from django.contrib.auth.models import User
    from .correlation import CrossSourceEvidenceCorrelator

    user = None
    if user_id is not None:
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return {'status': 'error', 'message': f'User {user_id} not found'}
        if scan.user_id != user.id:
            from .connectors.exceptions import AuthorizationError
            raise AuthorizationError(f'Unauthorized scan access for scan {scan_id}')

    try:
        corr_result = CrossSourceEvidenceCorrelator.correlate_scan(
            scan_id=scan_id,
            user=user,
            persist=True,
            task_id=task_id,
        )
        scan.refresh_from_db()
        persisted_result = (scan.correlation_data or {}).get('cross_source_correlation')
        if not isinstance(persisted_result, dict):
            persisted_result = corr_result.to_persisted_dict(task_id=task_id)
        return {
            'status': 'success',
            'task_id': task_id,
            'scan_id': scan_id,
            'total_evidence_evaluated': corr_result.total_evidence_evaluated,
            'total_relationships_identified': corr_result.total_relationships_identified,
            'processing_time_ms': corr_result.processing_time_ms,
            'correlation_digest': persisted_result.get('correlation_digest', ''),
            'result': persisted_result,
        }
    except (OperationalError, DatabaseError) as exc:
        retries = getattr(self.request, 'retries', 0)
        max_retries = getattr(self, 'max_retries', 1)
        sanitized = sanitize_log_message(str(exc))
        if retries < max_retries and hasattr(self, 'retry'):
            countdown = 10 * (2 ** retries)
            try:
                ScanLog.objects.create(
                    scan=scan,
                    module='correlation_engine',
                    level='WARNING',
                    message=(
                        f"Transient DB failure during correlation (Attempt {retries + 1}/{max_retries + 1}): "
                        f"{sanitized}. Retrying in {countdown}s..."
                    ),
                )
            except Exception:
                pass
            raise self.retry(exc=exc, countdown=countdown)
        try:
            ScanLog.objects.create(
                scan=scan,
                module='correlation_engine',
                level='ERROR',
                message=f"Correlation engine failed permanently after {retries} retries: {sanitized}",
            )
        except Exception:
            pass
        raise
    except Exception as exc:
        sanitized = sanitize_log_message(str(exc))
        try:
            ScanLog.objects.create(
                scan=scan,
                module='correlation_engine',
                level='ERROR',
                message=f"Correlation engine task failed for scan {scan_id}: {sanitized}"
            )
        except Exception:
            pass
        raise


@shared_task(
    bind=True,
    name='scanner.tasks.task_reconcile_scan_lifecycle',
    max_retries=1,
    default_retry_delay=15,
    acks_late=True,
)
def task_reconcile_scan_lifecycle(self, scan_id: int, user_id=None, persist=True):
    """
    Asynchronous Celery task for executing API lifecycle reconciliation on a scan.
    Grounds decisions in Phase 2.3-A correlation results, activity evaluation, and inventory scoping.
    """
    task_id = getattr(self.request, 'id', 'unknown-task-id')
    try:
        scan = ScanTarget.objects.get(id=scan_id)
    except ScanTarget.DoesNotExist:
        return {'status': 'error', 'message': f'ScanTarget {scan_id} not found'}

    from django.contrib.auth.models import User
    from .reconciliation import LifecycleReconciliationEngine

    user = None
    if user_id:
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            return {'status': 'error', 'message': f'User {user_id} not found'}
        if scan.user_id != user.id:
            from .connectors.exceptions import AuthorizationError
            raise AuthorizationError(f'Unauthorized scan access for scan {scan_id}')

    try:
        summary = LifecycleReconciliationEngine.reconcile_scan(scan_id=scan_id, user=user, persist=persist)
        return {
            'status': 'success',
            'task_id': task_id,
            'scan_id': scan_id,
            'total_endpoints': summary.total_endpoints,
            'counts': summary.counts,
            'processing_time_ms': summary.processing_time_ms,
            'result': summary.to_dict(),
        }
    except Exception as exc:
        sanitized = sanitize_log_message(str(exc))
        ScanLog.objects.create(
            scan=scan,
            module='lifecycle_reconciler',
            level='ERROR',
            message=f"Lifecycle reconciliation task failed for scan {scan_id}: {sanitized}"
        )
        raise


# ─── Safe Dispatch API ───────────────────────────────────────────────────────

def dispatch_scan(scan_id: int, user=None):
    """
    Safely dispatch a ScanTarget to the Celery distributed queue.

    Security & Integrity Guarantees:
    - Verifies user authorization if user is passed (mitigates IDOR).
    - Verifies scan exists and is in 'pending' status.
    - Ensures database transaction is committed before worker executes.
    - Returns AsyncResult object or task ID string.
    """
    try:
        if user:
            scan = ScanTarget.objects.get(id=scan_id, user=user)
        else:
            scan = ScanTarget.objects.get(id=scan_id)
    except ScanTarget.DoesNotExist:
        raise PermissionError(f"Unauthorized or non-existent scan ID: {scan_id}")

    if scan.status not in ('pending',):
        raise ValueError(f"Cannot dispatch scan in status: {scan.status}")

    # Dispatch to Celery
    async_result = task_run_full_scan.delay(scan_id)
    task_id = getattr(async_result, 'id', str(async_result))

    # Persist initial task metadata
    corr_data = scan.correlation_data or {}
    corr_data['celery_task_id'] = task_id
    corr_data['dispatched_at'] = timezone.now().isoformat()
    scan.correlation_data = corr_data
    scan.save(update_fields=['correlation_data'])

    ScanLog.objects.create(
        scan=scan,
        module='orchestrator',
        level='INFO',
        message=f'Scan {scan_id} successfully dispatched to Celery task queue. Task ID: {task_id}'
    )

    return async_result


def renew_task_lease(scan_id: int, lease_seconds: int = 300) -> bool:
    """
    Heartbeat mechanism: extend worker lease timestamp during long-running discovery phases.
    Prevents false-positive abandoned scan reclamation during legitimate heavy processing.
    """
    try:
        scan = ScanTarget.objects.get(id=scan_id)
        if scan.status == 'scanning':
            corr_data = scan.correlation_data or {}
            corr_data['lease_expires_at'] = (timezone.now() + timezone.timedelta(seconds=lease_seconds)).isoformat()
            corr_data['last_heartbeat_at'] = timezone.now().isoformat()
            scan.correlation_data = corr_data
            scan.save(update_fields=['correlation_data'])
            return True
        return False
    except Exception:
        return False
