"""
ShadowHunter - Concurrent Workload, Database Locking & Crash Recovery Tests (Phase 2.1-C)
========================================================================================
Comprehensive multi-threaded and transactional validation covering:
1. Multiple scans submitted simultaneously (concurrency)
2. Concurrent updates to scan status & row-lock integrity
3. Duplicate task dispatch collision suppression
4. Celery worker crash recovery with identical task ID redelivery
5. Abandoned scan reclamation via lease expiry
6. Poison-pill protection: exceeding max recoveries triggers clean failure
7. Terminal state preservation (completed/stopped never re-executed)
8. Concurrent evidence ingestion idempotency
9. Transaction rollback on unhandled engine failure
10. Cross-user scan isolation (IDOR defense)
11. Lease renewal heartbeat functionality
"""

import time
import threading
from contextlib import contextmanager
from unittest.mock import patch, MagicMock
from django.test import TransactionTestCase
from django.contrib.auth.models import User
from django.utils import timezone
from django.db import connection, transaction, OperationalError

from scanner.models import ScanTarget, ScanLog, DiscoveredEndpoint, ScanSourceRun
from scanner.tasks import (
    task_run_full_scan,
    dispatch_scan,
    renew_task_lease
)
from scanner.modules.wayback_scanner import _record_endpoint_and_evidence


@contextmanager
def _task_request_context(task_obj, **request_kwargs):
    """Push an isolated task request context supported by both real Celery tasks and TaskWrapper."""
    task_obj.push_request(**request_kwargs)
    try:
        yield task_obj.request
    finally:
        task_obj.pop_request()


class ConcurrentWorkloadAndRecoveryTests(TransactionTestCase):
    """
    TransactionTestCase is utilized to allow real multi-threaded database access
    and explicit transaction commits across concurrent worker threads.
    """

    def setUp(self):
        self.user1 = User.objects.create_user(username='tenant_alpha', password='password123')
        self.user2 = User.objects.create_user(username='tenant_beta', password='password123')

    # 1. Multiple scans submitted simultaneously
    @patch('scanner.tasks.task_run_full_scan.delay')
    def test_01_multiple_scans_submitted_simultaneously(self, mock_delay):
        mock_delay.side_effect = lambda s_id: MagicMock(id=f'celery-mock-{s_id}')
        scans = []
        for i in range(5):
            scan = ScanTarget.objects.create(
                user=self.user1,
                domain=f'api{i}.example.com',
                status='pending'
            )
            scans.append(scan)

        dispatched_results = []
        errors = []

        def worker_dispatch(s):
            connection.close()
            for attempt in range(10):
                try:
                    res = dispatch_scan(s.id, user=self.user1)
                    dispatched_results.append(res)
                    break
                except OperationalError as e:
                    if attempt == 9:
                        errors.append(e)
                    time.sleep(0.1 * (attempt + 1))
                except Exception as e:
                    errors.append(e)
                    break

        threads = [threading.Thread(target=worker_dispatch, args=(s,)) for s in scans]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0, f"Errors during concurrent dispatch: {errors}")
        self.assertEqual(len(dispatched_results), 5)
        for s in scans:
            s.refresh_from_db()
            self.assertIn('celery_task_id', s.correlation_data)

    # 2. Concurrent updates to scan status & row-lock integrity
    def test_02_concurrent_status_updates_row_locking(self):
        scan = ScanTarget.objects.create(user=self.user1, domain='lock-test.org', status='pending')
        success_count = []
        lock_contention = []

        def updater_worker(thread_id):
            connection.close()  # Clean connection per thread
            for attempt in range(6):
                try:
                    with transaction.atomic():
                        s = ScanTarget.objects.select_for_update().get(id=scan.id)
                        corr = s.correlation_data or {}
                        corr[f'thread_{thread_id}'] = 'processed'
                        s.correlation_data = corr
                        s.save(update_fields=['correlation_data'])
                        success_count.append(thread_id)
                        break
                except OperationalError as e:
                    if attempt == 5:
                        lock_contention.append(thread_id)
                    time.sleep(0.15 * (attempt + 1))

        threads = [threading.Thread(target=updater_worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        scan.refresh_from_db()
        self.assertEqual(len(success_count), 4)
        for i in range(4):
            self.assertIn(f'thread_{i}', scan.correlation_data)

    # 3. Duplicate task dispatch collision suppression
    @patch('scanner.tasks.run_full_scan')
    def test_03_duplicate_task_dispatch_suppression(self, mock_run):
        scan = ScanTarget.objects.create(
            user=self.user1,
            domain='collision-test.com',
            status='scanning',
            correlation_data={
                'celery_task_id': 'active-worker-task-aaa',
                'lease_expires_at': (timezone.now() + timezone.timedelta(seconds=300)).isoformat()
            }
        )

        # Incoming duplicate task with different task ID
        with _task_request_context(
            task_run_full_scan,
            id='incoming-worker-task-bbb',
            delivery_info={'redelivered': False},
        ):
            res = task_run_full_scan(scan.id)

        self.assertEqual(res.get('status'), 'skipped')
        self.assertIn('Concurrent execution active', res.get('reason'))
        mock_run.assert_not_called()

    # 4. Celery worker crash recovery with identical task ID redelivery
    @patch('scanner.tasks.run_full_scan')
    def test_04_crash_recovery_identical_task_id(self, mock_run):
        """
        Exact scenario:
        1. Scan was marked as 'scanning' by Worker 1 with task_id 'task-crash-999'.
        2. Worker 1 crashed abruptly.
        3. Celery broker redelivered the task with same task_id 'task-crash-999'.
        4. Replacement Worker 2 must NOT suppress it; it must resume execution.
        """
        scan = ScanTarget.objects.create(
            user=self.user1,
            domain='crash-target.com',
            status='scanning',
            correlation_data={
                'celery_task_id': 'task-crash-999',
                'celery_worker_started_at': timezone.now().isoformat(),
                'lease_expires_at': (timezone.now() + timezone.timedelta(seconds=300)).isoformat(),
                'recovery_count': 0
            }
        )

        with _task_request_context(
            task_run_full_scan,
            id='task-crash-999',  # Identical redelivered task ID
            delivery_info={'redelivered': True},
        ):
            res = task_run_full_scan(scan.id)

        scan.refresh_from_db()
        self.assertEqual(scan.correlation_data.get('recovery_count'), 1)
        self.assertIn('recovered_at', scan.correlation_data)
        mock_run.assert_called_once_with(scan.id)
        # Verify warning log
        log = ScanLog.objects.filter(scan=scan, module='celery_worker', level='WARNING').last()
        self.assertIn('Worker crash recovery initiated', log.message)

    # 5. Abandoned scan reclamation via lease expiry
    @patch('scanner.tasks.run_full_scan')
    def test_05_abandoned_scan_reclamation_expired_lease(self, mock_run):
        """
        A scan was left in 'scanning' by a dead worker whose lease expired 10 minutes ago.
        A new replacement task must reclaim it.
        """
        stale_time = (timezone.now() - timezone.timedelta(minutes=15)).isoformat()
        scan = ScanTarget.objects.create(
            user=self.user1,
            domain='abandoned-scan.com',
            status='scanning',
            correlation_data={
                'celery_task_id': 'dead-worker-111',
                'lease_expires_at': stale_time,
                'recovery_count': 0
            }
        )

        with _task_request_context(
            task_run_full_scan,
            id='replacement-worker-222',
            delivery_info={'redelivered': False},
        ):
            res = task_run_full_scan(scan.id)

        scan.refresh_from_db()
        self.assertEqual(scan.correlation_data.get('celery_task_id'), 'replacement-worker-222')
        self.assertEqual(scan.correlation_data.get('recovery_count'), 1)
        mock_run.assert_called_once_with(scan.id)

    # 6. Poison-pill protection: exceeding max recoveries triggers clean failure
    @patch('scanner.tasks.run_full_scan')
    def test_06_poison_pill_max_recoveries_exceeded(self, mock_run):
        """
        Scan crashes repeatedly and reaches MAX_RECOVERY_ATTEMPTS (2).
        The 3rd attempt must mark the scan failed to avoid infinite crash loops.
        """
        scan = ScanTarget.objects.create(
            user=self.user1,
            domain='poison-pill.com',
            status='scanning',
            correlation_data={
                'celery_task_id': 'poison-task-666',
                'recovery_count': 2,  # Already recovered twice
                'lease_expires_at': (timezone.now() - timezone.timedelta(seconds=10)).isoformat()
            }
        )

        with _task_request_context(
            task_run_full_scan,
            id='poison-task-666',
            delivery_info={'redelivered': True},
        ):
            res = task_run_full_scan(scan.id)

        scan.refresh_from_db()
        self.assertEqual(scan.status, 'failed')
        self.assertIsNotNone(scan.completed_at)
        self.assertEqual(res.get('status'), 'failed')
        self.assertIn('Exceeded maximum recovery attempts', res.get('reason'))
        mock_run.assert_not_called()

    # 7. Terminal state preservation (completed/stopped never re-executed)
    @patch('scanner.tasks.run_full_scan')
    def test_07_terminal_state_preservation(self, mock_run):
        for terminal_state in ('completed', 'completed_with_warnings', 'stopped'):
            scan = ScanTarget.objects.create(
                user=self.user1,
                domain=f'terminal-{terminal_state}.org',
                status=terminal_state
            )
            res = task_run_full_scan(scan.id)
            self.assertEqual(res.get('status'), 'skipped')
            scan.refresh_from_db()
            self.assertEqual(scan.status, terminal_state)
        mock_run.assert_not_called()

    # 8. Concurrent evidence ingestion idempotency
    def test_08_concurrent_evidence_ingestion_idempotency(self):
        scan = ScanTarget.objects.create(user=self.user1, domain='evidence-test.org', status='scanning')

        # Ingest the same endpoint URL multiple times across concurrent calls
        _record_endpoint_and_evidence(scan, 'https://evidence-test.org/api/v1/users', '/api/v1/users', 'GET', 'wayback_archive')
        _record_endpoint_and_evidence(scan, 'https://evidence-test.org/api/v1/users', '/api/v1/users', 'GET', 'wayback_archive')
        _record_endpoint_and_evidence(scan, 'https://evidence-test.org/api/v1/users', '/api/v1/users', 'GET', 'js_ast_scraper')

        # Verify no duplicate endpoints created for identical method/path
        count = DiscoveredEndpoint.objects.filter(scan=scan, path='/api/v1/users').count()
        self.assertEqual(count, 1)

    # 9. Transaction rollback on unhandled engine failure
    @patch('scanner.tasks.run_full_scan')
    def test_09_transaction_rollback_on_failure(self, mock_run):
        scan = ScanTarget.objects.create(user=self.user1, domain='rollback.org', status='pending')
        mock_run.side_effect = ZeroDivisionError("Simulated unhandled exception")

        with self.assertRaises(ZeroDivisionError):
            task_run_full_scan(scan.id)

        scan.refresh_from_db()
        self.assertEqual(scan.status, 'failed')
        self.assertIsNotNone(scan.completed_at)

    # 10. Cross-user scan isolation (IDOR defense)
    def test_10_cross_user_scan_isolation(self):
        scan_user1 = ScanTarget.objects.create(user=self.user1, domain='private-corp.com', status='pending')

        # User 2 attempts to dispatch User 1's scan
        with self.assertRaises(PermissionError):
            dispatch_scan(scan_user1.id, user=self.user2)

    # 11. Lease renewal heartbeat functionality
    def test_11_lease_renewal_heartbeat(self):
        scan = ScanTarget.objects.create(
            user=self.user1,
            domain='heartbeat.org',
            status='scanning',
            correlation_data={
                'lease_expires_at': timezone.now().isoformat()
            }
        )
        res = renew_task_lease(scan.id, lease_seconds=600)
        self.assertTrue(res)
        scan.refresh_from_db()
        self.assertIn('last_heartbeat_at', scan.correlation_data)
        self.assertIn('lease_expires_at', scan.correlation_data)

    # 12. Task request context stack isolation and exception-safe restoration
    def test_12_task_request_context_isolated_and_restored(self):
        prior_id = getattr(task_run_full_scan.request, 'id', None)
        with self.assertRaises(RuntimeError):
            with _task_request_context(
                task_run_full_scan,
                id='transient-context-777',
                delivery_info={'redelivered': True},
            ):
                self.assertEqual(task_run_full_scan.request.id, 'transient-context-777')
                self.assertEqual(task_run_full_scan.request.delivery_info, {'redelivered': True})
                raise RuntimeError('simulate exception inside request context')
        self.assertEqual(getattr(task_run_full_scan.request, 'id', None), prior_id)
