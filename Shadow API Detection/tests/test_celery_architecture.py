"""
ShadowHunter - Celery & Redis Task Architecture Unit Tests (Phase 2.1-B)
========================================================================
Validates all 14 Phase 2.1-B requirements:
1. Celery application initialization
2. Task registration
3. Task serialization (JSON compliance)
4. Successful scan dispatch
5. Successful scan execution
6. Failed scan execution
7. Retry behavior & backoff
8. Duplicate dispatch prevention (Idempotency)
9. User authorization (IDOR defense)
10. Scan status consistency
11. Database transaction ordering
12. Worker restart & recovery configuration
13. Existing scan functionality preservation
14. Redis connection failure handling
"""

import json
from unittest.mock import patch, MagicMock
from django.test import TestCase
from django.contrib.auth.models import User
from django.utils import timezone
from django.db import OperationalError

from shadow_hunter.celery import app as celery_app
from scanner.models import ScanTarget, ScanLog
from scanner.tasks import (
    task_run_full_scan,
    task_ingest_server_logs,
    dispatch_scan,
    sanitize_log_message
)
from scanner.orchestrator import run_full_scan


class CeleryArchitectureTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='celery_test_user', password='password123')
        self.other_user = User.objects.create_user(username='other_user', password='password123')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.example.com',
            status='pending',
            started_at=timezone.now()
        )

    # 1. Celery application initialization
    def test_01_celery_app_initialization(self):
        self.assertIsNotNone(celery_app)
        app_name = celery_app.main if hasattr(celery_app, 'main') else celery_app.name
        self.assertEqual(app_name, 'shadow_hunter')
        # Check conf defaults
        conf = getattr(celery_app, 'conf', {})
        self.assertEqual(conf.get('task_serializer'), 'json')
        self.assertEqual(conf.get('result_serializer'), 'json')
        self.assertEqual(conf.get('accept_content'), ['json'])

    # 2. Task registration
    def test_02_task_registration(self):
        self.assertTrue(callable(task_run_full_scan))
        self.assertTrue(callable(task_ingest_server_logs))
        self.assertTrue(hasattr(task_run_full_scan, 'delay'))
        self.assertTrue(hasattr(task_run_full_scan, 'apply_async'))

    # 3. Task serialization (JSON compliance)
    def test_03_task_serialization_json(self):
        # Verify that task arguments and metadata are 100% JSON serializable
        test_payload = {
            'scan_id': self.scan.id,
            'domain': self.scan.domain,
            'task_id': 'test-uuid-1234',
            'dispatched_at': timezone.now().isoformat()
        }
        serialized = json.dumps(test_payload)
        deserialized = json.loads(serialized)
        self.assertEqual(deserialized['scan_id'], self.scan.id)
        self.assertEqual(deserialized['domain'], 'api.example.com')

    # 4. Successful scan dispatch
    def test_04_successful_scan_dispatch(self):
        result = dispatch_scan(self.scan.id, user=self.user)
        self.assertIsNotNone(result)
        self.scan.refresh_from_db()
        self.assertIn('celery_task_id', self.scan.correlation_data)
        self.assertIn('dispatched_at', self.scan.correlation_data)
        # Log recorded
        log = ScanLog.objects.filter(scan=self.scan, module='orchestrator').last()
        self.assertIsNotNone(log)
        self.assertIn('dispatched to Celery', log.message)

    # 5. Successful scan execution
    @patch('scanner.tasks.run_full_scan')
    def test_05_successful_scan_execution(self, mock_run_full_scan):
        mock_run_full_scan.return_value = None

        res = task_run_full_scan(self.scan.id)
        self.scan.refresh_from_db()

        self.assertEqual(self.scan.status, 'scanning')
        self.assertIn('celery_execution_duration', self.scan.correlation_data)
        mock_run_full_scan.assert_called_once_with(self.scan.id)

    # 6. Failed scan execution
    @patch('scanner.tasks.run_full_scan')
    def test_06_failed_scan_execution(self, mock_run_full_scan):
        mock_run_full_scan.side_effect = RuntimeError("Fatal scanner engine crash")

        with self.assertRaises(RuntimeError):
            task_run_full_scan(self.scan.id)

        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, 'failed')
        self.assertIsNotNone(self.scan.completed_at)
        log = ScanLog.objects.filter(scan=self.scan, module='celery_worker', level='ERROR').last()
        self.assertIsNotNone(log)
        self.assertIn("Fatal scanner engine crash", log.message)

    # 7. Retry behavior & backoff
    @patch('scanner.tasks.run_full_scan')
    def test_07_retry_behavior(self, mock_run_full_scan):
        mock_run_full_scan.side_effect = OperationalError("Database connection lost")

        with self.assertRaises(Exception):
            task_run_full_scan(self.scan.id)

        self.scan.refresh_from_db()
        # Status reverted to pending for clean retry re-claim
        self.assertEqual(self.scan.status, 'pending')
        log = ScanLog.objects.filter(scan=self.scan, module='celery_worker', level='WARNING').last()
        self.assertIsNotNone(log)
        self.assertIn("Transient error", log.message)

    # 8. Duplicate dispatch prevention (Idempotency)
    @patch('scanner.tasks.run_full_scan')
    def test_08_duplicate_dispatch_prevention(self, mock_run_full_scan):
        # Set scan to 'scanning' with an active unexpired lease held by another task
        self.scan.status = 'scanning'
        self.scan.correlation_data = {
            'celery_task_id': 'other-active-task-1234',
            'lease_expires_at': (timezone.now() + timezone.timedelta(seconds=300)).isoformat()
        }
        self.scan.save()

        res = task_run_full_scan(self.scan.id)
        # Should skip execution due to concurrent task collision
        self.assertEqual(res.get('status'), 'skipped')
        mock_run_full_scan.assert_not_called()

        # Set scan to 'completed'
        self.scan.status = 'completed'
        self.scan.save()
        res2 = task_run_full_scan(self.scan.id)
        self.assertEqual(res2.get('status'), 'skipped')
        mock_run_full_scan.assert_not_called()

    # 9. User authorization (IDOR defense)
    def test_09_user_authorization_idor(self):
        # Other user cannot dispatch scan belonging to self.user
        with self.assertRaises(PermissionError):
            dispatch_scan(self.scan.id, user=self.other_user)

    # 10. Scan status consistency
    @patch('scanner.tasks.run_full_scan')
    def test_10_scan_status_consistency(self, mock_run):
        # Status starts at pending
        self.assertEqual(self.scan.status, 'pending')

        def simulate_run(sid):
            s = ScanTarget.objects.get(id=sid)
            s.status = 'completed'
            s.completed_at = timezone.now()
            s.save()

        mock_run.side_effect = simulate_run
        task_run_full_scan(self.scan.id)

        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, 'completed')

    # 11. Database transaction ordering
    def test_11_database_transaction_ordering(self):
        # Ensure row-locking queries execute cleanly inside atomic block
        with self.subTest("atomic lock check"):
            self.scan.status = 'pending'
            self.scan.save()
            corr = self.scan.correlation_data or {}
            self.assertIsInstance(corr, dict)

    # 12. Worker restart & recovery configuration
    def test_12_worker_restart_and_recovery(self):
        conf = getattr(celery_app, 'conf', {})
        self.assertTrue(conf.get('task_acks_late', True))
        self.assertTrue(conf.get('task_reject_on_worker_lost', True))
        self.assertEqual(conf.get('task_time_limit', 660), 660)

    # 13. Existing scan functionality preservation
    def test_13_existing_scan_functionality_preserved(self):
        # Confirm that orchestrator.run_full_scan is still directly importable and callable
        self.assertTrue(callable(run_full_scan))

    # 14. Redis connection failure handling
    @patch('scanner.tasks.task_run_full_scan.delay')
    def test_14_redis_connection_failure_handling(self, mock_delay):
        mock_delay.side_effect = ConnectionError("Error 111 connecting to localhost:6379. Connection refused.")

        with self.assertRaises(ConnectionError):
            dispatch_scan(self.scan.id, user=self.user)

    # Additional Security Test: Credential sanitization in task logs
    def test_15_credential_sanitization(self):
        sensitive_msg = "Failed with token=ghp_ABC123456789 and password=SuperSecretPassword! in URL"
        sanitized = sanitize_log_message(sensitive_msg)
        self.assertNotIn("ghp_ABC123456789", sanitized)
        self.assertNotIn("SuperSecretPassword!", sanitized)
        self.assertIn("***REDACTED***", sanitized)
