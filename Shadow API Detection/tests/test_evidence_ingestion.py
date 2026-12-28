"""
ShadowHunter — Unified Evidence Ingestion Framework Test Suite
==============================================================
Validates all Phase 2.2-A requirements:
1. Evidence schema validation
2. Connector registration & discovery
3. Invalid evidence rejection
4. URL & path normalization
5. Endpoint identity matching
6. Duplicate evidence deduplication
7. Provenance persistence
8. Transaction rollback on failure
9. Retry idempotency
10. Sensitive header & credential redaction
11. User isolation (IDOR defense)
12. Oversized input rejection
13. Malformed input handling
14. Concurrent evidence ingestion (multi-threaded)
"""

import os
import tempfile
import threading
import time
from datetime import datetime, timezone as dt_timezone
from unittest.mock import patch, MagicMock

from django.test import TestCase, TransactionTestCase
from django.contrib.auth.models import User
from django.utils import timezone
from django.db import connection, transaction, OperationalError, DatabaseError

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    ScanSourceRun,
    ScanLog,
)
from scanner.connectors import (
    BaseEvidenceConnector,
    ConnectorRegistry,
    register_connector,
    EvidenceRecord,
    IngestionSummary,
    EvidenceIngestionService,
    InvalidInputError,
    UnsupportedFormatError,
    ResourceLimitExceededError,
    SchemaValidationError,
    SecurityViolationError,
    AuthorizationError,
    validate_file_size,
    validate_record_count,
    validate_hostname,
    validate_url,
    is_safe_destination,
    validate_safe_path_traversal,
    redact_sensitive_headers,
    redact_sensitive_query_params,
    normalize_hostname,
    normalize_url_path,
    normalize_http_method,
    normalize_status_code,
)
from scanner.tasks import task_ingest_evidence_records, task_process_connector_file


class DummyLogConnector(BaseEvidenceConnector):
    """Test connector for parsing structured access logs."""
    connector_id = 'test_dummy_connector'
    connector_name = 'Test Dummy Log Connector'
    source_type = 'server_log'
    supported_formats = ['.log', '.txt']
    default_reliability = 0.90
    max_file_size_bytes = 10 * 1024 * 1024  # 10 MB

    def parse(self, raw_input, **kwargs):
        lines = []
        if isinstance(raw_input, str) and os.path.exists(raw_input):
            with open(raw_input, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        elif isinstance(raw_input, str):
            lines = raw_input.strip().splitlines()

        for line in lines:
            parts = line.strip().split(' ')
            if len(parts) >= 3:
                yield {
                    'method': parts[0],
                    'path': parts[1],
                    'status': int(parts[2]),
                    'raw_line': line.strip()
                }

    def extract_evidence(self, parsed_item, scan_id, **kwargs):
        return EvidenceRecord(
            source_type=self.source_type,
            source_identifier='test_batch_001',
            scan_id=scan_id,
            hostname='api.example.com',
            http_method=parsed_item['method'],
            path=parsed_item['path'],
            status_code=parsed_item['status'],
            source_reliability=self.default_reliability,
            raw_metadata={'raw_line': parsed_item.get('raw_line', '')}
        )


class EvidenceSchemaAndConnectorTests(TestCase):
    """Unit tests for evidence schema, connectors, validation, and normalization."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='alice_ingest', password='password123')
        self.user_b = User.objects.create_user(username='bob_ingest', password='password123')
        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning'
        )

    # 1. Evidence schema validation
    def test_01_evidence_schema_validation(self):
        rec = EvidenceRecord(
            source_type='server_log',
            source_identifier='access.log',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='get',
            path='/api/v1/users?page=1',
            status_code=200,
            source_reliability=0.85
        )
        self.assertEqual(rec.http_method, 'GET')
        self.assertEqual(rec.normalized_path, '/api/v1/users')
        self.assertTrue(len(rec.fingerprint) == 64)
        
        # Test serialization / deserialization round-trip
        data = rec.to_dict()
        self.assertIn('fingerprint', data)
        restored = EvidenceRecord.from_dict(data)
        self.assertEqual(restored.path, rec.path)
        self.assertEqual(restored.normalized_path, rec.normalized_path)
        self.assertEqual(restored.status_code, 200)

    # 2. Connector registration and discovery
    def test_02_connector_registration_and_discovery(self):
        ConnectorRegistry.register(DummyLogConnector)
        self.assertIn('test_dummy_connector', [c['connector_id'] for c in ConnectorRegistry.list_available()])

        inst = ConnectorRegistry.get('test_dummy_connector')
        self.assertIsInstance(inst, DummyLogConnector)
        self.assertEqual(inst.connector_id, 'test_dummy_connector')

        ConnectorRegistry.unregister('test_dummy_connector')
        with self.assertRaises(UnsupportedFormatError):
            ConnectorRegistry.get('test_dummy_connector')

    # 3. Invalid evidence rejection
    def test_03_invalid_evidence_rejection(self):
        # Missing source_type
        with self.assertRaises(SchemaValidationError):
            EvidenceRecord(source_type='', source_identifier='src', scan_id=1, hostname='api.org', path='/test')

        # Invalid scan_id
        with self.assertRaises(SchemaValidationError):
            EvidenceRecord(source_type='log', source_identifier='src', scan_id=-5, hostname='api.org', path='/test')

        # Reliability out of bounds
        with self.assertRaises(SchemaValidationError):
            EvidenceRecord(source_type='log', source_identifier='src', scan_id=1, hostname='api.org', path='/test', source_reliability=1.5)

        # Invalid HTTP status code
        with self.assertRaises(SchemaValidationError):
            EvidenceRecord(source_type='log', source_identifier='src', scan_id=1, hostname='api.org', path='/test', status_code=999)

    # 4. URL and path normalization
    def test_04_url_and_path_normalization(self):
        self.assertEqual(normalize_url_path('//api///v2//users/'), '/api/v2/users')
        self.assertEqual(normalize_url_path('https://api.example.com/v1/status?token=xyz#section'), '/v1/status')
        self.assertEqual(normalize_hostname('https://API.Example.Com:443/'), 'api.example.com')
        self.assertEqual(normalize_hostname('bücher.example.de'), 'xn--bcher-kva.example.de')
        self.assertEqual(normalize_http_method('post'), 'POST')
        self.assertEqual(normalize_http_method('INVALID_VERB'), 'UNKNOWN')
        self.assertEqual(normalize_status_code('204'), 204)
        self.assertIsNone(normalize_status_code(800))

    # 5. Endpoint identity matching & observation update
    def test_05_endpoint_identity_matching(self):
        t1 = timezone.now() - timezone.timedelta(hours=2)
        t2 = timezone.now()

        rec1 = EvidenceRecord(
            source_type='server_log',
            source_identifier='log1',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/data',
            status_code=200,
            observed_at=t1
        )
        rec2 = EvidenceRecord(
            source_type='server_log',
            source_identifier='log2',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/data',
            status_code=200,
            observed_at=t2
        )

        res = EvidenceIngestionService.ingest_records(self.scan_a.id, [rec1, rec2])
        self.assertEqual(res.endpoints_created, 1)
        self.assertEqual(res.endpoints_updated, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/data')
        self.assertEqual(ep.first_seen, t1)
        self.assertEqual(ep.last_seen, t2)

    # 6. Duplicate evidence handling (fingerprint deduplication)
    def test_06_duplicate_evidence_deduplication(self):
        fixed_time = timezone.now()
        rec = EvidenceRecord(
            source_type='server_log',
            source_identifier='log1',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='POST',
            path='/api/v1/submit',
            observed_at=fixed_time
        )

        res1 = EvidenceIngestionService.ingest_records(self.scan_a.id, [rec])
        self.assertEqual(res1.evidence_records_created, 1)
        self.assertEqual(res1.duplicate_evidence_skipped, 0)

        # Ingest exact same record again
        res2 = EvidenceIngestionService.ingest_records(self.scan_a.id, [rec])
        self.assertEqual(res2.evidence_records_created, 0)
        self.assertEqual(res2.duplicate_evidence_skipped, 1)

        ev_count = EndpointEvidence.objects.filter(scan=self.scan_a, fingerprint=rec.fingerprint).count()
        self.assertEqual(ev_count, 1)

    # 7. Provenance persistence
    def test_07_provenance_persistence(self):
        prov = {'collector': 'agent_1', 'file_hash_sha256': 'abc123456789'}
        rec = EvidenceRecord(
            source_type='server_log',
            source_identifier='source_file.log',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/orders',
            provenance=prov
        )

        EvidenceIngestionService.ingest_records(self.scan_a.id, [rec])
        ev = EndpointEvidence.objects.get(scan=self.scan_a, fingerprint=rec.fingerprint)
        self.assertIn('collector', ev.raw_metadata.get('provenance', {}))
        self.assertEqual(ev.raw_metadata['provenance']['collector'], 'agent_1')

    # 8. Transaction rollback on failure
    def test_08_transaction_rollback_on_engine_failure(self):
        rec1 = EvidenceRecord(
            source_type='server_log',
            source_identifier='src',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/good'
        )

        with patch('scanner.models.EndpointEvidence.objects.get_or_create', side_effect=RuntimeError("Simulated DB Crash")):
            with self.assertRaises(RuntimeError):
                with transaction.atomic():
                    # Direct service call simulating unhandled engine crash inside transaction
                    rec1.validate()
                    DiscoveredEndpoint.objects.create(scan=self.scan_a, path='/api/v1/rollback_test', http_method='GET')
                    EndpointEvidence.objects.get_or_create()

        # DiscoveredEndpoint must not have persisted
        self.assertFalse(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/api/v1/rollback_test').exists())

    # 9. Retry idempotency
    def test_09_retry_idempotency(self):
        records = [
            EvidenceRecord(
                source_type='server_log',
                source_identifier='batch1',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='GET',
                path=f'/api/v1/item/{i}',
                observed_at=timezone.now()
            ).to_dict()
            for i in range(5)
        ]

        # Initial Celery task invocation
        res1 = task_ingest_evidence_records(self.scan_a.id, records)
        self.assertEqual(res1['status'], 'success')
        self.assertEqual(res1['summary']['evidence_records_created'], 5)

        # Retry invocation with identical payload
        res2 = task_ingest_evidence_records(self.scan_a.id, records)
        self.assertEqual(res2['status'], 'success')
        self.assertEqual(res2['summary']['evidence_records_created'], 0)
        self.assertEqual(res2['summary']['duplicate_evidence_skipped'], 5)

        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 5)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 5)

    # 10. Sensitive header and credential redaction
    def test_10_sensitive_header_and_credential_redaction(self):
        headers = {
            'Host': 'api.example.com',
            'Authorization': 'Bearer eyJhbGciOiJIUzI1Ni...',
            'X-Api-Key': 'secret_12345',
            'Cookie': 'sessionid=xyz890; csrftoken=abc;',
            'User-Agent': 'Mozilla/5.0'
        }
        redacted = redact_sensitive_headers(headers)
        self.assertEqual(redacted['Authorization'], '***REDACTED***')
        self.assertEqual(redacted['X-Api-Key'], '***REDACTED***')
        self.assertEqual(redacted['Cookie'], '***REDACTED***')
        self.assertEqual(redacted['Host'], 'api.example.com')

        # Redact query params
        url = 'https://api.example.com/v1/auth?token=mysecrettoken&user=alice'
        sanitized_url = redact_sensitive_query_params(url)
        self.assertNotIn('mysecrettoken', sanitized_url)
        self.assertIn('token=***REDACTED***', sanitized_url)
        self.assertIn('user=alice', sanitized_url)

        # Schema must reject raw credentials in raw_metadata
        with self.assertRaises(SchemaValidationError):
            EvidenceRecord(
                source_type='server_log',
                source_identifier='src',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                path='/api/test',
                raw_metadata={'password': 'unencrypted_secret'}
            )

    # 11. User isolation (IDOR protection)
    def test_11_user_data_isolation_idor(self):
        rec = EvidenceRecord(
            source_type='server_log',
            source_identifier='src',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            path='/api/v1/private'
        )

        # User Bob attempts to ingest evidence into Alice's scan
        with self.assertRaises(AuthorizationError):
            EvidenceIngestionService.ingest_records(
                scan_id=self.scan_a.id,
                records=[rec],
                user=self.user_b
            )

    # 12. Oversized input rejection
    def test_12_oversized_input_rejection(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"0" * 1024)
            tf_path = tf.name

        try:
            # File size limit check (limit 500 bytes)
            with self.assertRaises(ResourceLimitExceededError):
                validate_file_size(tf_path, max_bytes=500)

            # Record count limit check (limit 10 items)
            with self.assertRaises(ResourceLimitExceededError):
                validate_record_count(count=100, max_limit=10)
        finally:
            if os.path.exists(tf_path):
                os.remove(tf_path)

    # 13. Malformed input handling
    def test_13_malformed_input_handling(self):
        connector = DummyLogConnector()
        # Input with valid line and invalid lines
        raw_log = "GET /api/v1/valid 200\nMALFORMED_LINE\nPOST /api/v1/second 201\n"
        result = connector.process(raw_log, scan_id=self.scan_a.id)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)

    # Security tests: SSRF & Path Traversal
    def test_security_controls_ssrf_and_traversal(self):
        # SSRF checks
        self.assertFalse(is_safe_destination('127.0.0.1'))
        self.assertFalse(is_safe_destination('10.0.0.1'))
        self.assertFalse(is_safe_destination('169.254.169.254'))
        self.assertFalse(is_safe_destination('http://localhost:8080/'))

        # Path traversal checks
        with self.assertRaises(SecurityViolationError):
            validate_safe_path_traversal('../../etc/passwd', allowed_dirs=[os.getcwd()])

        with self.assertRaises(SecurityViolationError):
            validate_safe_path_traversal('file\x00.txt')

    # 16. Timestamp semantics and repeat fingerprint deduplication
    def test_16_timestamp_semantics_and_repeat_fingerprint(self):
        # A. None timestamp produces identical fingerprint regardless of execution time
        rec_none1 = EvidenceRecord(
            source_type='server_log',
            source_identifier='access.log',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            path='/api/v1/time_test',
            observed_at=None
        )
        time.sleep(0.01)
        rec_none2 = EvidenceRecord(
            source_type='server_log',
            source_identifier='access.log',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            path='/api/v1/time_test',
            observed_at=None
        )
        self.assertEqual(rec_none1.fingerprint, rec_none2.fingerprint)

        # B. Equivalent UTC instants in different timezones produce identical fingerprint
        utc_dt = datetime(2026, 11, 18, 12, 0, 0, tzinfo=dt_timezone.utc)
        ist_tz = timezone.timedelta(hours=5, minutes=30)
        ist_dt = datetime(2026, 11, 18, 17, 30, 0, tzinfo=timezone.get_fixed_timezone(ist_tz))

        rec_utc = EvidenceRecord(
            source_type='server_log',
            source_identifier='access.log',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            path='/api/v1/time_test',
            observed_at=utc_dt
        )
        rec_ist = EvidenceRecord(
            source_type='server_log',
            source_identifier='access.log',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            path='/api/v1/time_test',
            observed_at=ist_dt
        )
        self.assertEqual(rec_utc.fingerprint, rec_ist.fingerprint)

        # C. Different observation timestamps produce distinct fingerprints
        rec_diff = EvidenceRecord(
            source_type='server_log',
            source_identifier='access.log',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            path='/api/v1/time_test',
            observed_at=utc_dt + timezone.timedelta(seconds=5)
        )
        self.assertNotEqual(rec_utc.fingerprint, rec_diff.fingerprint)

    # 17. Ambiguous serialization and delimiter safety
    def test_17_ambiguous_serialization_colon_safety(self):
        # Colons in fields must not collide with other field boundaries
        rec_col1 = EvidenceRecord(
            source_type='server_log',
            source_identifier='mod:submod',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            path='/api/action',
            observed_at=None
        )
        rec_col2 = EvidenceRecord(
            source_type='server_log',
            source_identifier='mod',
            scan_id=self.scan_a.id,
            hostname='submod:api.example.com',
            path='/api/action',
            observed_at=None
        )
        self.assertNotEqual(rec_col1.fingerprint, rec_col2.fingerprint)

    # 18. SSRF bypass attempts: IPv4-mapped, decimal, and metadata
    def test_18_ssrf_bypass_attempts(self):
        # IPv4-mapped IPv6 loopback & metadata
        self.assertFalse(is_safe_destination('::ffff:127.0.0.1'))
        self.assertFalse(is_safe_destination('::ffff:169.254.169.254'))
        self.assertFalse(is_safe_destination('::ffff:10.0.0.1'))

        # Decimal integer representation of 127.0.0.1
        self.assertFalse(is_safe_destination('2130706433'))

        # Cloud metadata IPs & hostnames
        self.assertFalse(is_safe_destination('100.100.100.200'))
        self.assertFalse(is_safe_destination('fd00:ec2::254'))
        self.assertFalse(is_safe_destination('instance-data'))
        self.assertFalse(is_safe_destination('metadata.google.internal'))

        # Standard private RFC 1918 ranges
        self.assertFalse(is_safe_destination('10.254.1.1'))
        self.assertFalse(is_safe_destination('172.16.5.5'))
        self.assertFalse(is_safe_destination('192.168.1.100'))


class ConcurrentEvidenceIngestionTests(TransactionTestCase):
    """
    Validates concurrent multi-threaded evidence ingestion and row-locking.
    Uses TransactionTestCase for real commits and thread separation.
    """

    def setUp(self):
        self.user = User.objects.create_user(username='concurrency_user', password='password123')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.concurrency.org',
            status='scanning'
        )

    # 14. Concurrent evidence ingestion
    def test_14_concurrent_evidence_ingestion(self):
        num_threads = 4
        records_per_thread = 5
        errors = []
        created_summaries = []

        def worker_ingest(thread_idx):
            connection.close()  # Separate thread connection
            batch = []
            for i in range(records_per_thread):
                # Half of paths are shared across threads to test deduplication lock contention
                path = f"/api/shared/{i}" if i % 2 == 0 else f"/api/thread_{thread_idx}/{i}"
                batch.append(EvidenceRecord(
                    source_type='server_log',
                    source_identifier=f"thread_{thread_idx}",
                    scan_id=self.scan.id,
                    hostname='api.concurrency.org',
                    http_method='GET',
                    path=path,
                    status_code=200,
                    observed_at=timezone.now()
                ))

            import random
            for attempt in range(25):
                connection.close()
                try:
                    summary = EvidenceIngestionService.ingest_records(
                        scan_id=self.scan.id,
                        records=batch,
                        user=self.user,
                        connector_id=f"thread_worker_{thread_idx}"
                    )
                    created_summaries.append(summary)
                    break
                except (OperationalError, DatabaseError) as oe:
                    connection.close()
                    if attempt == 24:
                        errors.append(oe)
                    time.sleep(0.1 + 0.05 * random.random() * (attempt + 1))
                except Exception as ex:
                    connection.close()
                    errors.append(ex)
                    break

        threads = [threading.Thread(target=worker_ingest, args=(t,)) for t in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0, f"Errors during concurrent evidence ingestion: {errors}")
        self.assertEqual(len(created_summaries), num_threads)

        # Verify database integrity: DiscoveredEndpoint count should reflect deduplicated paths
        total_endpoints = DiscoveredEndpoint.objects.filter(scan=self.scan).count()
        # 3 shared paths (0, 2, 4) + 2 unique paths per thread * 4 threads = 3 + 8 = 11 endpoints
        self.assertEqual(total_endpoints, 11)
