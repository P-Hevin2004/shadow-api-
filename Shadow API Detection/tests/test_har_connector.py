"""
ShadowHunter — HTTP Archive (HAR 1.2) Connector Test Suite (Phase 2.2-B)
========================================================================
Comprehensive verification of the HTTP Archive (HAR 1.2) discovery connector.

Covers all 23 required test scenarios:
1. Valid HAR 1.2 file parsing
2. Multiple HTTP methods (GET, POST, PUT, DELETE, PATCH, OPTIONS)
3. Multiple hosts in single HAR
4. Duplicate HAR entries (fingerprint deduplication)
5. Missing timestamps (observed_at = None)
6. Invalid timestamps (safe fallback to None)
7. Timezone normalization (UTC/offsets)
8. Missing response status (status_code = None)
9. Query parameter token redaction
10. Authorization header redaction
11. Cookie and Set-Cookie redaction
12. Invalid JSON handling (ParsingFailureError)
13. Missing log.entries handling (InvalidInputError)
14. Malformed entry structures (rejection & error tracking)
15. Unsupported URL schemes (data:, javascript:, file:)
16. Oversized HAR files (> 50 MB rejected via ResourceLimitExceededError)
17. Excessive entry counts (> 50k rejected)
18. Cross-user authorization (AuthorizationError)
19. Transaction rollback on unhandled engine failure
20. Repeated upload idempotency
21. Provenance preservation (entry_index, file hash, tool version)
22. Passive behavior: prove with socket & urllib patch that zero outbound connections occur
23. Celery task integration (task_process_connector_file and retry behavior)
"""

import json
import os
import socket
import tempfile
import urllib.request
import http.client
from datetime import datetime, timezone as dt_timezone
from unittest.mock import patch, MagicMock

from django.test import TestCase, TransactionTestCase, override_settings
from django.contrib.auth.models import User
from django.utils import timezone
from django.db import DatabaseError, connection

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    ScanSourceRun,
    ScanLog,
)
from scanner.connectors import (
    HarConnector,
    ConnectorRegistry,
    EvidenceRecord,
    InvalidInputError,
    ParsingFailureError,
    ResourceLimitExceededError,
    SchemaValidationError,
    AuthorizationError,
)
from scanner.tasks import task_process_connector_file


def _build_har_fixture(entries, version='1.2', creator_name='TestHARGenerator', creator_version='1.0.0'):
    """Helper to generate a well-formed HAR 1.2 dictionary."""
    return {
        'log': {
            'version': version,
            'creator': {
                'name': creator_name,
                'version': creator_version,
            },
            'browser': {
                'name': 'SyntheticBrowser',
                'version': '1.0',
            },
            'pages': [],
            'entries': entries,
        }
    }


class HarConnectorUnitAndIntegrationTests(TestCase):
    """Unit and transactional test cases for HarConnector."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='har_user_alice', password='password123')
        self.user_b = User.objects.create_user(username='har_user_bob', password='password123')
        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning'
        )
        self.connector = HarConnector()

    # 1. Valid HAR 1.2 file parsing
    def test_01_valid_har_12_parsing(self):
        entries = [
            {
                'startedDateTime': '2026-11-18T10:00:00.000Z',
                'time': 120,
                'request': {
                    'method': 'GET',
                    'url': 'https://api.example.com/v1/users',
                    'httpVersion': 'HTTP/1.1',
                    'headers': [{'name': 'Accept', 'value': 'application/json'}],
                    'queryString': [],
                },
                'response': {
                    'status': 200,
                    'statusText': 'OK',
                    'headers': [{'name': 'Content-Type', 'value': 'application/json'}],
                    'content': {'mimeType': 'application/json', 'size': 512},
                },
                'serverIPAddress': '93.184.216.34',
            },
            {
                'startedDateTime': '2026-11-18T10:01:00.000Z',
                'time': 145,
                'request': {
                    'method': 'POST',
                    'url': 'https://api.example.com/v1/users',
                    'httpVersion': 'HTTP/1.1',
                    'headers': [{'name': 'Content-Type', 'value': 'application/json'}],
                    'queryString': [],
                    'postData': {'mimeType': 'application/json', 'text': '{"name": "test"}'},
                },
                'response': {
                    'status': 201,
                    'statusText': 'Created',
                    'headers': [{'name': 'Content-Type', 'value': 'application/json'}],
                    'content': {'mimeType': 'application/json', 'size': 64},
                },
                'serverIPAddress': '93.184.216.34',
            },
            {
                'startedDateTime': '2026-11-18T10:02:00.000Z',
                'time': 45,
                'request': {
                    'method': 'GET',
                    'url': 'https://api.example.com/v1/health',
                    'httpVersion': 'HTTP/1.1',
                    'headers': [],
                    'queryString': [],
                },
                'response': {
                    'status': 200,
                    'statusText': 'OK',
                    'headers': [],
                    'content': {'mimeType': 'text/plain', 'size': 2},
                },
            },
        ]
        har_data = _build_har_fixture(entries)

        with tempfile.NamedTemporaryFile('w', suffix='.har', delete=False, encoding='utf-8') as f:
            json.dump(har_data, f)
            temp_path = f.name

        try:
            result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)
            self.assertEqual(result.records_extracted, 3)
            self.assertEqual(result.summary.endpoints_created, 3)
            self.assertEqual(result.summary.evidence_records_created, 3)
            self.assertEqual(result.summary.duplicate_evidence_skipped, 0)
            self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 3)
            self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 3)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 2. Multiple HTTP methods (GET, POST, PUT, DELETE, PATCH, OPTIONS)
    def test_02_multiple_http_methods(self):
        methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']
        entries = []
        for m in methods:
            entries.append({
                'startedDateTime': '2026-11-18T12:00:00Z',
                'request': {
                    'method': m,
                    'url': 'https://api.example.com/v1/resources',
                },
                'response': {
                    'status': 200 if m != 'DELETE' else 204,
                }
            })
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 6)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 6)
        extracted_methods = set(DiscoveredEndpoint.objects.filter(scan=self.scan_a).values_list('http_method', flat=True))
        self.assertEqual(extracted_methods, set(methods))

    # 3. Multiple hosts in single HAR
    def test_03_multiple_hosts_in_single_har(self):
        entries = [
            {'request': {'method': 'GET', 'url': 'https://api.example.com/v1/users'}, 'response': {'status': 200}},
            {'request': {'method': 'POST', 'url': 'https://auth.example.com/oauth/token'}, 'response': {'status': 200}},
            {'request': {'method': 'GET', 'url': 'https://billing.example.com/invoices'}, 'response': {'status': 200}},
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 3)
        hosts = set(EndpointEvidence.objects.filter(scan=self.scan_a).values_list('host', flat=True))
        self.assertEqual(hosts, {'api.example.com', 'auth.example.com', 'billing.example.com'})

    # 4. Duplicate HAR entries (fingerprint deduplication)
    def test_04_duplicate_har_entries_deduplication(self):
        # 3 identical entries (same method, url, timestamp) + 2 unique entries
        identical_entry = {
            'startedDateTime': '2026-11-18T10:00:00Z',
            'request': {'method': 'GET', 'url': 'https://api.example.com/v1/status'},
            'response': {'status': 200},
        }
        entries = [
            identical_entry,
            identical_entry,
            identical_entry,
            {'startedDateTime': '2026-11-18T10:05:00Z', 'request': {'method': 'GET', 'url': 'https://api.example.com/v1/status'}, 'response': {'status': 200}},
            {'startedDateTime': '2026-11-18T10:00:00Z', 'request': {'method': 'GET', 'url': 'https://api.example.com/v1/other'}, 'response': {'status': 200}},
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.summary.total_received, 5)
        # 3 unique observations (1 for first identical, 1 for different timestamp, 1 for different path)
        # 2 identical duplicates skipped
        self.assertEqual(result.summary.duplicate_evidence_skipped, 2)
        self.assertEqual(result.summary.evidence_records_created, 3)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 3)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)

    # 5. Missing timestamps (observed_at = None)
    def test_05_missing_timestamps_safe_handling(self):
        entries = [
            {
                'request': {'method': 'GET', 'url': 'https://api.example.com/v1/untimed'},
                'response': {'status': 200},
            }
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIsNone(ev.observed_at)

    # 6. Invalid timestamps (safe fallback to None)
    def test_06_invalid_timestamps_safe_fallback(self):
        entries = [
            {
                'startedDateTime': 'completely-invalid-timestamp-value',
                'request': {'method': 'GET', 'url': 'https://api.example.com/v1/corrupt_time'},
                'response': {'status': 200},
            }
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIsNone(ev.observed_at)

    # 7. Timezone normalization (UTC/offsets)
    def test_07_timezone_normalization(self):
        entries = [
            {
                'startedDateTime': '2026-11-18T14:30:00+05:30',
                'request': {'method': 'GET', 'url': 'https://api.example.com/v1/tz_test'},
                'response': {'status': 200},
            }
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIsNotNone(ev.observed_at)
        # 14:30 +05:30 is 09:00:00 UTC
        self.assertEqual(ev.observed_at.utctimetuple().tm_hour, 9)
        self.assertEqual(ev.observed_at.utctimetuple().tm_min, 0)

    # 8. Missing response status (status_code = None)
    def test_08_missing_response_status(self):
        entries = [
            {
                'request': {'method': 'GET', 'url': 'https://api.example.com/v1/nostatus'},
                'response': {'status': 0},  # 0 indicates unreached/missing in HAR
            },
            {
                'request': {'method': 'GET', 'url': 'https://api.example.com/v1/missing_resp'},
                # No response object at all
            }
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        eps = DiscoveredEndpoint.objects.filter(scan=self.scan_a)
        for ep in eps:
            self.assertIsNone(ep.response_code)
            self.assertEqual(ep.verification_status, 'UNCHECKED')

    # 9. Query parameter token redaction
    def test_09_query_parameter_token_redaction(self):
        entries = [
            {
                'request': {
                    'method': 'GET',
                    'url': 'https://api.example.com/v1/search?token=super_secret_999&api_key=priv_key_abc&category=electronics',
                    'queryString': [
                        {'name': 'token', 'value': 'super_secret_999'},
                        {'name': 'api_key', 'value': 'priv_key_abc'},
                        {'name': 'category', 'value': 'electronics'},
                    ],
                },
                'response': {'status': 200},
            }
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIn('token=***REDACTED***', ev.source_url)
        self.assertIn('api_key=***REDACTED***', ev.source_url)
        self.assertIn('category=electronics', ev.source_url)
        self.assertNotIn('super_secret_999', ev.source_url)
        self.assertNotIn('priv_key_abc', ev.source_url)

    # 10. Authorization header redaction
    def test_10_authorization_header_redaction(self):
        entries = [
            {
                'request': {
                    'method': 'GET',
                    'url': 'https://api.example.com/v1/profile',
                    'headers': [
                        {'name': 'Authorization', 'value': 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sensitive_payload'},
                        {'name': 'Accept', 'value': 'application/json'},
                    ],
                },
                'response': {'status': 200},
            }
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        meta = ev.raw_metadata
        self.assertEqual(meta['headers']['Authorization'], '***REDACTED***')
        self.assertTrue(meta['auth_metadata']['auth_present'])
        self.assertEqual(meta['auth_metadata']['auth_type'], 'Bearer')
        self.assertNotIn('sensitive_payload', json.dumps(meta))

    # 11. Cookie and Set-Cookie redaction
    def test_11_cookie_and_set_cookie_redaction(self):
        entries = [
            {
                'request': {
                    'method': 'GET',
                    'url': 'https://api.example.com/v1/account',
                    'headers': [
                        {'name': 'Cookie', 'value': 'session_token=secret_cookie_val_1234; user_id=42'},
                    ],
                    'cookies': [
                        {'name': 'session_token', 'value': 'secret_cookie_val_1234'},
                    ],
                },
                'response': {
                    'status': 200,
                    'headers': [
                        {'name': 'Set-Cookie', 'value': 'remember_token=secret_remember_val; Secure; HttpOnly'},
                    ],
                },
            }
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        meta = ev.raw_metadata
        self.assertEqual(meta['headers']['Cookie'], '***REDACTED***')
        self.assertEqual(meta['response_headers']['Set-Cookie'], '***REDACTED***')
        self.assertTrue(meta['auth_metadata']['has_cookies'])
        self.assertNotIn('secret_cookie_val_1234', json.dumps(meta))
        self.assertNotIn('secret_remember_val', json.dumps(meta))

    # 12. Invalid JSON handling (ParsingFailureError)
    def test_12_invalid_json_handling(self):
        corrupt_json = '{"log": {"entries": [{"request": {"method": "GET", "url": "https://api.example.com/'  # Truncated
        result = self.connector.process(raw_input=corrupt_json, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ParsingFailureError')
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 13. Missing log.entries handling (InvalidInputError)
    def test_13_missing_log_entries_handling(self):
        bad_structures = [
            {'version': '1.2'},                       # Missing 'log'
            {'log': {'version': '1.2'}},              # Missing 'entries'
            {'log': {'entries': 'not-a-list'}},       # 'entries' is not a list
        ]
        for bad in bad_structures:
            result = self.connector.process(raw_input=bad, scan_id=self.scan_a.id, user=self.user_a)
            self.assertFalse(result.success)
            self.assertEqual(result.errors[0]['error_type'], 'InvalidInputError')

    # 14. Malformed entry structures (rejection & error tracking)
    def test_14_malformed_entry_structures(self):
        entries = [
            {'request': {'method': 'GET', 'url': 'https://api.example.com/v1/good1'}, 'response': {'status': 200}},
            "malformed_non_dict_entry",
            {'request': 'not-a-dict'},
            {'request': {'method': 'GET', 'url': 'https://api.example.com/v1/good2'}, 'response': {'status': 200}},
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.summary.invalid_records_rejected, 2)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)

    # 15. Unsupported URL schemes (data:, javascript:, file:) rejected
    def test_15_unsupported_url_schemes(self):
        entries = [
            {'request': {'method': 'GET', 'url': 'javascript:alert(1)'}, 'response': {'status': 200}},
            {'request': {'method': 'GET', 'url': 'data:text/html;base64,PHNjcmlwdD4='}, 'response': {'status': 200}},
            {'request': {'method': 'GET', 'url': 'file:///etc/passwd'}, 'response': {'status': 200}},
            {'request': {'method': 'GET', 'url': 'ftp://ftp.example.com/files'}, 'response': {'status': 200}},
        ]
        har_data = _build_har_fixture(entries)

        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.summary.invalid_records_rejected, 4)
        self.assertEqual(result.records_extracted, 0)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 16. Oversized HAR files (> 50 MB rejected via ResourceLimitExceededError)
    def test_16_oversized_har_files_rejection(self):
        with tempfile.NamedTemporaryFile('wb', suffix='.har', delete=False) as f:
            # Write a small file but mock getsize to simulate > 50 MB
            f.write(b'{"log": {"entries": []}}')
            temp_path = f.name

        try:
            with patch('os.path.getsize', return_value=51 * 1024 * 1024):
                result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
                self.assertFalse(result.success)
                self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 17. Excessive entry counts (> 50k rejected)
    def test_17_excessive_entry_counts_rejection(self):
        # Configure connector temporarily with small limit for test speed
        test_connector = HarConnector()
        test_connector.max_records_limit = 5

        entries = [
            {'request': {'method': 'GET', 'url': f'https://api.example.com/v1/item/{i}'}, 'response': {'status': 200}}
            for i in range(10)
        ]
        har_data = _build_har_fixture(entries)

        result = test_connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')

    # 18. Cross-user authorization (AuthorizationError)
    def test_18_cross_user_authorization(self):
        entries = [{'request': {'method': 'GET', 'url': 'https://api.example.com/v1/secret'}, 'response': {'status': 200}}]
        har_data = _build_har_fixture(entries)

        # Bob attempts to ingest into Alice's scan
        result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_b)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'AuthorizationError')
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 20. Repeated upload idempotency
    def test_20_repeated_upload_idempotency(self):
        entries = [
            {'startedDateTime': '2026-11-18T10:00:00Z', 'request': {'method': 'GET', 'url': 'https://api.example.com/v1/data1'}, 'response': {'status': 200}},
            {'startedDateTime': '2026-11-18T10:01:00Z', 'request': {'method': 'POST', 'url': 'https://api.example.com/v1/data2'}, 'response': {'status': 201}},
        ]
        har_data = _build_har_fixture(entries)

        # First upload
        res1 = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res1.success)
        self.assertEqual(res1.summary.endpoints_created, 2)
        self.assertEqual(res1.summary.evidence_records_created, 2)
        self.assertEqual(res1.summary.duplicate_evidence_skipped, 0)

        # Second upload of the identical payload
        res2 = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res2.success)
        self.assertEqual(res2.summary.endpoints_created, 0)
        self.assertEqual(res2.summary.evidence_records_created, 0)
        self.assertEqual(res2.summary.duplicate_evidence_skipped, 2)

        # Total counts in DB remain unchanged
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 2)

    # 21. Provenance preservation (entry_index, file hash, tool version)
    def test_21_provenance_preservation(self):
        entries = [
            {
                'startedDateTime': '2026-11-18T10:00:00Z',
                'time': 250,
                'request': {'method': 'GET', 'url': 'https://api.example.com/v1/prov'},
                'response': {'status': 200},
                'serverIPAddress': '198.51.100.25',
            }
        ]
        har_data = _build_har_fixture(entries, creator_name='CustomFuzzer', creator_version='3.2.1')

        with tempfile.NamedTemporaryFile('w', suffix='.har', delete=False, encoding='utf-8') as f:
            json.dump(har_data, f)
            temp_path = f.name

        try:
            result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)
            ev = EndpointEvidence.objects.get(scan=self.scan_a)
            prov = ev.raw_metadata['provenance']
            self.assertEqual(prov['entry_index'], 0)
            self.assertEqual(prov['har_version'], '1.2')
            self.assertEqual(prov['connector_version'], '2.2.0')
            self.assertEqual(prov['creator_name'], 'CustomFuzzer')
            self.assertEqual(prov['server_ip'], '198.51.100.25')
            self.assertEqual(prov['time_elapsed_ms'], 250)
            self.assertIn('file_hash_sha256', prov)
            self.assertIn('file_size_bytes', prov)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 22. Passive behavior: prove with socket & urllib patch that zero outbound connections occur
    def test_22_passive_behavior_zero_outbound_network_requests(self):
        entries = [
            {'request': {'method': 'GET', 'url': 'https://api.example.com/v1/passive1'}, 'response': {'status': 200}},
            {'request': {'method': 'POST', 'url': 'https://outbound.target.org/v2/action'}, 'response': {'status': 201}},
        ]
        har_data = _build_har_fixture(entries)

        with patch('socket.socket') as mock_socket, \
             patch('socket.getaddrinfo') as mock_getaddrinfo, \
             patch('socket.gethostbyname') as mock_gethostbyname, \
             patch('urllib.request.urlopen') as mock_urlopen, \
             patch('http.client.HTTPConnection.connect') as mock_http_connect:

            result = self.connector.process(raw_input=har_data, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)

            # Invariant: ZERO network socket creation or DNS resolution during passive HAR ingestion
            self.assertEqual(mock_socket.call_count, 0)
            self.assertEqual(mock_getaddrinfo.call_count, 0)
            self.assertEqual(mock_gethostbyname.call_count, 0)
            self.assertEqual(mock_urlopen.call_count, 0)
            self.assertEqual(mock_http_connect.call_count, 0)

    # 23. Celery task integration (task_process_connector_file and retry behavior)
    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    def test_23_celery_task_integration_and_retry(self):
        entries = [
            {'request': {'method': 'GET', 'url': 'https://api.example.com/v1/celery_task'}, 'response': {'status': 200}}
        ]
        har_data = _build_har_fixture(entries)

        with tempfile.NamedTemporaryFile('w', suffix='.har', delete=False, encoding='utf-8') as f:
            json.dump(har_data, f)
            temp_path = f.name

        try:
            # 1. Successful execution through Celery task
            task_result = task_process_connector_file.apply_async(args=[self.scan_a.id, 'har', temp_path])
            res = task_result.get()
            self.assertEqual(res['status'], 'success')
            self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/v1/celery_task').count(), 1)

            # 2. Test retry on transient error
            with patch.object(HarConnector, 'process', side_effect=DatabaseError("Transient SQLite Lock")):
                with self.assertRaises(Exception):
                    task_process_connector_file(self.scan_a.id, 'har', temp_path)
                # Verify error was logged to ScanLog
                self.assertTrue(ScanLog.objects.filter(scan=self.scan_a, level='ERROR').exists())
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)


class HarConnectorRollbackTests(TransactionTestCase):
    """Transaction rollback tests using TransactionTestCase."""

    def setUp(self):
        self.user = User.objects.create_user(username='rollback_user', password='password123')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.rollback.org',
            status='scanning'
        )
        self.connector = HarConnector()

    # 19. Transaction rollback on unhandled engine failure
    def test_19_transaction_rollback_on_engine_failure(self):
        entries = [
            {'request': {'method': 'GET', 'url': 'https://api.rollback.org/v1/ep1'}, 'response': {'status': 200}},
            {'request': {'method': 'GET', 'url': 'https://api.rollback.org/v1/ep2'}, 'response': {'status': 200}},
        ]
        har_data = _build_har_fixture(entries)

        with patch('scanner.models.EndpointEvidence.objects.get_or_create', side_effect=DatabaseError("Simulated DB Crash")):
            result = self.connector.process(raw_input=har_data, scan_id=self.scan.id, user=self.user)
            self.assertFalse(result.success)

        # Atomic transaction rollback guarantee: 0 endpoints and 0 evidence records persist
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan).count(), 0)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan).count(), 0)
