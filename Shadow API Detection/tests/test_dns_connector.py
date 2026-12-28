"""
ShadowHunter — Historical DNS Connector Test Suite (Phase 2.2-D1)
=================================================================
Comprehensive verification of the Historical DNS evidence discovery connector.

Covers all 25 required test scenarios:
1. Valid JSON array input parsing
2. Valid JSON dictionary container parsing ('records' / 'data')
3. Valid JSON Lines (JSONL) input parsing
4. Valid CSV input parsing with header mapping
5. Valid TSV (tab-separated) input parsing
6. DNS record types mapping (A, AAAA, CNAME, NS, MX, TXT, PTR)
7. Unsupported record type rejection
8. Malformed records handling (resilient skipping without batch halt)
9. Invalid hostnames rejection (RFC 1123, null bytes, path traversal)
10. Missing timestamps handling (observed_at = None, NO synthetic dates)
11. Invalid timestamps fallback (safe None fallback)
12. Timestamp normalization to UTC (handling offsets)
13. Duplicate DNS records deduplication (fingerprint deduplication)
14. Changed DNS values (distinct evidence records for different IPs/values)
15. Historical first-seen / last-seen timeline updates
16. Oversized file rejection (> 50 MB rejected via ResourceLimitExceededError)
17. Excessive record count rejection (> 50,000 records)
18. Sensitive TXT record redaction (verification tokens masked)
19. Cross-user authorization (IDOR defense via AuthorizationError)
20. Provenance preservation (file hash, provider, record index, TTL)
21. Repeated import idempotency (0 new endpoints, 0 new evidence on identical re-import)
22. Strictly passive behavior: prove zero outbound network requests with socket/urllib patches
23. Celery task integration (task_process_connector_file and error handling)
24. Endpoint scoping invariant: root container enforcement (path='/', http_method='UNKNOWN')
25. Transaction rollback on engine failure (TransactionTestCase)
"""

import csv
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
from django.db import DatabaseError

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    ScanLog,
)
from scanner.connectors import (
    DnsConnector,
    ConnectorRegistry,
    EvidenceRecord,
    InvalidInputError,
    ParsingFailureError,
    ResourceLimitExceededError,
    SchemaValidationError,
    AuthorizationError,
)
from scanner.tasks import task_process_connector_file


class DnsConnectorUnitAndIntegrationTests(TestCase):
    """Unit and transactional integration test cases for DnsConnector."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='dns_user_alice', password='password123')
        self.user_b = User.objects.create_user(username='dns_user_bob', password='password123')
        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning'
        )
        self.connector = DnsConnector()

    # 1. Valid JSON array input parsing
    def test_01_valid_json_array_input(self):
        records = [
            {
                'hostname': 'api.example.com',
                'record_type': 'A',
                'value': '192.0.2.1',
                'first_seen': '2026-11-01T10:00:00Z',
                'last_seen': '2026-11-15T12:00:00Z',
                'ttl': 3600,
                'provider': 'farsight',
            },
            {
                'hostname': 'auth.example.com',
                'record_type': 'AAAA',
                'value': '2001:db8::1',
                'first_seen': '2026-11-05T08:00:00Z',
                'last_seen': '2026-11-18T09:00:00Z',
                'ttl': 7200,
                'provider': 'securitytrails',
            },
        ]
        json_data = json.dumps(records)
        result = self.connector.process(raw_input=json_data, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)
        self.assertEqual(result.summary.evidence_records_created, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 2)

        # Invariant: root container endpoints
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/', http_method='UNKNOWN', url='https://api.example.com/')
        self.assertEqual(ep.http_method, 'UNKNOWN')
        self.assertIsNone(ep.response_code)
        self.assertEqual(ep.verification_status, 'UNCHECKED')

    # 2. Valid JSON dictionary container parsing
    def test_02_valid_json_dict_container(self):
        container = {
            'query': 'example.com',
            'records': [
                {
                    'hostname': 'payment.example.com',
                    'record_type': 'A',
                    'value': '198.51.100.10',
                    'ttl': 300,
                    'provider': 'virustotal',
                }
            ]
        }
        json_data = json.dumps(container)
        result = self.connector.process(raw_input=json_data, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(result.summary.endpoints_created, 1)
        self.assertEqual(result.summary.evidence_records_created, 1)

    # 3. Valid JSON Lines (JSONL) input parsing
    def test_03_valid_jsonl_input(self):
        lines = [
            json.dumps({'hostname': 'v1.api.example.com', 'record_type': 'A', 'value': '192.0.2.10', 'provider': 'passivedns'}),
            json.dumps({'hostname': 'v2.api.example.com', 'record_type': 'CNAME', 'value': 'v1.api.example.com', 'provider': 'passivedns'}),
        ]
        jsonl_data = '\n'.join(lines)
        result = self.connector.process(raw_input=jsonl_data, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)
        self.assertEqual(result.summary.evidence_records_created, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 2)

    # 4. Valid CSV input parsing with header mapping
    def test_04_valid_csv_input(self):
        csv_content = (
            "hostname,record_type,value,first_seen,last_seen,ttl,provider\n"
            "internal.api.example.com,A,10.0.0.5,2026-10-01T00:00:00Z,2026-11-01T00:00:00Z,300,internal_collector\n"
            "gateway.example.com,AAAA,2001:db8::50,2026-10-05T00:00:00Z,2026-11-05T00:00:00Z,600,internal_collector\n"
        )
        result = self.connector.process(raw_input=csv_content, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)
        self.assertEqual(result.summary.evidence_records_created, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 2)

    # 5. Valid TSV input parsing
    def test_05_valid_tsv_input(self):
        tsv_content = (
            "hostname\trecord_type\tvalue\tttl\tprovider\n"
            "legacy.example.com\tA\t192.0.2.99\t1800\ttsv_feed\n"
        )
        result = self.connector.process(raw_input=tsv_content, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(result.summary.endpoints_created, 1)

    # 6. DNS record types mapping (A, AAAA, CNAME, NS, MX, TXT, PTR)
    def test_06_record_types_mapping(self):
        records = [
            {'hostname': 'a.example.com', 'record_type': 'A', 'value': '192.0.2.1'},
            {'hostname': 'aaaa.example.com', 'record_type': 'AAAA', 'value': '2001:db8::1'},
            {'hostname': 'cname.example.com', 'record_type': 'CNAME', 'value': 'target.example.com'},
            {'hostname': 'ns.example.com', 'record_type': 'NS', 'value': 'ns1.example.com'},
            {'hostname': 'mx.example.com', 'record_type': 'MX', 'value': 'mail.example.com'},
            {'hostname': 'txt.example.com', 'record_type': 'TXT', 'value': 'v=spf1 -all'},
            {'hostname': 'ptr.example.com', 'record_type': 'PTR', 'value': 'api.example.com'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 7)

        ev_a = EndpointEvidence.objects.get(scan=self.scan_a, host='a.example.com')
        self.assertEqual(ev_a.evidence_type, 'host_discovery')

        ev_aaaa = EndpointEvidence.objects.get(scan=self.scan_a, host='aaaa.example.com')
        self.assertEqual(ev_aaaa.evidence_type, 'host_discovery')

        ev_cname = EndpointEvidence.objects.get(scan=self.scan_a, host='cname.example.com')
        self.assertEqual(ev_cname.evidence_type, 'alias_discovery')

        ev_ns = EndpointEvidence.objects.get(scan=self.scan_a, host='ns.example.com')
        self.assertEqual(ev_ns.evidence_type, 'infrastructure_metadata')

        ev_mx = EndpointEvidence.objects.get(scan=self.scan_a, host='mx.example.com')
        self.assertEqual(ev_mx.evidence_type, 'infrastructure_metadata')

        ev_txt = EndpointEvidence.objects.get(scan=self.scan_a, host='txt.example.com')
        self.assertEqual(ev_txt.evidence_type, 'infrastructure_metadata')

        ev_ptr = EndpointEvidence.objects.get(scan=self.scan_a, host='ptr.example.com')
        self.assertEqual(ev_ptr.evidence_type, 'infrastructure_metadata')

    # 7. Unsupported record type rejection
    def test_07_unsupported_record_type_rejection(self):
        records = [
            {'hostname': 'bad.example.com', 'record_type': 'NONEXISTENT_TYPE', 'value': 'test'},
            {'hostname': 'good.example.com', 'record_type': 'A', 'value': '192.0.2.1'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.invalid_records_rejected, 1)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 1)

    # 8. Malformed records handling (resilient skipping without batch halt)
    def test_08_malformed_records_handling(self):
        records = [
            {'hostname': 'valid1.example.com', 'record_type': 'A', 'value': '1.1.1.1'},
            "malformed_string_entry",
            12345,
            {'record_type': 'A', 'value': '1.1.1.1'},  # Missing hostname
            {'hostname': 'valid2.example.com', 'record_type': 'A', 'value': '2.2.2.2'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.invalid_records_rejected, 3)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 2)

    # 9. Invalid hostnames rejection (RFC 1123, null bytes, path traversal)
    def test_09_invalid_hostnames_rejection(self):
        records = [
            {'hostname': '../../etc/passwd', 'record_type': 'A', 'value': '1.1.1.1'},
            {'hostname': 'invalid_char$.example.com', 'record_type': 'A', 'value': '1.1.1.1'},
            {'hostname': 'has null\x00byte.com', 'record_type': 'A', 'value': '1.1.1.1'},
            {'hostname': '', 'record_type': 'A', 'value': '1.1.1.1'},
            {'hostname': 'valid.example.com', 'record_type': 'A', 'value': '1.1.1.1'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.invalid_records_rejected, 4)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 1)

    # 10. Missing timestamps handling (observed_at = None, NO synthetic dates)
    def test_10_missing_timestamps_handling(self):
        records = [
            {'hostname': 'no-time.example.com', 'record_type': 'A', 'value': '192.0.2.1'}
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIsNone(ev.observed_at)
        # Verify no synthetic dates in metadata
        self.assertIsNone(ev.raw_metadata.get('first_seen'))
        self.assertIsNone(ev.raw_metadata.get('last_seen'))

    # 11. Invalid timestamps fallback (safe None fallback)
    def test_11_invalid_timestamps_fallback(self):
        records = [
            {
                'hostname': 'bad-date.example.com',
                'record_type': 'A',
                'value': '192.0.2.1',
                'first_seen': 'not-a-real-date',
                'last_seen': 'totally_invalid',
                'observed_at': 'corrupted_string',
            }
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIsNone(ev.observed_at)
        self.assertIsNone(ev.raw_metadata.get('first_seen'))

    # 12. Timestamp normalization to UTC (handling offsets)
    def test_12_timestamp_normalization_utc(self):
        records = [
            {
                'hostname': 'tz.example.com',
                'record_type': 'A',
                'value': '192.0.2.1',
                'first_seen': '2026-11-18T15:30:00+05:30',  # 10:00:00 UTC
                'last_seen': '2026-11-18T06:00:00-04:00',   # 10:00:00 UTC
            }
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIsNotNone(ev.observed_at)
        self.assertEqual(ev.observed_at.utctimetuple().tm_hour, 10)
        self.assertEqual(ev.observed_at.utctimetuple().tm_min, 0)
        self.assertEqual(ev.observed_at.tzinfo, dt_timezone.utc)

    # 13. Duplicate DNS records deduplication (fingerprint deduplication)
    def test_13_duplicate_records_deduplication(self):
        records = [
            {
                'hostname': 'dup.example.com',
                'record_type': 'A',
                'value': '192.0.2.10',
                'first_seen': '2026-11-18T10:00:00Z',
                'provider': 'feed1',
            },
            {
                'hostname': 'dup.example.com',
                'record_type': 'A',
                'value': '192.0.2.10',
                'first_seen': '2026-11-18T10:00:00Z',
                'provider': 'feed1',
            },
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.evidence_records_created, 1)
        self.assertEqual(result.summary.duplicate_evidence_skipped, 1)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 1)

    # 14. Changed DNS values (distinct evidence records for different IPs/values)
    def test_14_changed_dns_values(self):
        records = [
            {
                'hostname': 'multi-ip.example.com',
                'record_type': 'A',
                'value': '192.0.2.1',
                'first_seen': '2026-11-01T00:00:00Z',
                'provider': 'farsight',
            },
            {
                'hostname': 'multi-ip.example.com',
                'record_type': 'A',
                'value': '192.0.2.2',
                'first_seen': '2026-11-02T00:00:00Z',
                'provider': 'farsight',
            },
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.endpoints_created, 1)
        self.assertEqual(result.summary.evidence_records_created, 2)
        self.assertEqual(result.summary.duplicate_evidence_skipped, 0)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 2)

    # 15. Historical first-seen / last-seen timeline updates
    def test_15_historical_timeline_expansion(self):
        batch1 = [
            {
                'hostname': 'timeline.example.com',
                'record_type': 'A',
                'value': '192.0.2.1',
                'first_seen': '2026-11-05T00:00:00Z',
                'last_seen': '2026-11-10T00:00:00Z',
                'provider': 'prov_a',
            }
        ]
        result1 = self.connector.process(raw_input=batch1, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result1.success)
        self.assertEqual(result1.summary.endpoints_created, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://timeline.example.com/')
        self.assertEqual(ep.first_seen.strftime('%Y-%m-%d'), '2026-11-05')
        self.assertEqual(ep.last_seen.strftime('%Y-%m-%d'), '2026-11-10')

        # Batch 2: earlier observation date and later observation date
        batch2 = [
            {
                'hostname': 'timeline.example.com',
                'record_type': 'A',
                'value': '192.0.2.5',
                'first_seen': '2026-10-01T00:00:00Z',  # Earlier
                'last_seen': '2026-11-18T00:00:00Z',   # Later
                'provider': 'prov_b',
            }
        ]
        result2 = self.connector.process(raw_input=batch2, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result2.success)
        self.assertEqual(result2.summary.endpoints_updated, 1)

        ep.refresh_from_db()
        self.assertEqual(ep.first_seen.strftime('%Y-%m-%d'), '2026-10-01')
        self.assertEqual(ep.last_seen.strftime('%Y-%m-%d'), '2026-11-18')

    # 16. Oversized file rejection (> 50 MB rejected via ResourceLimitExceededError)
    def test_16_oversized_file_rejection(self):
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8') as f:
            f.write('[]')
            temp_path = f.name

        try:
            with patch('os.path.getsize', return_value=51 * 1024 * 1024):
                result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
                self.assertFalse(result.success)
                self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 17. Excessive record count rejection (> 50,000 records)
    def test_17_excessive_record_count_rejection(self):
        test_connector = DnsConnector()
        test_connector.max_records_limit = 5

        records = [
            {'hostname': f'host{i}.example.com', 'record_type': 'A', 'value': f'1.1.1.{i}'}
            for i in range(10)
        ]
        result = test_connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')

    # 18. Sensitive TXT record redaction (verification tokens masked)
    def test_18_sensitive_txt_redaction(self):
        records = [
            {
                'hostname': 'example.com',
                'record_type': 'TXT',
                'value': 'google-site-verification=abcdef1234567890; v=spf1 include:_spf.google.com ~all',
                'provider': 'securitytrails',
            },
            {
                'hostname': 'auth.example.com',
                'record_type': 'TXT',
                'value': 'facebook-domain-verification=secret_fb_token_xyz987',
                'provider': 'virustotal',
            },
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)

        ev1 = EndpointEvidence.objects.get(scan=self.scan_a, host='example.com')
        meta1 = ev1.raw_metadata
        self.assertIn('google-site-verification=***REDACTED***', meta1['record_value'])
        self.assertIn('v=spf1 include:_spf.google.com ~all', meta1['record_value'])
        self.assertNotIn('abcdef1234567890', json.dumps(meta1))
        self.assertTrue(ev1.raw_metadata.get('data_sensitivity', {}).get('contains_redacted_tokens', False) or
                        ev1.raw_metadata.get('record_value', '').find('***REDACTED***') != -1)

        ev2 = EndpointEvidence.objects.get(scan=self.scan_a, host='auth.example.com')
        meta2 = ev2.raw_metadata
        self.assertIn('facebook-domain-verification=***REDACTED***', meta2['record_value'])
        self.assertNotIn('secret_fb_token_xyz987', json.dumps(meta2))

    # 19. Cross-user authorization (IDOR defense via AuthorizationError)
    def test_19_cross_user_authorization(self):
        records = [{'hostname': 'idor.example.com', 'record_type': 'A', 'value': '1.1.1.1'}]
        # Bob tries to ingest into Alice's scan
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_b)

        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'AuthorizationError')
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 20. Provenance preservation (file hash, provider, record index, TTL)
    def test_20_provenance_preservation(self):
        records = [
            {
                'hostname': 'prov.example.com',
                'record_type': 'A',
                'value': '192.0.2.55',
                'ttl': 600,
                'provider': 'custom_feed',
            }
        ]
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(records, f)
            temp_path = f.name

        try:
            result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)

            ev = EndpointEvidence.objects.get(scan=self.scan_a)
            prov = ev.raw_metadata.get('provenance', {})
            self.assertEqual(prov.get('provider'), 'custom_feed')
            self.assertEqual(prov.get('record_type'), 'A')
            self.assertEqual(prov.get('ttl'), 600)
            self.assertEqual(prov.get('record_index'), 0)
            self.assertEqual(prov.get('dns_connector_version'), '2.2.0')
            self.assertIn('file_hash_sha256', prov)
            self.assertIn('file_size_bytes', prov)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 21. Repeated import idempotency (0 new endpoints, 0 new evidence on identical re-import)
    def test_21_repeated_import_idempotency(self):
        records = [
            {'hostname': 'idemp1.example.com', 'record_type': 'A', 'value': '1.1.1.1', 'provider': 'prov'},
            {'hostname': 'idemp2.example.com', 'record_type': 'A', 'value': '2.2.2.2', 'provider': 'prov'},
        ]
        # First import
        res1 = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res1.success)
        self.assertEqual(res1.summary.endpoints_created, 2)
        self.assertEqual(res1.summary.evidence_records_created, 2)
        self.assertEqual(res1.summary.duplicate_evidence_skipped, 0)

        # Second identical import
        res2 = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res2.success)
        self.assertEqual(res2.summary.endpoints_created, 0)
        self.assertEqual(res2.summary.evidence_records_created, 0)
        self.assertEqual(res2.summary.duplicate_evidence_skipped, 2)

        # Database state invariant
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan_a).count(), 2)

    # 22. Strictly passive behavior: prove zero outbound network requests
    def test_22_strictly_passive_zero_network(self):
        records = [
            {'hostname': 'passive.example.com', 'record_type': 'A', 'value': '1.2.3.4'},
            {'hostname': 'outbound.target.org', 'record_type': 'CNAME', 'value': 'remote.cdn.net'},
        ]
        with patch('socket.socket') as mock_socket, \
             patch('socket.getaddrinfo') as mock_getaddrinfo, \
             patch('socket.gethostbyname') as mock_gethostbyname, \
             patch('urllib.request.urlopen') as mock_urlopen, \
             patch('http.client.HTTPConnection.connect') as mock_http_connect:

            result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)

            # Strict passive invariant: ZERO socket, ZERO DNS queries, ZERO HTTP requests
            self.assertEqual(mock_socket.call_count, 0)
            self.assertEqual(mock_getaddrinfo.call_count, 0)
            self.assertEqual(mock_gethostbyname.call_count, 0)
            self.assertEqual(mock_urlopen.call_count, 0)
            self.assertEqual(mock_http_connect.call_count, 0)

    # 23. Celery task integration (task_process_connector_file and error handling)
    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    def test_23_celery_task_integration(self):
        records = [{'hostname': 'celery.example.com', 'record_type': 'A', 'value': '192.0.2.77'}]
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(records, f)
            temp_path = f.name

        try:
            # Execute through Celery task handler
            task_result = task_process_connector_file.apply_async(args=[self.scan_a.id, 'dns', temp_path])
            res = task_result.get()
            self.assertEqual(res['status'], 'success')
            self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a, url='https://celery.example.com/').count(), 1)

            # Test failure logging
            with patch.object(DnsConnector, 'process', side_effect=DatabaseError("Simulated DB lock")):
                with self.assertRaises(Exception):
                    task_process_connector_file(self.scan_a.id, 'dns', temp_path)
                self.assertTrue(ScanLog.objects.filter(scan=self.scan_a, level='ERROR').exists())
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 24. Endpoint scoping invariant: root container enforcement
    def test_24_endpoint_scoping_root_container(self):
        records = [
            {'hostname': 'sub.api.example.com', 'record_type': 'A', 'value': '192.0.2.88'}
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://sub.api.example.com/')
        # Guarantees: DNS creates root container only, never invents paths or verbs
        self.assertEqual(ep.path, '/')
        self.assertEqual(ep.http_method, 'UNKNOWN')
        self.assertIsNone(ep.response_code)
        self.assertEqual(ep.verification_status, 'UNCHECKED')

    # 26. Multiple DNS hostnames in one scan (api, admin, staging)
    def test_26_three_dns_hostnames_independent_identity(self):
        records = [
            {'hostname': 'api.example.com', 'record_type': 'A', 'value': '1.1.1.1', 'first_seen': '2026-01-01T00:00:00Z'},
            {'hostname': 'admin.example.com', 'record_type': 'A', 'value': '2.2.2.2', 'first_seen': '2026-06-01T00:00:00Z'},
            {'hostname': 'staging.example.com', 'record_type': 'A', 'value': '3.3.3.3', 'first_seen': '2026-11-01T00:00:00Z'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.endpoints_created, 3)
        self.assertEqual(result.summary.evidence_records_created, 3)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 3)

        # 1. Stored and retrieved independently
        ep_api = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://api.example.com/')
        ep_admin = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://admin.example.com/')
        ep_staging = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://staging.example.com/')

        self.assertEqual(ep_api.hostname, 'api.example.com')
        self.assertEqual(ep_admin.hostname, 'admin.example.com')
        self.assertEqual(ep_staging.hostname, 'staging.example.com')

        # Invariant: root container for all
        for ep in (ep_api, ep_admin, ep_staging):
            self.assertEqual(ep.path, '/')
            self.assertEqual(ep.http_method, 'UNKNOWN')
            self.assertIsNone(ep.response_code)

    # 27. Same hostname with multiple IP values
    def test_27_same_hostname_multiple_ips(self):
        records = [
            {'hostname': 'multi-ip.example.com', 'record_type': 'A', 'value': '192.0.2.1', 'first_seen': '2026-01-01T00:00:00Z'},
            {'hostname': 'multi-ip.example.com', 'record_type': 'A', 'value': '192.0.2.2', 'first_seen': '2026-02-01T00:00:00Z'},
            {'hostname': 'multi-ip.example.com', 'record_type': 'A', 'value': '192.0.2.3', 'first_seen': '2026-03-01T00:00:00Z'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        # 1 endpoint created
        self.assertEqual(result.summary.endpoints_created, 1)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 1)
        # 3 separate evidence observations
        self.assertEqual(result.summary.evidence_records_created, 3)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://multi-ip.example.com/')
        self.assertEqual(ep.evidence_items.count(), 3)
        values = set(ep.evidence_items.values_list('raw_metadata__record_value', flat=True))
        self.assertEqual(values, {'192.0.2.1', '192.0.2.2', '192.0.2.3'})

    # 28. Different hostnames with the same IP
    def test_28_different_hostnames_same_ip(self):
        records = [
            {'hostname': 'web1.example.com', 'record_type': 'A', 'value': '198.51.100.25'},
            {'hostname': 'web2.example.com', 'record_type': 'A', 'value': '198.51.100.25'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.endpoints_created, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)

        ep1 = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://web1.example.com/')
        ep2 = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://web2.example.com/')
        self.assertNotEqual(ep1.id, ep2.id)
        self.assertEqual(ep1.evidence_items.count(), 1)
        self.assertEqual(ep2.evidence_items.count(), 1)

    # 29. Evidence attachment isolation
    def test_29_evidence_attachment_isolation(self):
        records = [
            {'hostname': 'app.example.com', 'record_type': 'A', 'value': '10.0.0.1', 'provider': 'farsight'},
            {'hostname': 'db.example.com', 'record_type': 'A', 'value': '10.0.0.2', 'provider': 'securitytrails'},
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)

        ep_app = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://app.example.com/')
        ep_db = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://db.example.com/')

        # Isolation verification: evidence attaches only to its own host
        self.assertEqual(list(ep_app.evidence_items.values_list('host', flat=True)), ['app.example.com'])
        self.assertEqual(list(ep_db.evidence_items.values_list('host', flat=True)), ['db.example.com'])
        self.assertEqual(ep_app.evidence_items.first().raw_metadata['provider'], 'farsight')
        self.assertEqual(ep_db.evidence_items.first().raw_metadata['provider'], 'securitytrails')

    # 30. Independent timeline expansion (zero leakage across hostnames)
    def test_30_independent_timeline_expansion_no_leakage(self):
        batch1 = [
            {'hostname': 'time1.example.com', 'record_type': 'A', 'value': '1.1.1.1', 'first_seen': '2026-06-01T00:00:00Z', 'last_seen': '2026-06-15T00:00:00Z'},
            {'hostname': 'time2.example.com', 'record_type': 'A', 'value': '2.2.2.2', 'first_seen': '2026-08-01T00:00:00Z', 'last_seen': '2026-08-15T00:00:00Z'},
        ]
        res1 = self.connector.process(raw_input=batch1, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res1.success)

        ep1 = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://time1.example.com/')
        ep2 = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://time2.example.com/')
        self.assertEqual(ep1.first_seen.strftime('%Y-%m-%d'), '2026-06-01')
        self.assertEqual(ep2.first_seen.strftime('%Y-%m-%d'), '2026-08-01')

        # Batch 2: new historical observation ONLY for time1.example.com (earlier date 2025-01-01)
        batch2 = [
            {'hostname': 'time1.example.com', 'record_type': 'A', 'value': '1.1.1.9', 'first_seen': '2025-01-01T00:00:00Z'},
        ]
        res2 = self.connector.process(raw_input=batch2, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res2.success)

        ep1.refresh_from_db()
        ep2.refresh_from_db()
        # time1 timeline expanded
        self.assertEqual(ep1.first_seen.strftime('%Y-%m-%d'), '2025-01-01')
        # time2 timeline UNTOUCHED: ZERO leakage across hostnames
        self.assertEqual(ep2.first_seen.strftime('%Y-%m-%d'), '2026-08-01')

    # 31. Feed compatibility: VirusTotal resolution fixture
    def test_31_feed_virustotal_fixture(self):
        vt_payload = {
            "data": [
                {
                    "type": "resolution",
                    "id": "vt-api.example.com:198.51.100.1",
                    "attributes": {
                        "date": 1699999999,
                        "host_name": "vt-api.example.com",
                        "ip_address": "198.51.100.1",
                        "resolver": "virustotal"
                    }
                }
            ]
        }
        result = self.connector.process(raw_input=vt_payload, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(result.summary.endpoints_created, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://vt-api.example.com/')
        self.assertEqual(ep.hostname, 'vt-api.example.com')
        ev = ep.evidence_items.first()
        self.assertEqual(ev.raw_metadata['record_value'], '198.51.100.1')
        self.assertEqual(ev.raw_metadata['record_type'], 'A')
        self.assertEqual(ev.raw_metadata['provider'], 'virustotal')
        self.assertIsNotNone(ev.observed_at)

    # 32. Feed compatibility: SecurityTrails fixture
    def test_32_feed_securitytrails_fixture(self):
        st_payload = {
            "records": [
                {
                    "hostname": "st-staging.example.com",
                    "type": "a",
                    "values": [
                        {
                            "ip": "203.0.113.10",
                            "first_seen": "2026-02-01T00:00:00.000Z",
                            "last_seen": "2026-11-01T00:00:00.000Z"
                        }
                    ],
                    "provider": "securitytrails"
                }
            ]
        }
        result = self.connector.process(raw_input=st_payload, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(result.summary.endpoints_created, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://st-staging.example.com/')
        self.assertEqual(ep.hostname, 'st-staging.example.com')
        ev = ep.evidence_items.first()
        self.assertEqual(ev.raw_metadata['record_value'], '203.0.113.10')
        self.assertEqual(ev.raw_metadata['record_type'], 'A')
        self.assertEqual(ev.raw_metadata['provider'], 'securitytrails')

    # 33. Feed compatibility: Farsight DNSDB fixture (JSONL with rdata list)
    def test_33_feed_farsight_dnsdb_fixture(self):
        farsight_jsonl = json.dumps({
            "count": 142,
            "time_first": 1577836800,
            "time_last": 1609459200,
            "rrname": "dnsdb-api.example.com.",
            "rrtype": "A",
            "rdata": ["192.0.2.1", "192.0.2.2"],
            "bailiwick": "example.com."
        })
        result = self.connector.process(raw_input=farsight_jsonl, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        # Array expansion: 2 observations extracted for the 2 IPs
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 1)
        self.assertEqual(result.summary.evidence_records_created, 2)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://dnsdb-api.example.com/')
        self.assertEqual(ep.evidence_items.count(), 2)
        values = set(ep.evidence_items.values_list('raw_metadata__record_value', flat=True))
        self.assertEqual(values, {'192.0.2.1', '192.0.2.2'})

    # 34. Feed compatibility: PassiveTotal / RiskIQ fixture
    def test_34_feed_passivetotal_fixture(self):
        pt_payload = {
            "results": [
                {
                    "resolve": "192.0.2.42",
                    "firstSeen": "2026-02-01 12:00:00",
                    "lastSeen": "2026-11-15 18:30:00",
                    "query": "pt-admin.example.com",
                    "source": ["riskiq"],
                    "recordType": "A",
                    "count": 25
                }
            ]
        }
        result = self.connector.process(raw_input=pt_payload, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(result.summary.endpoints_created, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://pt-admin.example.com/')
        self.assertEqual(ep.hostname, 'pt-admin.example.com')
        ev = ep.evidence_items.first()
        self.assertEqual(ev.raw_metadata['record_value'], '192.0.2.42')
        self.assertEqual(ev.raw_metadata['record_type'], 'A')
        self.assertEqual(ev.raw_metadata['provider'], 'riskiq')
        self.assertEqual(ev.raw_metadata['observation_count'], 25)


class DnsConnectorRollbackTests(TransactionTestCase):
    """Rollback tests using TransactionTestCase."""

    def setUp(self):
        self.user = User.objects.create_user(username='dns_rollback_user', password='password123')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.rollback-dns.org',
            status='scanning'
        )
        self.connector = DnsConnector()

    # 25. Transaction rollback on engine failure
    def test_25_transaction_rollback_on_engine_failure(self):
        records = [
            {'hostname': 'rb1.example.com', 'record_type': 'A', 'value': '1.1.1.1'},
            {'hostname': 'rb2.example.com', 'record_type': 'A', 'value': '2.2.2.2'},
        ]
        with patch('scanner.models.EndpointEvidence.objects.get_or_create', side_effect=DatabaseError("Simulated Crash")):
            result = self.connector.process(raw_input=records, scan_id=self.scan.id, user=self.user)
            self.assertFalse(result.success)

        # Atomic rollback invariant: 0 endpoints and 0 evidence records persist
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan).count(), 0)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan).count(), 0)
