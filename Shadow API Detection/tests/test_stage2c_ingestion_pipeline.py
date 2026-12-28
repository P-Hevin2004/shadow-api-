"""
Stage 2C Comprehensive Regression Suite:
Validated Server Log Ingestion, Multi-Connector Pipeline Integration,
Cross-Source Dependency Preservation, and 90-Day Lifecycle Reconciliation.
"""

import datetime
import gzip
import hashlib
import io
import json
import os
import socket
import struct
import tempfile
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import OperationalError
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from scanner.connectors.exceptions import AuthorizationError, ParsingFailureError
from scanner.connectors.pipeline import EvidencePipelineService
from scanner.connectors.service import EvidenceIngestionService
from scanner.correlation import CORRELATION_SCHEMA_VERSION, DependencyType
from scanner.models import (
    ApiInventory,
    DiscoveredEndpoint,
    EndpointEvidence,
    InventoryEndpoint,
    RiskAssessment,
    ScanLog,
    ScanSourceRun,
    ScanTarget,
    ServerLogEntry,
)
from scanner.modules.correlation_engine import correlate_findings
from scanner.modules.endpoint_classifier import build_inventory_index, classify_endpoint_lifecycle
from scanner.modules.evidence_fusion import fuse_bayesian_log_odds
from scanner.modules.evidence_fusion_ds import fuse_ds_detailed
from scanner.modules.evidence_quality_assessor import EvidenceQualityAssessor
from scanner.modules.risk_scorer import ALPHA, BETA, DELTA, EPSILON, GAMMA
from scanner.reconciliation import LifecycleCategory, ReasonCode
from scanner.tasks import task_ingest_server_logs, task_process_connector_file

try:
    from celery.exceptions import Retry as _CeleryRetry
    _RETRY_EXCS = (OperationalError, _CeleryRetry)
except ImportError:
    _CeleryRetry = None
    _RETRY_EXCS = (OperationalError,)


def _build_http_pcap(http_payload: bytes, ts_sec: int, *, host_ip='93.184.216.34') -> bytes:
    """Construct a minimal single-packet Classic PCAP capturing an HTTP exchange."""
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
    tcp_hdr = struct.pack('!HHIIBBHHH', 12345, 80, 1000, 0, (5 << 4), 0x18, 64240, 0, 0)
    ip_len = 20 + len(tcp_hdr) + len(http_payload)
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0, ip_len, 1234, 0x4000, 64, 6, 0,
        socket.inet_aton('10.0.0.5'), socket.inet_aton(host_ip),
    )
    pkt = eth + ip_hdr + tcp_hdr + http_payload
    pcap_hdr = struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack('<IIII', int(ts_sec), 0, len(pkt), len(pkt))
    return pcap_hdr + pkt_hdr + pkt


def _build_tls_pcap(sni_host: str, ts_sec: int) -> bytes:
    """Construct a minimal TLS ClientHello PCAP containing SNI metadata only."""
    host_b = sni_host.encode('ascii')
    sni_ext_data = struct.pack('!HBH', len(host_b) + 3, 0, len(host_b)) + host_b
    sni_ext = struct.pack('!HH', 0, len(sni_ext_data)) + sni_ext_data
    extensions = struct.pack('!H', len(sni_ext)) + sni_ext
    hello = struct.pack('!B3sH32sBHHB', 1, b'\x00\x00\x00', 0x0303, b'\x00' * 32, 0, 2, 0x1301, 1) + b'\x00' + extensions
    tls_rec = struct.pack('!BHH', 0x16, 0x0301, len(hello)) + hello
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
    tcp_hdr = struct.pack('!HHIIBBHHH', 23456, 443, 1, 0, (5 << 4), 0x18, 64240, 0, 0)
    ip_len = 20 + len(tcp_hdr) + len(tls_rec)
    ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, ip_len, 2, 0x4000, 64, 6, 0, socket.inet_aton('10.0.0.5'), socket.inet_aton('93.184.216.34'))
    pkt = eth + ip_hdr + tcp_hdr + tls_rec
    pcap_hdr = struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack('<IIII', int(ts_sec), 0, len(pkt), len(pkt))
    return pcap_hdr + pkt_hdr + pkt


def _fmt_clf(dt: datetime.datetime) -> str:
    """Format a UTC datetime using Apache/Nginx CLF string (`[14/Jun/2026:12:00:00 +0000]`)."""
    utc_dt = dt.astimezone(datetime.timezone.utc)
    return utc_dt.strftime('%d/%b/%Y:%H:%M:%S +0000')


class Stage2CIngestionPipelineTests(TestCase):
    """Deterministic unit & integration tests covering all Stage 2C requirements."""

    def setUp(self):
        self.ref_time = datetime.datetime(2026, 12, 16, 12, 0, 0, tzinfo=datetime.timezone.utc)
        self.user_a = User.objects.create_user(username='stage2c_alice', password='SafePassword123!')
        self.user_b = User.objects.create_user(username='stage2c_bob', password='SafePassword123!')
        self.client_a = Client()
        self.client_a.force_login(self.user_a)
        self.client_b = Client()
        self.client_b.force_login(self.user_b)

        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning',
        )
        self.inv_a = ApiInventory.objects.create(
            user=self.user_a,
            scan=self.scan_a,
            name='Example Commerce API',
            version='2.0',
            spec_type='openapi_v3',
            target_domain='api.example.com',
            imported_at=self.ref_time - datetime.timedelta(days=5),
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_a,
            path='/api/v1/documented',
            normalized_path='/api/v1/documented',
            http_method='GET',
        )

    # 1. Server log upload correctness: no synthetic is_active/200, UTC timestamps, redaction, missing/historical
    def test_01_upload_logs_accuracy_timestamps_non200_and_redaction(self):
        recent_utc = self.ref_time - datetime.timedelta(days=2)
        recent_edt = recent_utc.astimezone(datetime.timezone(datetime.timedelta(hours=-4)))
        old_utc = self.ref_time - datetime.timedelta(days=150)

        log_lines = [
            # Valid 401 recent with -0400 offset & sensitive query token + Bearer UA
            f'10.0.0.1 - - [{recent_edt.strftime("%d/%b/%Y:%H:%M:%S %z")}] "POST /api/v1/shadow-auth?token=raw_secret_tok_999 HTTP/1.1" 401 128 "-" "Bearer super_secret_jwt_123"',
            # Non-200 HTTP 500 recent
            f'10.0.0.2 - - [{_fmt_clf(recent_utc)}] "GET /api/v1/documented HTTP/1.1" 500 64',
            # Missing HTTP status ('-') recent -> response_code must be None (never 200)
            f'10.0.0.3 - - [{_fmt_clf(recent_utc)}] "GET /api/v1/no-status HTTP/1.1" - 0',
            # Missing timestamp ('-') -> observed_at / first_seen / last_seen must stay None
            '10.0.0.4 - - [-] "GET /api/v1/missing-ts HTTP/1.1" 200 100',
            # Historical (>90d) -> never becomes current SHADOW_API
            f'10.0.0.5 - - [{_fmt_clf(old_utc)}] "GET /api/v1/ancient-ep HTTP/1.1" 200 512',
            # Malformed line -> rejected cleanly while valid lines still succeed
            'COMPLETELY MALFORMED LOG GARBAGE',
        ]
        log_file = SimpleUploadedFile('access.log', '\n'.join(log_lines).encode('utf-8'), content_type='text/plain')

        # Baseline scan linked by user A + domain inventory
        with patch('django.utils.timezone.now', return_value=self.ref_time):
            resp = self.client_a.post(
                reverse('scanner:upload_logs'),
                data={
                    'domain': 'api.example.com',
                    'scan_id': self.scan_a.id,
                    'log_file': log_file,
                },
                HTTP_ACCEPT='application/json',
            )

        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertTrue(payload['success'])
        self.assertEqual(payload['accepted_count'], 5)
        self.assertEqual(payload['rejected_count'], 1)
        self.assertEqual(payload['unsupported_count'], 1)  # missing status '-'

        ep_auth = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/shadow-auth')
        self.assertIsNone(ep_auth.is_active)  # Never blindly hardcoded True on upload
        self.assertEqual(ep_auth.response_code, 401)
        self.assertEqual(ep_auth.last_seen.astimezone(datetime.timezone.utc), recent_utc)
        self.assertNotIn('raw_secret_tok_999', ep_auth.url)
        ra_auth = RiskAssessment.objects.get(endpoint=ep_auth)
        self.assertEqual(ra_auth.lifecycle_category, LifecycleCategory.SHADOW_API.value)

        # Missing status ('-') must never become 200 or SHADOW_API
        ep_nostatus = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/no-status')
        self.assertIsNone(ep_nostatus.response_code)
        ev_nostatus = EndpointEvidence.objects.get(endpoint=ep_nostatus, source_type='server_log')
        self.assertEqual(ev_nostatus.verification_status, 'UNCHECKED')
        self.assertEqual(RiskAssessment.objects.get(endpoint=ep_nostatus).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

        # Missing timestamp remains None everywhere -> UNVERIFIED_CANDIDATE
        ep_mists = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/missing-ts')
        self.assertIsNone(ep_mists.first_seen)
        self.assertIsNone(ep_mists.last_seen)
        ev_mists = EndpointEvidence.objects.get(endpoint=ep_mists, source_type='server_log')
        self.assertIsNone(ev_mists.observed_at)
        self.assertEqual(RiskAssessment.objects.get(endpoint=ep_mists).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

        # Historical >90d -> UNVERIFIED_CANDIDATE (never promoted current)
        ep_old = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/ancient-ep')
        self.assertEqual(ep_old.last_seen.astimezone(datetime.timezone.utc), old_utc)
        self.assertEqual(RiskAssessment.objects.get(endpoint=ep_old).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

        # Secret redaction in ServerLogEntry, EndpointEvidence, ScanLog
        for entry in ServerLogEntry.objects.filter(scan=self.scan_a):
            self.assertNotIn('raw_secret_tok_999', entry.raw_line)
            self.assertNotIn('super_secret_jwt_123', entry.raw_line)

        # Regression guard on legacy correlate_findings Step 3b: missing ServerLogEntry timestamp must stay None
        ServerLogEntry.objects.create(
            scan=self.scan_a, ip_address='10.0.0.9', timestamp=None,
            http_method='GET', path='/api/v1/legacy-no-ts', status_code=200,
        )
        with patch('scanner.modules.correlation_engine.probe_endpoint_safely', return_value={'status': 'UNVERIFIED', 'status_code': None}), \
             patch('scanner.modules.correlation_engine.robust_head', return_value=None):
            correlate_findings(self.scan_a)
        ev_legacy_mists = EndpointEvidence.objects.get(scan=self.scan_a, source_type='server_log', evidence_value='/api/v1/legacy-no-ts')
        self.assertIsNone(ev_legacy_mists.observed_at)

    # 2. Invalid, unsupported, malformed, corrupt gzip & atomic rollback protection
    def test_02_upload_rejection_and_atomic_rollback_preserves_existing_data(self):
        # Seed prior valid evidence that must NEVER be lost on bad subsequent uploads
        seed_ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, url='https://api.example.com/api/v1/seed', path='/api/v1/seed',
            http_method='GET', source='har', is_active=True, verification_status='CONFIRMED_ACTIVE',
            response_code=200, last_seen=self.ref_time - datetime.timedelta(days=1),
        )
        initial_scans = ScanTarget.objects.count()

        # Unsupported extension
        bad_ext = SimpleUploadedFile('malware.exe', b'MZ\x90\x00', content_type='application/octet-stream')
        r_ext = self.client_a.post(reverse('scanner:upload_logs'), {'log_file': bad_ext})
        self.assertEqual(r_ext.status_code, 400)

        # Corrupt .gz archive
        bad_gz = SimpleUploadedFile('bad.log.gz', b'NOT_A_VALID_GZIP_STREAM', content_type='application/gzip')
        r_gz = self.client_a.post(reverse('scanner:upload_logs'), {'log_file': bad_gz}, HTTP_ACCEPT='application/json')
        self.assertEqual(r_gz.status_code, 400)

        # Binary NUL bytes disguised as .log
        nul_log = SimpleUploadedFile('binary.log', b'\x00\x01\x02BINARY', content_type='text/plain')
        r_nul = self.client_a.post(reverse('scanner:upload_logs'), {'log_file': nul_log}, HTTP_ACCEPT='application/json')
        self.assertEqual(r_nul.status_code, 400)

        # Zero parseable entries
        garbage = SimpleUploadedFile('garbage.log', b'not an access log\nstill invalid', content_type='text/plain')
        r_zero = self.client_a.post(reverse('scanner:upload_logs'), {'log_file': garbage}, HTTP_ACCEPT='application/json')
        self.assertEqual(r_zero.status_code, 400)

        # Simulated DB error mid-pipeline rolls back cleanly without orphan ScanTarget or losing seed_ep
        valid_line = f'10.0.0.1 - - [{_fmt_clf(self.ref_time)}] "GET /api/v1/temp HTTP/1.1" 200 100\n'
        good_file = SimpleUploadedFile('temp.log', valid_line.encode('utf-8'), content_type='text/plain')
        with patch('scanner.connectors.service.EvidenceIngestionService.ingest_records', side_effect=OperationalError('simulated lock')):
            with self.assertRaises(OperationalError):
                EvidencePipelineService.ingest_upload(
                    user=self.user_a, connector_id='server_log', raw_input=good_file, domain='rollback.example.com',
                )
        self.assertEqual(ScanTarget.objects.count(), initial_scans)
        self.assertTrue(DiscoveredEndpoint.objects.filter(id=seed_ep.id).exists())

    # 3. HAR upload -> normalization -> EndpointEvidence -> correlation -> lifecycle -> risk
    def test_03_valid_har_upload_and_e2e_pipeline(self):
        recent = (self.ref_time - datetime.timedelta(days=1)).isoformat()
        har_payload = {
            'log': {
                'version': '1.2',
                'entries': [
                    {
                        'startedDateTime': recent,
                        'request': {
                            'method': 'POST',
                            'url': 'https://api.example.com/api/v1/har-checkout?api_key=rawkey99',
                            'headers': [{'name': 'Authorization', 'value': 'Bearer raw_bearer_secret'}],
                        },
                        'response': {'status': 403},
                    },
                    {
                        'startedDateTime': recent,
                        'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/documented'},
                        'response': {'status': 200},
                    },
                    {
                        # Missing timestamp and missing status
                        'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/har-no-meta'},
                        'response': {},
                    },
                ],
            }
        }
        har_file = SimpleUploadedFile('capture.har', json.dumps(har_payload).encode('utf-8'), content_type='application/json')

        with patch('django.utils.timezone.now', return_value=self.ref_time):
            resp = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                data={'connector_type': 'har', 'scan_id': self.scan_a.id, 'evidence_file': har_file},
            )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body['success'])
        self.assertEqual(body['evidence_records_created'], 3)
        self.assertTrue(body['correlation_digest'])

        ep_shadow = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/har-checkout')
        self.assertEqual(ep_shadow.response_code, 403)
        self.assertNotIn('rawkey99', ep_shadow.url)
        ev_shadow = EndpointEvidence.objects.get(endpoint=ep_shadow, source_type='har')
        self.assertNotIn('raw_bearer_secret', json.dumps(ev_shadow.raw_metadata))
        self.assertEqual(RiskAssessment.objects.get(endpoint=ep_shadow).lifecycle_category, LifecycleCategory.SHADOW_API.value)

        ep_doc = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/documented')
        self.assertEqual(RiskAssessment.objects.get(endpoint=ep_doc).lifecycle_category, LifecycleCategory.REGISTERED_API.value)

        ep_nometa = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/har-no-meta')
        self.assertIsNone(ep_nometa.response_code)
        self.assertEqual(RiskAssessment.objects.get(endpoint=ep_nometa).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # 4. PCAP upload + malformed rejection + <=5s HAR/PCAP dependency preservation
    def test_04_pcap_upload_and_har_pcap_dependency_not_double_counted(self):
        t_req = self.ref_time - datetime.timedelta(days=1)
        ts_epoch = int(t_req.timestamp())

        har_doc = {
            'log': {
                'version': '1.2',
                'entries': [{
                    'startedDateTime': t_req.isoformat(),
                    'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/coupled'},
                    'response': {'status': 200},
                }],
            }
        }
        pcap_bytes = _build_http_pcap(
            b'GET /api/v1/coupled HTTP/1.1\r\nHost: api.example.com\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok',
            ts_sec=ts_epoch + 2,  # 2 seconds delta -> within 5.0s coupling window
        )

        with patch('django.utils.timezone.now', return_value=self.ref_time):
            r_har = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'har', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('c.har', json.dumps(har_doc).encode('utf-8'))},
            )
            r_pcap = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'pcap', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('c.pcap', pcap_bytes)},
            )

        self.assertEqual(r_har.status_code, 200)
        self.assertEqual(r_pcap.status_code, 200)

        self.scan_a.refresh_from_db()
        corr = self.scan_a.correlation_data['cross_source_correlation']
        http_deps = [d for d in corr['dependencies'] if d['dependency_type'] == DependencyType.DUPLICATE_HTTP_OBSERVATION.value]
        self.assertEqual(len(http_deps), 1)
        self.assertTrue(http_deps[0]['is_dependent'])

        # Malformed PCAP rejected cleanly without wiping prior evidence
        r_bad = self.client_a.post(
            reverse('scanner:upload_connector_evidence'),
            {'connector_type': 'pcap', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('bad.pcap', b'NOT_PCAP')},
        )
        self.assertEqual(r_bad.status_code, 400)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/api/v1/coupled').count(), 1)

        # Encrypted TLS SNI upload must stay host-level UNVERIFIED_CANDIDATE
        tls_pcap = _build_tls_pcap('sni-only.example.com', ts_epoch)
        with patch('django.utils.timezone.now', return_value=self.ref_time):
            r_tls = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'pcap', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('tls.pcap', tls_pcap)},
            )
        self.assertEqual(r_tls.status_code, 200)
        ra_tls = RiskAssessment.objects.filter(endpoint__url__icontains='sni-only.example.com').first()
        self.assertEqual(ra_tls.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # 5. DNS and CT host-level uploads NEVER prove active API routes
    def test_05_dns_and_ct_host_level_never_active(self):
        recent_iso = (self.ref_time - datetime.timedelta(days=1)).isoformat()
        dns_payload = [{'hostname': 'sub.api.example.com', 'record_type': 'A', 'value': '192.0.2.25', 'observed_at': recent_iso}]
        ct_payload = [{
            'common_name': 'cthost.example.com',
            'san_entries': ['cthost.example.com', 'extra-san.example.com'],
            'entry_timestamp': recent_iso,
            'sha256': 'ab' * 32,
        }]

        with patch('django.utils.timezone.now', return_value=self.ref_time):
            r_dns = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'dns', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('dns.json', json.dumps(dns_payload).encode('utf-8'))},
            )
            r_ct = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'ct_logs', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('ct.json', json.dumps(ct_payload).encode('utf-8'))},
            )

        self.assertEqual(r_dns.status_code, 200)
        self.assertEqual(r_ct.status_code, 200)

        for ep in DiscoveredEndpoint.objects.filter(scan=self.scan_a, source__in=['dns', 'ct_logs']):
            self.assertEqual(ep.path, '/')
            self.assertEqual(ep.http_method, 'UNKNOWN')
            self.assertIsNone(ep.response_code)
            self.assertIsNot(ep.is_active, True)
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # 6. Static JS & HTML uploads never infer active or fabricate timestamps
    def test_06_static_js_html_never_active_and_no_synthetic_timestamp(self):
        js_code = b"fetch('/api/v1/static-only-route', {method: 'POST'});"
        html_doc = b'<form action="/api/v1/html-form-route" method="POST"></form>'

        with patch('django.utils.timezone.now', return_value=self.ref_time):
            r_js = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'javascript', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('app.js', js_code)},
            )
            r_html = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'html', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('form.html', html_doc)},
            )

        self.assertEqual(r_js.status_code, 200)
        self.assertEqual(r_html.status_code, 200)

        ep_js = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/static-only-route')
        ep_html = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/html-form-route')
        for ep, stype in ((ep_js, 'javascript'), (ep_html, 'html')):
            self.assertFalse(ep.is_active)
            self.assertIsNone(ep.response_code)
            self.assertIsNone(ep.first_seen)
            self.assertIsNone(ep.last_seen)
            ev = EndpointEvidence.objects.get(endpoint=ep, source_type=stype)
            self.assertIsNone(ev.observed_at)
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # 7. Duplicate uploads idempotency & Stage 2B JSON merge key preservation
    def test_07_duplicate_uploads_idempotent_and_preserves_metadata_keys(self):
        preserved = {
            'path_groups': {'/api/v1/existing': ['wayback']},
            'confidence_map': {'/api/v1/existing': {'confidence_score': 80}},
            'multi_source_count': 1,
            'celery_task_id': 'task-keep-2c',
            'dispatched_at': '2026-12-16T11:00:00+00:00',
            'lease_expires_at': '2026-12-16T12:05:00+00:00',
            'recovery_count': 1,
        }
        self.scan_a.correlation_data = dict(preserved)
        self.scan_a.save(update_fields=['correlation_data'])

        recent = (self.ref_time - datetime.timedelta(days=1)).isoformat()
        har_raw = json.dumps({
            'log': {'version': '1.2', 'entries': [{
                'startedDateTime': recent,
                'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/idem-route'},
                'response': {'status': 200},
            }]}
        }).encode('utf-8')

        with patch('django.utils.timezone.now', return_value=self.ref_time):
            r1 = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'har', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('idem.har', har_raw)},
            )
            d1 = r1.json()['correlation_digest']
            r2 = self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'har', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('idem.har', har_raw)},
            )
        b2 = r2.json()
        self.assertEqual(b2['evidence_records_created'], 0)
        self.assertEqual(b2['duplicate_count'], 1)
        self.assertEqual(b2['correlation_digest'], d1)

        self.scan_a.refresh_from_db()
        for k, v in preserved.items():
            self.assertEqual(self.scan_a.correlation_data.get(k), v)
        self.assertIn('cross_source_correlation', self.scan_a.correlation_data)

    # 8. Cross-tenant isolation & scan ownership validation
    def test_08_tenant_isolation_and_ownership_enforcement(self):
        log_f = SimpleUploadedFile('b.log', f'10.0.0.1 - - [{_fmt_clf(self.ref_time)}] "GET /api/v1/b HTTP/1.1" 200 10\n'.encode('utf-8'))
        r_log = self.client_b.post(
            reverse('scanner:upload_logs'),
            {'scan_id': self.scan_a.id, 'log_file': log_f},
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(r_log.status_code, 403)

        har_f = SimpleUploadedFile('b.har', json.dumps({'log': {'version': '1.2', 'entries': []}}).encode('utf-8'))
        r_conn = self.client_b.post(
            reverse('scanner:upload_connector_evidence'),
            {'connector_type': 'har', 'scan_id': self.scan_a.id, 'evidence_file': har_f},
        )
        self.assertEqual(r_conn.status_code, 403)

        with self.assertRaises(AuthorizationError):
            EvidenceIngestionService.ingest_records(scan_id=self.scan_a.id, records=[], user=self.user_b)

        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 9. Lifecycle scope, Zombie rule, exact 90d boundary, preview/API consistency
    def test_09_lifecycle_scope_zombie_90day_and_preview_api_consistency(self):
        dep_inv = ApiInventory.objects.create(
            user=self.user_a, scan=self.scan_a, name='Legacy Spec', version='0.9',
            spec_type='deprecation_list', target_domain='api.example.com',
            imported_at=self.ref_time - datetime.timedelta(days=200),
        )
        InventoryEndpoint.objects.create(
            inventory=dep_inv, path='/api/v0/zombie-live', http_method='GET',
            is_deprecated=True, deprecated_since=self.ref_time - datetime.timedelta(days=200),
        )
        InventoryEndpoint.objects.create(
            inventory=dep_inv, path='/api/v0/zombie-dead', http_method='GET',
            is_deprecated=True, deprecated_since=self.ref_time - datetime.timedelta(days=200),
        )

        at_90d = self.ref_time - datetime.timedelta(days=90)
        past_90d = self.ref_time - datetime.timedelta(days=90, seconds=1)
        recent = self.ref_time - datetime.timedelta(days=1)

        har_payload = {
            'log': {
                'version': '1.2',
                'entries': [
                    # Out-of-scope active -> UNVERIFIED_CANDIDATE
                    {'startedDateTime': recent.isoformat(), 'request': {'method': 'GET', 'url': 'https://partner.otherdomain.org/api/v1/ext'}, 'response': {'status': 200}},
                    # Deprecated + recent active -> ZOMBIE_API
                    {'startedDateTime': recent.isoformat(), 'request': {'method': 'GET', 'url': 'https://api.example.com/api/v0/zombie-live'}, 'response': {'status': 200}},
                    # Exact 90d boundary -> SHADOW_API
                    {'startedDateTime': at_90d.isoformat(), 'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/exact-90'}, 'response': {'status': 200}},
                    # 90d + 1s -> UNVERIFIED_CANDIDATE
                    {'startedDateTime': past_90d.isoformat(), 'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/stale-90'}, 'response': {'status': 200}},
                ],
            }
        }

        with patch('django.utils.timezone.now', return_value=self.ref_time):
            self.client_a.post(
                reverse('scanner:upload_connector_evidence'),
                {'connector_type': 'har', 'scan_id': self.scan_a.id, 'evidence_file': SimpleUploadedFile('l.har', json.dumps(har_payload).encode('utf-8'))},
            )
            # Deprecated route with NO active evidence stays UNVERIFIED_CANDIDATE
            ep_dead = DiscoveredEndpoint.objects.create(
                scan=self.scan_a, url='https://api.example.com/api/v0/zombie-dead', path='/api/v0/zombie-dead',
                http_method='GET', source='server_log', is_active=False,
            )
            EvidencePipelineService.finalize_scan_pipeline(scan_id=self.scan_a.id, user=self.user_a)

            ep_oob = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/ext')
            ep_zlive = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v0/zombie-live')
            ep_b90 = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/exact-90')
            ep_stale = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/stale-90')

            self.assertEqual(RiskAssessment.objects.get(endpoint=ep_oob).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep_zlive).lifecycle_category, LifecycleCategory.ZOMBIE_API.value)
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep_dead).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep_b90).lifecycle_category, LifecycleCategory.SHADOW_API.value)
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep_stale).lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

            # Direct, persisted, preview, and API agreement (and preview is side-effect free)
            ep_zlive.risk.lifecycle_category = LifecycleCategory.UNVERIFIED_CANDIDATE.value
            ep_zlive.risk.save(update_fields=['lifecycle_category'])

            preview_resp = self.client_a.get(reverse('scanner:reclassify_scan_preview', kwargs={'scan_id': self.scan_a.id}))
            self.assertEqual(preview_resp.status_code, 200)
            ep_zlive.risk.refresh_from_db()
            self.assertEqual(ep_zlive.risk.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)  # Side-effect free!

            # Reclassify persists cleanly and matches direct classifier & endpoint_details_api
            self.client_a.post(reverse('scanner:reclassify_scan', kwargs={'scan_id': self.scan_a.id}))
            ep_zlive.risk.refresh_from_db()
            self.assertEqual(ep_zlive.risk.lifecycle_category, LifecycleCategory.ZOMBIE_API.value)

            reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan_a, domain=self.scan_a.domain)
            direct_cat, _ = classify_endpoint_lifecycle(
                ep_zlive, list(ep_zlive.evidence_items.all()), reg_inv, dep_cat,
                has_inventory_baseline=has_inv, reference_time=self.ref_time,
            )
            self.assertEqual(direct_cat, LifecycleCategory.ZOMBIE_API.value)

            api_resp = self.client_a.get(reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': ep_zlive.id}))
            self.assertEqual(api_resp.status_code, 200)
            self.assertEqual(api_resp.json()['lifecycle']['category'], LifecycleCategory.ZOMBIE_API.value)

    # 10. Celery tasks end-to-end & methodology weight invariance
    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    def test_10_celery_async_pipeline_and_methodology_invariance(self):
        # Gzipped log file processed by task_ingest_server_logs (previously crashed with ImportError)
        raw_log = f'10.0.0.1 - - [{_fmt_clf(self.ref_time - datetime.timedelta(days=1))}] "GET /api/v1/celery-log-ep HTTP/1.1" 200 123\n'
        gz_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=gz_buf, mode='wb') as gz:
            gz.write(raw_log.encode('utf-8'))

        with tempfile.NamedTemporaryFile(suffix='.log.gz', delete=False) as tf_log:
            tf_log.write(gz_buf.getvalue())
            log_path = tf_log.name

        har_doc = {
            'log': {
                'version': '1.2',
                'entries': [{
                    'startedDateTime': (self.ref_time - datetime.timedelta(days=1)).isoformat(),
                    'request': {'method': 'POST', 'url': 'https://api.example.com/api/v1/celery-har-ep'},
                    'response': {'status': 201},
                }],
            }
        }
        with tempfile.NamedTemporaryFile('w', suffix='.har', delete=False, encoding='utf-8') as tf_har:
            json.dump(har_doc, tf_har)
            har_path = tf_har.name

        try:
            with patch('django.utils.timezone.now', return_value=self.ref_time):
                res_log = task_ingest_server_logs.apply_async(
                    args=[self.scan_a.id, log_path], kwargs={'user_id': self.user_a.id}
                ).get()
                res_har = task_process_connector_file.apply_async(
                    args=[self.scan_a.id, 'har', har_path], kwargs={'user_id': self.user_a.id}
                ).get()

            self.assertEqual(res_log['status'], 'success')
            self.assertEqual(res_har['status'], 'success')

            ep_log = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/celery-log-ep')
            ep_har = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/celery-har-ep')
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep_log).lifecycle_category, LifecycleCategory.SHADOW_API.value)
            self.assertEqual(RiskAssessment.objects.get(endpoint=ep_har).lifecycle_category, LifecycleCategory.SHADOW_API.value)

            # Verify frozen mathematical weights unchanged
            ev = EndpointEvidence.objects.get(endpoint=ep_har, source_type='har')
            ind = EvidenceQualityAssessor(reference_time=self.ref_time).compute_quality_indicator([ev])
            expected_raw = (
                0.20 * ind.provenance_score
                + 0.20 * ind.timestamp_availability_score
                + 0.20 * ind.freshness_score
                + 0.20 * ind.structural_validity_score
                + 0.20 * ind.verification_score
            )
            self.assertAlmostEqual(ind.indicator_score, expected_raw * ind.dependency_discount * ind.conflict_discount, places=3)
            self.assertAlmostEqual(ALPHA + BETA + GAMMA + DELTA + EPSILON, 1.0, places=9)
            sample = [{'source_type': 'har', 'prob': 0.8, 'quality': 0.85, 'observed': True}]
            self.assertEqual(fuse_bayesian_log_odds(sample, prior=0.50)['prior'], 0.50)
            self.assertIn('pignistic_probability', fuse_ds_detailed(sample))
        finally:
            for p in (log_path, har_path):
                if os.path.exists(p):
                    os.remove(p)
