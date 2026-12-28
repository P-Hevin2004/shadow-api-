"""
ShadowHunter DP2 — Stage 2D.2 Controlled UI, Security & Pipeline Regression Suite
==================================================================================
Validates all Stage 2D.2 remediation items cleanly:
  - Dedicated Connector & Evidence Upload UI dashboard + anti-duplicate submissions
  - Passive ingestion never invokes active probing
  - Open redirect prevention + POST+CSRF enforcement on logout & reclassify
  - Dashboard redaction, javascript: URI neutralization, DOM XSS prevention, & PDF XML escaping
  - SSRF blocking (metadata/private/internal infra, DNS rebinding, redirect hops, approved lab opt-in)
  - Strict TLS enforcement without silent verify=False fallback
  - Probing throttling & duplicate HEAD elimination (preserving robust_head scope hook)
  - Shared passive-upload Bayesian/DS fusion & corroboration parity (frozen math preserved)
  - Production Django security headers/cookies, upload caps, Celery tenant checks, & static readiness
"""

import datetime
import json
import os
import struct
import tempfile
from unittest.mock import MagicMock, patch

import requests
from django.conf import settings
from django.contrib.auth.models import User
from django.contrib.staticfiles import finders
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from scanner.ai.llm_reporter import _build_prompt
from scanner.connectors.exceptions import AuthorizationError, SecurityViolationError
from scanner.connectors.pipeline import EvidencePipelineService, evaluate_scan_fusion_and_lifecycle
from scanner.forms import ScanForm
from scanner.models import (
    ApiInventory,
    DiscoveredEndpoint,
    EndpointEvidence,
    InventoryEndpoint,
    RiskAssessment,
    ScanLog,
    ScanTarget,
)
from scanner.modules.correlation_engine import correlate_findings
from scanner.modules.endpoint_verifier import probe_endpoint_safely
from scanner.modules.evidence_fusion import fuse_bayesian_log_odds
from scanner.modules.evidence_fusion_ds import fuse_ds_detailed
from scanner.modules.evidence_quality_assessor import EvidenceQualityAssessor
from scanner.modules.http_client import robust_head, robust_request
from scanner.modules.risk_scorer import ALPHA, BETA, DELTA, EPSILON, GAMMA
from scanner.reconciliation import LifecycleCategory
from scanner.tasks import task_ingest_evidence_records, task_reconcile_scan_lifecycle
from scanner.utils.network import is_safe_target_destination


def _build_http_pcap(http_req: bytes, http_resp: bytes, ts_sec: int) -> bytes:
    def _ip_hdr(src_ip: bytes, dst_ip: bytes, payload_len: int, ip_id: int) -> bytes:
        total_len = 20 + payload_len
        hdr_wo_csum = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, ip_id, 0x4000, 64, 6, 0, src_ip, dst_ip)
        words = struct.unpack('!10H', hdr_wo_csum)
        s = sum(words)
        s = (s >> 16) + (s & 0xFFFF)
        s += (s >> 16)
        csum = (~s) & 0xFFFF
        return struct.pack('!BBHHHBBH4s4s', 0x45, 0, total_len, ip_id, 0x4000, 64, 6, csum, src_ip, dst_ip)

    def _pkt(smac, dmac, sip, dip, sp, dp, seq, ack, data, ip_id):
        tcp = struct.pack('!HHIIBBHHH', sp, dp, seq, ack, (5 << 4), 0x18, 65535, 0, 0)
        iph = _ip_hdr(sip, dip, len(tcp) + len(data), ip_id)
        frame = dmac + smac + b'\x08\x00' + iph + tcp + data
        return struct.pack('<IIII', ts_sec, 0, len(frame), len(frame)) + frame

    c_mac, s_mac = b'\x00\x11\x22\x33\x44\x55', b'\x66\x77\x88\x99\xaa\xbb'
    c_ip, s_ip = b'\xc0\x00\x02\x0a', b'\xc6\x33\x64\x14'
    return (
        struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + _pkt(c_mac, s_mac, c_ip, s_ip, 51234, 80, 100, 0, http_req, 1)
        + _pkt(s_mac, c_mac, s_ip, c_ip, 80, 51234, 200, 100 + len(http_req), http_resp, 2)
    )


class Stage2D2UiSecurityTests(TestCase):
    """Comprehensive Stage 2D.2 UI, security, SSRF, TLS, and fusion parity tests."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='alice_2d2', password='StrongPassword123!')
        self.user_b = User.objects.create_user(username='bob_2d2', password='StrongPassword123!')
        self.client_a = Client()
        self.client_b = Client()
        self.client_a.login(username='alice_2d2', password='StrongPassword123!')
        self.client_b.login(username='bob_2d2', password='StrongPassword123!')

        self.ref_time = datetime.datetime(2026, 12, 17, 12, 0, 0, tzinfo=datetime.timezone.utc)
        self.scan_a = ScanTarget.objects.create(user=self.user_a, domain='api.example.com', status='completed')
        self.scan_b = ScanTarget.objects.create(user=self.user_b, domain='bob.example.org', status='completed')

        self.inv_a = ApiInventory.objects.create(
            user=self.user_a,
            scan=self.scan_a,
            name='Example Core Spec',
            version='1.0',
            target_domain='api.example.com',
            imported_at=self.ref_time - datetime.timedelta(days=3),
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_a,
            path='/api/v1/documented',
            normalized_path='/api/v1/documented',
            http_method='GET',
        )

    def test_01_connector_upload_ui_all_connectors_passive_only_and_dedup_submit(self):
        # Unauthenticated redirects to login
        anon_resp = Client().get(reverse('scanner:upload_evidence'))
        self.assertEqual(anon_resp.status_code, 302)

        # Authenticated GET renders dashboard UI cleanly
        get_resp = self.client_a.get(reverse('scanner:upload_evidence'))
        self.assertEqual(get_resp.status_code, 200)
        html = get_resp.content.decode('utf-8')
        self.assertIn('Connector &amp; Passive Evidence Upload', html)
        self.assertIn('Upload Evidence', html)
        self.assertIn('submission_token', html)

        recent_iso = (self.ref_time - datetime.timedelta(days=1)).isoformat()
        recent_clf = (self.ref_time - datetime.timedelta(days=1)).strftime('%d/%b/%Y:%H:%M:%S %z')

        samples = [
            (
                'server_log',
                SimpleUploadedFile(
                    'srv.log',
                    f'10.0.0.1 - - [{recent_clf}] "POST /api/v1/ui-log?token=s3cret HTTP/1.1" 201 80\n'.encode('utf-8'),
                ),
            ),
            (
                'har',
                SimpleUploadedFile(
                    'cap.har',
                    json.dumps({
                        'log': {
                            'version': '1.2',
                            'entries': [{
                                'startedDateTime': recent_iso,
                                'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/ui-har'},
                                'response': {'status': 200},
                            }],
                        }
                    }).encode('utf-8'),
                ),
            ),
            (
                'pcap',
                SimpleUploadedFile(
                    'cap.pcap',
                    _build_http_pcap(
                        b'GET /api/v1/ui-pcap HTTP/1.1\r\nHost: api.example.com\r\n\r\n',
                        b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok',
                        int((self.ref_time - datetime.timedelta(days=1)).timestamp()),
                    ),
                ),
            ),
            (
                'dns',
                SimpleUploadedFile(
                    'dns.json',
                    json.dumps({'records': [{'hostname': 'api.example.com', 'record_type': 'A', 'value': '192.0.2.20'}]}).encode('utf-8'),
                ),
            ),
            (
                'ct',
                SimpleUploadedFile(
                    'ct.json',
                    json.dumps({'entries': [{'common_name': 'api.example.com', 'dns_names': ['api.example.com']}]}).encode('utf-8'),
                ),
            ),
            (
                'javascript',
                SimpleUploadedFile('app.js', b'fetch("https://api.example.com/api/v1/ui-js");'),
            ),
            (
                'html',
                SimpleUploadedFile('page.html', b'<form action="/api/v1/ui-html" method="POST"></form>'),
            ),
        ]

        # Passive upload dashboard must NEVER invoke outbound network HTTP probing
        with patch('django.utils.timezone.now', return_value=self.ref_time), \
             patch('scanner.modules.http_client.robust_request') as mock_http:
            for idx, (cid, fobj) in enumerate(samples):
                tok = f'sub-token-{idx}'
                resp = self.client_a.post(
                    reverse('scanner:upload_evidence'),
                    data={
                        'connector_type': cid,
                        'evidence_file': fobj,
                        'scan_id': self.scan_a.id,
                        'submission_token': tok,
                    },
                )
                self.assertEqual(resp.status_code, 200, f"Failed UI upload for {cid}")
                body = resp.content.decode('utf-8')
                self.assertIn('Ingestion Complete', body)
                self.assertNotIn('s3cret', body)

                # Re-submit same submission_token -> suppressed cleanly without duplicate processing
                fobj.seek(0)
                dup_resp = self.client_a.post(
                    reverse('scanner:upload_evidence'),
                    data={
                        'connector_type': cid,
                        'evidence_file': fobj,
                        'scan_id': self.scan_a.id,
                        'submission_token': tok,
                    },
                )
                self.assertEqual(dup_resp.status_code, 200)
                self.assertIn('Duplicate Submission Suppressed', dup_resp.content.decode('utf-8'))

            self.assertEqual(mock_http.call_count, 0)

        # Cross-tenant UI upload returns 403
        cross_resp = self.client_b.post(
            reverse('scanner:upload_evidence'),
            data={
                'connector_type': 'javascript',
                'evidence_file': SimpleUploadedFile('x.js', b'fetch("/api/x");'),
                'scan_id': self.scan_a.id,
            },
        )
        self.assertEqual(cross_resp.status_code, 403)

    def test_02_login_open_redirect_and_csrf_post_enforcement(self):
        c = Client()
        # External open redirects rejected cleanly
        for bad_next in ('https://evil.example.org/steal', '//evil.example.org/phish', 'javascript:alert(1)'):
            resp = c.post(
                f"{reverse('scanner:login')}?next={bad_next}",
                data={'username': 'alice_2d2', 'password': 'StrongPassword123!'},
            )
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp['Location'], reverse('scanner:index'))
            c.post(reverse('scanner:logout'))

        # Safe internal relative next allowed
        ok_resp = c.post(
            f"{reverse('scanner:login')}?next=/history/",
            data={'username': 'alice_2d2', 'password': 'StrongPassword123!'},
        )
        self.assertEqual(ok_resp.status_code, 302)
        self.assertEqual(ok_resp['Location'], '/history/')

        # GET state mutation blocked on logout and reclassify_scan
        self.assertEqual(self.client_a.get(reverse('scanner:logout')).status_code, 405)
        self.assertEqual(self.client_a.get(reverse('scanner:reclassify_scan', kwargs={'scan_id': self.scan_a.id})).status_code, 405)

        # Rendered templates enforce POST forms rather than GET links
        dash_html = self.client_a.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id})).content.decode('utf-8')
        self.assertIn(f'action="{reverse("scanner:logout")}"', dash_html)
        self.assertIn(f'action="{reverse("scanner:reclassify_scan", kwargs={"scan_id": self.scan_a.id})}"', dash_html)

        # POST works cleanly
        post_reclass = self.client_a.post(reverse('scanner:reclassify_scan', kwargs={'scan_id': self.scan_a.id}))
        self.assertEqual(post_reclass.status_code, 302)
        post_logout = self.client_a.post(reverse('scanner:logout'))
        self.assertEqual(post_logout.status_code, 302)

    def test_03_dashboard_secret_redaction_xss_url_encoding_and_pdf_safety(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/api/v1/secret?api_key=rawkey_999&safe=1',
            path='/api/v1/secret/<script>alert(1)</script>',
            http_method='GET',
            source='har',
            is_active=True,
            response_code=200,
        )
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            risk_score=75.0,
            risk_level='HIGH',
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
            ai_threat_report='Alert & <script>bad</script>\nLine 2',
        )
        EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            host='api.example.com',
            source_type='javascript',
            evidence_type='static_code_reference',
            evidence_value='/api/v1/secret',
            source_url='javascript:alert(1)?token=leak123',
            fingerprint='a' * 64,
        )

        # Dashboard escapes XSS, redacts secrets, drops javascript: href, and urlencodes filter params
        dash = self.client_a.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}), {'search': 'foo&bar=baz'})
        self.assertEqual(dash.status_code, 200)
        html = dash.content.decode('utf-8')
        self.assertNotIn('rawkey_999', html)
        self.assertNotIn('leak123', html)
        self.assertNotIn('href="javascript:', html)
        self.assertNotIn('sampleBody.innerHTML +=', html)
        self.assertIn('search=foo%26bar%3Dbaz', html)

        # PDF report XML-escapes unsafe path / LLM markup cleanly
        pdf_resp = self.client_a.get(reverse('scanner:download_report', kwargs={'scan_id': self.scan_a.id}))
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp['Content-Type'], 'application/pdf')
        self.assertIn('ShadowHunter_Report_', pdf_resp['Content-Disposition'])

    @override_settings(ALLOW_LOCAL_TARGETS=False, APPROVED_LOCAL_TARGETS=[], APPROVED_LOCAL_CIDRS=[])
    def test_04_ssrf_blocking_metadata_internal_dns_rebinding_and_redirects(self):
        # 1. ScanForm rejects metadata, infra services, private/loopback IPs
        for bad_target in (
            '169.254.169.254',
            'metadata.google.internal',
            '127.0.0.1:8000',
            'localhost:5000',
            '10.0.0.5',
            '192.168.1.50',
            'db:5432',
            'redis:6379',
        ):
            form = ScanForm(data={'domain': bad_target, 'legal_agreement': True})
            self.assertFalse(form.is_valid(), f"Expected ScanForm to block {bad_target}")

        # 2. Approved lab target allowed ONLY with explicit ALLOW_LOCAL_TARGETS=True, never metadata/db
        with override_settings(ALLOW_LOCAL_TARGETS=True, APPROVED_LOCAL_TARGETS=['localhost:3000'], APPROVED_LOCAL_CIDRS=[]):
            lab_ok = ScanForm(data={'domain': 'localhost:3000', 'legal_agreement': True})
            self.assertTrue(lab_ok.is_valid())
            meta_blocked = ScanForm(data={'domain': '169.254.169.254', 'legal_agreement': True})
            db_blocked = ScanForm(data={'domain': 'db:5432', 'legal_agreement': True})
            redis_blocked = ScanForm(data={'domain': 'redis:6379', 'legal_agreement': True})
            self.assertFalse(meta_blocked.is_valid())
            self.assertFalse(db_blocked.is_valid())
            self.assertFalse(redis_blocked.is_valid())

        # 3. DNS resolution returning private/metadata IP is blocked (DNS rebinding protection)
        with patch('scanner.utils.network.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('169.254.169.254', 443))]):
            safe, _, _ = is_safe_target_destination('https://rebind.example.com/api')
            self.assertFalse(safe)
            with self.assertRaises(SecurityViolationError):
                robust_request('https://rebind.example.com/api', max_retries=1)
            probe_res = probe_endpoint_safely('https://rebind.example.com/api')
            self.assertEqual(probe_res['status'], 'AMBIGUOUS')
            self.assertIsNone(probe_res['status_code'])

        # 4. Redirect destination to metadata or off-scope host is blocked
        redir_resp = MagicMock()
        redir_resp.is_redirect = True
        redir_resp.status_code = 302
        redir_resp.headers = {'location': 'http://169.254.169.254/latest/meta-data/'}
        with patch('scanner.utils.network.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 443))]), \
             patch('requests.Session.request', return_value=redir_resp):
            with self.assertRaises(SecurityViolationError):
                robust_request('https://example.com/api/start', max_retries=1, allow_redirects=True)

        # 5. Correlation Step 4 skips loopback/localhost probing by default & reuses real HEAD response (no duplicate burst)
        local_scan = ScanTarget.objects.create(user=self.user_a, domain='localhost:5000', status='scanning')
        DiscoveredEndpoint.objects.create(
            scan=local_scan, url='http://localhost:5000/api/internal', path='/api/internal', http_method='GET', source='wayback'
        )
        with patch('scanner.modules.correlation_engine.robust_head') as mock_head:
            correlate_findings(local_scan)
            self.assertEqual(mock_head.call_count, 0)

        ext_scan = ScanTarget.objects.create(user=self.user_a, domain='api.example.com', status='scanning')
        DiscoveredEndpoint.objects.create(
            scan=ext_scan, url='https://api.example.com/api/v1/once', path='/api/v1/once', http_method='GET', source='wayback'
        )
        real_head = requests.Response()
        real_head.status_code = 200
        real_head.headers['Content-Type'] = 'application/json'
        with patch('scanner.modules.correlation_engine.robust_head', return_value=real_head) as mock_rh, \
             patch('requests.Session.head') as mock_sess_head:
            correlate_findings(ext_scan)
            self.assertEqual(mock_rh.call_count, 1)
            self.assertEqual(mock_sess_head.call_count, 0)  # Reused head_response cleanly; zero duplicate HEAD!

    def test_05_strict_tls_default_never_silently_downgrades(self):
        with patch('scanner.utils.network.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 443))]), \
             patch('requests.Session.request', side_effect=requests.exceptions.SSLError('cert verify failed')) as mock_req:
            with self.assertRaises(requests.exceptions.SSLError):
                robust_request('https://example.com/api', max_retries=2)
            # Only verify=True attempted; NEVER retried with verify=False
            self.assertEqual(mock_req.call_count, 1)
            self.assertIs(mock_req.call_args.kwargs['verify'], True)

        with override_settings(ALLOW_INSECURE_SSL=False, ALLOW_LOCAL_TARGETS=False):
            with self.assertRaises(SecurityViolationError):
                robust_request('https://example.com/api', verify_ssl=False, max_retries=1)

    def test_06_passive_upload_fusion_parity_and_methodology_invariance(self):
        # Scan 1: Populated purely via passive connector/log uploads (EvidencePipelineService)
        scan_passive = ScanTarget.objects.create(user=self.user_a, domain='api.example.com', status='scanning')
        ApiInventory.objects.create(
            user=self.user_a,
            scan=scan_passive,
            name='Spec Parity',
            version='1.0',
            target_domain='api.example.com',
            imported_at=self.ref_time - datetime.timedelta(days=2),
        )

        # Scan 2: Equivalent endpoint & evidence processed via shared orchestrator evaluation
        scan_orch = ScanTarget.objects.create(user=self.user_a, domain='api.example.com', status='scanning')
        ApiInventory.objects.create(
            user=self.user_a,
            scan=scan_orch,
            name='Spec Parity',
            version='1.0',
            target_domain='api.example.com',
            imported_at=self.ref_time - datetime.timedelta(days=2),
        )

        recent = (self.ref_time - datetime.timedelta(days=1)).isoformat()
        har_bytes = json.dumps({
            'log': {
                'version': '1.2',
                'entries': [{
                    'startedDateTime': recent,
                    'request': {'method': 'GET', 'url': 'https://api.example.com/api/v1/parity-ep'},
                    'response': {'status': 200},
                }],
            }
        }).encode('utf-8')
        js_bytes = b'fetch("https://api.example.com/api/v1/parity-ep");'

        with patch('django.utils.timezone.now', return_value=self.ref_time):
            EvidencePipelineService.ingest_upload(
                user=self.user_a, connector_id='har', raw_input=SimpleUploadedFile('p.har', har_bytes), scan_id=scan_passive.id
            )
            EvidencePipelineService.ingest_upload(
                user=self.user_a, connector_id='javascript', raw_input=SimpleUploadedFile('p.js', js_bytes), scan_id=scan_passive.id
            )

            EvidencePipelineService.ingest_upload(
                user=self.user_a, connector_id='har', raw_input=SimpleUploadedFile('p.har', har_bytes), scan_id=scan_orch.id, run_pipeline=False
            )
            EvidencePipelineService.ingest_upload(
                user=self.user_a, connector_id='javascript', raw_input=SimpleUploadedFile('p.js', js_bytes), scan_id=scan_orch.id, run_pipeline=False
            )
            from scanner.modules.risk_scorer import score_risks
            score_risks(scan_orch)
            evaluate_scan_fusion_and_lifecycle(scan=scan_orch, user=self.user_a, persist=True)

        ra_p = RiskAssessment.objects.get(scan=scan_passive, endpoint__path='/api/v1/parity-ep')
        ra_o = RiskAssessment.objects.get(scan=scan_orch, endpoint__path='/api/v1/parity-ep')

        self.assertGreater(ra_p.evidence_quality_score, 0.0)
        self.assertGreaterEqual(ra_p.sources_count, 2)
        self.assertAlmostEqual(ra_p.confidence_score, ra_o.confidence_score, places=2)
        self.assertAlmostEqual(ra_p.ds_confidence_score, ra_o.ds_confidence_score, places=2)
        self.assertAlmostEqual(ra_p.evidence_quality_score, ra_o.evidence_quality_score, places=4)
        self.assertEqual(ra_p.lifecycle_category, LifecycleCategory.SHADOW_API.value)
        self.assertEqual(ra_o.lifecycle_category, ra_p.lifecycle_category)

        # Missing/unverified log status preserves non-fabricated state
        unv_scan = ScanTarget.objects.create(user=self.user_a, domain='api.example.com', status='scanning')
        unv_clf = (self.ref_time - datetime.timedelta(days=1)).strftime('%d/%b/%Y:%H:%M:%S %z')
        with patch('django.utils.timezone.now', return_value=self.ref_time):
            EvidencePipelineService.ingest_upload(
                user=self.user_a,
                connector_id='server_log',
                raw_input=SimpleUploadedFile('u.log', f'10.0.0.2 - - [{unv_clf}] "GET /api/v1/unv HTTP/1.1" - 0\n'.encode('utf-8')),
                scan_id=unv_scan.id,
            )
        ra_unv = RiskAssessment.objects.get(scan=unv_scan, endpoint__path='/api/v1/unv')
        self.assertEqual(ra_unv.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

        # Frozen dissertation weights invariant
        ev_chk = EndpointEvidence.objects.filter(scan=scan_passive, source_type='har').first()
        ind = EvidenceQualityAssessor(reference_time=self.ref_time).compute_quality_indicator([ev_chk])
        raw_q = 0.20 * (
            ind.provenance_score + ind.timestamp_availability_score + ind.freshness_score
            + ind.structural_validity_score + ind.verification_score
        )
        self.assertAlmostEqual(ind.indicator_score, raw_q * ind.dependency_discount * ind.conflict_discount, places=3)
        self.assertAlmostEqual(ALPHA + BETA + GAMMA + DELTA + EPSILON, 1.0, places=9)
        sample = [{'source_type': 'har', 'prob': 0.8, 'quality': 0.85, 'observed': True}]
        self.assertEqual(fuse_bayesian_log_odds(sample, prior=0.50)['prior'], 0.50)
        self.assertIn('pignistic_probability', fuse_ds_detailed(sample))

    def test_07_security_settings_upload_limits_celery_ownership_and_static_assets(self):
        # Production cookie & header flags active
        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY)
        self.assertEqual(settings.SESSION_COOKIE_SAMESITE, 'Lax')
        self.assertEqual(settings.CSRF_COOKIE_SAMESITE, 'Lax')
        self.assertTrue(settings.SECURE_CONTENT_TYPE_NOSNIFF)
        self.assertEqual(settings.X_FRAME_OPTIONS, 'DENY')
        self.assertEqual(settings.FILE_UPLOAD_MAX_MEMORY_SIZE, 5 * 1024 * 1024)
        self.assertEqual(settings.DATA_UPLOAD_MAX_MEMORY_SIZE, 55 * 1024 * 1024)

        # inventory_upload rejects NUL bytes cleanly
        bad_spec = SimpleUploadedFile('spec.json', b'{"openapi":"3.0.0"}\x00', content_type='application/json')
        inv_resp = self.client_a.post(reverse('scanner:inventory_upload'), {'spec_file': bad_spec, 'name': 'bad'})
        self.assertEqual(inv_resp.status_code, 400)

        # LLM prompt redacts sensitive query tokens from URL
        ep_llm = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/x?token=topsecret_llm_token',
            path='/v1/x',
            http_method='GET',
            source='har',
        )
        ra_llm = RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep_llm, risk_score=80.0, risk_level='CRITICAL')
        prompt_txt = _build_prompt(ep_llm, ra_llm, self.scan_a)
        self.assertNotIn('topsecret_llm_token', prompt_txt)
        self.assertIn('***REDACTED***', prompt_txt)

        # Celery tasks enforce user_id ownership before executing
        with self.assertRaises(AuthorizationError):
            task_ingest_evidence_records(self.scan_a.id, [], connector_id='har', user_id=self.user_b.id)
        with self.assertRaises(AuthorizationError):
            task_reconcile_scan_lifecycle(self.scan_a.id, user_id=self.user_b.id)

        # scanning.html handles completed_with_warnings cleanly
        scan_warn = ScanTarget.objects.create(user=self.user_a, domain='api.example.com', status='scanning')
        prog_html = self.client_a.get(reverse('scanner:scan_progress', kwargs={'scan_id': scan_warn.id})).content.decode('utf-8')
        self.assertIn('completed_with_warnings', prog_html)

        # Static assets discoverable cleanly via Django staticfiles finders and collectstatic
        self.assertIsNotNone(finders.find('css/style.css'))
        self.assertIsNotNone(finders.find('js/main.js'))
        with tempfile.TemporaryDirectory() as static_tmp:
            with override_settings(STATIC_ROOT=static_tmp):
                call_command('collectstatic', '--noinput', verbosity=0)
            self.assertTrue(os.path.isfile(os.path.join(static_tmp, 'css', 'style.css')))
            self.assertTrue(os.path.isfile(os.path.join(static_tmp, 'js', 'main.js')))
