"""
ShadowHunter DP2 — Stage 2D.10 Secondary Endpoint Redaction & Security Regression Suite
=====================================================================================
Verifies centralized `redact_endpoint_url_or_path()` enforcement across:
  - templates/endpoint_detail.html (<title>, heading, Section 1 Normalized Route & URL, Section 7, Section 8)
  - scanner.views.endpoint_details_api (JSON 'path', 'url', 'verification_details', 'evidence', 'security_risk')
  - scanner.views.export_endpoints_csv ('Canonical Path', 'Full URL', CSV escaping, 0.0 confidence preservation)
  - Dashboard redaction, PDF report redaction, script-like string handling, frontend consumer safety,
    cross-tenant isolation, connector upload validation, authentication & CSRF enforcement.
"""

import csv
import html as html_lib
import io
import json
import os
import re
import zlib

from django.conf import settings
from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.urls import reverse

from scanner.models import DiscoveredEndpoint, EndpointEvidence, RiskAssessment, ScanTarget
from scanner.reconciliation import LifecycleCategory
from scanner.views import redact_endpoint_url_or_path


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    """Decompress PDF FlateDecode streams for thorough secret-redaction checks."""
    parts = [pdf_bytes.decode('latin-1', errors='ignore')]
    for m in re.finditer(rb'stream\r?\n(.*?)\r?\nendstream', pdf_bytes, flags=re.DOTALL):
        try:
            parts.append(zlib.decompress(m.group(1)).decode('latin-1', errors='ignore'))
        except Exception:
            pass
    return '\n'.join(parts)


class Stage2D10SecondaryRedactionTests(TestCase):
    """Comprehensive regression suite for Stage 2D.10 secondary redaction fixes."""

    def setUp(self):
        self.alice = User.objects.create_user(username='alice_2d10', password='StrongPassword2D10!')
        self.bob = User.objects.create_user(username='bob_2d10', password='StrongPassword2D10!')
        self.client_a = Client()
        self.client_b = Client()
        self.client_a.force_login(self.alice)
        self.client_b.force_login(self.bob)

        self.scan = ScanTarget.objects.create(
            user=self.alice,
            domain='api.stage2d10.invalid',
            status='completed',
            total_apis_found=1,
        )

        self.raw_path = (
            '/api/v2/accounts'
            '?token=STAGE2D10_SECRET_TOKEN'
            '&api_key=STAGE2D10_SECRET_KEY'
            '&access_token=STAGE2D10_ACCESS_TOK'
            '&secret=STAGE2D10_API_SECRET'
            '&password=STAGE2D10_PASSWORD'
            '&authorization=Bearer%20STAGE2D10_BEARER_AUTH'
            '&page=2'
            '&sort=asc'
        )
        self.raw_url = (
            'https://api.stage2d10.invalid/api/v2/accounts'
            '?token=STAGE2D10_URL_TOKEN'
            '&api_key=STAGE2D10_URL_KEY'
            '&ok=yes'
        )
        self.ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url=self.raw_url,
            path=self.raw_path,
            http_method='GET',
            source='har',
            is_active=True,
            response_code=200,
            verification_status='CONFIRMED_ACTIVE',
            verification_details={
                'status_code': 200,
                'redirect_url': 'https://api.stage2d10.invalid/oauth?token=STAGE2D10_META_TOKEN&next=home',
                'token': 'STAGE2D10_META_DIRECT_KEY',
                'explanation': 'Verified via Bearer STAGE2D10_META_BEARER',
            },
        )
        self.risk = RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=self.ep,
            risk_score=78.5,
            risk_level='HIGH',
            confidence_score=0.0,
            ds_confidence_score=0.0,
            owasp_category='<script>alert("xss2d10")</script>',
            explanation='Reason token=STAGE2D10_EXPLAIN_SECRET',
            detailed_reason='Detailed token=STAGE2D10_REASON_SECRET',
            ai_threat_report='AI summary Bearer STAGE2D10_AI_SECRET <script>alert(1)</script>',
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
            evidence_quality_score=0.80,
            lifecycle_explanation='Lifecycle check api_key=STAGE2D10_LIFECYCLE_KEY',
        )
        self.ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.ep,
            host='api.stage2d10.invalid',
            source_type='har',
            evidence_type='http_capture',
            evidence_value='/api/v2/accounts',
            source_url='https://api.stage2d10.invalid/api/v2/accounts?Secret=STAGE2D10_EV_URL_SECRET&page=2',
            notes='Captured with Authorization=STAGE2D10_EV_NOTE_AUTH',
            raw_metadata={'authorization': 'STAGE2D10_EV_META_AUTH', 'safe_note': 'kept'},
            fingerprint='d' * 64,
        )

        self.all_secrets = (
            'STAGE2D10_SECRET_TOKEN',
            'STAGE2D10_SECRET_KEY',
            'STAGE2D10_ACCESS_TOK',
            'STAGE2D10_API_SECRET',
            'STAGE2D10_PASSWORD',
            'STAGE2D10_BEARER_AUTH',
            'STAGE2D10_URL_TOKEN',
            'STAGE2D10_URL_KEY',
            'STAGE2D10_META_TOKEN',
            'STAGE2D10_META_DIRECT_KEY',
            'STAGE2D10_META_BEARER',
            'STAGE2D10_REASON_SECRET',
            'STAGE2D10_AI_SECRET',
            'STAGE2D10_LIFECYCLE_KEY',
            'STAGE2D10_EV_URL_SECRET',
            'STAGE2D10_EV_NOTE_AUTH',
            'STAGE2D10_EV_META_AUTH',
        )

    def test_01_endpoint_detail_html_redacts_all_path_and_url_sites_without_db_mutation(self):
        """All endpoint.path sites (<title>, h1, Section 1, Section 8) and full_url redact secrets cleanly."""
        url = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan.id, 'endpoint_id': self.ep.id})
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')

        for sec in self.all_secrets:
            self.assertNotIn(sec, html, f"Secret '{sec}' leaked in endpoint_detail HTML")

        # Verify centralized redaction markers & readable safe query params across HTML
        expected_redacted_path = redact_endpoint_url_or_path(self.raw_path)
        self.assertIn('token=***REDACTED***', html)
        self.assertIn('api_key=***REDACTED***', html)
        self.assertIn('access_token=***REDACTED***', html)
        self.assertIn('secret=***REDACTED***', html)
        self.assertIn('password=***REDACTED***', html)
        self.assertIn('authorization=***REDACTED***', html)
        self.assertIn('page=2', html)
        self.assertIn('sort=asc', html)
        self.assertIn('ok=yes', html)

        # Explicitly verify all 4 previously exposed template sites use the redacted path (HTML-escaped)
        escaped_path = html_lib.escape(expected_redacted_path)
        self.assertIn(f'<title>Endpoint Detail: GET {escaped_path}', html)
        self.assertIn(f'<code class="text-light">{escaped_path}</code>', html)
        self.assertIn(f'<code class="text-warning font-monospace">{escaped_path}</code>', html)
        self.assertIn(f'route template <code>{escaped_path}</code>', html)

        # Django template autoescaping intact for script-like strings
        self.assertNotIn('<script>alert("xss2d10")</script>', html)
        self.assertNotIn('<script>alert(1)</script>', html)

        # DB row must never be mutated by rendering
        self.ep.refresh_from_db()
        self.assertEqual(self.ep.path, self.raw_path)
        self.assertEqual(self.ep.url, self.raw_url)

    def test_02_endpoint_details_api_redacts_path_url_and_nested_fields(self):
        """Both endpoint_details_api and scan_endpoint_details_api redact path, url, metadata, and prose."""
        urls = [
            reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': self.ep.id}),
            reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan.id, 'endpoint_id': self.ep.id}),
        ]
        for api_url in urls:
            resp = self.client_a.get(api_url)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('application/json', resp['Content-Type'])
            self.assertEqual(resp.headers.get('X-Content-Type-Options', '').lower(), 'nosniff')

            raw_json = resp.content.decode('utf-8')
            for sec in self.all_secrets:
                self.assertNotIn(sec, raw_json, f"Secret '{sec}' leaked in {api_url}")

            payload = json.loads(raw_json)
            for top_key in ('endpoint', 'lifecycle', 'evidence', 'fusion', 'security_risk', 'evidence_quality'):
                self.assertIn(top_key, payload)

            ep_obj = payload['endpoint']
            self.assertEqual(ep_obj['path'], redact_endpoint_url_or_path(self.raw_path))
            self.assertEqual(ep_obj['url'], redact_endpoint_url_or_path(self.raw_url))
            self.assertIn('page=2', ep_obj['path'])
            self.assertIn('sort=asc', ep_obj['path'])
            self.assertIn('ok=yes', ep_obj['url'])
            self.assertIn('token=***REDACTED***', ep_obj['verification_details']['redirect_url'])
            self.assertEqual(ep_obj['verification_details']['token'], '***REDACTED***')

            # Script-like string in JSON remains safely serialized as JSON data (not rendered as HTML)
            self.assertEqual(payload['security_risk']['owasp_category'], '<script>alert("xss2d10")</script>')
            self.assertIn('Bearer ***REDACTED***', payload['security_risk']['ai_threat_report'])
            self.assertIn('token=***REDACTED***', payload['security_risk']['detailed_reason'])

        self.ep.refresh_from_db()
        self.assertEqual(self.ep.path, self.raw_path)

    def test_03_frontend_consumers_never_inject_endpoint_details_via_unsafe_html_sinks(self):
        """Static audit verifies no template or JS file uses innerHTML on endpoint_details_api payloads."""
        base_dir = settings.BASE_DIR
        js_and_html_files = []
        for folder in ('templates', 'static'):
            root = os.path.join(base_dir, folder)
            for dirpath, _, filenames in os.walk(root):
                for fn in filenames:
                    if fn.endswith(('.html', '.js')):
                        js_and_html_files.append(os.path.join(dirpath, fn))

        unsafe_sink_re = re.compile(r'(\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write\()')
        details_fetch_re = re.compile(r'(endpoint_details_api|scan_endpoint_details_api|/api/endpoint/)')

        for path in js_and_html_files:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            if details_fetch_re.search(content):
                # Ensure no script block fetches endpoint_details_api and feeds unsafe DOM sinks
                for m in re.finditer(r'<script[^>]*>(.*?)</script>', content, flags=re.DOTALL | re.IGNORECASE):
                    script_body = m.group(1)
                    if details_fetch_re.search(script_body):
                        self.assertIsNone(
                            unsafe_sink_re.search(script_body),
                            f"Unsafe DOM HTML sink paired with endpoint details API in {path}",
                        )

        # Explicitly verify dashboard reclassification preview uses textContent for item.path
        dash_path = os.path.join(base_dir, 'templates', 'dashboard.html')
        with open(dash_path, 'r', encoding='utf-8') as f:
            dash_src = f.read()
        self.assertIn('codePath.textContent = String(item.path', dash_src)

    def test_04_csv_export_redacts_canonical_path_and_full_url_preserving_quoting_and_zero_scores(self):
        """CSV Canonical Path and Full URL redact secrets, preserve safe params, quoting, formula safety, and 0.0."""
        # Add a second endpoint containing comma, quotes, formula prefix, and URL-encoded secret
        ep_special = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.stage2d10.invalid/v2/report?Secret=p%40ss%26sec%3DSTG2D10&label=a,b&safe=1',
            path='=CMD("evil")/v2/report?token=STAGE2D10_CSV_TOK&note=a,b&page=9',
            http_method='POST',
            source='server_log',
            is_active=False,
        )

        csv_url = reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan.id})
        resp = self.client_a.get(csv_url)
        self.assertEqual(resp.status_code, 200)
        self.assertIn('text/csv', resp['Content-Type'])

        csv_text = resp.content.decode('utf-8')
        for sec in self.all_secrets + ('STAGE2D10_CSV_TOK', 'p@ss', 'STG2D10'):
            self.assertNotIn(sec, csv_text, f"Secret '{sec}' leaked in CSV export")

        rows = list(csv.reader(io.StringIO(csv_text)))
        header = rows[0]
        self.assertEqual(header[1], 'Canonical Path')
        self.assertEqual(header[4], 'Full URL')
        self.assertEqual(len(rows), 3)

        # Primary endpoint row: risk_score 78.5, explicit 0.0 confidence scores preserved
        row_main = next(r for r in rows[1:] if r[0] == str(self.ep.id))
        self.assertEqual(row_main[1], redact_endpoint_url_or_path(self.raw_path))
        self.assertEqual(row_main[4], redact_endpoint_url_or_path(self.raw_url))
        self.assertIn('page=2', row_main[1])
        self.assertIn('sort=asc', row_main[1])
        self.assertIn('ok=yes', row_main[4])
        self.assertEqual(row_main[11], '0.0')
        self.assertEqual(row_main[12], '0.0')

        # Special quoting/formula/URL-encoded row: CWE-1236 leading quote preserved + empty missing confidence
        row_spec = next(r for r in rows[1:] if r[0] == str(ep_special.id))
        self.assertTrue(row_spec[1].startswith("'=CMD"))
        self.assertIn('token=***REDACTED***', row_spec[1])
        self.assertIn('note=a%2Cb', row_spec[1])
        self.assertIn('page=9', row_spec[1])
        self.assertIn('Secret=***REDACTED***', row_spec[4])
        self.assertIn('safe=1', row_spec[4])
        self.assertEqual(row_spec[11], '')
        self.assertEqual(row_spec[12], '')

        self.ep.refresh_from_db()
        self.assertEqual(self.ep.path, self.raw_path)

    def test_05_dashboard_and_pdf_export_remain_functional_and_redacted(self):
        """Existing dashboard redaction and PDF export continue redacting all endpoint/URL/evidence secrets."""
        endpoint_and_evidence_secrets = (
            'STAGE2D10_SECRET_TOKEN',
            'STAGE2D10_SECRET_KEY',
            'STAGE2D10_ACCESS_TOK',
            'STAGE2D10_API_SECRET',
            'STAGE2D10_PASSWORD',
            'STAGE2D10_BEARER_AUTH',
            'STAGE2D10_URL_TOKEN',
            'STAGE2D10_URL_KEY',
            'STAGE2D10_EV_URL_SECRET',
            'STAGE2D10_EV_NOTE_AUTH',
            'STAGE2D10_EV_META_AUTH',
        )
        dash_resp = self.client_a.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(dash_resp.status_code, 200)
        dash_html = dash_resp.content.decode('utf-8')
        for sec in endpoint_and_evidence_secrets:
            self.assertNotIn(sec, dash_html)
        self.assertNotIn('<script>alert("xss2d10")</script>', dash_html)
        self.assertIn('page=2', dash_html)
        self.assertIn('***REDACTED***', dash_html)

        pdf_resp = self.client_a.get(reverse('scanner:download_report', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp['Content-Type'], 'application/pdf')
        self.assertTrue(pdf_resp.content.startswith(b'%PDF-'))
        pdf_text = _extract_pdf_text(pdf_resp.content)
        for sec in endpoint_and_evidence_secrets:
            self.assertNotIn(sec, pdf_text, f"Secret '{sec}' leaked in PDF report")

    def test_08_script_like_path_safely_autoescaped_in_html_and_preserved_in_json(self):
        """Script-like path strings remain HTML-escaped in endpoint_detail and JSON-typed in details API."""
        ep_xss = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.stage2d10.invalid/v2/<script>alert(1)</script>?api_key=STAGE2D10_SECRET_KEY&safe=ok',
            path='/v2/<script>alert(1)</script>?token=STAGE2D10_SECRET_TOKEN&safe=ok',
            http_method='GET',
            source='har',
        )
        detail_resp = self.client_a.get(
            reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan.id, 'endpoint_id': ep_xss.id})
        )
        self.assertEqual(detail_resp.status_code, 200)
        detail_html = detail_resp.content.decode('utf-8')
        self.assertNotIn('STAGE2D10_SECRET_TOKEN', detail_html)
        self.assertNotIn('STAGE2D10_SECRET_KEY', detail_html)
        self.assertNotIn('<script>alert(1)</script>', detail_html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', detail_html)

        api_resp = self.client_a.get(reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': ep_xss.id}))
        self.assertEqual(api_resp.status_code, 200)
        self.assertIn('application/json', api_resp['Content-Type'])
        data = json.loads(api_resp.content.decode('utf-8'))
        self.assertEqual(data['endpoint']['path'], '/v2/<script>alert(1)</script>?token=***REDACTED***&safe=ok')
        self.assertNotIn('STAGE2D10_SECRET_KEY', data['endpoint']['url'])

    def test_06_cross_tenant_isolation_preserved_across_all_secondary_surfaces(self):
        """Bob cannot access Alice's endpoint_detail, details APIs, CSV, PDF, dashboard, or upload UI."""
        targets = [
            ('GET', reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan.id, 'endpoint_id': self.ep.id})),
            ('GET', reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': self.ep.id})),
            ('GET', reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan.id, 'endpoint_id': self.ep.id})),
            ('GET', reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan.id})),
            ('GET', reverse('scanner:download_report', kwargs={'scan_id': self.scan.id})),
            ('GET', reverse('scanner:dashboard', kwargs={'scan_id': self.scan.id})),
        ]
        for _, url in targets:
            resp = self.client_b.get(url)
            self.assertIn(resp.status_code, (403, 404), f"Cross-tenant access unexpectedly allowed on {url}")
            self.assertNotIn('api.stage2d10.invalid', resp.content.decode('utf-8', errors='ignore'))

        bad_upload = self.client_b.post(
            reverse('scanner:upload_evidence'),
            data={
                'connector_type': 'javascript',
                'scan_id': str(self.scan.id),
                'domain': 'api.stage2d10.invalid',
                'evidence_file': SimpleUploadedFile('bob.js', b'fetch("/api/v1/x");', content_type='application/javascript'),
            },
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(bad_upload.status_code, 403)

    def test_07_upload_validation_authentication_and_csrf_intact(self):
        """Connector upload validation, auth redirects, open-redirect defense, and CSRF POST logout stay intact."""
        # Valid JS upload succeeds; disallowed extension rejected with 400
        good_up = self.client_a.post(
            reverse('scanner:upload_evidence'),
            data={
                'connector_type': 'javascript',
                'scan_id': str(self.scan.id),
                'domain': 'api.stage2d10.invalid',
                'evidence_file': SimpleUploadedFile(
                    'qa2d10.js',
                    b'fetch("https://api.stage2d10.invalid/api/v2/health");',
                    content_type='application/javascript',
                ),
            },
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(good_up.status_code, 200)
        self.assertGreaterEqual(json.loads(good_up.content.decode('utf-8')).get('accepted_count', 0), 1)

        bad_ext = self.client_a.post(
            reverse('scanner:upload_evidence'),
            data={
                'connector_type': 'javascript',
                'scan_id': str(self.scan.id),
                'domain': 'api.stage2d10.invalid',
                'evidence_file': SimpleUploadedFile('bad.exe', b'MZ\x90\x00', content_type='application/octet-stream'),
            },
            HTTP_ACCEPT='application/json',
        )
        self.assertEqual(bad_ext.status_code, 400)

        # Authenticated GET logout blocked with 405; CSRF enforced on POST logout
        csrf_client = Client(enforce_csrf_checks=True)
        self.assertTrue(csrf_client.login(username='alice_2d10', password='StrongPassword2D10!'))
        self.assertEqual(csrf_client.get(reverse('scanner:logout')).status_code, 405)
        self.assertEqual(csrf_client.post(reverse('scanner:logout')).status_code, 403)

        # Open redirect blocked on login; unauthenticated user redirected to login
        anon = Client()
        self.assertEqual(anon.get(reverse('scanner:index')).status_code, 302)
        login_resp = anon.post(
            reverse('scanner:login'),
            data={'username': 'alice_2d10', 'password': 'StrongPassword2D10!', 'next': '//evil.example.org/x'},
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp['Location'], reverse('scanner:index'))
