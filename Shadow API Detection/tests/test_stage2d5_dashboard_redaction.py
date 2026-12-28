"""
ShadowHunter DP2 — Stage 2D.5 Dashboard Endpoint URL & Path Redaction Regression Suite
=====================================================================================
Verifies that all three dashboard template rendering sites (`dashboard.html` lines 520,
526, and 695) plus Section A (`676`) and Section C (`785-793`) safely redact query secrets
without mutating stored DB records or breaking autoescaping, Section A/C, or PDF export.
"""

import re

from django.contrib.auth.models import User
from django.test import Client, TestCase
from django.urls import reverse

from scanner.connectors.validators import redact_sensitive_query_params
from scanner.models import DiscoveredEndpoint, EndpointEvidence, RiskAssessment, ScanTarget
from scanner.reconciliation import LifecycleCategory
from scanner.views import redact_endpoint_url_or_path, redact_secrets_in_text


class Stage2D5DashboardRedactionTests(TestCase):
    """Comprehensive regression tests for Stage 2D.5 dashboard path/URL redaction."""

    def setUp(self):
        self.user = User.objects.create_user(username='alice_2d5', password='StrongPassword2D5!')
        self.client = Client()
        self.client.force_login(self.user)
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.example.com',
            status='completed',
            total_apis_found=1,
        )

    def test_01_direct_endpoint_creation_redacts_secrets_in_ep_path_and_full_url(self):
        """
        Bypass ingestion pipeline by creating DiscoveredEndpoint directly with secret-bearing
        ep.path and ep.url, then verify all 3 newly fixed template sites and Section A redact
        all sensitive values while keeping stored DB values unmutated.
        """
        raw_path = (
            '/api/v1/users/profile'
            '?token=sec_tok_111'
            '&api_key=sec_apikey_222'
            '&access_token=sec_acctok_333'
            '&secret=sec_secret_444'
            '&password=sec_pass_555'
            '&authorization=Bearer%20sec_auth_666'
            '&page=2'
            '&sort_key=asc'
        )
        raw_url = (
            'https://api.example.com/api/v1/users/profile'
            '?token=url_tok_777'
            '&api_key=url_apikey_888'
            '&access_token=url_acctok_999'
            '&secret=url_secret_aaa'
            '&password=url_pass_bbb'
            '&authorization=url_auth_ccc'
            '&filter=active'
        )
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url=raw_url,
            path=raw_path,
            http_method='GET',
            source='har',
            is_active=True,
            response_code=200,
        )
        RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=ep,
            risk_score=72.0,
            risk_level='HIGH',
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
        )

        # Render unfiltered dashboard so row IS displayed in main table and detail drawer
        resp = self.client.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')

        # None of the secret values may appear anywhere in rendered HTML
        leaked_values = (
            'sec_tok_111', 'sec_apikey_222', 'sec_acctok_333', 'sec_secret_444', 'sec_pass_555', 'sec_auth_666',
            'url_tok_777', 'url_apikey_888', 'url_acctok_999', 'url_secret_aaa', 'url_pass_bbb', 'url_auth_ccc',
        )
        for secret_val in leaked_values:
            self.assertNotIn(secret_val, html, f"Secret '{secret_val}' leaked into dashboard HTML")

        # Both main table ep.path (line 520), main table full_url (line 526), Section A (676), & Route Template (695)
        self.assertIn('token=***REDACTED***', html)
        self.assertIn('api_key=***REDACTED***', html)
        self.assertIn('access_token=***REDACTED***', html)
        self.assertIn('secret=***REDACTED***', html)
        self.assertIn('password=***REDACTED***', html)
        self.assertIn('authorization=***REDACTED***', html)

        # Non-sensitive path and query parameters remain readable
        self.assertIn('/api/v1/users/profile', html)
        self.assertIn('page=2', html)
        self.assertIn('sort_key=asc', html)
        self.assertIn('filter=active', html)

        # Verify BOTH ep.path rendering locations in dashboard HTML contain the redacted path
        ep_path_nodes = re.findall(r'<code class="endpoint-path[^>]*>(.*?)</code>', html, flags=re.DOTALL)
        norm_template_nodes = re.findall(r'Normalized Route Template:</span>\s*<code[^>]*>(.*?)</code>', html, flags=re.DOTALL)
        self.assertEqual(len(ep_path_nodes), 1)
        self.assertEqual(len(norm_template_nodes), 1)
        self.assertIn('token=***REDACTED***', ep_path_nodes[0])
        self.assertIn('token=***REDACTED***', norm_template_nodes[0])

        # Verify DB record was NOT mutated merely by rendering dashboard
        ep.refresh_from_db()
        self.assertEqual(ep.path, raw_path)
        self.assertEqual(ep.url, raw_url)

    def test_02_synthesized_full_url_from_path_without_url_is_redacted(self):
        """When ep.url is blank, DiscoveredEndpoint.full_url synthesizes URL from domain + ep.path."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='',
            path='/api/v2/export?refresh_token=synth_ref_1&jwt=synth_jwt_2&signature=synth_sig_3&format=csv',
            http_method='POST',
            source='pcap',
            is_active=True,
            response_code=200,
        )
        RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=ep,
            risk_score=65.0,
            risk_level='HIGH',
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
        )

        resp = self.client.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')

        for val in ('synth_ref_1', 'synth_jwt_2', 'synth_sig_3'):
            self.assertNotIn(val, html)
        self.assertIn('https://api.example.com/api/v2/export', html)
        self.assertIn('refresh_token=***REDACTED***', html)
        self.assertIn('jwt=***REDACTED***', html)
        self.assertIn('signature=***REDACTED***', html)
        self.assertIn('format=csv', html)

    def test_03_url_encoded_empty_values_fragments_and_malformed_urls_handled_safely(self):
        """Helpers and dashboard handle URL-encoded secrets, empty params, fragments, and malformed URLs."""
        # URL-encoded nested characters & case-insensitive keys
        encoded_path = '/v1/cb?Secret=p%40ss%26word%3D1&Authorization=Bearer%20enc_bearer_99&token=&empty_flag=&view=full'
        red_enc = redact_endpoint_url_or_path(encoded_path)
        self.assertNotIn('enc_bearer_99', red_enc)
        self.assertNotIn('word', red_enc)
        self.assertIn('Secret=***REDACTED***', red_enc)
        self.assertIn('Authorization=***REDACTED***', red_enc)
        self.assertIn('empty_flag=', red_enc)
        self.assertIn('view=full', red_enc)

        # Fragment secret
        frag_url = 'https://api.example.com/oauth/cb#access_token=frag_sec_42&state=ok123'
        red_frag = redact_sensitive_query_params(frag_url)
        self.assertNotIn('frag_sec_42', red_frag)
        self.assertIn('access_token=***REDACTED***', red_frag)
        self.assertIn('state=ok123', red_frag)

        # Malformed URL triggering urlparse ValueError (invalid IPv6 bracket)
        malformed = 'https://[::invalid-host/v1/broken?token=mal_tok_77&authorization=mal_auth_88&safe_q=yes'
        red_mal = redact_sensitive_query_params(malformed)
        self.assertNotIn('mal_tok_77', red_mal)
        self.assertNotIn('mal_auth_88', red_mal)
        self.assertIn('token=***REDACTED***', red_mal)
        self.assertIn('authorization=***REDACTED***', red_mal)
        self.assertIn('safe_q=yes', red_mal)

        # Render dashboard with malformed endpoint string in DB without template 500
        ep_mal = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url=malformed,
            path='/v1/broken?password=mal_pw_55&token=&page=1',
            http_method='GET',
            source='har',
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep_mal, risk_score=20.0, risk_level='LOW')

        resp = self.client.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')
        for val in ('mal_tok_77', 'mal_auth_88', 'mal_pw_55'):
            self.assertNotIn(val, html)
        self.assertIn('safe_q=yes', html)
        self.assertIn('page=1', html)

    def test_04_xss_autoescaping_section_a_section_c_and_pdf_export_preserved(self):
        """HTML/XSS payloads stay autoescaped alongside redacted secrets, and Section A/C & PDF still work."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.example.com/v1/<script>alert(1)</script>?api_key=xss_sec_11&safe=1',
            path='/v1/<script>alert(1)</script>?token=xss_tok_22&q=<img src=x onerror=alert(1)>',
            http_method='GET',
            source='har',
            is_active=True,
            response_code=200,
        )
        RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=ep,
            risk_score=82.0,
            risk_level='CRITICAL',
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
            ai_threat_report='Threat & <script>evil()</script>\nDetails',
        )
        EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            host='api.example.com',
            source_type='javascript',
            evidence_type='route_discovery',
            evidence_value='/v1/xss',
            source_url='javascript:alert(1)//https://api.example.com?authorization=ev_auth_33',
            notes='token=ev_unused_44',
            fingerprint='b' * 64,
        )
        EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            host='api.example.com',
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='/v1/xss',
            source_url='',
            notes='Bearer ev_bearer_44',
            fingerprint='c' * 64,
        )

        # Render unfiltered dashboard directly so row, Section A, and Section C all appear
        resp = self.client.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode('utf-8')

        for secret_val in ('xss_sec_11', 'xss_tok_22', 'ev_auth_33', 'ev_unused_44', 'ev_bearer_44'):
            self.assertNotIn(secret_val, html)

        # XSS payloads remain escaped (no executable <script> tag from path/query)
        self.assertNotIn('<script>alert(1)</script>', html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', html)
        self.assertNotIn('onerror=alert(1)>', html)

        # Section C javascript: neutralization and notes redaction remain intact
        self.assertNotIn('href="javascript:', html)
        self.assertIn('Bearer ***REDACTED***', html)
        self.assertIn('api_key=***REDACTED***', html)

        # PDF export still generates cleanly with XML escaping
        pdf_resp = self.client.get(reverse('scanner:download_report', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp['Content-Type'], 'application/pdf')
        self.assertTrue(pdf_resp.content.startswith(b'%PDF'))

    def test_05_redact_secrets_in_text_keeps_inline_and_prose_compat(self):
        """Shared redact_secrets_in_text supports Bearer/Basic/authorization alongside legacy tests."""
        self.assertEqual(redact_secrets_in_text(None), '')
        prose = 'Header authorization=Bearer%20tok99 and Bearer secret.jwt.123 with sort_key=asc'
        sanitized = redact_secrets_in_text(prose)
        self.assertNotIn('tok99', sanitized)
        self.assertNotIn('secret.jwt.123', sanitized)
        self.assertIn('authorization=***REDACTED***', sanitized)
        self.assertIn('Bearer ***REDACTED***', sanitized)
        self.assertIn('sort_key=asc', sanitized)
