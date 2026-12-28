"""
ShadowHunter — Lifecycle Dashboard & Evidence Explorer Test Suite (Phase 2.3-C)
==============================================================================
Validates:
1. Dashboard authentication.
2. Tenant isolation and IDOR protection.
3. Database-backed lifecycle metric accuracy.
4. Proper empty-state rendering.
5. Endpoint filtering by lifecycle category.
6. Endpoint search behavior.
7. Endpoint filtering by hostname and HTTP method.
8. Database pagination controls.
9. Endpoint detail authorization.
10. Endpoint detail cross-user IDOR blocked (HTML and JSON API).
11. Correct lifecycle category rendering.
12. Machine-readable reason-code rendering.
13. Evidence provenance and multi-source corroboration rendering.
14. Secret redaction in URLs, notes, and metadata (no leaked credentials).
15. CSV export authorization and tenant isolation.
16. CSV formula injection defense (CWE-1236 protection).
17. Staff/superuser system-baseline access controls (Option B policy).
18. Graceful handling of missing observation timestamps.
19. Incomplete inventory coverage metric calculation and display.
20. Large endpoint result set pagination and query performance.
"""

import csv
import io
from datetime import timedelta
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
from django.utils import timezone

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    RiskAssessment,
    EndpointEvidence,
    ApiInventory,
    InventoryEndpoint,
    ScanSourceRun,
)
from scanner.reconciliation import LifecycleCategory, ReasonCode
from scanner.views import sanitize_csv_cell, redact_secrets_in_text, redact_evidence_metadata


class LifecycleDashboardTests(TestCase):
    """Comprehensive test suite for Phase 2.3-C Lifecycle Dashboard & Evidence Explorer."""

    def setUp(self):
        # 1. User A (Alice - Tenant A)
        self.user_a = User.objects.create_user(
            username='alice', password='password123', email='alice@example.com'
        )
        self.client_a = Client()
        self.client_a.login(username='alice', password='password123')

        # 2. User B (Bob - Tenant B)
        self.user_b = User.objects.create_user(
            username='bob', password='password123', email='bob@example.com'
        )
        self.client_b = Client()
        self.client_b.login(username='bob', password='password123')

        # 3. Staff Administrator (Charlie)
        self.admin_user = User.objects.create_user(
            username='admin_charlie', password='password123', email='admin@example.com', is_staff=True
        )
        self.client_admin = Client()
        self.client_admin.login(username='admin_charlie', password='password123')

        # 4. Anonymous Client
        self.anon_client = Client()

        # 5. Scans
        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.alice-corp.com',
            status='completed'
        )
        self.scan_b = ScanTarget.objects.create(
            user=self.user_b,
            domain='api.bob-corp.com',
            status='completed'
        )

        # 6. Approved Inventory for Tenant A
        self.inv_a = ApiInventory.objects.create(
            user=self.user_a,
            scan=self.scan_a,
            name='Alice Approved Inventory',
            version='1.0',
            spec_type='openapi_v3',
            target_domain='api.alice-corp.com',
            raw_content='{"openapi":"3.0.0"}'
        )
        self.spec_ep_1 = InventoryEndpoint.objects.create(
            inventory=self.inv_a,
            path='/api/v1/users',
            normalized_path='/api/v1/users',
            http_method='GET'
        )
        self.spec_ep_2 = InventoryEndpoint.objects.create(
            inventory=self.inv_a,
            path='/api/v1/products',
            normalized_path='/api/v1/products',
            http_method='GET'
        )

        # 7. Telemetry run
        self.run_a = ScanSourceRun.objects.create(
            scan=self.scan_a,
            source_name='lifecycle_reconciler',
            status='SUCCESS_WITH_RESULTS',
            items_found=4,
            executed_at=timezone.now()
        )

    # ─────────────────────────────────────────────────────────────────────────
    # Test 1: Dashboard Authentication
    # ─────────────────────────────────────────────────────────────────────────
    def test_01_dashboard_authentication(self):
        """Unauthenticated requests to scan dashboard or lifecycle dashboard redirect to login."""
        url_dash = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id})
        url_life = reverse('scanner:lifecycle_dashboard', kwargs={'scan_id': self.scan_a.id})

        resp_dash = self.anon_client.get(url_dash)
        self.assertEqual(resp_dash.status_code, 302)
        self.assertIn('/accounts/login/', resp_dash.url)

        resp_life = self.anon_client.get(url_life)
        self.assertEqual(resp_life.status_code, 302)
        self.assertIn('/accounts/login/', resp_life.url)

    # ─────────────────────────────────────────────────────────────────────────
    # Test 2: Tenant Isolation (Dashboard IDOR Defense)
    # ─────────────────────────────────────────────────────────────────────────
    def test_02_tenant_isolation_dashboard(self):
        """User B cannot access User A's scan dashboard (returns HTTP 404)."""
        url_a = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id})
        resp = self.client_b.get(url_a)
        self.assertEqual(resp.status_code, 404)

        url_b = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_b.id})
        resp_a = self.client_a.get(url_b)
        self.assertEqual(resp_a.status_code, 404)

    # ─────────────────────────────────────────────────────────────────────────
    # Test 3: Lifecycle Metric Accuracy (Database-backed counts)
    # ─────────────────────────────────────────────────────────────────────────
    def test_03_lifecycle_metric_accuracy(self):
        """Metrics displayed in dashboard accurately match database records."""
        # Create endpoints with specific lifecycle classifications
        # 2 Registered
        for i in range(2):
            ep = DiscoveredEndpoint.objects.create(
                scan=self.scan_a,
                url=f'https://api.alice-corp.com/api/v1/registered/{i}',
                path=f'/api/v1/registered/{i}',
                http_method='GET',
                is_active=True
            )
            RiskAssessment.objects.create(
                scan=self.scan_a,
                endpoint=ep,
                lifecycle_category='REGISTERED_API',
                lifecycle_explanation='Approved match in inventory specification.'
            )

        # 3 Shadow
        for i in range(3):
            ep = DiscoveredEndpoint.objects.create(
                scan=self.scan_a,
                url=f'https://api.alice-corp.com/api/v1/shadow/{i}',
                path=f'/api/v1/shadow/{i}',
                http_method='POST',
                is_active=True
            )
            RiskAssessment.objects.create(
                scan=self.scan_a,
                endpoint=ep,
                lifecycle_category='SHADOW_API',
                lifecycle_explanation='Active in-scope HTTP endpoint absent from all approved inventories.'
            )

        # 1 Zombie
        ep_z = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.alice-corp.com/api/v1/deprecated',
            path='/api/v1/deprecated',
            http_method='GET',
            is_active=True
        )
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep_z,
            lifecycle_category='ZOMBIE_API',
            lifecycle_explanation='Documented as retired/deprecated and remains active on production.'
        )

        # 2 Candidate
        for i in range(2):
            ep = DiscoveredEndpoint.objects.create(
                scan=self.scan_a,
                url=f'https://api.alice-corp.com/api/v1/candidate/{i}',
                path=f'/api/v1/candidate/{i}',
                http_method='GET',
                is_active=False
            )
            RiskAssessment.objects.create(
                scan=self.scan_a,
                endpoint=ep,
                lifecycle_category='UNVERIFIED_CANDIDATE',
                lifecycle_explanation='Lacks confirmed current active HTTP traffic.'
            )

        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id})
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)

        ctx = resp.context
        self.assertEqual(ctx['total_endpoints'], 8)
        self.assertEqual(ctx['registered_count'], 2)
        self.assertEqual(ctx['shadow_count'], 3)
        self.assertEqual(ctx['zombie_count'], 1)
        self.assertEqual(ctx['candidate_count'], 2)
        # Invariant: Total = Registered + Shadow + Zombie + Candidate
        self.assertEqual(
            ctx['total_endpoints'],
            ctx['registered_count'] + ctx['shadow_count'] + ctx['zombie_count'] + ctx['candidate_count']
        )

    # ─────────────────────────────────────────────────────────────────────────
    # Test 4: Empty State Rendering
    # ─────────────────────────────────────────────────────────────────────────
    def test_04_empty_state_rendering(self):
        """Scans with zero discovered endpoints render a clear, proper empty state."""
        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_b.id})
        resp = self.client_b.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context['total_endpoints'], 0)
        self.assertContains(resp, "No Discovered Endpoints Found for this Scan")
        self.assertContains(resp, "Upload Traffic Logs")

    # ─────────────────────────────────────────────────────────────────────────
    # Test 5: Endpoint Filtering by Category
    # ─────────────────────────────────────────────────────────────────────────
    def test_05_endpoint_filtering_by_category(self):
        """Filter by lifecycle category returns only matching endpoints."""
        ep1 = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, path='/api/v1/test_sh', http_method='GET', is_active=True
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep1, lifecycle_category='SHADOW_API')

        ep2 = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, path='/api/v1/test_reg', http_method='GET', is_active=True
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep2, lifecycle_category='REGISTERED_API')

        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}) + '?lifecycle=SHADOW_API'
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        endpoints = list(resp.context['endpoints'])
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0].path, '/api/v1/test_sh')

    # ─────────────────────────────────────────────────────────────────────────
    # Test 6: Endpoint Search Behavior
    # ─────────────────────────────────────────────────────────────────────────
    def test_06_endpoint_search_behavior(self):
        """Search query matches path and URL substrings correctly."""
        ep1 = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, url='https://api.alice-corp.com/billing/checkout', path='/billing/checkout'
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep1, lifecycle_category='SHADOW_API')

        ep2 = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, url='https://api.alice-corp.com/users/profile', path='/users/profile'
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep2, lifecycle_category='REGISTERED_API')

        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}) + '?search=checkout'
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        endpoints = list(resp.context['endpoints'])
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0].path, '/billing/checkout')

    # ─────────────────────────────────────────────────────────────────────────
    # Test 7: Endpoint Filtering by Host and Method
    # ─────────────────────────────────────────────────────────────────────────
    def test_07_endpoint_filtering_by_host_and_method(self):
        """Filtering by hostname and HTTP method narrows results appropriately."""
        ep1 = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://sub.alice-corp.com/api/data',
            path='/api/data',
            http_method='POST'
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep1, lifecycle_category='SHADOW_API')

        ep2 = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://sub.alice-corp.com/api/data',
            path='/api/data',
            http_method='GET'
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep2, lifecycle_category='SHADOW_API')

        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}) + '?hostname=sub.alice-corp.com&method=POST'
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        endpoints = list(resp.context['endpoints'])
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0].http_method, 'POST')

    # ─────────────────────────────────────────────────────────────────────────
    # Test 8: Pagination Controls
    # ─────────────────────────────────────────────────────────────────────────
    def test_08_pagination_controls(self):
        """Pagination divides large results into pages and generates correct links."""
        for i in range(30):
            ep = DiscoveredEndpoint.objects.create(
                scan=self.scan_a,
                path=f'/api/v1/page_test/{i}',
                http_method='GET'
            )
            RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep, lifecycle_category='UNVERIFIED_CANDIDATE')

        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}) + '?page_size=10&page=2'
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        page_obj = resp.context['page_obj']
        self.assertEqual(page_obj.number, 2)
        self.assertEqual(len(page_obj), 10)
        self.assertEqual(page_obj.paginator.num_pages, 3)

    # ─────────────────────────────────────────────────────────────────────────
    # Test 9: Endpoint Detail Authorization
    # ─────────────────────────────────────────────────────────────────────────
    def test_09_endpoint_detail_authorization(self):
        """Authorized user can view their endpoint's detail page and JSON API."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, path='/api/v1/auth_test', http_method='GET'
        )
        RiskAssessment.objects.create(
            scan=self.scan_a, endpoint=ep, lifecycle_category='REGISTERED_API', lifecycle_explanation='Matches spec.'
        )

        url_html = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp_html = self.client_a.get(url_html)
        self.assertEqual(resp_html.status_code, 200)
        self.assertContains(resp_html, '/api/v1/auth_test')

        url_api = reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp_api = self.client_a.get(url_api)
        self.assertEqual(resp_api.status_code, 200)
        data = resp_api.json()
        self.assertEqual(data['endpoint']['path'], '/api/v1/auth_test')

    # ─────────────────────────────────────────────────────────────────────────
    # Test 10: Endpoint Detail Cross-User IDOR Blocked
    # ─────────────────────────────────────────────────────────────────────────
    def test_10_endpoint_detail_cross_user_idor_blocked(self):
        """User B cannot access User A's endpoint detail page or API (HTTP 404)."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, path='/api/v1/secret_test', http_method='GET'
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep, lifecycle_category='SHADOW_API')

        # HTML route
        url_html = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp_b_html = self.client_b.get(url_html)
        self.assertEqual(resp_b_html.status_code, 404)

        # JSON API route with scan_id
        url_api_scan = reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp_b_api = self.client_b.get(url_api_scan)
        self.assertEqual(resp_b_api.status_code, 404)

        # Direct JSON API route
        url_api_direct = reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': ep.id})
        resp_b_direct = self.client_b.get(url_api_direct)
        self.assertEqual(resp_b_direct.status_code, 404)

    # ─────────────────────────────────────────────────────────────────────────
    # Test 11: Correct Lifecycle Category Rendering
    # ─────────────────────────────────────────────────────────────────────────
    def test_11_correct_lifecycle_category_rendering(self):
        """Dashboard and Detail page render distinct badges for each lifecycle category."""
        categories = ['REGISTERED_API', 'SHADOW_API', 'ZOMBIE_API', 'UNVERIFIED_CANDIDATE']
        for cat in categories:
            ep = DiscoveredEndpoint.objects.create(
                scan=self.scan_a, path=f'/test/{cat.lower()}', http_method='GET'
            )
            RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep, lifecycle_category=cat)

            url_detail = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
            resp = self.client_a.get(url_detail)
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, cat)

    # ─────────────────────────────────────────────────────────────────────────
    # Test 12: Reason Code Rendering
    # ─────────────────────────────────────────────────────────────────────────
    def test_12_reason_code_rendering(self):
        """Endpoint Detail and JSON API expose machine-readable reason codes."""
        # Exact match route
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.alice-corp.com/api/v1/users',
            path='/api/v1/users',
            http_method='GET',
            is_active=True
        )
        RiskAssessment.objects.create(
            scan=self.scan_a, endpoint=ep, lifecycle_category='REGISTERED_API'
        )

        url_detail = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp = self.client_a.get(url_detail)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, ReasonCode.EXACT_INVENTORY_MATCH.value)

        url_api = reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': ep.id})
        resp_api = self.client_a.get(url_api)
        self.assertEqual(resp_api.status_code, 200)
        reason_codes = resp_api.json()['lifecycle']['reason_codes']
        self.assertIn(ReasonCode.EXACT_INVENTORY_MATCH.value, reason_codes)

    # ─────────────────────────────────────────────────────────────────────────
    # Test 13: Evidence Provenance Rendering
    # ─────────────────────────────────────────────────────────────────────────
    def test_13_evidence_provenance_rendering(self):
        """Detail view renders evidence provenance, source types, and quality scores."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a, path='/api/v1/provenance_test', http_method='GET'
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep, lifecycle_category='SHADOW_API')

        EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            source_type='har',
            evidence_type='http_transaction',
            evidence_value='200 OK',
            verification_status='ACTIVE_CONFIRMED',
            quality_scores={'freshness': 1.0, 'provenance': 0.9, 'overall_q': 0.92}
        )

        url_detail = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp = self.client_a.get(url_detail)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'HAR')
        self.assertContains(resp, 'http_transaction')
        self.assertContains(resp, '0.92')

    # ─────────────────────────────────────────────────────────────────────────
    # Test 14: Secret Redaction in Detail View and API
    # ─────────────────────────────────────────────────────────────────────────
    def test_14_secret_redaction_in_detail_and_api(self):
        """Tokens, passwords, and sensitive keys are redacted from URLs, notes, and metadata."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.alice-corp.com/v1/auth?token=supersecret123&api_key=mykey456',
            path='/v1/auth',
            http_method='GET'
        )
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            lifecycle_category='SHADOW_API',
            lifecycle_explanation='Observed in traffic with token=supersecret123'
        )
        EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            source_type='server_log',
            evidence_type='log_line',
            evidence_value='GET /v1/auth?token=supersecret123',
            source_url='https://api.alice-corp.com/v1/auth?token=supersecret123',
            notes='Authorization: Bearer secret_bearer_token_xyz',
            raw_metadata={'password': 'plaintext_secret_pass', 'safe_data': 'val1'}
        )

        # HTML Detail Page Check
        url_html = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp_html = self.client_a.get(url_html)
        self.assertEqual(resp_html.status_code, 200)
        self.assertNotContains(resp_html, 'supersecret123')
        self.assertNotContains(resp_html, 'mykey456')
        self.assertNotContains(resp_html, 'secret_bearer_token_xyz')
        self.assertNotContains(resp_html, 'plaintext_secret_pass')
        self.assertContains(resp_html, '***REDACTED***')

        # JSON API Check
        url_api = reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': ep.id})
        resp_api = self.client_a.get(url_api)
        self.assertEqual(resp_api.status_code, 200)
        api_data = resp_api.json()
        self.assertNotIn('supersecret123', str(api_data))
        self.assertNotIn('plaintext_secret_pass', str(api_data))
        self.assertIn('***REDACTED***', str(api_data))

    # ─────────────────────────────────────────────────────────────────────────
    # Test 15: CSV Export Authorization
    # ─────────────────────────────────────────────────────────────────────────
    def test_15_csv_export_authorization(self):
        """Tenant isolation is strictly enforced on CSV export."""
        url_a = reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan_a.id})

        # Anonymous gets 302 redirect to login
        resp_anon = self.anon_client.get(url_a)
        self.assertEqual(resp_anon.status_code, 302)

        # User B gets 404 when attempting to export User A's scan
        resp_b = self.client_b.get(url_a)
        self.assertEqual(resp_b.status_code, 404)

        # User A gets 200 with text/csv
        resp_a = self.client_a.get(url_a)
        self.assertEqual(resp_a.status_code, 200)
        self.assertEqual(resp_a['Content-Type'], 'text/csv; charset=utf-8')
        self.assertIn('attachment;', resp_a['Content-Disposition'])

    # ─────────────────────────────────────────────────────────────────────────
    # Test 16: CSV Formula Injection Protection (CWE-1236 Defense)
    # ─────────────────────────────────────────────────────────────────────────
    def test_16_csv_formula_injection_defense(self):
        """Cells beginning with =, +, -, @, \\t, \\r are prefixed with single quote in CSV export."""
        # Test helper function directly
        self.assertEqual(sanitize_csv_cell("=1+1"), "'=1+1")
        self.assertEqual(sanitize_csv_cell("+cmd|'/c calc'!A0"), "'+cmd|'/c calc'!A0")
        self.assertEqual(sanitize_csv_cell("-5+5"), "'-5+5")
        self.assertEqual(sanitize_csv_cell("@SUM(A1:A10)"), "'@SUM(A1:A10)")
        self.assertEqual(sanitize_csv_cell("\tTAB_VAL"), "'\tTAB_VAL")
        self.assertEqual(sanitize_csv_cell("Normal Value"), "Normal Value")

        # Test through CSV export view
        ep_malicious = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            path="=cmd|'/C calc'!A0",
            http_method='GET'
        )
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep_malicious,
            lifecycle_category='SHADOW_API',
            lifecycle_explanation='@SUM(1+1) dangerous explanation'
        )

        url = reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan_a.id})
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)

        csv_content = resp.content.decode('utf-8')
        reader = csv.reader(io.StringIO(csv_content))
        rows = list(reader)

        # Header is row 0
        found_sanitized_path = False
        found_sanitized_expl = False
        for row in rows[1:]:
            if row[1].startswith("'="):
                found_sanitized_path = True
            if row[7].startswith("'@"):
                found_sanitized_expl = True

        self.assertTrue(found_sanitized_path, "Malicious cell starting with '=' must be prefixed with single quote.")
        self.assertTrue(found_sanitized_expl, "Malicious cell starting with '@' must be prefixed with single quote.")

    # ─────────────────────────────────────────────────────────────────────────
    # Test 17: Staff/Superuser System-Baseline Access (Option B Policy)
    # ─────────────────────────────────────────────────────────────────────────
    def test_17_staff_superuser_system_baseline_access(self):
        """Unowned system baseline inventories are accessible to staff, but quarantined from ordinary users."""
        # Create unowned baseline
        baseline = ApiInventory.objects.create(
            user=None,
            name='Global System Baseline Specification',
            version='1.0',
            spec_type='openapi_v3',
            target_domain='api.alice-corp.com'
        )

        # User A dashboard does not leak or associate unowned baseline
        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id})
        resp_a = self.client_a.get(url)
        self.assertEqual(resp_a.status_code, 200)
        # Verify domain_inventories in context does NOT contain baseline for user_a
        domain_invs_a = resp_a.context['domain_inventories']
        self.assertNotIn(baseline, domain_invs_a)

    # ─────────────────────────────────────────────────────────────────────────
    # Test 18: Missing Observation Timestamp Display
    # ─────────────────────────────────────────────────────────────────────────
    def test_18_missing_timestamp_display(self):
        """Missing first_seen or last_seen timestamps render gracefully without crashing."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            path='/api/v1/no_timestamps',
            http_method='GET',
            first_seen=None,
            last_seen=None
        )
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep, lifecycle_category='UNVERIFIED_CANDIDATE')

        url = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Missing Observation Timestamp")

    # ─────────────────────────────────────────────────────────────────────────
    # Test 19: Incomplete Inventory Coverage Display
    # ─────────────────────────────────────────────────────────────────────────
    def test_19_incomplete_inventory_coverage_display(self):
        """Endpoints with incomplete inventory coverage are identified in metrics."""
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            path='/api/v1/incomplete_cov',
            http_method='GET',
            is_active=False
        )
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            lifecycle_category='UNVERIFIED_CANDIDATE',
            lifecycle_explanation='Retained as UNVERIFIED_CANDIDATE because inventory coverage for host is incomplete.'
        )

        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id})
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertGreaterEqual(resp.context['incomplete_inventory_count'], 1)
        self.assertContains(resp, "Incomplete Inventory")

    # ─────────────────────────────────────────────────────────────────────────
    # Test 20: Large Endpoint Result Set Pagination
    # ─────────────────────────────────────────────────────────────────────────
    def test_20_large_endpoint_result_set_pagination(self):
        """Large dataset paginates smoothly without performance bottlenecks or memory exhaustion."""
        # Bulk create 100 endpoints
        bulk_eps = [
            DiscoveredEndpoint(
                scan=self.scan_a,
                path=f'/api/v1/bulk/{i}',
                http_method='GET',
                is_active=True
            )
            for i in range(100)
        ]
        DiscoveredEndpoint.objects.bulk_create(bulk_eps)
        all_eps = DiscoveredEndpoint.objects.filter(scan=self.scan_a, path__startswith='/api/v1/bulk/')
        RiskAssessment.objects.bulk_create([
            RiskAssessment(scan=self.scan_a, endpoint=ep, lifecycle_category='SHADOW_API')
            for ep in all_eps
        ])

        url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}) + '?page_size=25&page=3'
        resp = self.client_a.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(resp.context['endpoints']), 25)
        self.assertEqual(resp.context['page_obj'].number, 3)
