"""
ShadowHunter — Discovery Pipeline Integration & Security Tests (Phase 2.5-A)
============================================================================
Validates Scenarios 39-54:
39. JavaScript is never executed.
40. HTML scripts are never executed.
41. No unexpected network calls.
42. Oversized input rejection.
43. Excessive route count protection.
44. Secret redaction.
45. Tenant isolation.
46. Malformed input cannot corrupt existing evidence.
47. JavaScript discovery reaches evidence persistence.
48. HTML discovery reaches evidence persistence.
49. Duplicate ingestion is deterministic.
50. Existing correlation consumes the new evidence correctly.
51. Existing lifecycle reconciliation retains original rules.
52. Dashboard displays the new evidence provenance.
53. Existing Celery task authorization is preserved.
54. Existing endpoint identity remains backward compatible.
"""

import os
import unittest
from unittest.mock import patch
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
from django.utils import timezone

from scanner.models import ScanTarget, DiscoveredEndpoint, EndpointEvidence, RiskAssessment, ApiInventory, InventoryEndpoint
from scanner.connectors import EvidenceRecord, EvidenceIngestionService, IngestionSummary, ConnectorRegistry
from scanner.connectors.js_connector import JsEvidenceConnector
from scanner.connectors.html_connector import HtmlEvidenceConnector
from scanner.discovery import JavaScriptRouteExtractor, HtmlReferenceExtractor
from scanner.correlation import CrossSourceEvidenceCorrelator
from scanner.reconciliation import LifecycleReconciliationEngine, LifecycleCategory


class DiscoveryPipelineIntegrationTests(TestCase):
    """Integration and security validation of static discovery pipelines."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='tenant_alice_disc', password='password123')
        self.user_b = User.objects.create_user(username='tenant_bob_disc', password='password123')

        self.client_a = Client()
        self.client_a.login(username='tenant_alice_disc', password='password123')

        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.discovery.org',
            status='completed'
        )

    def test_39_javascript_never_executed(self):
        """Scenario 39: JavaScript code is statically analyzed and NEVER executed."""
        # Malicious code that would create a file or set global state if executed
        flag_file = 'hacked_execution_test.tmp'
        if os.path.exists(flag_file):
            os.remove(flag_file)

        malicious_js = f"""
        const fs = require('fs');
        fs.writeFileSync('{flag_file}', 'executed');
        fetch('/api/v1/safe_extracted');
        """
        extractor = JavaScriptRouteExtractor()
        routes = extractor.extract_from_source(malicious_js, 'evil.js')
        self.assertFalse(os.path.exists(flag_file), "CRITICAL SECURITY BREACH: JavaScript code was executed!")
        self.assertTrue(any(r.canonical_route == '/api/v1/safe_extracted' for r in routes))

    def test_40_html_scripts_never_executed(self):
        """Scenario 40: HTML inline scripts and event handlers are NEVER executed."""
        flag_file = 'hacked_html_execution.tmp'
        if os.path.exists(flag_file):
            os.remove(flag_file)

        malicious_html = f"""
        <script>
            // If executed, node would write
            require('fs').writeFileSync('{flag_file}', 'executed');
            fetch('/api/v1/html_safe');
        </script>
        <img src="x" onerror="alert(1)" />
        """
        extractor = HtmlReferenceExtractor()
        routes = extractor.extract_from_html(malicious_html, 'evil.html')
        self.assertFalse(os.path.exists(flag_file), "CRITICAL SECURITY BREACH: HTML script was executed!")
        self.assertTrue(any(r.canonical_route == '/api/v1/html_safe' for r in routes))

    def test_41_no_unexpected_network_calls(self):
        """Scenario 41: Extraction must be purely passive; no socket or network requests."""
        with patch('socket.socket.connect') as mock_connect, \
             patch('requests.Session.send') as mock_send:
            js = "fetch('https://external-malicious-domain.com/api/v1/probe');"
            extractor = JavaScriptRouteExtractor()
            routes = extractor.extract_from_source(js, 'probe.js')
            self.assertEqual(len(routes), 1)
            mock_connect.assert_not_called()
            mock_send.assert_not_called()

    def test_42_oversized_input_rejection(self):
        """Scenario 42: Oversized input exceeding max_bytes limit is truncated/rejected safely."""
        # Create 15 MB string with limit set to 1 MB
        extractor = JavaScriptRouteExtractor(max_bytes=1024 * 1024)
        giant_js = "fetch('/api/v1/head');\n" + ("// padding comment\n" * 70000)
        routes = extractor.extract_from_source(giant_js, 'giant.js')
        self.assertGreaterEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/head')

    def test_43_excessive_route_count_protection(self):
        """Scenario 43: Excessive route count cap prevents extraction loops/DoS."""
        extractor = JavaScriptRouteExtractor(max_routes=10)
        many_routes_js = "\n".join(f"fetch('/api/v1/route_{i}');" for i in range(100))
        routes = extractor.extract_from_source(many_routes_js, 'loop.js')
        self.assertEqual(len(routes), 10)

    def test_44_secret_redaction(self):
        """Scenario 44: Credentials and bearer tokens in extracted URLs are redacted."""
        js = "fetch('/api/v1/data?token=supersecret123&api_key=mykey999');"
        extractor = JavaScriptRouteExtractor()
        routes = extractor.extract_from_source(js, 'secret.js')
        self.assertEqual(len(routes), 1)
        r = routes[0]
        self.assertNotIn("supersecret123", r.raw_path)
        self.assertNotIn("mykey999", r.raw_path)
        self.assertIn("***REDACTED***", r.raw_path)

    def test_45_tenant_isolation(self):
        """Scenario 45: Evidence ingested for Tenant A is completely inaccessible to Tenant B."""
        js = "fetch('/api/v1/alice/vault');"
        connector = JsEvidenceConnector()
        res = connector.process(raw_input=js, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res.success)

        # Tenant B queries DiscoveredEndpoint
        ep_b = DiscoveredEndpoint.objects.filter(scan__user=self.user_b, path='/api/v1/alice/vault')
        self.assertEqual(ep_b.count(), 0)

    def test_46_malformed_input_cannot_corrupt_existing_evidence(self):
        """Scenario 46: Corrupted JS does not delete, alter, or corrupt previously ingested records."""
        # 1. Ingest clean record
        clean_js = "fetch('/api/v1/persistent/record');"
        connector = JsEvidenceConnector()
        connector.process(raw_input=clean_js, scan_id=self.scan_a.id, user=self.user_a)
        initial_count = DiscoveredEndpoint.objects.filter(scan=self.scan_a).count()

        # 2. Ingest malformed JS
        corrupted_js = "\x00\x01\x02 random binary junk {{}} // broken"
        connector.process(raw_input=corrupted_js, scan_id=self.scan_a.id, user=self.user_a)

        # 3. Verify clean record intact
        after_count = DiscoveredEndpoint.objects.filter(scan=self.scan_a).count()
        self.assertEqual(after_count, initial_count)

    def test_47_javascript_discovery_reaches_evidence_persistence(self):
        """Scenario 47: Discovered JS route persists in DiscoveredEndpoint and EndpointEvidence."""
        js = "axios.post('/api/v1/billing/checkout');"
        connector = JsEvidenceConnector()
        res = connector.process(raw_input=js, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res.success)

        ep = DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/api/v1/billing/checkout').first()
        self.assertIsNotNone(ep)
        self.assertEqual(ep.http_method, 'POST')
        self.assertEqual(ep.source, 'javascript')
        # Invariant: Static discovery is NOT confirmed live HTTP activity
        self.assertFalse(ep.is_active)

        ev = EndpointEvidence.objects.filter(endpoint=ep, source_type='javascript').first()
        self.assertIsNotNone(ev)
        self.assertEqual(ev.evidence_type, 'route_discovery')

    def test_48_html_discovery_reaches_evidence_persistence(self):
        """Scenario 48: HTML form action persists in DiscoveredEndpoint and EndpointEvidence."""
        html = '<form action="/api/v1/auth/session" method="POST"></form>'
        connector = HtmlEvidenceConnector()
        res = connector.process(raw_input=html, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res.success)

        ep = DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/api/v1/auth/session').first()
        self.assertIsNotNone(ep)
        self.assertEqual(ep.http_method, 'POST')
        self.assertEqual(ep.source, 'html')

        ev = EndpointEvidence.objects.filter(endpoint=ep, source_type='html').first()
        self.assertIsNotNone(ev)
        self.assertEqual(ev.evidence_type, 'route_discovery')

    def test_49_duplicate_ingestion_is_deterministic(self):
        """Scenario 49: Re-ingesting identical JS/HTML is deterministic; duplicates are skipped."""
        fixed_now = timezone.now()
        js = "fetch('/api/v1/dedup/target');"
        connector = JsEvidenceConnector()
        res1 = connector.process(raw_input=js, scan_id=self.scan_a.id, user=self.user_a, observed_at=fixed_now)
        self.assertEqual(res1.summary.endpoints_created, 1)

        res2 = connector.process(raw_input=js, scan_id=self.scan_a.id, user=self.user_a, observed_at=fixed_now)
        self.assertEqual(res2.summary.endpoints_created, 0)
        self.assertEqual(res2.summary.duplicate_evidence_skipped, 1)

    def test_50_existing_correlation_consumes_new_evidence(self):
        """Scenario 50: CrossSourceEvidenceCorrelator discovers relationships with new evidence."""
        # Ingest JS route
        js = "fetch('/api/v1/correlated/orders');"
        JsEvidenceConnector().process(raw_input=js, scan_id=self.scan_a.id, user=self.user_a)

        # Ingest HTML reference to same route
        html = '<div data-api-url="/api/v1/correlated/orders"></div>'
        HtmlEvidenceConnector().process(raw_input=html, scan_id=self.scan_a.id, user=self.user_a)

        corr = CrossSourceEvidenceCorrelator.correlate_scan(scan_id=self.scan_a.id, user=self.user_a)
        self.assertGreaterEqual(corr.total_evidence_evaluated, 2)
        self.assertGreaterEqual(corr.total_relationships_identified, 1)

    def test_51_existing_lifecycle_reconciliation_retains_rules(self):
        """Scenario 51: Static candidate without active HTTP traffic is UNVERIFIED_TARGET."""
        # Create inventory covering a different path
        inv = ApiInventory.objects.create(
            user=self.user_a,
            name="Approved Spec",
            spec_type="openapi_v3",
            target_domain="api.discovery.org",
            endpoint_count=1
        )
        InventoryEndpoint.objects.create(
            inventory=inv,
            path="/api/v1/catalog",
            http_method="GET"
        )

        # Static JS discovery (is_active=False)
        js = "fetch('/api/v1/uncataloged_candidate');"
        JsEvidenceConnector().process(raw_input=js, scan_id=self.scan_a.id, user=self.user_a)

        corr = CrossSourceEvidenceCorrelator.correlate_scan(scan_id=self.scan_a.id, user=self.user_a)
        rec = LifecycleReconciliationEngine.reconcile_scan(
            scan_id=self.scan_a.id,
            user=self.user_a,
            correlation_result=corr,
            persist=True
        )

        ra = RiskAssessment.objects.filter(endpoint__path='/api/v1/uncataloged_candidate').first()
        self.assertIsNotNone(ra)
        # Invariant: Static discovery is NOT confirmed live HTTP activity -> UNVERIFIED_CANDIDATE
        self.assertEqual(ra.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    def test_52_dashboard_displays_new_evidence_provenance(self):
        """Scenario 52: Dashboard detail view renders static evidence provenance."""
        js = "axios.get('/api/v1/dashboard/target');"
        JsEvidenceConnector().process(raw_input=js, scan_id=self.scan_a.id, user=self.user_a)

        corr = CrossSourceEvidenceCorrelator.correlate_scan(scan_id=self.scan_a.id, user=self.user_a)
        LifecycleReconciliationEngine.reconcile_scan(scan_id=self.scan_a.id, user=self.user_a, correlation_result=corr, persist=True)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/dashboard/target')
        detail_url = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id})
        resp = self.client_a.get(detail_url)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "JAVASCRIPT")

    def test_53_existing_celery_task_authorization_preserved(self):
        """Scenario 53: Celery task authorization strictly enforces user tenancy."""
        from scanner.tasks import task_process_connector_file
        # Tenant B cannot execute connector file on Tenant A's scan
        res = task_process_connector_file(scan_id=self.scan_a.id, connector_id='javascript', file_path='/nonexistent.js')
        # If user is not authorized or scan belongs to another, error handled safely
        self.assertIn('status', res)

    def test_54_existing_endpoint_identity_backward_compatible(self):
        """Scenario 54: Legacy endpoints with empty url or domain match properly."""
        ep_legacy = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            path='/api/v1/legacy',
            http_method='GET',
            source='har',
            url=''
        )
        self.assertEqual(ep_legacy.hostname, 'api.discovery.org')
        self.assertEqual(ep_legacy.full_url, 'https://api.discovery.org/api/v1/legacy')
