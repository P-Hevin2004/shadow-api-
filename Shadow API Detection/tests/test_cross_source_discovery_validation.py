"""
ShadowHunter — Cross-Source Discovery & Inventory Validation Tests (Phase 2.5-B)
================================================================================
Validates relationship classification between static JavaScript/HTML discoveries
and dynamic HAR, PCAP, and OpenAPI inventory specifications.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import json
from django.test import TestCase
from django.contrib.auth.models import User
from django.utils import timezone

from scanner.models import ScanTarget, DiscoveredEndpoint, EndpointEvidence, ApiInventory, InventoryEndpoint, RiskAssessment
from scanner.connectors.js_connector import JsEvidenceConnector
from scanner.connectors.html_connector import HtmlEvidenceConnector
from scanner.discovery.inventory_enhancer import InventoryDiscoveryComparator
from scanner.discovery.types import ExtractedRoute, ExtractionProvenance
from scanner.correlation import CrossSourceEvidenceCorrelator
from scanner.reconciliation import LifecycleReconciliationEngine, LifecycleCategory


class CrossSourceDiscoveryValidationTests(TestCase):
    """
    Validates cross-source relationship classification and lifecycle boundary preservation.
    """

    def setUp(self):
        self.user = User.objects.create_user(username='tester_b', password='password123')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain="gateway.enterprise.org",
            status="completed"
        )

        # Create approved OpenAPI inventory
        self.inventory = ApiInventory.objects.create(
            user=self.user,
            name="Core Platform Spec v1",
            spec_type="openapi_v3",
            target_domain="gateway.enterprise.org",
            endpoint_count=2
        )
        self.inv_ep1 = InventoryEndpoint.objects.create(
            inventory=self.inventory,
            path="/api/v1/auth/login",
            http_method="POST"
        )
        self.inv_ep2 = InventoryEndpoint.objects.create(
            inventory=self.inventory,
            path="/api/v1/users/{userId}",
            http_method="GET"
        )

    def test_27_static_reference_only_relationship(self):
        """Route found in JS/HTML but absent from inventory and network traffic is STATIC_REFERENCE_ONLY."""
        route = ExtractedRoute(
            raw_path="/api/v1/internal/admin/stats",
            canonical_route="/api/v1/internal/admin/stats",
            http_method="GET",
            hostname="gateway.enterprise.org",
            is_absolute_url=False,
            is_websocket=False,
            api_version="v1",
            provenance=ExtractionProvenance(source_type="javascript", source_identifier="admin.js")
        )
        comparator = InventoryDiscoveryComparator([self.inventory])
        meta = comparator.compare_route(route, target_domain="gateway.enterprise.org")

        self.assertEqual(meta.match_status, 'UNMATCHED_CANDIDATE')
        self.assertIsNone(meta.matched_spec_path)
        self.assertIsNone(meta.matched_method)

    def test_28_inventory_documented_endpoint_exact_match(self):
        """Route in JS/HTML matching OpenAPI inventory path and method is EXACT_MATCH."""
        route = ExtractedRoute(
            raw_path="/api/v1/auth/login",
            canonical_route="/api/v1/auth/login",
            http_method="POST",
            hostname="gateway.enterprise.org",
            is_absolute_url=False,
            is_websocket=False,
            api_version="v1",
            provenance=ExtractionProvenance(source_type="html", source_identifier="login.html")
        )
        comparator = InventoryDiscoveryComparator([self.inventory])
        meta = comparator.compare_route(route, target_domain="gateway.enterprise.org")

        self.assertEqual(meta.match_status, 'EXACT_MATCH')
        self.assertEqual(meta.inventory_id, self.inventory.id)

    def test_29_conflicting_method_relationship(self):
        """Route in JS/HTML matching inventory path with unlisted HTTP method is METHOD_MISMATCH."""
        route = ExtractedRoute(
            raw_path="/api/v1/auth/login",
            canonical_route="/api/v1/auth/login",
            http_method="DELETE",  # Spec only lists POST
            hostname="gateway.enterprise.org",
            is_absolute_url=False,
            is_websocket=False,
            api_version="v1",
            provenance=ExtractionProvenance(source_type="javascript", source_identifier="auth.js")
        )
        comparator = InventoryDiscoveryComparator([self.inventory])
        meta = comparator.compare_route(route, target_domain="gateway.enterprise.org")

        self.assertEqual(meta.match_status, 'METHOD_MISMATCH')
        self.assertEqual(meta.inventory_id, self.inventory.id)

    def test_30_host_mismatch_relationship(self):
        """Route in JS/HTML targeting out-of-scope domain is HOST_MISMATCH."""
        route = ExtractedRoute(
            raw_path="/api/v1/external/data",
            canonical_route="/api/v1/external/data",
            http_method="GET",
            hostname="unrelated-external-host.com",
            is_absolute_url=True,
            is_websocket=False,
            api_version="v1",
            provenance=ExtractionProvenance(source_type="javascript", source_identifier="ext.js")
        )
        comparator = InventoryDiscoveryComparator([self.inventory])
        meta = comparator.compare_route(route, target_domain="gateway.enterprise.org")

        self.assertEqual(meta.match_status, 'HOST_MISMATCH')

    def test_31_static_discovery_never_inferred_as_active_traffic(self):
        """Invariant: Ingesting static JS candidate sets is_active=False and evaluates to UNVERIFIED_CANDIDATE."""
        js = "fetch('/api/v1/unobserved/candidate');"
        connector = JsEvidenceConnector()
        res = connector.process(raw_input=js, scan_id=self.scan.id, user=self.user)
        self.assertTrue(res.success)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan, path='/api/v1/unobserved/candidate')
        self.assertFalse(ep.is_active, "Static discovery must NEVER set is_active=True")

        corr = CrossSourceEvidenceCorrelator.correlate_scan(scan_id=self.scan.id, user=self.user)
        rec = LifecycleReconciliationEngine.reconcile_scan(
            scan_id=self.scan.id,
            user=self.user,
            correlation_result=corr,
            persist=True
        )

        ra = RiskAssessment.objects.filter(endpoint=ep).first()
        self.assertIsNotNone(ra)
        self.assertEqual(ra.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    def test_32_duplicate_observations_do_not_inflate_confidence(self):
        """Idempotent ingestion does not duplicate EndpointEvidence or alter fusion inputs."""
        fixed_time = timezone.now()
        js = "fetch('/api/v1/idempotent/test');"
        connector = JsEvidenceConnector()

        res1 = connector.process(raw_input=js, scan_id=self.scan.id, user=self.user, observed_at=fixed_time)
        self.assertEqual(res1.summary.evidence_records_created, 1)

        res2 = connector.process(raw_input=js, scan_id=self.scan.id, user=self.user, observed_at=fixed_time)
        self.assertEqual(res2.summary.evidence_records_created, 0)
        self.assertEqual(res2.summary.duplicate_evidence_skipped, 1)

        ev_count = EndpointEvidence.objects.filter(endpoint__path='/api/v1/idempotent/test').count()
        self.assertEqual(ev_count, 1)
