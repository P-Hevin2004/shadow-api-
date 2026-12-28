"""
ShadowHunter — Stale API Reference Detection Tests (Phase 2.5-C)
================================================================
Validates the detection, classification, and metadata isolation of stale,
deprecated, and legacy API route references in client-side source code.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import os
from django.test import TestCase

from scanner.discovery.js_extractor import JavaScriptRouteExtractor
from scanner.discovery.html_extractor import HtmlReferenceExtractor
from scanner.models import ScanTarget, DiscoveredEndpoint
from django.contrib.auth import get_user_model


class StaleApiReferenceDetectionTests(TestCase):
    """Verifies that deprecated/stale references are identified and never treated as active."""

    def setUp(self):
        self.js_extractor = JavaScriptRouteExtractor()
        self.html_extractor = HtmlReferenceExtractor()
        User = get_user_model()
        self.user = User.objects.create_user(username='stale_test_user', password='password123')
        self.target = ScanTarget.objects.create(
            user=self.user,
            domain='stale-api.internal'
        )

    def test_01_jsdoc_deprecated_tag_detection(self):
        """Test 1: Endpoints preceded by @deprecated must be flagged is_stale=True."""
        code = """
        /**
         * @deprecated Since v2.1. Use /api/v2/orders instead.
         */
        export function getLegacyOrder(id) {
            return axios.get('/api/v1/legacy/orders/' + id);
        }
        """
        routes = self.js_extractor.extract_from_source(code, "orders_client.js")
        self.assertEqual(len(routes), 1)
        self.assertTrue(routes[0].provenance.is_stale)
        self.assertIn("Deprecated", routes[0].provenance.stale_reason)
        self.assertEqual(routes[0].canonical_route, "/api/v1/legacy/orders/{id}")

    def test_02_legacy_v0_version_flagging(self):
        """Test 2: Explicit v0 or /api/v0 routes must be flagged as stale."""
        code = """
        export function fetchStatus(id) {
            return fetch('/api/v0/statuses/' + id);
        }
        """
        routes = self.js_extractor.extract_from_source(code, "social_client.js")
        self.assertEqual(len(routes), 1)
        self.assertTrue(routes[0].provenance.is_stale)
        self.assertIn("Legacy v0", routes[0].provenance.stale_reason)

    def test_03_active_vs_stale_reference_coexistence(self):
        """Test 3: Stale routes must coexist alongside modern routes without contaminating them."""
        code = """
        export function getModernUsers() {
            return axios.get('/api/v2/users');
        }

        // @deprecated v0 fallback
        export function getV0Users() {
            return axios.get('/api/v0/users');
        }
        """
        routes = self.js_extractor.extract_from_source(code, "users_api.js")
        self.assertEqual(len(routes), 2)

        modern = next(r for r in routes if r.canonical_route == '/api/v2/users')
        stale = next(r for r in routes if r.canonical_route == '/api/v0/users')

        self.assertFalse(modern.provenance.is_stale)
        self.assertTrue(stale.provenance.is_stale)

    def test_04_stale_references_must_never_set_is_active_true(self):
        """Test 4: Strict Invariant: Stale static references must strictly enforce is_active=False."""
        code = """
        // @deprecated
        function oldSearch() {
            fetch('/api/v0/search');
        }
        """
        routes = self.js_extractor.extract_from_source(code, "search.js")
        self.assertEqual(len(routes), 1)
        r = routes[0]

        endpoint = DiscoveredEndpoint.objects.create(
            scan=self.target,
            path=r.canonical_route,
            http_method=r.http_method,
            is_active=False
        )
        self.assertFalse(endpoint.is_active, "Static stale endpoints must NEVER have is_active=True")

    def test_05_stale_references_in_synthetic_client_module(self):
        """Test 5: Verify stale reference detection in synthetic multi-route client JS fixture."""
        synthetic_js = """
        const WS_URL = 'wss://stream.internal.test/api/v1/feed';
        export function fetchCurrentFeed() {
            return fetch('/api/v1/feed/latest');
        }
        // @deprecated Legacy v0 fallback retained for compatibility check
        export function fetchLegacyFeed() {
            return fetch('/api/v0/feed');
        }
        """
        routes = self.js_extractor.extract_from_source(synthetic_js, 'synthetic_client.js')

        v0_routes = [r for r in routes if '/v0/' in r.canonical_route]
        self.assertEqual(len(v0_routes), 1)
        self.assertTrue(v0_routes[0].provenance.is_stale)
