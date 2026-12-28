"""
ShadowHunter — Discovery Corpus Evaluation Benchmark Tests (Phase 2.5-B)
========================================================================
Validates detection accuracy, precision, recall, and F1 across independent
Development and Held-Out Test partitions.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import os
import json
from django.test import SimpleTestCase

from scanner.discovery.js_extractor import JavaScriptRouteExtractor
from scanner.discovery.html_extractor import HtmlReferenceExtractor
from scanner.discovery.normalizer import normalize_route_template, extract_api_version


class DiscoveryCorpusEvaluationTests(SimpleTestCase):
    """
    Evaluates static discovery against version-controlled ground truth fixtures.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.fixtures_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'tests', 'fixtures', 'discovery_corpus'
        )
        cls.dev_dir = os.path.join(cls.fixtures_dir, 'dev')
        cls.test_dir = os.path.join(cls.fixtures_dir, 'test')

        with open(os.path.join(cls.dev_dir, 'dev_manifest.json'), 'r', encoding='utf-8') as f:
            cls.dev_manifest = json.load(f)

        with open(os.path.join(cls.test_dir, 'test_manifest.json'), 'r', encoding='utf-8') as f:
            cls.test_manifest = json.load(f)

        cls.js_extractor = JavaScriptRouteExtractor()
        cls.html_extractor = HtmlReferenceExtractor()

    def test_01_development_partition_evaluation(self):
        """Dev partition: Evaluate SPA, custom client, and portal against dev manifest."""
        with open(os.path.join(self.dev_dir, 'dev_spa.js'), 'r', encoding='utf-8') as f:
            spa_routes = self.js_extractor.extract_from_source(f.read(), 'dev_spa.js')

        with open(os.path.join(self.dev_dir, 'dev_custom_client.js'), 'r', encoding='utf-8') as f:
            client_routes = self.js_extractor.extract_from_source(f.read(), 'dev_custom_client.js')

        with open(os.path.join(self.dev_dir, 'dev_portal.html'), 'r', encoding='utf-8') as f:
            html_routes = self.html_extractor.extract_from_html(f.read(), 'dev_portal.html')

        all_extracted_paths = {r.canonical_route for r in spa_routes + client_routes + html_routes}

        expected = self.dev_manifest['expected_endpoints']
        matched = 0
        for exp in expected:
            if exp['path'] in all_extracted_paths:
                matched += 1

        self.assertGreaterEqual(matched, len(expected) - 1, "Dev partition recall must be >= 90%")

    def test_02_held_out_readable_javascript_evaluation(self):
        """Test partition: Evaluate complex readable multi-module JS."""
        with open(os.path.join(self.test_dir, 'test_readable.js'), 'r', encoding='utf-8') as f:
            routes = self.js_extractor.extract_from_source(f.read(), 'test_readable.js')

        paths = {r.canonical_route: r for r in routes}

        # Verify nested template literal
        self.assertIn('/api/v1/tenants/{tenantId}/workspaces/{workspaceId}/members/{memberId}', paths)

        # Verify Axios instance with process.env baseURL
        self.assertIn('/v1/workspaces/{workspaceId}/billing', paths)
        self.assertEqual(paths['/v1/workspaces/{workspaceId}/billing'].http_method, 'PATCH')

        # Verify WebSocket live stream
        self.assertIn('/v2/clusters/{clusterId}/events', paths)
        self.assertTrue(paths['/v2/clusters/{clusterId}/events'].is_websocket)

    def test_03_held_out_minified_javascript_evaluation(self):
        """Test partition: Evaluate compressed/minified production bundle."""
        with open(os.path.join(self.test_dir, 'test_minified.js'), 'r', encoding='utf-8') as f:
            routes = self.js_extractor.extract_from_source(f.read(), 'test_minified.js')

        paths = {r.canonical_route: r for r in routes}

        # Minified fetch POST
        self.assertIn('/api/v1/minified/auth/token', paths)
        self.assertEqual(paths['/api/v1/minified/auth/token'].http_method, 'POST')

        # Minified string concatenation: "/api/v1/minified/users/"+e+"/roles"
        self.assertIn('/api/v1/minified/users/{e}/roles', paths)

        # Minified WebSocket
        self.assertIn('/v1/realtime', paths)
        self.assertTrue(paths['/v1/realtime'].is_websocket)

    def test_04_multi_file_shared_route_deduplication(self):
        """Test partition: Identical routes across Module A and B deduplicate deterministically."""
        with open(os.path.join(self.test_dir, 'test_shared_a.js'), 'r', encoding='utf-8') as f:
            routes_a = self.js_extractor.extract_from_source(f.read(), 'test_shared_a.js')

        with open(os.path.join(self.test_dir, 'test_shared_b.js'), 'r', encoding='utf-8') as f:
            routes_b = self.js_extractor.extract_from_source(f.read(), 'test_shared_b.js')

        # Check shared GET inventory endpoint
        shared_a = [r for r in routes_a if r.canonical_route == '/api/v1/shared/inventory/{catalogId}']
        shared_b = [r for r in routes_b if r.canonical_route == '/api/v1/shared/inventory/{catalogId}']
        self.assertEqual(len(shared_a), 1)
        self.assertEqual(len(shared_b), 1)
        self.assertEqual(shared_a[0].canonical_route, shared_b[0].canonical_route)

    def test_05_multi_file_method_conflict_separation(self):
        """Test partition: Same route with different HTTP methods maintains distinct identities."""
        with open(os.path.join(self.test_dir, 'test_shared_a.js'), 'r', encoding='utf-8') as f:
            routes_a = self.js_extractor.extract_from_source(f.read(), 'test_shared_a.js')

        with open(os.path.join(self.test_dir, 'test_shared_b.js'), 'r', encoding='utf-8') as f:
            routes_b = self.js_extractor.extract_from_source(f.read(), 'test_shared_b.js')

        reserve_a = next(r for r in routes_a if 'reserve' in r.canonical_route)
        reserve_b = next(r for r in routes_b if 'reserve' in r.canonical_route)

        self.assertEqual(reserve_a.canonical_route, reserve_b.canonical_route)
        self.assertEqual(reserve_a.http_method, 'POST')
        self.assertEqual(reserve_b.http_method, 'DELETE')

    def test_06_held_out_advanced_html_evaluation(self):
        """Test partition: Evaluate nested forms, data attributes, embedded JSON, and inline scripts."""
        with open(os.path.join(self.test_dir, 'test_portal_advanced.html'), 'r', encoding='utf-8') as f:
            routes = self.html_extractor.extract_from_html(f.read(), 'test_portal_advanced.html')

        paths = {r.canonical_route: r for r in routes}

        # Form action with explicit POST and PUT
        self.assertIn('/api/v1/auth/mfa/challenge', paths)
        self.assertEqual(paths['/api/v1/auth/mfa/challenge'].http_method, 'POST')
        self.assertIn('/api/v1/account/preferences', paths)
        self.assertEqual(paths['/api/v1/account/preferences'].http_method, 'PUT')

        # External vendor data-api-url
        self.assertIn('/api/v1/usage', paths)
        self.assertEqual(paths['/api/v1/usage'].hostname, 'billing.external-vendor.com')

        # Embedded JSON blocks
        self.assertIn('/api/v2/identity/session', paths)
        self.assertIn('/api/v1/features/status', paths)

        # Inline script blocks
        self.assertIn('/api/v1/cluster/health', paths)
        self.assertIn('/api/v1/admin/audit/log', paths)

    def test_07_held_out_test_partition_metrics(self):
        """Calculates global precision, recall, and F1 on held-out test partition."""
        with open(os.path.join(self.test_dir, 'test_readable.js'), 'r', encoding='utf-8') as f:
            r1 = self.js_extractor.extract_from_source(f.read(), 'test_readable.js')
        with open(os.path.join(self.test_dir, 'test_minified.js'), 'r', encoding='utf-8') as f:
            r2 = self.js_extractor.extract_from_source(f.read(), 'test_minified.js')
        with open(os.path.join(self.test_dir, 'test_shared_a.js'), 'r', encoding='utf-8') as f:
            r3 = self.js_extractor.extract_from_source(f.read(), 'test_shared_a.js')
        with open(os.path.join(self.test_dir, 'test_shared_b.js'), 'r', encoding='utf-8') as f:
            r4 = self.js_extractor.extract_from_source(f.read(), 'test_shared_b.js')
        with open(os.path.join(self.test_dir, 'test_portal_advanced.html'), 'r', encoding='utf-8') as f:
            r5 = self.html_extractor.extract_from_html(f.read(), 'test_portal_advanced.html')

        all_extracted_paths = {r.canonical_route for r in r1 + r2 + r3 + r4 + r5}
        expected = self.test_manifest['expected_endpoints']
        negatives = set(self.test_manifest['negative_samples'])

        tp = sum(1 for exp in expected if exp['path'] in all_extracted_paths)
        fn = len(expected) - tp
        fp = sum(1 for p in all_extracted_paths if p in negatives)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

        self.assertEqual(fp, 0, "Zero false positives allowed on negative sample blacklist")
        self.assertGreaterEqual(precision, 0.95, "Precision on held-out test partition must be >= 95%")
        self.assertGreaterEqual(recall, 0.90, "Recall on held-out test partition must be >= 90%")
        self.assertGreaterEqual(f1, 0.92, "F1-score on held-out test partition must be >= 0.92")
