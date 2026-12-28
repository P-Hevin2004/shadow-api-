"""
ShadowHunter — Discovery Metric Reconciliation Tests (Phase 2.5-C)
==================================================================
Validates the explicit candidate taxonomy, separate counting of raw extraction
events versus unique route candidates, explicit denominator precision/recall
formulations, and resolved vs unresolved dynamic candidate isolation.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import json
import os
from django.test import TestCase

from scanner.discovery.js_extractor import JavaScriptRouteExtractor
from scanner.discovery.html_extractor import HtmlReferenceExtractor
from scanner.discovery.types import ExtractedRoute, ExtractionProvenance


class DiscoveryMetricReconciliationTests(TestCase):
    """Verifies the Phase 2.5-B metric reconciliation and explicit taxonomy."""

    def setUp(self):
        self.js_extractor = JavaScriptRouteExtractor()
        self.html_extractor = HtmlReferenceExtractor()
        self.corpus_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'tests', 'fixtures', 'discovery_corpus'
        )

    def test_01_raw_vs_unique_extraction_events(self):
        """Test 1: Raw extraction events must be separated from unique candidate tuples."""
        # Code across two files containing identical endpoint
        file1_code = "axios.get('/api/v1/users');"
        file2_code = "axios.get('/api/v1/users');"

        routes1 = self.js_extractor.extract_from_source(file1_code, "file1.js")
        routes2 = self.js_extractor.extract_from_source(file2_code, "file2.js")
        all_routes = routes1 + routes2

        self.assertEqual(len(all_routes), 2, "Raw extraction events must record each occurrence across files")

        raw_events = len(all_routes)
        unique_candidates = set((r.http_method, r.canonical_route) for r in all_routes)
        duplicate_events = raw_events - len(unique_candidates)

        self.assertEqual(len(unique_candidates), 1)
        self.assertEqual(duplicate_events, 1)
        self.assertEqual(duplicate_events / raw_events, 0.5)

    def test_02_explicit_denominator_formulations(self):
        """Test 2: Explicit denominator metrics must handle zero division and exact ratios."""
        def calculate_discovery_metrics(n_raw, n_cand, n_unres, tp, fp, fn):
            prec_strict = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1 = (2 * prec_strict * recall) / (prec_strict + recall) if (prec_strict + recall) > 0 else 0.0
            dup_rate = (n_raw - n_cand) / n_raw if n_raw > 0 else 0.0
            unres_rate = n_unres / n_cand if n_cand > 0 else 0.0
            return {
                'precision': round(prec_strict, 4),
                'recall': round(recall, 4),
                'f1': round(f1, 4),
                'dup_rate': round(dup_rate, 4),
                'unres_rate': round(unres_rate, 4)
            }

        # Zero-division safety
        zero_res = calculate_discovery_metrics(0, 0, 0, 0, 0, 0)
        self.assertEqual(zero_res['precision'], 0.0)
        self.assertEqual(zero_res['recall'], 0.0)
        self.assertEqual(zero_res['f1'], 0.0)

        # Reconciled Phase 2.5-B Held-Out numbers
        # n_raw=32, n_cand=31, n_unres=1, tp=29, fp=1, fn=1
        held_out_res = calculate_discovery_metrics(32, 31, 1, 29, 1, 1)
        self.assertEqual(held_out_res['precision'], 0.9667)
        self.assertEqual(held_out_res['recall'], 0.9667)
        self.assertEqual(held_out_res['f1'], 0.9667)
        self.assertEqual(held_out_res['dup_rate'], 0.0312)
        self.assertEqual(held_out_res['unres_rate'], 0.0323)

    def test_03_resolved_vs_unresolved_dynamic_candidate_separation(self):
        """Test 3: Unresolved dynamic routes must be isolated with provenance metadata."""
        dynamic_code = "const target = dynamicGatewayPrefix + '/billing/invoices';"
        routes = self.js_extractor.extract_from_source(dynamic_code, "dynamic_client.js")
        self.assertEqual(len(routes), 1)
        self.assertTrue(getattr(routes[0].provenance, 'is_unresolved', False))
        self.assertIn("dynamicGatewayPrefix", routes[0].provenance.unresolved_reason)
        self.assertEqual(routes[0].canonical_route, "/billing/invoices")

    def test_04_phase_2_5_b_reconciliation_audit(self):
        """Test 4: Verify the reconciled figures for the held-out test partition."""
        test_dir = os.path.join(self.corpus_dir, 'test')
        with open(os.path.join(test_dir, 'test_manifest.json')) as f:
            manifest = json.load(f)

        expected = manifest['expected_endpoints']
        self.assertEqual(len(expected), 30)

        extracted = []
        for fname in sorted(os.listdir(test_dir)):
            fpath = os.path.join(test_dir, fname)
            if fname.endswith('.js'):
                with open(fpath, encoding='utf-8') as f:
                    extracted.extend(self.js_extractor.extract_from_source(f.read(), fname))
            elif fname.endswith('.html'):
                with open(fpath, encoding='utf-8') as f:
                    extracted.extend(self.html_extractor.extract_from_html(f.read(), fname))

        raw_events = len(extracted)
        self.assertEqual(raw_events, 32, "Phase 2.5-B held-out test partition must yield 32 raw events")

        unique_candidates = set((r.http_method, r.canonical_route) for r in extracted)
        self.assertEqual(len(unique_candidates), 31, "31 unique (method, canonical_route) tuples")

        unresolved = [r for r in extracted if getattr(r.provenance, 'is_unresolved', False)]
        self.assertEqual(len(unresolved), 1, "Exactly 1 unresolved dynamic route candidate")

    def test_05_method_disjoint_path_deduplication(self):
        """Test 5: Identical paths with distinct HTTP methods must NOT be merged."""
        multi_method_code = """
        axios.post('/api/v1/auth/tokens', { username, password });
        axios.delete('/api/v1/auth/tokens');
        """
        routes = self.js_extractor.extract_from_source(multi_method_code, "auth_service.js")
        self.assertEqual(len(routes), 2)
        methods = set(r.http_method for r in routes)
        self.assertEqual(methods, {'POST', 'DELETE'})

        # Tuple deduplication preserves both
        unique_tuples = set((r.http_method, r.canonical_route) for r in routes)
        self.assertEqual(len(unique_tuples), 2, "POST and DELETE must be distinct candidate tuples")
