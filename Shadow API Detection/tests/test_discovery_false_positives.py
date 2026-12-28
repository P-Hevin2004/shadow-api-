"""
ShadowHunter — Discovery False Positive & Noise Exclusion Tests (Phase 2.5-B)
=============================================================================
Validates that dead code, comments, documentation strings, ordinary navigation,
static resources, and non-API patterns are strictly rejected.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import os
import json
from django.test import SimpleTestCase

from scanner.discovery.js_extractor import JavaScriptRouteExtractor
from scanner.discovery.html_extractor import HtmlReferenceExtractor


class DiscoveryFalsePositivesTests(SimpleTestCase):
    """
    Evaluates immunity against false positive detections from common web code patterns.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.fixtures_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'tests', 'fixtures', 'discovery_corpus', 'test'
        )
        cls.js_extractor = JavaScriptRouteExtractor()
        cls.html_extractor = HtmlReferenceExtractor()

    def test_08_single_line_comment_dead_code_rejection(self):
        """Single-line // comments containing fetch or axios must NOT be extracted."""
        code = """
        // fetch('/api/v1/commented/dead/route', { method: 'POST' });
        // const old = axios.get('/api/v1/dead/axios');
        """
        routes = self.js_extractor.extract_from_source(code, 'comments.js')
        self.assertEqual(len(routes), 0, "Commented-out single-line routes must not be extracted")

    def test_09_multi_line_comment_dead_code_rejection(self):
        """Multi-line /* ... */ comments containing routes must NOT be extracted."""
        code = """
        /*
        function obsolete() {
            return fetch('/api/v1/obsolete/feature');
        }
        */
        const x = 42;
        """
        routes = self.js_extractor.extract_from_source(code, 'block_comments.js')
        self.assertEqual(len(routes), 0, "Commented-out block routes must not be extracted")

    def test_10_documentation_string_exclusion(self):
        """Documentation and instructional string literals must NOT be extracted."""
        code = """
        const helpText = "To query the catalog, call: GET /api/v1/docs/example/search";
        const errorMsg = "Migration needed from /api/v0/obsolete to /api/v1/v2";
        """
        routes = self.js_extractor.extract_from_source(code, 'docs.js')
        self.assertEqual(len(routes), 0, "Doc strings without invocation wrappers must not be extracted")

    def test_11_ordinary_navigation_link_exclusion(self):
        """HTML standard navigation anchors (<a>) must NOT be extracted as APIs."""
        html = """
        <nav>
            <a href="/index.html">Home</a>
            <a href="/about-us">About Us</a>
            <a href="/solutions/enterprise">Enterprise</a>
            <a href="/contact">Contact</a>
            <a href="https://example.com/terms">Terms</a>
        </nav>
        """
        routes = self.html_extractor.extract_from_html(html, 'nav.html')
        self.assertEqual(len(routes), 0, "Ordinary anchor navigation must be excluded")

    def test_12_static_resource_exclusion(self):
        """Stylesheets, images, tracking pixels, and SVG icons must NOT be extracted."""
        html = """
        <link rel="stylesheet" href="/static/css/reset.css">
        <link rel="icon" href="/favicon.ico">
        <img src="/assets/images/banner.jpg" alt="Banner">
        <img src="/static/img/pixel.gif" width="1" height="1">
        <svg><use href="/assets/icons/sprite.svg#shield"></use></svg>
        """
        routes = self.html_extractor.extract_from_html(html, 'assets.html')
        self.assertEqual(len(routes), 0, "Static web assets must be excluded")

    def test_13_websocket_protocol_separation(self):
        """WebSockets must be isolated with is_websocket=True and websocket_ref technique."""
        code = """
        const ws = new WebSocket('wss://stream.example.com/v1/events');
        """
        routes = self.js_extractor.extract_from_source(code, 'ws.js')
        self.assertEqual(len(routes), 1)
        self.assertTrue(routes[0].is_websocket)
        self.assertEqual(routes[0].http_method, 'WEBSOCKET')
        self.assertEqual(routes[0].provenance.extraction_technique, 'websocket_ref')

    def test_14_adversarial_pure_noise_js_file(self):
        """Adversarial JS file with dead code and local paths yields zero false positives."""
        with open(os.path.join(self.fixtures_dir, 'test_adversarial_noise.js'), 'r', encoding='utf-8') as f:
            routes = self.js_extractor.extract_from_source(f.read(), 'test_adversarial_noise.js')
        self.assertEqual(len(routes), 0, "Adversarial noise JS must produce 0 false positives")

    def test_15_adversarial_pure_noise_html_file(self):
        """Adversarial HTML file with anchors and tracking pixels yields zero false positives."""
        with open(os.path.join(self.fixtures_dir, 'test_adversarial_noise.html'), 'r', encoding='utf-8') as f:
            routes = self.html_extractor.extract_from_html(f.read(), 'test_adversarial_noise.html')
        self.assertEqual(len(routes), 0, "Adversarial noise HTML must produce 0 false positives")
