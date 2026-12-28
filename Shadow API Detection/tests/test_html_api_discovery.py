"""
ShadowHunter — Static HTML API Reference Discovery Tests (Phase 2.5-A)
======================================================================
Validates Scenarios 16-25:
16. Form action extraction.
17. Form method preservation.
18. Script source extraction.
19. Inline JavaScript route extraction.
20. Data API attributes.
21. Embedded JSON configuration.
22. API-related meta tags.
23. Ordinary navigation link exclusion.
24. Static asset exclusion.
25. Malformed HTML handling.
"""

from django.test import SimpleTestCase
from scanner.discovery.html_extractor import HtmlReferenceExtractor


class HtmlApiDiscoveryTests(SimpleTestCase):
    """Unit tests validating static extraction of API references from HTML documents."""

    def setUp(self):
        self.extractor = HtmlReferenceExtractor(default_hostname='api.example.com')

    def test_16_form_action_extraction(self):
        """Scenario 16: HTML form action endpoint extraction."""
        html = '<form action="/api/v1/auth/login" method="POST"><input name="user"/></form>'
        routes = self.extractor.extract_from_html(html, 'login.html')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/auth/login')
        self.assertEqual(routes[0].http_method, 'POST')

    def test_17_form_method_preservation(self):
        """Scenario 17: Explicit form method preserved; omitted method defaults to GET."""
        html = """
        <form action="/api/v1/search"></form>
        <form action="/api/v1/users" method="delete"></form>
        """
        routes = self.extractor.extract_from_html(html, 'forms.html')
        paths = {r.canonical_route: r.http_method for r in routes}
        self.assertEqual(paths.get('/api/v1/search'), 'GET')
        self.assertEqual(paths.get('/api/v1/users'), 'DELETE')

    def test_18_script_source_extraction(self):
        """Scenario 18: Script source attribute extraction."""
        html = '<script src="/assets/bundles/api-client.js"></script>'
        routes = self.extractor.extract_from_html(html, 'index.html')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/assets/bundles/api-client.js')
        self.assertTrue(routes[0].raw_metadata.get('is_script_asset'))

    def test_19_inline_javascript_route_extraction(self):
        """Scenario 19: Inline JavaScript block routes extracted with line numbers."""
        html = """
        <html>
        <head>
            <script>
                fetch('/api/v1/telemetry/heartbeat');
                axios.post('/api/v1/telemetry/metrics');
            </script>
        </head>
        </html>
        """
        routes = self.extractor.extract_from_html(html, 'telemetry.html')
        paths = {r.canonical_route: r.http_method for r in routes}
        self.assertIn('/api/v1/telemetry/heartbeat', paths)
        self.assertEqual(paths['/api/v1/telemetry/heartbeat'], 'GET')
        self.assertIn('/api/v1/telemetry/metrics', paths)
        self.assertEqual(paths['/api/v1/telemetry/metrics'], 'POST')

    def test_20_data_api_attributes(self):
        """Scenario 20: HTML5 data-* API attributes extraction."""
        html = """
        <div data-api-url="/api/v1/profile" data-method="GET"></div>
        <button data-endpoint="/api/v1/orders/cancel" data-method="POST"></button>
        """
        routes = self.extractor.extract_from_html(html, 'view.html')
        paths = {r.canonical_route: r.http_method for r in routes}
        self.assertIn('/api/v1/profile', paths)
        self.assertEqual(paths['/api/v1/profile'], 'GET')
        self.assertIn('/api/v1/orders/cancel', paths)
        self.assertEqual(paths['/api/v1/orders/cancel'], 'POST')

    def test_21_embedded_json_configuration(self):
        """Scenario 21: Embedded JSON configuration objects in <script type='application/json'>."""
        html = """
        <script type="application/json" id="app-config">
        {
            "apiUrl": "/api/v2/gateway",
            "authEndpoint": "/api/v2/oauth/token",
            "debug": false
        }
        </script>
        """
        routes = self.extractor.extract_from_html(html, 'spa.html')
        paths = [r.canonical_route for r in routes]
        self.assertIn('/api/v2/gateway', paths)
        self.assertIn('/api/v2/oauth/token', paths)

    def test_22_api_related_meta_tags(self):
        """Scenario 22: API-related <meta> tags."""
        html = """
        <meta name="api-base-url" content="/api/v1">
        <meta name="csrf-token-url" content="/api/v1/csrf-token">
        """
        routes = self.extractor.extract_from_html(html, 'meta.html')
        paths = [r.canonical_route for r in routes]
        self.assertIn('/api/v1', paths)
        self.assertIn('/api/v1/csrf-token', paths)

    def test_23_ordinary_navigation_link_exclusion(self):
        """Scenario 23: Ordinary navigation anchors must NOT be misclassified as API endpoints."""
        html = """
        <a href="/about-us">About Us</a>
        <a href="/contact">Contact</a>
        <a href="/terms-of-service">Terms</a>
        <a href="/pricing">Pricing</a>
        """
        routes = self.extractor.extract_from_html(html, 'nav.html')
        self.assertEqual(len(routes), 0)

    def test_24_static_asset_exclusion(self):
        """Scenario 24: Images, stylesheets, and fonts must be strictly excluded."""
        html = """
        <img src="/images/logo.png" />
        <link rel="stylesheet" href="/styles/main.css" />
        <link rel="icon" href="/favicon.ico" />
        <source src="/media/video.mp4" type="video/mp4" />
        """
        routes = self.extractor.extract_from_html(html, 'assets.html')
        self.assertEqual(len(routes), 0)

    def test_25_malformed_html_handling(self):
        """Scenario 25: Unclosed tags, mismatched elements, or broken HTML handles gracefully."""
        bad_html = """
        <form action="/api/v1/recovery" method="POST"
        <div data-api-url="/api/v1/nested"
        <p>Unclosed paragraph
        <script>fetch('/api/v1/inline-recovery');
        """
        routes = self.extractor.extract_from_html(bad_html, 'broken.html')
        paths = [r.canonical_route for r in routes]
        self.assertTrue(any('/api/v1' in p for p in paths))
