"""
ShadowHunter — Static JavaScript API Route Discovery Tests (Phase 2.5-A)
========================================================================
Validates Scenarios 1-15:
1. Fetch API route extraction.
2. Fetch template literal extraction.
3. Axios GET.
4. Axios POST.
5. Axios DELETE.
6. Axios instance baseURL.
7. XMLHttpRequest route extraction.
8. Static API base URL constants.
9. Route arrays.
10. Dynamic parameter extraction.
11. Unresolved expression handling.
12. WebSocket separation.
13. Absolute URL extraction.
14. Duplicate references in one file.
15. Malformed JavaScript handling.
"""

from django.test import SimpleTestCase
from scanner.discovery.js_extractor import JavaScriptRouteExtractor


class JavaScriptApiDiscoveryTests(SimpleTestCase):
    """Unit tests validating static extraction of API routes from JavaScript code."""

    def setUp(self):
        self.extractor = JavaScriptRouteExtractor(default_hostname='api.example.com')

    def test_01_fetch_api_route_extraction(self):
        """Scenario 1: Fetch API standard route extraction with default and explicit method."""
        code = """
        function loadUsers() {
            fetch('/api/v1/users')
                .then(r => r.json());
            fetch('/api/v1/orders', { method: 'POST', body: JSON.stringify({ item: 1 }) });
        }
        """
        routes = self.extractor.extract_from_source(code, 'app.js')
        paths = {r.canonical_route: r.http_method for r in routes}
        self.assertIn('/api/v1/users', paths)
        self.assertEqual(paths['/api/v1/users'], 'GET')
        self.assertIn('/api/v1/orders', paths)
        self.assertEqual(paths['/api/v1/orders'], 'POST')

    def test_02_fetch_template_literal_extraction(self):
        """Scenario 2: Fetch template literal extraction normalized to route template."""
        code = "fetch(`/api/v2/orders/${orderId}`);"
        routes = self.extractor.extract_from_source(code, 'orders.js')
        self.assertEqual(len(routes), 1)
        r = routes[0]
        self.assertEqual(r.canonical_route, '/api/v2/orders/{orderId}')
        self.assertEqual(r.http_method, 'GET')
        self.assertTrue(r.provenance.is_dynamic)

    def test_03_axios_get(self):
        """Scenario 3: Axios GET method extraction."""
        code = "axios.get('/api/v1/profile');"
        routes = self.extractor.extract_from_source(code, 'profile.js')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/profile')
        self.assertEqual(routes[0].http_method, 'GET')

    def test_04_axios_post(self):
        """Scenario 4: Axios POST method extraction."""
        code = "axios.post('/api/v1/orders', { qty: 2 });"
        routes = self.extractor.extract_from_source(code, 'orders.js')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/orders')
        self.assertEqual(routes[0].http_method, 'POST')

    def test_05_axios_delete(self):
        """Scenario 5: Axios DELETE method with dynamic template parameter."""
        code = "axios.delete(`/api/v1/orders/${id}`);"
        routes = self.extractor.extract_from_source(code, 'orders.js')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/orders/{id}')
        self.assertEqual(routes[0].http_method, 'DELETE')

    def test_06_axios_instance_base_url(self):
        """Scenario 6: Axios instance with configured baseURL and subsequent relative calls."""
        code = """
        const apiClient = axios.create({ baseURL: '/internal/v1' });
        apiClient.get('/accounts');
        apiClient.post('/transfer');
        """
        routes = self.extractor.extract_from_source(code, 'client.js')
        paths = {r.canonical_route: r.http_method for r in routes}
        self.assertIn('/internal/v1/accounts', paths)
        self.assertEqual(paths['internal/v1/accounts' if not paths.get('/internal/v1/accounts') else '/internal/v1/accounts'], 'GET')
        self.assertIn('/internal/v1/transfer', paths)
        self.assertEqual(paths['/internal/v1/transfer'], 'POST')

    def test_07_xmlhttprequest_route_extraction(self):
        """Scenario 7: XMLHttpRequest route and HTTP verb extraction."""
        code = """
        var xhr = new XMLHttpRequest();
        xhr.open('GET', '/api/v1/status', true);
        xhr.send();
        """
        routes = self.extractor.extract_from_source(code, 'status.js')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/status')
        self.assertEqual(routes[0].http_method, 'GET')

    def test_08_static_api_base_url_constants(self):
        """Scenario 8: Static API base URL constants with path concatenation."""
        code = """
        const API_BASE = '/api/v1';
        const userUrl = API_BASE + '/credentials';
        """
        routes = self.extractor.extract_from_source(code, 'constants.js')
        self.assertGreaterEqual(len(routes), 1)
        self.assertTrue(any(r.canonical_route == '/api/v1/credentials' for r in routes))

    def test_09_route_arrays(self):
        """Scenario 9: Static route arrays defined in configurations."""
        code = "const protectedRoutes = ['/api/v1/admin/users', '/api/v1/admin/audit', '/api/v1/admin/health'];"
        routes = self.extractor.extract_from_source(code, 'routes.js')
        paths = [r.canonical_route for r in routes]
        self.assertIn('/api/v1/admin/users', paths)
        self.assertIn('/api/v1/admin/audit', paths)
        self.assertIn('/api/v1/admin/health', paths)

    def test_10_dynamic_parameter_extraction(self):
        """Scenario 10: Nested dynamic parameter extraction in template literals."""
        code = "fetch(`/api/v1/${resource}/${user.id}/permissions`);"
        routes = self.extractor.extract_from_source(code, 'dynamic.js')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/{resource}/{user.id}/permissions')
        self.assertTrue(routes[0].provenance.is_dynamic)

    def test_11_unresolved_expression_handling(self):
        """Scenario 11: Unresolved dynamic expression without crash or fabrication."""
        code = "const url = UNKNOWN_VARIABLE + '/custom/endpoint';"
        routes = self.extractor.extract_from_source(code, 'unres.js')
        self.assertEqual(len(routes), 1)
        r = routes[0]
        self.assertEqual(r.canonical_route, '/custom/endpoint')
        self.assertTrue(r.provenance.is_unresolved)
        self.assertIn("UNKNOWN_VARIABLE", r.provenance.unresolved_reason)

    def test_12_websocket_separation(self):
        """Scenario 12: WebSocket references must be kept separate from HTTP endpoints."""
        code = """
        const socket = new WebSocket('wss://api.example.com/socket/feed');
        fetch('/api/v1/feed/status');
        """
        routes = self.extractor.extract_from_source(code, 'ws.js')
        ws_routes = [r for r in routes if r.is_websocket]
        http_routes = [r for r in routes if not r.is_websocket]

        self.assertEqual(len(ws_routes), 1)
        self.assertEqual(ws_routes[0].canonical_route, '/socket/feed')
        self.assertEqual(ws_routes[0].http_method, 'WEBSOCKET')

        self.assertEqual(len(http_routes), 1)
        self.assertEqual(http_routes[0].canonical_route, '/api/v1/feed/status')
        self.assertEqual(http_routes[0].http_method, 'GET')

    def test_13_absolute_url_extraction(self):
        """Scenario 13: Absolute URLs with distinct hostnames must preserve host."""
        code = "axios.get('https://payments.partner.org/api/v3/charge');"
        routes = self.extractor.extract_from_source(code, 'pay.js')
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v3/charge')
        self.assertEqual(routes[0].hostname, 'payments.partner.org')
        self.assertTrue(routes[0].is_absolute_url)

    def test_14_duplicate_references_in_one_file(self):
        """Scenario 14: Repeated references in same file should deduplicate within extractor."""
        code = """
        fetch('/api/v1/users');
        axios.get('/api/v1/users');
        fetch('/api/v1/users');
        """
        routes = self.extractor.extract_from_source(code, 'dup.js')
        # Both calls use method GET and target /api/v1/users
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].canonical_route, '/api/v1/users')

    def test_15_malformed_javascript_handling(self):
        """Scenario 15: Malformed, truncated, or syntactically broken JavaScript handles gracefully."""
        bad_code = """
        fetch('/api/v1/unclosed_string
        const x = ;;;
        axios.get('/api/v1/valid_recovery');
        function( { broken syntax }}}
        """
        routes = self.extractor.extract_from_source(bad_code, 'broken.js')
        paths = [r.canonical_route for r in routes]
        self.assertIn('/api/v1/valid_recovery', paths)
