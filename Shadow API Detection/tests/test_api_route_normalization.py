"""
ShadowHunter — API Route Normalization & Backward Compatibility Tests (Phase 2.5-A)
===================================================================================
Validates Scenarios 26-38:
26. Leading and trailing slashes.
27. Repeated slash handling.
28. Query-string separation.
29. Fragment removal from canonical route.
30. Percent encoding.
31. Parameterized routes.
32. Versioned routes (distinct versions preserved).
33. Different hostname separation.
34. HTTP method separation.
35. IDN normalization.
36. IPv4 and IPv6 handling.
37. Existing HAR normalization regression.
38. Existing PCAP normalization regression.
"""

from django.test import SimpleTestCase
from scanner.discovery.normalizer import (
    normalize_route_template,
    normalize_discovery_hostname,
    is_candidate_api_route,
    extract_api_version,
)
from scanner.connectors.normalizers import (
    normalize_url_path,
    normalize_hostname,
    normalize_http_method,
)


class ApiRouteNormalizationTests(SimpleTestCase):
    """Unit tests validating canonical route normalization and backward compatibility."""

    def test_26_leading_and_trailing_slashes(self):
        """Scenario 26: Slashes cleaned: ensures leading slash, strips trailing slash."""
        route, _, _, _ = normalize_route_template('api/v1/users/')
        self.assertEqual(route, '/api/v1/users')

        route_root, _, _, _ = normalize_route_template('/')
        self.assertEqual(route_root, '/')

    def test_27_repeated_slash_handling(self):
        """Scenario 27: Multiple consecutive slashes collapsed."""
        route, _, _, _ = normalize_route_template('///api///v1////orders///')
        self.assertEqual(route, '/api/v1/orders')

    def test_28_query_string_separation(self):
        """Scenario 28: Query strings stripped from canonical route, parameters extracted."""
        route, _, _, q_params = normalize_route_template('/api/v1/users?page=2&limit=50&sort=desc')
        self.assertEqual(route, '/api/v1/users')
        self.assertEqual(sorted(q_params), ['limit', 'page', 'sort'])

    def test_29_fragment_removal(self):
        """Scenario 29: Fragments stripped from canonical route."""
        route, _, _, _ = normalize_route_template('/api/v1/users#section-users')
        self.assertEqual(route, '/api/v1/users')

    def test_30_percent_encoding(self):
        """Scenario 30: Percent-encoded safe characters decoded."""
        route, _, _, _ = normalize_route_template('/api/v1/user%20profile/settings')
        self.assertEqual(route, '/api/v1/user profile/settings')

    def test_31_parameterized_routes(self):
        """Scenario 31: Parameter expressions normalized into standard {param} templates."""
        # Template literal
        r1, _, _, _ = normalize_route_template('/api/v1/users/${userId}/orders/${orderId}')
        self.assertEqual(r1, '/api/v1/users/{userId}/orders/{orderId}')

        # Express colon syntax
        r2, _, _, _ = normalize_route_template('/api/v1/users/:userId/orders/:orderId')
        self.assertEqual(r2, '/api/v1/users/{userId}/orders/{orderId}')

    def test_32_versioned_routes_distinction(self):
        """Scenario 32: Different API versions MUST remain strictly distinct endpoint identities."""
        r_v1, ver1, fmt1, _ = normalize_route_template('/api/v1/users')
        r_v2, ver2, fmt2, _ = normalize_route_template('/api/v2/users')
        r_date, ver_date, fmt_date, _ = normalize_route_template('/api/2025-01/users')

        self.assertEqual(r_v1, '/api/v1/users')
        self.assertEqual(ver1, 'v1')
        self.assertEqual(fmt1, 'major')

        self.assertEqual(r_v2, '/api/v2/users')
        self.assertEqual(ver2, 'v2')
        self.assertEqual(fmt2, 'major')

        self.assertEqual(r_date, '/api/2025-01/users')
        self.assertEqual(ver_date, '2025-01')
        self.assertEqual(fmt_date, 'date')

        # Invariant: v1 and v2 must not be conflated
        self.assertNotEqual(r_v1, r_v2)

    def test_33_different_hostname_separation(self):
        """Scenario 33: Hostnames must be normalized and kept distinct."""
        h1 = normalize_discovery_hostname('https://api.example.com:443')
        h2 = normalize_discovery_hostname('http://internal.example.com:80')
        h3 = normalize_discovery_hostname('auth.example.com.')

        self.assertEqual(h1, 'api.example.com')
        self.assertEqual(h2, 'internal.example.com')
        self.assertEqual(h3, 'auth.example.com')
        self.assertNotEqual(h1, h2)

    def test_34_http_method_separation(self):
        """Scenario 34: Different HTTP methods on same route maintain distinct identity."""
        m_get = normalize_http_method('get')
        m_post = normalize_http_method('POST')
        m_custom = normalize_http_method('INVALID_VERB')

        self.assertEqual(m_get, 'GET')
        self.assertEqual(m_post, 'POST')
        self.assertEqual(m_custom, 'UNKNOWN')
        self.assertNotEqual(m_get, m_post)

    def test_35_idn_hostname_normalization(self):
        """Scenario 35: Internationalized Domain Names (IDN) normalized to Punycode."""
        h_de = normalize_discovery_hostname('münchen.example.com')
        self.assertTrue('xn--' in h_de)
        self.assertEqual(h_de, 'xn--mnchen-3ya.example.com')

    def test_36_ipv4_and_ipv6_handling(self):
        """Scenario 36: IPv4 and IPv6 host literals handled safely."""
        h_ipv4 = normalize_discovery_hostname('192.168.1.10:80')
        self.assertEqual(h_ipv4, '192.168.1.10')

        h_ipv6_default = normalize_discovery_hostname('[2001:db8::1]:443')
        self.assertEqual(h_ipv6_default, '[2001:db8::1]')

        h_ipv6_custom = normalize_discovery_hostname('[2001:db8::1]:8443')
        self.assertEqual(h_ipv6_custom, '[2001:db8::1]:8443')

    def test_37_existing_har_normalization_regression(self):
        """Scenario 37: Backward compatibility check with legacy connector normalize_url_path."""
        legacy_path = normalize_url_path('https://api.example.com/v1/data?token=123#frag')
        self.assertEqual(legacy_path, '/v1/data')

    def test_38_existing_pcap_normalization_regression(self):
        """Scenario 38: Backward compatibility check with legacy connector normalize_hostname."""
        legacy_host = normalize_hostname('http://API.EXAMPLE.COM:80/')
        self.assertEqual(legacy_host, 'api.example.com')
