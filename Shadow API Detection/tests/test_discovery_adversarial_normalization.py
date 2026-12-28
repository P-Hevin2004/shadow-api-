"""
ShadowHunter — Discovery Adversarial Normalization Security Tests (Phase 2.5-B)
===============================================================================
Validates robust handling of adversarial path encodings, redundant slashes,
dot segments, query parameters, Unicode/IDN hostnames, port stripping,
IPv4/IPv6 literals, parameter expressions, and backward compatibility.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

from django.test import SimpleTestCase
from scanner.discovery.normalizer import (
    normalize_route_template,
    normalize_discovery_hostname,
    extract_api_version,
    is_candidate_api_route,
)


class DiscoveryAdversarialNormalizationTests(SimpleTestCase):
    """
    Adversarial normalization security and correctness validation.
    """

    def test_16_encoded_reserved_characters(self):
        """Percent-encoded safe characters are decoded, spaces preserved/standardized."""
        route, ver, fmt, q = normalize_route_template('/api/v1/search/%20query')
        self.assertEqual(route, '/api/v1/search/ query')

    def test_17_redundant_repeated_slashes(self):
        """Repeated redundant slashes are collapsed to a single forward slash."""
        route, _, _, _ = normalize_route_template('////api///v1////users///profile//')
        self.assertEqual(route, '/api/v1/users/profile')

    def test_18_dot_segments_resolution(self):
        """Dot segments (.. and .) are resolved safely without directory traversal."""
        route1, _, _, _ = normalize_route_template('/api/v1/../v2/billing')
        self.assertEqual(route1, '/api/v2/billing')

        route2, _, _, _ = normalize_route_template('/api/./v1/catalog')
        self.assertEqual(route2, '/api/v1/catalog')

    def test_19_query_string_separation_and_sorting(self):
        """Query parameters are stripped from canonical path and returned as sorted keys."""
        route, ver, fmt, qparams = normalize_route_template('/api/v1/items?sort=asc&page=2&limit=50&sort=asc')
        self.assertEqual(route, '/api/v1/items')
        self.assertEqual(qparams, ['limit', 'page', 'sort'])

    def test_20_url_fragment_stripping(self):
        """URL fragments (#) are stripped from canonical route templates."""
        route, _, _, _ = normalize_route_template('/api/v1/dashboard#section-overview')
        self.assertEqual(route, '/api/v1/dashboard')

    def test_21_unicode_and_idn_punycode_hostname(self):
        """Internationalized Domain Names (IDN) are safely converted to Punycode."""
        host1 = normalize_discovery_hostname('münchen-api.de')
        self.assertEqual(host1, 'xn--mnchen-api-9db.de')

        host2 = normalize_discovery_hostname('https://bücher.example.org:443')
        self.assertEqual(host2, 'xn--bcher-kva.example.org')

    def test_22_default_and_non_default_ports(self):
        """Default HTTP (80) and HTTPS (443) ports are stripped; custom ports preserved."""
        host_default_http = normalize_discovery_hostname('api.example.com:80')
        self.assertEqual(host_default_http, 'api.example.com')

        host_default_https = normalize_discovery_hostname('api.example.com:443')
        self.assertEqual(host_default_https, 'api.example.com')

        host_custom = normalize_discovery_hostname('api.example.com:8080')
        self.assertEqual(host_custom, 'api.example.com:8080')

    def test_23_ipv4_and_ipv6_host_literals(self):
        """IPv4 addresses and IPv6 bracketed literals are handled securely."""
        host_v4 = normalize_discovery_hostname('127.0.0.1:8000')
        self.assertEqual(host_v4, '127.0.0.1:8000')

        host_v6 = normalize_discovery_hostname('https://[2001:db8::1]:8443/api/v1')
        self.assertEqual(host_v6, '[2001:db8::1]:8443')

        host_v6_default = normalize_discovery_hostname('https://[::1]:443')
        self.assertEqual(host_v6_default, '[::1]')

    def test_24_parameterized_route_unification(self):
        """Template literals and Express colon parameters standardize to {param}."""
        route_tpl, _, _, _ = normalize_route_template('/api/v1/users/${userId}/orders')
        self.assertEqual(route_tpl, '/api/v1/users/{userId}/orders')

        route_colon, _, _, _ = normalize_route_template('/api/v1/catalog/items/:sku')
        self.assertEqual(route_colon, '/api/v1/catalog/items/{sku}')

    def test_25_api_versions_distinction_preserved(self):
        """Different API versions must NEVER be merged into the same endpoint identity."""
        r_v1, ver1, _, _ = normalize_route_template('/api/v1/users')
        r_v2, ver2, _, _ = normalize_route_template('/api/v2/users')
        r_date, ver_date, _, _ = normalize_route_template('/api/2025-01/users')

        self.assertNotEqual(r_v1, r_v2)
        self.assertNotEqual(r_v1, r_date)
        self.assertEqual(ver1, 'v1')
        self.assertEqual(ver2, 'v2')
        self.assertEqual(ver_date, '2025-01')

    def test_26_backward_compatibility_with_legacy_connectors(self):
        """Ensures normalization results align with legacy HAR/PCAP path sanitization."""
        from scanner.connectors.normalizers import normalize_url_path, normalize_hostname
        p_in = '//api//v1//test//'
        norm_disc, _, _, _ = normalize_route_template(p_in)
        norm_leg = normalize_url_path(p_in)
        self.assertEqual(norm_disc, norm_leg)

        h_in = 'API.EXAMPLE.COM:443'
        host_disc = normalize_discovery_hostname(h_in)
        host_leg = normalize_hostname(h_in)
        self.assertEqual(host_disc, host_leg)
