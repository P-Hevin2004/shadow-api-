import unittest
from unittest.mock import MagicMock
from django.utils import timezone
from scanner.modules.endpoint_classifier import (
    classify_endpoint_lifecycle,
    normalize_api_route,
    match_route_against_inventory
)


class TestEndpointClassifier(unittest.TestCase):
    def test_normalize_api_route(self):
        self.assertEqual(normalize_api_route('/api/v1/users/42'), '/api/v1/users/{param}')
        self.assertEqual(normalize_api_route('/api/v1/orders/a1b2c3d4-e5f6-7890-abcd-ef1234567890'), '/api/v1/orders/{param}')
        self.assertEqual(normalize_api_route('/api/v1/auth/login'), '/api/v1/auth/login')
        self.assertEqual(normalize_api_route('/users/:userId/profile'), '/users/{param}/profile')

    def test_registered_api_classification(self):
        ep = MagicMock()
        ep.path = '/api/v1/users/123'
        ep.http_method = 'GET'
        ep.is_active = True

        registered = {
            'GET:/api/v1/users/{param}': {'is_deprecated': False, 'inventory_name': 'Users API'}
        }
        category, expl = classify_endpoint_lifecycle(ep, [], registered, {}, has_inventory_baseline=True)
        self.assertEqual(category, 'REGISTERED_API')
        self.assertIn('Users API', expl)

    def test_zombie_api_classification(self):
        ep = MagicMock()
        ep.path = '/api/v1/legacy'
        ep.http_method = 'GET'
        ep.is_active = True
        ep.last_seen = None
        ep.first_seen = None
        ep.verification_status = 'UNVERIFIED'
        ep.response_code = None

        ev = MagicMock()
        ev.id = 1
        ev.source_type = 'server_log'
        ev.evidence_type = 'traffic_activity'
        ev.query_status = 'SUCCESS_WITH_RESULTS'
        ev.verification_status = 'ACTIVE_2XX'
        ev.observed_at = timezone.now()
        ev.raw_metadata = {}

        deprecated = {
            'GET:/api/v1/legacy': {'is_deprecated': True, 'deprecated_since': '2025-01-01'}
        }
        category, expl = classify_endpoint_lifecycle(ep, [ev], {}, deprecated, has_inventory_baseline=True)
        self.assertEqual(category, 'ZOMBIE_API')
        self.assertIn('deprecated', expl.lower())

    def test_shadow_api_classification(self):
        ep = MagicMock()
        ep.path = '/api/v1/internal_debug'
        ep.http_method = 'POST'
        ep.is_active = True
        ep.last_seen = None
        ep.first_seen = None
        ep.verification_status = 'UNVERIFIED'
        ep.response_code = None

        ev = MagicMock()
        ev.id = 2
        ev.source_type = 'server_log'
        ev.evidence_type = 'traffic_activity'
        ev.query_status = 'SUCCESS_WITH_RESULTS'
        ev.verification_status = 'ACTIVE_2XX'
        ev.observed_at = timezone.now()
        ev.raw_metadata = {}

        category, expl = classify_endpoint_lifecycle(ep, [ev], {}, {}, has_inventory_baseline=True)
        self.assertEqual(category, 'SHADOW_API')
        self.assertIn('absent from all approved', expl.lower())

    def test_unverified_candidate_classification(self):
        ep = MagicMock()
        ep.path = '/api/v1/maybe_endpoint'
        ep.http_method = 'GET'
        ep.is_active = False

        ev = MagicMock()
        ev.source_type = 'wayback'
        ev.query_status = 'SUCCESS_WITH_RESULTS'
        ev.verification_status = 'UNCHECKED'

        category, expl = classify_endpoint_lifecycle(ep, [ev], {}, {}, has_inventory_baseline=True)
        self.assertEqual(category, 'UNVERIFIED_CANDIDATE')
        self.assertIn('historical', expl.lower())


if __name__ == '__main__':
    unittest.main()
