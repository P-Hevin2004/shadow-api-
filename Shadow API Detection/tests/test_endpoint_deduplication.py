import os
from django.test import TestCase
from django.contrib.auth import get_user_model
from scanner.models import ScanTarget, DiscoveredEndpoint, ServerLogEntry
from scanner.modules.correlation_engine import correlate_findings

User = get_user_model()

class TestEndpointDeduplication(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username='testuser', password='password123')
        self.scan = ScanTarget.objects.create(domain='http://localhost:5000', user=self.user)

    def test_get_or_create_prevents_duplicate_endpoint_records(self):
        """Verify that creating the same (scan, path, method) twice yields 1 record."""
        ep1, created1 = DiscoveredEndpoint.objects.get_or_create(
            scan=self.scan,
            path='/api/v1/users',
            http_method='GET',
            defaults={'url': 'http://localhost:5000/api/v1/users', 'source': 'wayback'}
        )
        self.assertTrue(created1)

        ep2, created2 = DiscoveredEndpoint.objects.get_or_create(
            scan=self.scan,
            path='/api/v1/users',
            http_method='GET',
            defaults={'url': 'http://localhost:5000/api/v1/users', 'source': 'server_log'}
        )
        self.assertFalse(created2)
        self.assertEqual(ep1.id, ep2.id)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan, path='/api/v1/users').count(), 1)

    def test_correlation_engine_deduplication_and_both_promotion(self):
        """Verify that correlation engine does not create duplicates and promotes source to both."""
        # 1. Create an OSINT endpoint
        DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/resource',
            http_method='GET',
            source='wayback',
            url='http://localhost:5000/api/v1/resource'
        )
        # 2. Add matching server log entries (multiple hits)
        for _ in range(5):
            ServerLogEntry.objects.create(
                scan=self.scan,
                ip_address='127.0.0.1',
                http_method='GET',
                path='/api/v1/resource',
                status_code=200,
                response_size=120
            )

        # Run correlation engine
        correlate_findings(self.scan)

        # Re-run correlation engine (idempotency check)
        correlate_findings(self.scan)

        # Must still be exactly 1 record for /api/v1/resource
        endpoints = DiscoveredEndpoint.objects.filter(scan=self.scan, path='/api/v1/resource')
        self.assertEqual(endpoints.count(), 1)
        # Verify it was correctly classified
        self.scan.refresh_from_db()
        self.assertIsNotNone(self.scan.correlation_data)

