import unittest
from unittest.mock import patch, MagicMock

import django
import os
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shadow_hunter.settings')
django.setup()

from django.contrib.auth.models import User
from scanner.models import ScanTarget, DiscoveredEndpoint, ScanLog
from scanner.modules.correlation_engine import correlate_findings


class TestScopeGuard(unittest.TestCase):
    def setUp(self):
        self.user, _ = User.objects.get_or_create(username='test_scope_user')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='example.com'
        )

    def tearDown(self):
        ScanLog.objects.filter(scan=self.scan).delete()
        DiscoveredEndpoint.objects.filter(scan=self.scan).delete()
        self.scan.delete()

    @patch('scanner.modules.correlation_engine.robust_head')
    def test_scope_guard_blocks_off_domain_requests(self, mock_head):
        # Mock robust_head to return a dummy 200 response
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_head.return_value = mock_resp

        # Create 4 endpoints: 2 in-scope, 2 off-domain
        ep_exact = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://example.com/api/in-scope-exact',
            path='/api/in-scope-exact',
            http_method='GET',
            source='wayback'
        )
        ep_sub = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.example.com/api/in-scope-sub',
            path='/api/in-scope-sub',
            http_method='GET',
            source='wayback'
        )
        ep_off = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://malicious-external.org/api/off-domain',
            path='/api/off-domain',
            http_method='GET',
            source='wayback'
        )
        ep_prefix = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://fakeexample.com/api/not-subdomain',
            path='/api/not-subdomain',
            http_method='GET',
            source='wayback'
        )

        correlate_findings(self.scan)

        # Collect URLs probed by robust_head
        probed_urls = [call[0][0] for call in mock_head.call_args_list]

        # Verify in-scope URLs were probed
        self.assertIn('https://example.com/api/in-scope-exact', probed_urls)
        self.assertIn('https://api.example.com/api/in-scope-sub', probed_urls)

        # Verify off-domain URLs were NEVER probed
        self.assertNotIn('https://malicious-external.org/api/off-domain', probed_urls)
        self.assertNotIn('https://fakeexample.com/api/not-subdomain', probed_urls)

        # Verify exact call count is 2 (only the 2 in-scope endpoints)
        self.assertEqual(mock_head.call_count, 2)

        # Verify out-of-scope logs exist
        logs = ScanLog.objects.filter(scan=self.scan, module='correlation_engine', level='INFO')
        messages = [l.message for l in logs]
        self.assertTrue(any('malicious-external.org/api/off-domain: out-of-scope, not probed' in m for m in messages))
        self.assertTrue(any('fakeexample.com/api/not-subdomain: out-of-scope, not probed' in m for m in messages))


if __name__ == '__main__':
    unittest.main()
