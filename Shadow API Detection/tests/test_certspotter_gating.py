import unittest
from unittest.mock import patch, MagicMock
import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shadow_hunter.settings')
django.setup()

from django.contrib.auth.models import User
from scanner.models import ScanTarget, ScanLog
from scanner.modules.ct_scanner import scan_ct_logs


class TestCertspotterGating(unittest.TestCase):
    def setUp(self):
        self.user, _ = User.objects.get_or_create(username='test_ct_user')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='example.com'
        )

    def tearDown(self):
        ScanLog.objects.filter(scan=self.scan).delete()
        self.scan.delete()

    @patch('scanner.modules.ct_scanner.resolve_domain', return_value=True)
    @patch('scanner.modules.ct_scanner.check_host_reachable', return_value=True)
    @patch('scanner.modules.ct_scanner._scan_via_crtsh', return_value=5)
    @patch('scanner.modules.ct_scanner._scan_via_certspotter')
    def test_certspotter_skipped_when_crtsh_succeeds(self, mock_cs, mock_crtsh, mock_reach, mock_resolve):
        with patch.dict(os.environ, {'CERTSPOTTER_API_KEY': ''}):
            count = scan_ct_logs(self.scan)
            self.assertEqual(count, 5)
            # CertSpotter should NOT be called because crt.sh found 5 subdomains and no key is configured
            mock_cs.assert_not_called()

    @patch('scanner.modules.ct_scanner.check_host_reachable', return_value=True)
    @patch('scanner.modules.ct_scanner._scan_via_crtsh', return_value=0)
    @patch('scanner.modules.ct_scanner._scan_via_certspotter')
    def test_certspotter_logs_info_when_missing_key(self, mock_cs, mock_crtsh, mock_reach):
        with patch.dict(os.environ, {'CERTSPOTTER_API_KEY': ''}):
            count = scan_ct_logs(self.scan)
            self.assertEqual(count, 0)
            mock_cs.assert_not_called()
            
            # Verify INFO log was written indicating skipped fallback
            logs = ScanLog.objects.filter(scan=self.scan, module='ct_scanner')
            info_logs = [l.message for l in logs if l.level == 'INFO']
            self.assertTrue(any('CertSpotter fallback skipped: no CERTSPOTTER_API_KEY configured' in m for m in info_logs))


if __name__ == '__main__':
    unittest.main()
