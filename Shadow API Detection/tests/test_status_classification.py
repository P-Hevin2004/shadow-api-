import unittest
from unittest.mock import patch
import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shadow_hunter.settings')
django.setup()

from django.contrib.auth.models import User
from scanner.models import ScanTarget, ScanLog
from scanner.orchestrator import run_full_scan


class TestStatusClassification(unittest.TestCase):
    def setUp(self):
        self.user, _ = User.objects.get_or_create(username='test_status_user')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='127.0.0.1'
        )

    def tearDown(self):
        ScanLog.objects.filter(scan=self.scan).delete()
        self.scan.delete()

    @patch('scanner.modules.correlation_engine.correlate_findings', return_value=0)
    @patch('scanner.modules.risk_scorer.score_risks', return_value=0)
    @patch('scanner.ai.structural_classifier.classify_endpoints', return_value=0)
    @patch('scanner.ai.behavioral_anomaly.detect_anomalies', return_value=0)
    @patch('scanner.ai.llm_reporter.generate_threat_reports', return_value=0)
    def test_status_completed_when_phases_clean(self, *mocks):
        """When phases run without error (even if empty or skipped), status should be 'completed'."""
        run_full_scan(self.scan.id)
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, 'completed')

    @patch('scanner.modules.correlation_engine.correlate_findings', side_effect=RuntimeError('Correlation DB Error'))
    @patch('scanner.modules.risk_scorer.score_risks', return_value=0)
    @patch('scanner.ai.structural_classifier.classify_endpoints', return_value=0)
    @patch('scanner.ai.behavioral_anomaly.detect_anomalies', return_value=0)
    @patch('scanner.ai.llm_reporter.generate_threat_reports', return_value=0)
    def test_status_completed_with_warnings_on_phase_error(self, *mocks):
        """When any phase encounters an error, status should be 'completed_with_warnings'."""
        run_full_scan(self.scan.id)
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, 'completed_with_warnings')


if __name__ == '__main__':
    unittest.main()
