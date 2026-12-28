"""
ShadowHunter — Evidence Dependency & Duplication Analysis Tests (Phase 2.6-A)
=============================================================================
Validates source independence classification, telemetry coupling detection
(e.g. HAR and PCAP capturing the same transaction), duplicate fingerprinting,
and correlation corroboration discounting.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

from django.test import TestCase
from django.contrib.auth import get_user_model

from scanner.models import ScanTarget, DiscoveredEndpoint, EndpointEvidence
from scanner.modules.evidence_quality_assessor import (
    EvidenceQualityAssessor,
    CorrelationDependencyResult,
)


class EvidenceDependencyAnalysisTests(TestCase):
    """Verifies sensor independence classes, telemetry coupling, and duplicate detection."""

    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(username='dep_tester', password='password123')
        self.scan = ScanTarget.objects.create(user=self.user, domain='dep-api.corp')
        self.endpoint = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/telemetry',
            http_method='GET',
            source='server_log'
        )
        self.assessor = EvidenceQualityAssessor()

    def test_01_independent_source_classes(self):
        """Test 1: Truly distinct sensor families must produce independent classes with no penalty."""
        ev1 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            fingerprint='1' * 64
        )
        ev2 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='api_inventory',
            fingerprint='2' * 64
        )
        ev3 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='ct_logs',
            fingerprint='3' * 64
        )

        res = self.assessor.analyze_dependencies([ev1, ev2, ev3])

        self.assertEqual(res.total_observations, 3)
        self.assertEqual(res.independent_source_count, 3)
        self.assertIn('traffic_telemetry', res.independent_classes)
        self.assertIn('formal_specification', res.independent_classes)
        self.assertIn('infrastructure_certificate_osint', res.independent_classes)
        self.assertEqual(len(res.potential_dependencies), 0)
        self.assertEqual(res.duplicate_count, 0)
        self.assertEqual(res.dependency_penalty, 1.0)

    def test_02_coupled_telemetry_har_and_pcap(self):
        """Test 2: Co-occurring HAR and PCAP observations must be flagged as coupled telemetry."""
        ev_har = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='har',
            fingerprint='a' * 64
        )
        ev_pcap = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='pcap',
            fingerprint='b' * 64
        )

        res = self.assessor.analyze_dependencies([ev_har, ev_pcap])

        self.assertEqual(res.total_observations, 2)
        self.assertEqual(len(res.potential_dependencies), 1)
        dep = res.potential_dependencies[0]
        self.assertEqual(dep['dependency_type'], 'HAR_AND_PCAP_COUPLED_TELEMETRY')
        self.assertIn('browser_http_archive', dep['affected_classes'])
        self.assertIn('network_packet_capture', dep['affected_classes'])
        # Because only coupled telemetry is present, penalty should be discounted
        self.assertLess(res.dependency_penalty, 1.0)
        self.assertEqual(res.dependency_penalty, 0.85)

    def test_03_duplicate_observation_detection(self):
        """Test 3: Evidence with identical fingerprints must be flagged as duplicates and discounted."""
        shared_fp = 'f' * 64
        ev1 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            fingerprint=shared_fp
        )
        ev2 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            fingerprint=shared_fp
        )

        res = self.assessor.analyze_dependencies([ev1, ev2])

        self.assertEqual(res.total_observations, 2)
        self.assertEqual(res.duplicate_count, 1)
        self.assertEqual(len(res.duplicate_records), 1)
        self.assertEqual(res.duplicate_records[0]['fingerprint'], shared_fp)
        # Half or more are duplicates -> 0.80 penalty applied
        self.assertEqual(res.dependency_penalty, 0.80)

    def test_04_empty_evidence_list_handling(self):
        """Test 4: Empty evidence records list must return zero count with neutral 1.0 penalty."""
        res = self.assessor.analyze_dependencies([])

        self.assertEqual(res.total_observations, 0)
        self.assertEqual(res.independent_source_count, 0)
        self.assertEqual(res.independent_classes, [])
        self.assertEqual(res.duplicate_count, 0)
        self.assertEqual(res.dependency_penalty, 1.0)

    def test_05_mixed_independent_and_coupled_sources(self):
        """Test 5: Coupled telemetry present alongside independent formal spec must note dependency."""
        ev_har = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='har',
            fingerprint='x' * 64
        )
        ev_pcap = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='pcap',
            fingerprint='y' * 64
        )
        ev_spec = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='api_inventory',
            fingerprint='z' * 64
        )

        res = self.assessor.analyze_dependencies([ev_har, ev_pcap, ev_spec])

        self.assertEqual(res.total_observations, 3)
        self.assertEqual(len(res.potential_dependencies), 1)
        # Because api_inventory (formal_specification) is present, the classes_found - coupled set is non-empty
        # and no duplicate threshold is met, penalty remains 1.0
        self.assertEqual(res.dependency_penalty, 1.0)
