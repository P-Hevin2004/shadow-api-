"""
ShadowHunter — Evidence Verification Status Tests (Phase 2.6-A)
==============================================================
Validates evidence verification classification and enforces strict architectural
invariants: JS/HTML are never active traffic, DNS/CT are never route proofs.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

from django.test import TestCase

from scanner.models import ScanTarget, DiscoveredEndpoint, EndpointEvidence
from scanner.modules.evidence_quality_assessor import (
    EvidenceVerificationState,
    EvidenceQualityAssessor,
)
from django.contrib.auth import get_user_model


class EvidenceVerificationTests(TestCase):
    """Verifies verification state taxonomy and architectural invariants."""

    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(username='verif_tester', password='password123')
        self.scan = ScanTarget.objects.create(user=self.user, domain='verify-api.corp')
        self.endpoint = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/orders',
            http_method='GET',
            source='server_log'
        )
        self.assessor = EvidenceQualityAssessor()

    def test_01_http_traffic_verification_state(self):
        """Test 1: Live server logs with 2xx status must be OBSERVED_IN_HTTP_TRAFFIC."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='GET /api/v1/orders 200',
            raw_metadata={'status_code': 200}
        )

        state, score, expl = self.assessor.evaluate_verification_status(ev)
        self.assertEqual(state, EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC)
        self.assertGreaterEqual(score, 0.90)
        self.assertIn("live HTTP traffic", expl)

    def test_02_javascript_must_never_be_marked_observed_in_http_traffic(self):
        """Test 2: Strict Invariant: JavaScript static discoveries MUST NOT be marked OBSERVED_IN_HTTP_TRAFFIC."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='javascript',
            evidence_type='route_discovery',
            verification_status='ACTIVE_2XX',  # Adversarial probe attempt
            evidence_value='axios.get("/api/v1/orders")'
        )

        state, score, expl = self.assessor.evaluate_verification_status(ev)
        self.assertNotEqual(state, EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC)
        self.assertEqual(state, EvidenceVerificationState.STRUCTURALLY_VALIDATED)
        self.assertIn("cannot confirm live HTTP traffic", expl)

    def test_03_html_must_never_be_marked_observed_in_http_traffic(self):
        """Test 3: Strict Invariant: HTML markup discoveries MUST NOT be marked OBSERVED_IN_HTTP_TRAFFIC."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='html',
            evidence_type='route_discovery',
            evidence_value='<form action="/api/v1/orders" method="POST">'
        )

        state, score, expl = self.assessor.evaluate_verification_status(ev)
        self.assertNotEqual(state, EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC)
        self.assertEqual(state, EvidenceVerificationState.STRUCTURALLY_VALIDATED)

    def test_04_dns_and_ct_are_host_level_not_route_proof(self):
        """Test 4: Strict Invariant: DNS and CT observations must not be treated as proof of active API route."""
        ev_dns = EndpointEvidence.objects.create(
            scan=self.scan,
            host='api.verify-api.corp',
            source_type='dns',
            evidence_type='host_discovery'
        )
        ev_ct = EndpointEvidence.objects.create(
            scan=self.scan,
            host='staging.verify-api.corp',
            source_type='ct_logs',
            evidence_type='host_discovery'
        )

        state_dns, _, expl_dns = self.assessor.evaluate_verification_status(ev_dns)
        state_ct, _, expl_ct = self.assessor.evaluate_verification_status(ev_ct)

        self.assertNotEqual(state_dns, EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC)
        self.assertNotEqual(state_ct, EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC)
        self.assertEqual(state_dns, EvidenceVerificationState.STRUCTURALLY_VALIDATED)
        self.assertEqual(state_ct, EvidenceVerificationState.STRUCTURALLY_VALIDATED)
        self.assertIn("does not verify endpoint route", expl_dns)

    def test_05_incomplete_pcap_stream_verification(self):
        """Test 5: Truncated network streams must be classified as INCOMPLETE."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='pcap',
            evidence_type='traffic_activity',
            raw_metadata={'is_truncated': True, 'incomplete_stream': True}
        )

        state, score, expl = self.assessor.evaluate_verification_status(ev)
        self.assertEqual(state, EvidenceVerificationState.INCOMPLETE)
        self.assertLessEqual(score, 0.45)
        self.assertIn("truncated", expl.lower())
