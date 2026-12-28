"""
ShadowHunter — Evidence Explainability & Conflict Assessment Tests (Phase 2.6-A)
================================================================================
Validates conflict detection (method contradiction, host divergence, deprecated spec
vs active traffic), epistemic missing information cataloging, and endpoint detail
view and API integration.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import json
from django.test import TestCase, Client, override_settings
from django.contrib.auth import get_user_model
from django.urls import reverse

from scanner.models import ScanTarget, DiscoveredEndpoint, EndpointEvidence, InventoryEndpoint
from scanner.modules.evidence_quality_assessor import EvidenceQualityAssessor


@override_settings(SECRET_KEY='test-configured-valid-secret-key-32chars-entropy')
class EvidenceExplainabilityTests(TestCase):
    """Verifies conflict explanation, epistemic uncertainty handling, and API integration."""

    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(username='expl_tester', password='password123')
        self.client = Client()
        self.client.force_login(self.user)

        self.scan = ScanTarget.objects.create(user=self.user, domain='explain-api.corp')
        self.endpoint = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/accounts',
            url='https://explain-api.corp/api/v1/accounts',
            http_method='GET',
            source='server_log'
        )
        self.assessor = EvidenceQualityAssessor()

    def test_01_conflicting_http_methods(self):
        """Test 1: Sources observing contradictory HTTP methods on the same route must trigger conflict."""
        ev1 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            raw_metadata={'method': 'GET'}
        )
        ev2 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            raw_metadata={'method': 'DELETE'}
        )

        res = self.assessor.explain_conflicts_and_uncertainty(self.endpoint, [ev1, ev2])

        self.assertTrue(res.has_conflicts)
        self.assertGreaterEqual(res.conflict_count, 1)
        conflict_types = [c['conflict_type'] for c in res.conflicts]
        self.assertIn('CONFLICTING_HTTP_METHODS', conflict_types)
        self.assertLess(res.conflict_penalty, 1.0)
        self.assertTrue(any("conflicting HTTP methods" in c['description'] for c in res.conflicts))

    def test_02_host_divergence_conflict(self):
        """Test 2: Observations across differing hostnames must trigger host divergence conflict."""
        ev_prod = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            host='api.explain-api.corp'
        )
        ev_dev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='har',
            host='dev-internal.explain-api.corp'
        )

        res = self.assessor.explain_conflicts_and_uncertainty(self.endpoint, [ev_prod, ev_dev])

        self.assertTrue(res.has_conflicts)
        conflict_types = [c['conflict_type'] for c in res.conflicts]
        self.assertIn('HOST_DIVERGENCE', conflict_types)
        host_conflict = next(c for c in res.conflicts if c['conflict_type'] == 'HOST_DIVERGENCE')
        self.assertIn('api.explain-api.corp', host_conflict['hosts'])
        self.assertIn('dev-internal.explain-api.corp', host_conflict['hosts'])

    def test_03_inventory_deprecation_vs_active_traffic(self):
        """Test 3: Deprecated API inventory spec alongside active traffic must be flagged as conflict."""
        ev_traffic = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='GET /api/v1/accounts 200'
        )
        deprecated_inv = InventoryEndpoint(
            path='/api/v1/accounts',
            is_deprecated=True
        )

        res = self.assessor.explain_conflicts_and_uncertainty(
            self.endpoint,
            [ev_traffic],
            inventory_matches=[deprecated_inv]
        )

        self.assertTrue(res.has_conflicts)
        conflict_types = [c['conflict_type'] for c in res.conflicts]
        self.assertIn('DEPRECATED_SPEC_YET_ACTIVE_TRAFFIC', conflict_types)

    def test_04_epistemic_missing_information_cataloging(self):
        """Test 4: Incomplete PCAP, missing timestamps, and dynamic route variables must be logged."""
        ev_missing = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='wayback',
            observed_at=None
        )
        ev_truncated = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='pcap',
            raw_metadata={'is_truncated': True, 'incomplete_stream': True}
        )
        ev_unresolved = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='javascript',
            raw_metadata={'is_unresolved': True, 'unresolved_reason': 'dynamic template segment'}
        )

        res = self.assessor.explain_conflicts_and_uncertainty(
            self.endpoint,
            [ev_missing, ev_truncated, ev_unresolved]
        )

        self.assertGreaterEqual(res.missing_information_count, 3)
        missing_types = [m['type'] for m in res.missing_information]
        self.assertIn('MISSING_OBSERVATION_TIMESTAMP', missing_types)
        self.assertIn('INCOMPLETE_STREAM_PAYLOAD', missing_types)
        self.assertIn('UNRESOLVED_DYNAMIC_ROUTE', missing_types)

    def test_05_endpoint_details_api_and_view_integration(self):
        """Test 5: endpoint_details_api and endpoint_detail view must expose evidence_quality data."""
        EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='GET /api/v1/accounts 200',
            source_url='https://explain-api.corp/api/v1/accounts',
            fingerprint='d' * 64
        )

        # 1. Test JSON API
        url = reverse('scanner:endpoint_details_api', kwargs={'endpoint_id': self.endpoint.id})
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)

        data = response.json()
        self.assertIn('evidence_quality', data)
        eq_data = data['evidence_quality']
        self.assertIn('indicator_score', eq_data)
        self.assertIn('dimension_breakdown', eq_data)
        self.assertIn('audit_notes', eq_data)
        self.assertIn('freshness', eq_data)
        self.assertIn('dependency', eq_data)
        self.assertIn('conflicts', eq_data)

        # 2. Test HTML detail view rendering Section 12
        view_url = reverse(
            'scanner:endpoint_detail',
            kwargs={'scan_id': self.scan.id, 'endpoint_id': self.endpoint.id}
        )
        view_resp = self.client.get(view_url)
        self.assertEqual(view_resp.status_code, 200)
        content = view_resp.content.decode('utf-8')
        self.assertIn("Evidence Quality Assessment &amp; Explainability Framework", content)
        self.assertIn("Experimental Quality Indicator", content)
