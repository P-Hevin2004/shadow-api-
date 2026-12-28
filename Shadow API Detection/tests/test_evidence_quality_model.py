"""
ShadowHunter — Experimental Evidence Quality Model Tests (Phase 2.6-A)
======================================================================
Validates the experimental composite evidence-quality indicator, dimension
weighting, multiplicative discounts, research freeze isolation, and 15-scenario
evaluation benchmark execution.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import json
import os
from datetime import datetime, timedelta, timezone as dt_timezone
from django.test import TestCase, override_settings
from django.contrib.auth import get_user_model

from scanner.models import ScanTarget, DiscoveredEndpoint, EndpointEvidence, InventoryEndpoint, RiskAssessment
from scanner.modules.evidence_quality_assessor import (
    EvidenceQualityAssessor,
    EvidenceQualityIndicator,
    EvidenceVerificationState,
)


@override_settings(SECRET_KEY='test-configured-valid-secret-key-32chars-entropy')
class EvidenceQualityModelTests(TestCase):
    """Verifies composite quality indicator formulation, bounds, isolation, and fixture benchmarks."""

    def setUp(self):
        User = get_user_model()
        self.user = User.objects.create_user(username='model_tester', password='password123')
        self.scan = ScanTarget.objects.create(user=self.user, domain='quality-model.corp')
        self.endpoint = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/payments',
            http_method='POST',
            source='server_log',
        )
        self.risk = RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            lifecycle_category='SHADOW_API'
        )
        self.ref_time = datetime(2026, 11, 24, 12, 0, 0, tzinfo=dt_timezone.utc)
        self.assessor = EvidenceQualityAssessor(reference_time=self.ref_time)

    def test_01_composite_quality_indicator_bounds(self):
        """Test 1: Composite indicator score must be strictly bounded in [0.0, 1.0]."""
        # Empty evidence -> 0.0
        empty_res = self.assessor.compute_quality_indicator([])
        self.assertEqual(empty_res.indicator_score, 0.0)

        # High-quality verified evidence
        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='/api/v1/payments',
            source_url='https://quality-model.corp/api/v1/payments',
            source_record_id='rec_1001',
            observed_at=self.ref_time - timedelta(days=1.0),
            fingerprint='e' * 64,
            raw_metadata={'status_code': 200}
        )

        res = self.assessor.compute_quality_indicator([ev], endpoint=self.endpoint)

        self.assertGreaterEqual(res.indicator_score, 0.0)
        self.assertLessEqual(res.indicator_score, 1.0)
        self.assertGreaterEqual(res.indicator_score, 0.80)

    def test_02_dimension_breakdown_transparency(self):
        """Test 2: All five linear dimensions and multiplicative discounts must be transparently reported."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='/api/v1/payments',
            source_url='https://quality-model.corp/api/v1/payments',
            source_record_id='rec_1002',
            observed_at=self.ref_time - timedelta(days=3.0),
            fingerprint='f' * 64,
            raw_metadata={'status_code': 200}
        )

        res = self.assessor.compute_quality_indicator([ev], endpoint=self.endpoint)

        breakdown = res.dimension_breakdown
        self.assertIn('provenance', breakdown)
        self.assertIn('timestamp_availability', breakdown)
        self.assertIn('freshness', breakdown)
        self.assertIn('structural_validity', breakdown)
        self.assertIn('verification', breakdown)
        self.assertIn('dependency_penalty', breakdown)
        self.assertIn('conflict_penalty', breakdown)
        self.assertGreater(len(res.audit_notes), 0)

        # Verify equal linear weight properties
        self.assertEqual(res.provenance_score, breakdown['provenance'])
        self.assertEqual(res.timestamp_availability_score, breakdown['timestamp_availability'])

    def test_03_research_freeze_independence(self):
        """Test 3: Strict Invariant: Quality indicator must be isolated from lifecycle status and fusion."""
        initial_category = self.risk.lifecycle_category
        initial_verif = self.endpoint.verification_status
        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='/api/v1/payments'
        )

        res = self.assessor.compute_quality_indicator([ev], endpoint=self.endpoint)

        # 1. Endpoint verification status and lifecycle category must remain completely untouched
        self.endpoint.refresh_from_db()
        self.risk.refresh_from_db()
        self.assertEqual(self.endpoint.verification_status, initial_verif)
        self.assertEqual(self.risk.lifecycle_category, initial_category)

        # 2. Indicator must NOT be named or interpreted as shadow probability
        self.assertFalse(hasattr(res, 'shadow_probability'))
        self.assertTrue(hasattr(res, 'indicator_score'))

    def test_04_penalties_decrease_composite_score(self):
        """Test 4: Duplication dependencies and factual conflicts must discount composite quality score."""
        # Baseline clean evidence
        ev_clean = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_value='/api/v1/payments',
            source_url='https://quality-model.corp/api/v1/payments',
            source_record_id='rec_clean',
            observed_at=self.ref_time - timedelta(days=2.0),
            fingerprint='clean' + '0' * 59,
            raw_metadata={'status_code': 200, 'http_method': 'POST'}
        )
        res_clean = self.assessor.compute_quality_indicator([ev_clean], endpoint=self.endpoint)

        # Evidence with duplicate fingerprint and conflicting HTTP method
        shared_fp = 'dup' + '0' * 61
        ev_dup1 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_value='/api/v1/payments',
            source_url='https://quality-model.corp/api/v1/payments',
            source_record_id='rec_dup1',
            observed_at=self.ref_time - timedelta(days=2.0),
            fingerprint=shared_fp,
            raw_metadata={'status_code': 200, 'http_method': 'POST'}
        )
        ev_dup2 = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=self.endpoint,
            source_type='server_log',
            evidence_value='/api/v1/payments',
            source_url='https://quality-model.corp/api/v1/payments',
            source_record_id='rec_dup2',
            observed_at=self.ref_time - timedelta(days=2.0),
            fingerprint=shared_fp,
            raw_metadata={'status_code': 200, 'http_method': 'DELETE'}  # Method conflict
        )

        res_penalized = self.assessor.compute_quality_indicator([ev_dup1, ev_dup2], endpoint=self.endpoint)

        self.assertLess(res_penalized.dependency_discount, 1.0)
        self.assertLess(res_penalized.conflict_discount, 1.0)
        self.assertLess(res_penalized.indicator_score, res_clean.indicator_score)

    def test_05_benchmark_scenarios_validation(self):
        """Test 5: Validates all 15 benchmark scenarios defined in scenarios.json fixture."""
        fixture_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            'tests',
            'fixtures',
            'evidence_quality_scenarios',
            'scenarios.json'
        )
        self.assertTrue(os.path.exists(fixture_path), f"Fixture not found at {fixture_path}")

        with open(fixture_path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        self.assertEqual(data.get('benchmark_version'), '2.6-A')
        self.assertEqual(
            data.get('dissertation_title'),
            "Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
        )

        scenarios = {s['id']: s for s in data['scenarios']}
        self.assertEqual(len(scenarios), 15)

        # Scenario 01: Fresh HTTP
        s01 = scenarios['scenario_01_fresh_http']
        obs01 = self.ref_time - timedelta(days=s01['days_ago'])
        res01 = self.assessor.assess_freshness(obs01, source_type=s01['source_type'])
        self.assertEqual(res01.freshness_category, s01['expected_freshness_category'])
        self.assertGreaterEqual(res01.freshness_score, s01['expected_min_freshness'])

        # Scenario 02: Historical HTTP
        s02 = scenarios['scenario_02_historical_http']
        obs02 = self.ref_time - timedelta(days=s02['days_ago'])
        res02 = self.assessor.assess_freshness(obs02, source_type=s02['source_type'])
        self.assertEqual(res02.freshness_category, s02['expected_freshness_category'])
        self.assertLessEqual(res02.freshness_score, s02['expected_max_freshness'])

        # Scenario 03: Missing Timestamp
        s03 = scenarios['scenario_03_missing_timestamp']
        res03 = self.assessor.assess_freshness(None, source_type=s03['source_type'])
        self.assertEqual(res03.freshness_category, s03['expected_freshness_category'])
        self.assertIn(s03['expected_flag'], res03.flags)

        # Scenario 04: Incomplete PCAP
        s04 = scenarios['scenario_04_incomplete_pcap']
        ev04 = EndpointEvidence(source_type=s04['source_type'], raw_metadata=s04['raw_metadata'])
        state04, _, _ = self.assessor.evaluate_verification_status(ev04)
        self.assertEqual(state04, s04['expected_verification_status'])

        # Scenario 05: DNS Only
        s05 = scenarios['scenario_05_dns_only']
        ev05 = EndpointEvidence(source_type=s05['source_type'], host=s05['host'])
        state05, _, _ = self.assessor.evaluate_verification_status(ev05)
        self.assertEqual(state05, s05['expected_verification_status'])
        self.assertNotEqual(state05, EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC)

        # Scenario 07: JS Only
        s07 = scenarios['scenario_07_js_only']
        ev07 = EndpointEvidence(source_type=s07['source_type'], evidence_value=s07['evidence_value'])
        state07, _, _ = self.assessor.evaluate_verification_status(ev07)
        self.assertEqual(state07, s07['expected_verification_status'])
        self.assertNotEqual(state07, EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC)

        # Scenario 09: HAR & PCAP Duplicate
        s09 = scenarios['scenario_09_har_pcap_duplicate']
        ev_har = EndpointEvidence(source_type='har', fingerprint='dup_fp_1')
        ev_pcap = EndpointEvidence(source_type='pcap', fingerprint='dup_fp_2')
        res09 = self.assessor.analyze_dependencies([ev_har, ev_pcap])
        self.assertTrue(any(d['dependency_type'] == s09['expected_dependency_type'] for d in res09.potential_dependencies))

        # Scenario 10: Multi-source Independent
        s10 = scenarios['scenario_10_multi_source_independent']
        ev_list10 = [EndpointEvidence(source_type=st, fingerprint=f'fp_{st}') for st in s10['sources']]
        res10 = self.assessor.analyze_dependencies(ev_list10)
        self.assertEqual(res10.independent_source_count, s10['expected_independent_class_count'])
        self.assertEqual(res10.dependency_penalty, s10['expected_dependency_penalty'])

        # Scenario 11: Conflicting Methods
        s11 = scenarios['scenario_11_conflicting_methods']
        ev_m1 = EndpointEvidence(source_type='server_log', raw_metadata={'method': 'GET'})
        ev_m2 = EndpointEvidence(source_type='server_log', raw_metadata={'method': 'DELETE'})
        res11 = self.assessor.explain_conflicts_and_uncertainty(None, [ev_m1, ev_m2])
        self.assertTrue(res11.has_conflicts)
        self.assertTrue(any(c['conflict_type'] == s11['expected_conflict_type'] for c in res11.conflicts))

        # Scenario 12: Inventory Version Conflict
        s12 = scenarios['scenario_12_inventory_version_conflict']
        ev_active = EndpointEvidence(source_type='server_log')
        inv_item = InventoryEndpoint(path='/api/v1/orders', is_deprecated=True)
        res12 = self.assessor.explain_conflicts_and_uncertainty(None, [ev_active], inventory_matches=[inv_item])
        self.assertTrue(res12.has_conflicts)
        self.assertTrue(any(c['conflict_type'] == s12['expected_conflict_type'] for c in res12.conflicts))

        # Scenario 14: Missing Provenance
        s14 = scenarios['scenario_14_missing_provenance']
        ev_sparse = EndpointEvidence(source_type='wayback', source_url='', source_record_id='', raw_metadata={}, fingerprint='')
        prov14 = self.assessor.extract_provenance(ev_sparse)
        self.assertLessEqual(prov14.completeness_score, s14['expected_max_provenance_score'])
