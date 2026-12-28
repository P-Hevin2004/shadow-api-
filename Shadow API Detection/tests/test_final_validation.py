"""
ShadowHunter — Mandatory Integration Tests Suite (Tests A through Z)
====================================================================
Comprehensive validation of lifecycle classification logic, verification status,
comparative probability outputs, and inventory governance.

Approved Dissertation Title:
Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods
"""

import json
from unittest.mock import patch, MagicMock
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
import requests

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    RiskAssessment,
    EndpointEvidence,
    ApiInventory,
    InventoryEndpoint,
)
from scanner.modules.endpoint_classifier import (
    classify_endpoint_lifecycle,
    build_inventory_index,
    preview_reclassify_scan_endpoints,
    reclassify_scan_endpoints,
    normalize_api_route,
)
from scanner.modules.endpoint_verifier import (
    evaluate_http_response,
    probe_endpoint_safely,
)
from scanner.modules.eval_metrics import (
    compute_brier_score,
    compute_expected_calibration_error,
)


class FinalValidationIntegrationTests(TestCase):
    """Executes the 15 required validation test cases (A through O)."""

    def setUp(self):
        self.user = User.objects.create_user(username='test_analyst', password='ValidPassword123!', is_staff=True)
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.enterprise.test',
            status='completed',
            total_apis_found=4
        )
        self.client = Client()
        self.client.login(username='test_analyst', password='ValidPassword123!')

        # Set up a canonical approved API inventory for api.enterprise.test
        self.inventory = ApiInventory.objects.create(
            scan=self.scan,
            name='Enterprise Core Spec',
            version='2.4.0',
            spec_type='openapi_v3',
            target_domain='api.enterprise.test'
        )
        self.inv_reg_route = InventoryEndpoint.objects.create(
            inventory=self.inventory,
            path='/api/v1/users/{id}',
            normalized_path=normalize_api_route('/api/v1/users/{id}'),
            http_method='GET',
            is_deprecated=False
        )
        self.inv_dep_route = InventoryEndpoint.objects.create(
            inventory=self.inventory,
            path='/api/v1/legacy/export',
            normalized_path=normalize_api_route('/api/v1/legacy/export'),
            http_method='GET',
            is_deprecated=True
        )

    # ─────────────────────────────────────────────────────────────
    # Test A: Active endpoint matching current inventory -> REGISTERED_API
    # ─────────────────────────────────────────────────────────────
    def test_a_active_endpoint_matching_current_inventory(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/users/42',
            path='/api/v1/users/42',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='traffic_probe',
            verification_status='CONFIRMED_ACTIVE',
            quality_scores={'verification': 1.0}
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'REGISTERED_API')
        self.assertIn("verified as active", expl)
        self.assertIn("matches approved inventory", expl)

    # ─────────────────────────────────────────────────────────────
    # Test B: Active endpoint absent from inventory -> SHADOW_API
    # ─────────────────────────────────────────────────────────────
    def test_b_active_endpoint_absent_from_inventory(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/internal/admin_debug',
            path='/api/v1/internal/admin_debug',
            http_method='POST',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='traffic_probe',
            verification_status='CONFIRMED_ACTIVE',
            quality_scores={'verification': 1.0}
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'SHADOW_API')
        self.assertIn("did not match approved inventory", expl)
        self.assertIn("no historical deprecation record", expl)

    # ─────────────────────────────────────────────────────────────
    # Test C: Active endpoint explicitly deprecated -> ZOMBIE_API
    # ─────────────────────────────────────────────────────────────
    def test_c_active_endpoint_explicitly_deprecated(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/legacy/export',
            path='/api/v1/legacy/export',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='traffic_probe',
            verification_status='CONFIRMED_ACTIVE',
            quality_scores={'verification': 1.0}
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'ZOMBIE_API')
        self.assertIn("marked deprecated", expl)
        self.assertIn("subsequently verified as active", expl)

    # ─────────────────────────────────────────────────────────────
    # Test D: Historical-only endpoint -> UNVERIFIED_CANDIDATE
    # ─────────────────────────────────────────────────────────────
    def test_d_historical_only_endpoint_remains_unverified_candidate(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v0/archived_route',
            path='/api/v0/archived_route',
            http_method='GET',
            source='wayback',
            is_active=None,
            verification_status='UNVERIFIED',
            response_code=None
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='wayback',
            verification_status='UNVERIFIED',
            quality_scores={'freshness': 0.20, 'verification': 0.0}
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'UNVERIFIED_CANDIDATE')
        self.assertIn("only historical evidence was available", expl)

    # ─────────────────────────────────────────────────────────────
    # Test E: Active endpoint with missing inventory -> UNVERIFIED_CANDIDATE
    # ─────────────────────────────────────────────────────────────
    def test_e_active_endpoint_with_missing_inventory_baseline(self):
        other_scan = ScanTarget.objects.create(
            user=self.user,
            domain='unregistered.domain.test',
            status='completed'
        )
        ep = DiscoveredEndpoint.objects.create(
            scan=other_scan,
            url='https://unregistered.domain.test/api/v1/payment',
            path='/api/v1/payment',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=other_scan,
            source_type='traffic_probe',
            verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=other_scan, domain='unregistered.domain.test')
        self.assertFalse(has_inv)

        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)
        self.assertEqual(cat, 'UNVERIFIED_CANDIDATE')
        self.assertTrue(
            "no approved api inventory specification" in expl.lower() or
            "baseline" in expl.lower()
        )

    # ─────────────────────────────────────────────────────────────
    # Test F: Generic 404 response -> INACTIVE (not active)
    # ─────────────────────────────────────────────────────────────
    def test_f_generic_404_response_evaluated_as_inactive(self):
        details = evaluate_http_response(
            status_code=404,
            headers={'content-type': 'text/html'},
            body='<html><body><h1>404 Not Found</h1></body></html>'
        )
        self.assertEqual(details['status'], 'INACTIVE')
        self.assertFalse(details['route_specific_evidence'])
        self.assertEqual(details['status_code'], 404)

    # ─────────────────────────────────────────────────────────────
    # Test G: Generic 500 response -> AMBIGUOUS (not confirmed active)
    # ─────────────────────────────────────────────────────────────
    def test_g_generic_500_response_evaluated_as_ambiguous(self):
        details = evaluate_http_response(
            status_code=500,
            headers={'content-type': 'text/html'},
            body='<html><body>Internal Server Error</body></html>'
        )
        self.assertEqual(details['status'], 'AMBIGUOUS')
        self.assertTrue(details['is_generic_error'])
        self.assertIn('500', details['explanation'])

    # ─────────────────────────────────────────────────────────────
    # Test H: 401/403 with route-specific evidence -> CONFIRMED/LIKELY ACTIVE
    # ─────────────────────────────────────────────────────────────
    def test_h_auth_challenge_with_route_evidence_is_active(self):
        details = evaluate_http_response(
            status_code=401,
            headers={
                'content-type': 'application/json',
                'www-authenticate': 'Bearer realm="api.enterprise.test", error="invalid_token"'
            },
            body='{"error": "unauthorized", "message": "Missing bearer token", "endpoint": "/api/v1/secure"}'
        )
        self.assertIn(details['status'], ['CONFIRMED_ACTIVE', 'LIKELY_ACTIVE'])
        self.assertTrue(details['route_specific_evidence'])

    # ─────────────────────────────────────────────────────────────
    # Test I: Timeout -> UNVERIFIED (must not be confused with inactive)
    # ─────────────────────────────────────────────────────────────
    def test_i_timeout_must_be_unverified_not_inactive(self):
        timeout_err = requests.exceptions.Timeout("ReadTimeout: probe connection timed out")
        with patch('requests.Session.head', side_effect=timeout_err):
            with patch('requests.Session.options', side_effect=timeout_err):
                with patch('requests.Session.get', side_effect=timeout_err):
                    res = probe_endpoint_safely('https://api.enterprise.test/api/slow')
                    self.assertEqual(res['status'], 'UNVERIFIED')
                    self.assertIsNone(res['status_code'])
                    self.assertIn("timed out", res['explanation'].lower())

    # ─────────────────────────────────────────────────────────────
    # Test J: Endpoint outside inventory host scope -> UNVERIFIED_CANDIDATE (not Shadow)
    # ─────────────────────────────────────────────────────────────
    def test_j_endpoint_outside_host_scope_does_not_match(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://auth.enterprise.test/api/v1/users/99',
            path='/api/v1/users/99',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='traffic_probe',
            verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        # Endpoints outside declared scope must not be treated as a negative authorization result
        self.assertEqual(cat, 'UNVERIFIED_CANDIDATE')
        self.assertIn("outside the declared scope", expl)
        self.assertIn("auth.enterprise.test", expl)

    # ─────────────────────────────────────────────────────────────
    # Test K: Different HTTP method -> no false inventory match
    # ─────────────────────────────────────────────────────────────
    def test_k_different_http_method_does_not_match_inventory(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/users/99',
            path='/api/v1/users/99',
            http_method='DELETE',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=204
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='traffic_probe',
            verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'SHADOW_API')

    # ─────────────────────────────────────────────────────────────
    # Test L: Bayesian posterior & DS BetP as primary comparable probabilities
    # ─────────────────────────────────────────────────────────────
    def test_l_bayesian_posterior_and_ds_betp_comparability(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/comparable',
            path='/api/v1/comparable',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE'
        )
        ra = RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=ep,
            confidence_score=78.5,     # 78.5% Bayesian posterior
            ds_confidence_score=72.0,  # 72.0% DS BetP
            ds_belief=0.65,
            ds_plausibility=0.85,
            ds_uncertainty=0.14,
            ds_conflict_k=0.08,
            bayesian_log_odds=1.295
        )

        # Check properties
        self.assertAlmostEqual(ra.bayesian_prob, 0.785, places=3)
        self.assertAlmostEqual(ra.ds_pignistic_prob, 0.720, places=3)
        self.assertAlmostEqual(ra.ds_belief_prob, 0.65, places=2)
        self.assertAlmostEqual(ra.ds_plausibility_prob, 0.85, places=2)

        # Check API endpoint returns both primary comparable probabilities
        response = self.client.get(reverse('scanner:endpoint_details_api', args=[ep.id]))
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertIn('fusion', data)
        self.assertIn('p_shadow_evidence', data['fusion']['bayesian'])
        self.assertIn('betp_shadow', data['fusion']['dempster_shafer'])
        self.assertAlmostEqual(data['fusion']['bayesian']['p_shadow_evidence'], 0.785, places=2)
        self.assertAlmostEqual(data['fusion']['dempster_shafer']['betp_shadow'], 0.720, places=2)

    # ─────────────────────────────────────────────────────────────
    # Test M: Brier Score & ECE use declared comparable probability values
    # ─────────────────────────────────────────────────────────────
    def test_m_calibration_metrics_use_declared_probabilities(self):
        probs = [0.85, 0.90, 0.20, 0.10]
        gt = [
            {'is_shadow': True},
            {'is_shadow': True},
            {'is_shadow': False},
            {'is_shadow': False},
        ]
        brier = compute_brier_score(probs, gt)
        ece = compute_expected_calibration_error(probs, gt, n_bins=5)

        self.assertGreaterEqual(brier, 0.0)
        self.assertLessEqual(brier, 1.0)
        self.assertGreaterEqual(ece, 0.0)
        self.assertLessEqual(ece, 1.0)
        self.assertLess(brier, 0.05)

    # ─────────────────────────────────────────────────────────────
    # Test N: Bulk reclassification preview and final results agree
    # ─────────────────────────────────────────────────────────────
    def test_n_reclassification_preview_and_final_results_agree(self):
        ep1 = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/users/10',
            path='/api/v1/users/10',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE'
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep1, lifecycle_category='UNVERIFIED_CANDIDATE')

        ep2 = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/unknown_route',
            path='/api/v1/unknown_route',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE'
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep2, lifecycle_category='UNVERIFIED_CANDIDATE')

        preview = preview_reclassify_scan_endpoints(self.scan)
        preview_counts = preview['counts']

        final_counts = reclassify_scan_endpoints(self.scan)

        self.assertEqual(preview_counts, final_counts)
        self.assertEqual(preview_counts['REGISTERED_API'], final_counts['REGISTERED_API'])
        self.assertEqual(preview_counts['SHADOW_API'], final_counts['SHADOW_API'])
        self.assertEqual(preview_counts['ZOMBIE_API'], final_counts['ZOMBIE_API'])
        self.assertEqual(preview_counts['UNVERIFIED_CANDIDATE'], final_counts['UNVERIFIED_CANDIDATE'])

    # ─────────────────────────────────────────────────────────────
    # Test O: Dashboard classification counts equal unique endpoint records
    # ─────────────────────────────────────────────────────────────
    def test_o_dashboard_classification_counts_sum_to_total_endpoints(self):
        ep_reg = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/users/1',
            path='/api/v1/users/1',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE'
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep_reg)

        ep_shd = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/unlisted',
            path='/api/v1/unlisted',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE'
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep_shd)

        ep_zmb = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/legacy/export',
            path='/api/v1/legacy/export',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE'
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep_zmb)

        ep_can = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/unverified_route',
            path='/api/v1/unverified_route',
            http_method='GET',
            source='wayback',
            is_active=None,
            verification_status='UNVERIFIED'
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep_can)

        total_eps = DiscoveredEndpoint.objects.filter(scan=self.scan).count()
        reclassify_scan_endpoints(self.scan)

        registered = RiskAssessment.objects.filter(scan=self.scan, lifecycle_category='REGISTERED_API').count()
        shadow = RiskAssessment.objects.filter(scan=self.scan, lifecycle_category='SHADOW_API').count()
        zombie = RiskAssessment.objects.filter(scan=self.scan, lifecycle_category='ZOMBIE_API').count()
        candidate = RiskAssessment.objects.filter(scan=self.scan, lifecycle_category='UNVERIFIED_CANDIDATE').count()

        sum_categories = registered + shadow + zombie + candidate
        self.assertEqual(sum_categories, total_eps)
        self.assertEqual(sum_categories, DiscoveredEndpoint.objects.filter(scan=self.scan).count())

    # ─────────────────────────────────────────────────────────────
    # Test P: HTTP method mismatch for POST route probed via HEAD -> represents method uncertainty
    # ─────────────────────────────────────────────────────────────
    def test_p_http_method_mismatch_represented_as_method_uncertainty(self):
        details = evaluate_http_response(
            status_code=200,
            headers={'content-type': 'application/json'},
            body='{"status": "ok"}',
            url='https://api.enterprise.test/api/v1/users',
            discovered_method='POST',
            probe_method='HEAD'
        )
        self.assertEqual(details['status'], 'LIKELY_ACTIVE')
        self.assertFalse(details['method_confirmed'])
        self.assertTrue(details['route_specific_evidence'])
        self.assertEqual(details['discovered_method'], 'POST')
        self.assertEqual(details['probe_method'], 'HEAD')
        self.assertIn("method-level verification remains uncertain", details['explanation'])

    # ─────────────────────────────────────────────────────────────
    # Test Q: OPTIONS probe returning Allow: POST confirms POST method non-mutatingly
    # ─────────────────────────────────────────────────────────────
    def test_q_options_probe_with_allow_confirms_mutating_method_safely(self):
        details = evaluate_http_response(
            status_code=200,
            headers={'content-type': 'application/json', 'allow': 'POST, OPTIONS'},
            body='',
            url='https://api.enterprise.test/api/v1/users',
            discovered_method='POST',
            probe_method='OPTIONS'
        )
        self.assertEqual(details['status'], 'CONFIRMED_ACTIVE')
        self.assertTrue(details['method_confirmed'])
        self.assertTrue(details['route_specific_evidence'])
        self.assertEqual(details['discovered_method'], 'POST')
        self.assertEqual(details['probe_method'], 'OPTIONS')
        self.assertIn("Allow header", details['explanation'])

    # ─────────────────────────────────────────────────────────────
    # Test R: Generic authentication middleware response -> AMBIGUOUS (not confirmed active)
    # ─────────────────────────────────────────────────────────────
    def test_r_generic_auth_middleware_response_evaluated_as_ambiguous(self):
        details = evaluate_http_response(
            status_code=401,
            headers={'content-type': 'text/html'},
            body='<html><head><title>401 Authorization Required</title></head><body><h1>Login</h1></body></html>',
            discovered_method='GET',
            probe_method='HEAD'
        )
        self.assertEqual(details['status'], 'AMBIGUOUS')
        self.assertTrue(details['is_generic_error'])
        self.assertFalse(details['route_specific_evidence'])
        self.assertFalse(details['method_confirmed'])
        self.assertIn("generic perimeter or authentication middleware", details['explanation'])

    # ─────────────────────────────────────────────────────────────
    # Test S: Situation B Zombie API — previously documented in v1.0, removed in active v2.0
    # ─────────────────────────────────────────────────────────────
    def test_s_situation_b_retired_historical_route_classified_as_zombie(self):
        from django.utils import timezone
        import datetime
        t_past = timezone.now() - datetime.timedelta(days=30)
        t_now = timezone.now()

        # Prior inventory v1.0 (imported in the past) containing legacy route
        inv_v1 = ApiInventory.objects.create(
            name='Enterprise Service API',
            version='1.0',
            spec_type='openapi_v3',
            target_domain='api.enterprise.test',
            imported_at=t_past
        )
        InventoryEndpoint.objects.create(
            inventory=inv_v1,
            path='/api/v1/legacy_analytics',
            http_method='GET',
            is_deprecated=False
        )

        # Active inventory v2.0 (imported now) which removed the legacy route
        inv_v2 = ApiInventory.objects.create(
            name='Enterprise Service API',
            version='2.0',
            spec_type='openapi_v3',
            target_domain='api.enterprise.test',
            imported_at=t_now
        )
        InventoryEndpoint.objects.create(
            inventory=inv_v2,
            path='/api/v2/new_analytics',
            http_method='GET',
            is_deprecated=False
        )

        # Endpoint discovered and verified active on production host
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/legacy_analytics',
            path='/api/v1/legacy_analytics',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='active_probe',
            verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'ZOMBIE_API')
        self.assertIn("Situation B: Retired Historical Route", expl)
        self.assertIn("Enterprise Service API", expl)
        self.assertIn("1.0", expl)

    # ─────────────────────────────────────────────────────────────
    # Test T: Situation C Shadow API — active endpoint never documented in any inventory
    # ─────────────────────────────────────────────────────────────
    def test_t_situation_c_never_documented_route_classified_as_shadow(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/untracked_secret_debug',
            path='/api/v1/untracked_secret_debug',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='active_probe',
            verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'SHADOW_API')
        self.assertIn("Situation C: Never Documented", expl)
        self.assertIn("no historical deprecation record", expl)

    # ─────────────────────────────────────────────────────────────
    # Test U: Exact hostname scope match -> active missing route is SHADOW_API
    # ─────────────────────────────────────────────────────────────
    def test_u_exact_hostname_scope_match_classified_as_shadow(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/undocumented_route',
            path='/api/v1/undocumented_route',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(
            endpoint=ep,
            scan=self.scan,
            source_type='active_probe',
            verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'SHADOW_API')
        self.assertIn("Situation C: Never Documented", expl)
        self.assertIn("in the available current and historical approved API inventory versions", expl)

    # ─────────────────────────────────────────────────────────────
    # Test V: Subdomain scope rules
    # ─────────────────────────────────────────────────────────────
    def test_v_subdomain_scope_rules(self):
        inv_parent = ApiInventory.objects.create(
            name='Enterprise Global Spec',
            version='1.0',
            spec_type='openapi_v3',
            target_domain='enterprise.test'
        )
        InventoryEndpoint.objects.create(
            inventory=inv_parent,
            path='/api/v1/authorized_global',
            http_method='GET',
            is_deprecated=False
        )

        # Endpoint 1: subdomain 'api.enterprise.test' matches parent scope 'enterprise.test'
        ep_sub = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.enterprise.test/api/v1/rogue_endpoint',
            path='/api/v1/rogue_endpoint',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev1 = EndpointEvidence.objects.create(endpoint=ep_sub, scan=self.scan, source_type='active_probe', verification_status='CONFIRMED_ACTIVE')

        # Endpoint 2: unrelated domain 'external.com' does NOT match 'enterprise.test'
        ep_unrelated = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://external.com/api/v1/rogue_endpoint',
            path='/api/v1/rogue_endpoint',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev2 = EndpointEvidence.objects.create(endpoint=ep_unrelated, scan=self.scan, source_type='active_probe', verification_status='CONFIRMED_ACTIVE' )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='enterprise.test')

        cat_sub, expl_sub = classify_endpoint_lifecycle(ep_sub, [ev1], reg_inv, dep_cat, has_inventory_baseline=has_inv)
        cat_unrel, expl_unrel = classify_endpoint_lifecycle(ep_unrelated, [ev2], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat_sub, 'SHADOW_API')
        self.assertEqual(cat_unrel, 'UNVERIFIED_CANDIDATE')
        self.assertIn("outside the declared scope", expl_unrel)

    # ─────────────────────────────────────────────────────────────
    # Test W: Unrelated hostname must not receive negative authorization verdict
    # ─────────────────────────────────────────────────────────────
    def test_w_unrelated_hostname_remains_unverified_candidate(self):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://partner-portal.othercorp.com/api/v1/feed',
            path='/api/v1/feed',
            http_method='GET',
            source='wayback',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200
        )
        ev = EndpointEvidence.objects.create(endpoint=ep, scan=self.scan, source_type='active_probe', verification_status='CONFIRMED_ACTIVE')

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='api.enterprise.test')
        cat, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'UNVERIFIED_CANDIDATE')
        self.assertIn("outside the declared scope", expl)

    # ─────────────────────────────────────────────────────────────
    # Test X: Multiple inventory scopes accurately partitioned
    # ─────────────────────────────────────────────────────────────
    def test_x_multiple_inventory_scopes_partitioned_accurately(self):
        inv1 = ApiInventory.objects.create(
            scan=self.scan, name='Orders Spec', version='1.0', spec_type='openapi_v3', target_domain='orders.corp.test'
        )
        InventoryEndpoint.objects.create(inventory=inv1, path='/api/v1/orders', http_method='GET', is_deprecated=False)

        inv2 = ApiInventory.objects.create(
            scan=self.scan, name='Billing Spec', version='1.0', spec_type='openapi_v3', target_domain='billing.corp.test'
        )
        InventoryEndpoint.objects.create(inventory=inv2, path='/api/v1/invoices', http_method='GET', is_deprecated=False)

        # ep_orders: missing route on orders.corp.test
        ep_orders = DiscoveredEndpoint.objects.create(
            scan=self.scan, url='https://orders.corp.test/api/v1/refunds', path='/api/v1/refunds',
            http_method='GET', source='wayback', is_active=True, verification_status='CONFIRMED_ACTIVE'
        )
        # ep_billing: matching route on billing.corp.test
        ep_billing = DiscoveredEndpoint.objects.create(
            scan=self.scan, url='https://billing.corp.test/api/v1/invoices', path='/api/v1/invoices',
            http_method='GET', source='wayback', is_active=True, verification_status='CONFIRMED_ACTIVE'
        )
        # ep_analytics: outside scope of both
        ep_analytics = DiscoveredEndpoint.objects.create(
            scan=self.scan, url='https://analytics.corp.test/api/v1/metrics', path='/api/v1/metrics',
            http_method='GET', source='wayback', is_active=True, verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='')

        cat_o, _ = classify_endpoint_lifecycle(ep_orders, [], reg_inv, dep_cat, has_inventory_baseline=has_inv)
        cat_b, _ = classify_endpoint_lifecycle(ep_billing, [], reg_inv, dep_cat, has_inventory_baseline=has_inv)
        cat_a, expl_a = classify_endpoint_lifecycle(ep_analytics, [], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat_o, 'SHADOW_API')
        self.assertEqual(cat_b, 'REGISTERED_API')
        self.assertEqual(cat_a, 'UNVERIFIED_CANDIDATE')
        self.assertIn("outside the declared scope", expl_a)

    # ─────────────────────────────────────────────────────────────
    # Test Y: Incomplete inventory baseline (0 endpoints) -> UNVERIFIED_CANDIDATE
    # ─────────────────────────────────────────────────────────────
    def test_y_incomplete_inventory_baseline_remains_candidate(self):
        scan_empty = ScanTarget.objects.create(
            user=self.user, domain='incomplete.corp.test', status='completed'
        )
        inv_empty = ApiInventory.objects.create(
            scan=scan_empty, name='Incomplete Spec', version='0.1', spec_type='openapi_v3',
            target_domain='incomplete.corp.test', endpoint_count=0
        )
        ep = DiscoveredEndpoint.objects.create(
            scan=scan_empty, url='https://incomplete.corp.test/api/v1/any', path='/api/v1/any',
            http_method='GET', source='wayback', is_active=True, verification_status='CONFIRMED_ACTIVE'
        )

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=scan_empty, domain='incomplete.corp.test')
        self.assertFalse(has_inv)
        cat, expl = classify_endpoint_lifecycle(ep, [], reg_inv, dep_cat, has_inventory_baseline=has_inv)

        self.assertEqual(cat, 'UNVERIFIED_CANDIDATE')
        self.assertIn("no approved API inventory specification has been imported", expl)

    # ─────────────────────────────────────────────────────────────
    # Test Z: Inventory that failed validation -> error returned, endpoints remain CANDIDATE
    # ─────────────────────────────────────────────────────────────
    def test_z_inventory_failed_validation_remains_candidate(self):
        from scanner.modules.endpoint_classifier import import_inventory_from_raw
        inv, err = import_inventory_from_raw(
            raw_content='invalid: yaml: [syntax error: ',
            target_domain='corrupt.corp.test'
        )
        self.assertIsNone(inv)
        self.assertIsNotNone(err)
        self.assertIn("Failed to parse", err)

        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan, url='https://corrupt.corp.test/api/v1/test', path='/api/v1/test',
            http_method='GET', source='wayback', is_active=True, verification_status='CONFIRMED_ACTIVE'
        )
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain='corrupt.corp.test')
        cat, expl = classify_endpoint_lifecycle(ep, [], reg_inv, dep_cat, has_inventory_baseline=has_inv)
        self.assertEqual(cat, 'UNVERIFIED_CANDIDATE')
