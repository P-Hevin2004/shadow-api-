import json
import yaml
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.urls import reverse
from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    RiskAssessment,
    EndpointEvidence,
    ApiInventory,
    InventoryEndpoint
)
from scanner.modules.endpoint_classifier import (
    normalize_api_route,
    import_inventory_from_raw,
    build_inventory_index,
    classify_endpoint_lifecycle,
    compare_inventory_versions,
    reclassify_scan_endpoints
)
from scanner.modules.evidence_fusion import fuse_evidence as fuse_bayesian, fuse_bayesian_log_odds
from scanner.modules.evidence_fusion_ds import fuse_evidence as fuse_ds, fuse_ds_detailed


class LifecyclePipelineIntegrationTest(TestCase):
    """
    End-to-end integration test suite verifying API lifecycle classification,
    OpenAPI specification ingestion, Bayesian & Dempster-Shafer evidential fusion,
    and dashboard consistency invariants.
    """

    def setUp(self):
        self.user = User.objects.create_user(username='security_analyst', password='ValidPassword123!')
        self.client = Client()
        self.client.login(username='security_analyst', password='ValidPassword123!')

        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.enterprise.internal',
            status='completed',
            total_apis_found=4
        )

        # Sample OpenAPI 3.0 specification
        self.sample_openapi_json = json.dumps({
            "openapi": "3.0.0",
            "info": {
                "title": "Enterprise Core API",
                "version": "2.1.0"
            },
            "servers": [{"url": "https://api.enterprise.internal"}],
            "paths": {
                "/api/v1/orders/{orderId}": {
                    "get": {
                        "summary": "Retrieve order by ID",
                        "deprecated": False
                    }
                },
                "/api/v1/legacy/auth": {
                    "get": {
                        "summary": "Deprecated legacy authentication endpoint",
                        "deprecated": True
                    }
                }
            }
        })

    def test_case_a_registered_api_classification(self):
        """
        Test Case A: Registered API
        Endpoint exists in approved inventory, active in production, not deprecated -> REGISTERED_API.
        """
        inv, err = import_inventory_from_raw(
            self.sample_openapi_json,
            inventory_name="Enterprise Spec",
            target_domain="api.enterprise.internal",
            scan=self.scan
        )
        self.assertIsNone(err)
        self.assertIsNotNone(inv)

        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/orders/10492',
            url='https://api.enterprise.internal/api/v1/orders/10492',
            http_method='GET',
            source='wayback',
            is_active=True,
            response_code=200
        )

        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            source_type='wayback',
            evidence_type='historical_archive',
            verification_status='ACTIVE_CONFIRMED',
            query_status='SUCCESS_WITH_RESULTS',
            fingerprint='fp_case_a_reg'
        )

        reg_inv, dep_inv, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        category, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_inv, has_inventory_baseline=has_inv)

        self.assertEqual(category, 'REGISTERED_API')
        self.assertIn('Enterprise Spec', expl)

    def test_case_b_shadow_api_classification(self):
        """
        Test Case B: Shadow API
        Endpoint absent from approved inventory, active in production -> SHADOW_API.
        """
        import_inventory_from_raw(
            self.sample_openapi_json,
            inventory_name="Enterprise Spec",
            target_domain="api.enterprise.internal",
            scan=self.scan
        )

        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/admin/internal/debug-console',
            url='https://api.enterprise.internal/admin/internal/debug-console',
            http_method='POST',
            source='javascript',
            is_active=True,
            response_code=200
        )

        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            source_type='javascript',
            evidence_type='client_script_reference',
            verification_status='ACTIVE_CONFIRMED',
            query_status='SUCCESS_WITH_RESULTS',
            fingerprint='fp_case_b_shadow'
        )

        reg_inv, dep_inv, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        category, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_inv, has_inventory_baseline=has_inv)

        self.assertEqual(category, 'SHADOW_API')
        self.assertIn('absent from all approved', expl.lower())

    def test_case_c_zombie_api_classification(self):
        """
        Test Case C: Zombie API
        Endpoint present in inventory but marked deprecated, active in production -> ZOMBIE_API.
        """
        import_inventory_from_raw(
            self.sample_openapi_json,
            inventory_name="Enterprise Spec",
            target_domain="api.enterprise.internal",
            scan=self.scan
        )

        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/legacy/auth',
            url='https://api.enterprise.internal/api/v1/legacy/auth',
            http_method='GET',
            source='ct_logs',
            is_active=True,
            response_code=200
        )

        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            source_type='ct_logs',
            evidence_type='certificate_sans',
            verification_status='ACTIVE_CONFIRMED',
            query_status='SUCCESS_WITH_RESULTS',
            fingerprint='fp_case_c_zombie'
        )

        reg_inv, dep_inv, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        category, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_inv, has_inventory_baseline=has_inv)

        self.assertEqual(category, 'ZOMBIE_API')
        self.assertIn('deprecated', expl.lower())

    def test_case_d_historical_unverified_candidate(self):
        """
        Test Case D: Historical Candidate
        Historical archive sighting only, not verified active -> UNVERIFIED_CANDIDATE.
        """
        import_inventory_from_raw(
            self.sample_openapi_json,
            inventory_name="Enterprise Spec",
            target_domain="api.enterprise.internal",
            scan=self.scan
        )

        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/historical/archive-endpoint',
            url='https://api.enterprise.internal/api/v1/historical/archive-endpoint',
            http_method='GET',
            source='wayback',
            is_active=None,  # Not verified
            response_code=None
        )

        ev = EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            source_type='wayback',
            evidence_type='historical_archive',
            verification_status='UNCHECKED',
            query_status='SUCCESS_WITH_RESULTS',
            fingerprint='fp_case_d_candidate'
        )

        reg_inv, dep_inv, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        category, expl = classify_endpoint_lifecycle(ep, [ev], reg_inv, dep_inv, has_inventory_baseline=has_inv)

        self.assertEqual(category, 'UNVERIFIED_CANDIDATE')
        self.assertIn('historical', expl.lower())

    def test_case_e_missing_inventory_behavior(self):
        """
        Test Case E: Missing Inventory Behavior
        When no inventory baseline exists in the database, all endpoints default to UNVERIFIED_CANDIDATE.
        """
        self.assertEqual(ApiInventory.objects.count(), 0)

        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            path='/api/v1/users',
            url='https://api.enterprise.internal/api/v1/users',
            http_method='GET',
            source='wayback',
            is_active=True,
            response_code=200
        )

        reg_inv, dep_inv, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        self.assertFalse(has_inv)

        category, expl = classify_endpoint_lifecycle(ep, [], reg_inv, dep_inv, has_inventory_baseline=has_inv)
        self.assertEqual(category, 'UNVERIFIED_CANDIDATE')
        self.assertIn('no approved api inventory specification', expl.lower())

    def test_case_f_missing_evidence_source_behavior(self):
        """
        Test Case F: Missing Evidence Source Behavior
        Fusion algorithms execute gracefully when sources are disabled, timed out, or missing.
        """
        evs = [
            {'source_type': 'wayback', 'confidence': 0.8, 'overall_q': 0.75, 'query_status': 'SUCCESS_WITH_RESULTS'},
            {'source_type': 'ct_logs', 'confidence': 0.0, 'overall_q': 0.0, 'query_status': 'SOURCE_DISABLED'}
        ]

        # Bayesian fusion should execute without error
        bayes_res = fuse_bayesian_log_odds(evs)
        self.assertIn('posterior', bayes_res)
        self.assertGreaterEqual(bayes_res['posterior'], 0.0)
        self.assertLessEqual(bayes_res['posterior'], 1.0)

        # Dempster-Shafer fusion should handle missing source with uncertainty preservation
        ds_res = fuse_ds_detailed(evs)
        self.assertIn('pignistic_probability', ds_res)
        self.assertIn('final_masses', ds_res)
        self.assertIn('U', ds_res['final_masses'])
        self.assertGreaterEqual(ds_res['final_masses']['U'], 0.0)

    def test_case_g_dashboard_invariant_and_views(self):
        """
        Test Case G: Dashboard Invariant & UI Consistency
        Verifies Total = Reg + Shadow + Zombie + Candidate, search, details API, and spec compare.
        """
        # 1. Setup inventory
        inv, _ = import_inventory_from_raw(
            self.sample_openapi_json,
            inventory_name="Enterprise Spec v2",
            target_domain="api.enterprise.internal",
            scan=self.scan
        )

        # 2. Create endpoints for each category
        ep_reg = DiscoveredEndpoint.objects.create(
            scan=self.scan, path='/api/v1/orders/100', url='https://api.enterprise.internal/api/v1/orders/100',
            http_method='GET', source='wayback', is_active=True, response_code=200
        )
        RiskAssessment.objects.create(
            scan=self.scan, endpoint=ep_reg, lifecycle_category='REGISTERED_API',
            risk_level='LOW', risk_score=20.0, confidence_score=15.0, ds_confidence_score=15.0
        )

        ep_shadow = DiscoveredEndpoint.objects.create(
            scan=self.scan, path='/internal/backdoor', url='https://api.enterprise.internal/internal/backdoor',
            http_method='POST', source='javascript', is_active=True, response_code=200
        )
        RiskAssessment.objects.create(
            scan=self.scan, endpoint=ep_shadow, lifecycle_category='SHADOW_API',
            risk_level='CRITICAL', risk_score=92.0, confidence_score=88.0, ds_confidence_score=85.0
        )

        ep_zombie = DiscoveredEndpoint.objects.create(
            scan=self.scan, path='/api/v1/legacy/auth', url='https://api.enterprise.internal/api/v1/legacy/auth',
            http_method='GET', source='ct_logs', is_active=True, response_code=200
        )
        RiskAssessment.objects.create(
            scan=self.scan, endpoint=ep_zombie, lifecycle_category='ZOMBIE_API',
            risk_level='HIGH', risk_score=75.0, confidence_score=80.0, ds_confidence_score=78.0
        )

        ep_cand = DiscoveredEndpoint.objects.create(
            scan=self.scan, path='/unverified/route', url='https://api.enterprise.internal/unverified/route',
            http_method='GET', source='wayback', is_active=None
        )
        RiskAssessment.objects.create(
            scan=self.scan, endpoint=ep_cand, lifecycle_category='UNVERIFIED_CANDIDATE',
            risk_level='LOW', risk_score=10.0, confidence_score=15.0, ds_confidence_score=15.0
        )

        # 3. Request dashboard view and verify Invariant: Total = Reg + Shadow + Zombie + Candidate
        resp = self.client.get(reverse('scanner:dashboard', args=[self.scan.id]))
        self.assertEqual(resp.status_code, 200)

        ctx = resp.context
        total = ctx['total_endpoints']
        reg = ctx['registered_count']
        shadow = ctx['shadow_count']
        zombie = ctx['zombie_count']
        cand = ctx['candidate_count']

        self.assertEqual(total, reg + shadow + zombie + cand)
        self.assertEqual(reg, 1)
        self.assertEqual(shadow, 1)
        self.assertEqual(zombie, 1)
        self.assertEqual(cand, 1)

        # 4. Test Search filter
        search_resp = self.client.get(reverse('scanner:dashboard', args=[self.scan.id]) + '?search=backdoor')
        self.assertEqual(search_resp.status_code, 200)
        self.assertEqual(search_resp.context['page_obj'].paginator.count, 1)

        # 5. Test Endpoint Details JSON API
        details_resp = self.client.get(reverse('scanner:endpoint_details_api', args=[ep_shadow.id]))
        self.assertEqual(details_resp.status_code, 200)
        data = details_resp.json()
        self.assertIn('endpoint', data)
        self.assertIn('lifecycle', data)
        self.assertIn('evidence', data)
        self.assertIn('fusion', data)
        self.assertIn('security_risk', data)
        self.assertEqual(data['lifecycle']['category'], 'SHADOW_API')
        self.assertEqual(data['security_risk']['risk_level'], 'CRITICAL')

        # 6. Test Inventory Comparison
        v2_yaml = """
openapi: "3.0.0"
info:
  title: "Enterprise Core API"
  version: "2.2.0"
paths:
  /api/v1/orders/{orderId}:
    get:
      summary: "Retrieve order"
      deprecated: true
  /api/v2/new-route:
    post:
      summary: "Brand new route"
"""
        inv_v2, _ = import_inventory_from_raw(v2_yaml, inventory_name="Enterprise Spec v2.2", scan=self.scan)
        diff = compare_inventory_versions(inv.id, inv_v2.id)
        self.assertIn('added_count', diff)
        self.assertEqual(diff['added_count'], 1)
        self.assertEqual(diff['newly_deprecated_count'], 1)

        # 7. Test reclassify_scan
        counts = reclassify_scan_endpoints(self.scan)
        self.assertEqual(counts['SHADOW_API'], 1)
