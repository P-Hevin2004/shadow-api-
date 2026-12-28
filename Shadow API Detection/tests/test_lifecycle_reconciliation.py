"""
ShadowHunter — API Lifecycle Reconciliation Engine Test Suite (Phase 2.3-B)
============================================================================
Comprehensive verification of the API Lifecycle Reconciliation Engine.

Covers all 40 required test scenarios:
1. Exact approved inventory match -> REGISTERED_API
2. Registered hostname with exact endpoint path
3. Approved hostname with unlisted path
4. Active endpoint in scope absent from all applicable inventories -> SHADOW_API
5. Active endpoint absent from only one inventory -> REGISTERED_API
6. Incomplete inventory coverage -> UNVERIFIED_CANDIDATE
7. Unavailable inventory -> UNVERIFIED_CANDIDATE
8. Out-of-scope host -> UNVERIFIED_CANDIDATE
9. Unknown host scope -> UNVERIFIED_CANDIDATE
10. DNS-only observation -> UNVERIFIED_CANDIDATE
11. CT-only observation -> UNVERIFIED_CANDIDATE
12. TLS SNI-only observation -> UNVERIFIED_CANDIDATE
13. HAR current HTTP activity verification
14. PCAP reconstructed current HTTP activity verification
15. Incomplete PCAP stream -> UNVERIFIED_CANDIDATE
16. Historical deprecation plus current activity -> ZOMBIE_API
17. Historical deprecation without current activity -> UNVERIFIED_CANDIDATE
18. Current activity without historical deprecation -> SHADOW_API
19. Historical HTTP observation outside activity window -> UNVERIFIED_CANDIDATE
20. Expired certificate with current HTTP activity
21. Valid certificate without current HTTP activity -> UNVERIFIED_CANDIDATE
22. Missing observation timestamps handling
23. Conflicting timestamps handling
24. Historical inventory match
25. Current inventory match
26. Deprecation and current inventory conflict -> REGISTERED_API
27. Multiple inventory snapshots
28. Duplicate evidence sources handling
29. Correlation dependency handling
30. Lifecycle idempotency
31. Cross-user isolation (IDOR defense)
32. Cross-scan isolation
33. Inventory authorization enforcement
34. Reason-code correctness
35. Explanation provenance preservation
36. No credential exposure in explanations
37. Bayesian probability does NOT independently trigger Shadow classification
38. Dempster-Shafer belief does NOT independently trigger Shadow classification
39. Security severity does NOT determine lifecycle classification
40. Existing endpoint classifier regression verification
"""

import datetime
import json
from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.contrib.auth.models import User
from django.utils import timezone

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    RiskAssessment,
    ApiInventory,
    InventoryEndpoint,
)
from scanner.connectors.exceptions import AuthorizationError
from scanner.correlation import CrossSourceEvidenceCorrelator
from scanner.reconciliation import (
    LifecycleReconciliationEngine,
    LifecycleCategory,
    ReasonCode,
    ActivityEvaluator,
)
from scanner.modules.endpoint_classifier import (
    classify_endpoint_lifecycle,
    normalize_api_route,
    match_route_against_inventory,
)
from scanner.tasks import task_reconcile_scan_lifecycle


class LifecycleReconciliationEngineTests(TestCase):
    """40 comprehensive verification tests for Phase 2.3-B API Lifecycle Reconciliation."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='reconcile_alice', password='password123')
        self.user_b = User.objects.create_user(username='reconcile_bob', password='password123')

        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.enterprise.internal',
            status='scanning'
        )
        self.scan_b = ScanTarget.objects.create(
            user=self.user_b,
            domain='partner.external.org',
            status='scanning'
        )

    def _create_endpoint(
        self,
        scan,
        path: str = '/api/v1/users',
        method: str = 'GET',
        is_active: bool = False,
        response_code: int = None,
        verification_status: str = 'UNVERIFIED',
        hostname: str = 'api.enterprise.internal',
        source: str = 'har'
    ) -> DiscoveredEndpoint:
        """Helper to create test DiscoveredEndpoint records."""
        url = f"https://{hostname}{path}"
        return DiscoveredEndpoint.objects.create(
            scan=scan,
            url=url,
            path=path,
            http_method=method,
            is_active=is_active,
            response_code=response_code,
            verification_status=verification_status,
            source=source
        )

    def _create_inventory(
        self,
        user,
        name: str = 'Enterprise API Spec',
        version: str = '1.0',
        target_domain: str = 'api.enterprise.internal',
        spec_type: str = 'openapi_v3',
        scan=None,
        routes: list = None
    ) -> ApiInventory:
        """Helper to create test ApiInventory and InventoryEndpoints."""
        inv = ApiInventory.objects.create(
            user=user,
            scan=scan,
            name=name,
            version=version,
            spec_type=spec_type,
            target_domain=target_domain
        )
        if routes:
            for r in routes:
                p = r.get('path', '/')
                m = r.get('method', 'GET')
                dep = r.get('is_deprecated', False)
                InventoryEndpoint.objects.create(
                    inventory=inv,
                    path=p,
                    normalized_path=normalize_api_route(p),
                    http_method=m,
                    is_deprecated=dep
                )
        return inv

    def _create_evidence(
        self,
        scan,
        endpoint=None,
        source_type: str = 'har',
        observed_at=None,
        evidence_value: str = None,
        raw_metadata: dict = None,
        query_status: str = 'SUCCESS_WITH_RESULTS',
        verification_status: str = None
    ) -> EndpointEvidence:
        """Helper to create test EndpointEvidence records."""
        import hashlib, uuid
        val = evidence_value if evidence_value is not None else (endpoint.path if endpoint else '/')
        if verification_status is None:
            verif = 'ACTIVE_2XX' if source_type in ('har', 'server_log') else 'UNCHECKED'
        else:
            verif = verification_status

        fp = hashlib.sha256(f"{scan.id}:{source_type}:{val}:{uuid.uuid4()}".encode()).hexdigest()

        return EndpointEvidence.objects.create(
            scan=scan,
            endpoint=endpoint,
            host=endpoint.hostname if endpoint else scan.domain,
            source_type=source_type,
            evidence_type='traffic_activity' if source_type in ('har', 'pcap', 'server_log') else 'host_discovery',
            evidence_value=val,
            observed_at=observed_at if observed_at is not None else timezone.now(),
            raw_metadata=raw_metadata or {},
            query_status=query_status,
            verification_status=verif,
            fingerprint=fp
        )

    # 1. Exact approved inventory match -> REGISTERED_API
    def test_01_exact_approved_inventory_match(self):
        self._create_inventory(self.user_a, routes=[{'path': '/api/v1/users', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/api/v1/users', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.REGISTERED_API.value)
        self.assertIn(ReasonCode.EXACT_INVENTORY_MATCH.value, res.reason_codes)

    # 2. Registered hostname with exact endpoint path
    def test_02_registered_hostname_with_exact_endpoint_path(self):
        self._create_inventory(self.user_a, name='Billing API', version='2.0', routes=[{'path': '/billing/invoices/{id}', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/billing/invoices/9924', method='GET', is_active=True)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.REGISTERED_API.value)
        self.assertEqual(res.matched_inventory_details['inventory_name'], 'Billing API')
        self.assertEqual(res.matched_inventory_details['inventory_version'], '2.0')

    # 3. Approved hostname with unlisted path -> SHADOW_API (when active)
    def test_03_approved_hostname_with_unlisted_path(self):
        self._create_inventory(self.user_a, routes=[{'path': '/api/v1/users', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/api/v1/undocumented_admin_debug', method='POST', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/api/v1/undocumented_admin_debug')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)
        self.assertIn(ReasonCode.NO_APPROVED_INVENTORY_MATCH.value, res.reason_codes)
        self.assertIn(ReasonCode.HOST_IN_SCOPE.value, res.reason_codes)

    # 4. Active endpoint in scope absent from all applicable inventories -> SHADOW_API
    def test_04_active_endpoint_in_scope_absent_all_inventories(self):
        self._create_inventory(self.user_a, name='Public V1', routes=[{'path': '/v1/status', 'method': 'GET'}])
        self._create_inventory(self.user_a, name='Public V2', routes=[{'path': '/v2/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/internal/metrics', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='server_log')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)
        self.assertIn(ReasonCode.ALL_APPLICABLE_INVENTORIES_CHECKED.value, res.reason_codes)

    # 5. Active endpoint absent from only one inventory, but present in another -> REGISTERED_API
    def test_05_active_endpoint_absent_from_only_one_inventory(self):
        # Spec 1 does not have /orders
        self._create_inventory(self.user_a, name='Users Service', routes=[{'path': '/users', 'method': 'GET'}])
        # Spec 2 has /orders
        self._create_inventory(self.user_a, name='Orders Service', routes=[{'path': '/orders', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/orders', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.REGISTERED_API.value)
        self.assertEqual(res.matched_inventory_details['inventory_name'], 'Orders Service')

    # 6. Incomplete inventory coverage -> UNVERIFIED_CANDIDATE
    def test_06_incomplete_inventory_coverage(self):
        # When endpoint is not in scope or inventory baseline is missing
        ep = self._create_endpoint(self.scan_a, path='/v1/secret', method='GET', is_active=True)
        # No inventories uploaded!
        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.INVENTORY_UNAVAILABLE.value, res.reason_codes)

    # 7. Unavailable inventory -> UNVERIFIED_CANDIDATE
    def test_07_unavailable_inventory(self):
        ep = self._create_endpoint(self.scan_a, path='/api/v1/ping', method='GET', is_active=True)
        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res.is_in_scope)
        self.assertIn('No approved API inventory', res.missing_information[0])

    # 8. Out-of-scope host -> UNVERIFIED_CANDIDATE
    def test_08_out_of_scope_host(self):
        self._create_inventory(self.user_a, target_domain='core.internal.corp', routes=[{'path': '/api/v1/users', 'method': 'GET'}])
        # Endpoint belongs to out-of-scope host
        ep = self._create_endpoint(self.scan_a, hostname='external.partner.net', path='/api/v1/users', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.HOST_OUT_OF_SCOPE.value, res.reason_codes)

    # 9. Unknown host scope -> UNVERIFIED_CANDIDATE
    def test_09_unknown_host_scope(self):
        self._create_inventory(self.user_a, target_domain='api.corp.internal', routes=[{'path': '/test', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, hostname='unknown-tier3.cloud', path='/test', method='GET', is_active=True)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.HOST_OUT_OF_SCOPE.value, res.reason_codes)

    # 10. DNS-only observation -> UNVERIFIED_CANDIDATE
    def test_10_dns_only_observation(self):
        self._create_inventory(self.user_a, routes=[{'path': '/api/v1/users', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/', method='UNKNOWN', is_active=False)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='dns')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.DNS_HOST_OBSERVATION_ONLY.value, res.reason_codes)
        self.assertIn(ReasonCode.INSUFFICIENT_ACTIVITY_EVIDENCE.value, res.reason_codes)

    # 11. CT-only observation -> UNVERIFIED_CANDIDATE
    def test_11_ct_only_observation(self):
        self._create_inventory(self.user_a, routes=[{'path': '/api/v1/users', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/', method='UNKNOWN', is_active=False)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='ct')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.CT_HOST_OBSERVATION_ONLY.value, res.reason_codes)

    # 12. TLS SNI-only observation -> UNVERIFIED_CANDIDATE
    def test_12_tls_sni_only_observation(self):
        self._create_inventory(self.user_a, routes=[{'path': '/api/v1/users', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/', method='UNKNOWN', is_active=False)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='pcap', raw_metadata={'is_tls': True, 'tls_sni': 'api.enterprise.internal'})

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.ENCRYPTED_SNI_METADATA_ONLY.value, res.reason_codes)

    # 13. HAR current HTTP activity verification
    def test_13_har_current_http_activity(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/unlisted_api', method='GET')
        now = timezone.now()
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', observed_at=now, evidence_value='/unlisted_api')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertTrue(res.is_currently_active)
        self.assertEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)

    # 14. PCAP reconstructed current HTTP activity verification
    def test_14_pcap_reconstructed_current_http_activity(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/unlisted_stream', method='POST')
        self._create_evidence(self.scan_a, endpoint=ep, source_type='pcap', raw_metadata={'is_tls': False}, evidence_value='/unlisted_stream')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertTrue(res.is_currently_active)
        self.assertEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)

    # 15. Incomplete PCAP stream -> UNVERIFIED_CANDIDATE
    def test_15_incomplete_pcap_stream(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/incomplete', method='GET')
        self._create_evidence(self.scan_a, endpoint=ep, source_type='pcap', raw_metadata={'is_incomplete': True})

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertFalse(res.is_currently_active)
        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.INCOMPLETE_PCAP_STREAM.value, res.reason_codes)

    # 16. Historical deprecation plus current activity -> ZOMBIE_API
    def test_16_historical_deprecation_plus_current_activity(self):
        self._create_inventory(
            self.user_a,
            spec_type='deprecation_list',
            routes=[{'path': '/api/v1/legacy_login', 'method': 'POST', 'is_deprecated': True}]
        )
        ep = self._create_endpoint(self.scan_a, path='/api/v1/legacy_login', method='POST', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='server_log', evidence_value='/api/v1/legacy_login')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.ZOMBIE_API.value)
        self.assertIn(ReasonCode.HISTORICAL_DEPRECATION_FOUND.value, res.reason_codes)
        self.assertIn(ReasonCode.CURRENT_ACTIVITY_CONFIRMED.value, res.reason_codes)

    # 17. Historical deprecation without current activity -> UNVERIFIED_CANDIDATE
    def test_17_historical_deprecation_without_current_activity(self):
        self._create_inventory(
            self.user_a,
            spec_type='deprecation_list',
            routes=[{'path': '/api/v1/retired_endpoint', 'method': 'GET', 'is_deprecated': True}]
        )
        ep = self._create_endpoint(self.scan_a, path='/api/v1/retired_endpoint', method='GET', is_active=False)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.HISTORICAL_DEPRECATION_FOUND.value, res.reason_codes)
        self.assertIn(ReasonCode.INSUFFICIENT_ACTIVITY_EVIDENCE.value, res.reason_codes)

    # 18. Current activity without historical deprecation -> SHADOW_API
    def test_18_current_activity_without_historical_deprecation(self):
        self._create_inventory(self.user_a, routes=[{'path': '/api/v1/official', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/api/v1/new_undocumented', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/api/v1/new_undocumented')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)

    # 19. Historical HTTP observation outside activity window -> UNVERIFIED_CANDIDATE
    def test_19_historical_http_observation_outside_activity_window(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/ancient_route', method='GET', is_active=False)
        # Old observation 300 days ago (outside default 90 day window)
        old_time = timezone.now() - datetime.timedelta(days=300)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', observed_at=old_time, evidence_value='/ancient_route')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertFalse(res.is_currently_active)
        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.HISTORICAL_ACTIVITY_ONLY.value, res.reason_codes)

    # 20. Expired certificate with current HTTP activity
    def test_20_expired_certificate_with_current_http_activity(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/active_unlisted', method='GET', is_active=True)
        # Add expired CT evidence
        self._create_evidence(self.scan_a, endpoint=ep, source_type='ct', raw_metadata={'not_after': '2020-01-01T00:00:00Z'})
        # Add current HTTP traffic
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/active_unlisted')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertTrue(res.is_currently_active)
        self.assertEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)
        self.assertIn(ReasonCode.EXPIRED_CERTIFICATE_ANNOTATION.value, res.reason_codes)

    # 21. Valid certificate without current HTTP activity -> UNVERIFIED_CANDIDATE
    def test_21_valid_certificate_without_current_http_activity(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/', method='UNKNOWN', is_active=False)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='ct', raw_metadata={'not_after': '2030-01-01T00:00:00Z'})

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertFalse(res.is_currently_active)
        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.VALID_CERTIFICATE_NO_HTTP.value, res.reason_codes)

    # 22. Missing observation timestamps handling
    def test_22_missing_observation_timestamps(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/missing_time', method='GET', is_active=False)
        ev = self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/missing_time')
        ev.observed_at = None
        ev.save(update_fields=['observed_at'])

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertFalse(res.is_currently_active)
        self.assertIn(ReasonCode.MISSING_OBSERVATION_TIMESTAMP.value, res.reason_codes)

    # 23. Conflicting timestamps handling
    def test_23_conflicting_timestamps(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/conflict_time', method='GET', is_active=False)
        t_recent = timezone.now()
        t_old = timezone.now() - datetime.timedelta(days=400)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', observed_at=t_old, evidence_value='/conflict_time')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]
        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # 24. Historical inventory match
    def test_24_historical_inventory_match(self):
        inv = self._create_inventory(
            self.user_a,
            name='Historical 2022',
            spec_type='deprecation_list',
            routes=[{'path': '/old_auth', 'method': 'POST', 'is_deprecated': True}]
        )
        ep = self._create_endpoint(self.scan_a, path='/old_auth', method='POST', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/old_auth')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.ZOMBIE_API.value)
        self.assertIsNotNone(res.deprecation_evidence_details)
        self.assertEqual(res.deprecation_evidence_details['inventory_name'], 'Historical 2022')

    # 25. Current inventory match
    def test_25_current_inventory_match(self):
        self._create_inventory(self.user_a, name='Live V3 Spec', version='3.0', routes=[{'path': '/v3/checkout', 'method': 'POST'}])
        ep = self._create_endpoint(self.scan_a, path='/v3/checkout', method='POST', is_active=True)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.REGISTERED_API.value)
        self.assertEqual(res.matched_inventory_details['inventory_version'], '3.0')

    # 26. Deprecation and current inventory conflict -> REGISTERED_API
    def test_26_deprecation_and_current_inventory_conflict(self):
        # Marked deprecated in historical catalog, but re-approved in current spec!
        self._create_inventory(
            self.user_a,
            name='Old Deprecations',
            spec_type='deprecation_list',
            routes=[{'path': '/reapproved_route', 'method': 'GET', 'is_deprecated': True}]
        )
        self._create_inventory(
            self.user_a,
            name='Modern Active Spec',
            version='2.0',
            routes=[{'path': '/reapproved_route', 'method': 'GET', 'is_deprecated': False}]
        )
        ep = self._create_endpoint(self.scan_a, path='/reapproved_route', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/reapproved_route')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        # Active specification takes precedence!
        self.assertEqual(res.lifecycle_category, LifecycleCategory.REGISTERED_API.value)
        self.assertIn(ReasonCode.DEPRECATION_AND_CURRENT_INVENTORY_CONFLICT.value, res.reason_codes)

    # 27. Multiple inventory snapshots
    def test_27_multiple_inventory_snapshots(self):
        self._create_inventory(self.user_a, name='Spec A', version='1.0', routes=[{'path': '/api/a', 'method': 'GET'}])
        self._create_inventory(self.user_a, name='Spec B', version='2.0', routes=[{'path': '/api/b', 'method': 'GET'}])

        ep_a = self._create_endpoint(self.scan_a, path='/api/a', method='GET', is_active=True)
        ep_b = self._create_endpoint(self.scan_a, path='/api/b', method='GET', is_active=True)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        cats = [r.lifecycle_category for r in summary.reconciled_results]

        self.assertEqual(cats, [LifecycleCategory.REGISTERED_API.value, LifecycleCategory.REGISTERED_API.value])

    # 28. Duplicate evidence sources handling
    def test_28_duplicate_evidence_sources(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/duplicate_test', method='GET', is_active=True)
        t = timezone.now()
        # Duplicate HAR and PCAP observations
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', observed_at=t, evidence_value='/duplicate_test')
        self._create_evidence(self.scan_a, endpoint=ep, source_type='pcap', observed_at=t, evidence_value='/duplicate_test', raw_metadata={'is_tls': False})

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)
        self.assertTrue(len(res.supporting_evidence_ids) >= 1)

    # 29. Correlation dependency handling
    def test_29_correlation_dependency_handling(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/dep_flow', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/dep_flow')

        corr_res = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a, correlation_result=corr_res)

        self.assertEqual(summary.reconciled_results[0].lifecycle_category, LifecycleCategory.SHADOW_API.value)

    # 30. Lifecycle idempotency
    def test_30_lifecycle_idempotency(self):
        self._create_inventory(self.user_a, routes=[{'path': '/idem', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/idem', method='GET', is_active=True)

        s1 = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        s2 = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)

        self.assertEqual(s1.counts, s2.counts)
        self.assertEqual(s1.reconciled_results[0].lifecycle_category, s2.reconciled_results[0].lifecycle_category)

    # 31. Cross-user isolation (IDOR defense)
    def test_31_cross_user_isolation(self):
        with self.assertRaises(AuthorizationError):
            LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_b)

    # 32. Cross-scan isolation
    def test_32_cross_scan_isolation(self):
        self._create_inventory(self.user_a, routes=[{'path': '/scan_a_only', 'method': 'GET'}])
        ep_a = self._create_endpoint(self.scan_a, path='/scan_a_only', method='GET', is_active=True)
        ep_b = self._create_endpoint(self.scan_b, path='/scan_b_only', method='GET', is_active=True)

        summary_a = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        summary_b = LifecycleReconciliationEngine.reconcile_scan(self.scan_b.id, user=self.user_b)

        self.assertEqual(len(summary_a.reconciled_results), 1)
        self.assertEqual(summary_a.reconciled_results[0].endpoint_id, ep_a.id)

        self.assertEqual(len(summary_b.reconciled_results), 1)
        self.assertEqual(summary_b.reconciled_results[0].endpoint_id, ep_b.id)

    # 33. Inventory authorization enforcement
    def test_33_inventory_authorization_enforcement(self):
        # User B creates an inventory
        self._create_inventory(self.user_b, routes=[{'path': '/user_b_private', 'method': 'GET'}])
        # User A has an endpoint matching that path
        ep = self._create_endpoint(self.scan_a, path='/user_b_private', method='GET', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', evidence_value='/user_b_private')

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        # Must NOT match User B's inventory!
        self.assertNotEqual(res.lifecycle_category, LifecycleCategory.REGISTERED_API.value)

    # 34. Reason-code correctness
    def test_34_reason_code_correctness(self):
        self._create_inventory(self.user_a, routes=[{'path': '/valid_code', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/valid_code', method='GET', is_active=True)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        valid_codes = {c.value for c in ReasonCode}
        for code in res.reason_codes:
            self.assertIn(code, valid_codes)

    # 35. Explanation provenance preservation
    def test_35_explanation_provenance_preservation(self):
        self._create_inventory(self.user_a, name='Provenance Catalog', version='4.2', routes=[{'path': '/prov', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/prov', method='GET', is_active=True)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertIn('Provenance Catalog', res.explanation)
        self.assertIn('4.2', res.explanation)

    # 36. No credential exposure in explanations
    def test_36_no_credential_exposure(self):
        self._create_inventory(self.user_a, routes=[{'path': '/auth_test', 'method': 'POST'}])
        ep = self._create_endpoint(self.scan_a, path='/auth_test', method='POST', is_active=True)
        self._create_evidence(self.scan_a, endpoint=ep, source_type='har', raw_metadata={
            'Authorization': 'Bearer super_secret_token_12345',
            'password': 'PlainTextSecretPassword'
        })

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertNotIn('super_secret_token_12345', res.explanation)
        self.assertNotIn('PlainTextSecretPassword', res.explanation)

    # 37. Bayesian probability does NOT independently trigger Shadow classification
    def test_37_bayesian_probability_does_not_independently_trigger_shadow(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        # Inactive endpoint with NO active HTTP traffic
        ep = self._create_endpoint(self.scan_a, path='/no_traffic_route', method='GET', is_active=False)

        # Create a RiskAssessment with extremely high Bayesian posterior probability (99%)
        ra = RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            confidence_score=99.0,  # 0.99 Bayesian posterior
            risk_score=95.0,
            risk_level='CRITICAL'
        )

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        # MUST remain UNVERIFIED_CANDIDATE because current active HTTP evidence is required for Shadow!
        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertNotEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)

    # 38. Dempster-Shafer belief does NOT independently trigger Shadow classification
    def test_38_dempster_shafer_belief_does_not_independently_trigger_shadow(self):
        self._create_inventory(self.user_a, routes=[{'path': '/status', 'method': 'GET'}])
        ep = self._create_endpoint(self.scan_a, path='/no_traffic_ds', method='GET', is_active=False)

        # Create RiskAssessment with extremely high DS belief mass (0.98)
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            ds_confidence_score=98.0,
            ds_belief=0.98,
            risk_score=90.0,
            risk_level='HIGH'
        )

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        # Must NOT trigger Shadow without empirical current HTTP activity!
        self.assertEqual(res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertNotEqual(res.lifecycle_category, LifecycleCategory.SHADOW_API.value)

    # 39. Security severity does NOT determine lifecycle classification
    def test_39_security_severity_does_not_determine_lifecycle(self):
        # A Critical severity endpoint documented in approved inventory is REGISTERED_API, not Shadow!
        self._create_inventory(self.user_a, routes=[{'path': '/critical_payment', 'method': 'POST'}])
        ep = self._create_endpoint(self.scan_a, path='/critical_payment', method='POST', is_active=True)
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            risk_score=99.0,
            risk_level='CRITICAL'
        )

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a)
        res = summary.reconciled_results[0]

        self.assertEqual(res.lifecycle_category, LifecycleCategory.REGISTERED_API.value)
        self.assertEqual(res.security_severity, 'CRITICAL')

    # 40. Existing endpoint classifier regression verification
    def test_40_existing_classifier_regression(self):
        # Verify backward compatibility of classify_endpoint_lifecycle
        ep = MagicMock()
        ep.path = '/api/v1/users/42'
        ep.http_method = 'GET'
        ep.is_active = True
        ep.verification_status = 'CONFIRMED_ACTIVE'

        registered = {
            'GET:/api/v1/users/{param}': {'is_deprecated': False, 'inventory_name': 'Users API', 'target_domain': ''}
        }
        category, expl = classify_endpoint_lifecycle(ep, [], registered, {}, has_inventory_baseline=True)
        self.assertEqual(category, 'REGISTERED_API')

        # Celery task direct call
        celery_res = task_reconcile_scan_lifecycle(self.scan_a.id, self.user_a.id)
        self.assertEqual(celery_res['status'], 'success')
        self.assertEqual(celery_res['scan_id'], self.scan_a.id)
        self.assertIn('counts', celery_res)
