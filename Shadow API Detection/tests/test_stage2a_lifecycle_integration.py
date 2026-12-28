"""Stage 2A regression tests for unified 90-day lifecycle reconciliation across direct and persisted flows."""

import datetime
import hashlib
import uuid
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from scanner.models import (
    ApiInventory,
    DiscoveredEndpoint,
    EndpointEvidence,
    InventoryEndpoint,
    RiskAssessment,
    ScanSourceRun,
    ScanTarget,
)
from scanner.modules.endpoint_classifier import (
    build_inventory_index,
    classify_endpoint_lifecycle,
    preview_reclassify_scan_endpoints,
    reclassify_scan_endpoints,
)
from scanner.orchestrator import run_full_scan
from scanner.reconciliation import LifecycleCategory, LifecycleReconciliationEngine, ReasonCode


class Stage2ALifecycleIntegrationTests(TestCase):
    """Deterministic tests for the 12 Stage 2A lifecycle, 90-day window, and persistence invariants."""

    def setUp(self):
        self.ref_time = datetime.datetime(2026, 6, 15, 12, 0, 0, tzinfo=datetime.timezone.utc)
        self.user = User.objects.create_user(username='stage2a_analyst', password='SafePassword123!')
        self.other_user = User.objects.create_user(username='stage2a_other', password='SafePassword123!')
        self.client = Client()
        self.client.force_login(self.user)

        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.stage2a.test',
            status='pending',
        )

        # Current approved OpenAPI v2.0 (missing legacy retired route -> Situation B)
        self.inv_v2 = ApiInventory.objects.create(
            user=self.user,
            scan=self.scan,
            name='Core Commerce API',
            version='2.0',
            spec_type='openapi_v3',
            target_domain='api.stage2a.test',
            imported_at=self.ref_time - datetime.timedelta(days=5),
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_v2,
            path='/api/v2/orders/{id}',
            normalized_path='/api/v2/orders/{param}',
            http_method='GET',
            is_deprecated=False,
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_v2,
            path='/api/v1/deprecated-in-spec',
            normalized_path='/api/v1/deprecated-in-spec',
            http_method='GET',
            is_deprecated=True,
            deprecated_since=self.ref_time - datetime.timedelta(days=200),
        )

        # Historical retired OpenAPI v1.0 (> 90 days old -> Situation B retirement)
        self.inv_v1 = ApiInventory.objects.create(
            user=self.user,
            scan=self.scan,
            name='Core Commerce API',
            version='1.0',
            spec_type='openapi_v3',
            target_domain='api.stage2a.test',
            imported_at=self.ref_time - datetime.timedelta(days=250),
        )
        InventoryEndpoint.objects.create(
            inventory=self.inv_v1,
            path='/api/v1/retired-checkout',
            normalized_path='/api/v1/retired-checkout',
            http_method='POST',
            is_deprecated=False,
        )

        # Explicit deprecation catalog (> 90 days old -> Situation A deprecation)
        self.dep_catalog = ApiInventory.objects.create(
            user=self.user,
            scan=self.scan,
            name='Legacy Sunset Catalog',
            version='0.9',
            spec_type='deprecation_list',
            target_domain='api.stage2a.test',
            imported_at=self.ref_time - datetime.timedelta(days=400),
        )
        InventoryEndpoint.objects.create(
            inventory=self.dep_catalog,
            path='/api/v0/sunset-tokens',
            normalized_path='/api/v0/sunset-tokens',
            http_method='GET',
            is_deprecated=True,
            deprecated_since=self.ref_time - datetime.timedelta(days=400),
        )

    def _make_endpoint(
        self,
        path='/api/v2/shadow-route',
        method='GET',
        host='api.stage2a.test',
        source='har',
        is_active=False,
        verification_status='UNVERIFIED',
        response_code=None,
        first_seen=None,
        last_seen=None,
    ):
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url=f'https://{host}{path}',
            path=path,
            http_method=method,
            source=source,
            is_active=is_active,
            verification_status=verification_status,
            response_code=response_code,
            first_seen=first_seen,
            last_seen=last_seen,
        )
        RiskAssessment.objects.create(scan=self.scan, endpoint=ep)
        return ep

    def _make_evidence(
        self,
        ep,
        source_type='har',
        evidence_type='traffic_activity',
        observed_at=None,
        verification_status='ACTIVE_2XX',
        query_status='SUCCESS_WITH_RESULTS',
        raw_metadata=None,
    ):
        fp = hashlib.sha256(f"{self.scan.id}:{source_type}:{ep.path}:{uuid.uuid4()}".encode()).hexdigest()
        return EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            host=ep.hostname,
            source_type=source_type,
            evidence_type=evidence_type,
            evidence_value=ep.path,
            observed_at=observed_at,
            verification_status=verification_status,
            query_status=query_status,
            raw_metadata=raw_metadata or {},
            fingerprint=fp,
        )

    def _assert_both_engines(self, ep, evs, expected_cat):
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        direct_cat, _ = classify_endpoint_lifecycle(
            ep,
            evs,
            reg_inv,
            dep_cat,
            has_inventory_baseline=has_inv,
            reference_time=self.ref_time,
        )
        self.assertEqual(direct_cat, expected_cat)

        summary = LifecycleReconciliationEngine.reconcile_scan(
            scan_id=self.scan.id,
            user=self.user,
            persist=True,
            reference_time=self.ref_time,
            run_correlation=False,
        )
        res = next(r for r in summary.reconciled_results if r.endpoint_id == ep.id)
        self.assertEqual(res.lifecycle_category, expected_cat)
        ra = RiskAssessment.objects.get(endpoint=ep)
        self.assertEqual(ra.lifecycle_category, expected_cat)
        return res

    def test_01_active_endpoint_observed_within_90_days(self):
        """1. Active HTTP endpoint observed at 15 and 89 days ago within 90-day window -> SHADOW_API."""
        ep = self._make_endpoint(
            path='/api/v2/internal-export',
            method='POST',
            source='har',
            is_active=True,
            last_seen=self.ref_time - datetime.timedelta(days=15),
        )
        ev = self._make_evidence(
            ep,
            source_type='har',
            observed_at=self.ref_time - datetime.timedelta(days=89),
        )
        res = self._assert_both_engines(ep, [ev], LifecycleCategory.SHADOW_API.value)
        self.assertTrue(res.is_currently_active)

    def test_02_endpoint_last_observed_beyond_90_days(self):
        """2. HTTP endpoint last observed 91+ days ago (even with stale is_active=True) -> UNVERIFIED_CANDIDATE."""
        stale_ts = self.ref_time - datetime.timedelta(days=91)
        ep = self._make_endpoint(
            path='/api/v2/stale-endpoint',
            method='GET',
            source='server_log',
            is_active=True,
            verification_status='UNVERIFIED',
            first_seen=self.ref_time - datetime.timedelta(days=150),
            last_seen=stale_ts,
        )
        ev = self._make_evidence(
            ep,
            source_type='server_log',
            observed_at=stale_ts,
            verification_status='ACTIVE_2XX',
        )
        res = self._assert_both_engines(ep, [ev], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res.is_currently_active)
        self.assertIn(ReasonCode.HISTORICAL_ACTIVITY_ONLY.value, res.reason_codes)

    def test_03_exact_90_day_boundary_and_timezones(self):
        """3. Exact 90-day threshold inclusive (==90d active; 90d+1s inactive) across UTC, offset, and naive timestamps."""
        tz_ist = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
        tz_edt = datetime.timezone(datetime.timedelta(hours=-4))

        # Exactly 90 days ago in +05:30 (2026-03-17T17:30:00+05:30 == 2026-03-17T12:00:00Z)
        ep_at = self._make_endpoint(path='/api/v2/boundary-exact', method='GET', source='har')
        ev_at = self._make_evidence(
            ep_at,
            source_type='har',
            observed_at=datetime.datetime(2026, 3, 17, 17, 30, 0, tzinfo=tz_ist),
        )
        res_at = self._assert_both_engines(ep_at, [ev_at], LifecycleCategory.SHADOW_API.value)
        self.assertTrue(res_at.is_currently_active)

        # Equivalent exact 90-day boundary in -04:00 (2026-03-17T08:00:00-04:00 == 2026-03-17T12:00:00Z)
        ep_edt = self._make_endpoint(path='/api/v2/boundary-edt', method='GET', source='har')
        ev_edt = self._make_evidence(
            ep_edt,
            source_type='har',
            observed_at=datetime.datetime(2026, 3, 17, 8, 0, 0, tzinfo=tz_edt),
        )
        res_edt = self._assert_both_engines(ep_edt, [ev_edt], LifecycleCategory.SHADOW_API.value)
        self.assertTrue(res_edt.is_currently_active)

        # Naive UTC datetimes compared safely against aware/naive reference_time without TypeError
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        ep_naive = DiscoveredEndpoint(
            scan=self.scan,
            url='https://api.stage2a.test/api/v2/boundary-naive',
            path='/api/v2/boundary-naive',
            http_method='GET',
            source='har',
            last_seen=datetime.datetime(2026, 3, 17, 12, 0, 0),
            is_active=True,
        )
        cat_naive_at, _ = classify_endpoint_lifecycle(
            ep_naive, [], reg_inv, dep_cat, has_inventory_baseline=has_inv, reference_time=self.ref_time
        )
        self.assertEqual(cat_naive_at, LifecycleCategory.SHADOW_API.value)

        # 90 days + 1 second ago -> outside 90-day active window
        ep_past = self._make_endpoint(path='/api/v2/boundary-past', method='GET', source='har')
        ev_past = self._make_evidence(
            ep_past,
            source_type='har',
            observed_at=datetime.datetime(2026, 3, 17, 17, 29, 59, tzinfo=tz_ist),
        )
        res_past = self._assert_both_engines(ep_past, [ev_past], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res_past.is_currently_active)
        self.assertIn(ReasonCode.HISTORICAL_ACTIVITY_ONLY.value, res_past.reason_codes)

    def test_04_missing_observation_timestamp(self):
        """4. Missing timestamps on passive evidence/endpoint never silently become current timestamps."""
        ep = self._make_endpoint(
            path='/api/v2/missing-timestamp',
            method='POST',
            source='har',
            is_active=True,  # Unverified default without probe or timestamp
            verification_status='UNVERIFIED',
            response_code=None,
            first_seen=None,
            last_seen=None,
        )
        ev = self._make_evidence(
            ep,
            source_type='har',
            observed_at=None,
            verification_status='ACTIVE_2XX',
        )
        res = self._assert_both_engines(ep, [ev], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res.is_currently_active)
        self.assertIn(ReasonCode.MISSING_OBSERVATION_TIMESTAMP.value, res.reason_codes)

    def test_05_registered_api_with_applicable_inventory_evidence(self):
        """5. Endpoint matching current approved inventory (path template + method + host) -> REGISTERED_API."""
        ep = self._make_endpoint(
            path='/api/v2/orders/9876',
            method='GET',
            source='wayback',
            is_active=False,
            first_seen=self.ref_time - datetime.timedelta(days=200),
            last_seen=self.ref_time - datetime.timedelta(days=120),
        )
        ev = self._make_evidence(
            ep,
            source_type='wayback',
            evidence_type='historical_archive',
            observed_at=self.ref_time - datetime.timedelta(days=120),
            verification_status='UNCHECKED',
        )
        res = self._assert_both_engines(ep, [ev], LifecycleCategory.REGISTERED_API.value)
        self.assertEqual(res.inventory_version, '2.0')
        self.assertIn(ReasonCode.EXACT_INVENTORY_MATCH.value, res.reason_codes)

    def test_06_shadow_api_active_in_scope_and_absent_from_inventories(self):
        """6. Active endpoint on in-scope host absent from current & historical inventories -> SHADOW_API."""
        ep = self._make_endpoint(
            path='/api/v2/undocumented-webhook',
            method='POST',
            source='pcap',
            last_seen=self.ref_time - datetime.timedelta(days=3),
            is_active=True,
        )
        ev = self._make_evidence(
            ep,
            source_type='pcap',
            observed_at=self.ref_time - datetime.timedelta(days=3),
            raw_metadata={'is_tls': False},
        )
        res = self._assert_both_engines(ep, [ev], LifecycleCategory.SHADOW_API.value)
        self.assertTrue(res.is_in_scope)
        self.assertIn(ReasonCode.NO_APPROVED_INVENTORY_MATCH.value, res.reason_codes)

        # Empty-route inventory on another user's scan must NOT judge active endpoints as SHADOW_API
        isolated_scan = ScanTarget.objects.create(user=self.other_user, domain='empty.stage2a.test', status='completed')
        ApiInventory.objects.create(
            user=self.other_user,
            scan=isolated_scan,
            name='Empty Spec',
            version='1.0',
            spec_type='openapi_v3',
            target_domain='empty.stage2a.test',
            endpoint_count=0,
        )
        ep_empty = DiscoveredEndpoint.objects.create(
            scan=isolated_scan,
            url='https://empty.stage2a.test/api/v1/shadow-false-positive',
            path='/api/v1/shadow-false-positive',
            http_method='GET',
            source='har',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200,
            last_seen=self.ref_time - datetime.timedelta(days=1),
        )
        RiskAssessment.objects.create(scan=isolated_scan, endpoint=ep_empty)
        counts_empty = reclassify_scan_endpoints(isolated_scan, reference_time=self.ref_time)
        self.assertEqual(counts_empty[LifecycleCategory.SHADOW_API.value], 0)
        self.assertEqual(counts_empty[LifecycleCategory.UNVERIFIED_CANDIDATE.value], 1)

    def test_07_out_of_scope_host_never_becomes_shadow_api(self):
        """7. Out-of-scope host with active HTTP traffic within 90 days -> UNVERIFIED_CANDIDATE (not SHADOW_API)."""
        ep = self._make_endpoint(
            path='/api/v2/third-party-billing',
            method='GET',
            host='external-partner.otherdomain.org',
            source='har',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200,
            last_seen=self.ref_time - datetime.timedelta(days=2),
        )
        ev = self._make_evidence(
            ep,
            source_type='har',
            observed_at=self.ref_time - datetime.timedelta(days=2),
        )
        res = self._assert_both_engines(ep, [ev], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res.is_in_scope)
        self.assertIn(ReasonCode.HOST_OUT_OF_SCOPE.value, res.reason_codes)

    def test_08_zombie_api_historical_retirement_plus_current_activity(self):
        """8. Deprecation/retirement (>90d old) plus current activity (<90d) -> ZOMBIE_API (Situation A and B)."""
        # Situation A: Explicit deprecation catalog > 90 days old + current HAR activity
        ep_a = self._make_endpoint(
            path='/api/v0/sunset-tokens',
            method='GET',
            source='har',
            last_seen=self.ref_time - datetime.timedelta(days=10),
            is_active=True,
        )
        ev_a = self._make_evidence(
            ep_a,
            source_type='har',
            observed_at=self.ref_time - datetime.timedelta(days=10),
        )
        res_a = self._assert_both_engines(ep_a, [ev_a], LifecycleCategory.ZOMBIE_API.value)
        self.assertTrue(res_a.is_currently_active)
        self.assertIn(ReasonCode.HISTORICAL_DEPRECATION_FOUND.value, res_a.reason_codes)

        # Situation B: Documented in v1.0 (250d ago), removed in v2.0, active 5d ago -> ZOMBIE_API
        ep_b = self._make_endpoint(
            path='/api/v1/retired-checkout',
            method='POST',
            source='har',
            last_seen=self.ref_time - datetime.timedelta(days=5),
            is_active=True,
        )
        ev_b = self._make_evidence(
            ep_b,
            source_type='har',
            observed_at=self.ref_time - datetime.timedelta(days=5),
        )
        res_b = self._assert_both_engines(ep_b, [ev_b], LifecycleCategory.ZOMBIE_API.value)
        self.assertTrue(res_b.is_currently_active)
        self.assertEqual(res_b.inventory_version, '1.0')

    def test_09_zombie_api_historical_retirement_without_current_activity(self):
        """9. Historical retirement/deprecation with no current or stale (>90d) traffic -> UNVERIFIED_CANDIDATE."""
        ep = self._make_endpoint(
            path='/api/v0/sunset-tokens',
            method='GET',
            source='har',
            is_active=False,
            last_seen=self.ref_time - datetime.timedelta(days=180),
        )
        ev = self._make_evidence(
            ep,
            source_type='har',
            observed_at=self.ref_time - datetime.timedelta(days=180),
        )
        res = self._assert_both_engines(ep, [ev], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res.is_currently_active)
        self.assertIn(ReasonCode.HISTORICAL_DEPRECATION_FOUND.value, res.reason_codes)

    def test_10_static_js_and_html_without_active_endpoint_evidence(self):
        """10. Recent static JS/HTML route discoveries without active HTTP/probe verification -> UNVERIFIED_CANDIDATE."""
        ep_js = self._make_endpoint(
            path='/api/v2/js-discovered',
            method='GET',
            source='javascript',
            is_active=False,
            verification_status='UNVERIFIED',
            last_seen=self.ref_time - datetime.timedelta(days=1),
        )
        ev_js = self._make_evidence(
            ep_js,
            source_type='javascript',
            evidence_type='route_discovery',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            verification_status='UNCHECKED',
        )
        res_js = self._assert_both_engines(ep_js, [ev_js], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res_js.is_currently_active)

        ep_html = self._make_endpoint(
            path='/api/v2/html-form-action',
            method='POST',
            source='javascript',
            is_active=False,
            verification_status='UNVERIFIED',
        )
        ev_html = self._make_evidence(
            ep_html,
            source_type='html',
            evidence_type='route_discovery',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            verification_status='UNCHECKED',
        )
        res_html = self._assert_both_engines(ep_html, [ev_html], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res_html.is_currently_active)

    def test_11_dns_and_ct_without_active_endpoint_evidence(self):
        """11. Recent DNS, ct, and ct_logs records without active HTTP traffic -> UNVERIFIED_CANDIDATE."""
        ep_dns = self._make_endpoint(
            path='/',
            method='UNKNOWN',
            source='ct_logs',
            is_active=False,
        )
        ev_dns = self._make_evidence(
            ep_dns,
            source_type='dns',
            evidence_type='host_discovery',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            verification_status='UNCHECKED',
        )
        res_dns = self._assert_both_engines(ep_dns, [ev_dns], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertFalse(res_dns.is_currently_active)
        self.assertIn(ReasonCode.DNS_HOST_OBSERVATION_ONLY.value, res_dns.reason_codes)

        for ct_source in ('ct', 'ct_logs'):
            ep_ct = self._make_endpoint(
                path='/',
                method='UNKNOWN',
                source='ct_logs',
                is_active=False,
            )
            ev_ct = self._make_evidence(
                ep_ct,
                source_type=ct_source,
                evidence_type='host_discovery',
                observed_at=self.ref_time - datetime.timedelta(days=1),
                verification_status='UNCHECKED',
                raw_metadata={'not_after': (self.ref_time + datetime.timedelta(days=90)).isoformat()},
            )
            res_ct = self._assert_both_engines(ep_ct, [ev_ct], LifecycleCategory.UNVERIFIED_CANDIDATE.value)
            self.assertFalse(res_ct.is_currently_active)
            self.assertIn(ReasonCode.CT_HOST_OBSERVATION_ONLY.value, res_ct.reason_codes)

    def test_12_direct_and_persisted_scan_classification_consistency(self):
        """12. Full orchestrator scan persistence, preview, reclassify, detail view/API, and direct classifier agree."""
        # Populate endpoints across every case prior to running orchestrator.run_full_scan
        ep_reg = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.stage2a.test/api/v2/orders/55',
            path='/api/v2/orders/55',
            http_method='GET',
            source='wayback',
            first_seen=self.ref_time - datetime.timedelta(days=120),
            last_seen=self.ref_time - datetime.timedelta(days=2),
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200,
        )
        ep_shadow = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.stage2a.test/api/v2/shadow-live',
            path='/api/v2/shadow-live',
            http_method='POST',
            source='server_log',
            last_seen=self.ref_time - datetime.timedelta(days=20),
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200,
        )
        ep_zombie = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.stage2a.test/api/v0/sunset-tokens',
            path='/api/v0/sunset-tokens',
            http_method='GET',
            source='wayback',
            last_seen=self.ref_time - datetime.timedelta(days=45),
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200,
        )
        ep_stale = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.stage2a.test/api/v2/stale-120d',
            path='/api/v2/stale-120d',
            http_method='GET',
            source='server_log',
            last_seen=self.ref_time - datetime.timedelta(days=120),
            is_active=True,
            verification_status='UNVERIFIED',
        )
        ep_js = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://api.stage2a.test/api/v2/static-js-ref',
            path='/api/v2/static-js-ref',
            http_method='GET',
            source='javascript',
            last_seen=self.ref_time - datetime.timedelta(days=1),
            is_active=False,
            verification_status='UNVERIFIED',
        )
        ep_oos = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://outside.partner.test/api/v2/shadow-live',
            path='/api/v2/shadow-live',
            http_method='GET',
            source='server_log',
            last_seen=self.ref_time - datetime.timedelta(days=1),
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200,
        )

        self._make_evidence(ep_shadow, source_type='server_log', observed_at=self.ref_time - datetime.timedelta(days=20))
        self._make_evidence(
            ep_zombie,
            source_type='wayback',
            evidence_type='probe_verification',
            observed_at=self.ref_time - datetime.timedelta(days=45),
            verification_status='CONFIRMED_ACTIVE',
        )
        self._make_evidence(ep_stale, source_type='server_log', observed_at=self.ref_time - datetime.timedelta(days=120))
        self._make_evidence(
            ep_js,
            source_type='javascript',
            evidence_type='route_discovery',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            verification_status='UNCHECKED',
        )

        def _mock_probe(url, method='GET', session=None, timeout=5):
            if 'stale-120d' in url or 'static-js-ref' in url:
                return {'status': 'UNVERIFIED', 'status_code': None, 'explanation': 'Mock unverified'}
            return {'status': 'CONFIRMED_ACTIVE', 'status_code': 200, 'explanation': 'Mock active 200'}

        with patch('django.utils.timezone.now', return_value=self.ref_time), \
             patch('scanner.modules.wayback_scanner.scan_wayback', return_value=0), \
             patch('scanner.modules.js_scraper.scrape_javascript', return_value=0), \
             patch('scanner.modules.ct_scanner.scan_ct_logs', return_value=0), \
             patch('scanner.modules.correlation_engine.probe_endpoint_safely', side_effect=_mock_probe), \
             patch('scanner.modules.correlation_engine.robust_head', return_value=None), \
             patch('scanner.ai.behavioral_anomaly.detect_anomalies', return_value=0), \
             patch('scanner.ai.llm_reporter.generate_threat_reports', return_value=0):
            run_full_scan(self.scan.id)

        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, 'completed')

        # 1. Orchestrator persisted categories match approved rules
        expected_by_ep = {
            ep_reg.id: LifecycleCategory.REGISTERED_API.value,
            ep_shadow.id: LifecycleCategory.SHADOW_API.value,
            ep_zombie.id: LifecycleCategory.ZOMBIE_API.value,
            ep_stale.id: LifecycleCategory.UNVERIFIED_CANDIDATE.value,
            ep_js.id: LifecycleCategory.UNVERIFIED_CANDIDATE.value,
            ep_oos.id: LifecycleCategory.UNVERIFIED_CANDIDATE.value,
        }
        for ep_id, exp_cat in expected_by_ep.items():
            ra = RiskAssessment.objects.get(endpoint_id=ep_id)
            self.assertEqual(ra.lifecycle_category, exp_cat, f"Mismatch on endpoint {ep_id}")

        # ScanSourceRun telemetry recorded
        reconciler_run = ScanSourceRun.objects.get(scan=self.scan, source_name='lifecycle_reconciler')
        self.assertEqual(reconciler_run.status, 'SUCCESS_WITH_RESULTS')
        self.assertEqual(reconciler_run.items_found, 6)

        # 2. Direct classifier agrees for every endpoint
        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan, domain=self.scan.domain)
        for ep in DiscoveredEndpoint.objects.filter(scan=self.scan):
            evs = list(ep.evidence_items.all())
            direct_cat, _ = classify_endpoint_lifecycle(
                ep, evs, reg_inv, dep_cat, has_inventory_baseline=has_inv, reference_time=self.ref_time
            )
            self.assertEqual(direct_cat, expected_by_ep[ep.id])

        # 3. Preview and reclassify_scan_endpoints agree identically
        preview = preview_reclassify_scan_endpoints(self.scan, reference_time=self.ref_time)
        reclass_counts = reclassify_scan_endpoints(self.scan, reference_time=self.ref_time)
        self.assertEqual(preview['counts'], reclass_counts)
        self.assertEqual(reclass_counts[LifecycleCategory.REGISTERED_API.value], 1)
        self.assertEqual(reclass_counts[LifecycleCategory.SHADOW_API.value], 1)
        self.assertEqual(reclass_counts[LifecycleCategory.ZOMBIE_API.value], 1)
        self.assertEqual(reclass_counts[LifecycleCategory.UNVERIFIED_CANDIDATE.value], 3)

        # 4. Dashboard & Endpoint Details API agree with persisted rows at ref_time
        with patch('django.utils.timezone.now', return_value=self.ref_time):
            for ep_id, exp_cat in expected_by_ep.items():
                api_resp = self.client.get(
                    reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan.id, 'endpoint_id': ep_id})
                )
                self.assertEqual(api_resp.status_code, 200)
                self.assertEqual(api_resp.json()['lifecycle']['category'], exp_cat)
                # Fusion outputs remain numeric probabilities independent of lifecycle category
                self.assertIn('p_shadow_evidence', api_resp.json()['fusion']['bayesian'])
                self.assertIn('betp_shadow', api_resp.json()['fusion']['dempster_shafer'])
