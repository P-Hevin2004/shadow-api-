"""Stage 2B regression tests for cross-source correlation, safe namespaced persistence, and methodology invariance."""

import datetime
import hashlib
import uuid
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.db import OperationalError, connection
from django.test import TestCase, override_settings
from django.utils import timezone

try:
    from celery.exceptions import Retry as _CeleryRetry
    _TRANSIENT_OR_RETRY_EXCEPTIONS = (OperationalError, _CeleryRetry)
except ImportError:
    _CeleryRetry = None
    _TRANSIENT_OR_RETRY_EXCEPTIONS = (OperationalError,)

from scanner.connectors.exceptions import AuthorizationError
from scanner.correlation import (
    CORRELATION_SCHEMA_VERSION,
    CrossSourceEvidenceCorrelator,
    CorrelationRelationship,
    DependencyType,
    EvidenceCorrelationResult,
    InventoryCorrelationMatcher,
    MatchMethod,
    RelationshipType,
)
from scanner.models import (
    ApiInventory,
    DiscoveredEndpoint,
    EndpointEvidence,
    InventoryEndpoint,
    RiskAssessment,
    ScanLog,
    ScanSourceRun,
    ScanTarget,
)
from scanner.modules.correlation_engine import correlate_findings
from scanner.modules.endpoint_classifier import (
    build_inventory_index,
    classify_endpoint_lifecycle,
    preview_reclassify_scan_endpoints,
    reclassify_scan_endpoints,
)
from scanner.modules.evidence_fusion import fuse_bayesian_log_odds
from scanner.modules.evidence_fusion_ds import fuse_ds_detailed
from scanner.modules.evidence_quality_assessor import EvidenceQualityAssessor
from scanner.orchestrator import _cleanup_stale_db_connections, run_full_scan
from scanner.reconciliation import LifecycleCategory, LifecycleReconciliationEngine
from scanner.tasks import task_correlate_scan_evidence


@override_settings(SECRET_KEY='stage2b-test-configured-valid-secret-key-entropy-001')
class Stage2BCorrelationPersistenceTests(TestCase):
    """Deterministic tests covering all Stage 2B correlation, persistence, and methodological invariants."""

    def setUp(self):
        self.ref_time = datetime.datetime(2026, 6, 15, 12, 0, 0, tzinfo=datetime.timezone.utc)
        self.user_a = User.objects.create_user(username='stage2b_alice', password='SafePassword123!')
        self.user_b = User.objects.create_user(username='stage2b_bob', password='SafePassword123!')
        self.staff_user = User.objects.create_user(
            username='stage2b_staff', password='SafePassword123!', is_staff=True
        )

        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning',
        )
        self.scan_b = ScanTarget.objects.create(
            user=self.user_b,
            domain='partner.example.org',
            status='scanning',
        )

    def _make_endpoint(
        self,
        scan=None,
        url=None,
        path='/api/v1/orders',
        method='GET',
        host='api.example.com',
        source='har',
        is_active=False,
        verification_status='UNVERIFIED',
        response_code=None,
        first_seen=None,
        last_seen=None,
    ):
        target_scan = scan or self.scan_a
        ep_url = url or f'https://{host}{path}'
        return DiscoveredEndpoint.objects.create(
            scan=target_scan,
            url=ep_url,
            path=path,
            http_method=method,
            source=source,
            is_active=is_active,
            verification_status=verification_status,
            response_code=response_code,
            first_seen=first_seen,
            last_seen=last_seen,
        )

    def _make_evidence(
        self,
        scan=None,
        endpoint=None,
        source_type='har',
        host='api.example.com',
        path='/api/v1/orders',
        method='GET',
        evidence_type='traffic_activity',
        evidence_value=None,
        observed_at=None,
        raw_metadata=None,
        verification_status='ACTIVE_2XX',
        query_status='SUCCESS_WITH_RESULTS',
        source_url='https://qa.corp.internal/capture',
        source_record_id='rec-01',
        fingerprint=None,
    ):
        target_scan = scan or self.scan_a
        meta = dict(raw_metadata or {})
        if method and method != 'UNKNOWN' and 'http_method' not in meta:
            meta['http_method'] = method
        val = path if evidence_value is None else evidence_value
        fp = fingerprint or hashlib.sha256(
            f'{target_scan.id}:{source_type}:{host}:{val}:{method}:{uuid.uuid4()}'.encode('utf-8')
        ).hexdigest()
        return EndpointEvidence.objects.create(
            scan=target_scan,
            endpoint=endpoint,
            host=host,
            source_type=source_type,
            evidence_type=evidence_type,
            evidence_value=val,
            source_url=source_url,
            source_record_id=source_record_id,
            observed_at=observed_at,
            verification_status=verification_status,
            query_status=query_status,
            raw_metadata=meta,
            fingerprint=fp,
        )

    # 1. HAR/PCAP duplicate request correlation
    def test_01_har_and_pcap_same_request_coupled(self):
        ep = self._make_endpoint(path='/api/v1/checkout', method='POST', is_active=True, last_seen=self.ref_time)
        ev_har = self._make_evidence(
            endpoint=ep,
            source_type='har',
            path='/api/v1/checkout',
            method='POST',
            observed_at=self.ref_time,
        )
        ev_pcap = self._make_evidence(
            endpoint=ep,
            source_type='pcap',
            path='/api/v1/checkout',
            method='POST',
            observed_at=self.ref_time + datetime.timedelta(seconds=2),
            raw_metadata={'is_tls': False, 'http_method': 'POST', 'stream_id': 7},
        )

        corr = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=True)
        http_deps = [d for d in corr.dependencies if d.dependency_type == DependencyType.DUPLICATE_HTTP_OBSERVATION.value]
        self.assertEqual(len(http_deps), 1)
        self.assertTrue(http_deps[0].is_dependent)
        self.assertEqual(http_deps[0].evidence_ids, sorted([ev_har.id, ev_pcap.id]))

        dep_res = EvidenceQualityAssessor(reference_time=self.ref_time).analyze_dependencies([ev_har, ev_pcap])
        self.assertTrue(any(d['dependency_type'] == 'HAR_AND_PCAP_COUPLED_TELEMETRY' for d in dep_res.potential_dependencies))
        self.assertEqual(dep_res.dependency_penalty, 0.85)

    # 2. Independent endpoint observations
    def test_02_two_independent_observations_same_endpoint(self):
        ep = self._make_endpoint(path='/api/v1/customers', method='GET', is_active=True, last_seen=self.ref_time)
        ev_log = self._make_evidence(
            endpoint=ep,
            source_type='server_log',
            path='/api/v1/customers',
            method='GET',
            observed_at=self.ref_time - datetime.timedelta(days=1),
        )
        ev_spec = self._make_evidence(
            endpoint=ep,
            source_type='api_inventory',
            evidence_type='inventory_spec',
            path='/api/v1/customers',
            method='GET',
            observed_at=self.ref_time - datetime.timedelta(days=5),
        )

        corr = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=True)
        self.assertEqual(corr.dependencies, [])
        same_ep_rels = [
            r for r in corr.relationships if r.relationship_type == RelationshipType.SAME_CANONICAL_ENDPOINT.value
        ]
        self.assertEqual(len(same_ep_rels), 1)
        self.assertEqual(same_ep_rels[0].source_types, ['api_inventory', 'server_log'])

        dep_res = EvidenceQualityAssessor(reference_time=self.ref_time).analyze_dependencies([ev_log, ev_spec])
        self.assertEqual(dep_res.independent_source_count, 2)
        self.assertEqual(dep_res.dependency_penalty, 1.0)

    # 3. Duplicate evidence detection
    def test_03_duplicate_evidence_detection(self):
        shared_cert = 'aa' * 32
        ev1 = self._make_evidence(
            source_type='ct_logs',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=2),
            raw_metadata={'fingerprint_sha256': shared_cert, 'provider': 'crt.sh'},
        )
        ev2 = self._make_evidence(
            source_type='ct',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            raw_metadata={'fingerprint_sha256': shared_cert, 'provider': 'certspotter'},
        )
        self._make_evidence(
            source_type='dns',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=2),
            raw_metadata={'record_type': 'A', 'record_value': '192.0.2.10', 'provider': 'passivedns_a'},
        )
        self._make_evidence(
            source_type='dns',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            raw_metadata={'record_type': 'A', 'record_value': '192.0.2.10', 'provider': 'passivedns_b'},
        )

        corr = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=True)
        dep_types = {d.dependency_type for d in corr.dependencies}
        self.assertIn(DependencyType.DUPLICATE_PROVIDER.value, dep_types)
        self.assertIn(DependencyType.DUPLICATE_DNS_FEED.value, dep_types)

        shared_fp = 'f' * 64
        dup_a = self._make_evidence(source_type='server_log', fingerprint=shared_fp, observed_at=self.ref_time)
        dup_b = EndpointEvidence(
            scan=self.scan_a, source_type='server_log', fingerprint=shared_fp, observed_at=self.ref_time
        )
        dep_res = EvidenceQualityAssessor(reference_time=self.ref_time).analyze_dependencies([dup_a, dup_b])
        self.assertEqual(dep_res.duplicate_count, 1)
        self.assertEqual(dep_res.dependency_penalty, 0.80)
        self.assertIn('ct', corr.groups['api.example.com'].source_types)
        self.assertIn('ct_logs', corr.groups['api.example.com'].source_types)
        self.assertEqual(ev1.id in corr.dependencies[0].evidence_ids or ev2.id in corr.dependencies[0].evidence_ids, True)

    # 4. DNS/CT host-level correlation (normalizing ct and ct_logs without route fabrication)
    def test_04_dns_and_ct_host_level_correlation(self):
        inv = ApiInventory.objects.create(
            user=self.user_a, scan=self.scan_a, name='Corp Spec', version='1.0', target_domain='api.example.com'
        )
        InventoryEndpoint.objects.create(inventory=inv, path='/health', http_method='GET')

        ep = self._make_endpoint(path='/api/v1/shadow-candidate', method='GET', is_active=False)
        self._make_evidence(
            endpoint=ep,
            source_type='ct_logs',
            evidence_type='host_discovery',
            host='*.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            raw_metadata={'fingerprint_sha256': 'cc' * 32, 'san_entries': ['*.example.com']},
        )
        self._make_evidence(
            endpoint=ep,
            source_type='dns',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            raw_metadata={'record_type': 'A', 'record_value': '198.51.100.5'},
        )
        # Adding a 'ct' record alongside 'ct_logs' on host without DNS must NOT count as 2 independent sources
        self._make_evidence(
            source_type='ct',
            evidence_type='host_discovery',
            host='ctonly.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            raw_metadata={'fingerprint_sha256': 'dd' * 32, 'san_entries': ['ctonly.example.com']},
        )
        self._make_evidence(
            source_type='ct_logs',
            evidence_type='host_discovery',
            host='ctonly.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=1),
            raw_metadata={'fingerprint_sha256': 'ee' * 32, 'san_entries': ['ctonly.example.com']},
        )

        corr = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=True)
        # CT logs SAN & wildcard coverage must work for 'ct_logs'
        wildcard_rels = [
            r for r in corr.relationships
            if r.relationship_type == RelationshipType.CERTIFICATE_COVERS_HOST.value
            and r.target_identity == 'api.example.com'
            and r.is_wildcard
        ]
        self.assertEqual(len(wildcard_rels), 1)
        self.assertEqual(wildcard_rels[0].source_types, ['ct_logs'])

        # 'ct' + 'ct_logs' alone must NOT fabricate a multi-source SAME_HOSTNAME relationship
        ctonly_same = [
            r for r in corr.relationships
            if r.relationship_type == RelationshipType.SAME_HOSTNAME.value and r.primary_identity == 'ctonly.example.com'
        ]
        self.assertEqual(ctonly_same, [])

        # Zero route fabrication from DNS or CT_LOGS
        route_rels = [
            r for r in corr.relationships if r.relationship_type == RelationshipType.SAME_CANONICAL_ENDPOINT.value
        ]
        self.assertEqual(route_rels, [])

        # Host-level CT/DNS cannot establish Shadow API
        summary = LifecycleReconciliationEngine.reconcile_scan(
            self.scan_a.id, user=self.user_a, correlation_result=corr, reference_time=self.ref_time
        )
        self.assertEqual(summary.reconciled_results[0].lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # 5. Conflicting evidence
    def test_05_conflicting_evidence_observations(self):
        inv = ApiInventory.objects.create(
            user=self.user_a, scan=self.scan_a, name='Deprecated Spec', version='1.0', target_domain='api.example.com'
        )
        inv_ep = InventoryEndpoint.objects.create(
            inventory=inv, path='/api/v1/orders', http_method='GET', is_deprecated=True
        )
        ep = self._make_endpoint(path='/api/v1/orders', method='GET', is_active=True, last_seen=self.ref_time)

        ev_get = self._make_evidence(
            endpoint=ep,
            source_type='server_log',
            host='api.example.com',
            path='/api/v1/orders',
            method='GET',
            observed_at=self.ref_time,
        )
        ev_del = self._make_evidence(
            endpoint=ep,
            source_type='har',
            host='admin.example.com',
            path='/api/v1/orders',
            method='DELETE',
            observed_at=self.ref_time,
        )
        # Naive expired CT timestamp (previously risked naive vs aware TypeError in engine.py)
        self._make_evidence(
            source_type='ct_logs',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time - datetime.timedelta(days=10),
            raw_metadata={'fingerprint_sha256': '12' * 32, 'not_after': '2020-01-01T00:00:00'},
        )

        corr = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=True)
        self.assertTrue(any('EXPIRED_CERTIFICATE' in c for c in corr.conflicts))

        conflict_res = EvidenceQualityAssessor(reference_time=self.ref_time).explain_conflicts_and_uncertainty(
            ep, [ev_get, ev_del], inventory_matches=[inv_ep]
        )
        conflict_types = {c['conflict_type'] for c in conflict_res.conflicts}
        self.assertIn('CONFLICTING_HTTP_METHODS', conflict_types)
        self.assertIn('HOST_DIVERGENCE', conflict_types)
        self.assertIn('DEPRECATED_SPEC_YET_ACTIVE_TRAFFIC', conflict_types)
        self.assertLess(conflict_res.conflict_penalty, 1.0)

    # 6. Missing timestamps
    def test_06_missing_timestamps_handling(self):
        ep = self._make_endpoint(path='/api/v1/missing-ts', method='GET', is_active=False)
        ev_har = self._make_evidence(endpoint=ep, source_type='har', path='/api/v1/missing-ts', observed_at=None)
        ev_pcap = self._make_evidence(
            endpoint=ep,
            source_type='pcap',
            path='/api/v1/missing-ts',
            observed_at=None,
            raw_metadata={'is_tls': False, 'http_method': 'GET'},
        )

        corr = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=True)
        self.assertEqual(sum(1 for c in corr.conflicts if 'MISSING_TIMESTAMP' in c), 2)
        self.assertTrue(
            any(d.dependency_type == DependencyType.DUPLICATE_HTTP_OBSERVATION.value for d in corr.dependencies)
        )

        assessor = EvidenceQualityAssessor(reference_time=self.ref_time)
        fresh = assessor.assess_freshness(ev_har.observed_at, source_type='har')
        self.assertTrue(fresh.is_undetermined)
        self.assertEqual(fresh.freshness_category, 'UNDETERMINED')
        self.assertEqual(fresh.freshness_score, 0.40)

        # Missing timestamps do not yield active classification even after correlation
        ApiInventory.objects.create(
            user=self.user_a, scan=self.scan_a, name='Spec', version='1.0', target_domain='api.example.com'
        )
        InventoryEndpoint.objects.create(
            inventory=ApiInventory.objects.get(scan=self.scan_a), path='/health', http_method='GET'
        )
        summary = LifecycleReconciliationEngine.reconcile_scan(
            self.scan_a.id, user=self.user_a, correlation_result=corr, reference_time=self.ref_time
        )
        self.assertEqual(summary.reconciled_results[0].lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # 7. Mixed timezone timestamps (naive + aware offsets)
    def test_07_mixed_timezone_timestamps(self):
        ist_tz = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
        edt_tz = datetime.timezone(datetime.timedelta(hours=-4))
        t_naive_utc = datetime.datetime(2026, 6, 15, 10, 0, 0)  # Treated as 10:00:00Z
        t_ist_2s = datetime.datetime(2026, 6, 15, 15, 30, 2, tzinfo=ist_tz)  # 10:00:02Z (+2s)
        t_edt_later = datetime.datetime(2026, 6, 15, 6, 1, 0, tzinfo=edt_tz)  # 10:01:00Z (+60s)

        ev_har = self._make_evidence(source_type='har', path='/api/v1/tz', method='GET', observed_at=t_ist_2s)
        ev_pcap_close = self._make_evidence(
            source_type='pcap',
            path='/api/v1/tz',
            method='GET',
            observed_at=t_ist_2s,
            raw_metadata={'is_tls': False, 'http_method': 'GET', 'stream_id': 1},
        )
        ev_pcap_far = self._make_evidence(
            source_type='pcap',
            path='/api/v1/tz',
            method='GET',
            observed_at=t_edt_later,
            raw_metadata={'is_tls': False, 'http_method': 'GET', 'stream_id': 2},
        )
        # Force naive datetime in-memory (treated as UTC) against +05:30 / -04:00 aware timestamps
        ev_har.observed_at = t_naive_utc

        correlator = CrossSourceEvidenceCorrelator(scan=self.scan_a, evidences=[ev_har, ev_pcap_close, ev_pcap_far], endpoints=[], user=self.user_a)
        ev_pcap_close.observed_at = t_ist_2s
        result = correlator.run()
        http_deps = [d for d in result.dependencies if d.dependency_type == DependencyType.DUPLICATE_HTTP_OBSERVATION.value]
        self.assertEqual(len(http_deps), 1)
        self.assertEqual(http_deps[0].evidence_ids, sorted([ev_har.id, ev_pcap_close.id]))

        assessor = EvidenceQualityAssessor(reference_time=self.ref_time)
        self.assertEqual(assessor.assess_freshness(t_ist_2s).freshness_category, 'VERY_FRESH')
        self.assertEqual(
            assessor.assess_freshness(self.ref_time - datetime.timedelta(days=200)).freshness_category, 'STALE'
        )

    # 8. Dependency identification
    def test_08_dependency_identification_persisted(self):
        self._make_evidence(source_type='har', path='/api/v1/dep', method='GET', observed_at=self.ref_time)
        self._make_evidence(
            source_type='pcap',
            path='/api/v1/dep',
            method='GET',
            observed_at=self.ref_time + datetime.timedelta(seconds=1),
            raw_metadata={'is_tls': False, 'http_method': 'GET'},
        )

        task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
        self.scan_a.refresh_from_db()
        persisted = self.scan_a.correlation_data['cross_source_correlation']
        self.assertEqual(len(persisted['dependencies']), 1)
        self.assertEqual(persisted['dependencies'][0]['dependency_type'], DependencyType.DUPLICATE_HTTP_OBSERVATION.value)

    # 9. Exact host matching (no substring bleed between api.example.com and dev-api.example.com)
    def test_09_exact_host_matching_no_substring_bleed(self):
        self._make_evidence(
            source_type='dns',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time,
            raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'},
        )
        self._make_evidence(
            source_type='har',
            host='dev-api.example.com',
            path='/api/v1/dev-secret',
            method='GET',
            observed_at=None,
        )
        ev_dev_pcap = self._make_evidence(
            source_type='har',
            host='dev-api.example.com',
            path='/api/v1/payments',
            method='GET',
            observed_at=self.ref_time,
        )

        corr = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=True)
        api_group = corr.groups['api.example.com']
        dev_group = corr.groups['dev-api.example.com']

        # Relationships & conflicts from dev-api.example.com must NOT leak into api.example.com
        for rel in api_group.relationships:
            self.assertNotIn('dev-api.example.com', rel.primary_identity)
        self.assertEqual(api_group.conflicts, [])
        self.assertTrue(any('MISSING_TIMESTAMP' in c for c in dev_group.conflicts))

        # Stale endpoint on api.example.com must NOT absorb recent HAR from dev-api.example.com in ActivityEvaluator
        inv = ApiInventory.objects.create(
            user=self.user_a, scan=self.scan_a, name='Spec', version='1.0', target_domain='api.example.com'
        )
        InventoryEndpoint.objects.create(inventory=inv, path='/health', http_method='GET')
        ep_api_stale = self._make_endpoint(
            host='api.example.com',
            path='/api/v1/payments',
            method='GET',
            source='server_log',
            is_active=False,
            last_seen=self.ref_time - datetime.timedelta(days=120),
        )
        summary = LifecycleReconciliationEngine.reconcile_scan(
            self.scan_a.id, user=self.user_a, correlation_result=corr, reference_time=self.ref_time
        )
        res_api = next(r for r in summary.reconciled_results if r.endpoint_id == ep_api_stale.id)
        self.assertEqual(res_api.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertNotIn(ev_dev_pcap.id, res_api.supporting_evidence_ids)

    # 10. Tenant isolation
    def test_10_tenant_isolation_and_persistence(self):
        self.scan_a.correlation_data = {'celery_task_id': 'tenant-a-task'}
        self.scan_a.save(update_fields=['correlation_data'])
        self._make_evidence(scan=self.scan_a, source_type='dns', host='api.example.com', path='/', observed_at=self.ref_time)
        self._make_evidence(scan=self.scan_b, source_type='dns', host='partner.example.org', path='/', observed_at=self.ref_time)

        with self.assertRaises(AuthorizationError):
            CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_b, persist=True)
        with self.assertRaises(AuthorizationError):
            CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.staff_user, persist=True)
        with self.assertRaises(AuthorizationError):
            task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_b.id)

        self.scan_a.refresh_from_db()
        self.assertNotIn('cross_source_correlation', self.scan_a.correlation_data)

        # Invalid user_id fails closed
        err_res = task_correlate_scan_evidence(self.scan_a.id, user_id=999999)
        self.assertEqual(err_res['status'], 'error')

        # Separate tenant scans remain isolated
        task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
        task_correlate_scan_evidence(self.scan_b.id, user_id=self.user_b.id)
        self.scan_a.refresh_from_db()
        self.scan_b.refresh_from_db()
        self.assertNotIn('partner.example.org', self.scan_a.correlation_data['cross_source_correlation']['groups'])
        self.assertNotIn('api.example.com', self.scan_b.correlation_data['cross_source_correlation']['groups'])

    # 11. Idempotent persistence
    def test_11_idempotent_correlation_persistence(self):
        self._make_evidence(
            source_type='dns',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time,
            raw_metadata={'record_type': 'A', 'record_value': '192.0.2.50'},
        )

        res1 = task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
        self.scan_a.refresh_from_db()
        first_persisted = dict(self.scan_a.correlation_data['cross_source_correlation'])

        res2 = task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
        self.scan_a.refresh_from_db()
        second_persisted = dict(self.scan_a.correlation_data['cross_source_correlation'])

        self.assertEqual(res1['correlation_digest'], res2['correlation_digest'])
        self.assertEqual(first_persisted['correlation_digest'], second_persisted['correlation_digest'])
        self.assertEqual(first_persisted['schema_version'], CORRELATION_SCHEMA_VERSION)
        self.assertEqual(first_persisted['groups'], second_persisted['groups'])
        self.assertEqual(first_persisted['relationships'], second_persisted['relationships'])
        self.assertEqual(first_persisted['dependencies'], second_persisted['dependencies'])
        self.assertEqual(first_persisted['conflicts'], second_persisted['conflicts'])
        self.assertEqual(
            ScanSourceRun.objects.filter(scan=self.scan_a, source_name='correlation_engine').count(), 1
        )

    # 12. Celery retry behavior on transient DB failure
    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    def test_12_celery_retry_behavior_transient_db_error(self):
        self._make_evidence(
            source_type='dns',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time,
            raw_metadata={'record_type': 'A', 'record_value': '192.0.2.55'},
        )

        real_persist = CrossSourceEvidenceCorrelator.persist_correlation_result
        call_counter = {'count': 0}

        def _flaky_persist(*args, **kwargs):
            call_counter['count'] += 1
            if call_counter['count'] == 1:
                raise OperationalError('database is locked; token=secret_value_should_redact')
            return real_persist(*args, **kwargs)

        with patch.object(CrossSourceEvidenceCorrelator, 'persist_correlation_result', side_effect=_flaky_persist):
            # Both MockCeleryApp (raises OperationalError) and real Celery eager mode
            # (raises celery.exceptions.Retry when EAGER_PROPAGATES=True) halt attempt #1 cleanly.
            try:
                async_res = task_correlate_scan_evidence.apply_async(args=[self.scan_a.id, self.user_a.id])
                out = async_res.get() if hasattr(async_res, 'get') else async_res
                self.assertEqual(out['status'], 'success')
            except _TRANSIENT_OR_RETRY_EXCEPTIONS as exc:
                if _CeleryRetry is not None and isinstance(exc, _CeleryRetry):
                    self.assertEqual(exc.when, 10)
                    self.assertIsInstance(exc.exc, OperationalError)
                # Subsequent delivery with retries=1 succeeds cleanly without duplicates
                task_correlate_scan_evidence.push_request(retries=1)
                try:
                    retry_out = task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
                finally:
                    task_correlate_scan_evidence.pop_request()
                self.assertEqual(retry_out['status'], 'success')

        self.scan_a.refresh_from_db()
        self.assertIn('cross_source_correlation', self.scan_a.correlation_data)
        warn_logs = list(
            ScanLog.objects.filter(scan=self.scan_a, module='correlation_engine', level='WARNING').values_list(
                'message', flat=True
            )
        )
        self.assertTrue(any('Transient DB failure' in m for m in warn_logs))
        self.assertFalse(any('secret_value_should_redact' in m for m in warn_logs))

    # 13. Preservation of existing JSON keys and metadata across both engines
    def test_13_preservation_of_existing_json_keys_and_metadata(self):
        initial_meta = {
            'celery_task_id': 'worker-task-xyz',
            'dispatched_at': '2026-06-15T12:00:00+00:00',
            'lease_expires_at': '2026-06-15T12:05:00+00:00',
            'recovery_count': 1,
        }
        self.scan_a.correlation_data = dict(initial_meta)
        self.scan_a.save(update_fields=['correlation_data'])

        # Legacy empty-scan correlate_findings must NOT wipe Celery metadata
        correlate_findings(self.scan_a)
        self.scan_a.refresh_from_db()
        for k, v in initial_meta.items():
            self.assertEqual(self.scan_a.correlation_data.get(k), v)
        self.assertEqual(self.scan_a.correlation_data.get('path_groups'), {})
        self.assertEqual(self.scan_a.correlation_data.get('confidence_map'), {})

        # Cross-source correlation persists alongside Celery + legacy keys
        self._make_evidence(
            source_type='har', host='api.example.com', path='/api/v1/items', method='GET', observed_at=self.ref_time
        )
        task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
        self.scan_a.refresh_from_db()
        self.assertIn('cross_source_correlation', self.scan_a.correlation_data)

        # Populated legacy correlate_findings must preserve both Celery metadata and cross_source_correlation
        self._make_endpoint(
            path='/api/v1/items', method='GET', source='har', is_active=True, last_seen=self.ref_time
        )
        with patch('scanner.modules.correlation_engine.probe_endpoint_safely', return_value={'status': 'CONFIRMED_ACTIVE', 'status_code': 200}), \
             patch('scanner.modules.correlation_engine.robust_head', return_value=None):
            correlate_findings(self.scan_a)

        self.scan_a.refresh_from_db()
        for k, v in initial_meta.items():
            self.assertEqual(self.scan_a.correlation_data.get(k), v)
        self.assertIn('path_groups', self.scan_a.correlation_data)
        self.assertIn('confidence_map', self.scan_a.correlation_data)
        self.assertIn('cross_source_correlation', self.scan_a.correlation_data)

    # 14. Persisted correlation equals the engine result
    def test_14_persisted_correlation_equals_engine_result(self):
        ep = self._make_endpoint(path='/api/v1/sync', method='POST', is_active=True, last_seen=self.ref_time)
        self._make_evidence(endpoint=ep, source_type='har', path='/api/v1/sync', method='POST', observed_at=self.ref_time)
        self._make_evidence(
            endpoint=ep,
            source_type='pcap',
            path='/api/v1/sync',
            method='POST',
            observed_at=self.ref_time + datetime.timedelta(seconds=3),
            raw_metadata={'is_tls': False, 'http_method': 'POST'},
        )
        self._make_evidence(
            source_type='ct_logs',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time,
            raw_metadata={'fingerprint_sha256': '56' * 32, 'san_entries': ['api.example.com']},
        )

        engine_res = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, persist=False)
        task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)

        self.scan_a.refresh_from_db()
        persisted = self.scan_a.correlation_data['cross_source_correlation']
        engine_dict = engine_res.to_dict()

        for key in (
            'scan_id',
            'scan_domain',
            'total_evidence_evaluated',
            'total_endpoints_evaluated',
            'total_relationships_identified',
            'groups',
            'relationships',
            'inventory_matches',
            'dependencies',
            'conflicts',
        ):
            self.assertEqual(persisted[key], engine_dict[key])
        self.assertEqual(persisted['correlation_digest'], engine_res.get_correlation_digest())
        self.assertEqual(persisted['schema_version'], CORRELATION_SCHEMA_VERSION)

    # 15. Evidence-quality weights & discounts invariant
    def test_15_evidence_quality_formula_unchanged(self):
        ev = self._make_evidence(
            source_type='server_log',
            path='/api/v1/orders',
            observed_at=self.ref_time - datetime.timedelta(days=2),
            raw_metadata={'status_code': 200},
        )
        ind = EvidenceQualityAssessor(reference_time=self.ref_time).compute_quality_indicator([ev])
        expected_raw = (
            0.20 * ind.provenance_score
            + 0.20 * ind.timestamp_availability_score
            + 0.20 * ind.freshness_score
            + 0.20 * ind.structural_validity_score
            + 0.20 * ind.verification_score
        )
        self.assertAlmostEqual(
            ind.indicator_score,
            expected_raw * ind.dependency_discount * ind.conflict_discount,
            places=3,
        )

    # 16. Bayesian & DS inputs + direct/preview/persisted lifecycle consistency unchanged
    def test_16_bayesian_ds_inputs_and_lifecycle_consistency_unchanged(self):
        inv = ApiInventory.objects.create(
            user=self.user_a,
            scan=self.scan_a,
            name='Orders API',
            version='1.0',
            target_domain='api.example.com',
            imported_at=self.ref_time - datetime.timedelta(days=5),
        )
        InventoryEndpoint.objects.create(inventory=inv, path='/api/v1/documented', http_method='GET')

        ep_shadow = self._make_endpoint(
            path='/api/v1/undocumented',
            method='POST',
            source='har',
            is_active=True,
            verification_status='CONFIRMED_ACTIVE',
            response_code=200,
            last_seen=self.ref_time - datetime.timedelta(days=2),
        )
        self._make_evidence(
            endpoint=ep_shadow,
            source_type='har',
            path='/api/v1/undocumented',
            method='POST',
            observed_at=self.ref_time - datetime.timedelta(days=2),
        )
        # Host-level CT record on same scan should NOT fabricate activity or corrupt other routes
        self._make_evidence(
            source_type='ct_logs',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time,
            raw_metadata={'fingerprint_sha256': '78' * 32, 'san_entries': ['api.example.com']},
        )
        # Endpoint backed only by fake empty-evidence synthetic correlation relationship cannot promote active
        fake_rel = CorrelationRelationship(
            relationship_id='fake001',
            primary_identity='GET https://api.example.com/api/v1/doc-only',
            target_identity='evidence:0',
            relationship_type=RelationshipType.OBSERVED_IN_HAR.value,
            matching_method=MatchMethod.HAR_APPLICATION_LOG.value,
            source_types=['har'],
            evidence_ids=[],
            matching_attributes={'hostname': 'api.example.com', 'path': '/api/v1/doc-only', 'method': 'GET'},
            last_observed_at=self.ref_time.isoformat(),
        )
        ep_fake = self._make_endpoint(
            path='/api/v1/doc-only', method='GET', source='javascript', is_active=False
        )
        fake_corr = EvidenceCorrelationResult(
            scan_id=self.scan_a.id,
            scan_domain='api.example.com',
            correlated_at=self.ref_time.isoformat(),
            total_evidence_evaluated=0,
            total_endpoints_evaluated=1,
            total_relationships_identified=1,
            relationships=[fake_rel],
        )
        fake_res = LifecycleReconciliationEngine(self.scan_a, self.user_a, reference_time=self.ref_time).reconcile_endpoint(
            ep_fake, [], fake_corr, InventoryCorrelationMatcher.from_scan(self.scan_a, user=self.user_a)
        )
        self.assertEqual(fake_res.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        ep_fake.delete()

        # Verify Bayesian and DS input vectors remain exact inside run_full_scan()
        captured_bayes = []
        captured_ds = []

        def _cap_bayes(items, *, prior=0.5, independence_grouping=True):
            captured_bayes.append((items, prior, independence_grouping))
            return fuse_bayesian_log_odds(items, prior=prior, independence_grouping=independence_grouping)

        def _cap_ds(items, *, base_uncertainty=0.10):
            captured_ds.append(items)
            return fuse_ds_detailed(items, base_uncertainty=base_uncertainty)

        self.scan_a.status = 'scanning'
        self.scan_a.save(update_fields=['status'])

        with patch('django.utils.timezone.now', return_value=self.ref_time), \
             patch('scanner.modules.wayback_scanner.scan_wayback', return_value=0), \
             patch('scanner.modules.js_scraper.scrape_javascript', return_value=0), \
             patch('scanner.modules.ct_scanner.scan_ct_logs', return_value=0), \
             patch('scanner.modules.correlation_engine.probe_endpoint_safely', return_value={'status': 'CONFIRMED_ACTIVE', 'status_code': 200}), \
             patch('scanner.modules.correlation_engine.robust_head', return_value=None), \
             patch('scanner.ai.behavioral_anomaly.detect_anomalies', return_value=0), \
             patch('scanner.ai.llm_reporter.generate_threat_reports', return_value=0), \
             patch('scanner.modules.evidence_fusion.fuse_bayesian_log_odds', side_effect=_cap_bayes), \
             patch('scanner.modules.evidence_fusion_ds.fuse_ds_detailed', side_effect=_cap_ds):
            run_full_scan(self.scan_a.id)

        self.scan_a.refresh_from_db()
        self.assertIn('cross_source_correlation', self.scan_a.correlation_data)
        self.assertIn('path_groups', self.scan_a.correlation_data)
        self.assertEqual(len(captured_bayes), 1)
        self.assertEqual(len(captured_ds), 1)
        b_items, b_prior, b_group = captured_bayes[0]
        d_items = captured_ds[0]
        self.assertEqual(b_prior, 0.50)
        self.assertFalse(b_group)
        for bi, di in zip(b_items, d_items):
            self.assertEqual(bi['source_type'], di['source_type'])
            self.assertEqual(bi['prob'], di['prob'])
            self.assertEqual(bi['quality'], di['quality'])
            self.assertEqual(bi['observed'], di['observed'])

        # Persisted, direct, and preview classification agree
        ra = RiskAssessment.objects.get(endpoint=ep_shadow)
        self.assertEqual(ra.lifecycle_category, LifecycleCategory.SHADOW_API.value)

        reg_inv, dep_cat, has_inv = build_inventory_index(scan=self.scan_a, domain=self.scan_a.domain)
        direct_cat, _ = classify_endpoint_lifecycle(
            ep_shadow,
            list(ep_shadow.evidence_items.all()),
            reg_inv,
            dep_cat,
            has_inventory_baseline=has_inv,
            reference_time=self.ref_time,
        )
        preview = preview_reclassify_scan_endpoints(self.scan_a, reference_time=self.ref_time)
        reclass = reclassify_scan_endpoints(self.scan_a, reference_time=self.ref_time)
        self.assertEqual(direct_cat, LifecycleCategory.SHADOW_API.value)
        self.assertEqual(preview['counts'], reclass)
        self.assertEqual(reclass[LifecycleCategory.SHADOW_API.value], 1)

    def test_17_celery_retry_exhausted_bounded_no_infinite_loop(self):
        self._make_evidence(
            source_type='dns',
            evidence_type='host_discovery',
            host='api.example.com',
            path='/',
            method='UNKNOWN',
            observed_at=self.ref_time,
            raw_metadata={'record_type': 'A', 'record_value': '192.0.2.99'},
        )

        with patch.object(
            CrossSourceEvidenceCorrelator,
            'persist_correlation_result',
            side_effect=OperationalError('persistent pg failure; token=secret_exhaust_99'),
        ):
            task_correlate_scan_evidence.push_request(retries=1)
            try:
                with self.assertRaises(OperationalError):
                    task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
            finally:
                task_correlate_scan_evidence.pop_request()

        err_logs = list(
            ScanLog.objects.filter(scan=self.scan_a, module='correlation_engine', level='ERROR').values_list(
                'message', flat=True
            )
        )
        self.assertTrue(any('failed permanently after 1 retries' in m for m in err_logs))
        self.assertFalse(any('secret_exhaust_99' in m for m in err_logs))

    def test_18_orchestrator_cleanup_respects_atomic_transaction_boundary(self):
        # Inside TestCase atomic block, stale connection cleanup must NOT close active transaction socket
        self.assertTrue(connection.in_atomic_block)
        with patch.object(connection, 'close_if_unusable_or_obsolete', wraps=connection.close_if_unusable_or_obsolete) as spy_close:
            _cleanup_stale_db_connections()
            spy_close.assert_not_called()

        # Outside atomic blocks, cleanup delegates to close_if_unusable_or_obsolete on both entry & failure finally
        fake_conn = MagicMock(in_atomic_block=False)
        with patch('django.db.connections.all', return_value=[fake_conn]):
            _cleanup_stale_db_connections()
        fake_conn.close_if_unusable_or_obsolete.assert_called_once()

        self.scan_a.status = 'scanning'
        self.scan_a.save(update_fields=['status'])
        with patch('scanner.orchestrator._cleanup_stale_db_connections') as mock_cleanup, \
             patch('scanner.orchestrator.is_scan_stopped', side_effect=RuntimeError('simulated phase abort')):
            run_full_scan(self.scan_a.id)
        self.assertEqual(mock_cleanup.call_count, 2)
        self.scan_a.refresh_from_db()
        self.assertEqual(self.scan_a.status, 'failed')
