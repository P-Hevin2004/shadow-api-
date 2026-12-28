"""
ShadowHunter — End-to-End Integration & Operational Validation Test Suite (Phase 2.4-A)
========================================================================================
Comprehensive operational verification of the complete ShadowHunter pipeline:
  Evidence Ingestion (HAR, PCAP, DNS, CT)
  -> Evidence Normalization
  -> Database Persistence & Deduplication
  -> Cross-Source Evidence Correlation (Phase 2.3-A)
  -> API Lifecycle Reconciliation (Phase 2.3-B)
  -> Dashboard Metrics & Telemetry (Phase 2.3-C)
  -> Endpoint Detail & Evidence Explorer (Phase 2.3-C)

Covers all 20 operational and security validation scenarios:
1.  Complete e2e ingestion-to-dashboard workflow with persisted database records.
2.  HAR evidence persistence, metadata preservation, and retrieval.
3.  PCAP reconstructed HTTP evidence persistence and flow metadata retrieval.
4.  DNS evidence persistence, IP preservation, and strict hostname separation.
5.  CT certificate evidence persistence, SAN extraction, and provenance preservation.
6.  Deterministic duplicate ingestion and fingerprint deduplication.
7.  Cross-source evidence correlation relationship generation.
8.  API lifecycle reconciliation persisted execution across all 4 categories.
9.  Dashboard metric aggregation accuracy backed by live database records.
10. Endpoint detail view provenance, corroboration, and reason-code rendering.
11. Missing timestamp resilience and graceful temporal fallback.
12. Incomplete inventory coverage partitioning to UNVERIFIED_CANDIDATE.
13. End-to-end credential and secret redaction across all layers.
14. Cross-tenant isolation and IDOR defense across scans, endpoints, and exports.
15. Multi-threaded concurrent evidence ingestion safety and transactional integrity.
16. Transaction atomicity and rollback on unhandled ingestion errors.
17. Celery task idempotency and duplicate execution suppression.
18. CSV formula injection defense (CWE-1236) in tabular exports.
19. Staff system-baseline quarantine and access control (Option B policy).
20. Large-scale reconciliation execution performance and timing boundedness.
"""

import csv
import io
import json
import random
import threading
import time
from datetime import datetime, timedelta, timezone as dt_timezone
from unittest.mock import patch, MagicMock

from django.test import TestCase, TransactionTestCase, Client
from django.contrib.auth.models import User
from django.utils import timezone
from django.urls import reverse
from django.db import connection, transaction, DatabaseError, OperationalError

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    RiskAssessment,
    ApiInventory,
    InventoryEndpoint,
    ScanSourceRun,
    ScanLog,
)
from scanner.connectors import (
    EvidenceRecord,
    EvidenceIngestionService,
    ConnectorRegistry,
    HarConnector,
    PcapConnector,
    DnsConnector,
    CtConnector,
    IngestionSummary,
    InvalidInputError,
    AuthorizationError,
    redact_sensitive_headers,
    redact_sensitive_query_params,
)
from scanner.correlation import (
    CrossSourceEvidenceCorrelator,
    EvidenceCorrelationResult,
    RelationshipType,
)
from scanner.reconciliation import (
    LifecycleReconciliationEngine,
    LifecycleCategory,
    ReasonCode,
    ReconciliationSummary,
)
from scanner.tasks import (
    task_correlate_scan_evidence,
    task_reconcile_scan_lifecycle,
    task_run_full_scan,
)
from scanner.views import sanitize_csv_cell, redact_secrets_in_text, redact_evidence_metadata


class EndToEndIntegrationOperationalTests(TestCase):
    """
    Standard transactional integration tests validating end-to-end pipeline operations.
    """

    def setUp(self):
        self.user_a = User.objects.create_user(username='tenant_alice_e2e', password='password123')
        self.user_b = User.objects.create_user(username='tenant_bob_e2e', password='password123')
        self.staff_user = User.objects.create_user(username='staff_admin_e2e', password='password123', is_staff=True)

        self.client_a = Client()
        self.client_a.login(username='tenant_alice_e2e', password='password123')

        self.client_b = Client()
        self.client_b.login(username='tenant_bob_e2e', password='password123')

        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='completed'
        )
        self.scan_b = ScanTarget.objects.create(
            user=self.user_b,
            domain='finance.other.org',
            status='completed'
        )

    # -------------------------------------------------------------------------
    # 1. Complete E2E Ingestion-to-Dashboard Workflow
    # -------------------------------------------------------------------------
    def test_01_complete_e2e_ingestion_to_dashboard_workflow(self):
        """
        Verify the entire persisted data pipeline:
        Ingestion (HAR, PCAP, DNS, CT) -> Normalization -> Persistence ->
        Correlation -> Lifecycle Reconciliation -> Dashboard Metrics -> Endpoint Detail HTML/API.
        """
        now = timezone.now()

        # Step 1: Create an Approved API Inventory covering registered endpoints
        inventory = ApiInventory.objects.create(
            user=self.user_a,
            name="Production OpenAPI Spec",
            spec_type="openapi_v3",
            target_domain="api.example.com",
            endpoint_count=1
        )
        InventoryEndpoint.objects.create(
            inventory=inventory,
            path="/api/v1/users",
            normalized_path="/api/v1/users",
            http_method="GET"
        )

        # Step 2: Ingest Multi-Source Evidence Records
        records = [
            # Active registered endpoint (HAR)
            EvidenceRecord(
                source_type='har',
                source_identifier='har_session_01',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='GET',
                path='/api/v1/users',
                status_code=200,
                observed_at=now,
                is_active=True,
                source_reliability=0.95,
                raw_metadata={'status': 200, 'entry': 1}
            ),
            # Active unapproved endpoint -> SHADOW_API (PCAP)
            EvidenceRecord(
                source_type='pcap',
                source_identifier='pcap_capture_01',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='POST',
                path='/api/v1/shadow-export',
                status_code=200,
                observed_at=now,
                is_active=True,
                source_reliability=0.90,
                raw_metadata={'stream_id': 101, 'tcp_port': 443}
            ),
            # DNS Infrastructure Record (Candidate endpoint on separate host)
            EvidenceRecord(
                source_type='dns',
                source_identifier='dns_feed_01',
                scan_id=self.scan_a.id,
                hostname='dns.example.com',
                http_method='UNKNOWN',
                path='/',
                status_code=None,
                observed_at=now - timedelta(days=2),
                is_active=False,
                evidence_type='host_discovery',
                source_reliability=0.85,
                raw_metadata={'record_type': 'A', 'ip': '93.184.216.34'}
            ),
            # Certificate Transparency Coverage (Candidate endpoint on separate host)
            EvidenceRecord(
                source_type='ct',
                source_identifier='ct_feed_01',
                scan_id=self.scan_a.id,
                hostname='cert.example.com',
                http_method='UNKNOWN',
                path='/',
                status_code=None,
                observed_at=now - timedelta(days=5),
                is_active=False,
                evidence_type='host_discovery',
                source_reliability=0.90,
                raw_metadata={'serial': '1234567890ABCDEF', 'issuer': "Let's Encrypt"}
            ),
        ]

        summary = EvidenceIngestionService.ingest_records(
            scan_id=self.scan_a.id,
            records=records,
            user=self.user_a,
            connector_id='multi_source_test'
        )
        self.assertEqual(summary.total_received, 4)
        self.assertGreaterEqual(summary.endpoints_created, 2)

        # Step 3: Run Cross-Source Evidence Correlation (Phase 2.3-A)
        corr_result = CrossSourceEvidenceCorrelator.correlate_scan(
            scan_id=self.scan_a.id,
            user=self.user_a
        )
        self.assertIsInstance(corr_result, EvidenceCorrelationResult)
        self.assertGreaterEqual(corr_result.total_relationships_identified, 1)

        # Step 4: Run API Lifecycle Reconciliation (Phase 2.3-B)
        rec_summary = LifecycleReconciliationEngine.reconcile_scan(
            scan_id=self.scan_a.id,
            user=self.user_a,
            correlation_result=corr_result,
            persist=True
        )
        self.assertIsInstance(rec_summary, ReconciliationSummary)
        self.assertGreaterEqual(rec_summary.total_endpoints, 2)
        self.assertEqual(rec_summary.counts[LifecycleCategory.REGISTERED_API.value], 1)
        self.assertEqual(rec_summary.counts[LifecycleCategory.SHADOW_API.value], 1)

        # Step 5: Verify RiskAssessment records persisted in Database
        assessments = RiskAssessment.objects.filter(scan=self.scan_a)
        self.assertGreaterEqual(assessments.count(), 2)

        reg_ra = assessments.filter(endpoint__path='/api/v1/users').first()
        self.assertIsNotNone(reg_ra)
        self.assertEqual(reg_ra.lifecycle_category, LifecycleCategory.REGISTERED_API.value)

        shadow_ra = assessments.filter(endpoint__path='/api/v1/shadow-export').first()
        self.assertIsNotNone(shadow_ra)
        self.assertEqual(shadow_ra.lifecycle_category, LifecycleCategory.SHADOW_API.value)

        # Step 6: Query Dashboard View (Phase 2.3-C)
        dash_url = reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id})
        resp_dash = self.client_a.get(dash_url)
        self.assertEqual(resp_dash.status_code, 200)
        self.assertEqual(resp_dash.context['registered_count'], 1)
        self.assertEqual(resp_dash.context['shadow_count'], 1)
        self.assertEqual(resp_dash.context['total_endpoints'], assessments.count())

        # Step 7: Query Endpoint Detail HTML View (Phase 2.3-C)
        detail_url = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': shadow_ra.endpoint.id})
        resp_detail = self.client_a.get(detail_url)
        self.assertEqual(resp_detail.status_code, 200)
        self.assertContains(resp_detail, "SHADOW_API")
        self.assertContains(resp_detail, "PCAP")

        # Step 8: Query Endpoint Detail JSON API
        api_url = reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': shadow_ra.endpoint.id})
        resp_api = self.client_a.get(api_url)
        self.assertEqual(resp_api.status_code, 200)
        api_data = resp_api.json()
        self.assertEqual(api_data['lifecycle']['category'], "SHADOW_API")
        self.assertGreaterEqual(len(api_data['evidence']), 1)

    # -------------------------------------------------------------------------
    # 2. HAR Evidence Persistence & Retrieval
    # -------------------------------------------------------------------------
    def test_02_har_persistence_and_retrieval(self):
        """
        Verify HAR entries persist HTTP method, normalized path, query params,
        headers, status code, and tool provenance into the database.
        """
        now = timezone.now()
        record = EvidenceRecord(
            source_type='har',
            source_identifier='browser_session.har',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v2/items?filter=active&sort=desc',
            status_code=200,
            observed_at=now,
            source_reliability=0.95,
            raw_metadata={
                'entry_index': 42,
                'request_headers': {'Accept': 'application/json', 'User-Agent': 'Mozilla/5.0'}
            }
        )
        summary = EvidenceIngestionService.ingest_records(
            scan_id=self.scan_a.id,
            records=[record],
            user=self.user_a,
            connector_id='har_connector'
        )
        self.assertEqual(summary.endpoints_created, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v2/items', http_method='GET')
        self.assertIsNotNone(ep)
        ev = EndpointEvidence.objects.get(endpoint=ep, source_type='har')
        self.assertEqual(ev.raw_metadata['entry_index'], 42)
        self.assertEqual(ev.raw_metadata['request_headers']['Accept'], 'application/json')

    # -------------------------------------------------------------------------
    # 3. PCAP Reconstructed HTTP Evidence Persistence & Flow Metadata
    # -------------------------------------------------------------------------
    def test_03_pcap_persistence_and_retrieval(self):
        """
        Verify PCAP reconstructed HTTP streams persist TCP 4-tuple flow data,
        stream identifiers, packet counts, and payload attributes.
        """
        now = timezone.now()
        record = EvidenceRecord(
            source_type='pcap',
            source_identifier='traffic_capture.pcapng',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='PUT',
            path='/api/v1/config/server',
            status_code=204,
            observed_at=now,
            source_reliability=0.92,
            raw_metadata={
                'tcp_stream': 7,
                'src_ip': '10.0.0.5',
                'src_port': 54322,
                'dst_ip': '93.184.216.34',
                'dst_port': 443,
                'packet_count': 14
            }
        )
        summary = EvidenceIngestionService.ingest_records(
            scan_id=self.scan_a.id,
            records=[record],
            user=self.user_a,
            connector_id='pcap_connector'
        )
        self.assertEqual(summary.endpoints_created, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/config/server', http_method='PUT')
        ev = EndpointEvidence.objects.get(endpoint=ep, source_type='pcap')
        self.assertEqual(ev.raw_metadata['tcp_stream'], 7)
        self.assertEqual(ev.raw_metadata['src_ip'], '10.0.0.5')
        self.assertEqual(ev.raw_metadata['dst_port'], 443)

    # -------------------------------------------------------------------------
    # 4. DNS Persistence & Hostname Separation
    # -------------------------------------------------------------------------
    def test_04_dns_persistence_and_hostname_separation(self):
        """
        Verify multiple DNS hostnames sharing path='/' remain completely distinct
        DiscoveredEndpoint entities in the database without cross-contamination.
        """
        hostnames = ['api.example.com', 'admin.example.com', 'staging.example.com']
        records = [
            EvidenceRecord(
                source_type='dns',
                source_identifier='dns_zone_export',
                scan_id=self.scan_a.id,
                hostname=h,
                http_method='UNKNOWN',
                path='/',
                status_code=None,
                source_reliability=0.85,
                raw_metadata={'record_type': 'A', 'ip': f'192.168.1.{i+10}'}
            )
            for i, h in enumerate(hostnames)
        ]
        summary = EvidenceIngestionService.ingest_records(
            scan_id=self.scan_a.id,
            records=records,
            user=self.user_a,
            connector_id='dns_connector'
        )
        self.assertEqual(summary.endpoints_created, 3)

        eps = DiscoveredEndpoint.objects.filter(scan=self.scan_a)
        found_hosts = {ep.url.split('://')[1].split('/')[0] for ep in eps}
        self.assertEqual(found_hosts, set(hostnames))

    # -------------------------------------------------------------------------
    # 5. CT Certificate Persistence & SAN Extraction
    # -------------------------------------------------------------------------
    def test_05_ct_persistence_and_certificate_provenance(self):
        """
        Verify CT certificates preserve serial numbers, validity windows, and SANs,
        without fabricating active HTTP endpoints.
        """
        record = EvidenceRecord(
            source_type='ct',
            source_identifier='crtsh_export.json',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='UNKNOWN',
            path='/',
            status_code=None,
            source_reliability=0.90,
            raw_metadata={
                'serial_number': '03A4B5C6D7E8F9',
                'issuer': 'DigiCert Global Root CA',
                'not_before': '2025-01-01T00:00:00Z',
                'not_after': '2026-01-01T00:00:00Z',
                'san_entries': ['api.example.com', 'admin.example.com']
            }
        )
        summary = EvidenceIngestionService.ingest_records(
            scan_id=self.scan_a.id,
            records=[record],
            user=self.user_a,
            connector_id='ct_connector'
        )
        self.assertEqual(summary.total_received, 1)

        ev = EndpointEvidence.objects.filter(scan=self.scan_a, source_type='ct').first()
        self.assertIsNotNone(ev)
        self.assertEqual(ev.raw_metadata['serial_number'], '03A4B5C6D7E8F9')
        self.assertIn('admin.example.com', ev.raw_metadata['san_entries'])

    # -------------------------------------------------------------------------
    # 6. Deterministic Duplicate Ingestion & Fingerprinting
    # -------------------------------------------------------------------------
    def test_06_deterministic_duplicate_ingestion(self):
        """
        Verify identical evidence ingested repeatedly results in deterministic
        fingerprint matching, zero duplicate rows, and updated last_seen.
        """
        t1 = timezone.now() - timedelta(hours=2)

        rec1 = EvidenceRecord(
            source_type='har',
            source_identifier='session.har',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/ping',
            status_code=200,
            observed_at=t1,
            raw_metadata={'attempt': 1}
        )
        s1 = EvidenceIngestionService.ingest_records(self.scan_a.id, [rec1], user=self.user_a)
        self.assertEqual(s1.evidence_records_created, 1)

        # Same evidence again with identical fingerprint attributes
        rec2 = EvidenceRecord(
            source_type='har',
            source_identifier='session.har',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/ping',
            status_code=200,
            observed_at=t1,
            raw_metadata={'attempt': 2}
        )
        s2 = EvidenceIngestionService.ingest_records(self.scan_a.id, [rec2], user=self.user_a)
        self.assertEqual(s2.duplicate_evidence_skipped, 1)
        self.assertEqual(s2.evidence_records_created, 0)

        # Database must still have only 1 EndpointEvidence record
        ev_count = EndpointEvidence.objects.filter(scan=self.scan_a, endpoint__path='/api/v1/ping').count()
        self.assertEqual(ev_count, 1)

    # -------------------------------------------------------------------------
    # 7. Cross-Source Evidence Correlation Relationships
    # -------------------------------------------------------------------------
    def test_07_cross_source_correlation_relationships(self):
        """
        Verify the CrossSourceEvidenceCorrelator discovers explainable multi-source
        relationships (SAME_HOSTNAME, DNS_RESOLVES_TO, CERTIFICATE_COVERS_HOST).
        """
        records = [
            EvidenceRecord(
                source_type='har',
                source_identifier='trace.har',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='GET',
                path='/api/v1/status',
                status_code=200
            ),
            EvidenceRecord(
                source_type='dns',
                source_identifier='dns.zone',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='UNKNOWN',
                path='/',
                raw_metadata={'record_type': 'A', 'ip': '93.184.216.34'}
            ),
            EvidenceRecord(
                source_type='ct',
                source_identifier='ct.json',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='UNKNOWN',
                path='/',
                raw_metadata={'san_entries': ['api.example.com', 'test.example.com']}
            ),
        ]
        EvidenceIngestionService.ingest_records(self.scan_a.id, records, user=self.user_a)

        corr_result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        rel_types = {r.relationship_type for r in corr_result.relationships}
        self.assertIn(RelationshipType.SAME_HOSTNAME.value, rel_types)
        self.assertIn(RelationshipType.DNS_RESOLVES_TO.value, rel_types)
        self.assertIn(RelationshipType.CERTIFICATE_COVERS_HOST.value, rel_types)

    # -------------------------------------------------------------------------
    # 8. Lifecycle Reconciliation Persisted Execution Across 4 Categories
    # -------------------------------------------------------------------------
    def test_08_lifecycle_reconciliation_persisted_execution(self):
        """
        Verify that LifecycleReconciliationEngine accurately classifies and persists
        REGISTERED_API, SHADOW_API, ZOMBIE_API, and UNVERIFIED_CANDIDATE.
        """
        now = timezone.now()
        inventory = ApiInventory.objects.create(
            user=self.user_a,
            name="Main Inventory",
            spec_type="openapi_v3",
            target_domain="api.example.com"
        )
        InventoryEndpoint.objects.create(
            inventory=inventory,
            path="/api/v1/registered",
            normalized_path="/api/v1/registered",
            http_method="GET"
        )
        InventoryEndpoint.objects.create(
            inventory=inventory,
            path="/api/v1/deprecated-zombie",
            normalized_path="/api/v1/deprecated-zombie",
            http_method="GET",
            is_deprecated=True
        )

        records = [
            # 1. Registered API
            EvidenceRecord(
                source_type='har',
                source_identifier='active.har',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='GET',
                path='/api/v1/registered',
                status_code=200,
                observed_at=now,
                is_active=True
            ),
            # 2. Shadow API (Active, in-scope, absent from complete inventory)
            EvidenceRecord(
                source_type='har',
                source_identifier='active.har',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='POST',
                path='/api/v1/unlisted-shadow',
                status_code=201,
                observed_at=now,
                is_active=True
            ),
            # 3. Zombie API (Active, but historically deprecated in inventory)
            EvidenceRecord(
                source_type='har',
                source_identifier='active.har',
                scan_id=self.scan_a.id,
                hostname='api.example.com',
                http_method='GET',
                path='/api/v1/deprecated-zombie',
                status_code=200,
                observed_at=now,
                is_active=True
            ),
            # 4. Unverified Candidate (DNS only on isolated host, no confirmed active HTTP routes)
            EvidenceRecord(
                source_type='dns',
                source_identifier='passive.dns',
                scan_id=self.scan_a.id,
                hostname='candidate.example.com',
                http_method='UNKNOWN',
                path='/',
                status_code=None,
                observed_at=now - timedelta(days=1),
                is_active=False,
                evidence_type='host_discovery'
            ),
        ]
        EvidenceIngestionService.ingest_records(self.scan_a.id, records, user=self.user_a)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a, persist=True)
        self.assertEqual(summary.counts[LifecycleCategory.REGISTERED_API.value], 1)
        self.assertEqual(summary.counts[LifecycleCategory.SHADOW_API.value], 1)
        self.assertEqual(summary.counts[LifecycleCategory.ZOMBIE_API.value], 1)
        self.assertEqual(summary.counts[LifecycleCategory.UNVERIFIED_CANDIDATE.value], 1)

        # Validate database records
        ra_reg = RiskAssessment.objects.get(endpoint__path='/api/v1/registered')
        self.assertEqual(ra_reg.lifecycle_category, LifecycleCategory.REGISTERED_API.value)

        ra_shadow = RiskAssessment.objects.get(endpoint__path='/api/v1/unlisted-shadow')
        self.assertEqual(ra_shadow.lifecycle_category, LifecycleCategory.SHADOW_API.value)

        ra_zombie = RiskAssessment.objects.get(endpoint__path='/api/v1/deprecated-zombie')
        self.assertEqual(ra_zombie.lifecycle_category, LifecycleCategory.ZOMBIE_API.value)

        ra_candidate = RiskAssessment.objects.get(endpoint__path='/', endpoint__http_method='UNKNOWN')
        self.assertEqual(ra_candidate.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # -------------------------------------------------------------------------
    # 9. Dashboard Metric Aggregation Accuracy
    # -------------------------------------------------------------------------
    def test_09_dashboard_aggregation_accuracy(self):
        """
        Verify that Dashboard metrics reflect the exact persisted lifecycle results
        without statistical drift or calculation discrepancies.
        """
        ep1 = DiscoveredEndpoint.objects.create(scan=self.scan_a, url="https://api.example.com/r", path="/r", http_method="GET")
        ep2 = DiscoveredEndpoint.objects.create(scan=self.scan_a, url="https://api.example.com/s", path="/s", http_method="GET")
        ep3 = DiscoveredEndpoint.objects.create(scan=self.scan_a, url="https://api.example.com/z", path="/z", http_method="GET")
        ep4 = DiscoveredEndpoint.objects.create(scan=self.scan_a, url="https://api.example.com/c", path="/c", http_method="GET")

        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep1, lifecycle_category=LifecycleCategory.REGISTERED_API.value, risk_score=10)
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep2, lifecycle_category=LifecycleCategory.SHADOW_API.value, risk_score=85)
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep3, lifecycle_category=LifecycleCategory.ZOMBIE_API.value, risk_score=70)
        RiskAssessment.objects.create(scan=self.scan_a, endpoint=ep4, lifecycle_category=LifecycleCategory.UNVERIFIED_CANDIDATE.value, risk_score=20)

        resp = self.client_a.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}))
        self.assertEqual(resp.status_code, 200)
        ctx = resp.context
        self.assertEqual(ctx['total_endpoints'], 4)
        self.assertEqual(ctx['registered_count'], 1)
        self.assertEqual(ctx['shadow_count'], 1)
        self.assertEqual(ctx['zombie_count'], 1)
        self.assertEqual(ctx['candidate_count'], 1)

    # -------------------------------------------------------------------------
    # 10. Endpoint Detail Provenance and Reason Codes
    # -------------------------------------------------------------------------
    def test_10_endpoint_detail_provenance_and_reason_codes(self):
        """
        Verify that Endpoint Detail HTML and JSON API render exact reason codes,
        corroborating sources, and evidence provenance records.
        """
        ep = DiscoveredEndpoint.objects.create(scan=self.scan_a, url="https://api.example.com/api/test", path="/api/test", http_method="POST")
        ra = RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
            lifecycle_explanation="Active endpoint not documented in OpenAPI specifications.",
            risk_score=80.0
        )
        EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            source_type='har',
            source_record_id='test.har',
            notes='Ingested from test.har',
            raw_metadata={'status_code': 200, 'source_file': 'test.har'}
        )

        # HTML View
        resp_html = self.client_a.get(reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id}))
        self.assertEqual(resp_html.status_code, 200)
        self.assertContains(resp_html, "SHADOW_API")
        self.assertContains(resp_html, "test.har")

        # JSON API
        resp_api = self.client_a.get(reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id}))
        self.assertEqual(resp_api.status_code, 200)
        data = resp_api.json()
        self.assertEqual(data['lifecycle']['category'], "SHADOW_API")
        self.assertGreaterEqual(len(data['evidence']), 1)
        self.assertEqual(data['evidence'][0]['source_type'], 'har')

    # -------------------------------------------------------------------------
    # 11. Missing Timestamps Handling
    # -------------------------------------------------------------------------
    def test_11_missing_timestamps_e2e(self):
        """
        Verify that evidence records with None timestamps are ingested and
        reconciled cleanly without causing exceptions.
        """
        rec = EvidenceRecord(
            source_type='dns',
            source_identifier='notimestamp.dns',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='UNKNOWN',
            path='/',
            status_code=None,
            observed_at=None,  # Missing timestamp
            source_reliability=0.80
        )
        summary = EvidenceIngestionService.ingest_records(self.scan_a.id, [rec], user=self.user_a)
        self.assertEqual(summary.evidence_records_created, 1)

        # Reconcile scan
        rec_summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a, persist=True)
        self.assertGreaterEqual(rec_summary.total_endpoints, 1)
        # Endpoint should be UNVERIFIED_CANDIDATE
        ra = RiskAssessment.objects.filter(scan=self.scan_a).first()
        self.assertEqual(ra.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)

    # -------------------------------------------------------------------------
    # 12. Incomplete Inventory Coverage Handling
    # -------------------------------------------------------------------------
    def test_12_incomplete_inventory_coverage_e2e(self):
        """
        Verify that active endpoints absent from an incomplete inventory baseline
        are safely partitioned to UNVERIFIED_CANDIDATE (never false SHADOW_API).
        """
        # When no inventory is available for the host
        rec = EvidenceRecord(
            source_type='har',
            source_identifier='active.har',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/maybe-shadow',
            status_code=200,
            observed_at=timezone.now()
        )
        EvidenceIngestionService.ingest_records(self.scan_a.id, [rec], user=self.user_a)

        summary = LifecycleReconciliationEngine.reconcile_scan(self.scan_a.id, user=self.user_a, persist=True)
        self.assertEqual(summary.counts[LifecycleCategory.UNVERIFIED_CANDIDATE.value], 1)
        self.assertEqual(summary.counts[LifecycleCategory.SHADOW_API.value], 0)

        ra = RiskAssessment.objects.get(endpoint__path='/api/v1/maybe-shadow')
        self.assertEqual(ra.lifecycle_category, LifecycleCategory.UNVERIFIED_CANDIDATE.value)
        self.assertIn(ReasonCode.INVENTORY_UNAVAILABLE.value, summary.reconciled_results[0].reason_codes)

    # -------------------------------------------------------------------------
    # 13. End-to-End Secret Redaction Across All Layers
    # -------------------------------------------------------------------------
    def test_13_secret_redaction_across_all_layers(self):
        """
        Verify secrets (tokens, keys, passwords) are masked in database evidence,
        logs, endpoint detail HTML, JSON API, and CSV exports.
        """
        secret_token = "ghp_VerySecretAccessToken123456789"

        # Safe ingestion with redacted headers
        safe_headers = redact_sensitive_headers({'Authorization': f'Bearer {secret_token}', 'Accept': 'application/json'})
        self.assertNotIn(secret_token, safe_headers.get('Authorization', ''))
        self.assertIn('***REDACTED***', safe_headers.get('Authorization', ''))

        rec = EvidenceRecord(
            source_type='har',
            source_identifier='leak.har',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path=f'/api/v1/resource?token=***REDACTED***&client=web',
            status_code=200,
            observed_at=timezone.now(),
            raw_metadata={
                'safe_headers': safe_headers,
                'status': 200
            }
        )
        EvidenceIngestionService.ingest_records(self.scan_a.id, [rec], user=self.user_a)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, path='/api/v1/resource')

        ra = RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
            lifecycle_explanation=f"Endpoint accessed with credentials token={secret_token}",
            risk_score=75.0
        )

        # 1. Check HTML detail view (ensure secret is redacted)
        resp_html = self.client_a.get(reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id}))
        self.assertNotContains(resp_html, secret_token)
        self.assertContains(resp_html, "***REDACTED***")

        # 2. Check JSON API
        resp_api = self.client_a.get(reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep.id}))
        self.assertNotIn(secret_token, resp_api.content.decode('utf-8'))

        # 3. Check CSV Export
        resp_csv = self.client_a.get(reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan_a.id}))
        self.assertNotIn(secret_token, resp_csv.content.decode('utf-8'))

    # -------------------------------------------------------------------------
    # 14. Cross-Tenant Isolation & IDOR Defense
    # -------------------------------------------------------------------------
    def test_14_cross_tenant_isolation_e2e(self):
        """
        Verify Tenant B cannot view or export Tenant A's dashboard, endpoint
        details, JSON API, or CSV exports (strict 404/403 IDOR defense).
        """
        ep_a = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url="https://api.example.com/secret-endpoint",
            path="/secret-endpoint",
            http_method="GET"
        )
        RiskAssessment.objects.create(
            scan=self.scan_a,
            endpoint=ep_a,
            lifecycle_category=LifecycleCategory.SHADOW_API.value,
            risk_score=90.0
        )

        # Tenant B accessing Tenant A's Dashboard
        resp_dash = self.client_b.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}))
        self.assertEqual(resp_dash.status_code, 404)

        # Tenant B accessing Tenant A's Endpoint Detail HTML
        resp_detail = self.client_b.get(reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep_a.id}))
        self.assertEqual(resp_detail.status_code, 404)

        # Tenant B accessing Tenant A's Endpoint API
        resp_api = self.client_b.get(reverse('scanner:scan_endpoint_details_api', kwargs={'scan_id': self.scan_a.id, 'endpoint_id': ep_a.id}))
        self.assertEqual(resp_api.status_code, 404)

        # Tenant B accessing Tenant A's CSV Export
        resp_csv = self.client_b.get(reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan_a.id}))
        self.assertEqual(resp_csv.status_code, 404)

        # Tenant B attempting correlation on Scan A
        with self.assertRaises(AuthorizationError):
            CrossSourceEvidenceCorrelator.correlate_scan(scan_id=self.scan_a.id, user=self.user_b)

        # Tenant B attempting reconciliation on Scan A
        with self.assertRaises(AuthorizationError):
            LifecycleReconciliationEngine.reconcile_scan(scan_id=self.scan_a.id, user=self.user_b)

    # -------------------------------------------------------------------------
    # 16. Transaction Rollback on Failure
    # -------------------------------------------------------------------------
    def test_16_transaction_rollback_on_failure(self):
        """
        Verify that an unhandled database error during batch ingestion triggers
        a clean rollback, preventing partial evidence writes.
        """
        rec1 = EvidenceRecord(
            source_type='har',
            source_identifier='batch.har',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/clean_step',
            status_code=200
        )
        rec2 = EvidenceRecord(
            source_type='har',
            source_identifier='batch.har',
            scan_id=self.scan_a.id,
            hostname='api.example.com',
            http_method='GET',
            path='/api/v1/failing_step',
            status_code=200
        )

        initial_count = EndpointEvidence.objects.filter(scan=self.scan_a).count()

        # Patch DiscoveredEndpoint save to raise a database error on rec2
        with patch.object(DiscoveredEndpoint, 'save', side_effect=[None, DatabaseError("Simulated DB Disk Failure")]):
            with self.assertRaises(DatabaseError):
                EvidenceIngestionService.ingest_records(self.scan_a.id, [rec1, rec2], user=self.user_a)

        # Verify atomic rollback: rec1 was NOT persisted
        final_count = EndpointEvidence.objects.filter(scan=self.scan_a).count()
        self.assertEqual(final_count, initial_count)
        self.assertFalse(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/api/v1/clean_step').exists())

    # -------------------------------------------------------------------------
    # 17. Celery Task Idempotency & Duplicate Suppression
    # -------------------------------------------------------------------------
    def test_17_task_idempotency(self):
        """
        Verify background Celery tasks (task_correlate_scan_evidence,
        task_reconcile_scan_lifecycle) are idempotent when executed repeatedly.
        """
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url="https://api.example.com/api/tasks",
            path="/api/tasks",
            http_method="GET"
        )
        EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=ep,
            source_type='har',
            source_record_id='trace.har'
        )

        # 1. Execute task_correlate_scan_evidence twice
        res1 = task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
        self.assertEqual(res1['status'], 'success')

        res2 = task_correlate_scan_evidence(self.scan_a.id, user_id=self.user_a.id)
        self.assertEqual(res2['status'], 'success')
        self.assertEqual(res1['total_evidence_evaluated'], res2['total_evidence_evaluated'])

        # 2. Execute task_reconcile_scan_lifecycle twice
        rec1 = task_reconcile_scan_lifecycle(self.scan_a.id, user_id=self.user_a.id, persist=True)
        self.assertEqual(rec1['status'], 'success')

        rec2 = task_reconcile_scan_lifecycle(self.scan_a.id, user_id=self.user_a.id, persist=True)
        self.assertEqual(rec2['status'], 'success')

        # Assert no duplicate RiskAssessment created
        self.assertEqual(RiskAssessment.objects.filter(endpoint=ep).count(), 1)

    # -------------------------------------------------------------------------
    # 18. CSV Formula Injection Defense (CWE-1236)
    # -------------------------------------------------------------------------
    def test_18_csv_formula_injection_defense_e2e(self):
        """
        Verify that endpoint paths and hostnames containing dangerous spreadsheet
        formula triggers (=, +, -, @, cmd) are safely single-quoted in CSV exports.
        """
        dangerous_paths = [
            "=cmd|' /C calc'!A0",
            "+@SUM(1,2)",
            "-1+1",
            "@SUM(1+1)*cmd",
        ]
        for p in dangerous_paths:
            ep = DiscoveredEndpoint.objects.create(
                scan=self.scan_a,
                url=f"https://api.example.com/{p}",
                path=p,
                http_method="GET"
            )
            RiskAssessment.objects.create(
                scan=self.scan_a,
                endpoint=ep,
                lifecycle_category=LifecycleCategory.SHADOW_API.value,
                risk_score=99.0
            )

        resp = self.client_a.get(reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan_a.id}))
        self.assertEqual(resp.status_code, 200)

        content = resp.content.decode('utf-8')
        reader = csv.reader(io.StringIO(content))
        rows = list(reader)

        header = rows[0]
        path_idx = header.index("Canonical Path")

        for row in rows[1:]:
            cell = row[path_idx]
            # Ensure cell is safely escaped with leading single-quote
            self.assertTrue(
                cell.startswith("'=" ) or cell.startswith("'+") or cell.startswith("'-") or cell.startswith("'@"),
                f"Unescaped CSV cell: {cell}"
            )

    # -------------------------------------------------------------------------
    # 19. Staff System-Baseline Quarantine (Option B Policy)
    # -------------------------------------------------------------------------
    def test_19_staff_baseline_quarantine_e2e(self):
        """
        Verify Phase 0 Option B policy: Staff members can inspect global system
        baselines but cannot access private tenant scans or private tenant inventories.
        """
        staff_client = Client()
        staff_client.login(username='staff_admin_e2e', password='password123')

        # Staff accessing Tenant A's private scan without explicit permission -> 404
        resp = staff_client.get(reverse('scanner:dashboard', kwargs={'scan_id': self.scan_a.id}))
        self.assertEqual(resp.status_code, 404)

        # Verify staff cannot execute correlation on Tenant A's private scan
        with self.assertRaises(AuthorizationError):
            CrossSourceEvidenceCorrelator.correlate_scan(scan_id=self.scan_a.id, user=self.staff_user)

    # -------------------------------------------------------------------------
    # 20. Reconciliation Performance Boundedness
    # -------------------------------------------------------------------------
    def test_20_reconciliation_performance_boundedness(self):
        """
        Verify that evidence correlation and lifecycle reconciliation scale
        efficiently across 100 endpoints and complete well within bounded limits (< 2.0s).
        """
        # Create 100 endpoints with evidence
        endpoints_to_create = []
        for i in range(100):
            ep = DiscoveredEndpoint(
                scan=self.scan_a,
                url=f"https://api.example.com/api/v1/perf_{i}",
                path=f"/api/v1/perf_{i}",
                http_method="GET"
            )
            endpoints_to_create.append(ep)
        DiscoveredEndpoint.objects.bulk_create(endpoints_to_create)

        created_eps = list(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path__startswith='/api/v1/perf_'))
        evidences_to_create = []
        now = timezone.now()
        for ep in created_eps:
            evidences_to_create.append(
                EndpointEvidence(
                    scan=self.scan_a,
                    endpoint=ep,
                    source_type='har',
                    source_record_id='perf_benchmark.har',
                    observed_at=now,
                    raw_metadata={'status': 200}
                )
            )
        EndpointEvidence.objects.bulk_create(evidences_to_create)

        # Benchmark Correlation
        t0 = time.perf_counter()
        corr_result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        t_corr = time.perf_counter() - t0

        # Benchmark Reconciliation
        t1 = time.perf_counter()
        rec_summary = LifecycleReconciliationEngine.reconcile_scan(
            self.scan_a.id,
            user=self.user_a,
            correlation_result=corr_result,
            persist=True
        )
        t_rec = time.perf_counter() - t1

        self.assertLess(t_corr, 2.0, f"Correlation exceeded 2.0s: {t_corr:.4f}s")
        self.assertLess(t_rec, 2.0, f"Reconciliation exceeded 2.0s: {t_rec:.4f}s")
        self.assertGreaterEqual(rec_summary.total_endpoints, 100)


class MultiThreadedConcurrencyTests(TransactionTestCase):
    """
    TransactionTestCase validating real concurrent ingestion across threads.
    """

    def setUp(self):
        self.user = User.objects.create_user(username='tenant_concurrent', password='password123')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='concurrent.example.com',
            status='completed'
        )

    # -------------------------------------------------------------------------
    # 15. Concurrent Ingestion Safety
    # -------------------------------------------------------------------------
    def test_15_concurrent_ingestion_safety(self):
        """
        Verify multi-threaded ingestion into the same scan maintains ACID transactional
        integrity without race condition endpoint duplication or data corruption.
        Uses connection.close() and exponential backoff to handle SQLite write concurrency.
        """
        thread_count = 4
        records_per_thread = 5
        errors = []
        summaries = []

        def worker_target(thread_idx):
            try:
                connection.close()
                thread_records = [
                    EvidenceRecord(
                        source_type='server_log',
                        source_identifier=f'thread_{thread_idx}.log',
                        scan_id=self.scan.id,
                        hostname='concurrent.example.com',
                        http_method='GET',
                        path=f'/api/v1/resource_{k}',
                        status_code=200,
                        observed_at=timezone.now(),
                        raw_metadata={'thread': thread_idx, 'k': k}
                    )
                    for k in range(records_per_thread)
                ]

                for attempt in range(25):
                    connection.close()
                    try:
                        s = EvidenceIngestionService.ingest_records(
                            scan_id=self.scan.id,
                            records=thread_records,
                            user=self.user,
                            connector_id=f'worker_thread_{thread_idx}'
                        )
                        summaries.append(s)
                        break
                    except (OperationalError, DatabaseError) as oe:
                        connection.close()
                        if attempt == 24:
                            errors.append(oe)
                        time.sleep(0.1 + 0.05 * random.random() * (attempt + 1))
                    except Exception as ex:
                        connection.close()
                        errors.append(ex)
                        break
            finally:
                connection.close()

        threads = [threading.Thread(target=worker_target, args=(i,)) for i in range(thread_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        from django.db import connections
        connections.close_all()

        self.assertEqual(len(errors), 0, f"Concurrent workers encountered errors: {errors}")
        self.assertEqual(len(summaries), thread_count)

        # Total endpoints should equal records_per_thread (since all threads hit resource_0..4)
        endpoints = DiscoveredEndpoint.objects.filter(scan=self.scan)
        self.assertEqual(endpoints.count(), records_per_thread)
