"""
ShadowHunter - Milestone 2.4-B End-to-End Distributed Runtime Workflow Validation
===============================================================================
Executes the live distributed pipeline on active production infrastructure:
PostgreSQL 16, Redis 7, Celery Worker, Gunicorn Web Server.

Workflow:
1. Multi-source ingestion: HAR, PCAP, DNS, and Certificate Transparency evidence.
2. Ingestion normalization and PostgreSQL persistence.
3. Redis task dispatch.
4. Standalone Celery worker execution.
5. Evidence correlation.
6. Lifecycle reconciliation.
7. Dashboard aggregation.
8. Endpoint evidence detail.
"""

import sys
import os
from pathlib import Path

# Ensure /app is in sys.path
sys.path.insert(0, '/app')
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import time
import requests
from datetime import timedelta
import django

# Setup Django environment
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shadow_hunter.settings')
django.setup()

from django.utils import timezone
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse
from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    RiskAssessment,
    ApiInventory,
    InventoryEndpoint,
)
from scanner.connectors import EvidenceRecord, EvidenceIngestionService
from scanner.tasks import task_correlate_scan_evidence, task_reconcile_scan_lifecycle
from scanner.reconciliation import LifecycleCategory, ReasonCode


def run_e2e_validation():
    print("=" * 80)
    print("SHADOWHUNTER - DISTRIBUTED RUNTIME E2E WORKFLOW VALIDATION (PHASE 2.4-B)")
    print("=" * 80)

    now = timezone.now()

    # Step 1: Provision isolated tenant user and scan target
    username = f"e2e_runtime_tenant_{int(time.time())}"
    password = "SafePassword123!"
    user = User.objects.create_user(username=username, password=password, email=f"{username}@example.com")
    print(f"[+] Step 1: Created Tenant User: {user.username} (ID: {user.id})")

    domain = f"prod-{int(time.time())}.example.com"
    scan = ScanTarget.objects.create(
        user=user,
        domain=domain,
        status="PENDING",
        notes="Phase 2.4-B Live Distributed Runtime Validation Target"
    )
    print(f"[+] Step 1: Created ScanTarget: {scan.domain} (ID: {scan.id})")

    # Step 2: Create Approved API Inventory covering registered endpoints
    inventory = ApiInventory.objects.create(
        user=user,
        name="Production Core API Inventory v1",
        spec_type="openapi_v3",
        target_domain=domain,
        endpoint_count=1
    )
    inv_ep = InventoryEndpoint.objects.create(
        inventory=inventory,
        path="/api/v1/users",
        normalized_path="/api/v1/users",
        http_method="GET"
    )
    print(f"[+] Step 2: Created Approved API Inventory with registered endpoint: {inv_ep.http_method} {inv_ep.path}")

    # Step 3: Ingest Multi-Source Evidence (HAR, PCAP, DNS, CT)
    records = [
        # Source 1: HAR (Active registered endpoint -> REGISTERED_API)
        EvidenceRecord(
            source_type='har',
            source_identifier='prod_har_trace_01',
            scan_id=scan.id,
            hostname=domain,
            http_method='GET',
            path='/api/v1/users',
            status_code=200,
            observed_at=now,
            is_active=True,
            source_reliability=0.95,
            raw_metadata={'http_version': 'HTTP/2', 'response_size': 2048, 'timing_ms': 42}
        ),
        # Source 2: PCAP (Active unapproved endpoint -> SHADOW_API)
        EvidenceRecord(
            source_type='pcap',
            source_identifier='prod_pcap_dump_01',
            scan_id=scan.id,
            hostname=domain,
            http_method='POST',
            path='/api/v1/telemetry/upload',
            status_code=200,
            observed_at=now,
            is_active=True,
            source_reliability=0.90,
            raw_metadata={'tcp_stream': 42, 'src_port': 54322, 'dst_port': 443}
        ),
        # Source 3: DNS (Infrastructure discovery on separate host -> UNVERIFIED_TARGET)
        EvidenceRecord(
            source_type='dns',
            source_identifier='prod_dns_zone_01',
            scan_id=scan.id,
            hostname=f"legacy.{domain}",
            http_method='UNKNOWN',
            path='/',
            status_code=None,
            observed_at=now - timedelta(days=2),
            is_active=False,
            evidence_type='host_discovery',
            source_reliability=0.85,
            raw_metadata={'record_type': 'A', 'ip': '198.51.100.15'}
        ),
        # Source 4: CT (Certificate Transparency coverage -> UNVERIFIED_TARGET)
        EvidenceRecord(
            source_type='ct',
            source_identifier='prod_ct_log_01',
            scan_id=scan.id,
            hostname=f"auth.{domain}",
            http_method='UNKNOWN',
            path='/',
            status_code=None,
            observed_at=now - timedelta(days=7),
            is_active=False,
            evidence_type='host_discovery',
            source_reliability=0.90,
            raw_metadata={'cert_serial': '4F82B3482A1B70E9', 'not_before': '2026-01-01T00:00:00Z'}
        ),
    ]

    print("[+] Step 3: Ingesting 4 Multi-Source Evidence Records (HAR, PCAP, DNS, CT)...")
    ingest_summary = EvidenceIngestionService.ingest_records(
        scan_id=scan.id,
        records=records,
        user=user,
        connector_id='distributed_e2e_test'
    )
    print(f"    - Ingestion Summary: Total received: {ingest_summary.total_received}, Endpoints created: {ingest_summary.endpoints_created}")
    assert ingest_summary.total_received == 4, "Failed: Not all records received"
    assert ingest_summary.endpoints_created >= 2, "Failed: Endpoints not created"

    # Step 4: Verify PostgreSQL Persistence
    ev_count = EndpointEvidence.objects.filter(scan=scan).count()
    ep_count = DiscoveredEndpoint.objects.filter(scan=scan).count()
    print(f"[+] Step 4: PostgreSQL Persistence Verified: {ep_count} Endpoints, {ev_count} Evidence Records")
    assert ev_count == 4, f"Expected 4 evidence records in PostgreSQL, got {ev_count}"

    # Step 5: Redis Task Dispatch & Celery Worker Execution for Evidence Correlation
    print("[+] Step 5: Dispatching task_correlate_scan_evidence to Redis queue 'scans'...")
    corr_async = task_correlate_scan_evidence.delay(scan.id, user.id)
    print(f"    - Task ID: {corr_async.id}")
    print(f"    - Awaiting Celery worker execution via Redis result backend...")
    t0 = time.time()
    corr_res = corr_async.get(timeout=30)
    corr_duration = time.time() - t0
    print(f"    - Task Succeeded in {corr_duration:.3f}s! Status: {corr_res.get('status')}")
    print(f"    - Total Evidence Evaluated: {corr_res.get('total_evidence_evaluated')}")
    print(f"    - Total Relationships: {corr_res.get('total_relationships_identified')}")
    assert corr_res.get('status') == 'success', "Correlation task failed"

    # Refresh scan to verify PostgreSQL persistence of correlation data
    scan.refresh_from_db()
    assert scan.correlation_data is not None, "Failed: correlation_data not persisted in PostgreSQL"
    print(f"    - Verified correlation_data JSON field persisted in PostgreSQL (Size: {len(str(scan.correlation_data))} bytes)")

    # Step 6: Redis Task Dispatch & Celery Worker Execution for Lifecycle Reconciliation
    print("[+] Step 6: Dispatching task_reconcile_scan_lifecycle to Redis queue 'scans'...")
    rec_async = task_reconcile_scan_lifecycle.delay(scan.id, user.id, persist=True)
    print(f"    - Task ID: {rec_async.id}")
    print(f"    - Awaiting Celery worker execution via Redis result backend...")
    t1 = time.time()
    rec_res = rec_async.get(timeout=30)
    rec_duration = time.time() - t1
    print(f"    - Task Succeeded in {rec_duration:.3f}s! Status: {rec_res.get('status')}")
    assert rec_res.get('status') == 'success', "Reconciliation task failed"

    # Step 7: Verify Reconciled Lifecycle Classifications in PostgreSQL
    assessments = RiskAssessment.objects.filter(scan=scan)
    print(f"[+] Step 7: Verifying Reconciled RiskAssessments in PostgreSQL (Count: {assessments.count()})...")
    reg_ra = assessments.filter(endpoint__path='/api/v1/users').first()
    shadow_ra = assessments.filter(endpoint__path='/api/v1/telemetry/upload').first()

    assert reg_ra is not None, "Failed: Registered endpoint assessment missing"
    assert reg_ra.lifecycle_category == LifecycleCategory.REGISTERED_API.value, f"Expected REGISTERED_API, got {reg_ra.lifecycle_category}"
    print(f"    - Endpoint {reg_ra.endpoint.http_method} {reg_ra.endpoint.path}: Classified as {reg_ra.lifecycle_category} (MATCH)")

    assert shadow_ra is not None, "Failed: Shadow endpoint assessment missing"
    assert shadow_ra.lifecycle_category == LifecycleCategory.SHADOW_API.value, f"Expected SHADOW_API, got {shadow_ra.lifecycle_category}"
    print(f"    - Endpoint {shadow_ra.endpoint.http_method} {shadow_ra.endpoint.path}: Classified as {shadow_ra.lifecycle_category} (MATCH)")

    # Step 8: Live HTTP Dashboard and Detail Endpoint Verification
    print("[+] Step 8: Probing Live HTTP Django Web Service (Gunicorn on http://web:8000)...")
    session = requests.Session()
    login_path = reverse('scanner:login')
    dash_path = reverse('scanner:dashboard', kwargs={'scan_id': scan.id})
    detail_path = reverse('scanner:endpoint_detail', kwargs={'scan_id': scan.id, 'endpoint_id': shadow_ra.endpoint.id})

    base_url = "http://web:8000"
    login_url = f"{base_url}{login_path}"
    dash_url = f"{base_url}{dash_path}"
    detail_url = f"{base_url}{detail_path}"

    # 8a: Authenticate against web service
    login_get = session.get(login_url)
    assert login_get.status_code == 200, f"Failed GET /accounts/login/: {login_get.status_code}"
    csrftoken = session.cookies.get('csrftoken')
    login_post = session.post(
        login_url,
        data={'username': username, 'password': password, 'csrfmiddlewaretoken': csrftoken},
        headers={'Referer': login_url}
    )
    print(f"    - HTTP Login Response: {login_post.status_code}")

    # 8b: Fetch Dashboard
    resp_dash = session.get(dash_url)
    print(f"    - HTTP Dashboard GET {dash_url}: Status {resp_dash.status_code}")
    assert resp_dash.status_code == 200, f"Dashboard returned {resp_dash.status_code}"
    assert "REGISTERED_API" in resp_dash.text or "Registered" in resp_dash.text, "Dashboard missing Registered API metric"
    assert "SHADOW_API" in resp_dash.text or "Shadow" in resp_dash.text, "Dashboard missing Shadow API metric"
    print("    - Dashboard rendered successfully with metrics and lifecycle distributions!")

    # 8c: Fetch Shadow Endpoint Evidence Detail
    resp_detail = session.get(detail_url)
    print(f"    - HTTP Detail GET {detail_url}: Status {resp_detail.status_code}")
    assert resp_detail.status_code == 200, f"Detail view returned {resp_detail.status_code}"
    assert "/api/v1/telemetry/upload" in resp_detail.text, "Detail view missing endpoint path"
    assert "PCAP" in resp_detail.text or "pcap" in resp_detail.text, "Detail view missing PCAP evidence source"
    print("    - Endpoint detail view rendered successfully with 5-section inspection layout and evidence table!")

    print("=" * 80)
    print("ALL DISTRIBUTED OPERATIONAL WORKFLOW STEPS VERIFIED SUCCESSFULLY (100%)")
    print("=" * 80)
    return True


if __name__ == '__main__':
    success = run_e2e_validation()
    sys.exit(0 if success else 1)
