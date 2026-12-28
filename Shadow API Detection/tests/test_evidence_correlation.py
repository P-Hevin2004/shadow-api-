"""
ShadowHunter — Cross-Source Evidence Correlation Test Suite (Phase 2.3-A)
=========================================================================
Comprehensive verification of the unified cross-source evidence correlation engine.

Covers all 36 required test scenarios:
1. Exact hostname match across multiple sources
2. Hostname case normalization
3. Trailing-dot normalization
4. Distinct subdomain isolation
5. Same hostname with multiple IP addresses
6. Multiple hostnames sharing one IP (POSSIBLE_INFRASTRUCTURE_RELATION)
7. DNS A / AAAA correlation
8. DNS CNAME relationship
9. Historical DNS time separation
10. CT SAN hostname correlation
11. Wildcard SAN handling (RFC 6125 compliance)
12. Certificate fingerprint deduplication
13. HAR hostname and route correlation
14. PCAP reconstructed HTTP correlation
15. TLS SNI metadata-only handling (no route fabrication)
16. No route fabrication from DNS
17. No route fabrication from CT
18. No route fabrication from encrypted PCAP
19. Missing timestamp handling
20. Expired certificate handling
21. Conflicting source observations
22. Duplicate provider evidence
23. HAR / PCAP duplicate observation handling
24. Approved inventory exact match
25. Approved hostname but unlisted path
26. Historical inventory matching
27. Missing or incomplete inventory handling
28. Out-of-scope host handling
29. Cross-user isolation (IDOR defense)
30. Cross-scan isolation
31. Correlation idempotency
32. New evidence incremental update
33. Provenance preservation
34. Strictly passive behavior: zero outbound network calls
35. Bounded batch processing
36. Celery task integration (task_correlate_scan_evidence)
"""

import datetime
import hashlib
import json
import socket
import urllib.request
import http.client
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.contrib.auth.models import User
from django.utils import timezone

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    ScanSourceRun,
    ApiInventory,
    InventoryEndpoint,
)
from scanner.connectors.exceptions import AuthorizationError
from scanner.correlation import (
    CrossSourceEvidenceCorrelator,
    RelationshipType,
    MatchMethod,
    DependencyType,
    normalize_correlation_hostname,
    wildcard_covers_hostname,
)
from scanner.tasks import task_correlate_scan_evidence


class EvidenceCorrelationEngineTests(TestCase):
    """36 comprehensive verification tests for Phase 2.3-A Evidence Correlation."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='corr_alice', password='password123')
        self.user_b = User.objects.create_user(username='corr_bob', password='password123')

        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning'
        )
        self.scan_b = ScanTarget.objects.create(
            user=self.user_b,
            domain='partner.example.org',
            status='scanning'
        )

    def _create_evidence(
        self,
        scan,
        source_type: str,
        host: str = '',
        path: str = '',
        method: str = 'UNKNOWN',
        evidence_type: str = 'host_discovery',
        evidence_value: str = '',
        raw_metadata: dict = None,
        observed_at=None,
        endpoint=None,
        source_url: str = 'https://archive.example.org/source',
        source_record_id: str = 'rec-1001'
    ) -> EndpointEvidence:
        """Helper to create test EndpointEvidence records."""
        meta = raw_metadata or {}
        if method != 'UNKNOWN' and 'http_method' not in meta:
            meta['http_method'] = method

        val = evidence_value or path or host
        raw_key = f"{scan.id}:{source_type}:{host}:{val}:{method}:{meta.get('fingerprint_sha256', '')}:{meta.get('provider', '')}:{observed_at}"
        fp = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()

        return EndpointEvidence.objects.create(
            scan=scan,
            endpoint=endpoint,
            host=host,
            source_type=source_type,
            evidence_type=evidence_type,
            evidence_value=val,
            source_url=source_url,
            source_record_id=source_record_id,
            raw_metadata=meta,
            observed_at=observed_at or timezone.now(),
            fingerprint=fp,
            notes=f"Synthetic test observation from {source_type}"
        )

    # 1. Exact hostname match across multiple sources
    def test_01_exact_hostname_match(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': 'a'*64})
        self._create_evidence(self.scan_a, source_type='har', host='api.example.com', path='/v1/users', method='GET')

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertIn('api.example.com', result.groups)
        group = result.groups['api.example.com']
        self.assertEqual(sorted(group.source_types), ['ct', 'dns', 'har'])

        same_host_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.SAME_HOSTNAME.value]
        self.assertTrue(len(same_host_rels) >= 1)
        self.assertEqual(same_host_rels[0].primary_identity, 'api.example.com')

    # 2. Hostname case normalization
    def test_02_hostname_case_normalization(self):
        self._create_evidence(self.scan_a, source_type='dns', host='API.EXAMPLE.COM', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': 'b'*64})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertIn('api.example.com', result.groups)
        self.assertNotIn('API.EXAMPLE.COM', result.groups)
        self.assertEqual(result.groups['api.example.com'].total_evidence_count, 2)

    # 3. Trailing-dot normalization
    def test_03_trailing_dot_normalization(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com.', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='har', host='api.example.com', path='/v1/status', method='GET')

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertIn('api.example.com', result.groups)
        self.assertNotIn('api.example.com.', result.groups)
        self.assertEqual(len(result.groups['api.example.com'].source_types), 2)

    # 4. Distinct subdomain isolation
    def test_04_distinct_subdomain_isolation(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com')
        self._create_evidence(self.scan_a, source_type='dns', host='admin.example.com')
        self._create_evidence(self.scan_a, source_type='dns', host='staging.example.com')

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertIn('api.example.com', result.groups)
        self.assertIn('admin.example.com', result.groups)
        self.assertIn('staging.example.com', result.groups)
        self.assertEqual(len(result.groups), 3)

    # 5. Same hostname with multiple IP addresses
    def test_05_same_hostname_multiple_ips(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '198.51.100.1'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        dns_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.DNS_RESOLVES_TO.value]
        targets = {r.target_identity for r in dns_rels}
        self.assertIn('192.0.2.1', targets)
        self.assertIn('198.51.100.1', targets)

    # 6. Multiple hostnames sharing one IP (POSSIBLE_INFRASTRUCTURE_RELATION)
    def test_06_multiple_hostnames_sharing_one_ip(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='dns', host='admin.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        infra_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.POSSIBLE_INFRASTRUCTURE_RELATION.value]
        self.assertTrue(len(infra_rels) >= 1)
        rel = infra_rels[0]
        self.assertEqual(rel.matching_method, MatchMethod.SHARED_INFRASTRUCTURE_IP.value)
        self.assertIn('admin.example.com', (rel.primary_identity, rel.target_identity))
        self.assertIn('api.example.com', (rel.primary_identity, rel.target_identity))
        # Ensure APIs are NOT merged into same route
        self.assertNotIn('/users', rel.primary_identity)

    # 7. DNS A / AAAA correlation
    def test_07_dns_a_aaaa_correlation(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'AAAA', 'record_value': '2001:db8::1'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        methods = {r.matching_method for r in result.relationships if r.relationship_type == RelationshipType.DNS_RESOLVES_TO.value}
        self.assertIn(MatchMethod.DNS_A_RECORD.value, methods)
        self.assertIn(MatchMethod.DNS_AAAA_RECORD.value, methods)

    # 8. DNS CNAME relationship
    def test_08_dns_cname_relationship(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'CNAME', 'record_value': 'lb.cloudflare.com.'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        cname_rels = [r for r in result.relationships if r.matching_method == MatchMethod.DNS_CNAME_RECORD.value]
        self.assertEqual(len(cname_rels), 1)
        self.assertEqual(cname_rels[0].target_identity, 'lb.cloudflare.com')

    # 9. Historical DNS time separation
    def test_09_historical_dns_time_separation(self):
        t1 = timezone.make_aware(datetime.datetime(2022, 1, 15, 12, 0, 0))
        t2 = timezone.make_aware(datetime.datetime(2024, 6, 20, 18, 0, 0))
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'}, observed_at=t1)
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'}, observed_at=t2)

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        dns_rel = [r for r in result.relationships if r.target_identity == '192.0.2.1'][0]
        self.assertEqual(dns_rel.observation_count, 2)
        self.assertIn('2022-01-15', dns_rel.first_observed_at)
        self.assertIn('2024-06-20', dns_rel.last_observed_at)

    # 10. CT SAN hostname correlation
    def test_10_ct_san_hostname_correlation(self):
        fp = '11' * 32
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={
            'fingerprint_sha256': fp,
            'san_entries': ['api.example.com', 'auth.example.com'],
            'issuer_name': 'DigiCert Global Root G2',
        })

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        ct_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.CERTIFICATE_COVERS_HOST.value]
        covered_hosts = {r.target_identity for r in ct_rels}
        self.assertIn('api.example.com', covered_hosts)
        self.assertIn('auth.example.com', covered_hosts)

    # 11. Wildcard SAN handling (RFC 6125 compliance)
    def test_11_wildcard_san_handling(self):
        fp = '22' * 32
        # Ingest wildcard cert
        self._create_evidence(self.scan_a, source_type='ct', host='*.example.com', raw_metadata={
            'fingerprint_sha256': fp,
            'san_entries': ['*.example.com'],
            'is_wildcard': True,
        })
        # Concrete hosts in same scan
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com')
        self._create_evidence(self.scan_a, source_type='dns', host='admin.example.com')
        self._create_evidence(self.scan_a, source_type='dns', host='deep.sub.example.com')  # Multi-level: should not match

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        wildcard_rels = [r for r in result.relationships if r.is_wildcard]
        covered_targets = {r.target_identity for r in wildcard_rels}

        self.assertIn('api.example.com', covered_targets)
        self.assertIn('admin.example.com', covered_targets)
        self.assertNotIn('deep.sub.example.com', covered_targets)
        self.assertNotIn('example.com', covered_targets)

    # 12. Certificate fingerprint deduplication
    def test_12_certificate_fingerprint_deduplication(self):
        fp = '33' * 32
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': fp, 'provider': 'crt.sh'})
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': fp, 'provider': 'certspotter'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        # Verify deduplicated relationship under one cert fingerprint
        ct_rels = [r for r in result.relationships if r.primary_identity == fp and r.target_identity == 'api.example.com']
        self.assertEqual(len(ct_rels), 1)
        self.assertEqual(ct_rels[0].observation_count, 2)

    # 13. HAR hostname and route correlation
    def test_13_har_hostname_and_route_correlation(self):
        self._create_evidence(self.scan_a, source_type='har', host='api.example.com', path='/v1/users', method='GET', raw_metadata={'entry_index': 5})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        har_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.OBSERVED_IN_HAR.value]
        self.assertEqual(len(har_rels), 1)
        self.assertIn('GET https://api.example.com/v1/users', har_rels[0].primary_identity)
        self.assertEqual(har_rels[0].matching_method, MatchMethod.HAR_APPLICATION_LOG.value)

    # 14. PCAP reconstructed HTTP correlation
    def test_14_pcap_reconstructed_http_correlation(self):
        self._create_evidence(self.scan_a, source_type='pcap', host='api.example.com', path='/v1/orders', method='POST', raw_metadata={
            'is_tls': False,
            'stream_id': 12,
            'http_method': 'POST'
        })

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        pcap_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.OBSERVED_IN_TRAFFIC.value]
        self.assertEqual(len(pcap_rels), 1)
        self.assertEqual(pcap_rels[0].matching_method, MatchMethod.PCAP_RECONSTRUCTED_HTTP.value)
        self.assertIn('POST https://api.example.com/v1/orders', pcap_rels[0].primary_identity)

    # 15. TLS SNI metadata-only handling (no route fabrication)
    def test_15_tls_sni_metadata_only_handling(self):
        self._create_evidence(self.scan_a, source_type='pcap', host='api.example.com', path='/', method='UNKNOWN', raw_metadata={
            'is_tls': True,
            'tls_sni': 'api.example.com',
            'alpn': 'h2'
        })

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        sni_rels = [r for r in result.relationships if r.matching_method == MatchMethod.PCAP_TLS_SNI.value]
        self.assertEqual(len(sni_rels), 1)
        self.assertEqual(sni_rels[0].primary_identity, 'api.example.com')
        self.assertTrue(len(sni_rels[0].rejection_reasons) >= 1)
        self.assertNotIn('/orders', sni_rels[0].primary_identity)

    # 16. No route fabrication from DNS
    def test_16_no_route_fabrication_from_dns(self):
        # Discovered endpoint exists on scan
        DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/users',
            path='/v1/users',
            http_method='GET'
        )
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', path='/', method='UNKNOWN')

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        # Ensure DNS evidence is NEVER related as SAME_CANONICAL_ENDPOINT to /v1/users
        route_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.SAME_CANONICAL_ENDPOINT.value]
        for r in route_rels:
            self.assertNotIn('dns', r.source_types)

    # 17. No route fabrication from CT
    def test_17_no_route_fabrication_from_ct(self):
        DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/payments',
            path='/v1/payments',
            http_method='POST'
        )
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', path='/', method='UNKNOWN')

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        route_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.SAME_CANONICAL_ENDPOINT.value]
        for r in route_rels:
            self.assertNotIn('ct', r.source_types)

    # 18. No route fabrication from encrypted PCAP
    def test_18_no_route_fabrication_from_encrypted_pcap(self):
        self._create_evidence(self.scan_a, source_type='pcap', host='api.example.com', path='/', method='UNKNOWN', raw_metadata={'is_tls': True, 'tls_sni': 'api.example.com'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        route_rels = [r for r in result.relationships if r.relationship_type == RelationshipType.SAME_CANONICAL_ENDPOINT.value]
        self.assertEqual(len(route_rels), 0)

    # 19. Missing timestamp handling
    def test_19_missing_timestamp_handling(self):
        ev = self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        ev.observed_at = None
        ev.save(update_fields=['observed_at'])

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertTrue(any('MISSING_TIMESTAMP' in c for c in result.conflicts))

    # 20. Expired certificate handling
    def test_20_expired_certificate_handling(self):
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={
            'fingerprint_sha256': '44' * 32,
            'not_before': '2019-01-01T00:00:00Z',
            'not_after': '2020-01-01T00:00:00Z',
        })

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertTrue(any('EXPIRED_CERTIFICATE' in c for c in result.conflicts))

    # 21. Conflicting source observations
    def test_21_conflicting_source_observations(self):
        # Expired cert + missing timestamp + shared IP
        ev = self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        ev.observed_at = None
        ev.save(update_fields=['observed_at'])
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={
            'fingerprint_sha256': '55' * 32,
            'not_after': '2021-01-01T00:00:00Z',
        })

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertTrue(len(result.conflicts) >= 2)

    # 22. Duplicate provider evidence
    def test_22_duplicate_provider_evidence(self):
        fp = '66' * 32
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': fp, 'provider': 'crt.sh'})
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': fp, 'provider': 'certspotter'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        dup_deps = [d for d in result.dependencies if d.dependency_type == DependencyType.DUPLICATE_PROVIDER.value]
        self.assertEqual(len(dup_deps), 1)
        self.assertTrue(dup_deps[0].is_dependent)
        self.assertEqual(len(dup_deps[0].evidence_ids), 2)

    # 23. HAR / PCAP duplicate observation handling
    def test_23_har_pcap_duplicate_observation_handling(self):
        t = timezone.now()
        self._create_evidence(self.scan_a, source_type='har', host='api.example.com', path='/v1/users', method='GET', observed_at=t)
        self._create_evidence(self.scan_a, source_type='pcap', host='api.example.com', path='/v1/users', method='GET', observed_at=t, raw_metadata={'is_tls': False})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        http_deps = [d for d in result.dependencies if d.dependency_type == DependencyType.DUPLICATE_HTTP_OBSERVATION.value]
        self.assertEqual(len(http_deps), 1)
        self.assertIn('api.example.com', http_deps[0].dependency_reason)

    # 24. Approved inventory exact match
    def test_24_approved_inventory_exact_match(self):
        inv = ApiInventory.objects.create(
            user=self.user_a,
            name='Core API Spec',
            version='2.1',
            target_domain='api.example.com'
        )
        InventoryEndpoint.objects.create(
            inventory=inv,
            path='/v1/users',
            http_method='GET'
        )
        DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/users',
            path='/v1/users',
            http_method='GET'
        )

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        inv_matches = [m for m in result.inventory_matches if m.status == RelationshipType.INVENTORY_EXACT_MATCH.value]
        self.assertEqual(len(inv_matches), 1)
        self.assertEqual(inv_matches[0].inventory_name, 'Core API Spec')
        self.assertFalse(inv_matches[0].is_deprecated)

    # 25. Approved hostname but unlisted path
    def test_25_approved_hostname_but_unlisted_path(self):
        inv = ApiInventory.objects.create(
            user=self.user_a,
            name='Core API Spec',
            version='2.1',
            target_domain='api.example.com'
        )
        InventoryEndpoint.objects.create(
            inventory=inv,
            path='/v1/users',
            http_method='GET'
        )
        DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/undocumented_admin_debug',
            path='/v1/undocumented_admin_debug',
            http_method='POST'
        )

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        unlisted = [m for m in result.inventory_matches if m.status == RelationshipType.INVENTORY_PATH_UNLISTED.value]
        self.assertEqual(len(unlisted), 1)
        self.assertIn('unlisted', unlisted[0].explanation)

    # 26. Historical inventory matching
    def test_26_historical_inventory_matching(self):
        inv = ApiInventory.objects.create(
            user=self.user_a,
            name='Deprecated 2021 Spec',
            version='1.0',
            spec_type='deprecation_list',
            target_domain='api.example.com'
        )
        InventoryEndpoint.objects.create(
            inventory=inv,
            path='/v1/legacy_login',
            http_method='POST',
            is_deprecated=True
        )
        DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/legacy_login',
            path='/v1/legacy_login',
            http_method='POST'
        )

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        hist_matches = [m for m in result.inventory_matches if m.status == RelationshipType.INVENTORY_HISTORICAL_MATCH.value]
        self.assertEqual(len(hist_matches), 1)
        self.assertTrue(hist_matches[0].is_deprecated)

    # 27. Missing or incomplete inventory handling
    def test_27_missing_or_incomplete_inventory_handling(self):
        DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/products',
            path='/v1/products',
            http_method='GET'
        )

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        unavail = [m for m in result.inventory_matches if m.status == RelationshipType.INVENTORY_UNAVAILABLE.value]
        self.assertEqual(len(unavail), 1)

    # 28. Out-of-scope host handling
    def test_28_out_of_scope_host_handling(self):
        ApiInventory.objects.create(
            user=self.user_a,
            name='Strict Internal Spec',
            version='1.0',
            target_domain='internal.corp.com'
        )
        DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            url='https://api.example.com/v1/external',
            path='/v1/external',
            http_method='GET'
        )

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        out_of_scope = [m for m in result.inventory_matches if m.status == RelationshipType.INVENTORY_OUT_OF_SCOPE.value]
        self.assertEqual(len(out_of_scope), 1)

    # 29. Cross-user isolation (IDOR defense)
    def test_29_cross_user_isolation(self):
        with self.assertRaises(AuthorizationError):
            CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_b)

    # 30. Cross-scan isolation
    def test_30_cross_scan_isolation(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com')
        self._create_evidence(self.scan_b, source_type='dns', host='partner.example.org')

        result_a = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        self.assertIn('api.example.com', result_a.groups)
        self.assertNotIn('partner.example.org', result_a.groups)

        result_b = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_b.id, user=self.user_b)
        self.assertIn('partner.example.org', result_b.groups)
        self.assertNotIn('api.example.com', result_b.groups)

    # 31. Correlation idempotency
    def test_31_correlation_idempotency(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': '77'*32})

        res1 = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        res2 = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)

        self.assertEqual(res1.total_relationships_identified, res2.total_relationships_identified)
        self.assertEqual(len(res1.groups), len(res2.groups))
        self.assertEqual(
            sorted([r.relationship_id for r in res1.relationships]),
            sorted([r.relationship_id for r in res2.relationships])
        )

    # 32. New evidence incremental update
    def test_32_new_evidence_incremental_update(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        res1 = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        initial_count = res1.total_relationships_identified

        # Ingest new CT evidence
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': '88'*32})
        res2 = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)

        self.assertTrue(res2.total_relationships_identified > initial_count)
        self.assertEqual(len(res2.groups['api.example.com'].source_types), 2)

    # 33. Provenance preservation
    def test_33_provenance_preservation(self):
        self._create_evidence(
            self.scan_a,
            source_type='har',
            host='api.example.com',
            path='/v1/checkout',
            method='POST',
            source_url='https://qa.corp.internal/traces/capture_01.har',
            source_record_id='entry_42'
        )

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
        har_rel = [r for r in result.relationships if r.relationship_type == RelationshipType.OBSERVED_IN_HAR.value][0]
        self.assertIn('capture_01.har', har_rel.provenance_summary.get('source_url', ''))

    # 34. Strictly passive behavior: zero outbound network calls
    def test_34_no_outbound_network_calls(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})
        self._create_evidence(self.scan_a, source_type='ct', host='api.example.com', raw_metadata={'fingerprint_sha256': '99'*32})

        with patch('socket.socket') as mock_sock, \
             patch('socket.create_connection') as mock_conn, \
             patch('urllib.request.urlopen') as mock_urlopen, \
             patch('http.client.HTTPConnection') as mock_http, \
             patch('http.client.HTTPSConnection') as mock_https:

            result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a)
            self.assertTrue(result.total_relationships_identified > 0)

            mock_sock.assert_not_called()
            mock_conn.assert_not_called()
            mock_urlopen.assert_not_called()
            mock_http.assert_not_called()
            mock_https.assert_not_called()

    # 35. Bounded batch processing
    def test_35_bounded_batch_processing(self):
        for i in range(10):
            self._create_evidence(self.scan_a, source_type='dns', host=f'host{i}.example.com', raw_metadata={'record_type': 'A', 'record_value': f'192.0.2.{i}'})

        result = CrossSourceEvidenceCorrelator.correlate_scan(self.scan_a.id, user=self.user_a, max_records=4)
        self.assertEqual(result.total_evidence_evaluated, 4)
        self.assertEqual(len(result.groups), 4)

    # 36. Celery task integration (task_correlate_scan_evidence)
    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    def test_36_celery_integration(self):
        self._create_evidence(self.scan_a, source_type='dns', host='api.example.com', raw_metadata={'record_type': 'A', 'record_value': '192.0.2.1'})

        task_res = task_correlate_scan_evidence.apply_async(args=[self.scan_a.id, self.user_a.id])
        data = task_res if isinstance(task_res, dict) else getattr(task_res, 'result', {})
        if not data and hasattr(task_res, 'get'):
            try:
                data = task_res.get()
            except Exception:
                pass
        self.assertEqual(data.get('status'), 'success')

        # Also direct call fallback to test task body directly
        direct_res = task_correlate_scan_evidence(self.scan_a.id, self.user_a.id)
        self.assertEqual(direct_res['status'], 'success')
        self.assertEqual(direct_res['scan_id'], self.scan_a.id)
        self.assertTrue(direct_res['total_relationships_identified'] > 0)
        self.assertIn('result', direct_res)

        self.scan_a.refresh_from_db()
        persisted = (self.scan_a.correlation_data or {}).get('cross_source_correlation')
        self.assertIsInstance(persisted, dict)
        self.assertEqual(persisted['scan_id'], self.scan_a.id)
