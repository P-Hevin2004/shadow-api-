"""
ShadowHunter — Certificate Transparency (CT) Connector Test Suite (Phase 2.2-D2)
================================================================================
Comprehensive verification of the Certificate Transparency evidence discovery connector.

Covers all 31 required test scenarios:
1. Valid crt.sh-style JSON input parsing
2. Valid CertSpotter-style JSON input parsing
3. Valid PEM certificate parsing using cryptography
4. Invalid JSON handling (ParsingFailureError)
5. Malformed certificate handling (resilient skipping without batch halt)
6. Multiple SAN hostnames on one certificate (independent endpoints created)
7. Wildcard SAN handling (*.example.com explicitly preserved, NOT fabricated)
8. Duplicate SAN entries deduplication
9. Hostname normalization (casing, trailing dots, whitespace)
10. Invalid SAN values rejection (null bytes, path traversal)
11. UTC timestamp normalization (handling timezone offsets)
12. Missing certificate timestamps handling (observed_at = None, NO synthetic dates)
13. Certificate validity period extraction (not_before, not_after)
14. Certificate fingerprint stability (deterministic SHA-256)
15. Same hostname with multiple certificates (preserves distinct evidence records)
16. Same certificate from multiple provider feeds (cross-feed deduplication)
17. Cross-user authorization (IDOR defense via AuthorizationError)
18. Transaction rollback on engine failure (TransactionTestCase)
19. Oversized file rejection (> 50 MB rejected via ResourceLimitExceededError)
20. Excessive certificate count rejection (> 10,000 certificates)
21. Excessive SAN count rejection (> 1,000 SANs per certificate)
22. Private-key exclusion (SecurityViolationError immediately raised)
23. No fabricated endpoint paths (strictly path='/')
24. No fabricated HTTP status (UNKNOWN verb, None response code, UNCHECKED status)
25. Hostname identity isolation across distinct subdomains
26. Evidence attachment correctness (FK isolation per host)
27. Timeline isolation (zero observation leakage across hostnames)
28. Repeated import idempotency (0 duplicates on re-import)
29. Provenance preservation (file hash, provider, record ID, connector version)
30. Strictly passive behavior: prove zero outbound network requests
31. Celery task integration (task_process_connector_file execution)
"""

import datetime
import json
import os
import socket
import tempfile
import urllib.request
import http.client
from unittest.mock import patch, MagicMock

from django.test import TestCase, TransactionTestCase, override_settings
from django.contrib.auth.models import User
from django.utils import timezone
from django.db import DatabaseError

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
)
from scanner.connectors import (
    CtConnector,
    ConnectorRegistry,
    EvidenceRecord,
    InvalidInputError,
    ParsingFailureError,
    ResourceLimitExceededError,
    SchemaValidationError,
    SecurityViolationError,
    AuthorizationError,
)
from scanner.tasks import task_process_connector_file


def generate_test_x509_pem(
    common_name: str = 'api.example.com',
    sans: list = None,
    not_before_dt: datetime.datetime = None,
    not_after_dt: datetime.datetime = None,
) -> str:
    """Helper to generate in-memory synthetic self-signed public X.509 certificate PEM."""
    if sans is None:
        sans = ['api.example.com', '*.example.com', 'admin.example.com']
    if not_before_dt is None:
        not_before_dt = datetime.datetime(2026, 1, 1, 0, 0, tzinfo=datetime.timezone.utc)
    if not_after_dt is None:
        not_after_dt = datetime.datetime(2027, 1, 1, 0, 0, tzinfo=datetime.timezone.utc)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'ShadowHunter Test Org'),
    ])

    dns_names = [x509.DNSName(san) for san in sans]
    san_extension = x509.SubjectAlternativeName(dns_names)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before_dt)
        .not_valid_after(not_after_dt)
        .add_extension(san_extension, critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode('utf-8')


class CtConnectorUnitAndIntegrationTests(TestCase):
    """Unit and transactional integration test cases for CtConnector."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='ct_user_alice', password='password123')
        self.user_b = User.objects.create_user(username='ct_user_bob', password='password123')
        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning'
        )
        self.connector = CtConnector()

    # 1. Valid crt.sh JSON parsing
    def test_01_valid_crtsh_json(self):
        crtsh_data = [
            {
                "id": 1001,
                "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                "common_name": "api.example.com",
                "name_value": "api.example.com\nauth.example.com",
                "entry_timestamp": "2026-01-15T08:30:00Z",
                "not_before": "2026-01-15T07:30:00Z",
                "not_after": "2026-04-15T07:30:00Z",
                "serial_number": "03a1b2c3d4e5",
            }
        ]
        result = self.connector.process(raw_input=json.dumps(crtsh_data), scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)
        self.assertEqual(result.summary.evidence_records_created, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)

        ep_api = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://api.example.com/')
        self.assertEqual(ep_api.hostname, 'api.example.com')
        self.assertEqual(ep_api.path, '/')
        self.assertEqual(ep_api.http_method, 'UNKNOWN')

        ev = ep_api.evidence_items.first()
        self.assertEqual(ev.raw_metadata['provider'], 'crtsh')
        self.assertEqual(ev.raw_metadata['serial_number'], '03a1b2c3d4e5')

    # 2. Valid CertSpotter JSON parsing
    def test_02_valid_certspotter_json(self):
        cs_data = [
            {
                "id": 2001,
                "tbs_sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "dns_names": ["payments.example.com", "billing.example.com"],
                "issuer": {"name": "C=US, O=DigiCert Inc, CN=DigiCert Global Root CA"},
                "not_before": "2026-02-01T00:00:00Z",
                "not_after": "2027-02-01T00:00:00Z",
                "revoked": False,
            }
        ]
        result = self.connector.process(raw_input=json.dumps(cs_data), scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://payments.example.com/')
        ev = ep.evidence_items.first()
        self.assertEqual(ev.raw_metadata['provider'], 'certspotter')
        self.assertEqual(ev.raw_metadata['certificate_fingerprint'], 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789')
        self.assertEqual(ev.raw_metadata['revocation_info']['revoked'], False)

    # 3. Valid PEM certificate parsing
    def test_03_valid_pem_certificate_parsing(self):
        pem_content = generate_test_x509_pem(
            common_name='vpn.example.com',
            sans=['vpn.example.com', 'secure.example.com']
        )
        result = self.connector.process(raw_input=pem_content, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        self.assertEqual(result.summary.endpoints_created, 2)

        ep_vpn = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://vpn.example.com/')
        self.assertEqual(ep_vpn.hostname, 'vpn.example.com')
        ev = ep_vpn.evidence_items.first()
        self.assertEqual(ev.raw_metadata['provider'], 'x509_pem')
        self.assertTrue(len(ev.raw_metadata['certificate_fingerprint']) == 64)

    # 4. Invalid JSON handling
    def test_04_invalid_json(self):
        corrupt_json = '{"records": [{"id": 1, "name_value": "api.example.com"'  # Unclosed JSON
        result = self.connector.process(raw_input=corrupt_json, scan_id=self.scan_a.id, user=self.user_a)

        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ParsingFailureError')
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 5. Malformed certificate handling
    def test_05_malformed_certificate(self):
        records = [
            {"id": 1, "name_value": "valid.example.com", "not_before": "2026-01-01T00:00:00Z"},
            "malformed_string_entry",
            12345,
            {"id": 2, "name_value": ""},  # Empty SANs
        ]
        result = self.connector.process(raw_input=records, scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertGreaterEqual(result.summary.invalid_records_rejected, 2)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 1)

    # 6. Multiple SAN hostnames on one certificate
    def test_06_multiple_san_hostnames(self):
        cert = {
            "id": 101,
            "name_value": "api.example.com\nadmin.example.com\nbilling.example.com",
            "not_before": "2026-01-01T00:00:00Z",
            "serial_number": "aa11bb22",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.endpoints_created, 3)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 3)

        urls = set(DiscoveredEndpoint.objects.filter(scan=self.scan_a).values_list('url', flat=True))
        expected_urls = {
            'https://api.example.com/',
            'https://admin.example.com/',
            'https://billing.example.com/',
        }
        self.assertEqual(urls, expected_urls)

    # 7. Wildcard SAN handling
    def test_07_wildcard_san_handling(self):
        cert = {
            "id": 102,
            "name_value": "*.wildcard.example.com",
            "not_before": "2026-01-01T00:00:00Z",
            "serial_number": "wc1234",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.endpoints_created, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://*.wildcard.example.com/')
        self.assertEqual(ep.hostname, '*.wildcard.example.com')
        # Crucial requirement: wildcard must NOT be converted to invented concrete hostname
        self.assertNotIn('api.wildcard.example.com', ep.url)

        ev = ep.evidence_items.first()
        self.assertTrue(ev.raw_metadata['is_wildcard'])

    # 8. Duplicate SAN entries deduplication
    def test_08_duplicate_san_entries(self):
        cert = {
            "id": 103,
            "name_value": "api.example.com\nAPI.EXAMPLE.COM\napi.example.com.",
            "not_before": "2026-01-01T00:00:00Z",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        # Deduplicated within the certificate to exactly 1 observation
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(result.summary.endpoints_created, 1)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 1)

    # 9. Hostname normalization
    def test_09_hostname_normalization(self):
        cert = {
            "id": 104,
            "name_value": "  *.Sub.Example.COM.  \n  HTTP.API.EXAMPLE.COM:443  ",
            "not_before": "2026-01-01T00:00:00Z",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.endpoints_created, 2)

        self.assertTrue(DiscoveredEndpoint.objects.filter(scan=self.scan_a, url='https://*.sub.example.com/').exists())
        self.assertTrue(DiscoveredEndpoint.objects.filter(scan=self.scan_a, url='https://http.api.example.com/').exists())

    # 10. Invalid SAN values rejection
    def test_10_invalid_san_values(self):
        cert = {
            "id": 105,
            "name_value": "valid.example.com\n../../etc/passwd\nnull\x00byte.com\ninvalid char$.com\n*.*.badwildcard.com",
            "not_before": "2026-01-01T00:00:00Z",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        self.assertEqual(result.summary.invalid_records_rejected, 4)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 1)

    # 11. UTC timestamp normalization
    def test_11_utc_timestamp_normalization(self):
        cert = {
            "id": 106,
            "name_value": "time-offset.example.com",
            "entry_timestamp": "2026-06-01T15:30:00+05:30",  # UTC is 10:00:00
            "not_before": "2026-06-01T08:00:00-02:00",      # UTC is 10:00:00
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://time-offset.example.com/')
        ev = ep.evidence_items.first()
        self.assertEqual(ev.observed_at.strftime('%Y-%m-%d %H:%M:%S'), '2026-06-01 10:00:00')
        self.assertEqual(ev.observed_at.tzinfo, datetime.timezone.utc)

    # 12. Missing certificate timestamps handling
    def test_12_missing_certificate_timestamps(self):
        cert = {
            "id": 107,
            "name_value": "no-dates.example.com",
            "entry_timestamp": None,
            "not_before": None,
            "not_after": None,
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://no-dates.example.com/')
        ev = ep.evidence_items.first()
        self.assertIsNone(ev.observed_at)

    # 13. Certificate validity period extraction
    def test_13_certificate_validity_period_extraction(self):
        cert = {
            "id": 108,
            "name_value": "validity.example.com",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://validity.example.com/')
        self.assertEqual(ep.first_seen.strftime('%Y-%m-%d'), '2026-01-01')
        self.assertEqual(ep.last_seen.strftime('%Y-%m-%d'), '2027-01-01')

    # 14. Certificate fingerprint stability
    def test_14_certificate_fingerprint_stability(self):
        cert_data = {
            "id": 109,
            "name_value": "stable-fp.example.com",
            "serial_number": "1122334455",
            "issuer": "Test CA",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
        }
        items1 = list(self.connector.parse([cert_data]))
        items2 = list(self.connector.parse([cert_data]))

        self.assertEqual(len(items1), 1)
        self.assertEqual(len(items2), 1)
        self.assertEqual(items1[0]['certificate_fingerprint'], items2[0]['certificate_fingerprint'])

        rec1 = self.connector.extract_evidence(items1[0], scan_id=self.scan_a.id)
        rec2 = self.connector.extract_evidence(items2[0], scan_id=self.scan_a.id)
        self.assertEqual(rec1.fingerprint, rec2.fingerprint)

    # 15. Same hostname with multiple certificates
    def test_15_same_hostname_multiple_certificates(self):
        cert1 = {
            "id": 201,
            "name_value": "multi-cert.example.com",
            "serial_number": "cert_one_serial",
            "fingerprint_sha256": "111111111111111111111111111111111111111111111111111111111111111a",
            "not_before": "2025-01-01T00:00:00Z",
        }
        cert2 = {
            "id": 202,
            "name_value": "multi-cert.example.com",
            "serial_number": "cert_two_serial",
            "fingerprint_sha256": "222222222222222222222222222222222222222222222222222222222222222b",
            "not_before": "2026-01-01T00:00:00Z",
        }
        result = self.connector.process(raw_input=[cert1, cert2], scan_id=self.scan_a.id, user=self.user_a)

        self.assertTrue(result.success)
        # Exactly 1 DiscoveredEndpoint for the hostname
        self.assertEqual(result.summary.endpoints_created, 1)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://multi-cert.example.com/')

        # Exactly 2 distinct EndpointEvidence observations preserved
        self.assertEqual(ep.evidence_items.count(), 2)
        fps = {str(x) for x in ep.evidence_items.values_list('raw_metadata__certificate_fingerprint', flat=True)}
        self.assertEqual(fps, {
            '111111111111111111111111111111111111111111111111111111111111111a',
            '222222222222222222222222222222222222222222222222222222222222222b',
        })

    # 16. Same certificate from multiple provider feeds
    def test_16_same_certificate_from_multiple_providers(self):
        shared_fp = "333333333333333333333333333333333333333333333333333333333333333a"
        # crt.sh feed item
        crtsh_feed = [
            {
                "id": 301,
                "name_value": "shared-cert.example.com",
                "fingerprint_sha256": shared_fp,
                "entry_timestamp": "2026-01-01T00:00:00Z",
                "issuer_name": "Let's Encrypt",
            }
        ]
        # CertSpotter feed item for the exact same certificate
        certspotter_feed = [
            {
                "id": 999,
                "dns_names": ["shared-cert.example.com"],
                "tbs_sha256": shared_fp,
                "entry_timestamp": "2026-01-01T00:00:00Z",
                "issuer": {"name": "Let's Encrypt"},
            }
        ]

        res1 = self.connector.process(raw_input=crtsh_feed, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res1.success)
        self.assertEqual(res1.summary.evidence_records_created, 1)

        res2 = self.connector.process(raw_input=certspotter_feed, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res2.success)
        # Deduplicated cleanly! 0 new evidence created, 1 duplicate skipped
        self.assertEqual(res2.summary.evidence_records_created, 0)
        self.assertEqual(res2.summary.duplicate_evidence_skipped, 1)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://shared-cert.example.com/')
        self.assertEqual(ep.evidence_items.count(), 1)

    # 17. Cross-user authorization
    def test_17_cross_user_authorization(self):
        payload = [{"id": 401, "name_value": "unauthorized.example.com"}]
        result = self.connector.process(raw_input=payload, scan_id=self.scan_a.id, user=self.user_b)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'AuthorizationError')
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 18. Transaction rollback on failure (tested in TransactionTestCase below)

    # 19. Oversized file rejection
    def test_19_oversized_file_rejection(self):
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            f.write(b"dummy")
            temp_path = f.name
        try:
            with patch('os.path.getsize', return_value=60 * 1024 * 1024):  # 60 MB
                result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
                self.assertFalse(result.success)
                self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 20. Excessive certificate count rejection
    def test_20_excessive_certificate_count_rejection(self):
        test_connector = CtConnector()
        test_connector.max_records_limit = 5
        excessive = [{"id": i, "name_value": f"host{i}.example.com"} for i in range(10)]
        result = test_connector.process(raw_input=excessive, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')

    # 21. Excessive SAN count rejection
    def test_21_excessive_san_count_rejection(self):
        test_connector = CtConnector()
        test_connector.max_sans_per_cert = 5
        excessive_sans = [f"sub{i}.example.com" for i in range(10)]
        cert = {
            "id": 501,
            "dns_names": excessive_sans,
            "not_before": "2026-01-01T00:00:00Z",
        }
        result = test_connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')

    # 22. Private key exclusion
    def test_22_private_key_exclusion(self):
        malicious_inputs = [
            "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI...\n-----END EC PRIVATE KEY-----",
        ]
        for bad_pem in malicious_inputs:
            result = self.connector.process(raw_input=bad_pem, scan_id=self.scan_a.id, user=self.user_a)
            self.assertFalse(result.success)
            self.assertEqual(result.errors[0]['error_type'], 'SecurityViolationError')

    # 23. No fabricated endpoint paths
    def test_23_no_fabricated_endpoint_paths(self):
        cert = {"id": 601, "name_value": "paths.example.com", "not_before": "2026-01-01T00:00:00Z"}
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://paths.example.com/')
        self.assertEqual(ep.path, '/')
        ev = ep.evidence_items.first()
        self.assertEqual(ev.evidence_value, '/')

    # 24. No fabricated HTTP status
    def test_24_no_fabricated_http_status(self):
        cert = {"id": 602, "name_value": "status.example.com", "not_before": "2026-01-01T00:00:00Z"}
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://status.example.com/')
        self.assertEqual(ep.http_method, 'UNKNOWN')
        self.assertIsNone(ep.response_code)
        self.assertIsNone(ep.is_active)  # CT presence alone must NOT mark endpoint as active
        self.assertEqual(ep.verification_status, 'UNCHECKED')

    # 25. Hostname identity isolation across distinct subdomains
    def test_25_hostname_identity_isolation(self):
        cert = {
            "id": 701,
            "name_value": "api.example.com\nadmin.example.com\nstaging.example.com",
            "not_before": "2026-01-01T00:00:00Z",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)

        self.assertEqual(result.summary.endpoints_created, 3)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 3)

        ep_api = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://api.example.com/')
        ep_admin = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://admin.example.com/')
        ep_staging = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://staging.example.com/')

        self.assertNotEqual(ep_api.id, ep_admin.id)
        self.assertNotEqual(ep_api.id, ep_staging.id)
        self.assertNotEqual(ep_admin.id, ep_staging.id)

    # 26. Evidence attachment correctness
    def test_26_evidence_attachment_correctness(self):
        cert = {
            "id": 702,
            "name_value": "alpha.example.com\nbeta.example.com",
            "not_before": "2026-01-01T00:00:00Z",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)

        ep_alpha = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://alpha.example.com/')
        ep_beta = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://beta.example.com/')

        self.assertEqual(ep_alpha.evidence_items.first().host, 'alpha.example.com')
        self.assertEqual(ep_beta.evidence_items.first().host, 'beta.example.com')

    # 27. Timeline isolation (zero leakage across hostnames)
    def test_27_timeline_isolation(self):
        cert1 = {
            "id": 801,
            "name_value": "time-host1.example.com",
            "not_before": "2026-06-01T00:00:00Z",
            "not_after": "2026-09-01T00:00:00Z",
        }
        cert2 = {
            "id": 802,
            "name_value": "time-host2.example.com",
            "not_before": "2026-08-01T00:00:00Z",
            "not_after": "2026-11-01T00:00:00Z",
        }
        res1 = self.connector.process(raw_input=[cert1, cert2], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res1.success)

        ep1 = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://time-host1.example.com/')
        ep2 = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://time-host2.example.com/')
        self.assertEqual(ep1.first_seen.strftime('%Y-%m-%d'), '2026-06-01')
        self.assertEqual(ep2.first_seen.strftime('%Y-%m-%d'), '2026-08-01')

        # Earlier certificate observation ONLY for time-host1
        cert_older = {
            "id": 803,
            "name_value": "time-host1.example.com",
            "not_before": "2025-01-01T00:00:00Z",
            "not_after": "2025-04-01T00:00:00Z",
        }
        res2 = self.connector.process(raw_input=[cert_older], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res2.success)

        ep1.refresh_from_db()
        ep2.refresh_from_db()
        self.assertEqual(ep1.first_seen.strftime('%Y-%m-%d'), '2025-01-01')
        self.assertEqual(ep2.first_seen.strftime('%Y-%m-%d'), '2026-08-01')  # Unaltered!

    # 28. Repeated import idempotency
    def test_28_repeated_import_idempotency(self):
        cert = {
            "id": 901,
            "name_value": "idempotent.example.com",
            "not_before": "2026-01-01T00:00:00Z",
        }
        res1 = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res1.success)
        self.assertEqual(res1.summary.endpoints_created, 1)
        self.assertEqual(res1.summary.evidence_records_created, 1)

        res2 = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res2.success)
        self.assertEqual(res2.summary.endpoints_created, 0)
        self.assertEqual(res2.summary.evidence_records_created, 0)
        self.assertEqual(res2.summary.duplicate_evidence_skipped, 1)

    # 29. Provenance preservation
    def test_29_provenance_preservation(self):
        cert = {
            "id": 902,
            "name_value": "provenance.example.com",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "log_id": "google_argon2026",
            "fingerprint_sha256": "4444444444444444444444444444444444444444444444444444444444444444",
        }
        result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)

        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a, url='https://provenance.example.com/')
        ev = ep.evidence_items.first()
        prov = ev.raw_metadata['provenance']
        self.assertEqual(prov['connector_id'], 'ct_connector')
        self.assertEqual(prov['certificate_fingerprint'], '4444444444444444444444444444444444444444444444444444444444444444')
        self.assertEqual(prov['ct_log_id'], 'google_argon2026')
        self.assertEqual(prov['san_hostname'], 'provenance.example.com')

    # 30. Strictly passive behavior (zero network calls)
    def test_30_passive_behavior_zero_network(self):
        cert = {
            "id": 903,
            "name_value": "passive-test.example.com",
            "not_before": "2026-01-01T00:00:00Z",
        }
        with patch('socket.socket') as mock_sock, \
             patch('socket.create_connection') as mock_conn, \
             patch('urllib.request.urlopen') as mock_urlopen, \
             patch('http.client.HTTPConnection') as mock_http, \
             patch('http.client.HTTPSConnection') as mock_https:
            result = self.connector.process(raw_input=[cert], scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)

            mock_sock.assert_not_called()
            mock_conn.assert_not_called()
            mock_urlopen.assert_not_called()
            mock_http.assert_not_called()
            mock_https.assert_not_called()

    # 31. Celery task integration
    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    def test_31_celery_task_integration(self):
        cert_payload = [{"id": 904, "name_value": "celery-ct.example.com", "not_before": "2026-01-01T00:00:00Z"}]
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(cert_payload, f)
            temp_path = f.name

        try:
            task_result = task_process_connector_file.apply_async(
                args=[self.scan_a.id, 'ct_connector', temp_path]
            )
            res = task_result.get()

            self.assertEqual(res['status'], 'success')
            self.assertEqual(res['result']['records_extracted'], 1)
            self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a, url='https://celery-ct.example.com/').count(), 1)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)


class CtConnectorTransactionRollbackTests(TransactionTestCase):
    """Test database transaction atomicity and rollback on engine failures."""

    def test_18_transaction_rollback(self):
        user = User.objects.create_user(username='ct_tx_user', password='password123')
        scan = ScanTarget.objects.create(user=user, domain='tx.example.com', status='scanning')
        connector = CtConnector()

        cert_payload = [
            {"id": 1001, "name_value": "tx-success.example.com", "not_before": "2026-01-01T00:00:00Z"},
            {"id": 1002, "name_value": "tx-fail.example.com", "not_before": "2026-01-01T00:00:00Z"},
        ]

        # Patch EndpointEvidence.objects.get_or_create to simulate database error
        with patch('scanner.models.EndpointEvidence.objects.get_or_create', side_effect=DatabaseError("Simulated mid-batch database crash")):
            result = connector.process(raw_input=cert_payload, scan_id=scan.id, user=user)
            self.assertFalse(result.success)

        # Transaction rollback invariant: 0 endpoints and 0 evidence created in DB
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=scan).count(), 0)
        self.assertEqual(EndpointEvidence.objects.filter(scan=scan).count(), 0)
