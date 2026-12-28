"""
ShadowHunter — Evidence Provenance & Audit Traceability Tests (Phase 2.6-A)
==========================================================================
Validates forensic provenance tracking, tenant token isolation, secret redaction,
and audit completeness scoring across evidence records.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

from datetime import datetime, timezone as dt_timezone
from django.test import TestCase, override_settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured

from scanner.models import ScanTarget, DiscoveredEndpoint, EndpointEvidence
from scanner.modules.evidence_quality_assessor import EvidenceQualityAssessor, validate_tenant_secret


@override_settings(SECRET_KEY='test-configured-valid-secret-key-32chars-entropy')
class EvidenceProvenanceTests(TestCase):
    """Verifies evidence provenance views, secret redaction, and tenant isolation."""

    def setUp(self):
        User = get_user_model()
        self.user_a = User.objects.create_user(username='tenant_alice', password='password123')
        self.user_b = User.objects.create_user(username='tenant_bob', password='password123')

        self.scan_a = ScanTarget.objects.create(user=self.user_a, domain='alice-corp.com')
        self.endpoint_a = DiscoveredEndpoint.objects.create(
            scan=self.scan_a,
            path='/api/v1/users',
            http_method='GET',
            source='server_log'
        )

        self.assessor = EvidenceQualityAssessor()

    def test_01_provenance_view_completeness(self):
        """Test 1: Provenance view must populate all audit and traceability attributes."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='GET /api/v1/users 200',
            source_url='https://alice-corp.com/api/v1/users',
            source_record_id='req_987654321',
            observed_at=datetime(2026, 11, 20, 10, 0, 0, tzinfo=dt_timezone.utc),
            fingerprint='a' * 64,
            raw_metadata={'status_code': 200, 'client_ip': '192.168.1.100'}
        )

        prov = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a)

        self.assertEqual(prov.source_connector, 'server_log_ingestor')
        self.assertEqual(prov.source_type, 'server_log')
        self.assertEqual(prov.source_record_id, 'req_987654321')
        self.assertEqual(prov.source_url, 'https://alice-corp.com/api/v1/users')
        self.assertEqual(prov.extractor_version, '2.6.0')
        self.assertEqual(prov.completeness_score, 1.0)
        self.assertEqual(prov.related_correlation_ids, ['a' * 64])

    def test_02_tenant_token_isolation(self):
        """Test 2: Tenant identifiers must be safely masked and distinct between users."""
        ev_a = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            fingerprint='b' * 64
        )

        prov_a = self.assessor.extract_provenance(ev_a, scan_target=self.scan_a, user=self.user_a)
        prov_b = self.assessor.extract_provenance(ev_a, scan_target=self.scan_a, user=self.user_b)

        # Tenant token must start with tenant_ and be a SHA-256 slice
        self.assertTrue(prov_a.tenant_identifier.startswith("tenant_"))
        self.assertNotEqual(prov_a.tenant_identifier, str(self.user_a.id))
        self.assertNotEqual(prov_a.tenant_identifier, prov_b.tenant_identifier)

    def test_03_secret_redaction_in_provenance(self):
        """Test 3: Sensitive tokens, passwords, and API keys must be redacted in provenance view."""
        sensitive_url = "https://alice-corp.com/api/v1/data?token=supersecrettoken123&api_key=keyabc"
        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='javascript',
            evidence_value='fetch("/api/v1/data?token=***REDACTED***")',
            source_url=sensitive_url,
            fingerprint='c' * 64
        )

        prov = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a)

        self.assertTrue(prov.redaction_status['is_redacted'])
        self.assertTrue(prov.redaction_status['has_sensitive_parameters'])

    def test_04_missing_provenance_scoring_penalty(self):
        """Test 4: Missing URL, record ID, and metadata must severely reduce completeness score."""
        sparse_ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='wayback',
            source_url='',
            source_record_id='',
            fingerprint='',
            raw_metadata={}
        )

        prov = self.assessor.extract_provenance(sparse_ev, scan_target=self.scan_a, user=self.user_a)
        self.assertLessEqual(prov.completeness_score, 0.35)

    def test_05_keyed_hmac_tenant_token_entropy(self):
        """Test 5: Tenant identifier must use keyed HMAC and resist plain SHA256 enumeration."""
        import hashlib
        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            fingerprint='k' * 64
        )

        prov = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a)

        # Token must start with tenant_
        self.assertTrue(prov.tenant_identifier.startswith("tenant_"))
        # Token must NOT match predictable unkeyed SHA256 of user ID
        predictable_hash = hashlib.sha256(str(self.user_a.id).encode('utf-8')).hexdigest()[:10]
        self.assertNotEqual(prov.tenant_identifier, f"tenant_{predictable_hash}")

    def test_06_secret_key_valid_and_non_default(self):
        """Test 6: Valid non-default secret key must generate deterministic tenant token without error."""
        valid_secret = 'custom-production-entropy-key-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c'
        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            fingerprint='valid_cfg' * 7
        )

        prov1 = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a, secret_key=valid_secret)
        prov2 = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a, secret_key=valid_secret)

        self.assertTrue(prov1.tenant_identifier.startswith("tenant_"))
        # Deterministic under same secret
        self.assertEqual(prov1.tenant_identifier, prov2.tenant_identifier)
        # 12 hex chars after tenant_ prefix (length 7 + 12 = 19)
        self.assertEqual(len(prov1.tenant_identifier), 19)

    def test_07_secret_key_missing_fails_securely(self):
        """Test 7: Missing SECRET_KEY must raise ImproperlyConfigured without leaking secrets."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            fingerprint='missing_cfg' * 6
        )

        with self.assertRaises(ImproperlyConfigured) as ctx:
            with override_settings(SECRET_KEY=None, TENANT_HMAC_SALT=None):
                self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a)

        err_msg = str(ctx.exception).lower()
        self.assertTrue("must not be empty" in err_msg or "requires a valid" in err_msg)
        # Ensure no secret or sensitive garbage is printed in exception
        self.assertNotIn("password", err_msg)

    def test_08_secret_key_empty_fails_securely(self):
        """Test 8: Empty or whitespace-only SECRET_KEY must raise ImproperlyConfigured."""
        # Test function validator directly with empty strings
        for empty_val in ("", "   ", "\t\n"):
            with self.assertRaises(ImproperlyConfigured) as ctx_val:
                validate_tenant_secret(empty_val)
            self.assertIn("requires a valid", str(ctx_val.exception).lower())

        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            fingerprint='empty_cfg' * 7
        )

        for empty_val in ("", "   ", "\t\n"):
            with override_settings(SECRET_KEY=empty_val, TENANT_HMAC_SALT=None):
                with self.assertRaises(ImproperlyConfigured) as ctx:
                    self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a, secret_key=empty_val)

                err_msg = str(ctx.exception).lower()
                self.assertTrue("must not be empty" in err_msg or "requires a valid" in err_msg)

    def test_09_secret_key_insecure_development_default_fails_securely(self):
        """Test 9: Insecure development default keys must be rejected and raise ImproperlyConfigured."""
        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            fingerprint='insecure_cfg' * 6
        )

        insecure_keys = [
            'django-insecure-dev-fallback-key-only-for-local-development-use',
            'django-insecure-development-placeholder-key-for-cli-operations',
            'django-insecure-random-startproject-key-1234567890abcdef',
        ]

        for bad_key in insecure_keys:
            with override_settings(SECRET_KEY=bad_key, TENANT_HMAC_SALT=None):
                with self.assertRaises(ImproperlyConfigured) as ctx:
                    self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a, secret_key=bad_key)

                err_msg = str(ctx.exception)
                self.assertIn("rejected insecure development default", err_msg)
                # Ensure the insecure key itself is NOT printed in the exception message
                self.assertNotIn(bad_key, err_msg)

    def test_10_secret_rotation_determinism_and_impact(self):
        """Test 10: Secret rotation must deterministically alter tenant token while preserving per-secret determinism."""
        secret_a = 'rotation-alpha-valid-secret-key-32chars-entropy'
        secret_b = 'rotation-beta-valid-secret-key-32chars-entropy'

        ev = EndpointEvidence.objects.create(
            scan=self.scan_a,
            endpoint=self.endpoint_a,
            source_type='server_log',
            fingerprint='rotate_cfg' * 6
        )

        token_a1 = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a, secret_key=secret_a).tenant_identifier
        token_a2 = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a, secret_key=secret_a).tenant_identifier
        token_b1 = self.assessor.extract_provenance(ev, scan_target=self.scan_a, user=self.user_a, secret_key=secret_b).tenant_identifier

        # Same secret produces identical token
        self.assertEqual(token_a1, token_a2)
        # Rotated secret produces distinct token
        self.assertNotEqual(token_a1, token_b1)
        self.assertTrue(token_a1.startswith("tenant_"))
        self.assertTrue(token_b1.startswith("tenant_"))
