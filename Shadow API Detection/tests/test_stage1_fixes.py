"""Stage 1 controlled regression tests for endpoint_detail fallback and CSV probability export."""

import csv
import io
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.exceptions import ImproperlyConfigured
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from scanner.models import DiscoveredEndpoint, EndpointEvidence, RiskAssessment, ScanTarget
from scanner.views import export_endpoints_csv, format_csv_probability


class Stage1ViewsRegressionTests(TestCase):
    """Verifies ImproperlyConfigured dataclass fallback and CSV zero/missing/invalid handling."""

    def setUp(self):
        self.user = User.objects.create_user(username='stage1_user', password='SafePassword123!')
        self.client = Client()
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='stage1.example.com',
            status='completed',
        )

    @override_settings(SECRET_KEY='django-insecure-stage1-regression-test-key')
    def test_endpoint_detail_improperly_configured_fallback(self):
        """Insecure SECRET_KEY fallback in endpoint_detail constructs valid dataclasses and renders 200."""
        self.client.force_login(self.user)
        ep = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://stage1.example.com/api/v1/health',
            path='/api/v1/health',
            http_method='GET',
            is_active=True,
        )
        RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=ep,
            risk_score=25.0,
            risk_level='LOW',
            confidence_score=0.0,
            ds_confidence_score=0.0,
            lifecycle_category='REGISTERED_API',
        )
        EndpointEvidence.objects.create(
            scan=self.scan,
            endpoint=ep,
            host='stage1.example.com',
            source_type='server_log',
            evidence_type='traffic_activity',
            evidence_value='/api/v1/health',
            observed_at=timezone.now(),
            fingerprint='a' * 64,
        )

        url = reverse('scanner:endpoint_detail', kwargs={'scan_id': self.scan.id, 'endpoint_id': ep.id})

        # 1. Default internal handling inside EvidenceQualityAssessor suspends provenance cleanly
        resp_internal = self.client.get(url)
        self.assertEqual(resp_internal.status_code, 200)
        self.assertTrue(any('invalid or insecure SECRET_KEY' in note for note in resp_internal.context['quality_indicator'].audit_notes))

        # 2. Direct ImproperlyConfigured bubbling into views.endpoint_detail fallback handler
        with patch('scanner.views.EvidenceQualityAssessor.compute_quality_indicator', side_effect=ImproperlyConfigured('Insecure SECRET_KEY')):
            resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context['quality_indicator'].indicator_score, 0.0)
        self.assertEqual(resp.context['dependency_analysis'].independent_source_count, 0)
        self.assertFalse(resp.context['conflict_uncertainty'].has_conflicts)
        self.assertEqual(resp.context['freshness_analysis'].freshness_category, 'UNDETERMINED')
        self.assertContains(resp, 'Tenant token generation disabled: SECRET_KEY unconfigured or insecure.')

    def test_csv_export_preserves_zero_and_handles_missing_values(self):
        """CSV export emits 0.0 for zero scores and blank for missing RiskAssessments."""
        self.client.force_login(self.user)
        ep_zero = DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://stage1.example.com/api/v1/zero',
            path='/api/v1/zero',
            http_method='GET',
            is_active=True,
        )
        RiskAssessment.objects.create(
            scan=self.scan,
            endpoint=ep_zero,
            risk_score=10.0,
            risk_level='LOW',
            confidence_score=0.0,
            ds_confidence_score=0.0,
            lifecycle_category='REGISTERED_API',
        )
        DiscoveredEndpoint.objects.create(
            scan=self.scan,
            url='https://stage1.example.com/api/v1/missing-ra',
            path='/api/v1/missing-ra',
            http_method='POST',
        )

        resp = self.client.get(reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan.id}))
        self.assertEqual(resp.status_code, 200)

        rows = list(csv.reader(io.StringIO(resp.content.decode('utf-8'))))
        header = rows[0]
        path_idx = header.index('Canonical Path')
        bayes_idx = header.index('Bayesian Posterior Probability (%)')
        ds_idx = header.index('Dempster-Shafer Pignistic Probability (%)')
        by_path = {row[path_idx]: row for row in rows[1:]}

        self.assertEqual(by_path['/api/v1/zero'][bayes_idx], '0.0')
        self.assertEqual(by_path['/api/v1/zero'][ds_idx], '0.0')
        self.assertEqual(by_path['/api/v1/missing-ra'][bayes_idx], '')
        self.assertEqual(by_path['/api/v1/missing-ra'][ds_idx], '')

    def test_csv_probability_helper_and_view_handle_invalid_and_none_attributes(self):
        """Helper and export view handle None, bool, non-numeric, NaN, and Inf without crashing or emitting 15.0."""
        self.assertEqual(format_csv_probability(0.0), '0.0')
        self.assertEqual(format_csv_probability(0), '0.0')
        self.assertEqual(format_csv_probability(42.34), '42.3')
        self.assertEqual(format_csv_probability(None), '')
        self.assertEqual(format_csv_probability(True), '')
        self.assertEqual(format_csv_probability('not-a-number'), '')
        self.assertEqual(format_csv_probability(float('nan')), '')
        self.assertEqual(format_csv_probability(float('inf')), '')

        now = timezone.now()
        fake_eps = [
            SimpleNamespace(
                id=101,
                path='/api/v1/none-fields',
                http_method='GET',
                hostname='stage1.example.com',
                full_url='https://stage1.example.com/api/v1/none-fields',
                is_active=True,
                first_seen=now,
                last_seen=None,
                discovered_at=now,
                risk=SimpleNamespace(
                    lifecycle_category='SHADOW_API',
                    lifecycle_explanation='none score test',
                    inventory_version='',
                    risk_level='MEDIUM',
                    risk_score=30.0,
                    confidence_score=None,
                    ds_confidence_score=None,
                    sources_count=1,
                    assessed_at=now,
                ),
            ),
            SimpleNamespace(
                id=102,
                path='/api/v1/invalid-fields',
                http_method='POST',
                hostname='stage1.example.com',
                full_url='https://stage1.example.com/api/v1/invalid-fields',
                is_active=False,
                first_seen=now,
                last_seen=None,
                discovered_at=now,
                risk=SimpleNamespace(
                    lifecycle_category='UNVERIFIED_CANDIDATE',
                    lifecycle_explanation='invalid score test',
                    inventory_version='',
                    risk_level='LOW',
                    risk_score=0.0,
                    confidence_score='not-a-float',
                    ds_confidence_score=float('nan'),
                    sources_count=1,
                    assessed_at=now,
                ),
            ),
            SimpleNamespace(
                id=103,
                path='/api/v1/zero-fields',
                http_method='GET',
                hostname='stage1.example.com',
                full_url='https://stage1.example.com/api/v1/zero-fields',
                is_active=True,
                first_seen=now,
                last_seen=None,
                discovered_at=now,
                risk=SimpleNamespace(
                    lifecycle_category='REGISTERED_API',
                    lifecycle_explanation='zero score test',
                    inventory_version='1.0',
                    risk_level='LOW',
                    risk_score=0.0,
                    confidence_score=0.0,
                    ds_confidence_score=0.0,
                    sources_count=1,
                    assessed_at=now,
                ),
            ),
        ]

        class _FakeQuerySet(list):
            def select_related(self, *args, **kwargs):
                return self

            def prefetch_related(self, *args, **kwargs):
                return self

            def order_by(self, *args, **kwargs):
                return self

        rf = RequestFactory()
        request = rf.get(reverse('scanner:export_endpoints_csv', kwargs={'scan_id': self.scan.id}))
        request.user = self.user

        with patch('scanner.views.get_object_or_404', return_value=self.scan), \
             patch('scanner.views.DiscoveredEndpoint.objects.filter', return_value=_FakeQuerySet(fake_eps)):
            resp = export_endpoints_csv(request, self.scan.id)

        self.assertEqual(resp.status_code, 200)
        rows = list(csv.reader(io.StringIO(resp.content.decode('utf-8'))))
        header = rows[0]
        path_idx = header.index('Canonical Path')
        bayes_idx = header.index('Bayesian Posterior Probability (%)')
        ds_idx = header.index('Dempster-Shafer Pignistic Probability (%)')
        by_path = {row[path_idx]: row for row in rows[1:]}

        self.assertEqual(by_path['/api/v1/none-fields'][bayes_idx], '')
        self.assertEqual(by_path['/api/v1/none-fields'][ds_idx], '')
        self.assertEqual(by_path['/api/v1/invalid-fields'][bayes_idx], '')
        self.assertEqual(by_path['/api/v1/invalid-fields'][ds_idx], '')
        self.assertEqual(by_path['/api/v1/zero-fields'][bayes_idx], '0.0')
        self.assertEqual(by_path['/api/v1/zero-fields'][ds_idx], '0.0')
