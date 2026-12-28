"""
ShadowHunter — Evidence Freshness Assessment Tests (Phase 2.6-A)
================================================================
Validates transparent evidence freshness assessment, decay parameters,
timestamp preservation, missing timestamp handling, and clock skew detection.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

from datetime import datetime, timedelta, timezone as dt_timezone
from django.test import TestCase

from scanner.modules.evidence_quality_assessor import (
    EvidenceQualityAssessor,
    FRESHNESS_THRESHOLDS,
)


class EvidenceFreshnessTests(TestCase):
    """Verifies evidence freshness decay, thresholding, and invariants."""

    def setUp(self):
        self.ref_time = datetime(2026, 11, 24, 12, 0, 0, tzinfo=dt_timezone.utc)
        self.assessor = EvidenceQualityAssessor(reference_time=self.ref_time)

    def test_01_very_fresh_evidence_calculation(self):
        """Test 1: Observations <= 7 days old must be categorized as VERY_FRESH with high score."""
        observed = self.ref_time - timedelta(days=2.0)
        res = self.assessor.assess_freshness(observed, source_type='server_log')

        self.assertEqual(res.freshness_category, 'VERY_FRESH')
        self.assertAlmostEqual(res.age_days, 2.0, delta=0.1)
        self.assertGreaterEqual(res.freshness_score, 0.90)
        self.assertFalse(res.is_undetermined)
        self.assertFalse(res.has_clock_skew)

    def test_02_moderate_and_stale_evidence_90_day_policy(self):
        """Test 2: Observations must respect 90-day activity threshold without policy alteration."""
        # 45 days -> MODERATE
        obs_45 = self.ref_time - timedelta(days=45.0)
        res_45 = self.assessor.assess_freshness(obs_45, source_type='server_log')
        self.assertEqual(res_45.freshness_category, 'MODERATE')
        self.assertLess(res_45.freshness_score, 0.85)

        # 120 days -> STALE (> 90 days)
        obs_120 = self.ref_time - timedelta(days=120.0)
        res_120 = self.assessor.assess_freshness(obs_120, source_type='server_log')
        self.assertEqual(res_120.freshness_category, 'STALE')

        # 400 days -> HISTORICAL
        obs_400 = self.ref_time - timedelta(days=400.0)
        res_400 = self.assessor.assess_freshness(obs_400, source_type='server_log')
        self.assertEqual(res_400.freshness_category, 'HISTORICAL')
        self.assertLessEqual(res_400.freshness_score, 0.20)

    def test_03_missing_timestamp_must_never_be_invented(self):
        """Test 3: Missing observed_at must be explicitly flagged and not replaced with now()."""
        res = self.assessor.assess_freshness(None, source_type='wayback')

        self.assertTrue(res.is_undetermined)
        self.assertEqual(res.freshness_category, 'UNDETERMINED')
        self.assertIsNone(res.observed_at)
        self.assertIsNone(res.age_days)
        self.assertIn('missing_observed_at', res.flags)
        self.assertIn("missing", res.explanation.lower())

    def test_04_clock_skew_future_timestamp_handling(self):
        """Test 4: Observation timestamps in the future must be penalized and flagged."""
        future_obs = self.ref_time + timedelta(days=5.0)
        res = self.assessor.assess_freshness(future_obs, source_type='server_log')

        self.assertTrue(res.has_clock_skew)
        self.assertIn('clock_skew_future_timestamp', res.flags)
        self.assertEqual(res.age_days, 0.0)

    def test_05_freshness_does_not_imply_http_activity(self):
        """Test 5: Invariant: High freshness alone must not establish active HTTP traffic."""
        # Recent JS observation
        recent_js = self.ref_time - timedelta(days=1.0)
        res = self.assessor.assess_freshness(recent_js, source_type='javascript')

        self.assertEqual(res.freshness_category, 'VERY_FRESH')
        self.assertGreaterEqual(res.freshness_score, 0.90)
        # Verify that freshness result carries no boolean is_active claim
        self.assertFalse(hasattr(res, 'is_active') and res.is_active is True)

    def test_06_missing_collected_at_graceful_fallback(self):
        """Test 6: Missing collected_at must be handled gracefully when observed_at is present."""
        observed = self.ref_time - timedelta(days=3.0)
        res = self.assessor.assess_freshness(observed, collected_at=None, source_type='server_log')

        self.assertEqual(res.freshness_category, 'VERY_FRESH')
        self.assertAlmostEqual(res.age_days, 3.0, delta=0.1)
        self.assertIsNone(res.collected_at)

    def test_07_future_timestamps_within_60s_grace_period(self):
        """Test 7: Future timestamps within 60s drift grace must not trigger clock skew penalties."""
        within_grace = self.ref_time + timedelta(seconds=45.0)
        res = self.assessor.assess_freshness(within_grace, source_type='server_log')

        self.assertFalse(res.has_clock_skew)
        self.assertNotIn('clock_skew_future_timestamp', res.flags)
        self.assertGreaterEqual(res.freshness_score, 0.95)

    def test_08_timezone_handling_naive_utc_and_offsets(self):
        """Test 8: Naive, UTC, and offset timezones must evaluate equivalent elapsed age."""
        from datetime import timezone as dt_tz
        # Naive datetime
        obs_naive = datetime(2026, 11, 22, 12, 0, 0) # 2 days before ref_time
        res_naive = self.assessor.assess_freshness(obs_naive, source_type='server_log')
        self.assertAlmostEqual(res_naive.age_days, 2.0, delta=0.1)

        # Explicit UTC
        obs_utc = datetime(2026, 11, 22, 12, 0, 0, tzinfo=dt_timezone.utc)
        res_utc = self.assessor.assess_freshness(obs_utc, source_type='server_log')
        self.assertAlmostEqual(res_utc.age_days, 2.0, delta=0.1)

        # Offset +05:30 (17:30 IST is 12:00 UTC)
        tz_ist = dt_tz(timedelta(hours=5, minutes=30))
        obs_ist = datetime(2026, 11, 22, 17, 30, 0, tzinfo=tz_ist)
        res_ist = self.assessor.assess_freshness(obs_ist, source_type='server_log')
        self.assertAlmostEqual(res_ist.age_days, 2.0, delta=0.1)
        self.assertEqual(res_utc.freshness_score, res_ist.freshness_score)
