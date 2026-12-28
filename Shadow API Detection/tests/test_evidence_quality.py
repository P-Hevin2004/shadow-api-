import unittest
from datetime import datetime, timedelta, timezone as dt_timezone
from scanner.modules.evidence_quality import (
    evaluate_evidence_quality,
    calculate_freshness,
    calculate_reliability,
    calculate_provenance,
    calculate_verification_quality,
    compute_corroboration,
    QUALITY_MODEL_VERSION
)


class TestEvidenceQuality(unittest.TestCase):
    def test_high_quality_evidence(self):
        now = datetime.now(dt_timezone.utc)
        res = evaluate_evidence_quality({
            'source_type': 'server_log',
            'observed_at': now,
            'query_status': 'SUCCESS_WITH_RESULTS',
            'source_url': '/api/v1/users',
            'source_record_id': 'log_stream_prod_1',
            'raw_metadata': {'status': 200, 'client': 'internal'},
            'fingerprint': 'a' * 64,
            'verification_status': 'ACTIVE_2XX',
            'response_code': 200
        })
        self.assertGreater(res['overall_quality'], 0.85)
        self.assertEqual(res['version'], QUALITY_MODEL_VERSION)
        self.assertEqual(len(res['missing_metadata_flags']), 0)

    def test_low_quality_unverified_stale_evidence(self):
        old_time = datetime.now(dt_timezone.utc) - timedelta(days=500)
        res = evaluate_evidence_quality({
            'source_type': 'wayback',
            'observed_at': old_time,
            'query_status': 'SUCCESS_WITH_RESULTS',
            'source_url': '',
            'source_record_id': '',
            'raw_metadata': {},
            'fingerprint': '',
            'verification_status': 'UNCHECKED'
        })
        self.assertLess(res['overall_quality'], 0.55)
        self.assertIn('missing_source_url', res['missing_metadata_flags'])
        self.assertIn('unverified_endpoint', res['missing_metadata_flags'])

    def test_failed_query_collapses_to_zero(self):
        now = datetime.now(dt_timezone.utc)
        res = evaluate_evidence_quality({
            'source_type': 'wayback',
            'observed_at': now,
            'query_status': 'FAILED',
            'error_message': 'Connection timed out',
            'verification_status': 'ACTIVE_2XX'
        })
        self.assertEqual(res['overall_quality'], 0.0)
        self.assertEqual(res['components']['reliability'], 0.0)

    def test_zombie_claim_preserves_archival_floor(self):
        old_time = datetime.now(dt_timezone.utc) - timedelta(days=1000)
        q_shadow, _, _ = calculate_freshness(old_time, 'wayback', assessment_target='active_shadow')
        q_zombie, _, _ = calculate_freshness(old_time, 'wayback', assessment_target='zombie_api')
        self.assertGreater(q_zombie, q_shadow)
        self.assertGreaterEqual(q_zombie, 0.60)

    def test_independent_corroboration_taxonomy(self):
        ev_correlated = [
            {'source_type': 'wayback', 'quality_scores': {'overall_quality': 0.70}},
            {'source_type': 'wayback', 'quality_scores': {'overall_quality': 0.75}},
        ]
        res_corr = compute_corroboration(ev_correlated)
        self.assertEqual(res_corr['distinct_class_count'], 1)

        ev_independent = [
            {'source_type': 'server_log', 'quality_scores': {'overall_quality': 0.85}},
            {'source_type': 'wayback', 'quality_scores': {'overall_quality': 0.75}},
            {'source_type': 'javascript', 'quality_scores': {'overall_quality': 0.70}},
        ]
        res_indep = compute_corroboration(ev_independent)
        self.assertEqual(res_indep['distinct_class_count'], 3)
        self.assertGreater(res_indep['corroboration_score'], res_corr['corroboration_score'])


if __name__ == '__main__':
    unittest.main()

