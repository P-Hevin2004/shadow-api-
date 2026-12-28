import unittest
from scanner.modules.risk_scorer import (
    ALPHA, BETA, GAMMA, DELTA, EPSILON,
    RISK_THRESHOLDS, SENSITIVE_KEYWORDS,
    calculate_access_weakness
)


class DummyEndpoint:
    def __init__(self, path='/api/v1/user', http_method='GET', response_code=200, is_active=True, source='wayback'):
        self.id = 1
        self.path = path
        self.http_method = http_method
        self.response_code = response_code
        self.is_active = is_active
        self.source = source


class TestRiskScorer(unittest.TestCase):
    def test_weights_sum_to_one(self):
        total_weight = ALPHA + BETA + GAMMA + DELTA + EPSILON
        self.assertAlmostEqual(total_weight, 1.0)

    def test_risk_threshold_bounds(self):
        self.assertEqual(RISK_THRESHOLDS['CRITICAL'], 76)
        self.assertEqual(RISK_THRESHOLDS['HIGH'], 51)
        self.assertEqual(RISK_THRESHOLDS['MEDIUM'], 26)
        self.assertEqual(RISK_THRESHOLDS['LOW'], 0)

    def test_sensitive_keywords_categories(self):
        self.assertIn('critical', SENSITIVE_KEYWORDS)
        self.assertIn('high', SENSITIVE_KEYWORDS)
        self.assertIn('medium', SENSITIVE_KEYWORDS)
        self.assertIn('low', SENSITIVE_KEYWORDS)
        self.assertIn('admin', SENSITIVE_KEYWORDS['critical'])

    def test_access_weakness_200_post(self):
        ep = DummyEndpoint(path='/api/v1/update', http_method='POST', response_code=200)
        score = calculate_access_weakness(ep)
        self.assertTrue(0 <= score <= 100)
        # 200 code (+50) + POST (+35) = 85
        self.assertEqual(score, 85)

    def test_access_weakness_404_get(self):
        ep = DummyEndpoint(path='/notfound', http_method='GET', response_code=404)
        score = calculate_access_weakness(ep)
        self.assertTrue(0 <= score <= 100)
        # 404 code (+5) + GET (+15) = 20
        self.assertEqual(score, 20)

    def test_access_weakness_auth_required(self):
        ep = DummyEndpoint(path='/secret', http_method='GET', response_code=401)
        score = calculate_access_weakness(ep)
        self.assertTrue(0 <= score <= 100)
        # 401 code (+15) + GET (+15) = 30
        self.assertEqual(score, 30)


if __name__ == '__main__':
    unittest.main()
