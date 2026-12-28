import unittest
from scanner.modules.evidence_fusion import fuse_evidence as fuse_bayesian
from scanner.modules.evidence_fusion_ds import fuse_evidence as fuse_ds


class TestFusionMath(unittest.TestCase):
    def test_bayesian_fusion(self):
        # Data for VAmPI POST /users/v1/register
        p_osint = 0.500
        p_traffic = 0.400
        p_structural = 0.585

        res_unobserved = fuse_bayesian(p_osint, p_traffic, p_structural, osint_observed=False)
        res_observed_05 = fuse_bayesian(p_osint, p_traffic, p_structural, osint_observed=True)

        self.assertAlmostEqual(res_observed_05, 0.4845, places=4)
        self.assertAlmostEqual(res_unobserved, 0.4845, places=4)

        # Manual calculation of (b)
        prior = 0.5
        p_shadow = prior * p_traffic * p_structural
        p_safe = (1 - prior) * (1 - p_traffic) * (1 - p_structural)
        manual_b = p_shadow / (p_shadow + p_safe)
        self.assertAlmostEqual(manual_b, 0.4845, places=4)

    def test_ds_fusion(self):
        p_osint = 0.500
        p_traffic = 0.400
        p_structural = 0.585

        res_ds_unobs = fuse_ds(p_osint, p_traffic, p_structural, osint_observed=False)
        self.assertAlmostEqual(res_ds_unobs, 0.4872, places=4)


if __name__ == '__main__':
    unittest.main()
