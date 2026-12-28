"""
ShadowHunter — Dempster-Shafer Evidence Fusion (Quality-Aware & Shafer Discounting)
===================================================================================
Implements Dempster-Shafer (DS) evidence theory to fuse multi-source evidence
(OSINT, Traffic, Structural, Inventory) with explicit handling of epistemic
uncertainty, source conflict, and reliability discounting.

Mathematical Formulation:
-------------------------
1. Frame of Discernment:
   Theta = {S, N} where:
       S = Shadow API (Risky / Unsanctioned)
       N = Not Shadow (Sanctioned / Safe)
       U = Epistemic Uncertainty (Theta = {S, N})

2. Basic Belief Assignment (BBA):
   m(S) >= 0, m(N) >= 0, m(U) >= 0, with m(S) + m(N) + m(U) = 1.0.

3. Shafer's Reliability Discounting:
   For source quality/reliability q in [0.0, 1.0]:
       m_q(A) = q * m(A)              for proper subsets A in {{S}, {N}}
       m_q(Theta) = 1 - q + q * m(Theta)

   Properties:
       - q = 1.0: m_q = m (no discounting)
       - q = 0.0: m_q(S)=0, m_q(N)=0, m_q(U)=1.0 (completely vacuous BBA, neutral identity)

4. Dempster's Combination Rule:
   For two independent discounted BBAs m_1 and m_2:
       K = m_1(S)*m_2(N) + m_1(N)*m_2(S)  (Measure of Total Conflict)
       
       If K < 1.0:
           m_12(S) = (m_1(S)*m_2(S) + m_1(S)*m_2(U) + m_1(U)*m_2(S)) / (1 - K)
           m_12(N) = (m_1(N)*m_2(N) + m_1(N)*m_2(U) + m_1(U)*m_2(N)) / (1 - K)
           m_12(U) = (m_1(U)*m_2(U)) / (1 - K)

5. Pignistic Probability Transformation:
   BetP(S) = m(S) + 0.5 * m(U)
"""

import unittest
from typing import Dict, List, Optional, Tuple, Any

# Total conflict threshold
CONFLICT_EPSILON = 1e-7


def create_base_mass(p: float, u: float = 0.10) -> Dict[str, float]:
    """
    Constructs a valid BBA from probability belief p in [0.0, 1.0]
    with base sensor uncertainty u in [0.0, 1.0].
    """
    p_c = max(0.0, min(1.0, float(p)))
    u_c = max(0.0, min(1.0, float(u)))
    
    return {
        'S': (1.0 - u_c) * p_c,
        'N': (1.0 - u_c) * (1.0 - p_c),
        'U': u_c
    }


def vacuous_mass() -> Dict[str, float]:
    """Returns a completely vacuous BBA (100% epistemic uncertainty)."""
    return {'S': 0.0, 'N': 0.0, 'U': 1.0}


def discount_mass(m: Dict[str, float], q: float) -> Dict[str, float]:
    """
    Applies Shafer's Reliability Discounting:
        m_q(A) = q * m(A) for proper subsets A in {{S}, {N}}
        m_q(Theta) = 1 - q + q * m(Theta)
    """
    q_c = max(0.0, min(1.0, float(q)))
    m_S = q_c * m.get('S', 0.0)
    m_N = q_c * m.get('N', 0.0)
    m_U = 1.0 - q_c + q_c * m.get('U', 1.0)
    
    # Normalize slightly against floating point drift
    total = m_S + m_N + m_U
    if total > 0:
        return {'S': m_S / total, 'N': m_N / total, 'U': m_U / total}
    return vacuous_mass()


def combine_ds_detailed(m1: Dict[str, float], m2: Dict[str, float]) -> Tuple[Dict[str, float], float, bool]:
    """
    Combines two mass functions using Dempster's rule.
    Returns: (combined_mass, conflict_k, is_total_conflict)
    """
    m_S = m1['S'] * m2['S'] + m1['S'] * m2['U'] + m1['U'] * m2['S']
    m_N = m1['N'] * m2['N'] + m1['N'] * m2['U'] + m1['U'] * m2['N']
    m_U = m1['U'] * m2['U']
    
    K = m1['S'] * m2['N'] + m1['N'] * m2['S']
    
    if K >= 1.0 - CONFLICT_EPSILON:
        # Near-total or total conflict: safely return unnormalized vacuous mass
        return {'S': 0.0, 'N': 0.0, 'U': 1.0}, round(float(K), 6), True
        
    denom = 1.0 - K
    return {
        'S': m_S / denom,
        'N': m_N / denom,
        'U': m_U / denom
    }, round(float(K), 6), False


def combine_ds(m1: Dict[str, float], m2: Dict[str, float]) -> Dict[str, float]:
    """
    Backward-compatible binary Dempster combination.
    """
    res, _, _ = combine_ds_detailed(m1, m2)
    return res


def pignistic_transform(m: Dict[str, float]) -> float:
    """Transforms DS mass function into Pignistic Probability BetP(S)."""
    return m.get('S', 0.0) + 0.5 * m.get('U', 0.0)


def fuse_ds_detailed(
    evidence_items: List[Dict[str, Any]],
    *,
    base_uncertainty: float = 0.10
) -> Dict[str, Any]:
    """
    Multi-source Dempster-Shafer fusion with Shafer reliability discounting.
    
    Args:
        evidence_items: List of dicts, each with:
            - 'prob': float [0.0 - 1.0]
            - 'quality': float [0.0 - 1.0] (Shafer reliability discount)
            - 'observed': bool
            - 'source_type': str
            - 'uncertainty': float (optional override for base uncertainty)
            
    Returns:
        Dict with keys:
            - 'pignistic_probability': float [0.0 - 1.0]
            - 'final_masses': dict {'S', 'N', 'U'}
            - 'max_conflict_k': float [0.0 - 1.0]
            - 'discounted_masses': list
            - 'is_total_conflict': bool
    """
    discounted_masses = []
    
    for item in evidence_items:
        obs = item.get('observed', True)
        if not obs:
            # Unavailable source -> Vacuous mass (neutral)
            m_disc = vacuous_mass()
        else:
            p = item.get('prob', 0.5)
            u = item.get('uncertainty', base_uncertainty)
            m_raw = create_base_mass(p, u)
            q = item.get('quality', 1.0)
            m_disc = discount_mass(m_raw, q)
            
        discounted_masses.append({
            'source_type': item.get('source_type', 'unknown'),
            'mass': m_disc,
            'observed': obs
        })
        
    if not discounted_masses:
        return {
            'pignistic_probability': 0.50,
            'final_masses': vacuous_mass(),
            'max_conflict_k': 0.0,
            'discounted_masses': [],
            'is_total_conflict': False
        }
        
    current_mass = discounted_masses[0]['mass']
    max_k = 0.0
    any_total_conflict = False
    
    for entry in discounted_masses[1:]:
        next_mass = entry['mass']
        current_mass, step_k, is_tot = combine_ds_detailed(current_mass, next_mass)
        if step_k > max_k:
            max_k = step_k
        if is_tot:
            any_total_conflict = True
            
    pignistic_S = pignistic_transform(current_mass)
    
    return {
        'pignistic_probability': round(pignistic_S, 6),
        'final_masses': {k: round(v, 6) for k, v in current_mass.items()},
        'max_conflict_k': round(max_k, 6),
        'discounted_masses': discounted_masses,
        'is_total_conflict': any_total_conflict
    }


def fuse_evidence_ds_quality(
    p_osint: float,
    p_traffic: float,
    p_structural: float,
    *,
    q_osint: float = 1.0,
    q_traffic: float = 1.0,
    q_structural: float = 1.0,
    osint_observed: bool = True,
    traffic_observed: bool = True,
    structural_observed: bool = True,
    base_uncertainty: float = 0.10
) -> float:
    """
    Quality-aware 3-source Dempster-Shafer fusion returning pignistic probability.
    """
    items = [
        {'source_type': 'osint', 'prob': p_osint, 'quality': q_osint, 'observed': osint_observed},
        {'source_type': 'traffic', 'prob': p_traffic, 'quality': q_traffic, 'observed': traffic_observed},
        {'source_type': 'structural', 'prob': p_structural, 'quality': q_structural, 'observed': structural_observed},
    ]
    res = fuse_ds_detailed(items, base_uncertainty=base_uncertainty)
    return res['pignistic_probability']


def fuse_evidence(
    p_osint: float,
    p_traffic: float,
    p_structural: float,
    *,
    osint_observed: bool = True,
    traffic_observed: bool = True,
    structural_observed: bool = True,
    q_osint: Optional[float] = None,
    q_traffic: Optional[float] = None,
    q_structural: Optional[float] = None,
    use_quality: bool = False
) -> float:
    """
    Standard entry point for DS evidence fusion.
    Maintains exact numerical compatibility with the benchmark contract
    when quality weights are omitted.
    """
    if use_quality or (q_osint is not None or q_traffic is not None or q_structural is not None):
        return fuse_evidence_ds_quality(
            p_osint, p_traffic, p_structural,
            q_osint=q_osint if q_osint is not None else 1.0,
            q_traffic=q_traffic if q_traffic is not None else 1.0,
            q_structural=q_structural if q_structural is not None else 1.0,
            osint_observed=osint_observed,
            traffic_observed=traffic_observed,
            structural_observed=structural_observed
        )

    # Standard DS combination with fixed 10% uncertainty
    m1 = create_base_mass(p_osint, 0.10) if osint_observed else vacuous_mass()
    m2 = create_base_mass(p_traffic, 0.10) if traffic_observed else vacuous_mass()
    m3 = create_base_mass(p_structural, 0.10) if structural_observed else vacuous_mass()
    
    m12 = combine_ds(m1, m2)
    m123 = combine_ds(m12, m3)
    
    return pignistic_transform(m123)


# ═══════════════════════════════════════════════════════════════════════
# Unit Tests
# ═══════════════════════════════════════════════════════════════════════

class TestDSFusion(unittest.TestCase):
    def test_all_agree_shadow(self):
        result = fuse_evidence(0.95, 0.9, 0.9)
        self.assertGreater(result, 0.9)
        
    def test_all_agree_safe(self):
        result = fuse_evidence(0.0, 0.2, 0.1)
        self.assertLess(result, 0.2)
        
    def test_disagreement_case_1(self):
        result = fuse_evidence(0.95, 0.3, 0.9)
        self.assertGreater(result, 0.75)
        
    def test_disagreement_case_2(self):
        result = fuse_evidence(0.0, 0.9, 0.1)
        self.assertLess(result, 0.3)
        
    def test_neutral_case(self):
        result = fuse_evidence(0.5, 0.5, 0.5)
        self.assertAlmostEqual(result, 0.5)

    def test_missing_traffic_evidence(self):
        result_unobserved = fuse_evidence(0.9, 0.0, 0.9, traffic_observed=False)
        result_observed = fuse_evidence(0.9, 0.0, 0.9, traffic_observed=True)
        self.assertGreater(result_unobserved, result_observed)
        self.assertGreater(result_unobserved, 0.8)
        
    def test_missing_osint_evidence(self):
        result_unobserved = fuse_evidence(0.0, 0.9, 0.9, osint_observed=False)
        result_observed = fuse_evidence(0.0, 0.9, 0.9, osint_observed=True)
        self.assertGreater(result_unobserved, result_observed)
        self.assertGreater(result_unobserved, 0.8)

    # --- Quality Discounting & Conflict Tests ---
    def test_shafer_discounting_equation(self):
        m = {'S': 0.80, 'N': 0.10, 'U': 0.10}
        q = 0.50
        m_q = discount_mass(m, q)
        # m_q(S) = 0.5 * 0.8 = 0.4
        # m_q(N) = 0.5 * 0.1 = 0.05
        # m_q(U) = 1 - 0.5 + 0.5 * 0.1 = 0.55
        self.assertAlmostEqual(m_q['S'], 0.40, places=4)
        self.assertAlmostEqual(m_q['N'], 0.05, places=4)
        self.assertAlmostEqual(m_q['U'], 0.55, places=4)
        self.assertAlmostEqual(m_q['S'] + m_q['N'] + m_q['U'], 1.0, places=4)

    def test_zero_reliability_becomes_vacuous(self):
        m = {'S': 0.90, 'N': 0.05, 'U': 0.05}
        m_0 = discount_mass(m, q=0.0)
        self.assertEqual(m_0['S'], 0.0)
        self.assertEqual(m_0['N'], 0.0)
        self.assertEqual(m_0['U'], 1.0)

    def test_conflict_k_measurement(self):
        # m1 says 100% Shadow, m2 says 100% Safe (u=0)
        m1 = {'S': 0.95, 'N': 0.0, 'U': 0.05}
        m2 = {'S': 0.0, 'N': 0.95, 'U': 0.05}
        _, k, _ = combine_ds_detailed(m1, m2)
        # K = 0.95 * 0.95 = 0.9025
        self.assertAlmostEqual(k, 0.9025, places=4)

    def test_near_total_conflict_safety(self):
        m1 = {'S': 1.0, 'N': 0.0, 'U': 0.0}
        m2 = {'S': 0.0, 'N': 1.0, 'U': 0.0}
        combined, k, is_tot = combine_ds_detailed(m1, m2)
        self.assertTrue(is_tot)
        self.assertAlmostEqual(k, 1.0, places=4)
        self.assertEqual(combined['U'], 1.0)


if __name__ == '__main__':
    unittest.main()
