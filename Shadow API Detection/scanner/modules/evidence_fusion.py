"""
ShadowHunter — Bayesian Evidence Pooling (Likelihood-Ratio & Quality Discounting)
=================================================================================
This module implements the primary Bayesian evidence fusion framework for
Shadow API risk scoring.

Theoretical Formulations:
-------------------------
1. Mathematical Justification:
   Let H_1 = Target is a Shadow API (S), H_0 = Target is Not a Shadow API (~S).
   Prior odds:
       O(S) = P(S) / (1 - P(S))
       ln O(S) = ln( P(S) / (1 - P(S)) )

   For each independent source s with evidence e_s:
       Likelihood Ratio LR_s = P(e_s | S) / P(e_s | ~S)

   Under calibrated source posterior probabilities p_s = P(S | e_s) with source
   reference prior pi_s:
       LR_s = (p_s / (1 - p_s)) * ((1 - pi_s) / pi_s)
       For neutral reference prior pi_s = 0.5:
       LR_s = p_s / (1 - p_s)

2. Evidence Quality Discounting:
   Following power-discounting (Genest & Zidek; Shafer 1976), unreliable evidence
   is tempered by quality weight q_s in [0.0, 1.0]:
       ln O(S | E) = ln O(S) + SUM_s [ q_s * ln(LR_s) ]

   Properties:
       - q_s = 1.0: Full likelihood ratio contributes.
       - q_s = 0.0: Source contributes 0 to log-odds (neutral, non-informative).
       - Total absence of evidence: Posterior equals the Prior.
       - Conflicting evidence: Evidence in favor and against cancel symmetrically.

3. Smoothing:
   Probabilities are clamped to [epsilon, 1 - epsilon] where epsilon = 1e-4,
   preventing infinite log-odds and arithmetic overflow.

4. Legacy Preservation:
   The legacy uncalibrated product-of-beliefs function is preserved under
   `fuse_evidence_legacy` and default `fuse_evidence` for reproducibility of
   earlier experimental artifacts.
"""

import math
from typing import Dict, List, Optional, Tuple, Any

EPSILON = 1e-4


def clip_prob(p: float, eps: float = EPSILON) -> float:
    """Clips probability to [eps, 1 - eps] to guarantee arithmetic stability."""
    return max(eps, min(1.0 - eps, float(p)))


def posterior_from_log_odds(log_odds: float) -> float:
    """Converts log-odds to posterior probability: p = 1 / (1 + exp(-log_odds))."""
    if log_odds > 35.0:
        return 1.0 - EPSILON
    if log_odds < -35.0:
        return EPSILON
    return 1.0 / (1.0 + math.exp(-log_odds))


def log_odds_from_prob(p: float) -> float:
    """Converts probability to log-odds: ln(p / (1 - p))."""
    p_c = clip_prob(p)
    return math.log(p_c / (1.0 - p_c))


def prob_to_likelihood_ratio(p_calibrated: float, source_prior: float = 0.5) -> float:
    """
    Converts a calibrated posterior belief p = P(S | e) into a Likelihood Ratio:
        LR = P(e | S) / P(e | ~S) = (p / (1 - p)) * ((1 - pi) / pi)
    """
    p_c = clip_prob(p_calibrated)
    pi_c = clip_prob(source_prior)
    return (p_c / (1.0 - p_c)) * ((1.0 - pi_c) / pi_c)


def fuse_bayesian_log_odds(
    evidence_items: List[Dict[str, Any]],
    *,
    prior: float = 0.5,
    independence_grouping: bool = True
) -> Dict[str, Any]:
    """
    Principled Bayesian Evidence Pooling using Quality-Discounted Likelihood Ratios.
    
    Formula:
        ln O(S | E) = ln O(S) + SUM_s [ q_s * ln(LR_s) ]
        
    Args:
        evidence_items: List of dicts, each containing:
            - 'prob' or 'p': float [0.0 - 1.0] (calibrated probability or belief)
            - 'lr': float (optional direct likelihood ratio; overrides 'prob' if given)
            - 'quality' or 'q_s': float [0.0 - 1.0] (evidence quality discount)
            - 'observed': bool (whether this source was actively observed)
            - 'independence_class': str (grouping to avoid double-counting correlated sensors)
            - 'source_type': str
            - 'source_prior': float (default 0.5)
        prior: Base rate prior P(S) [default 0.5]
        independence_grouping: If True, clusters observations by independence_class
                              to prevent correlated multi-counting.
                              
    Returns:
        Dict with keys:
            - 'posterior': float [0.0 - 1.0]
            - 'prior': float
            - 'prior_log_odds': float
            - 'posterior_log_odds': float
            - 'contributions': list of per-source contributions
            - 'effective_evidence_count': int
    """
    prior_c = clip_prob(prior)
    prior_log_odds = math.log(prior_c / (1.0 - prior_c))
    current_log_odds = prior_log_odds
    
    contributions = []
    
    if independence_grouping:
        # Group items by independence class
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for item in evidence_items:
            cls = item.get('independence_class') or item.get('source_type') or 'default'
            if cls not in groups:
                groups[cls] = []
            groups[cls].append(item)
            
        processed_items = []
        for cls, items in groups.items():
            if len(items) == 1:
                processed_items.append(items[0])
            else:
                # Correlated group: aggregate to avoid double counting
                # Effective LR is geometric mean, quality is max quality in class
                observed_items = [it for it in items if it.get('observed', True)]
                if not observed_items:
                    continue
                max_q = max(it.get('quality', it.get('q_s', 1.0)) for it in observed_items)
                lrs = []
                for it in observed_items:
                    if 'lr' in it:
                        lrs.append(it['lr'])
                    else:
                        p = it.get('prob', it.get('p', 0.5))
                        sp = it.get('source_prior', 0.5)
                        lrs.append(prob_to_likelihood_ratio(p, sp))
                # Geometric mean of LRs
                log_lrs = [math.log(max(1e-6, lr)) for lr in lrs]
                mean_log_lr = sum(log_lrs) / len(log_lrs)
                agg_lr = math.exp(mean_log_lr)
                processed_items.append({
                    'source_type': f"aggregated_{cls}",
                    'lr': agg_lr,
                    'quality': max_q,
                    'observed': True,
                    'correlated_count': len(items)
                })
    else:
        processed_items = evidence_items

    for item in processed_items:
        if not item.get('observed', True):
            continue
            
        q_s = max(0.0, min(1.0, float(item.get('quality', item.get('q_s', 1.0)))))
        if q_s == 0.0:
            contributions.append({
                'source': item.get('source_type', 'unknown'),
                'lr': 1.0,
                'quality': 0.0,
                'log_lr': 0.0,
                'delta_log_odds': 0.0,
                'reason': 'Unreliable or unobserved source (discounted to zero)'
            })
            continue
            
        if 'lr' in item:
            lr = max(1e-6, float(item['lr']))
        else:
            p = item.get('prob', item.get('p', 0.5))
            sp = item.get('source_prior', 0.5)
            lr = max(1e-6, prob_to_likelihood_ratio(p, sp))
            
        log_lr = math.log(lr)
        delta = q_s * log_lr
        current_log_odds += delta
        
        contributions.append({
            'source': item.get('source_type', 'unknown'),
            'lr': round(lr, 4),
            'quality': round(q_s, 4),
            'log_lr': round(log_lr, 4),
            'delta_log_odds': round(delta, 4)
        })
        
    raw_posterior = posterior_from_log_odds(current_log_odds)
    posterior = max(EPSILON, min(1.0 - EPSILON, raw_posterior))
    
    return {
        'posterior': posterior,
        'prior': prior_c,
        'prior_log_odds': round(prior_log_odds, 4),
        'posterior_log_odds': round(current_log_odds, 4),
        'contributions': contributions,
        'effective_evidence_count': len(contributions)
    }


def fuse_bayesian_quality(
    p_osint: float,
    p_traffic: float,
    p_structural: float,
    *,
    q_osint: float = 1.0,
    q_traffic: float = 1.0,
    q_structural: float = 1.0,
    prior: float = 0.5,
    osint_observed: bool = True,
    traffic_observed: bool = True,
    structural_observed: bool = True
) -> float:
    """
    Convenience interface for 3-sensor evidence fusion with explicit quality discounting.
    """
    items = [
        {
            'source_type': 'osint',
            'prob': p_osint,
            'quality': q_osint,
            'observed': osint_observed,
            'independence_class': 'osint'
        },
        {
            'source_type': 'traffic',
            'prob': p_traffic,
            'quality': q_traffic,
            'observed': traffic_observed,
            'independence_class': 'traffic'
        },
        {
            'source_type': 'structural',
            'prob': p_structural,
            'quality': q_structural,
            'observed': structural_observed,
            'independence_class': 'structural'
        },
    ]
    res = fuse_bayesian_log_odds(items, prior=prior, independence_grouping=False)
    return res['posterior']


# ═══════════════════════════════════════════════════════════════════════
# Backward Compatibility & Legacy Reproduction
# ═══════════════════════════════════════════════════════════════════════

def fuse_evidence_legacy(
    p_osint: float,
    p_traffic: float,
    p_structural: float,
    *,
    prior: float = 0.5,
    osint_observed: bool = True,
    traffic_observed: bool = True,
    structural_observed: bool = True
) -> float:
    """
    Legacy uncalibrated product-of-beliefs implementation.
    Retained explicitly for backward compatibility and academic reproduction.
    """
    def clip(val):
        return max(0.01, min(0.99, float(val)))
        
    p_shadow = clip(prior)
    p_safe = 1.0 - clip(prior)
    
    if osint_observed:
        p1 = clip(p_osint)
        p_shadow *= p1
        p_safe *= (1.0 - p1)
        
    if traffic_observed:
        p2 = clip(p_traffic)
        p_shadow *= p2
        p_safe *= (1.0 - p2)
        
    if structural_observed:
        p3 = clip(p_structural)
        p_shadow *= p3
        p_safe *= (1.0 - p3)
    
    posterior = p_shadow / (p_shadow + p_safe)
    return posterior


def fuse_evidence(
    p_osint: float,
    p_traffic: float,
    p_structural: float,
    *,
    prior: float = 0.5,
    osint_observed: bool = True,
    traffic_observed: bool = True,
    structural_observed: bool = True,
    q_osint: Optional[float] = None,
    q_traffic: Optional[float] = None,
    q_structural: Optional[float] = None,
    use_quality: bool = False
) -> float:
    """
    Default entry point for Bayesian evidence fusion.
    
    If use_quality is True (or quality weights are passed), executes the
    mathematically sound likelihood-ratio quality-discounted model.
    Otherwise, maintains exact numerical agreement with the legacy contract
    to ensure full regression compatibility with existing benchmarks.
    """
    if use_quality or (q_osint is not None or q_traffic is not None or q_structural is not None):
        return fuse_bayesian_quality(
            p_osint, p_traffic, p_structural,
            q_osint=q_osint if q_osint is not None else 1.0,
            q_traffic=q_traffic if q_traffic is not None else 1.0,
            q_structural=q_structural if q_structural is not None else 1.0,
            prior=prior,
            osint_observed=osint_observed,
            traffic_observed=traffic_observed,
            structural_observed=structural_observed
        )
    return fuse_evidence_legacy(
        p_osint, p_traffic, p_structural,
        prior=prior,
        osint_observed=osint_observed,
        traffic_observed=traffic_observed,
        structural_observed=structural_observed
    )


# ═══════════════════════════════════════════════════════════════════════
# Unit Tests
# ═══════════════════════════════════════════════════════════════════════

import unittest


class TestEvidenceFusion(unittest.TestCase):
    # --- Legacy Compatibility Tests ---
    def test_all_agree_shadow(self):
        result = fuse_evidence(0.95, 0.9, 0.9)
        self.assertGreater(result, 0.95)

    def test_all_agree_safe(self):
        result = fuse_evidence(0.0, 0.3, 0.1)
        self.assertLess(result, 0.1)

    def test_disagreement_case_1(self):
        result = fuse_evidence(0.95, 0.3, 0.9)
        self.assertGreater(result, 0.8)

    def test_disagreement_case_2(self):
        result = fuse_evidence(0.0, 0.9, 0.1)
        self.assertLess(result, 0.2)

    def test_neutral_case(self):
        result = fuse_evidence(0.5, 0.5, 0.5)
        self.assertAlmostEqual(result, 0.5)

    def test_prior_shift(self):
        p_osint, p_traffic, p_struct = 0.6, 0.6, 0.6
        result_low_prior = fuse_evidence(p_osint, p_traffic, p_struct, prior=0.3)
        result_high_prior = fuse_evidence(p_osint, p_traffic, p_struct, prior=0.7)
        self.assertGreater(result_high_prior, result_low_prior)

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

    # --- Upgraded Bayesian Likelihood-Ratio & Quality Tests ---
    def test_quality_discount_neutrality(self):
        # When quality is 0.0, likelihood ratio contribution is 0 (neutral)
        res_full = fuse_bayesian_quality(0.90, 0.90, 0.90, q_osint=1.0, q_traffic=1.0, q_structural=1.0)
        res_discounted = fuse_bayesian_quality(0.90, 0.90, 0.90, q_osint=0.0, q_traffic=0.0, q_structural=0.0)
        self.assertGreater(res_full, 0.95)
        self.assertAlmostEqual(res_discounted, 0.50, places=3)

    def test_total_absence_of_evidence(self):
        # All sensors unobserved -> posterior equals prior
        res = fuse_bayesian_quality(
            0.99, 0.99, 0.99,
            prior=0.30,
            osint_observed=False,
            traffic_observed=False,
            structural_observed=False
        )
        self.assertAlmostEqual(res, 0.30, places=3)

    def test_evidence_disagreement_cancellation(self):
        # Equal and opposite strong evidence with equal quality
        # Source 1: p=0.80 (LR = 4.0), Source 2: p=0.20 (LR = 0.25)
        # 4.0 * 0.25 = 1.0 (neutral log-odds update)
        items = [
            {'source_type': 's1', 'prob': 0.80, 'quality': 1.0, 'observed': True},
            {'source_type': 's2', 'prob': 0.20, 'quality': 1.0, 'observed': True},
        ]
        res = fuse_bayesian_log_odds(items, prior=0.50, independence_grouping=False)
        self.assertAlmostEqual(res['posterior'], 0.50, places=3)

    def test_probability_boundaries_stability(self):
        # 0.0 and 1.0 probabilities should not cause ZeroDivisionError
        res_zero = fuse_bayesian_quality(0.0, 0.0, 0.0)
        res_one = fuse_bayesian_quality(1.0, 1.0, 1.0)
        self.assertGreater(res_zero, 0.0)
        self.assertLess(res_one, 1.0)
        self.assertLess(res_zero, 0.01)
        self.assertGreater(res_one, 0.99)

