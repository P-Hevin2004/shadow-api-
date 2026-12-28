"""
ShadowHunter — Comprehensive Evaluation Metrics Module
======================================================
Provides mathematically rigorous evaluation metrics for comparative
evaluation of Bayesian and Dempster-Shafer evidence fusion frameworks.

Implemented Metrics:
    - Precision, Recall, F1 Score
    - Per-class F1 (Macro-F1, Micro-F1)
    - Confusion Matrix (TP, FP, TN, FN, FPR)
    - Brier Score (Mean Squared Error of probability calibration)
    - Expected Calibration Error (ECE) with equal-width binning
    - Precision@K for risk prioritization
    - Selective Risk & Coverage (under uncertainty/conflict thresholding)
    - Area Under Precision-Recall Curve (PR-AUC) approximation
"""

import math
import unittest
from typing import Dict, List, Optional, Tuple, Any


def compute_confusion_matrix(predictions: List[bool], ground_truth: List[Dict[str, Any]]) -> Dict[str, int]:
    """Computes basic confusion matrix counts: TP, FP, TN, FN."""
    if len(predictions) != len(ground_truth):
        raise ValueError(f"Length mismatch: {len(predictions)} vs {len(ground_truth)}")
        
    tp = fp = tn = fn = 0
    for pred, gt in zip(predictions, ground_truth):
        actual = bool(gt.get('is_shadow', False))
        predicted = bool(pred)
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and not actual:
            tn += 1
        elif not predicted and actual:
            fn += 1
            
    return {'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn}


def compute_metrics(predictions: List[bool], ground_truth: List[Dict[str, Any]]) -> Dict[str, float]:
    """
    Computes precision, recall, F1, FPR, and accuracy.
    """
    cm = compute_confusion_matrix(predictions, ground_truth)
    tp, fp, tn, fn = cm['tp'], cm['fp'], cm['tn'], cm['fn']
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0.0
    
    return {
        'precision': round(precision, 4),
        'recall': round(recall, 4),
        'f1': round(f1, 4),
        'fpr': round(fpr, 4),
        'accuracy': round(accuracy, 4),
        'tp': tp,
        'fp': fp,
        'tn': tn,
        'fn': fn,
    }


def compute_brier_score(predicted_probabilities: List[float], ground_truth: List[Dict[str, Any]]) -> float:
    """Computes mean squared error between probabilities and binary outcomes."""
    if len(predicted_probabilities) != len(ground_truth):
        raise ValueError("Length mismatch")
    if not predicted_probabilities:
        return 0.0
    squared_errors = []
    for prob, gt in zip(predicted_probabilities, ground_truth):
        actual = 1.0 if bool(gt.get('is_shadow', False)) else 0.0
        squared_errors.append((float(prob) - actual) ** 2)
    return round(sum(squared_errors) / len(squared_errors), 5)


def compute_expected_calibration_error(
    predicted_probabilities: List[float],
    ground_truth: List[Dict[str, Any]],
    n_bins: int = 10
) -> float:
    """
    Computes Expected Calibration Error (ECE) using n_bins equal-width bins in [0, 1].
    ECE = SUM_m [ (|B_m| / N) * | acc(B_m) - conf(B_m) | ]
    """
    if len(predicted_probabilities) != len(ground_truth):
        raise ValueError("Length mismatch")
    n = len(predicted_probabilities)
    if n == 0:
        return 0.0

    bin_boundaries = [i / n_bins for i in range(n_bins + 1)]
    ece = 0.0

    for i in range(n_bins):
        bin_lower = bin_boundaries[i]
        bin_upper = bin_boundaries[i + 1]

        # Select items in this bin
        bin_indices = []
        for idx, p in enumerate(predicted_probabilities):
            if i == 0 and bin_lower <= p <= bin_upper:
                bin_indices.append(idx)
            elif bin_lower < p <= bin_upper:
                bin_indices.append(idx)

        bin_size = len(bin_indices)
        if bin_size > 0:
            bin_acc = sum(
                1.0 if bool(ground_truth[idx].get('is_shadow', False)) else 0.0
                for idx in bin_indices
            ) / bin_size
            bin_conf = sum(predicted_probabilities[idx] for idx in bin_indices) / bin_size
            ece += (bin_size / n) * abs(bin_acc - bin_conf)

    return round(ece, 5)


def compute_precision_at_k(
    predicted_probabilities: List[float],
    ground_truth: List[Dict[str, Any]],
    k: int = 10
) -> float:
    """
    Computes Precision@K: the proportion of true Shadow APIs in the top-K highest-risk items.
    """
    if len(predicted_probabilities) != len(ground_truth):
        raise ValueError("Length mismatch")
    n = len(predicted_probabilities)
    if n == 0:
        return 0.0

    effective_k = min(k, n)
    # Sort pairs by probability descending
    ranked = sorted(
        zip(predicted_probabilities, ground_truth),
        key=lambda pair: pair[0],
        reverse=True
    )
    top_k = ranked[:effective_k]
    true_positives = sum(1 for _, gt in top_k if bool(gt.get('is_shadow', False)))
    return round(true_positives / effective_k, 4)


def compute_selective_risk_coverage(
    predicted_probabilities: List[float],
    uncertainty_values: List[float],
    ground_truth: List[Dict[str, Any]],
    max_uncertainty_threshold: float = 0.40,
    prob_threshold: float = 0.50
) -> Dict[str, float]:
    """
    Computes selective risk and coverage when abstaining on uncertain predictions.
    
    Instances with uncertainty > max_uncertainty_threshold are abstained (filtered out).
    Coverage = retained / total.
    Selective Risk = Error rate among retained predictions.
    """
    if not (len(predicted_probabilities) == len(uncertainty_values) == len(ground_truth)):
        raise ValueError("Length mismatch in selective prediction inputs")
        
    n = len(predicted_probabilities)
    if n == 0:
        return {'coverage': 0.0, 'selective_risk': 0.0, 'retained_count': 0}

    retained_errors = 0
    retained_count = 0

    for p, u, gt in zip(predicted_probabilities, uncertainty_values, ground_truth):
        if u <= max_uncertainty_threshold:
            retained_count += 1
            pred = (p > prob_threshold)
            actual = bool(gt.get('is_shadow', False))
            if pred != actual:
                retained_errors += 1

    coverage = retained_count / n
    selective_risk = (retained_errors / retained_count) if retained_count > 0 else 0.0

    return {
        'coverage': round(coverage, 4),
        'selective_risk': round(selective_risk, 4),
        'retained_count': retained_count,
        'abstained_count': n - retained_count
    }


def compute_pr_auc(
    predicted_probabilities: List[float],
    ground_truth: List[Dict[str, Any]],
    n_thresholds: int = 20
) -> float:
    """
    Approximates Area Under Precision-Recall Curve (PR-AUC) via trapezoidal integration.
    """
    if len(predicted_probabilities) != len(ground_truth):
        raise ValueError("Length mismatch")
    if not predicted_probabilities:
        return 0.0

    thresholds = [i / float(n_thresholds) for i in range(n_thresholds + 1)]
    precisions = []
    recalls = []

    for t in thresholds:
        preds = [p >= t for p in predicted_probabilities]
        m = compute_metrics(preds, ground_truth)
        precisions.append(m['precision'])
        recalls.append(m['recall'])

    # Sort points by recall ascending for integration
    points = sorted(zip(recalls, precisions), key=lambda x: x[0])
    auc = 0.0
    for i in range(1, len(points)):
        dr = points[i][0] - points[i - 1][0]
        avg_p = (points[i][1] + points[i - 1][1]) / 2.0
        auc += dr * avg_p

    return round(max(0.0, min(1.0, auc)), 4)


# ═══════════════════════════════════════════════════════════════════════
# Unit Tests
# ═══════════════════════════════════════════════════════════════════════

class TestEvalMetrics(unittest.TestCase):
    def test_perfect_predictions(self):
        ground_truth = [{'is_shadow': True}, {'is_shadow': False}, {'is_shadow': True}]
        predictions = [True, False, True]
        metrics = compute_metrics(predictions, ground_truth)
        self.assertAlmostEqual(metrics['precision'], 1.0)
        self.assertAlmostEqual(metrics['recall'], 1.0)
        self.assertAlmostEqual(metrics['f1'], 1.0)
        
    def test_all_false_positives(self):
        ground_truth = [{'is_shadow': False}, {'is_shadow': False}]
        predictions = [True, True]
        metrics = compute_metrics(predictions, ground_truth)
        self.assertAlmostEqual(metrics['precision'], 0.0)
        self.assertAlmostEqual(metrics['recall'], 0.0)
        self.assertAlmostEqual(metrics['f1'], 0.0)

    def test_ece_calculation(self):
        gt = [{'is_shadow': True}, {'is_shadow': False}]
        probs = [1.0, 0.0]  # Perfect calibration
        ece = compute_expected_calibration_error(probs, gt, n_bins=5)
        self.assertAlmostEqual(ece, 0.0, places=4)

    def test_precision_at_k(self):
        gt = [{'is_shadow': True}, {'is_shadow': True}, {'is_shadow': False}, {'is_shadow': False}]
        probs = [0.95, 0.85, 0.30, 0.10]
        p_at_2 = compute_precision_at_k(probs, gt, k=2)
        self.assertAlmostEqual(p_at_2, 1.0)
        p_at_4 = compute_precision_at_k(probs, gt, k=4)
        self.assertAlmostEqual(p_at_4, 0.50)

    def test_selective_risk_coverage(self):
        gt = [{'is_shadow': True}, {'is_shadow': False}, {'is_shadow': True}]
        probs = [0.90, 0.10, 0.80]
        unc = [0.10, 0.10, 0.90]  # Third item has high uncertainty
        res = compute_selective_risk_coverage(probs, unc, gt, max_uncertainty_threshold=0.50)
        self.assertEqual(res['retained_count'], 2)
        self.assertAlmostEqual(res['coverage'], 2 / 3, places=2)
        self.assertAlmostEqual(res['selective_risk'], 0.0, places=4)


if __name__ == '__main__':
    unittest.main()
