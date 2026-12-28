"""
ShadowHunter — API Lifecycle Reconciliation Package (Phase 2.3-B)
=================================================================
Public API for evidence-based lifecycle reconciliation, activity determination,
and reason-code grounded classification.
"""

from .types import (
    LifecycleCategory,
    ReasonCode,
    ActivityDetermination,
    ReconciledLifecycleResult,
    ReconciliationSummary,
)
from .activity_evaluator import ActivityEvaluator, DEFAULT_ACTIVITY_WINDOW_DAYS
from .engine import LifecycleReconciliationEngine

__all__ = [
    "LifecycleCategory",
    "ReasonCode",
    "ActivityDetermination",
    "ReconciledLifecycleResult",
    "ReconciliationSummary",
    "ActivityEvaluator",
    "DEFAULT_ACTIVITY_WINDOW_DAYS",
    "LifecycleReconciliationEngine",
]
