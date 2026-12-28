"""
ShadowHunter — Evidence Quality Assessment Engine
=================================================
Independent module for calculating multi-dimensional evidence quality
from source and observation metadata.

Quality dimensions:
    1. Freshness / Temporal Relevance (Q_freshness)
    2. Source Reliability & Query Integrity (Q_reliability)
    3. Provenance Completeness & Traceability (Q_provenance)
    4. Verification Quality (Q_verification)
    5. Independent Corroboration (Q_corroboration)

Methodological Principles:
    - Bounded quality scores in [0.0, 1.0].
    - Calculated exclusively from metadata, never from ground-truth labels.
    - Historical evidence is not automatically zeroed: historical observations
      retain high diagnostic value for Zombie API detection.
    - Corroboration accounts for source independence; observations sharing
      a common collection class are not double-counted.
"""

import math
from datetime import datetime, timezone as dt_timezone
from typing import Dict, Any, List, Optional, Tuple


QUALITY_MODEL_VERSION = "1.0.0"

# Default configuration weights for overall quality synthesis (sum = 1.0)
DEFAULT_WEIGHTS = {
    'freshness': 0.25,
    'reliability': 0.35,
    'provenance': 0.15,
    'verification': 0.25,
}

# Baseline sensor reliability priors by source type
SOURCE_BASE_RELIABILITY = {
    'server_log': 0.90,       # First-party authoritative production traffic
    'api_inventory': 0.95,    # Formal machine-readable contract / inventory
    'javascript': 0.75,       # Client-side static regex extraction (some false positive rate)
    'wayback': 0.70,          # Third-party historical web archive snapshot
    'ct_logs': 0.65,          # Public certificate logs (subdomain/infrastructure only)
}

# Source independence taxonomy to prevent double-counting correlated sensors
INDEPENDENCE_CLASSES = {
    'server_log': 'traffic_telemetry',
    'api_inventory': 'formal_specification',
    'javascript': 'source_code_analysis',
    'wayback': 'external_historical_osint',
    'ct_logs': 'external_infrastructure_osint',
}

# Decay parameters (lambda per day) and minimum relevance floors by claim
FRESHNESS_CONFIG = {
    'active_shadow': {
        'server_log': {'decay_rate': 0.05, 'floor': 0.10},       # Half-life ~14 days
        'javascript': {'decay_rate': 0.02, 'floor': 0.20},       # Half-life ~35 days
        'wayback': {'decay_rate': 0.005, 'floor': 0.20},         # Half-life ~140 days
        'ct_logs': {'decay_rate': 0.01, 'floor': 0.15},
        'api_inventory': {'decay_rate': 0.001, 'floor': 0.50},
    },
    'zombie_api': {
        # Historical persistence is high-value evidence of a zombie/deprecated route
        'server_log': {'decay_rate': 0.02, 'floor': 0.20},
        'javascript': {'decay_rate': 0.01, 'floor': 0.30},
        'wayback': {'decay_rate': 0.0005, 'floor': 0.60},        # Archival history is vital!
        'ct_logs': {'decay_rate': 0.005, 'floor': 0.40},
        'api_inventory': {'decay_rate': 0.0005, 'floor': 0.70},
    }
}


def calculate_freshness(
    observed_at: Optional[datetime],
    source_type: str,
    *,
    assessment_target: str = 'active_shadow',
    reference_time: Optional[datetime] = None
) -> Tuple[float, List[str], str]:
    """
    Computes bounded freshness score in [0.0, 1.0].
    
    Args:
        observed_at: Datetime when evidence was captured by source.
        source_type: One of ('server_log', 'api_inventory', 'javascript', 'wayback', 'ct_logs').
        assessment_target: 'active_shadow' or 'zombie_api'.
        reference_time: Reference point for elapsed time (defaults to utcnow).
        
    Returns:
        (score, missing_flags, explanation)
    """
    flags = []
    if observed_at is None:
        flags.append('missing_observed_at')
        # Neutral penalty for unrecorded timestamp
        return 0.50, flags, "Observation timestamp missing; defaulted to neutral freshness 0.50."

    now = reference_time or datetime.now(dt_timezone.utc)
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=dt_timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt_timezone.utc)

    delta = (now - observed_at).total_seconds() / 86400.0  # Days
    if delta < 0:
        delta = 0.0

    target_cfg = FRESHNESS_CONFIG.get(assessment_target, FRESHNESS_CONFIG['active_shadow'])
    src_cfg = target_cfg.get(source_type, {'decay_rate': 0.01, 'floor': 0.20})
    
    decay_rate = src_cfg['decay_rate']
    floor = src_cfg['floor']
    
    raw_freshness = math.exp(-decay_rate * delta)
    freshness = max(floor, min(1.0, raw_freshness))
    
    explanation = (
        f"Age: {delta:.1f} days, decay_rate={decay_rate}, floor={floor} -> freshness={freshness:.3f} "
        f"for {source_type} ({assessment_target})."
    )
    return round(freshness, 4), flags, explanation


def calculate_reliability(
    source_type: str,
    query_status: str,
    *,
    error_message: str = ''
) -> Tuple[float, List[str], str]:
    """
    Computes source reliability score in [0.0, 1.0].
    
    Distinguishes:
        - SUCCESS_WITH_RESULTS: full base reliability
        - SUCCESS_NO_RESULTS: clean successful query; sensor proved absence -> high query reliability
        - FAILED: sensor error or connection failure -> 0.0
        - SKIPPED: explicitly bypassed (e.g. local target for public OSINT) -> 0.0
        - NOT_APPLICABLE: out of scope -> 0.0
    """
    flags = []
    base = SOURCE_BASE_RELIABILITY.get(source_type, 0.50)
    
    norm_status = (query_status or '').upper().strip()
    
    if norm_status == 'SUCCESS_WITH_RESULTS':
        rel = base
        expl = f"{source_type} succeeded with results (base reliability {base:.2f})."
    elif norm_status == 'SUCCESS_NO_RESULTS':
        # Checked successfully and found zero items: the diagnostic integrity of the test is preserved
        rel = base * 0.95
        expl = f"{source_type} executed cleanly with no results (verified absence, reliability {rel:.2f})."
    elif norm_status == 'FAILED':
        rel = 0.0
        flags.append('source_query_failed')
        expl = f"{source_type} query failed: {error_message[:100] if error_message else 'unspecified error'}."
    elif norm_status == 'SKIPPED':
        rel = 0.0
        flags.append('source_skipped')
        expl = f"{source_type} was skipped during scan."
    elif norm_status == 'NOT_APPLICABLE':
        rel = 0.0
        flags.append('source_not_applicable')
        expl = f"{source_type} is not applicable for this target domain."
    else:
        rel = base * 0.50
        flags.append('unknown_query_status')
        expl = f"{source_type} has unknown query status '{query_status}'."
        
    return round(rel, 4), flags, expl


def calculate_provenance(
    source_url: str,
    source_record_id: str,
    raw_metadata: Dict[str, Any],
    fingerprint: str
) -> Tuple[float, List[str], str]:
    """
    Computes provenance completeness score in [0.0, 1.0].
    Checks auditability, URL/snapshot reference, record ID, and fingerprint.
    """
    flags = []
    score = 0.0
    
    if source_url and len(source_url.strip()) > 5:
        score += 0.30
    else:
        flags.append('missing_source_url')
        
    if source_record_id and len(source_record_id.strip()) > 0:
        score += 0.20
    else:
        flags.append('missing_record_id')
        
    if raw_metadata and isinstance(raw_metadata, dict) and len(raw_metadata) > 0:
        score += 0.25
    else:
        flags.append('missing_raw_metadata')
        
    if fingerprint and len(fingerprint.strip()) == 64:
        score += 0.25
    else:
        flags.append('invalid_or_missing_fingerprint')
        
    expl = f"Provenance completeness: {score:.2f} (flags: {flags if flags else 'none'})."
    return round(min(1.0, score), 4), flags, expl


def calculate_verification_quality(
    verification_status: str,
    response_code: Optional[int] = None
) -> Tuple[float, List[str], str]:
    """
    Computes verification quality score in [0.0, 1.0].
    
    Non-mutating verification yields high quality. Unchecked yields lower quality.
    """
    flags = []
    norm_v = (verification_status or '').upper().strip()
    
    if norm_v == 'ACTIVE_2XX':
        score = 0.95
        expl = f"Direct active verification confirmed route responding (HTTP {response_code or 200})."
    elif norm_v == 'ACTIVE_4XX':
        score = 0.90
        expl = f"Active verification confirmed client-gated route (HTTP {response_code or 401})."
    elif norm_v == 'SAFE_VERIFIED':
        score = 0.85
        expl = "Verified using safe non-mutating probe (HEAD/OPTIONS)."
    elif norm_v == 'INACTIVE_TIMEOUT':
        score = 0.65
        expl = "Verification probe timed out or host unreachable."
    elif norm_v in ('UNCHECKED', 'UNVERIFIED', ''):
        score = 0.35
        flags.append('unverified_endpoint')
        expl = "Endpoint has not undergone active HTTP probe verification."
    else:
        score = 0.40
        flags.append('unknown_verification_status')
        expl = f"Unknown verification status: {verification_status}."
        
    return round(score, 4), flags, expl


def evaluate_evidence_quality(
    evidence_dict: Dict[str, Any],
    *,
    weights: Optional[Dict[str, float]] = None,
    assessment_target: str = 'active_shadow',
    reference_time: Optional[datetime] = None
) -> Dict[str, Any]:
    """
    Master function to compute multi-dimensional quality for a single evidence observation.
    
    Args:
        evidence_dict: Dict containing:
            - source_type (str)
            - observed_at (datetime or None)
            - query_status (str)
            - error_message (str, optional)
            - source_url (str, optional)
            - source_record_id (str, optional)
            - raw_metadata (dict, optional)
            - fingerprint (str, optional)
            - verification_status (str, optional)
            - response_code (int, optional)
            
    Returns:
        Dict with keys:
            - overall_quality: float [0.0, 1.0]
            - components: dict of component scores
            - explanation: detailed human-readable summary
            - missing_metadata_flags: list of flags
            - version: QUALITY_MODEL_VERSION
    """
    w = weights or DEFAULT_WEIGHTS
    source_type = evidence_dict.get('source_type', 'wayback')
    
    q_fresh, flags_f, expl_f = calculate_freshness(
        evidence_dict.get('observed_at'),
        source_type,
        assessment_target=assessment_target,
        reference_time=reference_time
    )
    
    q_rel, flags_r, expl_r = calculate_reliability(
        source_type,
        evidence_dict.get('query_status', 'SUCCESS_WITH_RESULTS'),
        error_message=evidence_dict.get('error_message', '')
    )
    
    q_prov, flags_p, expl_p = calculate_provenance(
        evidence_dict.get('source_url', ''),
        evidence_dict.get('source_record_id', ''),
        evidence_dict.get('raw_metadata', {}),
        evidence_dict.get('fingerprint', '')
    )
    
    q_verif, flags_v, expl_v = calculate_verification_quality(
        evidence_dict.get('verification_status', 'UNCHECKED'),
        evidence_dict.get('response_code')
    )
    
    all_flags = sorted(list(set(flags_f + flags_r + flags_p + flags_v)))
    
    # If source query failed or was skipped/N/A, the overall quality collapses to 0.0
    if q_rel == 0.0:
        overall_q = 0.0
    else:
        overall_q = (
            w.get('freshness', 0.25) * q_fresh +
            w.get('reliability', 0.35) * q_rel +
            w.get('provenance', 0.15) * q_prov +
            w.get('verification', 0.25) * q_verif
        )
        overall_q = max(0.0, min(1.0, overall_q))
        
    explanation = (
        f"Overall Quality: {overall_q:.3f} | Freshness: {q_fresh:.2f}, Reliability: {q_rel:.2f}, "
        f"Provenance: {q_prov:.2f}, Verification: {q_verif:.2f}. Explanations: [{expl_f}; {expl_r}; {expl_v}]"
    )
    
    return {
        'overall_quality': round(overall_q, 4),
        'components': {
            'freshness': q_fresh,
            'reliability': q_rel,
            'provenance': q_prov,
            'verification': q_verif,
            'corroboration': 1.0,  # Single-observation base corroboration
        },
        'explanation': explanation,
        'missing_metadata_flags': all_flags,
        'version': QUALITY_MODEL_VERSION,
    }


def compute_corroboration(evidence_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Computes independent source corroboration across a set of observations
    for a given endpoint, preventing double counting correlated sources.
    
    Sources are grouped by distinct independence classes.
    """
    if not evidence_list:
        return {
            'corroboration_score': 0.0,
            'independent_classes': [],
            'distinct_class_count': 0,
            'total_observations': 0,
            'explanation': 'No evidence observations available.'
        }
        
    classes_found = {}
    for ev in evidence_list:
        st = ev.get('source_type', 'unknown')
        cls = INDEPENDENCE_CLASSES.get(st, 'other')
        q = ev.get('quality_scores', {}).get('overall_quality', 0.5)
        # Retain maximum quality per independent class
        if cls not in classes_found or q > classes_found[cls]:
            classes_found[cls] = q
            
    n_distinct = len(classes_found)
    
    # Corroboration formula: combined independent support
    # 1 - prod(1 - q_c) for c in distinct classes
    prob_none = 1.0
    for q_c in classes_found.values():
        prob_none *= (1.0 - max(0.0, min(0.99, q_c)))
    corroboration_score = 1.0 - prob_none
    
    # Scale slightly by number of independent classes (2 classes gives boost, 3+ gives high confidence)
    if n_distinct == 1:
        corroboration_score *= 0.70  # Single source class penalty
    elif n_distinct >= 2:
        corroboration_score = min(1.0, corroboration_score * 1.15)
        
    return {
        'corroboration_score': round(corroboration_score, 4),
        'independent_classes': list(classes_found.keys()),
        'distinct_class_count': n_distinct,
        'total_observations': len(evidence_list),
        'explanation': f"{n_distinct} distinct source classes ({', '.join(classes_found.keys())}) across {len(evidence_list)} observations."
    }


# ─── Phase 2.6-A Explainability and Quality Framework Exports ─────────────────
from .evidence_quality_assessor import (
    validate_tenant_secret,
    EvidenceVerificationState,
    EvidenceFreshnessResult,
    EvidenceProvenanceView,
    CorrelationDependencyResult,
    ConflictUncertaintyResult,
    EvidenceQualityIndicator,
    EvidenceQualityAssessor,
    FRESHNESS_THRESHOLDS,
)


