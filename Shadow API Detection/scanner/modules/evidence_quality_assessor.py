"""
ShadowHunter — Evidence Quality Assessment & Explainability Framework (Phase 2.6-A)
===================================================================================
Provides explainable, provenance-aware evidence quality evaluation across six dimensions:
    1. Evidence Freshness & Temporal Validity
    2. Evidence Provenance & Audit Traceability
    3. Verification Status & Source Verification Quality
    4. Correlation-Aware Dependency & Duplication Analysis
    5. Factual Conflict & Epistemic Uncertainty Explanation
    6. Experimental Composite Evidence-Quality Indicator

Strict research freeze:
This layer operates exclusively as an explanatory and audit view. It does NOT feed
into the frozen Bayesian or Dempster-Shafer mathematical engines, nor does it modify
lifecycle classification rules or the 90-day activity policy.

Strict dissertation invariant:
"Evidence Fusion for Shadow API Risk Scoring: A Comparative Evaluation of Bayesian and Dempster-Shafer Methods"
"""

import math
import hashlib
import hmac
from datetime import datetime, timezone as dt_timezone
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional, Set, Tuple
from django.core.exceptions import ImproperlyConfigured


# ─── 0. TENANT SECRET VALIDATION ─────────────────────────────────────────────

def validate_tenant_secret(secret: Optional[str] = None) -> str:
    """
    Validates that a cryptographically secure, non-default secret key is configured
    for tenant token generation.
    Fails securely if the secret is missing, empty, or set to an insecure default.
    Never exposes the secret in exceptions or log messages.
    """
    if secret is None:
        from django.conf import settings
        secret = getattr(settings, 'TENANT_HMAC_SALT', None) or getattr(settings, 'SECRET_KEY', None)

    if not secret or not isinstance(secret, str) or not secret.strip():
        raise ImproperlyConfigured(
            "Tenant token generation requires a valid, non-empty SECRET_KEY configuration."
        )

    cleaned = secret.strip()
    INSECURE_PREFIXES = ('django-insecure-',)
    INSECURE_DEFAULTS = {
        'django-insecure-dev-fallback-key-only-for-local-development-use',
        'django-insecure-development-placeholder-key-for-cli-operations',
    }

    if cleaned in INSECURE_DEFAULTS or any(cleaned.startswith(p) for p in INSECURE_PREFIXES):
        raise ImproperlyConfigured(
            "Tenant token generation rejected insecure development default SECRET_KEY. "
            "A secure, non-default SECRET_KEY must be configured in environment."
        )

    return cleaned


# ─── 1. VERIFICATION STATUS TAXONOMY ─────────────────────────────────────────

class EvidenceVerificationState:
    """Standardized verification states for collected evidence observations."""
    UNCHECKED = "UNCHECKED"
    STRUCTURALLY_VALIDATED = "STRUCTURALLY_VALIDATED"
    OBSERVED_IN_HTTP_TRAFFIC = "OBSERVED_IN_HTTP_TRAFFIC"
    CORRELATED = "CORRELATED"
    REJECTED = "REJECTED"
    INCOMPLETE = "INCOMPLETE"

    ALL_STATES = {
        UNCHECKED,
        STRUCTURALLY_VALIDATED,
        OBSERVED_IN_HTTP_TRAFFIC,
        CORRELATED,
        REJECTED,
        INCOMPLETE,
    }


# ─── 2. FRESHNESS DEFINITIONS & THRESHOLDS ────────────────────────────────────

FRESHNESS_THRESHOLDS = {
    'VERY_FRESH': 7.0,      # <= 7 days
    'FRESH': 30.0,          # 8 - 30 days
    'MODERATE': 90.0,       # 31 - 90 days (Aligns with 90-day activity policy)
    'STALE': 365.0,         # 91 - 365 days
    'HISTORICAL': float('inf') # > 365 days
}


@dataclass
class EvidenceFreshnessResult:
    """Detailed freshness assessment for an evidence record or endpoint observation pool."""
    observed_at: Optional[datetime]
    collected_at: Optional[datetime]
    reference_time: datetime
    age_days: Optional[float]
    freshness_category: str  # 'VERY_FRESH', 'FRESH', 'MODERATE', 'STALE', 'HISTORICAL', 'UNDETERMINED'
    freshness_score: float   # Bounded in [0.0, 1.0]
    is_undetermined: bool = False
    has_clock_skew: bool = False
    explanation: str = ""
    flags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'observed_at': self.observed_at.isoformat() if self.observed_at else None,
            'collected_at': self.collected_at.isoformat() if self.collected_at else None,
            'reference_time': self.reference_time.isoformat(),
            'age_days': round(self.age_days, 2) if self.age_days is not None else None,
            'freshness_category': self.freshness_category,
            'freshness_score': round(self.freshness_score, 4),
            'is_undetermined': self.is_undetermined,
            'has_clock_skew': self.has_clock_skew,
            'explanation': self.explanation,
            'flags': self.flags,
        }


# ─── 3. PROVENANCE VIEW ───────────────────────────────────────────────────────

@dataclass
class EvidenceProvenanceView:
    """Forensic provenance summary for an individual evidence record."""
    evidence_id: Optional[int]
    endpoint_id: Optional[int]
    source_connector: str
    source_type: str
    source_record_id: str
    source_url: str
    collection_source: str
    scan_id: Optional[int]
    tenant_identifier: str  # Sanitized, unprivileged tenant token
    observed_at: Optional[str]
    collected_at: str
    extractor_version: str
    normalization_details: Dict[str, Any]
    validation_status: str
    redaction_status: Dict[str, Any]
    related_correlation_ids: List[str] = field(default_factory=list)
    completeness_score: float = 0.0
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            'evidence_id': self.evidence_id,
            'endpoint_id': self.endpoint_id,
            'source_connector': self.source_connector,
            'source_type': self.source_type,
            'source_record_id': self.source_record_id,
            'source_url': self.source_url,
            'collection_source': self.collection_source,
            'scan_id': self.scan_id,
            'tenant_identifier': self.tenant_identifier,
            'observed_at': self.observed_at,
            'collected_at': self.collected_at,
            'extractor_version': self.extractor_version,
            'normalization_details': self.normalization_details,
            'validation_status': self.validation_status,
            'redaction_status': self.redaction_status,
            'related_correlation_ids': self.related_correlation_ids,
            'completeness_score': round(self.completeness_score, 4),
            'notes': self.notes,
        }


# ─── 4. CORRELATION & DEPENDENCY ANALYSIS ─────────────────────────────────────

@dataclass
class CorrelationDependencyResult:
    """Analysis of source independence, potential duplication, and pipeline coupling."""
    total_observations: int
    independent_source_count: int
    independent_classes: List[str]
    potential_dependencies: List[Dict[str, Any]]
    duplicate_count: int
    duplicate_records: List[Dict[str, Any]]
    dependency_penalty: float  # Multiplier in (0.0, 1.0] to discount corroboration
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'total_observations': self.total_observations,
            'independent_source_count': self.independent_source_count,
            'independent_classes': self.independent_classes,
            'potential_dependencies': self.potential_dependencies,
            'duplicate_count': self.duplicate_count,
            'duplicate_records': self.duplicate_records,
            'dependency_penalty': round(self.dependency_penalty, 4),
            'explanation': self.explanation,
        }


# ─── 5. CONFLICT & UNCERTAINTY EXPLANATION ────────────────────────────────────

@dataclass
class ConflictUncertaintyResult:
    """Catalog of observed factual contradictions and epistemic uncertainty."""
    has_conflicts: bool
    conflict_count: int
    conflicts: List[Dict[str, Any]]
    missing_information_count: int
    missing_information: List[Dict[str, Any]]
    conflict_penalty: float  # Multiplier in (0.0, 1.0]
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'has_conflicts': self.has_conflicts,
            'conflict_count': self.conflict_count,
            'conflicts': self.conflicts,
            'missing_information_count': self.missing_information_count,
            'missing_information': self.missing_information,
            'conflict_penalty': round(self.conflict_penalty, 4),
            'explanation': self.explanation,
        }


# ─── 6. EXPERIMENTAL EVIDENCE QUALITY INDICATOR ───────────────────────────────

@dataclass
class EvidenceQualityIndicator:
    """
    Experimental composite indicator of evidence strength and integrity.
    
    IMPORTANT: This is an evidence-quality indicator, NOT a probability of being a
    Shadow API. It is strictly isolated from Bayesian and Dempster-Shafer fusion.
    """
    indicator_score: float  # Bounded in [0.0, 1.0]
    provenance_score: float
    timestamp_availability_score: float
    freshness_score: float
    structural_validity_score: float
    verification_score: float
    dependency_discount: float
    conflict_discount: float
    dimension_breakdown: Dict[str, float]
    audit_notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'indicator_score': round(self.indicator_score, 4),
            'provenance_score': round(self.provenance_score, 4),
            'timestamp_availability_score': round(self.timestamp_availability_score, 4),
            'freshness_score': round(self.freshness_score, 4),
            'structural_validity_score': round(self.structural_validity_score, 4),
            'verification_score': round(self.verification_score, 4),
            'dependency_discount': round(self.dependency_discount, 4),
            'conflict_discount': round(self.conflict_discount, 4),
            'dimension_breakdown': {k: round(v, 4) for k, v in self.dimension_breakdown.items()},
            'audit_notes': self.audit_notes,
        }


# ─── 7. MASTER ASSESSOR IMPLEMENTATION ────────────────────────────────────────

class EvidenceQualityAssessor:
    """
    Comprehensive explainable evidence quality evaluation engine.
    Computes freshness, audit provenance, verification integrity, dependency
    discounting, conflict explanation, and transparent composite quality indicators.
    """

    VERSION = "2.6.0"

    # Sensor family taxonomy for independence classification
    INDEPENDENCE_CLASSES = {
        'server_log': 'traffic_telemetry',
        'pcap': 'network_packet_capture',
        'har': 'browser_http_archive',
        'api_inventory': 'formal_specification',
        'javascript': 'client_source_analysis',
        'html': 'markup_reference_analysis',
        'wayback': 'external_archival_osint',
        'ct_logs': 'infrastructure_certificate_osint',
        'dns': 'infrastructure_dns_osint',
    }

    def __init__(
        self,
        reference_time: Optional[datetime] = None,
        secret_key: Optional[str] = None
    ):
        self.reference_time = reference_time or datetime.now(dt_timezone.utc)
        if self.reference_time.tzinfo is None:
            self.reference_time = self.reference_time.replace(tzinfo=dt_timezone.utc)
        self.secret_key = secret_key

    # ──────────────────────────────────────────────────────────────────────────
    # FRESHNESS ASSESSMENT
    # ──────────────────────────────────────────────────────────────────────────

    def assess_freshness(
        self,
        observed_at: Optional[datetime],
        collected_at: Optional[datetime] = None,
        source_type: str = 'server_log',
        reference_time: Optional[datetime] = None
    ) -> EvidenceFreshnessResult:
        """
        Assesses freshness without inventing timestamps.
        
        Guarantees:
        - Missing observed_at is NOT replaced by collected_at or current time.
        - Undetermined freshness is explicitly flagged.
        - Preserves the existing 90-day activity policy threshold.
        """
        ref_time = reference_time or self.reference_time
        if ref_time.tzinfo is None:
            ref_time = ref_time.replace(tzinfo=dt_timezone.utc)

        flags = []

        if observed_at is None:
            flags.append('missing_observed_at')
            return EvidenceFreshnessResult(
                observed_at=None,
                collected_at=collected_at,
                reference_time=ref_time,
                age_days=None,
                freshness_category='UNDETERMINED',
                freshness_score=0.40,  # Neutral lower-bound uncertainty score
                is_undetermined=True,
                has_clock_skew=False,
                explanation="Original observation timestamp is missing; freshness cannot be verified.",
                flags=flags
            )

        # Standardize timezone
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=dt_timezone.utc)

        # Compute age
        delta_sec = (ref_time - observed_at).total_seconds()
        has_skew = False
        if delta_sec < -60.0:  # Allow 1 minute grace for clock drift
            flags.append('clock_skew_future_timestamp')
            has_skew = True
            delta_sec = 0.0

        age_days = max(0.0, delta_sec / 86400.0)

        # Categorize
        if age_days <= FRESHNESS_THRESHOLDS['VERY_FRESH']:
            category = 'VERY_FRESH'
            decay = 0.02
        elif age_days <= FRESHNESS_THRESHOLDS['FRESH']:
            category = 'FRESH'
            decay = 0.03
        elif age_days <= FRESHNESS_THRESHOLDS['MODERATE']:
            category = 'MODERATE'
            decay = 0.04
        elif age_days <= FRESHNESS_THRESHOLDS['STALE']:
            category = 'STALE'
            decay = 0.05
        else:
            category = 'HISTORICAL'
            decay = 0.06

        # Bounded exponential freshness score
        # Freshness decays toward a baseline floor of 0.10
        raw_score = math.exp(-decay * age_days)
        score = max(0.10, min(1.0, raw_score))

        # Adjust score if clock skew detected
        if has_skew:
            score *= 0.70

        expl = (
            f"Observation age: {age_days:.1f} days ({category}). "
            f"Decay rate={decay}, Freshness score={score:.3f}."
        )

        return EvidenceFreshnessResult(
            observed_at=observed_at,
            collected_at=collected_at,
            reference_time=ref_time,
            age_days=age_days,
            freshness_category=category,
            freshness_score=round(score, 4),
            is_undetermined=False,
            has_clock_skew=has_skew,
            explanation=expl,
            flags=flags
        )

    # ──────────────────────────────────────────────────────────────────────────
    # PROVENANCE TRACKING
    # ──────────────────────────────────────────────────────────────────────────

    def extract_provenance(
        self,
        evidence_record: Any,
        scan_target: Optional[Any] = None,
        user: Optional[Any] = None,
        secret_key: Optional[str] = None
    ) -> EvidenceProvenanceView:
        """
        Builds a comprehensive, traceable provenance view for an evidence record.
        Safely generates sanitized tenant tokens without leaking user private info.
        Fails securely if a valid, non-default secret key is not configured.
        """
        # Determine tenant token via keyed HMAC to prevent enumeration of predictable IDs
        active_secret = secret_key or self.secret_key
        secret_salt = validate_tenant_secret(active_secret)

        user_id = getattr(user, 'id', None) or getattr(getattr(scan_target, 'user', None), 'id', 'anonymous')
        token_hash = hmac.new(
            secret_salt.encode('utf-8'),
            str(user_id).encode('utf-8'),
            hashlib.sha256
        ).hexdigest()[:12]
        tenant_token = f"tenant_{token_hash}"

        ev_id = getattr(evidence_record, 'id', None)
        ep = getattr(evidence_record, 'endpoint', None)
        ep_id = getattr(ep, 'id', None) if ep else None
        scan_id = getattr(evidence_record, 'scan_id', None) or (getattr(scan_target, 'id', None) if scan_target else None)

        source_type = getattr(evidence_record, 'source_type', 'unknown')
        source_url = getattr(evidence_record, 'source_url', '') or ''
        source_record_id = getattr(evidence_record, 'source_record_id', '') or ''
        raw_meta = getattr(evidence_record, 'raw_metadata', {}) or {}
        fingerprint = getattr(evidence_record, 'fingerprint', '') or ''

        # Map connector
        connector_map = {
            'server_log': 'server_log_ingestor',
            'pcap': 'pcap_traffic_parser',
            'har': 'har_traffic_parser',
            'javascript': 'js_route_extractor',
            'html': 'html_reference_extractor',
            'api_inventory': 'openapi_spec_parser',
            'wayback': 'wayback_machine_scanner',
            'ct_logs': 'ct_log_scanner',
            'dns': 'dns_resolution_scanner',
        }
        source_connector = connector_map.get(source_type, f"{source_type}_connector")

        # Normalization details
        raw_val = getattr(evidence_record, 'evidence_value', '') or ''
        norm_details = {
            'raw_value': raw_val[:120],
            'canonical_route': getattr(ep, 'path', raw_val)[:120] if ep else raw_val[:120],
            'has_normalization': bool(ep and ep.path != raw_val)
        }

        # Check redaction status
        is_redacted = '***REDACTED***' in raw_val or '***REDACTED***' in source_url
        redaction_status = {
            'is_redacted': is_redacted,
            'has_sensitive_parameters': 'auth' in raw_val.lower() or 'token' in raw_val.lower()
        }

        # Compute completeness score
        score = 0.0
        if source_url and len(source_url.strip()) > 3:
            score += 0.25
        if source_record_id and len(source_record_id.strip()) > 0:
            score += 0.20
        if raw_meta and isinstance(raw_meta, dict) and len(raw_meta) > 0:
            score += 0.25
        if fingerprint and len(fingerprint.strip()) == 64:
            score += 0.20
        if getattr(evidence_record, 'observed_at', None) is not None:
            score += 0.10

        obs_str = evidence_record.observed_at.isoformat() if getattr(evidence_record, 'observed_at', None) else None
        col_dt = getattr(evidence_record, 'collected_at', None) or self.reference_time
        col_str = col_dt.isoformat() if hasattr(col_dt, 'isoformat') else str(col_dt)

        return EvidenceProvenanceView(
            evidence_id=ev_id,
            endpoint_id=ep_id,
            source_connector=source_connector,
            source_type=source_type,
            source_record_id=source_record_id,
            source_url=source_url,
            collection_source=getattr(evidence_record, 'evidence_type', 'route_discovery'),
            scan_id=scan_id,
            tenant_identifier=tenant_token,
            observed_at=obs_str,
            collected_at=col_str,
            extractor_version=self.VERSION,
            normalization_details=norm_details,
            validation_status=getattr(evidence_record, 'verification_status', 'UNCHECKED'),
            redaction_status=redaction_status,
            related_correlation_ids=[fingerprint] if fingerprint else [],
            completeness_score=round(min(1.0, score), 4),
            notes=getattr(evidence_record, 'notes', '') or ''
        )

    # ──────────────────────────────────────────────────────────────────────────
    # VERIFICATION STATUS EVALUATION
    # ──────────────────────────────────────────────────────────────────────────

    def evaluate_verification_status(
        self,
        evidence_record: Any
    ) -> Tuple[str, float, str]:
        """
        Evaluates verification status adhering to strict architectural invariants:
        - JS and HTML references MUST NOT be marked OBSERVED_IN_HTTP_TRAFFIC.
        - DNS and CT observations MUST NOT be treated as proof of active API route.
        """
        source_type = getattr(evidence_record, 'source_type', 'unknown')
        ev_type = getattr(evidence_record, 'evidence_type', '')
        v_status = getattr(evidence_record, 'verification_status', '').upper()
        raw_meta = getattr(evidence_record, 'raw_metadata', {}) or {}

        # Invariant 1: Static code references are never active HTTP traffic
        if source_type in ('javascript', 'html'):
            if v_status in ('ACTIVE_2XX', 'ACTIVE_4XX', 'OBSERVED_IN_HTTP_TRAFFIC'):
                return (
                    EvidenceVerificationState.STRUCTURALLY_VALIDATED,
                    0.75,
                    "Static reference validated structurally; client code cannot confirm live HTTP traffic."
                )
            return (
                EvidenceVerificationState.STRUCTURALLY_VALIDATED,
                0.70,
                "Static source code reference; candidate API route structure confirmed."
            )

        # Invariant 2: DNS and CT logs are host infrastructure, not route proof
        if source_type in ('ct_logs', 'dns'):
            return (
                EvidenceVerificationState.STRUCTURALLY_VALIDATED,
                0.60,
                "Infrastructure observation confirms host asset presence; does not verify endpoint route."
            )

        # Check for incomplete network streams
        if raw_meta.get('is_truncated', False) or raw_meta.get('incomplete_stream', False):
            return (
                EvidenceVerificationState.INCOMPLETE,
                0.40,
                "Network capture stream was truncated or incomplete."
            )

        # Real HTTP traffic sources
        if source_type in ('server_log', 'har', 'pcap'):
            resp_code = raw_meta.get('status_code') or getattr(evidence_record, 'response_code', None)
            if resp_code and 200 <= int(resp_code) < 500:
                return (
                    EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC,
                    0.95,
                    f"Confirmed live HTTP traffic transaction (Status code: {resp_code})."
                )
            if v_status in ('ACTIVE_2XX', 'ACTIVE_4XX', 'SAFE_VERIFIED'):
                return (
                    EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC,
                    0.90,
                    "Active probe response confirmed endpoint is responding."
                )
            return (
                EvidenceVerificationState.OBSERVED_IN_HTTP_TRAFFIC,
                0.85,
                "Observed in network traffic capture."
            )

        # Formal specifications
        if source_type == 'api_inventory':
            return (
                EvidenceVerificationState.STRUCTURALLY_VALIDATED,
                0.90,
                "Formally documented in authorized API inventory specification."
            )

        return (
            EvidenceVerificationState.UNCHECKED,
            0.35,
            "Evidence observation has not undergone active verification."
        )

    # ──────────────────────────────────────────────────────────────────────────
    # CORRELATION & DEPENDENCY ANALYSIS
    # ──────────────────────────────────────────────────────────────────────────

    def analyze_dependencies(
        self,
        evidence_records: List[Any]
    ) -> CorrelationDependencyResult:
        """
        Analyzes source observations to identify true independence, pipeline coupling,
        and potential duplication (e.g. same underlying request in both HAR and PCAP).
        """
        if not evidence_records:
            return CorrelationDependencyResult(
                total_observations=0,
                independent_source_count=0,
                independent_classes=[],
                potential_dependencies=[],
                duplicate_count=0,
                duplicate_records=[],
                dependency_penalty=1.0,
                explanation="No evidence records available for dependency analysis."
            )

        classes_found = set()
        dependencies = []
        fingerprints_seen = {}
        duplicates = []

        has_har = False
        has_pcap = False
        har_requests = []
        pcap_requests = []

        for ev in evidence_records:
            st = getattr(ev, 'source_type', 'unknown')
            cls = self.INDEPENDENCE_CLASSES.get(st, 'other')
            classes_found.add(cls)

            fp = getattr(ev, 'fingerprint', '') or ''
            if fp:
                if fp in fingerprints_seen:
                    duplicates.append({
                        'fingerprint': fp,
                        'first_evidence_id': fingerprints_seen[fp],
                        'duplicate_evidence_id': getattr(ev, 'id', None),
                        'source_type': st
                    })
                else:
                    fingerprints_seen[fp] = getattr(ev, 'id', None)

            # Check HAR and PCAP coupling
            if st == 'har':
                has_har = True
                har_requests.append(ev)
            elif st == 'pcap':
                has_pcap = True
                pcap_requests.append(ev)

        # Detect HAR and PCAP co-occurrence of the same underlying requests
        if has_har and has_pcap:
            dependencies.append({
                'dependency_type': 'HAR_AND_PCAP_COUPLED_TELEMETRY',
                'description': (
                    "HAR and PCAP both capture client-server network transactions. "
                    "Observations of the same transaction across both capture layers "
                    "represent shared underlying traffic rather than independent corroboration."
                ),
                'affected_classes': ['browser_http_archive', 'network_packet_capture']
            })

        # Calculate dependency penalty
        # If all observations are duplicates or from a single coupled pipeline:
        penalty = 1.0
        if len(duplicates) > 0 and len(duplicates) >= (len(evidence_records) // 2):
            penalty *= 0.80

        if has_har and has_pcap and len(classes_found - {'browser_http_archive', 'network_packet_capture'}) == 0:
            penalty *= 0.85

        expl = (
            f"Evaluated {len(evidence_records)} observations across {len(classes_found)} independent "
            f"source classes ({', '.join(sorted(classes_found))}). "
            f"Detected {len(duplicates)} duplicates and {len(dependencies)} dependency patterns."
        )

        return CorrelationDependencyResult(
            total_observations=len(evidence_records),
            independent_source_count=len(classes_found),
            independent_classes=sorted(list(classes_found)),
            potential_dependencies=dependencies,
            duplicate_count=len(duplicates),
            duplicate_records=duplicates,
            dependency_penalty=round(penalty, 4),
            explanation=expl
        )

    # ──────────────────────────────────────────────────────────────────────────
    # CONFLICT & UNCERTAINTY EXPLANATION
    # ──────────────────────────────────────────────────────────────────────────

    def explain_conflicts_and_uncertainty(
        self,
        endpoint: Optional[Any],
        evidence_records: List[Any],
        inventory_matches: Optional[List[Any]] = None
    ) -> ConflictUncertaintyResult:
        """
        Detects and transparently explains factual contradictions (e.g. method mismatches,
        host divergence) and epistemic missing information (e.g. missing timestamps, incomplete captures).
        """
        conflicts = []
        missing_info = []

        methods_seen = set()
        hosts_seen = set()

        if endpoint:
            if getattr(endpoint, 'http_method', 'UNKNOWN') != 'UNKNOWN':
                methods_seen.add(endpoint.http_method)
            h = getattr(endpoint, 'hostname', '')
            if h:
                hosts_seen.add(h.lower())

        for ev in evidence_records:
            raw_meta = getattr(ev, 'raw_metadata', {}) or {}
            ev_val = getattr(ev, 'evidence_value', '') or ''
            st = getattr(ev, 'source_type', '')

            # Method checking
            m = raw_meta.get('http_method') or raw_meta.get('method')
            if m and m.upper() in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH'):
                methods_seen.add(m.upper())

            # Host checking
            host_val = getattr(ev, 'host', '') or raw_meta.get('hostname') or raw_meta.get('host')
            if host_val:
                hosts_seen.add(host_val.lower().strip())

            # Missing timestamp
            if getattr(ev, 'observed_at', None) is None:
                missing_info.append({
                    'type': 'MISSING_OBSERVATION_TIMESTAMP',
                    'evidence_id': getattr(ev, 'id', None),
                    'source_type': st,
                    'description': f"Evidence from {st} lacks an original capture timestamp."
                })

            # Incomplete PCAP or truncated payload
            if raw_meta.get('is_truncated', False) or raw_meta.get('incomplete_stream', False):
                missing_info.append({
                    'type': 'INCOMPLETE_STREAM_PAYLOAD',
                    'evidence_id': getattr(ev, 'id', None),
                    'source_type': st,
                    'description': f"Network capture from {st} has truncated stream payloads."
                })

            # Unresolved dynamic route expressions
            if raw_meta.get('is_unresolved', False):
                missing_info.append({
                    'type': 'UNRESOLVED_DYNAMIC_ROUTE',
                    'evidence_id': getattr(ev, 'id', None),
                    'source_type': st,
                    'description': f"Dynamic route expression contains unresolved variable: {raw_meta.get('unresolved_reason', 'dynamic segment')}"
                })

        # Conflict 1: Conflicting HTTP Methods
        # If contradictory methods exist (e.g. GET vs DELETE) without formal multi-method documentation
        if len(methods_seen) > 1:
            conflicts.append({
                'conflict_type': 'CONFLICTING_HTTP_METHODS',
                'methods': sorted(list(methods_seen)),
                'description': f"Distinct sources observed conflicting HTTP methods on path: {', '.join(sorted(methods_seen))}."
            })

        # Conflict 2: Host Divergence
        if len(hosts_seen) > 1:
            conflicts.append({
                'conflict_type': 'HOST_DIVERGENCE',
                'hosts': sorted(list(hosts_seen)),
                'description': f"Endpoint path observed across multiple distinct hostnames: {', '.join(sorted(hosts_seen))}."
            })

        # Conflict 3: Inventory Deprecation vs Active Traffic
        has_traffic = any(getattr(ev, 'source_type', '') in ('server_log', 'har', 'pcap') for ev in evidence_records)
        has_deprecation = False
        if inventory_matches:
            for inv in inventory_matches:
                if getattr(inv, 'is_deprecated', False):
                    has_deprecation = True
                    break

        if has_traffic and has_deprecation:
            conflicts.append({
                'conflict_type': 'DEPRECATED_SPEC_YET_ACTIVE_TRAFFIC',
                'description': "Route is formally marked deprecated in API inventory, but active network traffic was observed."
            })

        conflict_penalty = 1.0 - (0.15 * min(3, len(conflicts)))
        expl = (
            f"Identified {len(conflicts)} factual conflicts and {len(missing_info)} missing information items. "
            f"Conflict discount={conflict_penalty:.2f}."
        )

        return ConflictUncertaintyResult(
            has_conflicts=len(conflicts) > 0,
            conflict_count=len(conflicts),
            conflicts=conflicts,
            missing_information_count=len(missing_info),
            missing_information=missing_info,
            conflict_penalty=round(conflict_penalty, 4),
            explanation=expl
        )

    # ──────────────────────────────────────────────────────────────────────────
    # COMPOSITE EVIDENCE QUALITY INDICATOR
    # ──────────────────────────────────────────────────────────────────────────

    def compute_quality_indicator(
        self,
        evidence_records: List[Any],
        endpoint: Optional[Any] = None,
        inventory_matches: Optional[List[Any]] = None
    ) -> EvidenceQualityIndicator:
        """
        Computes the experimental composite evidence quality indicator.
        
        Strictly isolated from Bayesian and Dempster-Shafer fusion.
        Transparent linear combination with explicit penalty discounts.
        """
        if not evidence_records:
            return EvidenceQualityIndicator(
                indicator_score=0.0,
                provenance_score=0.0,
                timestamp_availability_score=0.0,
                freshness_score=0.0,
                structural_validity_score=0.0,
                verification_score=0.0,
                dependency_discount=1.0,
                conflict_discount=1.0,
                dimension_breakdown={},
                audit_notes=["No evidence observations available."]
            )

        # 1. Provenance Completeness
        provenance_suspended_note = None
        try:
            prov_views = [self.extract_provenance(ev) for ev in evidence_records]
            avg_prov = sum(p.completeness_score for p in prov_views) / len(prov_views)
        except ImproperlyConfigured:
            prov_views = []
            avg_prov = 0.0
            provenance_suspended_note = "Tenant token and provenance evaluation suspended: invalid or insecure SECRET_KEY configuration."

        # 2. Timestamp Availability
        ts_available_count = sum(1 for ev in evidence_records if getattr(ev, 'observed_at', None) is not None)
        ts_score = ts_available_count / len(evidence_records)

        # 3. Freshness Score
        fresh_assessments = [
            self.assess_freshness(
                getattr(ev, 'observed_at', None),
                getattr(ev, 'collected_at', None),
                getattr(ev, 'source_type', 'server_log')
            )
            for ev in evidence_records
        ]
        avg_fresh = sum(f.freshness_score for f in fresh_assessments) / len(fresh_assessments)

        # 4. Structural Validity
        # Check valid URI path and standard method
        struct_valid = 0.0
        for ev in evidence_records:
            val = getattr(ev, 'evidence_value', '') or getattr(getattr(ev, 'endpoint', None), 'path', '')
            if val.startswith('/'):
                struct_valid += 1.0
            elif val.startswith(('http://', 'https://')):
                struct_valid += 0.90
            else:
                struct_valid += 0.50
        avg_struct = struct_valid / len(evidence_records)

        # 5. Verification Status
        verif_results = [self.evaluate_verification_status(ev) for ev in evidence_records]
        avg_verif = sum(v[1] for v in verif_results) / len(verif_results)

        # 6. Dependency & Conflict Discounts
        dep_res = self.analyze_dependencies(evidence_records)
        conflict_res = self.explain_conflicts_and_uncertainty(endpoint, evidence_records, inventory_matches)

        # Linear synthesis with explicit equal weights (0.20 each)
        w_prov = 0.20
        w_ts = 0.20
        w_fresh = 0.20
        w_struct = 0.20
        w_verif = 0.20

        raw_quality = (
            w_prov * avg_prov +
            w_ts * ts_score +
            w_fresh * avg_fresh +
            w_struct * avg_struct +
            w_verif * avg_verif
        )

        final_indicator = raw_quality * dep_res.dependency_penalty * conflict_res.conflict_penalty
        final_indicator = max(0.0, min(1.0, final_indicator))

        breakdown = {
            'provenance': avg_prov,
            'timestamp_availability': ts_score,
            'freshness': avg_fresh,
            'structural_validity': avg_struct,
            'verification': avg_verif,
            'dependency_penalty': dep_res.dependency_penalty,
            'conflict_penalty': conflict_res.conflict_penalty
        }

        audit_notes = [
            f"Provenance completeness: {avg_prov:.2f}",
            f"Timestamp availability: {ts_score:.2f} ({ts_available_count}/{len(evidence_records)} recorded)",
            f"Average freshness: {avg_fresh:.2f}",
            f"Structural validity: {avg_struct:.2f}",
            f"Verification quality: {avg_verif:.2f}",
            f"Dependency discount: {dep_res.dependency_penalty:.2f} ({dep_res.independent_source_count} independent classes)",
            f"Conflict discount: {conflict_res.conflict_penalty:.2f} ({conflict_res.conflict_count} conflicts)"
        ]
        if provenance_suspended_note:
            audit_notes.append(provenance_suspended_note)

        return EvidenceQualityIndicator(
            indicator_score=round(final_indicator, 4),
            provenance_score=round(avg_prov, 4),
            timestamp_availability_score=round(ts_score, 4),
            freshness_score=round(avg_fresh, 4),
            structural_validity_score=round(avg_struct, 4),
            verification_score=round(avg_verif, 4),
            dependency_discount=round(dep_res.dependency_penalty, 4),
            conflict_discount=round(conflict_res.conflict_penalty, 4),
            dimension_breakdown=breakdown,
            audit_notes=audit_notes
        )
