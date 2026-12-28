"""
ShadowHunter — API Lifecycle Reconciliation Data Model (Phase 2.3-B)
====================================================================
Defines formal lifecycle classifications, machine-readable reason codes,
activity determination records, and reconciliation output contracts.
"""

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Dict, List, Optional, Any, Set


class LifecycleCategory(str, Enum):
    """Formal audit-grade API lifecycle classifications."""
    REGISTERED_API = "REGISTERED_API"
    SHADOW_API = "SHADOW_API"
    ZOMBIE_API = "ZOMBIE_API"
    UNVERIFIED_CANDIDATE = "UNVERIFIED_CANDIDATE"


class ReasonCode(str, Enum):
    """Machine-readable reason codes justifying lifecycle classification decisions."""
    EXACT_INVENTORY_MATCH = "EXACT_INVENTORY_MATCH"
    ACTIVE_HTTP_EVIDENCE = "ACTIVE_HTTP_EVIDENCE"
    HOST_IN_SCOPE = "HOST_IN_SCOPE"
    ALL_APPLICABLE_INVENTORIES_CHECKED = "ALL_APPLICABLE_INVENTORIES_CHECKED"
    NO_APPROVED_INVENTORY_MATCH = "NO_APPROVED_INVENTORY_MATCH"
    HISTORICAL_DEPRECATION_FOUND = "HISTORICAL_DEPRECATION_FOUND"
    CURRENT_ACTIVITY_CONFIRMED = "CURRENT_ACTIVITY_CONFIRMED"
    INVENTORY_COVERAGE_INCOMPLETE = "INVENTORY_COVERAGE_INCOMPLETE"
    INVENTORY_UNAVAILABLE = "INVENTORY_UNAVAILABLE"
    HOST_OUT_OF_SCOPE = "HOST_OUT_OF_SCOPE"
    INSUFFICIENT_ACTIVITY_EVIDENCE = "INSUFFICIENT_ACTIVITY_EVIDENCE"
    CONFLICTING_TEMPORAL_EVIDENCE = "CONFLICTING_TEMPORAL_EVIDENCE"
    DEPRECATION_AND_CURRENT_INVENTORY_CONFLICT = "DEPRECATION_AND_CURRENT_INVENTORY_CONFLICT"
    MISSING_OBSERVATION_TIMESTAMP = "MISSING_OBSERVATION_TIMESTAMP"
    HISTORICAL_ACTIVITY_ONLY = "HISTORICAL_ACTIVITY_ONLY"
    DNS_HOST_OBSERVATION_ONLY = "DNS_HOST_OBSERVATION_ONLY"
    CT_HOST_OBSERVATION_ONLY = "CT_HOST_OBSERVATION_ONLY"
    ENCRYPTED_SNI_METADATA_ONLY = "ENCRYPTED_SNI_METADATA_ONLY"
    ABSENT_FROM_PARTIAL_INVENTORY_ONLY = "ABSENT_FROM_PARTIAL_INVENTORY_ONLY"
    INCOMPLETE_PCAP_STREAM = "INCOMPLETE_PCAP_STREAM"
    EXPIRED_CERTIFICATE_ANNOTATION = "EXPIRED_CERTIFICATE_ANNOTATION"
    VALID_CERTIFICATE_NO_HTTP = "VALID_CERTIFICATE_NO_HTTP"


@dataclass
class ActivityDetermination:
    """Detailed evaluation of current active HTTP/API activity."""
    is_currently_active: bool
    activity_type: str
    last_active_at: Optional[str] = None
    first_active_at: Optional[str] = None
    evidence_ids: List[int] = field(default_factory=list)
    explanation: str = ""
    reason_codes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReconciledLifecycleResult:
    """
    Explainable, audit-grade lifecycle classification result for an individual endpoint.
    Includes machine-readable reason codes, provenance, scope, and inventory baseline references.
    """
    endpoint_id: int
    endpoint_url: str
    endpoint_path: str
    endpoint_method: str
    endpoint_host: str
    lifecycle_category: str
    decision_timestamp: str
    is_currently_active: bool
    activity_determination: str
    is_in_scope: bool
    scope_determination: str
    inventory_coverage_status: str
    inventory_version: str = ""
    matched_inventory_details: Dict[str, Any] = field(default_factory=dict)
    deprecation_evidence_details: Optional[Dict[str, Any]] = None
    supporting_evidence_ids: List[int] = field(default_factory=list)
    supporting_correlation_ids: List[str] = field(default_factory=list)
    evidence_provenance: List[Dict[str, Any]] = field(default_factory=list)
    observation_timestamps: Dict[str, Any] = field(default_factory=dict)
    conflicting_evidence: List[str] = field(default_factory=list)
    missing_information: List[str] = field(default_factory=list)
    reason_codes: List[str] = field(default_factory=list)
    explanation: str = ""
    bayesian_prob: Optional[float] = None
    ds_belief_prob: Optional[float] = None
    security_severity: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReconciliationSummary:
    """Summary of scan-wide lifecycle reconciliation execution."""
    scan_id: int
    total_endpoints: int
    counts: Dict[str, int] = field(default_factory=dict)
    reconciled_results: List[ReconciledLifecycleResult] = field(default_factory=list)
    processing_time_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            'scan_id': self.scan_id,
            'total_endpoints': self.total_endpoints,
            'counts': self.counts,
            'reconciled_results': [r.to_dict() for r in self.reconciled_results],
            'processing_time_ms': self.processing_time_ms,
        }
