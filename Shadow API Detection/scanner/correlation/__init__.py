"""
ShadowHunter — Cross-Source Evidence Correlation Package (Phase 2.3-A)
=====================================================================
Public API for cross-source evidence correlation between HAR, PCAP, DNS,
Certificate Transparency, and approved API inventories.
"""

from .types import (
    CORRELATION_SCHEMA_VERSION,
    RelationshipType,
    MatchMethod,
    DependencyType,
    EvidenceDependency,
    CorrelationRelationship,
    InventoryMatchResult,
    CorrelationGroup,
    EvidenceCorrelationResult,
    compute_correlation_digest,
    make_relationship_id,
)
from .normalizer import (
    normalize_correlation_hostname,
    extract_pure_hostname,
    is_wildcard_host,
    wildcard_covers_hostname,
    is_valid_ip,
    sanitize_metadata,
    normalize_utc_datetime,
    normalize_iso_timestamp,
)
from .inventory_matcher import InventoryCorrelationMatcher
from .engine import CrossSourceEvidenceCorrelator

__all__ = [
    "CORRELATION_SCHEMA_VERSION",
    "RelationshipType",
    "MatchMethod",
    "DependencyType",
    "EvidenceDependency",
    "CorrelationRelationship",
    "InventoryMatchResult",
    "CorrelationGroup",
    "EvidenceCorrelationResult",
    "compute_correlation_digest",
    "make_relationship_id",
    "normalize_correlation_hostname",
    "extract_pure_hostname",
    "is_wildcard_host",
    "wildcard_covers_hostname",
    "is_valid_ip",
    "sanitize_metadata",
    "normalize_utc_datetime",
    "normalize_iso_timestamp",
    "InventoryCorrelationMatcher",
    "CrossSourceEvidenceCorrelator",
]
