"""
ShadowHunter — Cross-Source Evidence Correlation Data Model (Phase 2.3-A)
========================================================================
Formal types, relationship enumerations, dependency definitions, and correlation
data contracts for unified evidence correlation.
"""

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Dict, List, Optional, Any, Set
import hashlib
import json

from django.utils import timezone


CORRELATION_SCHEMA_VERSION = "2.3.0"


class RelationshipType(str, Enum):
    """
    Explicit, audit-grade relationship types between cross-source observations.
    Direct identity matches are strictly distinguished from indirect infrastructure relationships.
    """
    SAME_HOSTNAME = "SAME_HOSTNAME"
    SAME_CANONICAL_ENDPOINT = "SAME_CANONICAL_ENDPOINT"
    DNS_RESOLVES_TO = "DNS_RESOLVES_TO"
    CERTIFICATE_COVERS_HOST = "CERTIFICATE_COVERS_HOST"
    OBSERVED_IN_TRAFFIC = "OBSERVED_IN_TRAFFIC"
    OBSERVED_IN_HAR = "OBSERVED_IN_HAR"
    POSSIBLE_INFRASTRUCTURE_RELATION = "POSSIBLE_INFRASTRUCTURE_RELATION"
    INVENTORY_EXACT_MATCH = "INVENTORY_EXACT_MATCH"
    INVENTORY_PATH_UNLISTED = "INVENTORY_PATH_UNLISTED"
    INVENTORY_HISTORICAL_MATCH = "INVENTORY_HISTORICAL_MATCH"
    INVENTORY_OUT_OF_SCOPE = "INVENTORY_OUT_OF_SCOPE"
    INVENTORY_NO_MATCH = "INVENTORY_NO_MATCH"
    INVENTORY_UNAVAILABLE = "INVENTORY_UNAVAILABLE"


class MatchMethod(str, Enum):
    """Methodology or rule applied to establish an evidence relationship."""
    EXACT_HOSTNAME = "EXACT_HOSTNAME"
    NORMALIZED_HOSTNAME = "NORMALIZED_HOSTNAME"
    WILDCARD_SAN = "WILDCARD_SAN"
    CANONICAL_ENDPOINT = "CANONICAL_ENDPOINT"
    DNS_A_RECORD = "DNS_A_RECORD"
    DNS_AAAA_RECORD = "DNS_AAAA_RECORD"
    DNS_CNAME_RECORD = "DNS_CNAME_RECORD"
    SHARED_INFRASTRUCTURE_IP = "SHARED_INFRASTRUCTURE_IP"
    PCAP_RECONSTRUCTED_HTTP = "PCAP_RECONSTRUCTED_HTTP"
    PCAP_TLS_SNI = "PCAP_TLS_SNI"
    HAR_APPLICATION_LOG = "HAR_APPLICATION_LOG"
    INVENTORY_ROUTE_SPEC = "INVENTORY_ROUTE_SPEC"
    INVENTORY_HISTORICAL_CATALOG = "INVENTORY_HISTORICAL_CATALOG"


class DependencyType(str, Enum):
    """Statistical and source dependency classifications to prevent double-counting."""
    INDEPENDENT = "INDEPENDENT"
    DUPLICATE_PROVIDER = "DUPLICATE_PROVIDER"
    DUPLICATE_DNS_FEED = "DUPLICATE_DNS_FEED"
    DUPLICATE_HTTP_OBSERVATION = "DUPLICATE_HTTP_OBSERVATION"
    SHARED_CERTIFICATE = "SHARED_CERTIFICATE"


@dataclass
class EvidenceDependency:
    """Tracks non-independent or duplicate evidence across providers and capture sources."""
    is_dependent: bool
    dependency_type: str
    dependency_reason: str
    shared_artifact_key: str
    evidence_ids: List[int] = field(default_factory=list)
    evidence_fingerprints: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        dep_d = asdict(self)
        dep_d['evidence_ids'] = sorted(self.evidence_ids)
        dep_d['evidence_fingerprints'] = sorted(self.evidence_fingerprints)
        return dep_d


@dataclass
class CorrelationRelationship:
    """
    Formal explainable relationship between observations belonging to the same
    hostname, infrastructure asset, or HTTP endpoint.
    """
    relationship_id: str
    primary_identity: str
    target_identity: str
    relationship_type: str
    matching_method: str
    source_types: List[str] = field(default_factory=list)
    evidence_ids: List[int] = field(default_factory=list)
    evidence_fingerprints: List[str] = field(default_factory=list)
    matching_attributes: Dict[str, Any] = field(default_factory=dict)
    confidence_explanation: str = ""
    conflicts: List[str] = field(default_factory=list)
    rejection_reasons: List[str] = field(default_factory=list)
    is_wildcard: bool = False
    first_observed_at: Optional[str] = None
    last_observed_at: Optional[str] = None
    observation_count: int = 1
    provenance_summary: Dict[str, Any] = field(default_factory=dict)
    dependency_info: Optional[EvidenceDependency] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d['source_types'] = sorted(self.source_types)
        d['evidence_ids'] = sorted(self.evidence_ids)
        d['evidence_fingerprints'] = sorted(self.evidence_fingerprints)
        d['conflicts'] = sorted(self.conflicts)
        d['rejection_reasons'] = sorted(self.rejection_reasons)
        if self.dependency_info:
            dep_d = self.dependency_info.to_dict()
            dep_d['evidence_ids'] = sorted(dep_d.get('evidence_ids') or [])
            dep_d['evidence_fingerprints'] = sorted(dep_d.get('evidence_fingerprints') or [])
            d['dependency_info'] = dep_d
        return d


@dataclass
class InventoryMatchResult:
    """Result of evaluating an observed endpoint or host against approved API inventories."""
    status: str
    endpoint_url: str = ""
    endpoint_path: str = ""
    endpoint_method: str = ""
    endpoint_host: str = ""
    matched_inventory_id: Optional[int] = None
    inventory_name: str = ""
    inventory_version: str = ""
    spec_type: str = ""
    matched_route_path: str = ""
    matched_http_method: str = ""
    is_deprecated: bool = False
    deprecated_since: Optional[str] = None
    explanation: str = ""
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CorrelationGroup:
    """Group of correlated observations clustered by normalized hostname."""
    group_id: str
    hostname: str
    endpoints: List[str] = field(default_factory=list)
    source_types: List[str] = field(default_factory=list)
    relationships: List[CorrelationRelationship] = field(default_factory=list)
    inventory_matches: List[InventoryMatchResult] = field(default_factory=list)
    conflicts: List[str] = field(default_factory=list)
    dependencies: List[EvidenceDependency] = field(default_factory=list)
    total_evidence_count: int = 0
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d['endpoints'] = sorted(self.endpoints)
        d['source_types'] = sorted(self.source_types)
        d['relationships'] = sorted(
            [r.to_dict() if hasattr(r, 'to_dict') else r for r in self.relationships],
            key=lambda x: (
                x.get('relationship_type', ''),
                x.get('primary_identity', ''),
                x.get('target_identity', ''),
                x.get('relationship_id', ''),
            ),
        )
        d['inventory_matches'] = sorted(
            [im.to_dict() if hasattr(im, 'to_dict') else im for im in self.inventory_matches],
            key=lambda x: (
                x.get('endpoint_host', ''),
                x.get('endpoint_method', ''),
                x.get('endpoint_path', ''),
                x.get('status', ''),
            ),
        )
        d['dependencies'] = sorted(
            [dep.to_dict() if hasattr(dep, 'to_dict') else dep for dep in self.dependencies],
            key=lambda x: (x.get('dependency_type', ''), x.get('shared_artifact_key', '')),
        )
        d['conflicts'] = sorted(set(self.conflicts))
        return d


@dataclass
class EvidenceCorrelationResult:
    """Complete summary of a cross-source evidence correlation execution."""
    scan_id: int
    scan_domain: str
    correlated_at: str
    total_evidence_evaluated: int
    total_endpoints_evaluated: int
    total_relationships_identified: int
    groups: Dict[str, CorrelationGroup] = field(default_factory=dict)
    relationships: List[CorrelationRelationship] = field(default_factory=list)
    inventory_matches: List[InventoryMatchResult] = field(default_factory=list)
    dependencies: List[EvidenceDependency] = field(default_factory=list)
    conflicts: List[str] = field(default_factory=list)
    processing_time_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        ordered_groups = {
            k: self.groups[k].to_dict() if hasattr(self.groups[k], 'to_dict') else self.groups[k]
            for k in sorted(self.groups.keys())
        }
        ordered_relationships = sorted(
            [r.to_dict() if hasattr(r, 'to_dict') else r for r in self.relationships],
            key=lambda x: (
                x.get('relationship_type', ''),
                x.get('primary_identity', ''),
                x.get('target_identity', ''),
                x.get('relationship_id', ''),
            ),
        )
        ordered_inventory_matches = sorted(
            [im.to_dict() if hasattr(im, 'to_dict') else im for im in self.inventory_matches],
            key=lambda x: (
                x.get('endpoint_host', ''),
                x.get('endpoint_method', ''),
                x.get('endpoint_path', ''),
                x.get('status', ''),
            ),
        )
        ordered_dependencies = sorted(
            [dep.to_dict() if hasattr(dep, 'to_dict') else dep for dep in self.dependencies],
            key=lambda x: (x.get('dependency_type', ''), x.get('shared_artifact_key', '')),
        )
        ordered_conflicts = sorted(set(self.conflicts))

        return {
            'scan_id': self.scan_id,
            'scan_domain': self.scan_domain,
            'correlated_at': self.correlated_at,
            'total_evidence_evaluated': self.total_evidence_evaluated,
            'total_endpoints_evaluated': self.total_endpoints_evaluated,
            'total_relationships_identified': self.total_relationships_identified,
            'groups': ordered_groups,
            'relationships': ordered_relationships,
            'inventory_matches': ordered_inventory_matches,
            'dependencies': ordered_dependencies,
            'conflicts': ordered_conflicts,
            'processing_time_ms': self.processing_time_ms,
        }

    def get_correlation_digest(self) -> str:
        """Return deterministic SHA-256 digest over canonical correlation state."""
        return compute_correlation_digest(self.to_dict())

    def to_persisted_dict(
        self,
        *,
        task_id: Optional[str] = None,
        persisted_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Serialize correlation output cleanly for namespaced DB persistence."""
        payload = self.to_dict()
        digest = compute_correlation_digest(payload)
        payload.update({
            'schema_version': CORRELATION_SCHEMA_VERSION,
            'correlation_digest': digest,
            'persisted_at': persisted_at or timezone.now().isoformat(),
            'celery_task_id': task_id,
        })
        return payload


def compute_correlation_digest(payload: Dict[str, Any]) -> str:
    """
    Compute deterministic SHA-256 digest over canonical correlation contents,
    excluding volatile run timestamps and timings.
    """
    canonical_body = {
        'schema_version': payload.get('schema_version', CORRELATION_SCHEMA_VERSION),
        'scan_id': payload.get('scan_id'),
        'scan_domain': payload.get('scan_domain', ''),
        'total_evidence_evaluated': payload.get('total_evidence_evaluated', 0),
        'total_endpoints_evaluated': payload.get('total_endpoints_evaluated', 0),
        'total_relationships_identified': payload.get('total_relationships_identified', 0),
        'groups': payload.get('groups', {}),
        'relationships': payload.get('relationships', []),
        'inventory_matches': payload.get('inventory_matches', []),
        'dependencies': payload.get('dependencies', []),
        'conflicts': payload.get('conflicts', []),
    }
    serialized = json.dumps(canonical_body, sort_keys=True, separators=(',', ':'), default=str)
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()


def make_relationship_id(primary: str, rel_type: str, target: str) -> str:
    """Generate a deterministic 16-character identifier for a relationship."""
    raw = f"{primary}|{rel_type}|{target}".encode('utf-8')
    return hashlib.sha256(raw).hexdigest()[:16]
