"""
ShadowHunter — Unified Evidence Schemas
========================================
Defines the normalized evidence contract, ingestion summary, and serialization
structures for all discovery connectors and ingestion pipelines.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone as dt_timezone
from typing import Optional, Dict, Any, List

from django.utils import timezone
from .exceptions import SchemaValidationError


# Prohibited credential patterns for security enforcement
CREDENTIAL_KEY_PATTERN = re.compile(
    r'(?i)(password|passwd|secret|token|api[_-]?key|bearer|auth|authorization|cookie|session|jwt|credential)'
)


@dataclass
class EvidenceRecord:
    """
    Standard normalized evidence representation contract.
    
    Guarantees consistent schema across all discovery connectors (access logs,
    HAR, PCAP, DNS, CT logs, Wayback, and OpenAPI specifications).
    """
    # Core Identification
    source_type: str                     # e.g., 'server_log', 'wayback', 'javascript', 'ct_logs', 'har', 'pcap'
    source_identifier: str               # Unique source identifier (file name, sensor ID, collector run ID)
    scan_id: int                         # ScanTarget foreign key ID
    hostname: str                        # Target host / domain (e.g., 'api.example.com')
    path: str                            # Raw or relative endpoint path (e.g., '/api/v1/users')
    http_method: str = 'GET'             # HTTP verb (GET, POST, PUT, DELETE, PATCH, etc.)
    
    # URL & Path Normalization
    url: Optional[str] = None            # Full URL if available
    normalized_path: Optional[str] = None # Lowercased, stripped, deduplicated path
    
    # Observation & Telemetry Attributes
    status_code: Optional[int] = None    # HTTP response status code (None = unprobed/unknown)
    observed_at: Optional[datetime] = None # Timestamp when source observed this traffic/route
    first_observed_at: Optional[datetime] = None # Earliest sighting in batch/aggregate
    last_observed_at: Optional[datetime] = None  # Most recent sighting in batch/aggregate
    observation_count: int = 1           # Frequency of sightings in telemetry window
    
    # Contextual Metadata & Indicators
    auth_metadata: Dict[str, Any] = field(default_factory=dict)     # Non-sensitive auth metadata
    data_sensitivity: Dict[str, Any] = field(default_factory=dict)  # Sensitivity indicators (PII, etc.)
    source_reliability: float = 0.80                                # Reliability weight alpha_i in [0.0, 1.0]
    evidence_type: str = 'traffic_activity'                         # route_discovery, host_discovery, etc.
    
    # Provenance & Source Tracing
    provenance: Dict[str, Any] = field(default_factory=dict)        # Detailed upstream provenance chain
    raw_metadata: Dict[str, Any] = field(default_factory=dict)      # Controlled, non-sensitive context
    
    # Verification & Quality State
    verification_status: str = 'UNCHECKED'                          # UNCHECKED, ACTIVE_2XX, ACTIVE_4XX, etc.
    query_status: str = 'SUCCESS_WITH_RESULTS'                      # SUCCESS_WITH_RESULTS, SUCCESS_NO_RESULTS, etc.
    
    # Explicit Negative vs Unavailable States
    is_active: Optional[bool] = None     # None = unobserved/unknown, True = active, False = confirmed inactive

    def __post_init__(self):
        """Sanitize, normalize defaults, and enforce contract invariants."""
        # Normalize HTTP Method
        if self.http_method:
            self.http_method = self.http_method.strip().upper()
        else:
            self.http_method = 'UNKNOWN'

        # Default normalized path if omitted
        if not self.normalized_path and self.path:
            p = self.path.lower().strip()
            p = p.split('?')[0].split('#')[0]
            p = re.sub(r'/+', '/', p)
            if not p.startswith('/'):
                p = '/' + p
            if len(p) > 1 and p.endswith('/'):
                p = p.rstrip('/')
            self.normalized_path = p

        # Normalize timezone to UTC if provided
        if self.observed_at and hasattr(self.observed_at, 'tzinfo'):
            if self.observed_at.tzinfo is None:
                self.observed_at = timezone.make_aware(self.observed_at, dt_timezone.utc)
            else:
                self.observed_at = self.observed_at.astimezone(dt_timezone.utc)

        if not self.first_observed_at:
            self.first_observed_at = self.observed_at
        elif hasattr(self.first_observed_at, 'tzinfo'):
            if self.first_observed_at.tzinfo is None:
                self.first_observed_at = timezone.make_aware(self.first_observed_at, dt_timezone.utc)
            else:
                self.first_observed_at = self.first_observed_at.astimezone(dt_timezone.utc)

        if not self.last_observed_at:
            self.last_observed_at = self.observed_at
        elif hasattr(self.last_observed_at, 'tzinfo'):
            if self.last_observed_at.tzinfo is None:
                self.last_observed_at = timezone.make_aware(self.last_observed_at, dt_timezone.utc)
            else:
                self.last_observed_at = self.last_observed_at.astimezone(dt_timezone.utc)

        # Validate security and schema
        self.validate()

    def validate(self):
        """Strict validation of schema fields and security invariants."""
        if not self.source_type or not isinstance(self.source_type, str):
            raise SchemaValidationError("EvidenceRecord requires non-empty string 'source_type'")
        if not self.source_identifier or not isinstance(self.source_identifier, str):
            raise SchemaValidationError("EvidenceRecord requires non-empty string 'source_identifier'")
        if not self.scan_id or not isinstance(self.scan_id, int) or self.scan_id <= 0:
            raise SchemaValidationError("EvidenceRecord requires positive integer 'scan_id'")
        if not self.hostname or not isinstance(self.hostname, str):
            raise SchemaValidationError("EvidenceRecord requires non-empty string 'hostname'")
        if not self.path or not isinstance(self.path, str):
            raise SchemaValidationError("EvidenceRecord requires non-empty string 'path'")

        # Range check on source reliability
        if not (0.0 <= self.source_reliability <= 1.0):
            raise SchemaValidationError(f"source_reliability must be in [0.0, 1.0], got {self.source_reliability}")

        # Range check on status code if present
        if self.status_code is not None:
            if not isinstance(self.status_code, int) or not (100 <= self.status_code <= 599):
                raise SchemaValidationError(f"Invalid HTTP status_code: {self.status_code}")

        # Security Check: Ensure NO raw credentials exist in metadata dicts
        self._assert_no_raw_credentials("raw_metadata", self.raw_metadata)
        self._assert_no_raw_credentials("auth_metadata", self.auth_metadata)
        self._assert_no_raw_credentials("provenance", self.provenance)

    def _assert_no_raw_credentials(self, dict_name: str, data: Dict[str, Any]):
        """Reject records attempting to store raw secrets, passwords, or bearer tokens."""
        if not isinstance(data, dict):
            return
        for k, v in data.items():
            if CREDENTIAL_KEY_PATTERN.search(str(k)):
                # If key matches a credential pattern, value must not contain live secret data
                if isinstance(v, str) and not v.startswith('***') and not v.startswith('sha256:'):
                    # Permitted metadata keys: auth_type, auth_present, auth_required, scopes
                    if str(k).lower() in ('auth_type', 'auth_present', 'auth_required', 'scopes', 'has_auth'):
                        continue
                    raise SchemaValidationError(
                        f"Security Violation: Sensitive credential key '{k}' detected in {dict_name}. "
                        "Raw credentials, tokens, and cookies must be redacted before ingestion."
                    )
            if isinstance(v, dict):
                self._assert_no_raw_credentials(f"{dict_name}.{k}", v)

    @property
    def fingerprint(self) -> str:
        """
        Deterministic SHA-256 fingerprint for deduplication.
        
        Uses canonical JSON array serialization to eliminate delimiter injection
        ambiguity and ensures ISO 8601 UTC timestamp precision.
        """
        obs_str = ''
        if self.observed_at:
            dt = self.observed_at
            if dt.tzinfo is None:
                dt = timezone.make_aware(dt, dt_timezone.utc)
            else:
                dt = dt.astimezone(dt_timezone.utc)
            if dt.microsecond:
                obs_str = dt.strftime('%Y-%m-%dT%H:%M:%S.%fZ')
            else:
                obs_str = dt.strftime('%Y-%m-%dT%H:%M:%SZ')

        canonical_tuple = (
            self.scan_id,
            self.source_type,
            self.source_identifier,
            self.hostname.lower(),
            self.http_method,
            self.normalized_path,
            obs_str,
        )
        key = json.dumps(canonical_tuple, separators=(',', ':'), ensure_ascii=True)
        return hashlib.sha256(key.encode('utf-8')).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        """Serialize record to JSON-safe dictionary for Celery or logging."""
        d = asdict(self)
        if self.observed_at:
            d['observed_at'] = self.observed_at.isoformat()
        if self.first_observed_at:
            d['first_observed_at'] = self.first_observed_at.isoformat()
        if self.last_observed_at:
            d['last_observed_at'] = self.last_observed_at.isoformat()
        d['fingerprint'] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'EvidenceRecord':
        """Deserialize record from dictionary with date parsing."""
        clean = dict(data)
        clean.pop('fingerprint', None)
        for date_key in ('observed_at', 'first_observed_at', 'last_observed_at'):
            if clean.get(date_key) and isinstance(clean[date_key], str):
                from django.utils.dateparse import parse_datetime
                parsed_dt = parse_datetime(clean[date_key])
                if parsed_dt is None:
                    try:
                        import dateutil.parser
                        parsed_dt = dateutil.parser.parse(clean[date_key])
                    except Exception:
                        parsed_dt = None
                clean[date_key] = parsed_dt
        return cls(**clean)


@dataclass
class IngestionSummary:
    """Summary metrics of an evidence ingestion operation."""
    scan_id: int
    connector_id: str
    total_received: int = 0
    endpoints_created: int = 0
    endpoints_updated: int = 0
    evidence_records_created: int = 0
    duplicate_evidence_skipped: int = 0
    invalid_records_rejected: int = 0
    errors: List[str] = field(default_factory=list)
    started_at: datetime = field(default_factory=timezone.now)
    completed_at: Optional[datetime] = None

    @property
    def duration_seconds(self) -> float:
        if self.completed_at and self.started_at:
            return round((self.completed_at - self.started_at).total_seconds(), 4)
        return 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            'scan_id': self.scan_id,
            'connector_id': self.connector_id,
            'total_received': self.total_received,
            'endpoints_created': self.endpoints_created,
            'endpoints_updated': self.endpoints_updated,
            'evidence_records_created': self.evidence_records_created,
            'duplicate_evidence_skipped': self.duplicate_evidence_skipped,
            'invalid_records_rejected': self.invalid_records_rejected,
            'errors_count': len(self.errors),
            'errors': self.errors[:50],  # Bounded error list
            'started_at': self.started_at.isoformat(),
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'duration_seconds': self.duration_seconds,
        }


@dataclass
class IngestionBatchResult:
    """High-level result of a connector processing run."""
    success: bool
    connector_id: str
    records_extracted: int
    summary: IngestionSummary
    errors: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'success': self.success,
            'connector_id': self.connector_id,
            'records_extracted': self.records_extracted,
            'summary': self.summary.to_dict(),
            'errors': self.errors,
        }

