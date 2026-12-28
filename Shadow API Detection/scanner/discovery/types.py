"""
ShadowHunter — Discovery Typed Data Contracts (Phase 2.5-A)
===========================================================
Defines typed representations for static JavaScript and HTML API discoveries,
extraction provenance, dynamic route resolution states, and inventory match metadata.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Dict, Any, List


@dataclass
class ExtractionProvenance:
    """Detailed forensic provenance for a discovered candidate."""
    source_type: str                   # 'javascript' | 'html'
    source_identifier: str             # File name, URL, or sensor ID
    line_number: Optional[int] = None  # 1-indexed source line number
    column_number: Optional[int] = None # 1-indexed source column offset
    extraction_technique: str = ''     # e.g., 'fetch_call', 'axios_method', 'form_action', 'data_attribute'
    original_expression: str = ''      # Exact verbatim code snippet / expression
    extractor_version: str = '2.5.0'   # Version of the static extractor
    is_dynamic: bool = False           # True if expression contained template literals/concatenation
    is_unresolved: bool = False        # True if dynamic segments could not be safely resolved
    unresolved_reason: Optional[str] = None # Explanation if unresolved
    is_stale: bool = False             # True if candidate is marked deprecated, stale, or legacy
    stale_reason: Optional[str] = None # Explanation of stale/deprecated status
    confidence: float = 0.85           # Static discovery confidence [0.0, 1.0]


@dataclass
class ExtractedRoute:
    """A normalized candidate API route discovered via static analysis."""
    raw_path: str                      # Raw path before template normalization
    canonical_route: str               # Normalized route template (e.g., '/api/v1/users/{userId}')
    http_method: str = 'UNKNOWN'       # GET, POST, PUT, DELETE, PATCH, or UNKNOWN
    hostname: Optional[str] = None     # Target host if explicitly referenced (absolute URL), else None
    is_absolute_url: bool = False      # True if route was extracted as full URL with host
    is_websocket: bool = False         # True if reference is ws:// or wss:// (kept separate from HTTP APIs)
    api_version: Optional[str] = None  # Detected version string (e.g. 'v1', 'v2', '2025-01')
    version_format: Optional[str] = None # 'semver' | 'major' | 'date'
    query_params: List[str] = field(default_factory=list) # Extracted parameter names from query string
    provenance: Optional[ExtractionProvenance] = None
    raw_metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert extracted route to dictionary representation."""
        prov_dict = {}
        if self.provenance:
            prov_dict = {
                'source_type': self.provenance.source_type,
                'source_identifier': self.provenance.source_identifier,
                'line_number': self.provenance.line_number,
                'column_number': self.provenance.column_number,
                'extraction_technique': self.provenance.extraction_technique,
                'original_expression': self.provenance.original_expression,
                'extractor_version': self.provenance.extractor_version,
                'is_dynamic': self.provenance.is_dynamic,
                'is_unresolved': self.provenance.is_unresolved,
                'unresolved_reason': self.provenance.unresolved_reason,
                'is_stale': self.provenance.is_stale,
                'stale_reason': self.provenance.stale_reason,
                'confidence': self.provenance.confidence,
            }
        return {
            'raw_path': self.raw_path,
            'canonical_route': self.canonical_route,
            'http_method': self.http_method,
            'hostname': self.hostname,
            'is_absolute_url': self.is_absolute_url,
            'is_websocket': self.is_websocket,
            'api_version': self.api_version,
            'version_format': self.version_format,
            'query_params': self.query_params,
            'provenance': prov_dict,
            'raw_metadata': self.raw_metadata,
        }


@dataclass
class InventoryComparisonMetadata:
    """Detailed discovery-to-inventory matching metadata."""
    match_status: str                  # EXACT_MATCH, TEMPLATE_MATCH, METHOD_MISMATCH, HOST_MISMATCH, UNMATCHED_CANDIDATE, COVERAGE_UNAVAILABLE
    inventory_id: Optional[int] = None
    inventory_name: Optional[str] = None
    matched_spec_path: Optional[str] = None
    matched_method: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
