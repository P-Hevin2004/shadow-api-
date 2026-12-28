"""
ShadowHunter — Advanced API Discovery & Extraction Framework (Phase 2.5-A)
========================================================================
Public API surface for static JavaScript and HTML API discovery,
advanced route template normalization, and OpenAPI inventory comparison.
"""

from .types import ExtractedRoute, ExtractionProvenance, InventoryComparisonMetadata
from .normalizer import (
    normalize_route_template,
    normalize_discovery_hostname,
    is_candidate_api_route,
    extract_api_version,
)
from .js_extractor import JavaScriptRouteExtractor
from .html_extractor import HtmlReferenceExtractor
from .inventory_enhancer import InventoryDiscoveryComparator

__all__ = [
    'ExtractedRoute',
    'ExtractionProvenance',
    'InventoryComparisonMetadata',
    'normalize_route_template',
    'normalize_discovery_hostname',
    'is_candidate_api_route',
    'extract_api_version',
    'JavaScriptRouteExtractor',
    'HtmlReferenceExtractor',
    'InventoryDiscoveryComparator',
]
