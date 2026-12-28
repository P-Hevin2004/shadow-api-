"""
ShadowHunter — Discovery-to-Inventory Comparison Enhancer (Phase 2.5-A)
======================================================================
Provides granular discovery-to-inventory matching metadata (exact match,
template match, method mismatch, host mismatch, unmatched candidate,
coverage unavailable) without modifying frozen lifecycle classification rules.
"""

from __future__ import annotations
from typing import Optional, Dict, Any, List, TYPE_CHECKING
if TYPE_CHECKING:
    from scanner.models import ApiInventory, InventoryEndpoint
from scanner.correlation.inventory_matcher import match_host_scope
from scanner.modules.endpoint_classifier import normalize_api_route
from .types import ExtractedRoute, InventoryComparisonMetadata


class InventoryDiscoveryComparator:
    """
    Evaluates statically discovered API candidates against approved OpenAPI inventories
    and generates non-classifying diagnostic comparison metadata.
    """

    def __init__(self, inventories: List[ApiInventory]):
        self.inventories = inventories
        self._build_index()

    def _build_index(self):
        """Build path template and method indices."""
        # Mapping: (inv_id, method, canonical_template) -> InventoryEndpoint
        self.exact_index: Dict[tuple, InventoryEndpoint] = {}
        # Mapping: (inv_id, canonical_template) -> List[InventoryEndpoint]
        self.template_index: Dict[tuple, List[InventoryEndpoint]] = {}
        self.in_scope_domains = [inv.target_domain for inv in self.inventories if inv.target_domain]

        for inv in self.inventories:
            for ep in inv.endpoints.all():
                raw_p = ep.normalized_path or ep.path
                norm_p = normalize_api_route(raw_p)
                m = (ep.http_method or 'UNKNOWN').upper()

                self.exact_index[(inv.id, m, norm_p)] = ep
                self.template_index.setdefault((inv.id, norm_p), []).append(ep)

    def compare_route(
        self,
        route: ExtractedRoute,
        target_domain: str = ''
    ) -> InventoryComparisonMetadata:
        """
        Compare an extracted candidate route against loaded OpenAPI inventories.

        Possible match states:
        - COVERAGE_UNAVAILABLE: No inventory exists covering the target scope.
        - HOST_MISMATCH: Inventory exists but target host is outside its declared scope.
        - EXACT_MATCH: Route template and HTTP method match an approved spec.
        - TEMPLATE_MATCH: Parameterized path matches with identical HTTP method.
        - METHOD_MISMATCH: Path exists in inventory, but the HTTP method is unlisted.
        - UNMATCHED_CANDIDATE: Host is in scope, but path is absent from all specs.
        """
        effective_host = route.hostname or target_domain

        # 1. Check if any inventories exist at all
        if not self.inventories:
            return InventoryComparisonMetadata(
                match_status='COVERAGE_UNAVAILABLE',
                details={'reason': 'No API inventories configured for tenant'}
            )

        # 2. Check host scope coverage
        scoped_inventories = [
            inv for inv in self.inventories
            if match_host_scope(effective_host, inv.target_domain)
        ]

        if not scoped_inventories:
            # Check if any global inventory exists
            global_invs = [inv for inv in self.inventories if not inv.target_domain]
            if global_invs:
                scoped_inventories = global_invs
            else:
                return InventoryComparisonMetadata(
                    match_status='HOST_MISMATCH',
                    details={
                        'effective_host': effective_host,
                        'available_domains': self.in_scope_domains,
                        'reason': f"Host '{effective_host}' outside inventory scope"
                    }
                )

        candidate_norm = normalize_api_route(route.canonical_route)
        candidate_method = (route.http_method or 'UNKNOWN').upper()

        # 3. Check for EXACT_MATCH or TEMPLATE_MATCH
        for inv in scoped_inventories:
            # Check exact match on (inv.id, method, template)
            if (inv.id, candidate_method, candidate_norm) in self.exact_index:
                matched_ep = self.exact_index[(inv.id, candidate_method, candidate_norm)]
                is_template = '{' in (matched_ep.path or '') or '{' in route.canonical_route
                return InventoryComparisonMetadata(
                    match_status='TEMPLATE_MATCH' if is_template else 'EXACT_MATCH',
                    inventory_id=inv.id,
                    inventory_name=inv.name,
                    matched_spec_path=matched_ep.path,
                    matched_method=matched_ep.http_method,
                    details={
                        'spec_type': inv.spec_type,
                        'is_parameterized': is_template,
                        'normalized_template': candidate_norm
                    }
                )

        # 4. Check for METHOD_MISMATCH
        for inv in scoped_inventories:
            if (inv.id, candidate_norm) in self.template_index:
                matched_eps = self.template_index[(inv.id, candidate_norm)]
                available_methods = [ep.http_method for ep in matched_eps]
                return InventoryComparisonMetadata(
                    match_status='METHOD_MISMATCH',
                    inventory_id=inv.id,
                    inventory_name=inv.name,
                    matched_spec_path=matched_eps[0].path,
                    matched_method=candidate_method,
                    details={
                        'allowed_methods': available_methods,
                        'attempted_method': candidate_method,
                        'reason': f"Route exists in spec, but method {candidate_method} not listed in {available_methods}"
                    }
                )

        # 5. Host is in scope, but route is not in any inventory -> UNMATCHED_CANDIDATE
        return InventoryComparisonMetadata(
            match_status='UNMATCHED_CANDIDATE',
            inventory_id=scoped_inventories[0].id,
            inventory_name=scoped_inventories[0].name,
            details={
                'effective_host': effective_host,
                'candidate_route': route.canonical_route,
                'normalized_template': candidate_norm,
                'reason': 'Host in scope, but path not registered in approved inventory'
            }
        )
