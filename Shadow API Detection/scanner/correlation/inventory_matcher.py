"""
ShadowHunter — Approved API Inventory Matching Service (Phase 2.3-A)
===================================================================
Matches discovered endpoints and hostnames against registered API specifications
(OpenAPI v3, Swagger v2, manual inventories, and deprecation catalogs).

Correlates:
- INVENTORY_EXACT_MATCH: Route and method match active approved specification.
- INVENTORY_PATH_UNLISTED: Host is in approved scope, but path/method is uncataloged.
- INVENTORY_HISTORICAL_MATCH: Route matches historical snapshot or deprecation catalog.
- INVENTORY_OUT_OF_SCOPE: Hostname is outside the inventory's declared domain scope.
- INVENTORY_UNAVAILABLE: No inventory baseline exists for the target scope.
- INVENTORY_NO_MATCH: Inventory exists but host/route does not match.

METHODOLOGICAL GUARD:
This service implements CORRELATION ONLY. It does NOT classify endpoints as
Shadow or Zombie. Lifecycle reconciliation is strictly deferred to Phase 2.3-B.
"""

import datetime
from typing import List, Dict, Optional, Any, Tuple
from urllib.parse import urlparse

from django.utils import timezone
from scanner.models import ApiInventory, InventoryEndpoint, DiscoveredEndpoint, ScanTarget
from scanner.modules.endpoint_classifier import normalize_api_route
from .types import RelationshipType, MatchMethod, InventoryMatchResult
from .normalizer import normalize_correlation_hostname, extract_pure_hostname


def match_host_scope(target_host: str, inventory_domain: str) -> bool:
    """
    Evaluates whether target_host falls within inventory_domain scope.
    If inventory_domain is empty, it is considered a global baseline.
    """
    if not inventory_domain:
        return True  # Global specification

    norm_target = extract_pure_hostname(target_host)
    norm_inv = extract_pure_hostname(inventory_domain)

    if not norm_target or not norm_inv:
        return False

    return norm_target == norm_inv or norm_target.endswith("." + norm_inv)


class InventoryCorrelationMatcher:
    """
    Evaluates discovered endpoints and host observations against approved
    API inventories with strict tenant scoping and provenance preservation.
    """

    def __init__(self, inventories: List[ApiInventory]):
        self.inventories = inventories
        self._build_index()

    def _build_index(self):
        """Build in-memory lookup index for fast $O(1)$ matching."""
        # Key: (inventory_id, method, normalized_path) -> InventoryEndpoint
        self.endpoint_index: Dict[Tuple[int, str, str], InventoryEndpoint] = {}
        # Key: inventory_id -> List[InventoryEndpoint]
        self.endpoints_by_inv: Dict[int, List[InventoryEndpoint]] = {}
        # Active vs Deprecated/Historical inventories (ordered newest first)
        self.active_inventories: List[ApiInventory] = []
        self.historical_inventories: List[ApiInventory] = []

        def _inv_sort_key(inv: ApiInventory):
            imp = getattr(inv, 'imported_at', None)
            if isinstance(imp, datetime.datetime):
                imp_utc = (
                    timezone.make_aware(imp, datetime.timezone.utc)
                    if timezone.is_naive(imp)
                    else imp.astimezone(datetime.timezone.utc)
                )
            else:
                imp_utc = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
            return (imp_utc, getattr(inv, 'id', 0) or 0)

        sorted_inventories = sorted(self.inventories, key=_inv_sort_key, reverse=True)
        seen_spec_keys = set()

        for inv in sorted_inventories:
            if inv.spec_type == 'deprecation_list':
                self.historical_inventories.append(inv)
            else:
                spec_key = (
                    (getattr(inv, 'name', '') or '').strip().lower(),
                    (getattr(inv, 'target_domain', '') or '').strip().lower(),
                )
                if spec_key not in seen_spec_keys:
                    seen_spec_keys.add(spec_key)
                    self.active_inventories.append(inv)
                else:
                    # Situation B: older snapshot of the same specification removed or retired legacy routes
                    self.historical_inventories.append(inv)

            endpoints = list(inv.endpoints.all())
            self.endpoints_by_inv[inv.id] = endpoints
            for ep in endpoints:
                norm_p = normalize_api_route(ep.normalized_path or ep.path)
                m = (ep.http_method or 'UNKNOWN').upper()
                self.endpoint_index[(inv.id, m, norm_p)] = ep

    @classmethod
    def from_scan(cls, scan: ScanTarget, user=None) -> 'InventoryCorrelationMatcher':
        """Construct matcher enforcing multi-tenant & staff Option B inventory scoping."""
        target_user = user or getattr(scan, 'user', None)
        is_admin = bool(
            target_user
            and (getattr(target_user, 'is_staff', False) or getattr(target_user, 'is_superuser', False))
        )

        if target_user is not None:
            if is_admin:
                query = ApiInventory.objects.filter(user=target_user) | ApiInventory.objects.filter(user__isnull=True)
            else:
                query = ApiInventory.objects.filter(user=target_user)
        else:
            query = ApiInventory.objects.filter(user__isnull=True)

        if hasattr(scan, 'inventories'):
            query = query | scan.inventories.all()

        inventories = list(
            query.distinct().order_by('-imported_at', '-id').prefetch_related('endpoints')
        )
        return cls(inventories=inventories)

    def match_endpoint(
        self,
        endpoint_url: str,
        endpoint_path: str,
        endpoint_method: str,
        endpoint_host: str = ""
    ) -> InventoryMatchResult:
        """
        Match an endpoint against loaded specifications.
        """
        host = normalize_correlation_hostname(endpoint_host)
        if not host and endpoint_url:
            try:
                host = extract_pure_hostname(urlparse(endpoint_url).netloc)
            except Exception:
                pass

        norm_path = normalize_api_route(endpoint_path)
        method_norm = (endpoint_method or 'UNKNOWN').upper()

        # 1. Check if any inventories exist
        if not self.inventories:
            return InventoryMatchResult(
                status=RelationshipType.INVENTORY_UNAVAILABLE.value,
                endpoint_url=endpoint_url,
                endpoint_path=endpoint_path,
                endpoint_method=method_norm,
                endpoint_host=host,
                explanation="No approved API inventories available for matching baseline."
            )

        # 2. Check host scope across all inventories
        in_scope_active = [
            inv for inv in self.active_inventories
            if match_host_scope(host, inv.target_domain)
        ]
        in_scope_historical = [
            inv for inv in self.historical_inventories
            if match_host_scope(host, inv.target_domain)
        ]

        if not in_scope_active and not in_scope_historical:
            # Check if any inventory had a declared target_domain that host did not match
            declared_domains = [inv.target_domain for inv in self.inventories if inv.target_domain]
            return InventoryMatchResult(
                status=RelationshipType.INVENTORY_OUT_OF_SCOPE.value,
                endpoint_url=endpoint_url,
                endpoint_path=endpoint_path,
                endpoint_method=method_norm,
                endpoint_host=host,
                explanation=f"Hostname '{host}' is outside declared inventory scope ({', '.join(declared_domains) or 'none'}).",
                attributes={'declared_scopes': declared_domains}
            )

        # 3. Check for Active Specification Match (non-deprecated active match takes precedence over deprecated)
        deprecated_active_match: Optional[InventoryMatchResult] = None
        for inv in in_scope_active:
            key = (inv.id, method_norm, norm_path)
            matched_ep = self.endpoint_index.get(key)

            # Method wildcard fallback if endpoint method is UNKNOWN
            if matched_ep is None and method_norm == 'UNKNOWN':
                for candidate_ep in self.endpoints_by_inv.get(inv.id, []):
                    if normalize_api_route(candidate_ep.normalized_path or candidate_ep.path) == norm_path:
                        matched_ep = candidate_ep
                        if not candidate_ep.is_deprecated:
                            break

            if matched_ep is not None:
                if matched_ep.is_deprecated:
                    if deprecated_active_match is None:
                        deprecated_active_match = InventoryMatchResult(
                            status=RelationshipType.INVENTORY_HISTORICAL_MATCH.value,
                            endpoint_url=endpoint_url,
                            endpoint_path=endpoint_path,
                            endpoint_method=method_norm,
                            endpoint_host=host,
                            matched_inventory_id=inv.id,
                            inventory_name=inv.name,
                            inventory_version=inv.version,
                            spec_type=inv.spec_type,
                            matched_route_path=matched_ep.path,
                            matched_http_method=matched_ep.http_method,
                            is_deprecated=True,
                            deprecated_since=matched_ep.deprecated_since.isoformat() if matched_ep.deprecated_since else None,
                            explanation=f"Route matches deprecated entry in approved inventory '{inv.name}' v{inv.version}.",
                            attributes={'target_domain': inv.target_domain, 'situation': 'A'},
                        )
                else:
                    return InventoryMatchResult(
                        status=RelationshipType.INVENTORY_EXACT_MATCH.value,
                        endpoint_url=endpoint_url,
                        endpoint_path=endpoint_path,
                        endpoint_method=method_norm,
                        endpoint_host=host,
                        matched_inventory_id=inv.id,
                        inventory_name=inv.name,
                        inventory_version=inv.version,
                        spec_type=inv.spec_type,
                        matched_route_path=matched_ep.path,
                        matched_http_method=matched_ep.http_method,
                        is_deprecated=False,
                        explanation=f"Exact route match in approved inventory '{inv.name}' v{inv.version} ({inv.spec_type}).",
                        attributes={'target_domain': inv.target_domain}
                    )

        if deprecated_active_match is not None:
            return deprecated_active_match

        # 4. Check for Historical / Deprecation Catalog Match
        for inv in in_scope_historical:
            key = (inv.id, method_norm, norm_path)
            matched_ep = self.endpoint_index.get(key)
            if matched_ep is None and method_norm == 'UNKNOWN':
                for candidate_ep in self.endpoints_by_inv.get(inv.id, []):
                    if normalize_api_route(candidate_ep.normalized_path or candidate_ep.path) == norm_path:
                        matched_ep = candidate_ep
                        break
            if matched_ep is not None:
                situation = 'B' if inv.spec_type != 'deprecation_list' else 'A'
                return InventoryMatchResult(
                    status=RelationshipType.INVENTORY_HISTORICAL_MATCH.value,
                    endpoint_url=endpoint_url,
                    endpoint_path=endpoint_path,
                    endpoint_method=method_norm,
                    endpoint_host=host,
                    matched_inventory_id=inv.id,
                    inventory_name=inv.name,
                    inventory_version=inv.version,
                    spec_type=inv.spec_type,
                    matched_route_path=matched_ep.path,
                    matched_http_method=matched_ep.http_method,
                    is_deprecated=True,
                    deprecated_since=matched_ep.deprecated_since.isoformat() if matched_ep.deprecated_since else None,
                    explanation=f"Route matched in historical inventory/deprecation catalog '{inv.name}' v{inv.version}.",
                    attributes={'target_domain': inv.target_domain, 'situation': situation},
                )

        # 5. Host is in scope of an inventory, but the path is not cataloged
        primary_inv = in_scope_active[0] if in_scope_active else in_scope_historical[0]
        return InventoryMatchResult(
            status=RelationshipType.INVENTORY_PATH_UNLISTED.value,
            endpoint_url=endpoint_url,
            endpoint_path=endpoint_path,
            endpoint_method=method_norm,
            endpoint_host=host,
            matched_inventory_id=primary_inv.id,
            inventory_name=primary_inv.name,
            inventory_version=primary_inv.version,
            spec_type=primary_inv.spec_type,
            explanation=f"Hostname '{host}' is covered by inventory '{primary_inv.name}' v{primary_inv.version}, but path '{norm_path}' [{method_norm}] is unlisted.",
            attributes={'target_domain': primary_inv.target_domain}
        )
