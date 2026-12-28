"""
ShadowHunter — API Lifecycle Classification Engine
==================================================
Assigns a formal, audit-grade lifecycle category to each discovered endpoint:

    1. REGISTERED_API:
       - Endpoint has been sufficiently verified as active (CONFIRMED_ACTIVE or LIKELY_ACTIVE).
       - Endpoint matches the approved current API inventory by host, normalized path template,
         and HTTP method.
       - Route is not deprecated.
       
    2. SHADOW_API:
       - Endpoint has been sufficiently verified as active.
       - Endpoint does not match the current approved API inventory.
       - There is no verified evidence that it is a previously deprecated or retired route.
       
    3. ZOMBIE_API:
       - Endpoint has been sufficiently verified as active.
       - There is historical inventory or explicit deprecation evidence establishing that the
         endpoint was previously documented and retired/deprecated.
       
    4. UNVERIFIED_CANDIDATE:
       - Endpoint is only historically observed.
       - Endpoint has not been sufficiently verified as active.
       - Inventory baseline is missing.
       - Verification is ambiguous or unavailable.
       - Available evidence is insufficient to establish lifecycle status.

Methodological Principles:
    - A route absent from the current OpenAPI specification must not automatically be classified as Zombie.
    - A historical archive reference alone must not establish that an endpoint is currently active.
    - A deprecated route must not be classified as Zombie if it is no longer active.
    - Endpoints outside the declared host scope of an inventory must not match that inventory.
    - Security severity (Critical, High, Medium, Low) is completely separate from lifecycle status.
"""

import datetime
import re
import json
from typing import Dict, List, Optional, Set, Tuple, Any
from urllib.parse import urlparse
import yaml
from django.db.models import Q

from scanner.models import (
    DiscoveredEndpoint, EndpointEvidence, ApiInventory, InventoryEndpoint, RiskAssessment
)


def normalize_api_route(path: str) -> str:
    """
    Normalizes an API route path for canonical matching against inventory specifications.
    Converts path parameter templates (/users/{id}, /users/:id, /users/123) into /{param}.
    """
    if not path:
        return '/'
    p = path.strip().lower()
    if not p.startswith('/'):
        p = '/' + p
    p = p.rstrip('/')
    if not p:
        return '/'

    # Replace numeric ID segments with generic parameter placeholder
    p = re.sub(r'/\d+(?=/|$)', '/{id}', p)
    # Replace UUID segments with generic parameter placeholder
    p = re.sub(r'/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?=/|$)', '/{id}', p)
    # Replace OpenAPI {param} or Express :param style with canonical {param}
    p = re.sub(r'/\{[^/]+\}', '/{param}', p)
    p = re.sub(r'/:[^/]+', '/{param}', p)
    p = re.sub(r'/\{id\}', '/{param}', p)

    return p


def match_route_against_inventory(
    endpoint_path: str,
    endpoint_method: str,
    inventory_routes: Dict[str, Dict[str, Any]],
    endpoint_host: str = ''
) -> Optional[Dict[str, Any]]:
    """
    Matches an observed route against an inventory index, enforcing strict HTTP method,
    normalized path template, and host scope.
    
    Args:
        endpoint_path: Observed path (e.g., /api/v1/users/42)
        endpoint_method: Observed method (e.g., GET)
        inventory_routes: Dict keyed by (method:normalized_path) -> route_metadata
        endpoint_host: Hostname of the target endpoint (e.g., api.enterprise.internal)
        
    Returns:
        Matched route_metadata or None
    """
    method_norm = (endpoint_method or 'UNKNOWN').upper()
    norm_path = normalize_api_route(endpoint_path)
    target_host = (endpoint_host or '').strip().lower()
    if '://' in target_host:
        target_host = urlparse(target_host).netloc.split(':')[0]
    elif ':' in target_host:
        target_host = target_host.split(':')[0]

    def _host_matches(inv_target_domain: str) -> bool:
        if not inv_target_domain:
            return True  # Global baseline applies to any host
        inv_dom = inv_target_domain.strip().lower()
        if not target_host:
            return True
        return target_host == inv_dom or target_host.endswith('.' + inv_dom)

    # 1. Exact Method + Normalized Path match
    key_exact = f"{method_norm}:{norm_path}"
    if key_exact in inventory_routes:
        meta = inventory_routes[key_exact]
        if _host_matches(meta.get('target_domain', '')):
            return meta

    # 2. Strict Method check: If endpoint method is specified (not UNKNOWN),
    # different methods MUST NOT match! E.g. POST must not match GET.
    if method_norm != 'UNKNOWN':
        return None

    # 3. Path match only if endpoint method is UNKNOWN
    for k, meta in inventory_routes.items():
        _, inv_path = k.split(':', 1)
        if inv_path == norm_path:
            if _host_matches(meta.get('target_domain', '')):
                return meta

    return None


def is_host_in_inventory_scope(
    endpoint_host: str,
    inventory_routes: Dict[str, Dict[str, Any]]
) -> Tuple[bool, Set[str]]:
    """
    Checks whether an endpoint's host falls within the declared scope of any
    available approved inventory baseline.
    
    Rules:
        - If an inventory has a blank target_domain (''), it represents a global baseline
          and applies to any host.
        - If no routes in the inventory declare a non-empty target_domain, the baseline is global.
        - If specific target domains are declared (e.g. 'api.enterprise.test'), an endpoint
          must match the declared host or be a subdomain of the declared scope (e.g. 'v1.api.enterprise.test').
        - An endpoint host outside all declared scopes (e.g. 'auth.enterprise.test' vs 'api.enterprise.test')
          is outside inventory scope and cannot be judged as Shadow without an applicable baseline.
          
    Returns:
        (is_in_scope: bool, covered_scopes: Set[str])
    """
    target_host = (endpoint_host or '').strip().lower()
    if '://' in target_host:
        target_host = urlparse(target_host).netloc.split(':')[0]
    elif ':' in target_host:
        target_host = target_host.split(':')[0]

    declared_scopes = set()
    has_global = False
    for meta in inventory_routes.values():
        dom = meta.get('target_domain', '').strip().lower()
        if not dom:
            has_global = True
        else:
            declared_scopes.add(dom)

    # If global baseline is present, all hosts are in scope
    if has_global:
        return True, declared_scopes

    # If no inventories declare any scope, treat as global
    if not declared_scopes:
        return True, declared_scopes

    # Fail-closed when specific domain scopes exist but endpoint hostname is unknown
    if not target_host:
        return False, declared_scopes

    # Check against declared scopes
    for dom in declared_scopes:
        if target_host == dom or target_host.endswith('.' + dom):
            return True, declared_scopes

    return False, declared_scopes


def classify_endpoint_lifecycle(
    endpoint: DiscoveredEndpoint,
    evidence_records: List[EndpointEvidence],
    registered_inventory: Dict[str, Dict[str, Any]],
    deprecated_catalog: Dict[str, Dict[str, Any]],
    *,
    has_inventory_baseline: bool = True,
    activity_window_days: Optional[int] = None,
    reference_time: Optional[datetime.datetime] = None,
) -> Tuple[str, str]:
    """
    Executes the evidence-backed decision hierarchy for API lifecycle classification,
    delegating 90-day active observation evaluation to ActivityEvaluator.

    Rules:
        - REGISTERED_API: Matches approved current inventory by host, normalized template
          and HTTP method, and is not deprecated.
        - SHADOW_API: Verified active within the activity window, host in scope, absent from
          approved current inventory, and no historical deprecation evidence exists.
        - ZOMBIE_API: Verified active within the activity window, and explicit deprecation or
          retirement evidence exists in current or historical inventory.
        - UNVERIFIED_CANDIDATE: Historical sighting only, outside active window, missing
          observation timestamps, not verified active, out-of-scope host, baseline missing,
          or verification is ambiguous/unavailable.

    Returns:
        (lifecycle_category, human_readable_explanation)
    """
    from scanner.reconciliation.activity_evaluator import ActivityEvaluator, DEFAULT_ACTIVITY_WINDOW_DAYS

    # ── 1. Absence of Baseline Check ─────────────────────────────────
    if not has_inventory_baseline:
        return (
            'UNVERIFIED_CANDIDATE',
            'Retained as UNVERIFIED_CANDIDATE because no approved API inventory specification '
            'has been imported for baseline comparison. Cannot establish whether endpoint is sanctioned or shadow.'
        )

    # ── 2. Endpoint Activity / Verification Analysis (90-day window) ──
    window_days = DEFAULT_ACTIVITY_WINDOW_DAYS if activity_window_days is None else activity_window_days
    act_res = ActivityEvaluator(
        activity_window_days=window_days,
        reference_time=reference_time,
    ).evaluate(endpoint, evidence_records)
    is_confirmed_active = act_res.is_currently_active

    raw_verif = getattr(endpoint, 'verification_status', 'UNVERIFIED')
    verif_status = raw_verif if isinstance(raw_verif, str) else 'UNVERIFIED'
    verif_code = getattr(endpoint, 'response_code', None)
    only_historical = (
        not is_confirmed_active
        and act_res.activity_type == 'HISTORICAL_HTTP_ONLY'
    )

    if is_confirmed_active:
        verif_outcome = f"verified active ({act_res.explanation})"
    elif verif_status == 'INACTIVE':
        code_str = f"HTTP {verif_code}" if isinstance(verif_code, int) else "inactive response"
        verif_outcome = f"confirmed inactive via {code_str}"
    elif verif_status == 'AMBIGUOUS':
        code_str = f"HTTP {verif_code}" if isinstance(verif_code, int) else "ambiguous response"
        verif_outcome = f"ambiguous response ({code_str})"
    else:
        verif_outcome = act_res.explanation

    # ── 3. Host Scope & Inventory Matching ───────────────────────────
    ep_host = getattr(endpoint, 'hostname', '')
    if not isinstance(ep_host, str):
        ep_host = ''

    # Check host scope coverage:
    # An endpoint outside declared inventory scope cannot be judged as Shadow;
    # it remains UNVERIFIED_CANDIDATE unless an applicable baseline covers its host.
    combined_inventory = dict(registered_inventory)
    combined_inventory.update(deprecated_catalog)
    is_in_scope, covered_scopes = is_host_in_inventory_scope(ep_host, combined_inventory)

    if not is_in_scope:
        scopes_str = ', '.join(sorted([s for s in covered_scopes if s])) if covered_scopes else 'none'
        return (
            'UNVERIFIED_CANDIDATE',
            f"Retained as UNVERIFIED_CANDIDATE because hostname '{ep_host}' is outside the declared scope of "
            f"available approved API inventories (available scopes: {scopes_str}). Cannot determine authorization "
            f"status without an applicable inventory baseline for this host."
        )

    reg_match = match_route_against_inventory(endpoint.path, endpoint.http_method, registered_inventory, endpoint_host=ep_host)
    dep_match = match_route_against_inventory(endpoint.path, endpoint.http_method, deprecated_catalog, endpoint_host=ep_host)

    is_spec_deprecated = bool(reg_match and reg_match.get('is_deprecated', False))
    has_deprecation_evidence = is_spec_deprecated or (dep_match is not None)

    inv_name = (reg_match and reg_match.get('inventory_name')) or (dep_match and dep_match.get('inventory_name')) or 'catalog'
    inv_ver = (reg_match and reg_match.get('inventory_version')) or (dep_match and dep_match.get('inventory_version')) or '1.0'
    norm_p = normalize_api_route(endpoint.path)

    # ── 4. Decision Hierarchy ─────────────────────────────────────────

    # Rule 1: REGISTERED_API
    # - Endpoint matches approved current API inventory by host, normalized path, and HTTP method.
    # - Route is not deprecated.
    if reg_match and not is_spec_deprecated:
        activity_phrase = (
            f"was verified as active ({verif_outcome})"
            if is_confirmed_active
            else f"has current activity unverified ({verif_outcome})"
        )
        return (
            'REGISTERED_API',
            f"Classified as REGISTERED_API because the endpoint {activity_phrase}, "
            f"matches approved inventory '{inv_name}' (v{inv_ver}) for host '{ep_host}', "
            f"normalized template '{norm_p}', and HTTP method {endpoint.http_method}, with no deprecation record."
        )

    # Rule 2: ZOMBIE_API
    # - Endpoint has been sufficiently verified as active within the 90-day window.
    # - Explicit historical or current inventory evidence establishes the endpoint was retired/deprecated.
    if is_confirmed_active and has_deprecation_evidence:
        situation = (dep_match and dep_match.get('situation')) or 'A'
        if situation == 'B':
            prior_name = (dep_match and dep_match.get('prior_inventory_name')) or inv_name
            prior_ver = (dep_match and dep_match.get('prior_inventory_version')) or '1.0'
            return (
                'ZOMBIE_API',
                f"Classified as ZOMBIE_API (Situation B: Retired Historical Route) because the endpoint was "
                f"previously documented in inventory '{prior_name}' (v{prior_ver}), is absent or retired in current "
                f"active specification v{inv_ver}, and remains verified active on production infrastructure ({verif_outcome})."
            )
        else:
            return (
                'ZOMBIE_API',
                f"Classified as ZOMBIE_API (Situation A: Currently Deprecated) because the endpoint was "
                f"marked deprecated in inventory '{inv_name}' (v{inv_ver}) and was "
                f"subsequently verified as active ({verif_outcome})."
            )

    # Rule 3: SHADOW_API
    # - Endpoint has been sufficiently verified as active within the 90-day window.
    # - Endpoint belongs to an inventory-covered host.
    # - Endpoint does not match current approved API inventory.
    # - No matching endpoint or deprecation record exists in available versions.
    if is_confirmed_active and not reg_match and not has_deprecation_evidence:
        return (
            'SHADOW_API',
            f"Classified as SHADOW_API (Situation C: Never Documented) because the endpoint was verified as active ({verif_outcome}), "
            f"is absent from all approved API inventories (did not match approved inventory v{inv_ver} for host '{ep_host}'), "
            f"and no historical deprecation record was found in the available current and historical approved API inventory versions."
        )

    # Rule 4: UNVERIFIED_CANDIDATE
    # Any endpoint that is not confirmed active within the 90-day window remains an UNVERIFIED_CANDIDATE.
    # A deprecated route must not be classified as Zombie if it is no longer active!
    # A historical archive reference alone must not establish active status.
    if has_deprecation_evidence:
        return (
            'UNVERIFIED_CANDIDATE',
            f"Retained as UNVERIFIED_CANDIDATE because endpoint was marked deprecated in inventory '{inv_name}' (v{inv_ver}), "
            f"but is not currently confirmed active on the live network ({verif_outcome}). Cannot classify as Zombie."
        )

    if only_historical:
        return (
            'UNVERIFIED_CANDIDATE',
            f"Retained as UNVERIFIED_CANDIDATE because only historical evidence was available ({act_res.explanation}) "
            f"and current endpoint activity within {window_days} days could not be established."
        )

    if verif_status == 'INACTIVE':
        return (
            'UNVERIFIED_CANDIDATE',
            f"Retained as UNVERIFIED_CANDIDATE because endpoint was verified as inactive ({verif_outcome}); "
            f"absent from live production traffic."
        )

    if verif_status == 'AMBIGUOUS':
        return (
            'UNVERIFIED_CANDIDATE',
            f"Retained as UNVERIFIED_CANDIDATE because verification probe returned an ambiguous response ({verif_outcome}); "
            f"genuine route existence remains unconfirmed."
        )

    return (
        'UNVERIFIED_CANDIDATE',
        f"Retained as UNVERIFIED_CANDIDATE because available evidence is insufficient to verify active production presence "
        f"or establish authorization status ({verif_outcome})."
    )


def build_inventory_index(
    scan=None,
    domain: str = ''
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]], bool]:
    """
    Builds in-memory lookup dictionaries for registered and deprecated routes,
    rigorously distinguishing:
      - Situation A: Currently deprecated in active approved specification or deprecation catalog.
      - Situation B: Previously documented in historical specification version and retired/removed.
      - Sanctioned active routes: Documented and non-deprecated in current approved specification.
    
    Checks scan-specific, domain-specific, and global inventories.
    Respects host scope: does NOT match inventories scoped to an unrelated host.
    
    Returns:
        (registered_routes, deprecated_routes, has_inventory)
    """
    target_dom = (domain or (getattr(scan, 'domain', '') if scan else '')).strip().lower()
    if '://' in target_dom:
        target_dom = urlparse(target_dom).netloc.split(':')[0]
    elif ':' in target_dom:
        target_dom = target_dom.split(':')[0]

    inv_filters = Q()
    if scan is not None:
        inv_filters |= Q(scan=scan)
    if target_dom:
        inv_filters |= Q(target_domain__iexact=target_dom)
    inv_filters |= Q(target_domain='', scan__isnull=True)

    # Multi-tenant and administrative baseline policy:
    if scan is not None and getattr(scan, 'user', None) is not None:
        scan_user = scan.user
        if getattr(scan_user, 'is_staff', False) or getattr(scan_user, 'is_superuser', False):
            # Administrators may match their own inventories, scan-specific inventories, or unowned system baselines
            inv_filters &= (Q(user=scan_user) | Q(scan=scan) | Q(user__isnull=True))
        else:
            # Ordinary tenants: strictly match inventories they own or inventories directly linked to their scan
            inv_filters &= (Q(user=scan_user) | Q(scan=scan))

    matched_invs = list(ApiInventory.objects.filter(inv_filters).order_by('-imported_at', '-id'))
    if not matched_invs:
        return {}, {}, False

    has_inv = True
    registered = {}
    deprecated = {}

    active_specs = []
    historical_specs = []
    deprecation_lists = []

    seen_spec_keys = set()
    for inv in matched_invs:
        if inv.spec_type == 'deprecation_list':
            deprecation_lists.append(inv)
        else:
            spec_key = (inv.name.strip().lower(), inv.target_domain.strip().lower())
            if spec_key not in seen_spec_keys:
                seen_spec_keys.add(spec_key)
                active_specs.append(inv)
            else:
                historical_specs.append(inv)

    # 1. Process active specifications
    active_endpoints = InventoryEndpoint.objects.filter(inventory__in=active_specs).select_related('inventory')
    for ep in active_endpoints:
        norm_p = normalize_api_route(ep.path)
        key = f"{ep.http_method.upper()}:{norm_p}"
        meta = {
            'inventory_name': ep.inventory.name,
            'inventory_version': ep.inventory.version,
            'inventory_id': ep.inventory.id,
            'target_domain': ep.inventory.target_domain.lower(),
            'is_deprecated': ep.is_deprecated,
            'situation': 'A' if ep.is_deprecated else 'ACTIVE',
            'deprecated_since': ep.deprecated_since,
            'original_path': ep.path
        }
        if ep.is_deprecated:
            deprecated[key] = meta
        else:
            registered[key] = meta

    # 2. Process historical specifications (Situation B: Previously documented and retired/removed)
    if historical_specs:
        historical_endpoints = InventoryEndpoint.objects.filter(inventory__in=historical_specs).select_related('inventory')
        for ep in historical_endpoints:
            norm_p = normalize_api_route(ep.path)
            key = f"{ep.http_method.upper()}:{norm_p}"
            # Only if not present in active registered routes:
            if key not in registered and key not in deprecated:
                deprecated[key] = {
                    'inventory_name': ep.inventory.name,
                    'inventory_version': ep.inventory.version,
                    'inventory_id': ep.inventory.id,
                    'target_domain': ep.inventory.target_domain.lower(),
                    'is_deprecated': True,
                    'situation': 'B',
                    'prior_inventory_name': ep.inventory.name,
                    'prior_inventory_version': ep.inventory.version,
                    'retired': True,
                    'deprecated_since': ep.deprecated_since,
                    'original_path': ep.path
                }

    # 3. Process deprecation catalogs (Situation A: Explicit deprecation)
    if deprecation_lists:
        dep_endpoints = InventoryEndpoint.objects.filter(inventory__in=deprecation_lists).select_related('inventory')
        for ep in dep_endpoints:
            norm_p = normalize_api_route(ep.path)
            key = f"{ep.http_method.upper()}:{norm_p}"
            deprecated[key] = {
                'inventory_name': ep.inventory.name,
                'inventory_version': ep.inventory.version,
                'inventory_id': ep.inventory.id,
                'target_domain': ep.inventory.target_domain.lower(),
                'is_deprecated': True,
                'situation': 'A',
                'deprecated_since': ep.deprecated_since,
                'original_path': ep.path
            }

    # If inventory exists in DB but has 0 endpoints, it is incomplete and cannot serve as an approved baseline
    has_inv = bool(registered or deprecated)

    return registered, deprecated, has_inv


def extract_domain_from_spec(spec_data: Dict[str, Any]) -> str:
    """Extracts target hostname/domain from OpenAPI 3.x servers or Swagger 2.0 host."""
    # 1. Swagger 2.0 host field
    host = spec_data.get('host', '').strip()
    if host:
        return host.split(':')[0].lower()

    # 2. OpenAPI 3.x servers array
    servers = spec_data.get('servers', [])
    if isinstance(servers, list) and servers:
        first_url = servers[0].get('url', '')
        if first_url and '://' in first_url:
            parsed = urlparse(first_url)
            return (parsed.hostname or '').lower()
        elif first_url and not first_url.startswith('/'):
            return first_url.split('/')[0].split(':')[0].lower()

    return ''


def import_inventory_from_raw(
    raw_content: str,
    inventory_name: str = 'Uploaded Specification',
    target_domain: str = '',
    scan=None,
    version_override: str = '',
    user=None
) -> Tuple[Optional[ApiInventory], Optional[str]]:
    """
    Parses and imports an OpenAPI / Swagger specification from a raw JSON or YAML string.
    Returns (inventory_instance, error_message).
    """
    if not raw_content or not raw_content.strip():
        return None, "Specification content is empty."

    try:
        spec_data = json.loads(raw_content)
    except Exception:
        try:
            spec_data = yaml.safe_load(raw_content)
        except Exception as e:
            return None, f"Failed to parse specification as JSON or YAML: {str(e)}"

    if not isinstance(spec_data, dict):
        return None, "Specification root must be a JSON/YAML object/dictionary."

    is_openapi_3 = 'openapi' in spec_data
    is_swagger_2 = 'swagger' in spec_data
    paths = spec_data.get('paths')

    if not is_openapi_3 and not is_swagger_2:
        return None, "Unrecognized specification format. Missing 'openapi' or 'swagger' root field."

    if not isinstance(paths, dict):
        return None, "Specification must contain a 'paths' dictionary."

    spec_type = 'openapi_v3' if is_openapi_3 else 'swagger_v2'
    spec_version = version_override or spec_data.get('info', {}).get('version', '1.0')
    inferred_domain = target_domain.strip().lower() or extract_domain_from_spec(spec_data)

    owner_user = user
    if owner_user is None and scan is not None and getattr(scan, 'user', None) is not None:
        owner_user = scan.user

    inv = ApiInventory.objects.create(
        user=owner_user,
        scan=scan,
        name=inventory_name.strip() or f"API Inventory v{spec_version}",
        version=spec_version,
        spec_type=spec_type,
        target_domain=inferred_domain,
        raw_content=raw_content
    )

    endpoints_to_create = []
    for path_str, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        for method, op_data in path_item.items():
            if method.lower() not in ('get', 'post', 'put', 'delete', 'patch', 'options', 'head'):
                continue

            is_dep = False
            desc = ''
            if isinstance(op_data, dict):
                is_dep = bool(op_data.get('deprecated', False))
                desc = op_data.get('summary', '') or op_data.get('description', '')

            norm_p = normalize_api_route(path_str)
            endpoints_to_create.append(InventoryEndpoint(
                inventory=inv,
                path=path_str,
                normalized_path=norm_p,
                http_method=method.upper(),
                is_deprecated=is_dep,
                description=desc[:500]
            ))

    if endpoints_to_create:
        InventoryEndpoint.objects.bulk_create(endpoints_to_create)

    inv.endpoint_count = len(endpoints_to_create)
    inv.save(update_fields=['endpoint_count'])

    return inv, None


def compare_inventory_versions(old_inv_id: int, new_inv_id: int, user=None) -> Dict[str, Any]:
    """Compares two imported API inventory versions and returns the diff, enforcing multi-tenant and admin authorization."""
    old_inv = ApiInventory.objects.filter(id=old_inv_id).first()
    new_inv = ApiInventory.objects.filter(id=new_inv_id).first()

    if not old_inv or not new_inv:
        return {'error': 'One or both inventory IDs do not exist.'}

    if user is not None:
        is_admin = getattr(user, 'is_staff', False) or getattr(user, 'is_superuser', False)
        for inv in (old_inv, new_inv):
            if inv.user is None and not is_admin:
                return {'error': 'Unauthorized: Access to unowned system baseline is restricted to administrators.'}
            if inv.user is not None and inv.user != user and not is_admin:
                return {'error': 'Unauthorized: Access to inventory owned by another user is denied.'}

    old_routes = {
        f"{ep.http_method}:{normalize_api_route(ep.path)}": ep
        for ep in old_inv.endpoints.all()
    }
    new_routes = {
        f"{ep.http_method}:{normalize_api_route(ep.path)}": ep
        for ep in new_inv.endpoints.all()
    }

    added = [k for k in new_routes if k not in old_routes]
    removed = [k for k in old_routes if k not in new_routes]
    retained = [k for k in new_routes if k in old_routes]
    newly_deprecated = [
        k for k in retained
        if new_routes[k].is_deprecated and not old_routes[k].is_deprecated
    ]

    return {
        'old_inventory': f"{old_inv.name} v{old_inv.version}",
        'new_inventory': f"{new_inv.name} v{new_inv.version}",
        'added_count': len(added),
        'removed_count': len(removed),
        'retained_count': len(retained),
        'newly_deprecated_count': len(newly_deprecated),
        'added_routes': added,
        'removed_routes': removed,
        'newly_deprecated_routes': newly_deprecated
    }


def preview_reclassify_scan_endpoints(
    scan,
    *,
    activity_window_days: Optional[int] = None,
    reference_time: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """
    Simulates lifecycle reclassification for all endpoints in a scan using
    LifecycleReconciliationEngine WITHOUT persisting changes to the database.
    Provides a preview for UI and analyst review before applying changes.
    """
    from scanner.correlation import InventoryCorrelationMatcher
    from scanner.reconciliation import LifecycleReconciliationEngine
    from scanner.reconciliation.activity_evaluator import DEFAULT_ACTIVITY_WINDOW_DAYS

    scan_user = getattr(scan, 'user', None)
    window_days = DEFAULT_ACTIVITY_WINDOW_DAYS if activity_window_days is None else activity_window_days
    summary = LifecycleReconciliationEngine.reconcile_scan(
        scan_id=scan.id,
        user=scan_user,
        persist=False,
        activity_window_days=window_days,
        reference_time=reference_time,
        run_correlation=True,
    )

    matcher = InventoryCorrelationMatcher.from_scan(scan=scan, user=scan_user)
    has_inv = bool(matcher.inventories) and any(matcher.endpoints_by_inv.values())
    current_cats = dict(
        DiscoveredEndpoint.objects.filter(scan=scan).values_list('id', 'risk__lifecycle_category')
    )

    preview_items = [
        {
            'endpoint_id': res.endpoint_id,
            'path': res.endpoint_path,
            'method': res.endpoint_method,
            'current_category': current_cats.get(res.endpoint_id) or 'UNVERIFIED_CANDIDATE',
            'new_category': res.lifecycle_category,
            'explanation': res.explanation,
        }
        for res in summary.reconciled_results
    ]

    return {
        'counts': summary.counts,
        'total_endpoints': summary.total_endpoints,
        'has_inventory_baseline': has_inv,
        'preview_items': preview_items,
    }


def reclassify_scan_endpoints(
    scan,
    *,
    activity_window_days: Optional[int] = None,
    reference_time: Optional[datetime.datetime] = None,
) -> Dict[str, int]:
    """
    Re-evaluates lifecycle classification for all endpoints in a scan
    using LifecycleReconciliationEngine and persists decisions atomically.
    """
    from scanner.reconciliation import LifecycleReconciliationEngine
    from scanner.reconciliation.activity_evaluator import DEFAULT_ACTIVITY_WINDOW_DAYS

    window_days = DEFAULT_ACTIVITY_WINDOW_DAYS if activity_window_days is None else activity_window_days
    summary = LifecycleReconciliationEngine.reconcile_scan(
        scan_id=scan.id,
        user=getattr(scan, 'user', None),
        persist=True,
        activity_window_days=window_days,
        reference_time=reference_time,
        run_correlation=True,
    )
    return summary.counts
