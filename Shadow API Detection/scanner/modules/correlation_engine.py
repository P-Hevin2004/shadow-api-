"""
ShadowHunter - Evidence Correlation Engine (Phase 5)
=====================================================
Cross-references findings from all scanning modules AND passive server
log data to identify high-confidence Shadow APIs.

This is the core academic contribution of the dissertation (Semester 3).

Evidence Correlation Logic:
    - Endpoint in Server Logs but NOT in OSINT  → Internal Shadow API (High Confidence)
    - Endpoint in OSINT but NOT in Server Logs  → Exposed but inactive (Medium Confidence)
    - Endpoint in BOTH OSINT AND Server Logs    → Highly Exposed Active Shadow API (Critical)

Confidence Scoring (multi-factor):
    - Found in 1 source  → Low Confidence   (20-40)
    - Found in 2 sources → Medium Confidence (40-65)
    - Found in 3+ sources → High Confidence  (65-85)
    - Confirmed in server logs + OSINT        → Critical Confidence (85-100)

OWASP API Security Top 10 (2023) Mapping:
    Each endpoint is mapped to the most relevant OWASP category based on
    path keywords, HTTP method, and behavioral signals.

Changes from Semester 2:
    - Now imports and cross-references ServerLogEntry data
    - Outputs confidence_score and owasp_category to RiskAssessment
    - Retains all original verification logic (HEAD requests, etc.)
"""

import logging
import time
import requests
import re
import hashlib
from urllib.parse import urlparse
from django.db import transaction
from django.utils import timezone

import threading
from scanner.connectors.exceptions import SecurityViolationError
from scanner.models import (
    DiscoveredEndpoint, ServerLogEntry, ScanLog, EndpointEvidence, ScanSourceRun, ScanTarget
)
from scanner.modules.evidence_quality import evaluate_evidence_quality, compute_corroboration
from scanner.modules.http_client import (
    create_session, robust_head
)
from scanner.modules.endpoint_verifier import probe_endpoint_safely, evaluate_http_response
from scanner.utils.network import is_safe_target_destination


# ─── OWASP API Security Top 10 (2023) Mapping Rules ──────────────────────────

OWASP_RULES = [
    {
        'code': 'API1:2023',
        'name': 'Broken Object Level Authorization (BOLA)',
        'keywords': ['user', 'account', 'profile', 'order', 'invoice', 'document',
                     'record', 'item', 'resource'],
        'patterns': [r'/\d+', r'/[a-f0-9-]{36}'],  # numeric IDs, UUIDs
    },
    {
        'code': 'API2:2023',
        'name': 'Broken Authentication',
        'keywords': ['auth', 'login', 'signin', 'signup', 'register', 'token',
                     'session', 'oauth', 'sso', 'password', 'reset', 'verify'],
    },
    {
        'code': 'API3:2023',
        'name': 'Broken Object Property Level Authorization',
        'keywords': ['admin', 'role', 'permission', 'privilege', 'config',
                     'settings', 'manage', 'control'],
    },
    {
        'code': 'API4:2023',
        'name': 'Unrestricted Resource Consumption',
        'keywords': ['upload', 'import', 'export', 'bulk', 'batch', 'download',
                     'stream', 'file', 'media'],
    },
    {
        'code': 'API5:2023',
        'name': 'Broken Function Level Authorization',
        'keywords': ['admin', 'internal', 'debug', 'test', 'staging', 'dev',
                     'hidden', 'private', 'secret'],
    },
    {
        'code': 'API6:2023',
        'name': 'Unrestricted Access to Sensitive Business Flows',
        'keywords': ['payment', 'checkout', 'purchase', 'refund', 'transfer',
                     'withdraw', 'credit', 'subscribe'],
    },
    {
        'code': 'API7:2023',
        'name': 'Server Side Request Forgery (SSRF)',
        'keywords': ['proxy', 'fetch', 'url', 'webhook', 'callback', 'redirect',
                     'forward', 'connect'],
    },
    {
        'code': 'API8:2023',
        'name': 'Security Misconfiguration',
        'keywords': ['config', 'env', 'setup', 'install', 'phpinfo', '.env',
                     'swagger', 'graphql', 'debug', 'trace', 'actuator'],
    },
    {
        'code': 'API9:2023',
        'name': 'Improper Inventory Management',
        'keywords': ['v1', 'v2', 'v3', 'old', 'legacy', 'deprecated', 'beta',
                     'alpha', 'preview', 'sandbox'],
    },
    {
        'code': 'API10:2023',
        'name': 'Unsafe Consumption of APIs',
        'keywords': ['external', 'third-party', 'integration', 'partner',
                     'vendor', 'gateway'],
    },
]


def map_owasp_category(path, http_method='UNKNOWN'):
    """
    Map an endpoint to the most relevant OWASP API Security Top 10 category.

    Args:
        path: The API endpoint path
        http_method: The HTTP method

    Returns:
        str: OWASP category code and name, or empty string if no match.
    """
    path_lower = path.lower()
    
    from scanner.modules.wayback_scanner import EXCLUDE_PATTERNS
    is_static = bool(EXCLUDE_PATTERNS.search(path_lower) or re.search(r'\.(html|htm|md|txt|xml)(\?|$)', path_lower))

    best_match = None
    best_score = 0

    for rule in OWASP_RULES:
        score = 0

        # Keyword matching
        for keyword in rule.get('keywords', []):
            if re.search(r'\b' + re.escape(keyword) + r'\b', path_lower):
                score += 10

        # Regex pattern matching
        for pattern in rule.get('patterns', []):
            if re.search(pattern, path_lower):
                score += 5

        if score > best_score:
            best_score = score
            best_match = rule

    threshold = 20 if is_static else 10
    if best_match and best_score >= threshold:
        return f"{best_match['code']} {best_match['name']}"

    # Fallback: if endpoint uses dangerous methods, flag API5
    if http_method.upper() in ('DELETE', 'PUT', 'PATCH'):
        return 'API5:2023 Broken Function Level Authorization'

    return ''


def correlate_findings(scan):
    """
    Cross-reference findings from all modules + server logs to identify Shadow APIs.

    This upgraded version compares:
        1. OSINT data (DiscoveredEndpoint) — from wayback, js_scraper, ct_scanner
        2. Passive data (ServerLogEntry) — from uploaded server access logs

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of correlated Shadow APIs identified
    """
    ScanLog.objects.create(
        scan=scan,
        module='correlation_engine',
        level='INFO',
        message='Starting cross-source correlation analysis (OSINT + Passive Logs)'
    )

    try:
        # Step 1: Read all discovered endpoints for this scan
        endpoints = list(DiscoveredEndpoint.objects.filter(scan=scan))

        # Associate CT host evidence with discovered endpoints on matching host
        ct_evidence_records = list(EndpointEvidence.objects.filter(scan=scan, source_type='ct_logs', endpoint__isnull=True))
        for ct_ev in ct_evidence_records:
            if ct_ev.host:
                for ep in endpoints:
                    try:
                        ep_netloc = urlparse(ep.url).netloc.lower()
                    except Exception:
                        ep_netloc = ''
                    if ep_netloc and (ep_netloc == ct_ev.host or ep_netloc.endswith('.' + ct_ev.host)):
                        ct_ev.endpoint = ep
                        ct_ev.save(update_fields=['endpoint'])
                        break

        has_log_data = ServerLogEntry.objects.filter(scan=scan).exists()

        if not endpoints and not has_log_data:
            ScanLog.objects.create(
                scan=scan,
                module='correlation_engine',
                level='WARNING',
                message='No endpoints to correlate. All scanner modules and passive logs returned 0 results.'
            )
            empty_payload = {
                'path_groups': {},
                'multi_source_count': 0,
                'total_unique_paths': 0,
                'has_log_data': False,
                'log_entries_count': 0,
                'internal_shadow_count': 0,
                'exposed_inactive_count': 0,
                'critical_shadow_count': 0,
                'confidence_map': {},
            }
            with transaction.atomic():
                locked_scan = ScanTarget.objects.select_for_update().get(id=scan.id)
                merged_corr = dict(locked_scan.correlation_data or {})
                merged_corr.update(empty_payload)
                locked_scan.total_apis_found = 0
                locked_scan.correlation_data = merged_corr
                locked_scan.save(update_fields=['total_apis_found', 'correlation_data'])
            scan.total_apis_found = 0
            scan.correlation_data = merged_corr
            return 0

        ScanLog.objects.create(
            scan=scan,
            module='correlation_engine',
            level='INFO',
            message=f'Correlating {len(endpoints)} endpoints from all sources'
        )

        # Step 2: Normalize and group endpoints by path
        path_groups = {}  # normalized_path -> list of endpoint IDs and sources

        for ep in endpoints:
            normalized = f"{ep.http_method}:{normalize_for_correlation(ep.path)}"
            if normalized not in path_groups:
                path_groups[normalized] = []
            path_groups[normalized].append({
                'id': ep.id,
                'source': ep.source,
                'path': ep.path,
                'method': ep.http_method,
            })

        ScanLog.objects.create(
            scan=scan,
            module='correlation_engine',
            level='INFO',
            message=f'Grouped into {len(path_groups)} unique normalized paths'
        )

        # ─── Step 2b: Cross-reference with Server Log Entries (NEW) ──────
        log_entries = ServerLogEntry.objects.filter(scan=scan)
        log_count = log_entries.count()
        has_log_data = log_count > 0

        ScanSourceRun.objects.update_or_create(
            scan=scan,
            source_name='server_log',
            defaults={
                'status': 'SUCCESS_WITH_RESULTS' if has_log_data else 'SUCCESS_NO_RESULTS',
                'items_found': log_count,
                'executed_at': timezone.now()
            }
        )

        # Build a set of normalized paths from server logs
        log_paths = set()
        if has_log_data:
            ScanLog.objects.create(
                scan=scan,
                module='correlation_engine',
                level='INFO',
                message=f'Cross-referencing with {log_count} server log entries'
            )
            # Get unique paths and methods from server logs
            raw_log_paths = log_entries.values_list('http_method', 'path').distinct()
            for method, lp in raw_log_paths:
                log_paths.add(f"{method}:{normalize_for_correlation(lp)}")

            ScanLog.objects.create(
                scan=scan,
                module='correlation_engine',
                level='INFO',
                message=f'Server logs contain {len(log_paths)} unique normalized paths'
            )

        # Build OSINT path set for reverse comparison
        osint_paths = set(path_groups.keys())

        # ─── Step 3: Calculate confidence and classify ───────────────────
        correlated_count = 0
        multi_source_count = 0
        internal_shadow_count = 0  # In logs but NOT in OSINT
        exposed_inactive_count = 0  # In OSINT but NOT in logs
        critical_shadow_count = 0  # In BOTH

        # Build a serializable correlation data structure for the DB
        serializable_groups = {}
        confidence_map = {}  # normalized_path -> confidence_score

        for normalized_path, group in path_groups.items():
            sources = list(set(item['source'] for item in group))
            endpoint_ids = [item['id'] for item in group]
            sources_count = len(sources)

            if sources_count >= 2:
                multi_source_count += 1

            # ── Evidence Correlation (Semester 3 Logic) ──
            in_osint = any(s != 'server_log' for s in sources)
            in_logs = normalized_path in log_paths if has_log_data else False

            if has_log_data:
                if in_osint and in_logs:
                    # CRITICAL: Found in BOTH OSINT and server logs
                    classification = 'critical_active_shadow'
                    confidence = min(85 + (sources_count * 5), 100)
                    critical_shadow_count += 1
                elif in_osint and not in_logs:
                    # MEDIUM: Found in OSINT only (exposed but not in actual traffic)
                    classification = 'exposed_inactive'
                    confidence = 30 + (sources_count * 10)
                    exposed_inactive_count += 1
                elif not in_osint and in_logs:
                    # INTERNAL: Found in server logs only (no OSINT footprint)
                    classification = 'internal_shadow'
                    confidence = 90
                    internal_shadow_count += 1
                else:
                    classification = 'osint_only'
                    confidence = 20 + (sources_count * 10)
            else:
                # No log data available — use source-count-based confidence
                classification = 'osint_only'
                if sources_count >= 3:
                    confidence = 70
                elif sources_count == 2:
                    confidence = 50
                else:
                    confidence = 25

            confidence = min(confidence, 100)
            confidence_map[normalized_path] = confidence

            serializable_groups[normalized_path] = {
                'sources': sources,
                'endpoint_ids': endpoint_ids,
                'sources_count': sources_count,
                'classification': classification,
                'confidence_score': confidence,
            }
            correlated_count += 1

        # ── Step 3b: Identify Internal Shadow APIs from logs ─────────────
        # Paths in server logs that are NOT in any OSINT source
        if has_log_data:
            log_only_paths = log_paths - osint_paths
            internal_shadow_count += len(log_only_paths)

            if internal_shadow_count > 0:
                ScanLog.objects.create(
                    scan=scan,
                    module='correlation_engine',
                    level='INFO',
                    message=f'Found {internal_shadow_count} paths in server logs '
                            f'that are NOT in OSINT data (potential internal shadow APIs)'
                )

                # Record these as high-confidence internal shadow API paths
                new_log_endpoints = []
                for log_key in list(log_only_paths)[:200]:  # Cap at 200
                    method, log_path = log_key.split(':', 1)
                    
                    # Create or retrieve the database record to prevent duplicates
                    ep, _ = DiscoveredEndpoint.objects.get_or_create(
                        scan=scan,
                        path=log_path,
                        http_method=method,
                        defaults={
                            'url': f"{scan.domain.rstrip('/')}{log_path}",
                            'source': 'server_log',
                        }
                    )
                    # Record EndpointEvidence for server log using actual log timestamp & verified status
                    from scanner.connectors.normalizers import derive_verification_status, normalize_status_code
                    from scanner.connectors.validators import redact_sensitive_query_params

                    matching_logs = ServerLogEntry.objects.filter(
                        scan=scan, path=log_path, http_method=method
                    )
                    latest_ts = (
                        matching_logs.exclude(timestamp__isnull=True)
                        .order_by('-timestamp')
                        .values_list('timestamp', flat=True)
                        .first()
                    )
                    latest_status = (
                        matching_logs.exclude(status_code=0)
                        .order_by('-timestamp', '-id')
                        .values_list('status_code', flat=True)
                        .first()
                    )
                    norm_log_status = normalize_status_code(latest_status)
                    verif_status = (
                        derive_verification_status(norm_log_status)
                        if norm_log_status is not None
                        else 'UNCHECKED'
                    )
                    query_status = 'SUCCESS_WITH_RESULTS' if norm_log_status is not None else 'SUCCESS_NO_RESULTS'
                    clean_log_path = redact_sensitive_query_params(log_path)

                    fp = hashlib.sha256(f"{scan.id}:server_log:{method}:{log_path}".encode('utf-8')).hexdigest()
                    EndpointEvidence.objects.get_or_create(
                        scan=scan,
                        fingerprint=fp,
                        defaults={
                            'endpoint': ep,
                            'host': urlparse(scan.domain).netloc.lower() if '://' in scan.domain else scan.domain.lower(),
                            'source_type': 'server_log',
                            'evidence_type': 'traffic_activity',
                            'evidence_value': clean_log_path.split('?', 1)[0],
                            'source_url': f"{scan.domain.rstrip('/')}{clean_log_path}",
                            'observed_at': latest_ts,
                            'verification_status': verif_status,
                            'query_status': query_status,
                            'raw_metadata': {'source': 'server_log', 'status_code': norm_log_status},
                            'notes': 'Identified from passive server access logs'
                        }
                    )
                    new_log_endpoints.append(ep)

                    serializable_groups[log_key] = {
                        'sources': ['server_log'],
                        'endpoint_ids': [ep.id],
                        'sources_count': 1,
                        'classification': 'internal_shadow',
                        'confidence_score': 75,
                    }
                    
                    # Also append to path_groups so the total count includes them
                    path_groups[log_key] = [{
                        'id': ep.id,
                        'source': ep.source,
                        'path': ep.path,
                        'method': ep.http_method,
                    }]
                
                # Append to endpoints list so they get verified in Step 4
                endpoints.extend(new_log_endpoints)

        # ── Step 4: Verify active endpoints with HEAD requests ───────────
        MAX_VERIFY = 150
        TIME_BUDGET = 60  # seconds
        
        endpoints_sorted = sorted(
            endpoints,
            key=lambda ep: serializable_groups.get(f"{ep.http_method}:{normalize_for_correlation(ep.path)}", {}).get('confidence_score', 0),
            reverse=True
        )
        endpoints_to_verify = endpoints_sorted[:MAX_VERIFY]

        ScanLog.objects.create(
            scan=scan,
            module='correlation_engine',
            level='INFO',
            message=f'Verifying endpoint availability with HEAD requests '
                    f'({len(endpoints_to_verify)} of {len(endpoints)} endpoints, '
                    f'capped at {MAX_VERIFY}, time budget: {TIME_BUDGET}s)...'
        )

        from scanner.orchestrator import is_scan_stopped
        if is_scan_stopped(scan.id):
            ScanLog.objects.create(
                scan=scan,
                module='correlation_engine',
                level='WARNING',
                message='Verification skipped — scan stopped by user.'
            )
        else:
            verify_session = create_session()
            verified_count = 0
            start_time = time.time()
            
            import concurrent.futures
            from urllib.parse import urlparse
            from scanner.utils.network import parse_target

            from django.db import connection

            target_raw = scan.domain
            if '://' in target_raw:
                target_raw = urlparse(target_raw).netloc or target_raw
            target_host, _ = parse_target(target_raw)
            target_host = (target_host or '').lower().strip()
            allowed_scope_hosts = {target_host} if target_host else set()

            probe_rate_lock = threading.Lock()
            last_probe_by_host = {}
            min_probe_interval = 0.05  # Bounded per-host pacing

            def _apply_host_pacing(host_key: str):
                wait_for = 0.0
                with probe_rate_lock:
                    now_ts = time.monotonic()
                    last_ts = last_probe_by_host.get(host_key, 0.0)
                    elapsed_host = now_ts - last_ts
                    if elapsed_host < min_probe_interval:
                        wait_for = min_probe_interval - elapsed_host
                        last_probe_by_host[host_key] = now_ts + wait_for
                    else:
                        last_probe_by_host[host_key] = now_ts
                if wait_for > 0:
                    time.sleep(wait_for)

            def verify_endpoint(ep):
                try:
                    url = ep.url
                    if not url.startswith(('http://', 'https://')):
                        return False

                    parsed = urlparse(url)
                    ep_host = (parsed.hostname or '').lower().strip()
                    is_in_scope = bool(
                        target_host and (
                            ep_host == target_host or
                            ep_host.endswith('.' + target_host)
                        )
                    )
                    if not is_in_scope:
                        ScanLog.objects.create(
                            scan=scan,
                            module='correlation_engine',
                            level='INFO',
                            message=f'{url}: out-of-scope, not probed'
                        )
                        return False

                    safe_syntax, safe_reason, _ = is_safe_target_destination(
                        url,
                        allowed_hosts=allowed_scope_hosts,
                        require_dns=False,
                    )
                    if not safe_syntax:
                        ScanLog.objects.create(
                            scan=scan,
                            module='correlation_engine',
                            level='INFO',
                            message=f'{url}: out-of-scope, not probed ({safe_reason})'
                        )
                        return False

                    _apply_host_pacing(ep_host)

                    head_resp = None
                    try:
                        head_resp = robust_head(
                            url,
                            session=verify_session,
                            timeout=5,
                            allowed_hosts=allowed_scope_hosts,
                        )
                    except SecurityViolationError as sec_exc:
                        ScanLog.objects.create(
                            scan=scan,
                            module='correlation_engine',
                            level='INFO',
                            message=f'{url}: out-of-scope, not probed ({sec_exc})'
                        )
                        ep.is_active = False
                        ep.save(update_fields=['is_active'])
                        return False
                    except Exception:
                        head_resp = None

                    v_res = probe_endpoint_safely(
                        url,
                        method=ep.http_method or 'GET',
                        session=verify_session,
                        timeout=5,
                        allowed_hosts=allowed_scope_hosts,
                        head_response=head_resp,
                    )
                    ep.verification_status = v_res['status']
                    ep.verification_details = v_res
                    ep.response_code = v_res.get('status_code')
                    ep.is_active = (v_res['status'] in ('CONFIRMED_ACTIVE', 'LIKELY_ACTIVE'))
                    ep.save(update_fields=['verification_status', 'verification_details', 'response_code', 'is_active'])

                    # Record verification probe observation in EndpointEvidence
                    try:
                        v_status = v_res['status']
                        sc_code = v_res.get('status_code')
                        v_fp = hashlib.sha256(f"{scan.id}:probe:{url}:{ep.http_method}:{sc_code}".encode('utf-8')).hexdigest()
                        EndpointEvidence.objects.update_or_create(
                            scan=scan,
                            fingerprint=v_fp,
                            defaults={
                                'endpoint': ep,
                                'host': ep_host,
                                'source_type': 'server_log' if ep.source == 'server_log' else 'wayback',
                                'evidence_type': 'probe_verification',
                                'evidence_value': str(sc_code or 'UNPROBED'),
                                'source_url': url[:2000],
                                'observed_at': timezone.now(),
                                'verification_status': v_status,
                                'query_status': 'SUCCESS_WITH_RESULTS' if sc_code else 'SOURCE_TIMEOUT',
                                'raw_metadata': v_res,
                                'notes': v_res.get('explanation', '')
                            }
                        )
                    except Exception:
                        pass
                    return (v_res['status'] in ('CONFIRMED_ACTIVE', 'LIKELY_ACTIVE'))
                except Exception:
                    ep.is_active = False
                    ep.save(update_fields=['is_active'])
                    return False
                finally:
                    connection.close()

            idx = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, max(1, len(endpoints_to_verify)))) as executor:
                future_to_ep = {executor.submit(verify_endpoint, ep): ep for ep in endpoints_to_verify}
                for future in concurrent.futures.as_completed(future_to_ep):
                    idx += 1
                    elapsed = time.time() - start_time
                    
                    try:
                        if future.result():
                            verified_count += 1
                    except Exception:
                        pass
                        
                    if elapsed >= TIME_BUDGET:
                        ScanLog.objects.create(
                            scan=scan,
                            module='correlation_engine',
                            level='INFO',
                            message=f'Verification time budget ({TIME_BUDGET}s) reached at '
                                    f'{idx}/{len(endpoints_to_verify)} endpoints.'
                        )
                        break

                    if idx % 20 == 0:
                        if is_scan_stopped(scan.id):
                            ScanLog.objects.create(
                                scan=scan,
                                module='correlation_engine',
                                level='WARNING',
                                message=f'Verification interrupted at {idx}/{len(endpoints_to_verify)} '
                                        f'— scan stopped by user.'
                            )
                            break
                        ScanLog.objects.create(
                            scan=scan,
                            module='correlation_engine',
                            level='INFO',
                            message=f'Verification progress: {idx}/{len(endpoints_to_verify)} '
                                    f'endpoints checked ({time.time() - start_time:.0f}s elapsed)...'
                        )

            verify_session.close()

            ScanLog.objects.create(
                scan=scan,
                module='correlation_engine',
                level='INFO',
                message=f'Verified {verified_count} endpoints. '
                        f'{multi_source_count} found in multiple sources (higher confidence).'
            )

        # ── Step 5: Persist correlation data to database (atomic merge) ──
        legacy_payload = {
            'path_groups': serializable_groups,
            'multi_source_count': multi_source_count,
            'total_unique_paths': len(path_groups),
            # Semester 3 evidence correlation stats
            'has_log_data': has_log_data,
            'log_entries_count': log_count,
            'internal_shadow_count': internal_shadow_count,
            'exposed_inactive_count': exposed_inactive_count,
            'critical_shadow_count': critical_shadow_count,
            'confidence_map': confidence_map,
        }
        with transaction.atomic():
            locked_scan = ScanTarget.objects.select_for_update().get(id=scan.id)
            merged_corr = dict(locked_scan.correlation_data or {})
            merged_corr.update(legacy_payload)
            locked_scan.total_apis_found = len(path_groups)
            locked_scan.correlation_data = merged_corr
            locked_scan.save(update_fields=['total_apis_found', 'correlation_data'])
        scan.total_apis_found = len(path_groups)
        scan.correlation_data = merged_corr

        # Build summary message
        if has_log_data:
            summary_msg = (
                f'Correlation complete: {len(path_groups)} unique APIs identified. '
                f'Evidence Correlation: {critical_shadow_count} Critical (OSINT+Logs), '
                f'{exposed_inactive_count} Exposed-Inactive (OSINT only), '
                f'{internal_shadow_count} Internal Shadow (Logs only). '
                f'{multi_source_count} found in multiple OSINT sources.'
            )
        else:
            summary_msg = (
                f'Correlation complete: {len(path_groups)} unique APIs identified, '
                f'{multi_source_count} found in multiple sources. '
                f'No server log data available — upload logs for deeper analysis.'
            )

        ScanLog.objects.create(
            scan=scan,
            module='correlation_engine',
            level='SUCCESS',
            message=summary_msg
        )

        return correlated_count

    except Exception as e:
        ScanLog.objects.create(
            scan=scan,
            module='correlation_engine',
            level='ERROR',
            message=f'Correlation engine error: {str(e)}'
        )
        total = DiscoveredEndpoint.objects.filter(scan=scan).count()
        scan.total_apis_found = total
        scan.save()
        return 0


def normalize_for_correlation(path):
    """
    Normalize a path for cross-source comparison.
    More aggressive normalization than individual scanners.
    """
    if not path:
        return '/'

    # Lowercase
    path = path.lower().strip()

    # Remove protocol and domain if present
    if path.startswith('http'):
        from urllib.parse import urlparse
        parsed = urlparse(path)
        path = parsed.path

    # Remove trailing slashes
    path = path.rstrip('/')

    # Remove query strings and fragments
    if '?' in path:
        path = path.split('?')[0]
    if '#' in path:
        path = path.split('#')[0]

    # Collapse multiple slashes
    path = re.sub(r'/+', '/', path)

    # Ensure leading slash
    if not path.startswith('/'):
        path = '/' + path

    # Remove trailing slash again after all transforms
    path = path.rstrip('/') or '/'

    return path
