"""
ShadowHunter - Wayback Machine Scanner (Phase 2)
=================================================
Queries the Wayback Machine CDX API to find historical API endpoints
that may have been forgotten or left undocumented.

FALLBACK CHAIN: If web.archive.org is unreachable, tries in order:
  1. OTX AlienVault URL history
  2. CommonCrawl index
Results from ALL reachable sources are combined for maximum coverage.

Primary API:   https://web.archive.org/cdx/search/cdx
Fallback #1:   https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list
Fallback #2:   https://index.commoncrawl.org/CC-MAIN-2024-10-index
"""

import re
import hashlib
from datetime import datetime
from urllib.parse import urlparse
from django.utils import timezone

from scanner.models import DiscoveredEndpoint, ScanLog, EndpointEvidence, ScanSourceRun
from scanner.modules.evidence_quality import evaluate_evidence_quality
from scanner.modules.http_client import (
    robust_request, create_session, resolve_domain, check_host_reachable
)
from scanner.modules.utils import normalize_path, guess_http_method

# CDX API base URL
CDX_API_URL = "https://web.archive.org/cdx/search/cdx"

# OTX AlienVault fallback URL
OTX_API_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list"

# CommonCrawl index fallback URL (default fallback)
COMMONCRAWL_API_URL = "https://index.commoncrawl.org/CC-MAIN-2024-10-index"

# URLScan.io fallback URL
URLSCAN_API_URL = "https://urlscan.io/api/v1/search/"

# HackerTarget fallback URL
HACKERTARGET_API_URL = "https://api.hackertarget.com/pagelinks/"

# Patterns that indicate an API endpoint
API_PATTERNS = re.compile(
    r'/(api|rest|v[0-9]+|graphql|internal|admin|debug|swagger|'
    r'openapi|docs/api|\.json|\.xml|webhook|callback|oauth|'
    r'token|auth|login|register|export|import|upload|download|'
    r'batch|bulk|cron|health|status|metrics|config|settings|'
    r'backend|gateway|proxy|service|microservice)',
    re.IGNORECASE
)

# Patterns to exclude (static assets, media, etc.)
EXCLUDE_PATTERNS = re.compile(
    r'\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|map|pdf|zip|mp4|mp3)(\?|$)',
    re.IGNORECASE
)


def _record_endpoint_and_evidence(scan, url, path, http_method, source_name, first_seen=None, resp_code=None, raw_meta=None):
    """
    Saves or updates DiscoveredEndpoint and records an independent EndpointEvidence observation.
    Preserves multiple historical capture timestamps and source metadata.
    """
    ep, created = DiscoveredEndpoint.objects.get_or_create(
        scan=scan,
        path=path[:500],
        http_method=http_method,
        defaults={
            'url': url[:2000],
            'source': 'wayback',
            'first_seen': first_seen,
            'last_seen': first_seen,
            'response_code': resp_code,
        }
    )
    # Update timestamps if observation expands timeline
    updates = []
    if first_seen:
        if not ep.first_seen or first_seen < ep.first_seen:
            ep.first_seen = first_seen
            updates.append('first_seen')
        if not ep.last_seen or first_seen > ep.last_seen:
            ep.last_seen = first_seen
            updates.append('last_seen')
    if resp_code and not ep.response_code:
        ep.response_code = resp_code
        updates.append('response_code')
    if updates:
        ep.save(update_fields=updates)

    # Determine verification status from historical HTTP status code
    if resp_code and 200 <= resp_code < 300:
        v_status = 'ACTIVE_2XX'
    elif resp_code and 400 <= resp_code < 500:
        v_status = 'ACTIVE_4XX'
    elif resp_code and resp_code >= 500:
        v_status = 'INACTIVE_TIMEOUT'
    else:
        v_status = 'UNCHECKED'

    meta = raw_meta or {}
    meta['upstream_source'] = source_name
    obs_str = first_seen.isoformat() if first_seen else ''
    fp = hashlib.sha256(f"{scan.id}:wayback:{source_name}:{url}:{http_method}:{path}:{obs_str}".encode('utf-8')).hexdigest()

    q_data = evaluate_evidence_quality({
        'source_type': 'wayback',
        'observed_at': first_seen,
        'query_status': 'SUCCESS_WITH_RESULTS',
        'source_url': url[:2000],
        'source_record_id': source_name,
        'raw_metadata': meta,
        'fingerprint': fp,
        'verification_status': v_status,
        'response_code': resp_code
    }, assessment_target='zombie_api')

    EndpointEvidence.objects.get_or_create(
        scan=scan,
        fingerprint=fp,
        defaults={
            'endpoint': ep,
            'host': urlparse(url).netloc.lower() if url else '',
            'source_type': 'wayback',
            'evidence_type': 'historical_archive',
            'evidence_value': path,
            'source_url': url[:2000],
            'source_record_id': source_name,
            'observed_at': first_seen,
            'verification_status': v_status,
            'query_status': 'SUCCESS_WITH_RESULTS',
            'raw_metadata': meta,
            'quality_scores': q_data,
            'notes': f'Historical archive observation via {source_name}'
        }
    )
    return ep, created



def is_valid_historical_path(path):
    """Check if a historical path is a valid endpoint or application route."""
    if not path or path == '/':
        return False
    if EXCLUDE_PATTERNS.search(path):
        return False
    if len(path) < 2:
        return False
    return True


def scan_wayback(scan):
    """
    Scan for historical API endpoints using multiple data sources.
    Tries Wayback Machine first, then OTX + CommonCrawl as fallbacks.
    Results from all reachable sources are combined.

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of unique endpoints discovered
    """
    domain = scan.domain
    if 'localhost' in domain or '127.0.0.1' in domain:
        ScanSourceRun.objects.update_or_create(
            scan=scan, source_name='wayback',
            defaults={'status': 'SKIPPED', 'items_found': 0, 'executed_at': timezone.now()}
        )
        return 0
    total_discovered = 0
    seen_paths = set()

    ScanLog.objects.create(
        scan=scan,
        module='wayback_scanner',
        level='INFO',
        message=f'Starting Wayback Machine scan for: {domain}'
    )

    # Create a session for connection pooling
    session = create_session()

    def log_progress(msg):
        """Helper to create scan logs for retry progress."""
        ScanLog.objects.create(
            scan=scan, module='wayback_scanner', level='INFO', message=msg
        )

    # ── Try primary source: Wayback Machine CDX API ──────────────────
    wayback_available = True

    if not resolve_domain('web.archive.org'):
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message='Cannot resolve web.archive.org — will use fallback sources.'
        )
        wayback_available = False

    if wayback_available and not check_host_reachable('web.archive.org', port=443, timeout=5):
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message='web.archive.org is unreachable — will use fallback sources.'
        )
        wayback_available = False

    if wayback_available:
        count = _scan_via_wayback(scan, domain, session, seen_paths, log_progress)
        if count is not None:
            total_discovered += count
            # If Wayback returned results, we're done
            if count > 0:
                session.close()
                run_status = 'SUCCESS_WITH_RESULTS' if total_discovered > 0 else 'SUCCESS_NO_RESULTS'
                ScanSourceRun.objects.update_or_create(
                    scan=scan, source_name='wayback',
                    defaults={'status': run_status, 'items_found': total_discovered, 'executed_at': timezone.now()}
                )
                return total_discovered

    # ── Fallback sources (try both for maximum coverage) ─────────────
    ScanLog.objects.create(
        scan=scan,
        module='wayback_scanner',
        level='INFO',
        message='Querying fallback sources for historical URL data...'
    )

    # Fallback 1: OTX AlienVault
    otx_count = _scan_via_otx(scan, domain, session, seen_paths, log_progress)
    total_discovered += otx_count

    # Fallback 2: CommonCrawl (try even if OTX found results, for more coverage)
    cc_count = _scan_via_commoncrawl(scan, domain, session, seen_paths, log_progress)
    total_discovered += cc_count

    # Fallback 3: URLScan.io
    urlscan_count = _scan_via_urlscan(scan, domain, session, seen_paths, log_progress)
    total_discovered += urlscan_count

    # Fallback 4: HackerTarget
    ht_count = _scan_via_hackertarget(scan, domain, session, seen_paths, log_progress)
    total_discovered += ht_count

    if total_discovered == 0:
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='WARNING',
            message=f'No historical API endpoints found for {domain} across all sources.'
        )
    else:
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='SUCCESS',
            message=f'Historical URL scan complete: {total_discovered} API endpoints '
                    f'(OTX: {otx_count}, CommonCrawl: {cc_count}, URLScan: {urlscan_count}, HackerTarget: {ht_count})'
        )

    session.close()
    run_status = 'SUCCESS_WITH_RESULTS' if total_discovered > 0 else 'SUCCESS_NO_RESULTS'
    ScanSourceRun.objects.update_or_create(
        scan=scan, source_name='wayback',
        defaults={'status': run_status, 'items_found': total_discovered, 'executed_at': timezone.now()}
    )
    return total_discovered


def _scan_via_wayback(scan, domain, session, seen_paths, log_progress):
    """
    Query the Wayback Machine CDX API.
    Returns endpoint count on success, or None if the request failed.
    """
    try:
        params = {
            'url': f'*.{domain}/*',
            'output': 'json',
            'fl': 'original,timestamp,statuscode,mimetype',
            'collapse': 'urlkey',
            'limit': '5000',
            'filter': '!statuscode:404',
        }

        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'Querying CDX API: {CDX_API_URL} with wildcard *.{domain}/*'
        )

        response = robust_request(
            CDX_API_URL,
            params=params,
            session=session,
            max_retries=2,
            base_timeout=15,
            timeout_escalation=1.5,
            log_func=log_progress,
        )

        response_text = response.text.strip()
        if not response_text:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='INFO',
                message=f'Wayback Machine returned empty response for {domain}'
            )
            return 0

        try:
            data = response.json()
        except (ValueError, Exception):
            data = _parse_cdx_text(response_text)

        if not data or len(data) <= 1:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='INFO',
                message=f'No results from Wayback Machine for {domain}.'
            )
            return 0

        rows = data[1:]

        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'Retrieved {len(rows)} raw URLs from Wayback Machine'
        )

        count = _process_wayback_rows(scan, domain, rows, seen_paths)

        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='SUCCESS',
            message=f'Wayback Machine: {count} unique API endpoints discovered'
        )
        return count

    except Exception as e:
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'Wayback Machine CDX unavailable: {str(e)[:150]}. Using fallbacks...'
        )
        return None


def _scan_via_otx(scan, domain, session, seen_paths, log_progress):
    """
    Fallback #1: Query OTX AlienVault for historical URL data.
    Free API, no key needed.
    """
    discovered_count = 0

    if not check_host_reachable('otx.alienvault.com', port=443, timeout=5):
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message='OTX AlienVault unreachable — skipping this source.'
        )
        return 0

    try:
        otx_url = OTX_API_URL.format(domain=domain)

        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'Querying OTX AlienVault for: {domain}'
        )

        all_urls = []
        page = 1
        max_pages = 5

        while page <= max_pages:
            try:
                response = robust_request(
                    otx_url,
                    params={'limit': 500, 'page': page},
                    session=session,
                    max_retries=2,
                    base_timeout=15,
                    timeout_escalation=1.3,
                    log_func=log_progress,
                )
                data = response.json()
                url_list = data.get('url_list', [])
                if not url_list:
                    break
                all_urls.extend(url_list)
                if not data.get('has_next', False):
                    break
                page += 1
            except Exception:
                break

        if not all_urls:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='INFO',
                message=f'OTX AlienVault: no URL history for {domain}'
            )
            return 0

        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'OTX AlienVault: {len(all_urls)} historical URLs retrieved'
        )

        for entry in all_urls:
            try:
                url = entry.get('url', '')
                if not url:
                    continue
                parsed = urlparse(url)
                path = parsed.path

                if not is_valid_historical_path(path):
                    continue

                normalized_path = normalize_path(path)
                if normalized_path in seen_paths:
                    continue
                seen_paths.add(normalized_path)

                http_method = guess_http_method(path)
                first_seen = _parse_otx_date(entry.get('date', ''))
                resp_code = _safe_int(entry.get('httpcode'))

                ep, created = _record_endpoint_and_evidence(
                    scan, url, normalized_path, http_method, 'otx_alienvault',
                    first_seen=first_seen, resp_code=resp_code,
                    raw_meta={'source': 'otx_alienvault', 'date': entry.get('date', '')}
                )
                if created:
                    discovered_count += 1
            except Exception:
                continue

        if discovered_count > 0:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='INFO',
                message=f'OTX AlienVault: {discovered_count} API endpoints discovered'
            )

    except Exception as e:
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'OTX AlienVault query failed: {str(e)[:150]}'
        )

    return discovered_count


def _scan_via_commoncrawl(scan, domain, session, seen_paths, log_progress):
    """
    Fallback #2: Query CommonCrawl index for historical URL data.
    Free, no key needed. Returns URLs crawled by the CommonCrawl bot.
    """
    discovered_count = 0

    if not check_host_reachable('index.commoncrawl.org', port=443, timeout=5):
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message='CommonCrawl unreachable — skipping this source.'
        )
        return 0

    try:
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'Querying CommonCrawl index for: {domain}'
        )

        # Dynamically resolve latest CommonCrawl index URL
        cc_api_url = COMMONCRAWL_API_URL
        try:
            r_info = robust_request("https://index.commoncrawl.org/collinfo.json", session=session, max_retries=1, base_timeout=10, log_func=None)
            if r_info and r_info.status_code == 200:
                colls = r_info.json()
                if colls and len(colls) > 0:
                    cc_api_url = colls[0].get('cdx-api', COMMONCRAWL_API_URL)
        except Exception:
            pass

        import requests
        try:
            response = robust_request(
                cc_api_url,
                params={
                    'url': f'*.{domain}/*',
                    'output': 'json',
                    'limit': '2000',
                },
                session=session,
                max_retries=2,
                base_timeout=20,
                timeout_escalation=1.3,
                log_func=log_progress,
            )
        except requests.exceptions.HTTPError as e:
            if e.response is not None and e.response.status_code == 404:
                ScanLog.objects.create(
                    scan=scan,
                    module='wayback_scanner',
                    level='INFO',
                    message=f'CommonCrawl: no captures found for {domain}'
                )
                return 0
            raise

        # CommonCrawl returns NDJSON (one JSON object per line), not a JSON array
        response_text = response.text.strip()
        if not response_text:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='INFO',
                message=f'CommonCrawl: no data for {domain}'
            )
            return 0

        import json
        lines = response_text.split('\n')
        entries = []
        for line in lines:
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except (json.JSONDecodeError, ValueError):
                    continue

        if not entries:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='INFO',
                message=f'CommonCrawl: no valid entries for {domain}'
            )
            return 0

        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'CommonCrawl: {len(entries)} URLs retrieved'
        )

        for entry in entries:
            try:
                url = entry.get('url', '')
                if not url:
                    continue

                parsed = urlparse(url)
                path = parsed.path

                if not is_valid_historical_path(path):
                    continue

                normalized_path = normalize_path(path)
                if normalized_path in seen_paths:
                    continue
                seen_paths.add(normalized_path)

                http_method = guess_http_method(path)

                # Parse CommonCrawl timestamp if available
                first_seen = None
                ts = entry.get('timestamp', '')
                if ts and len(ts) >= 14:
                    first_seen = parse_wayback_timestamp(ts)

                resp_code = _safe_int(entry.get('status'))

                ep, created = _record_endpoint_and_evidence(
                    scan, url, normalized_path, http_method, 'common_crawl',
                    first_seen=first_seen, resp_code=resp_code,
                    raw_meta={'source': 'common_crawl', 'timestamp': ts}
                )
                if created:
                    discovered_count += 1
            except Exception:
                continue

        if discovered_count > 0:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='INFO',
                message=f'CommonCrawl: {discovered_count} API endpoints discovered'
            )

    except Exception as e:
        ScanLog.objects.create(
            scan=scan,
            module='wayback_scanner',
            level='INFO',
            message=f'CommonCrawl query failed: {str(e)[:150]}'
        )

    return discovered_count


def _scan_via_urlscan(scan, domain, session, seen_paths, log_progress):
    """Fallback #3: Query URLScan.io for historical URL data."""
    discovered_count = 0
    if not check_host_reachable('urlscan.io', port=443, timeout=5):
        return 0
    try:
        ScanLog.objects.create(scan=scan, module='wayback_scanner', level='INFO', message=f'Querying URLScan.io for: {domain}')
        response = robust_request(
            URLSCAN_API_URL,
            params={'q': f'domain:{domain}', 'size': 500},
            session=session, max_retries=1, base_timeout=15, log_func=log_progress
        )
        if response and response.status_code == 200:
            data = response.json()
            results = data.get('results', [])
            for res in results:
                try:
                    url = res.get('page', {}).get('url', '') or res.get('task', {}).get('url', '')
                    if not url:
                        continue
                    parsed = urlparse(url)
                    path = parsed.path
                    if not is_valid_historical_path(path):
                        continue
                    normalized_path = normalize_path(path)
                    if normalized_path in seen_paths:
                        continue
                    seen_paths.add(normalized_path)
                    m = guess_http_method(path)
                    resp_c = _safe_int(res.get('page', {}).get('status'))
                    ep, created = _record_endpoint_and_evidence(
                        scan, url, normalized_path, m, 'urlscan',
                        resp_code=resp_c,
                        raw_meta={'source': 'urlscan', 'page': res.get('page', {})}
                    )
                    if created:
                        discovered_count += 1
                except Exception:
                    continue
            if discovered_count > 0:
                ScanLog.objects.create(scan=scan, module='wayback_scanner', level='INFO', message=f'URLScan.io: {discovered_count} endpoints discovered')
    except Exception as e:
        ScanLog.objects.create(scan=scan, module='wayback_scanner', level='INFO', message=f'URLScan.io query failed: {str(e)[:150]}')
    return discovered_count


def _scan_via_hackertarget(scan, domain, session, seen_paths, log_progress):
    """Fallback #4: Query HackerTarget for page links."""
    discovered_count = 0
    if not check_host_reachable('api.hackertarget.com', port=443, timeout=5):
        return 0
    try:
        ScanLog.objects.create(scan=scan, module='wayback_scanner', level='INFO', message=f'Querying HackerTarget for: {domain}')
        response = robust_request(
            HACKERTARGET_API_URL,
            params={'q': domain},
            session=session, max_retries=1, base_timeout=15, log_func=log_progress
        )
        if response and response.status_code == 200 and 'error' not in response.text.lower():
            lines = [l.strip() for l in response.text.split('\n') if l.strip()]
            for url in lines:
                try:
                    if not url.startswith('http'):
                        continue
                    parsed = urlparse(url)
                    path = parsed.path
                    if not is_valid_historical_path(path):
                        continue
                    normalized_path = normalize_path(path)
                    if normalized_path in seen_paths:
                        continue
                    seen_paths.add(normalized_path)
                    m = guess_http_method(path)
                    ep, created = _record_endpoint_and_evidence(
                        scan, url, normalized_path, m, 'hackertarget',
                        raw_meta={'source': 'hackertarget'}
                    )
                    if created:
                        discovered_count += 1
                except Exception:
                    continue
            if discovered_count > 0:
                ScanLog.objects.create(scan=scan, module='wayback_scanner', level='INFO', message=f'HackerTarget: {discovered_count} endpoints discovered')
    except Exception as e:
        ScanLog.objects.create(scan=scan, module='wayback_scanner', level='INFO', message=f'HackerTarget query failed: {str(e)[:150]}')
    return discovered_count


def _process_wayback_rows(scan, domain, rows, seen_paths):
    """Process Wayback CDX rows and save discovered endpoints."""
    discovered_count = 0
    api_urls = []

    for row in rows:
        try:
            original_url = row[0] if len(row) > 0 else ''
            timestamp = row[1] if len(row) > 1 else ''
            status_code = row[2] if len(row) > 2 else ''

            if not original_url:
                continue

            parsed = urlparse(original_url)
            path = parsed.path

            if not is_valid_historical_path(path):
                continue

            normalized_path = normalize_path(path)
            if normalized_path in seen_paths:
                continue
            seen_paths.add(normalized_path)

            first_seen = parse_wayback_timestamp(timestamp)
            http_method = guess_http_method(path)
            resp_code = _safe_int(status_code if status_code != '-' else None)

            api_urls.append({
                'url': original_url,
                'path': normalized_path,
                'http_method': http_method,
                'first_seen': first_seen,
                'response_code': resp_code,
            })
        except (IndexError, Exception):
            continue

    ScanLog.objects.create(
        scan=scan,
        module='wayback_scanner',
        level='INFO',
        message=f'Filtered to {len(api_urls)} API-like endpoints from {len(rows)} raw URLs'
    )

    for api_info in api_urls:
        try:
            ep, created = _record_endpoint_and_evidence(
                scan,
                api_info['url'],
                api_info['path'],
                api_info['http_method'],
                'wayback_cdx',
                first_seen=api_info['first_seen'],
                resp_code=api_info['response_code'],
                raw_meta={'source': 'wayback_cdx'}
            )
            if created:
                discovered_count += 1
        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='wayback_scanner',
                level='WARNING',
                message=f'Failed to save endpoint {api_info["path"]}: {str(e)}'
            )

    return discovered_count


# ── Utility functions ──────────────────────────────────────────────────

def _parse_cdx_text(text):
    """Parse CDX text-format response (space-separated) into list-of-lists."""
    try:
        lines = text.strip().split('\n')
        if not lines:
            return []
        result = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 2:
                if len(parts) >= 5:
                    result.append([parts[2], parts[1], parts[4]])
                elif len(parts) >= 3:
                    result.append([parts[2], parts[1], ''])
                else:
                    result.append(parts)
        if result:
            result.insert(0, ['original', 'timestamp', 'statuscode'])
        return result
    except Exception:
        return []


def parse_wayback_timestamp(timestamp_str):
    """Parse a Wayback/CommonCrawl timestamp (YYYYMMDDHHmmss) to datetime."""
    try:
        from django.utils import timezone
        dt = datetime.strptime(timestamp_str[:14], '%Y%m%d%H%M%S')
        return timezone.make_aware(dt)
    except (ValueError, TypeError):
        return None


def _parse_otx_date(date_str):
    """Parse OTX AlienVault date string to datetime."""
    if not date_str:
        return None
    try:
        from django.utils import timezone
        dt = datetime.strptime(date_str[:19], '%Y-%m-%dT%H:%M:%S')
        return timezone.make_aware(dt)
    except (ValueError, TypeError):
        return None


def _safe_int(value):
    """Safely convert a value to int, returning None on failure."""
    try:
        return int(value) if value else None
    except (ValueError, TypeError):
        return None
