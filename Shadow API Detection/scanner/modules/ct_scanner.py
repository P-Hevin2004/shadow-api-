"""
ShadowHunter - Certificate Transparency Log Scanner (Phase 4)
==============================================================
Queries the crt.sh API to discover subdomains via Certificate
Transparency logs, focusing on API-related subdomains.

FALLBACK: If crt.sh is down or returns errors, automatically
switches to the CertSpotter API as an alternative CT source.

Primary API: https://crt.sh/?q=%.{domain}&output=json
Fallback API: https://api.certspotter.com/v1/issuances
"""

import os
import re
import hashlib
from django.utils import timezone
from django.conf import settings
from scanner.models import DiscoveredEndpoint, ScanLog, EndpointEvidence, ScanSourceRun
from scanner.modules.http_client import (
    robust_request, create_session, resolve_domain, check_host_reachable
)

# crt.sh API URL
CRT_SH_URL = "https://crt.sh/"

# CertSpotter fallback API
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"

# Keywords that indicate API-related subdomains
API_KEYWORDS = re.compile(
    r'(api|rest|gateway|staging|dev|internal|admin|test|backend|'
    r'service|microservice|graphql|grpc|ws|webhook|proxy|cdn-api|'
    r'sandbox|beta|alpha|preview|canary|edge|mobile-api|'
    r'private|secure|auth|sso|oauth|integration)',
    re.IGNORECASE
)


def scan_ct_logs(scan):
    """
    Scan Certificate Transparency logs for API-related subdomains.
    Falls back to CertSpotter if crt.sh is down or returns errors.

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of unique API-related subdomains discovered
    """
    domain = scan.domain
    discovered_count = 0
    seen_subdomains = set()

    ScanLog.objects.create(
        scan=scan,
        module='ct_scanner',
        level='INFO',
        message=f'Starting Certificate Transparency scan for: {domain}'
    )

    # Create a session for connection pooling
    session = create_session()

    def log_progress(msg):
        """Helper for retry progress logging."""
        ScanLog.objects.create(
            scan=scan, module='ct_scanner', level='INFO', message=msg
        )

    # ── Try primary source: crt.sh ───────────────────────────────────
    crt_available = True

    if not resolve_domain('crt.sh'):
        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message='Cannot resolve crt.sh — will use CertSpotter instead.'
        )
        crt_available = False

    if crt_available and not check_host_reachable('crt.sh', port=443, timeout=5):
        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message='crt.sh is unreachable — will use CertSpotter instead.'
        )
        crt_available = False

    if crt_available:
        result = _scan_via_crtsh(scan, domain, session, seen_subdomains, log_progress)
        if result is not None:
            discovered_count += result

    # ── Fallback / Secondary: CertSpotter API ────────────────────────────────────
    certspotter_key = getattr(settings, 'CERTSPOTTER_API_KEY', os.environ.get('CERTSPOTTER_API_KEY', '')).strip()

    # Run CertSpotter only as a fallback when crt.sh fails or returns 0 results,
    # or when an API key is explicitly configured.
    should_run_certspotter = (not crt_available or discovered_count == 0) or bool(certspotter_key)

    if should_run_certspotter:
        if not certspotter_key and (not crt_available or discovered_count == 0):
            # If it is skipped for lack of a key, log INFO, not FAILED
            ScanLog.objects.create(
                scan=scan,
                module='ct_scanner',
                level='INFO',
                message='CertSpotter fallback skipped: no CERTSPOTTER_API_KEY configured.'
            )
        else:
            ScanLog.objects.create(
                scan=scan,
                module='ct_scanner',
                level='INFO',
                message='Querying CertSpotter CT log API for additional coverage...'
            )
            cs_count = _scan_via_certspotter(scan, domain, session, seen_subdomains, log_progress, api_key=certspotter_key)
            if cs_count:
                discovered_count += cs_count

    session.close()
    return discovered_count


def _scan_via_crtsh(scan, domain, session, seen_subdomains, log_progress):
    """
    Query crt.sh for CT log data.
    Returns discovered count on success, or None on failure.
    """
    try:
        queries = [f'%.{domain}', domain] if not domain.startswith('*.') else [domain]
        data = []
        for q_str in queries:
            try:
                ScanLog.objects.create(
                    scan=scan,
                    module='ct_scanner',
                    level='INFO',
                    message=f'Querying crt.sh API for certificates matching {q_str}'
                )
                response = robust_request(
                    CRT_SH_URL,
                    params={'q': q_str, 'output': 'json'},
                    session=session,
                    max_retries=2,
                    base_timeout=20,
                    timeout_escalation=1.5,
                    log_func=log_progress,
                )
                if response and response.status_code == 200:
                    res_json = response.json()
                    if isinstance(res_json, list):
                        data.extend(res_json)
            except Exception:
                continue

        if not data:
            ScanLog.objects.create(
                scan=scan,
                module='ct_scanner',
                level='INFO',
                message=f'No CT log entries found for {domain} on crt.sh'
            )
            return 0

        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message=f'Retrieved {len(data)} certificate entries from crt.sh'
        )

        # Extract subdomains from crt.sh data
        all_subdomains = set()
        for entry in data:
            name_value = entry.get('name_value', '')
            for name in name_value.split('\n'):
                name = name.strip().lower()
                name = name.lstrip('*.')
                if name and name.endswith(domain) and name != domain:
                    all_subdomains.add(name)
                elif name == domain:
                    all_subdomains.add(name)

        return _save_ct_results(scan, domain, all_subdomains, seen_subdomains, 'crt.sh')

    except Exception as e:
        error_msg = str(e)[:200]
        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message=f'crt.sh unavailable: {error_msg}. Using CertSpotter instead...'
        )
        return None


def _scan_via_certspotter(scan, domain, session, seen_subdomains, log_progress, api_key=''):
    """
    Fallback: Query CertSpotter for CT log data.
    """
    # Check if CertSpotter is reachable
    if not check_host_reachable('api.certspotter.com', port=443, timeout=5):
        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message='CertSpotter is unreachable. Skipping CT log scan.'
        )
        return 0

    try:
        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message=f'Querying CertSpotter API for certificates matching: {domain}'
        )

        headers = {}
        if api_key:
            headers['Authorization'] = f'Bearer {api_key}'

        response = robust_request(
            CERTSPOTTER_URL,
            params={
                'domain': domain,
                'include_subdomains': 'true',
                'expand': 'dns_names',
            },
            headers=headers,
            session=session,
            max_retries=2,
            base_timeout=15,
            timeout_escalation=1.3,
            log_func=log_progress,
        )

        if not response or response.status_code != 200:
            status_code = response.status_code if response else 'No response'
            ScanLog.objects.create(
                scan=scan,
                module='ct_scanner',
                level='INFO',
                message=f'CertSpotter query returned status {status_code}. Skipping.'
            )
            return 0

        try:
            data = response.json()
        except ValueError:
            ScanLog.objects.create(
                scan=scan,
                module='ct_scanner',
                level='INFO',
                message='CertSpotter returned non-JSON response.'
            )
            return 0

        if not data:
            ScanLog.objects.create(
                scan=scan,
                module='ct_scanner',
                level='INFO',
                message=f'No CT entries found for {domain} on CertSpotter'
            )
            return 0

        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message=f'Retrieved {len(data)} certificate issuances from CertSpotter'
        )

        # Extract subdomains from CertSpotter data
        all_subdomains = set()
        for entry in data:
            dns_names = entry.get('dns_names', [])
            for name in dns_names:
                name = name.strip().lower()
                name = name.lstrip('*.')
                if name and name.endswith(domain) and name != domain:
                    all_subdomains.add(name)
                elif name == domain:
                    all_subdomains.add(name)

        return _save_ct_results(scan, domain, all_subdomains, seen_subdomains, 'CertSpotter')

    except Exception as e:
        ScanLog.objects.create(
            scan=scan,
            module='ct_scanner',
            level='INFO',
            message=f'CertSpotter query encountered issue: {str(e)[:200]}. '
                    f'Continuing with other modules.'
        )
        return 0


def _save_ct_results(scan, domain, all_subdomains, seen_subdomains, source_name):
    """
    Filter and save CT-discovered subdomains to the database.
    Shared logic between crt.sh and CertSpotter results.
    """
    discovered_count = 0

    ScanLog.objects.create(
        scan=scan,
        module='ct_scanner',
        level='INFO',
        message=f'Found {len(all_subdomains)} unique subdomains in CT logs ({source_name})'
    )

    # Filter for API-related subdomains
    api_subdomains = set()
    for subdomain in all_subdomains:
        prefix = subdomain.replace(f'.{domain}', '').replace(domain, '')
        if prefix and API_KEYWORDS.search(prefix):
            api_subdomains.add(subdomain)

    # If no API-specific subdomains found, include all subdomains
    subdomains_to_save = api_subdomains if api_subdomains else all_subdomains

    ScanLog.objects.create(
        scan=scan,
        module='ct_scanner',
        level='INFO',
        message=f'Identified {len(api_subdomains)} API-related subdomains out of {len(all_subdomains)} total'
    )

    # Save discovered subdomains as endpoints
    for subdomain in subdomains_to_save:
        if subdomain in seen_subdomains:
            continue
        seen_subdomains.add(subdomain)

        try:
            display_url = f'https://{subdomain}/'
            fp = hashlib.sha256(f"{scan.id}:ct_logs:{subdomain.lower()}:host_discovery".encode('utf-8')).hexdigest()
            ev, created = EndpointEvidence.objects.get_or_create(
                scan=scan,
                fingerprint=fp,
                defaults={
                    'host': subdomain.lower(),
                    'source_type': 'ct_logs',
                    'evidence_type': 'host_discovery',
                    'evidence_value': subdomain,
                    'source_url': display_url[:2000],
                    'source_record_id': source_name,
                    'query_status': 'SUCCESS_WITH_RESULTS',
                    'verification_status': 'UNCHECKED',
                    'raw_metadata': {
                        'subdomain': subdomain,
                        'source': source_name,
                        'is_api_specific': (subdomain in api_subdomains)
                    },
                    'quality_scores': {
                        'freshness': 0.70,
                        'reliability': 0.65,
                        'provenance': 0.80,
                        'verification': 0.35,
                        'corroboration': 1.0,
                        'overall_quality': 0.60,
                    },
                    'notes': f'Certificate transparency host discovery from {source_name}'
                }
            )
            discovered_count += 1
        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='ct_scanner',
                level='WARNING',
                message=f'Failed to save subdomain {subdomain}: {str(e)[:100]}'
            )

    # Record scanner execution outcome
    run_status = 'SUCCESS_WITH_RESULTS' if discovered_count > 0 else 'SUCCESS_NO_RESULTS'
    ScanSourceRun.objects.update_or_create(
        scan=scan,
        source_name='ct_logs',
        defaults={
            'status': run_status,
            'items_found': discovered_count,
            'executed_at': timezone.now()
        }
    )

    ScanLog.objects.create(
        scan=scan,
        module='ct_scanner',
        level='SUCCESS',
        message=f'CT scan complete: {len(api_subdomains)} API-related subdomains discovered as host evidence (via {source_name})'
    )

    return discovered_count
