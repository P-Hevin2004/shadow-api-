"""
ShadowHunter - JavaScript Source Scraper (Phase 3)
===================================================
Crawls the target website, downloads JavaScript files,
and extracts hidden API endpoint references using regex patterns.
"""

import re
import hashlib
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from django.utils import timezone

from scanner.models import DiscoveredEndpoint, ScanLog, EndpointEvidence, ScanSourceRun
from scanner.modules.evidence_quality import evaluate_evidence_quality
from scanner.modules.http_client import (
    robust_request, create_session, resolve_domain
)
from scanner.modules.utils import normalize_path, guess_http_method
from scanner.modules.wayback_scanner import EXCLUDE_PATTERNS

# Regex patterns to extract API endpoints from JavaScript source
# Regex patterns to extract API endpoints from JavaScript source and HTML
API_EXTRACTION_PATTERNS = [
    # Direct API / REST / Versioned path references: "/api/v1/users", "/rest/data", "/v1/items"
    re.compile(r'["\'](\/?(?:api|rest|v[0-9]+|graphql|auth|login|signin|signup|register|users?|admin|config|status|health|export|import|upload|download|notes?|dashboard|account|profile|query|search|token|oauth|webhook|callback|item|feed|app|service|gateway|microservice)\/[a-zA-Z0-9_\-\/\.]*)["\']', re.IGNORECASE),
    # Fetch calls: fetch("/any/endpoint")
    re.compile(r'fetch\s*\(\s*["\']([^"\']+)["\']'),
    # Axios calls: axios.get("/any/endpoint")
    re.compile(r'axios\s*\.\s*(?:get|post|put|delete|patch|request)\s*\(\s*["\']([^"\']+)["\']'),
    # XMLHttpRequest: xhr.open("GET", "/any/endpoint")
    re.compile(r'\.open\s*\(\s*["\'](?:GET|POST|PUT|DELETE|PATCH)["\']\s*,\s*["\']([^"\']+)["\']'),
    # jQuery AJAX: $.ajax({url: "/any/endpoint"}) or $.get("/any/endpoint")
    re.compile(r'\$\.(?:ajax|get|post)\s*\(\s*(?:\{[^}]*url\s*:\s*)?["\']([^"\']+)["\']'),
    # URL assignments: apiUrl = "/api/v2/data"
    re.compile(r'(?:url|endpoint|path|route|api_?url|base_?url|api_?path|action)\s*[:=]\s*["\']([^"\']+)["\']', re.IGNORECASE),
    # Full URL references matching target domain or API words
    re.compile(r'["\'](https?://[^"\']*(?:/api/|/rest/|/v[0-9]+/|/auth/|/login|/signin|/signup|/graphql|/users?|/admin|/notes?|/config|/status|/health)[^"\']*)["\']', re.IGNORECASE),
    # Any route-like string literal starting with / with at least 2 segments and ending with common API extension
    re.compile(r'["\'](\/[a-zA-Z0-9_\-\.]+(?:\/[a-zA-Z0-9_\-\/\.]*)\.(?:json|xml|csv|yaml|yml|ajax))["\']', re.IGNORECASE),
]

# Maximum number of JS files to download
MAX_JS_FILES = 50
# Maximum JS file size (2 MB)
MAX_JS_SIZE = 2 * 1024 * 1024


def scrape_javascript(scan):
    """
    Scrape JavaScript files for hidden API endpoint references.

    Args:
        scan: ScanTarget model instance

    Returns:
        int: Number of unique endpoints discovered
    """
    domain = scan.domain
    discovered_count = 0
    seen_paths = set()

    ScanLog.objects.create(
        scan=scan,
        module='js_scraper',
        level='INFO',
        message=f'Starting JavaScript scraping for: {domain}'
    )

    # Pre-validate DNS for the target domain
    if not resolve_domain(domain):
        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='WARNING',
            message=f'Cannot resolve DNS for {domain}. Skipping JS scraping. '
                    f'Check that the domain exists and your internet connection is working.'
        )
        return 0

    # Create a session with connection pooling for all requests
    session = create_session()

    def log_progress(msg):
        """Helper for retry progress logging."""
        ScanLog.objects.create(
            scan=scan, module='js_scraper', level='INFO', message=msg
        )

    try:
        # Step 1: Fetch the homepage HTML (try HTTPS first, then HTTP)
        base_url = f'https://{domain}'
        html_content = None

        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='INFO',
            message=f'Fetching homepage: {base_url}'
        )

        try:
            response = robust_request(
                base_url,
                session=session,
                max_retries=2,
                base_timeout=20,
                log_func=log_progress,
                allowed_hosts=[domain],
            )
            html_content = response.text
            # Update base_url to final URL after redirects
            base_url = response.url

        except Exception as e:
            ScanLog.objects.create(
                scan=scan,
                module='js_scraper',
                level='INFO',
                message=f'HTTPS failed ({str(e)[:100]}), trying HTTP...'
            )
            # Fallback to HTTP
            try:
                base_url = f'http://{domain}'
                response = robust_request(
                    base_url,
                    session=session,
                    max_retries=2,
                    base_timeout=20,
                    log_func=log_progress,
                    allowed_hosts=[domain],
                )
                html_content = response.text
                base_url = response.url
            except Exception as e2:
                ScanLog.objects.create(
                    scan=scan,
                    module='js_scraper',
                    level='WARNING',
                    message=f'Could not fetch {domain} via HTTPS or HTTP: {str(e2)[:150]}. '
                            f'Skipping JS scraping.'
                )
                session.close()
                return 0

        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='INFO',
            message=f'Successfully fetched homepage ({len(html_content)} bytes). Analyzing content...'
        )

        # Step 2 & 3: Helper to process HTML for inline APIs and JS files
        js_urls = set()

        def process_html(html, current_url):
            # Extract inline APIs
            inline_apis = extract_apis_from_source(html, domain)
            for api_path in inline_apis:
                normalized = normalize_js_path(api_path, domain)
                if normalized and normalized not in seen_paths:
                    seen_paths.add(normalized)
            
            s = BeautifulSoup(html, 'html.parser')
            
            # Extract forms (action endpoints are high-confidence API/submission targets)
            for form in s.find_all('form', action=True):
                action = form.get('action', '')
                if action and not action.startswith(('javascript:', 'mailto:', '#')):
                    full_action = urljoin(current_url, action)
                    parsed_act = urlparse(full_action)
                    if parsed_act.netloc == domain or not parsed_act.netloc:
                        normalized = normalize_js_path(parsed_act.path, domain)
                        if normalized and normalized not in seen_paths and is_valid_api_path(normalized):
                            seen_paths.add(normalized)

            # Extract internal links that look like application endpoints or API routes
            for a_tag in s.find_all('a', href=True):
                href = a_tag.get('href', '')
                if href and not href.startswith(('javascript:', 'mailto:', '#')):
                    full_link = urljoin(current_url, href)
                    parsed_link = urlparse(full_link)
                    if parsed_link.netloc == domain or not parsed_link.netloc:
                        normalized = normalize_js_path(parsed_link.path, domain)
                        if normalized and normalized != '/' and normalized not in seen_paths and is_valid_api_path(normalized):
                            seen_paths.add(normalized)

            # Find JS files
            script_tags = s.find_all('script', src=True)
            for tag in script_tags:
                src = tag.get('src', '')
                if src:
                    full_url = urljoin(current_url, src)
                    parsed = urlparse(full_url)
                    if parsed.scheme in ('http', 'https'):
                        ext = parsed.path.rsplit('.', 1)[-1].lower() if '.' in parsed.path else ''
                        if ext in ('js', 'mjs', 'jsx', 'ts', 'tsx') or 'javascript' in src.lower():
                            js_urls.add(full_url)
                        elif ext not in ('css', 'png', 'jpg', 'svg', 'gif', 'ico', 'woff', 'woff2'):
                            js_urls.add(full_url)
            return s

        # Process homepage
        soup = process_html(html_content, base_url)

        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='INFO',
            message=f'Found {len(seen_paths)} API references in HTML source'
        )

        # Depth-1 crawling: find internal links on homepage
        internal_links = set()
        for a_tag in soup.find_all('a', href=True):
            href = a_tag.get('href', '')
            full_link = urljoin(base_url, href)
            parsed_link = urlparse(full_link)
            if parsed_link.netloc == domain and parsed_link.scheme in ('http', 'https'):
                # Avoid visiting the exact homepage again
                if full_link.rstrip('/') != base_url.rstrip('/'):
                    internal_links.add(full_link)

        # Visit up to 5 internal links to find more JS files
        pages_to_visit = list(internal_links)[:5]
        if pages_to_visit:
            ScanLog.objects.create(
                scan=scan, module='js_scraper', level='INFO',
                message=f'Crawling {len(pages_to_visit)} internal pages for more scripts...'
            )
            for link in pages_to_visit:
                try:
                    resp = robust_request(
                        link,
                        session=session,
                        max_retries=1,
                        base_timeout=15,
                        log_func=None,
                        allowed_hosts=[domain],
                    )
                    if resp.status_code == 200:
                        process_html(resp.text, resp.url)
                except Exception:
                    continue

        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='INFO',
            message=f'Found {len(js_urls)} JavaScript files to analyze'
        )

        # Step 4: Download and analyze each JS file using session pooling
        js_analyzed = 0
        js_failed = 0
        for js_url in list(js_urls)[:MAX_JS_FILES]:
            try:
                js_response = robust_request(
                    js_url,
                    session=session,
                    max_retries=1,
                    base_timeout=12,
                    stream=True,
                    log_func=None,  # Quiet for individual JS files
                )

                # Check content length before downloading
                content_length = js_response.headers.get('content-length')
                if content_length and int(content_length) > MAX_JS_SIZE:
                    continue

                # Process the response
                if js_response.status_code == 200:
                    js_content = js_response.text[:MAX_JS_SIZE]
                    js_apis = extract_apis_from_source(js_content, domain)

                    for api_path in js_apis:
                        normalized = normalize_js_path(api_path, domain)
                        if normalized and normalized not in seen_paths:
                            seen_paths.add(normalized)

                    js_analyzed += 1

            except Exception:
                js_failed += 1
                continue

        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='INFO',
            message=f'Analyzed {js_analyzed} JS files ({js_failed} failed), '
                    f'found {len(seen_paths)} unique API paths total'
        )

        # Step 5: Save discovered endpoints to database and record evidence
        for path in seen_paths:
            try:
                full_url = f'https://{domain}{path}' if not path.startswith('http') else path
                m = guess_http_method(path)
                ep, created = DiscoveredEndpoint.objects.get_or_create(
                    scan=scan,
                    path=path[:500],
                    http_method=m,
                    defaults={
                        'url': full_url[:2000],
                        'source': 'javascript',
                    }
                )
                if created:
                    discovered_count += 1

                # Record multi-source evidence observation
                fp = hashlib.sha256(f"{scan.id}:javascript:{domain}:{m}:{path}".encode('utf-8')).hexdigest()
                q_data = evaluate_evidence_quality({
                    'source_type': 'javascript',
                    'observed_at': timezone.now(),
                    'query_status': 'SUCCESS_WITH_RESULTS',
                    'source_url': full_url[:2000],
                    'source_record_id': 'frontend_script',
                    'raw_metadata': {'domain': domain, 'discovered_by': 'js_scraper'},
                    'fingerprint': fp,
                    'verification_status': 'UNCHECKED'
                }, assessment_target='active_shadow')

                EndpointEvidence.objects.get_or_create(
                    scan=scan,
                    fingerprint=fp,
                    defaults={
                        'endpoint': ep,
                        'host': domain.lower(),
                        'source_type': 'javascript',
                        'evidence_type': 'route_discovery',
                        'evidence_value': path,
                        'source_url': full_url[:2000],
                        'source_record_id': 'frontend_script',
                        'verification_status': 'UNCHECKED',
                        'query_status': 'SUCCESS_WITH_RESULTS',
                        'raw_metadata': {'domain': domain, 'discovered_by': 'js_scraper'},
                        'quality_scores': q_data,
                        'notes': 'Discovered via static client-side JavaScript scraping'
                    }
                )
            except Exception as e:
                ScanLog.objects.create(
                    scan=scan,
                    module='js_scraper',
                    level='WARNING',
                    message=f'Failed to save endpoint {path}: {str(e)[:100]}'
                )

        run_status = 'SUCCESS_WITH_RESULTS' if len(seen_paths) > 0 else 'SUCCESS_NO_RESULTS'
        ScanSourceRun.objects.update_or_create(
            scan=scan,
            source_name='js_scraper',
            defaults={'status': run_status, 'items_found': len(seen_paths), 'executed_at': timezone.now()}
        )

        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='SUCCESS',
            message=f'JavaScript scraping complete: {discovered_count} unique API endpoints discovered'
        )

    except Exception as e:
        ScanSourceRun.objects.update_or_create(
            scan=scan,
            source_name='js_scraper',
            defaults={'status': 'FAILED', 'items_found': 0, 'error_message': str(e)[:200], 'executed_at': timezone.now()}
        )
        ScanLog.objects.create(
            scan=scan,
            module='js_scraper',
            level='ERROR',
            message=f'JavaScript scraper error: {str(e)[:200]}'
        )

    finally:
        session.close()

    return discovered_count


def extract_apis_from_source(source_text, domain):
    """
    Extract API endpoint paths from source text using regex patterns.

    Args:
        source_text: JavaScript or HTML source code
        domain: Target domain for context

    Returns:
        set: Unique API paths found
    """
    found_paths = set()

    for pattern in API_EXTRACTION_PATTERNS:
        matches = pattern.findall(source_text)
        for match in matches:
            # Handle tuple matches from patterns with groups
            path = match if isinstance(match, str) else match[-1] if match else ''
            if path and is_valid_api_path(path):
                found_paths.add(path)

    return found_paths


def normalize_js_path(path, domain):
    """Normalize an extracted API path using the shared normalize_path utility."""
    if not path:
        return None

    # If it's a full URL, extract just the path
    if path.startswith('http'):
        parsed = urlparse(path)
        path = parsed.path

    # Clean up quotes
    path = path.strip().strip('"').strip("'")

    # Delegate to shared normalizer
    path = normalize_path(path)

    # Minimum path length
    if len(path) < 2:
        return None

    return path


def is_valid_api_path(path):
    """Check if a path looks like a valid API endpoint."""
    if not path or len(path) < 3:
        return False

    # Skip data URIs and blobs
    if path.startswith(('data:', 'blob:', 'javascript:', 'mailto:')):
        return False

    if EXCLUDE_PATTERNS.search(path):
        return False
        
    if re.search(r'/(?:docs?|javadoc|api-docs?)/.*(?:\.html?|\.md)?$', path, re.IGNORECASE):
        return False

    # Skip obvious non-API paths
    skip_patterns = [
        r'^//$',  # Protocol-relative empty
        r'^\s*$',  # Empty
        r'^#',  # Fragment only
    ]
    for pattern in skip_patterns:
        if re.search(pattern, path, re.IGNORECASE):
            return False

    return True
