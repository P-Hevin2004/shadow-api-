"""
ShadowHunter — Endpoint Verification & Liveness Assessment Module
================================================================
Provides principled, non-mutating HTTP verification of API endpoint presence,
distinguishing genuine route existence from generic error pages, WAF blocks,
rate limits, connection timeouts, and generic authentication middleware.

Verification Status Model:
--------------------------
- CONFIRMED_ACTIVE: High-confidence evidence that the route exists in the server's routing table
                    (e.g., meaningful 2xx, 405 Method Not Allowed with Allow header,
                    or 401/403 with route-specific authentication indicators and confirmed method).
- LIKELY_ACTIVE: Probable route existence (e.g., route-specific redirect to auth flow,
                 structured API client-error, or host/path confirmed but discovered HTTP method
                 is not confirmed via Allow header).
- INACTIVE: Confirmed absent or retired (e.g., HTTP 404 Not Found, 410 Gone,
            or generic soft-404 HTML error page).
- AMBIGUOUS: Inconclusive response that cannot verify route existence
             (e.g., generic 500 Internal Server Error, 429 Rate Limit,
             generic CDN/WAF perimeter block, generic auth middleware without route evidence,
             or network connection refused).
- UNVERIFIED: Unchecked / historical sighting only, or connection timed out.
              Must NOT be conflated with confirmed inactive.

Verification Provenance Model (8 Mandatory Forensic Fields):
-----------------------------------------------------------
1. discovered_method: Original HTTP verb from discovery source (GET, POST, etc.)
2. probe_method: Actual non-mutating HTTP probe method used (HEAD, OPTIONS, GET)
3. status_code: HTTP response status code (or None if connection failed)
4. response_headers: Clean dictionary of response headers returned by the server
5. response_signature: Cryptographic / forensic signature of the response
6. verification_status: Fine-grained verification category
7. route_specific_evidence: Boolean indicating route existence is proven (not generic)
8. explanation: Audit-grade rationale explaining the classification decision
"""

import hashlib
import re
from typing import Any, Dict, Iterable, Optional
import requests

from scanner.modules.http_client import create_session
from scanner.utils.network import is_approved_local_target, is_safe_target_destination


# Patterns identifying generic soft-404 HTML responses masquerading as 200 OK
SOFT_404_PATTERNS = [
    re.compile(r'<title>[^<]*(404|not found|page not found|does not exist)[^<]*</title>', re.IGNORECASE),
    re.compile(r'<h1>[^<]*(404|not found|page not found)[^<]*</h1>', re.IGNORECASE),
    re.compile(r'\b(the page you requested (could not|was not) found|page does not exist)\b', re.IGNORECASE),
]

# Patterns identifying generic WAF / Perimeter blocks (not route-specific)
GENERIC_WAF_PATTERNS = [
    re.compile(r'<title>[^<]*(attention required|access denied|cloudflare|incapsula|akamai)[^<]*</title>', re.IGNORECASE),
    re.compile(r'\b(checking your browser|ddos protection by|ray id:)\b', re.IGNORECASE),
]


def evaluate_http_response(
    status_code: Optional[int],
    headers: Optional[Dict[str, str]] = None,
    body: str = '',
    url: str = '',
    method: str = 'GET',
    error: Optional[Exception] = None,
    discovered_method: Optional[str] = None,
    probe_method: Optional[str] = None
) -> Dict[str, Any]:
    """
    Evaluates an HTTP response or network error to determine granular verification status
    and full forensic provenance.
    
    Args:
        status_code: HTTP status code, or None if connection failed
        headers: Dict of HTTP response headers
        body: Text body snippet (safe length, e.g. first 2KB)
        url: Probed URL
        method: HTTP method (legacy parameter, default 'GET')
        error: Network Exception if request failed
        discovered_method: Original HTTP verb discovered for the endpoint (e.g. POST, PUT)
        probe_method: Non-mutating probe method executed (e.g. HEAD, OPTIONS, GET)
        
    Returns:
        Dict containing 8 provenance fields plus forensic metadata:
            - discovered_method: str
            - probe_method: str
            - status_code: int or None
            - response_headers: dict
            - response_signature: str
            - verification_status: str (and alias 'status')
            - route_specific_evidence: bool
            - explanation: str
            - method_confirmed: bool
            - is_generic_error: bool
            - redirect_url: str
    """
    headers = headers or {}
    lower_headers = {k.lower(): v for k, v in headers.items()}
    content_type = lower_headers.get('content-type', '').lower()
    server = lower_headers.get('server', '')
    location = lower_headers.get('location', '')
    allow = lower_headers.get('allow', '')
    www_auth = lower_headers.get('www-authenticate', '')

    disc_m = (discovered_method or method or 'GET').upper()
    probe_m = (probe_method or ('OPTIONS' if method == 'OPTIONS' else 'HEAD')).upper()

    def _build_result(
        status: str,
        code: Optional[int],
        sig: str,
        loc: str,
        is_generic: bool,
        route_ev: bool,
        method_conf: bool,
        expl: str
    ) -> Dict[str, Any]:
        return {
            'status': status,
            'verification_status': status,
            'status_code': code,
            'response_headers': dict(headers),
            'response_signature': sig,
            'redirect_url': loc,
            'is_generic_error': is_generic,
            'route_specific_evidence': route_ev,
            'discovered_method': disc_m,
            'probe_method': probe_m,
            'method_confirmed': method_conf,
            'explanation': expl
        }

    # 1. Handle Network Errors & Timeouts
    if error is not None:
        err_str = str(error).lower()
        if 'timeout' in err_str or 'timed out' in err_str:
            return _build_result(
                status='UNVERIFIED',
                code=None,
                sig='NETWORK_TIMEOUT',
                loc='',
                is_generic=False,
                route_ev=False,
                method_conf=False,
                expl='Connection timed out; endpoint activity could not be established without reliable connectivity. Must not be confused with confirmed inactive.'
            )
        return _build_result(
            status='AMBIGUOUS',
            code=None,
            sig='CONNECTION_FAILED',
            loc='',
            is_generic=True,
            route_ev=False,
            method_conf=False,
            expl=f'Connection failed ({str(error)[:120]}); host unreachable or port closed; route presence is ambiguous.'
        )

    # 2. Handle Unprobed / Null Status
    if status_code is None:
        return _build_result(
            status='UNVERIFIED',
            code=None,
            sig='UNPROBED',
            loc='',
            is_generic=False,
            route_ev=False,
            method_conf=False,
            expl='Endpoint sighting recorded from historical archives or source text; live network verification has not been performed.'
        )

    # Generate response signature for audit trail
    sig_raw = f"{status_code}:{content_type}:{server}:{len(body)}"
    signature = hashlib.sha256(sig_raw.encode('utf-8', errors='replace')).hexdigest()[:16]

    # Parse allowed methods from Allow header if present
    allowed_methods = [m.strip().upper() for m in allow.split(',')] if allow else []

    # 3. HTTP 404 Not Found & 410 Gone -> INACTIVE
    if status_code in (404, 410):
        status_name = '404 Not Found' if status_code == 404 else '410 Gone'
        return _build_result(
            status='INACTIVE',
            code=status_code,
            sig=signature,
            loc=location,
            is_generic=False,
            route_ev=False,
            method_conf=False,
            expl=f'Endpoint returned HTTP {status_name}; confirmed absent or retired on target host.'
        )

    # 4. HTTP 500, 502, 503, 504 -> AMBIGUOUS
    if status_code in (500, 502, 503, 504):
        return _build_result(
            status='AMBIGUOUS',
            code=status_code,
            sig=signature,
            loc=location,
            is_generic=True,
            route_ev=False,
            method_conf=False,
            expl=f'Endpoint returned generic server error HTTP {status_code}; does not confirm genuine route existence or valid application functionality.'
        )

    # 5. HTTP 429 Too Many Requests -> AMBIGUOUS
    if status_code == 429:
        return _build_result(
            status='AMBIGUOUS',
            code=status_code,
            sig=signature,
            loc=location,
            is_generic=True,
            route_ev=False,
            method_conf=False,
            expl='HTTP 429 indicates target host rate limiting; does not prove existence of this specific route.'
        )

    # 6. HTTP 401 Unauthorized & 403 Forbidden -> Route-specific auth vs generic middleware
    if status_code in (401, 403):
        has_www_auth = bool(www_auth)
        is_json = 'application/json' in content_type or 'application/problem+json' in content_type
        has_api_header = any(h.startswith('x-api') or h.startswith('x-ratelimit') for h in lower_headers)
        
        body_lower = body.lower()
        has_structured_auth_error = is_json and any(
            k in body_lower for k in ('unauthorized', 'forbidden', 'token', 'api key', 'jwt', 'credentials', 'permission', 'scope', 'auth')
        )
        is_waf_block = any(p.search(body) for p in GENERIC_WAF_PATTERNS) or ('cloudflare' in server.lower() and not is_json and not has_www_auth)

        # Check for generic boundary / authentication middleware lacking route evidence
        if is_waf_block or (not has_www_auth and not has_structured_auth_error and not has_api_header and not is_json):
            return _build_result(
                status='AMBIGUOUS',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=True,
                route_ev=False,
                method_conf=False,
                expl=f'HTTP {status_code} returned without WWW-Authenticate header or structured API error payload; generic perimeter or authentication middleware response does not confirm route existence.'
            )

        # Route-specific authentication gate confirmed
        if allow and disc_m in allowed_methods:
            return _build_result(
                status='CONFIRMED_ACTIVE',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=False,
                route_ev=True,
                method_conf=True,
                expl=f"Route existence confirmed via HTTP {status_code} with route-specific authentication gate, and discovered method '{disc_m}' confirmed in Allow header ('{allow}')."
            )
        elif disc_m in ('POST', 'PUT', 'PATCH', 'DELETE') and probe_m in ('HEAD', 'GET', 'OPTIONS'):
            return _build_result(
                status='LIKELY_ACTIVE',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=False,
                route_ev=True,
                method_conf=False,
                expl=f"Path confirmed active (HTTP {status_code} via {probe_m} probe), but discovered method '{disc_m}' was not confirmed via Allow header; method-level verification remains uncertain to preserve non-mutating safety."
            )
        else:
            method_conf = (disc_m in ('GET', 'HEAD', probe_m))
            st = 'CONFIRMED_ACTIVE' if method_conf else 'LIKELY_ACTIVE'
            auth_desc = f"WWW-Authenticate: '{www_auth}'" if has_www_auth else "structured API error payload"
            return _build_result(
                status=st,
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=False,
                route_ev=True,
                method_conf=method_conf,
                expl=f"Route existence confirmed via HTTP {status_code} with route-specific authentication gate ({auth_desc})."
            )

    # 7. HTTP 405 Method Not Allowed
    if status_code == 405:
        if allow:
            if disc_m in allowed_methods:
                return _build_result(
                    status='CONFIRMED_ACTIVE',
                    code=status_code,
                    sig=signature,
                    loc=location,
                    is_generic=False,
                    route_ev=True,
                    method_conf=True,
                    expl=f"HTTP 405 Method Not Allowed confirms route exists in server routing table and explicitly supports discovered method '{disc_m}' (Allow: '{allow}')."
                )
            else:
                return _build_result(
                    status='LIKELY_ACTIVE',
                    code=status_code,
                    sig=signature,
                    loc=location,
                    is_generic=False,
                    route_ev=True,
                    method_conf=False,
                    expl=f"HTTP 405 Method Not Allowed confirms route exists in server routing table, but server reported Allow: '{allow}', which does not include discovered method '{disc_m}'."
                )
        return _build_result(
            status='LIKELY_ACTIVE',
            code=status_code,
            sig=signature,
            loc=location,
            is_generic=False,
            route_ev=True,
            method_conf=False,
            expl=f"HTTP 405 Method Not Allowed indicates route is registered but rejects probe method '{probe_m}'; discovered method '{disc_m}' remains unconfirmed without Allow header."
        )

    # 8. HTTP 2xx Success -> Check Soft-404 and Method Uncertainty
    if 200 <= status_code < 300:
        is_html = 'text/html' in content_type
        if is_html and any(p.search(body) for p in SOFT_404_PATTERNS):
            return _build_result(
                status='INACTIVE',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=True,
                route_ev=False,
                method_conf=False,
                expl='HTTP 200 returned but response body matches generic HTML soft-404 error page. Confirmed inactive.'
            )

        if allow and disc_m in allowed_methods:
            return _build_result(
                status='CONFIRMED_ACTIVE',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=False,
                route_ev=True,
                method_conf=True,
                expl=f"Meaningful HTTP {status_code} response confirmed active; discovered method '{disc_m}' confirmed in Allow header ('{allow}')."
            )
        elif disc_m in ('POST', 'PUT', 'PATCH', 'DELETE') and probe_m in ('HEAD', 'GET', 'OPTIONS'):
            return _build_result(
                status='LIKELY_ACTIVE',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=False,
                route_ev=True,
                method_conf=False,
                expl=f"Path confirmed active (HTTP {status_code} via {probe_m} probe), but discovered method '{disc_m}' was not confirmed via Allow header; method-level verification remains uncertain to preserve non-mutating safety."
            )
        else:
            return _build_result(
                status='CONFIRMED_ACTIVE',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=False,
                route_ev=True,
                method_conf=True,
                expl=f"Meaningful HTTP {status_code} response confirmed active with Content-Type '{content_type}'."
            )

    # 9. HTTP 3xx Redirects
    if 300 <= status_code < 400:
        loc_lower = location.lower()
        if location and not loc_lower.endswith('/') and any(k in loc_lower for k in ('login', 'auth', 'api', 'v1', 'v2', 'oauth')):
            return _build_result(
                status='LIKELY_ACTIVE',
                code=status_code,
                sig=signature,
                loc=location,
                is_generic=False,
                route_ev=True,
                method_conf=False,
                expl=f"HTTP {status_code} redirected to route-specific target '{location}'."
            )
        return _build_result(
            status='AMBIGUOUS',
            code=status_code,
            sig=signature,
            loc=location,
            is_generic=True,
            route_ev=False,
            method_conf=False,
            expl=f"HTTP {status_code} generic redirect to '{location}'; route presence is ambiguous."
        )

    # 10. Fallback
    return _build_result(
        status='AMBIGUOUS',
        code=status_code,
        sig=signature,
        loc=location,
        is_generic=True,
        route_ev=False,
        method_conf=False,
        expl=f'Endpoint returned HTTP {status_code}; insufficient route-specific evidence.'
    )


def probe_endpoint_safely(
    url: str,
    method: str = 'GET',
    session: Optional[requests.Session] = None,
    timeout: int = 5,
    allowed_hosts: Optional[Iterable[str]] = None,
    head_response: Optional[requests.Response] = None,
) -> Dict[str, Any]:
    """
    Executes safe, non-mutating active verification probing.
    Strictly restricted to HEAD, safe OPTIONS, or GET Range: bytes=0-0.
    NEVER issues mutating requests (POST, PUT, PATCH, DELETE).
    Enforces SSRF, DNS-rebinding, and target-scope controls before connecting.
    """
    disc_m = (method or 'GET').upper()

    safe, reason, _ = is_safe_target_destination(
        url,
        allowed_hosts=allowed_hosts,
        require_dns=False,
    )
    if not safe:
        return evaluate_http_response(
            None,
            error=PermissionError(f"Blocked by SSRF/scope policy: {reason}"),
            url=url,
            method=disc_m,
            discovered_method=disc_m,
            probe_method='HEAD',
        )

    # Secondary check: if hostname resolves in DNS, refuse private/metadata resolutions immediately
    if is_approved_local_target(url):
        url = url.replace('https://', 'http://')
    else:
        dns_ok, dns_reason, pinned_ip = is_safe_target_destination(
            url, allowed_hosts=allowed_hosts, require_dns=True
        )
        # Only fail prior to session call when a concrete blocked IP or violation is returned;
        # real connections also enforce DNS pinning at TCP connect time via create_session().
        if not dns_ok and pinned_ip is None and 'Cannot safely resolve' not in dns_reason:
            return evaluate_http_response(
                None,
                error=PermissionError(f"Blocked by SSRF/scope policy: {dns_reason}"),
                url=url,
                method=disc_m,
                discovered_method=disc_m,
                probe_method='HEAD',
            )

    sess = session or create_session()

    # Reuse prior verified HEAD response cleanly to avoid duplicate outbound bursts
    if isinstance(head_response, requests.Response) and disc_m != 'OPTIONS':
        headers_dict = dict(head_response.headers)
        if head_response.status_code not in (405, 501) and not (
            head_response.status_code >= 400
            and not headers_dict.get('Allow')
            and 'www-authenticate' not in [k.lower() for k in headers_dict]
        ):
            return evaluate_http_response(
                head_response.status_code,
                headers=headers_dict,
                body='',
                url=url,
                method=disc_m,
                discovered_method=disc_m,
                probe_method='HEAD',
            )

    # If method is OPTIONS, probe directly with OPTIONS
    if disc_m == 'OPTIONS':
        try:
            resp = sess.options(url, timeout=timeout, allow_redirects=False)
            return evaluate_http_response(
                resp.status_code,
                headers=dict(resp.headers),
                body='',
                url=url,
                method=disc_m,
                discovered_method=disc_m,
                probe_method='OPTIONS'
            )
        except requests.exceptions.Timeout as e:
            return evaluate_http_response(None, error=e, url=url, method=disc_m, discovered_method=disc_m, probe_method='OPTIONS')
        except Exception as e:
            return evaluate_http_response(None, error=e, url=url, method=disc_m, discovered_method=disc_m, probe_method='OPTIONS')

    # Step 1: Attempt safe non-mutating HEAD request (reusing head_response if valid)
    try:
        resp = head_response if isinstance(head_response, requests.Response) else sess.head(
            url, timeout=timeout, allow_redirects=False
        )
        headers_dict = dict(resp.headers)
        
        # If HEAD returned 405 (Method Not Allowed) or server doesn't support HEAD:
        if resp.status_code in (405, 501) or (resp.status_code >= 400 and not headers_dict.get('Allow') and 'www-authenticate' not in [k.lower() for k in headers_dict]):
            try:
                opt_resp = sess.options(url, timeout=timeout, allow_redirects=False)
                opt_headers = dict(opt_resp.headers)
                if opt_resp.status_code in (200, 204) or opt_headers.get('Allow'):
                    return evaluate_http_response(
                        opt_resp.status_code,
                        headers=opt_headers,
                        body='',
                        url=url,
                        method=disc_m,
                        discovered_method=disc_m,
                        probe_method='OPTIONS'
                    )
            except Exception:
                pass

        # If still 405/400 and method is GET/HEAD/UNKNOWN, try GET with Range 0-0 (1 byte only)
        if disc_m in ('GET', 'HEAD', 'UNKNOWN') and (resp.status_code == 405 or resp.status_code >= 400):
            try:
                get_resp = sess.get(url, headers={'Range': 'bytes=0-0'}, timeout=timeout, allow_redirects=False)
                return evaluate_http_response(
                    get_resp.status_code,
                    headers=dict(get_resp.headers),
                    body=get_resp.text[:2048] if get_resp.text else '',
                    url=url,
                    method=disc_m,
                    discovered_method=disc_m,
                    probe_method='GET'
                )
            except Exception:
                pass

        return evaluate_http_response(
            resp.status_code,
            headers=headers_dict,
            body='',
            url=url,
            method=disc_m,
            discovered_method=disc_m,
            probe_method='HEAD'
        )

    except requests.exceptions.Timeout as e:
        return evaluate_http_response(None, error=e, url=url, method=disc_m, discovered_method=disc_m, probe_method='HEAD')
    except Exception as e:
        # Fallback to safe OPTIONS before giving up
        try:
            opt_resp = sess.options(url, timeout=timeout, allow_redirects=False)
            return evaluate_http_response(
                opt_resp.status_code,
                headers=dict(opt_resp.headers),
                body='',
                url=url,
                method=disc_m,
                discovered_method=disc_m,
                probe_method='OPTIONS'
            )
        except requests.exceptions.Timeout as te:
            return evaluate_http_response(None, error=te, url=url, method=disc_m, discovered_method=disc_m, probe_method='OPTIONS')
        except Exception as inner_e:
            return evaluate_http_response(None, error=inner_e, url=url, method=disc_m, discovered_method=disc_m, probe_method='OPTIONS')
