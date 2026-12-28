"""
ShadowHunter — Evidence Normalizers
====================================
Standardizes URLs, paths, hostnames, HTTP methods, and status codes across
heterogeneous discovery connectors for accurate deduplication and matching.
"""

import re
from urllib.parse import urlparse, unquote
from typing import Optional, Any


STANDARD_HTTP_METHODS = {'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'}


def normalize_hostname(hostname: str) -> str:
    """
    Standardize hostnames for canonical inventory lookup and matching.
    
    Operations:
    1. Lowercase and strip whitespace.
    2. Strip protocol prefix if present (e.g. 'https://api.example.com' -> 'api.example.com').
    3. Strip default ports (:80, :443).
    4. Strip trailing dots.
    5. Convert International Domain Names (IDN) to Punycode ASCII.
    """
    if not hostname or not isinstance(hostname, str):
        return ''

    host = hostname.strip().lower()
    if '://' in host:
        try:
            parsed = urlparse(host)
            host = parsed.netloc or parsed.path
        except Exception:
            pass

    # Strip port if present
    if ':' in host and not host.startswith('['):
        parts = host.split(':')
        port = parts[-1]
        if port in ('80', '443'):
            host = parts[0]
        else:
            host = parts[0]  # Standardize on pure hostname for endpoint scoping

    host = host.rstrip('.')

    # IDN to Punycode
    try:
        host = host.encode('idna').decode('ascii')
    except Exception:
        pass

    return host


def normalize_url_path(path: str) -> str:
    """
    Normalize a URL path for canonical API endpoint deduplication.
    
    Operations:
    1. Strip whitespace.
    2. Remove query parameters and fragments.
    3. Decode safe percent-encoded characters.
    4. Collapse redundant consecutive slashes (e.g., '//api///v1' -> '/api/v1').
    5. Strip trailing slashes (except root '/').
    6. Ensure leading slash.
    7. Convert path to lowercase for case-insensitive matching.
    """
    if not path or not isinstance(path, str):
        return '/'

    p = path.strip()

    # If full URL passed, extract path
    if '://' in p:
        try:
            p = urlparse(p).path or '/'
        except Exception:
            pass

    # Strip query string and fragment
    if '?' in p:
        p = p.split('?')[0]
    if '#' in p:
        p = p.split('#')[0]

    # Decode safe percent-encoded characters
    try:
        p = unquote(p)
    except Exception:
        pass

    # Collapse multiple consecutive slashes
    p = re.sub(r'/+', '/', p)

    # Ensure leading slash
    if not p.startswith('/'):
        p = '/' + p

    # Strip trailing slash if length > 1
    if len(p) > 1 and p.endswith('/'):
        p = p.rstrip('/')

    return p.lower()


def normalize_http_method(method: str) -> str:
    """
    Normalize HTTP method verbs to uppercase RFC 7231 standard or UNKNOWN.
    """
    if not method or not isinstance(method, str):
        return 'UNKNOWN'

    clean_method = method.strip().upper()
    if clean_method in STANDARD_HTTP_METHODS:
        return clean_method
    return 'UNKNOWN'


def normalize_status_code(code: Any) -> Optional[int]:
    """
    Safely cast status codes to valid HTTP integers in [100, 599] or None.
    """
    if code is None:
        return None
    try:
        int_code = int(code)
        if 100 <= int_code <= 599:
            return int_code
        return None
    except (ValueError, TypeError):
        return None


def derive_verification_status(status_code: Optional[int]) -> str:
    """
    Derives forensic verification status based on observed HTTP response code.
    """
    if status_code is None:
        return 'UNCHECKED'
    if 200 <= status_code < 300:
        return 'ACTIVE_2XX'
    elif 400 <= status_code < 500:
        return 'ACTIVE_4XX'
    elif status_code >= 500:
        return 'INACTIVE_TIMEOUT'
    return 'UNVERIFIED'

