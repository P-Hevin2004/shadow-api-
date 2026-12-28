"""
ShadowHunter — Advanced API Route Normalizer & Version Detection (Phase 2.5-A)
=============================================================================
Provides safe route template normalization, dynamic parameter standardisation,
percent-encoding resolution, and semantic API version extraction without
compromising historical endpoint identity or backward compatibility.
"""

import re
import posixpath
from typing import Tuple, Optional, List, Dict, Any
from urllib.parse import urlparse, unquote, parse_qs

# Static assets to exclude from API discovery
STATIC_ASSET_EXTENSIONS = frozenset({
    'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'svg', 'ico',
    'css', 'less', 'scss',
    'woff', 'woff2', 'ttf', 'eot', 'otf',
    'map', 'pdf', 'zip', 'tar', 'gz',
    'mp3', 'mp4', 'wav', 'avi', 'mov', 'webm',
})

# Ordinary navigation pages to exclude from passive HTML scraping unless explicitly API
COMMON_PAGE_EXTENSIONS = frozenset({'html', 'htm', 'php', 'asp', 'aspx', 'jsp'})

# API Version Regex Patterns
API_VERSION_PATTERNS = [
    # /api/v1/ or /api/v2.1/
    re.compile(r'/(?:api/)?v(\d+(?:\.\d+)?)(?:/|$)', re.IGNORECASE),
    # Date-based versions: /api/2025-01/ or /v2025-01-15/
    re.compile(r'/(?:api/|v)?(\d{4}-\d{2}(?:-\d{2})?)(?:/|$)', re.IGNORECASE),
]


def extract_api_version(path: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Identifies API versioning schemes within a path without altering the route.

    Returns:
        (version_string, version_format) or (None, None)
    """
    if not path:
        return None, None

    for pat in API_VERSION_PATTERNS:
        match = pat.search(path)
        if match:
            ver = match.group(1)
            if '-' in ver:
                return ver, 'date'
            elif '.' in ver:
                return f"v{ver}", 'semver'
            else:
                return f"v{ver}", 'major'

    return None, None


def normalize_route_template(raw_path: str) -> Tuple[str, Optional[str], Optional[str], List[str]]:
    """
    Standardizes a route into a canonical template while preserving parameter semantics.

    Operations:
    1. Strip whitespace.
    2. Extract and separate query string parameter names.
    3. Strip fragments.
    4. Decode safe percent-encoded characters.
    5. Collapse redundant consecutive slashes.
    6. Normalize dynamic template expressions (${var}, ${obj.id}, :id, {id}) to {param_name}.
    7. Ensure leading slash and strip trailing slash (except root '/').
    8. Extract API version metadata.

    Returns:
        Tuple: (canonical_route, api_version, version_format, query_params)
    """
    if not raw_path or not isinstance(raw_path, str):
        return '/', None, None, []

    p = raw_path.strip()

    # If full URL passed, isolate the path and query
    if '://' in p or (p.startswith('//') and '.' in p[2:].split('/')[0]):
        try:
            # Handle protocol-relative URL
            url_to_parse = 'http:' + p if p.startswith('//') else p
            parsed = urlparse(url_to_parse)
            p = parsed.path or '/'
            if parsed.query:
                p = f"{p}?{parsed.query}"
        except Exception:
            pass

    # Extract query parameters
    query_params = []
    if '?' in p:
        path_part, query_part = p.split('?', 1)
        p = path_part
        # Extract query parameter keys without values
        try:
            parsed_qs = parse_qs(query_part, keep_blank_values=True)
            query_params = sorted(list(parsed_qs.keys()))
        except Exception:
            for pair in query_part.split('&'):
                if '=' in pair:
                    query_params.append(pair.split('=', 1)[0])
                elif pair:
                    query_params.append(pair)
            query_params = sorted(list(set(query_params)))

    # Strip URL fragments
    if '#' in p:
        p = p.split('#', 1)[0]

    # Decode safe percent-encoded characters
    try:
        p = unquote(p)
    except Exception:
        pass

    # Normalize dot segments (/api/v1/../v2 -> /api/v2, /api/./v1 -> /api/v1)
    try:
        p = posixpath.normpath(p)
    except Exception:
        pass

    # Collapse multiple consecutive slashes
    p = re.sub(r'/+', '/', p)

    # Normalize JavaScript template literals: ${userId} -> {userId}
    p = re.sub(r'\$\{([a-zA-Z0-9_\.]+)\}', r'{\1}', p)

    # Normalize Express/Koa colon parameters: :userId -> {userId}
    p = re.sub(r'/:([a-zA-Z0-9_]+)', r'/{\1}', p)

    # Ensure leading slash
    if not p.startswith('/'):
        p = '/' + p

    # Strip trailing slash if length > 1
    if len(p) > 1 and p.endswith('/'):
        p = p.rstrip('/')

    # Lowercase path components, but preserve parameter template casing inside braces
    # e.g., /api/v1/users/{userId} -> /api/v1/users/{userId}
    def lowercase_outside_braces(text: str) -> str:
        parts = []
        last_idx = 0
        for m in re.finditer(r'\{[^{}]+\}', text):
            parts.append(text[last_idx:m.start()].lower())
            parts.append(m.group(0))  # Preserve param casing
            last_idx = m.end()
        parts.append(text[last_idx:].lower())
        return ''.join(parts)

    p = lowercase_outside_braces(p)

    # Extract version metadata
    version, ver_format = extract_api_version(p)

    return p, version, ver_format, query_params


def normalize_discovery_hostname(host: str) -> str:
    """
    Standardize hostnames for discovery candidate assignment.
    Strips protocols, default ports (80, 443), trailing dots, converts IDN to Punycode.
    """
    if not host or not isinstance(host, str):
        return ''

    h = host.strip().lower()
    if '://' in h:
        try:
            parsed = urlparse(h)
            h = parsed.netloc or parsed.path
        except Exception:
            pass

    # Handle IPv6 brackets: [2001:db8::1] or [2001:db8::1]:8080
    if h.startswith('['):
        if ']' in h:
            bracket_end = h.index(']')
            ip_part = h[1:bracket_end]
            port_part = h[bracket_end + 1:]
            if port_part.startswith(':'):
                port = port_part[1:]
                if port in ('80', '443'):
                    return f"[{ip_part}]"
                return f"[{ip_part}]:{port}"
            return f"[{ip_part}]"

    # Handle standard host:port
    if ':' in h:
        parts = h.rsplit(':', 1)
        if len(parts) == 2 and parts[1].isdigit():
            port = parts[1]
            host_name = parts[0]
            if port in ('80', '443'):
                h = host_name
            else:
                h = f"{host_name.rstrip('.')}:{port}"
                return h

    h = h.rstrip('.')

    # IDN to Punycode
    try:
        h = h.encode('idna').decode('ascii')
    except Exception:
        pass

    return h


def is_candidate_api_route(path: str) -> bool:
    """
    Evaluates whether an extracted path qualifies as an API candidate.
    Excludes static assets, data URIs, javascript URIs, and ordinary documents.
    """
    if not path or not isinstance(path, str):
        return False

    p = path.strip()
    if len(p) < 2:
        return False

    # Reject non-HTTP URIs
    if p.lower().startswith(('data:', 'blob:', 'javascript:', 'mailto:', 'tel:', 'file:')):
        return False

    # Check file extension
    clean_p = p.split('?')[0].split('#')[0]
    if '.' in clean_p:
        ext = clean_p.rsplit('.', 1)[-1].lower()
        if ext in STATIC_ASSET_EXTENSIONS:
            return False
        # Ordinary HTML/PHP documents are excluded unless path explicitly contains an API prefix
        if ext in COMMON_PAGE_EXTENSIONS:
            if not re.search(r'/(?:api|rest|v\d+|graphql)/', clean_p, re.IGNORECASE):
                return False

    # Check for empty path or fragment only
    if p in ('/', '//', '#'):
        return False

    return True
