"""
ShadowHunter — Static JavaScript API Route Discovery Extractor (Phase 2.5-A)
===========================================================================
Extracts statically resolvable API routes, HTTP verbs, template literals,
Axios instances, Fetch calls, XHR invocations, and route arrays from JavaScript
source code without executing or evaluating untrusted code.
"""

import re
from typing import List, Dict, Any, Optional, Set, Tuple
from urllib.parse import urlparse

from .types import ExtractedRoute, ExtractionProvenance
from .normalizer import (
    normalize_route_template,
    normalize_discovery_hostname,
    is_candidate_api_route,
)

# Max routes to extract per file to prevent regex/loop exhaustion
DEFAULT_MAX_ROUTES = 5000
DEFAULT_MAX_SOURCE_BYTES = 10 * 1024 * 1024  # 10 MB

# Sensitive token pattern for redaction
SENSITIVE_SECRET_PATTERN = re.compile(
    r'(?i)(token|key|secret|password|bearer|auth|jwt|session)=([a-zA-Z0-9_\-\.\%]+)'
)


def strip_comments_preserve_lines(code: str) -> str:
    """
    Replaces comments (// and /* */) with whitespace, preserving newlines
    so line numbers and character offsets remain 100% accurate.
    """
    def replacer(match):
        s = match.group(0)
        if s.startswith('/'):
            return re.sub(r'[^\n]', ' ', s)
        return s

    pattern = re.compile(
        r'//.*?$|/\*.*?\*/|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"|`(?:\\.|[^\\`])*`',
        re.DOTALL | re.MULTILINE
    )
    return re.sub(pattern, replacer, code)


def resolve_string_concat_expr(expr_str: str) -> str:
    """
    Resolves basic string concatenation expressions into canonical route templates:
    e.g. "/api/v1/users/" + userId + "/roles" -> "/api/v1/users/{userId}/roles"
    """
    parts = [p.strip() for p in expr_str.split('+')]
    resolved_parts = []
    for part in parts:
        if (part.startswith(('"', "'", '`')) and part.endswith(('"', "'", '`')) and len(part) >= 2):
            resolved_parts.append(part[1:-1])
        elif re.match(r'^[a-zA-Z0-9_$\.]+$', part):
            var_name = part.split('.')[-1]
            resolved_parts.append(f"{{{var_name}}}")
        else:
            resolved_parts.append(part)
    return "".join(resolved_parts)


class JavaScriptRouteExtractor:
    """
    Safe static parser that analyzes JavaScript source code using structured
    pattern matching, lexical token extraction, and AST-like pattern recognition.
    """

    def __init__(
        self,
        max_routes: int = DEFAULT_MAX_ROUTES,
        max_bytes: int = DEFAULT_MAX_SOURCE_BYTES,
        default_hostname: Optional[str] = None
    ):
        self.max_routes = max_routes
        self.max_bytes = max_bytes
        self.default_hostname = default_hostname

    def extract_from_source(
        self,
        source_code: str,
        source_identifier: str = 'script.js'
    ) -> List[ExtractedRoute]:
        """
        Extracts candidate API routes from JavaScript source code.

        Guarantees:
        - NEVER executes or evaluates code.
        - Computes accurate 1-indexed line numbers.
        - Preserves HTTP methods when explicitly declared.
        - Separates WebSocket references from HTTP endpoints.
        - Normalizes dynamic template literals into standard route templates.
        - Records unresolved dynamic route expressions safely.
        - Limits maximum extracted routes to prevent resource exhaustion.
        """
        if not source_code or not isinstance(source_code, str):
            return []

        # Enforce size limit
        if len(source_code.encode('utf-8', errors='ignore')) > self.max_bytes:
            source_code = source_code[:self.max_bytes]

        # Strip comments while preserving character offsets and line numbers
        cleaned_code = strip_comments_preserve_lines(source_code)

        routes: List[ExtractedRoute] = []
        seen_keys: Set[Tuple[str, str, Optional[str]]] = set()

        # Precompute line offsets for fast 1-indexed line number lookup
        line_starts = [0]
        for m in re.finditer(r'\n', source_code):
            line_starts.append(m.end())

        def get_line_num(offset: int) -> int:
            """Binary search for line number from character offset."""
            import bisect
            return bisect.bisect_right(line_starts, offset)

        def add_route(
            raw_path: str,
            http_method: str,
            offset: int,
            technique: str,
            expr: str,
            is_dynamic: bool = False,
            is_unresolved: bool = False,
            unres_reason: Optional[str] = None,
            is_stale: bool = False,
            stale_reason: Optional[str] = None,
            is_ws: bool = False,
            hostname_override: Optional[str] = None,
            meta: Optional[Dict[str, Any]] = None
        ):
            if len(routes) >= self.max_routes:
                return

            if not raw_path:
                return

            # Redact secrets in raw path
            clean_path = SENSITIVE_SECRET_PATTERN.sub(r'\1=***REDACTED***', raw_path)

            # Determine hostname and absolute URL
            is_abs = False
            extracted_host = hostname_override
            target_path = clean_path

            if '://' in clean_path or clean_path.startswith('//'):
                is_abs = True
                try:
                    url_to_parse = 'http:' + clean_path if clean_path.startswith('//') else clean_path
                    parsed = urlparse(url_to_parse)
                    if parsed.netloc:
                        extracted_host = normalize_discovery_hostname(parsed.netloc)
                    target_path = parsed.path or '/'
                    if parsed.query:
                        target_path = f"{target_path}?{parsed.query}"
                except Exception:
                    pass

            if not extracted_host:
                extracted_host = self.default_hostname

            # Normalize route template
            canonical_route, ver, ver_fmt, q_params = normalize_route_template(target_path)

            # Route validation: must qualify as API candidate or WebSocket
            if not is_ws and not is_candidate_api_route(canonical_route):
                return

            # Check for stale or deprecated endpoint markers
            is_stale_ref = is_stale
            stale_msg = stale_reason
            if not is_stale_ref:
                context_window = source_code[max(0, offset - 200):offset]
                if '@deprecated' in context_window.lower() or 'deprecated' in context_window.lower():
                    is_stale_ref = True
                    stale_msg = 'Deprecated by JSDoc or code comment'
                elif canonical_route.startswith(('/api/v0', '/v0', '/rest/v0')) or '/v0/' in canonical_route:
                    is_stale_ref = True
                    stale_msg = 'Legacy v0 API route reference'

            # Deduplication key within file: (canonical_route, http_method, host)
            dedup_key = (canonical_route, http_method, extracted_host)
            if dedup_key in seen_keys:
                return
            seen_keys.add(dedup_key)

            line_no = get_line_num(offset)
            prov = ExtractionProvenance(
                source_type='javascript',
                source_identifier=source_identifier,
                line_number=line_no,
                extraction_technique=technique,
                original_expression=expr[:300],
                is_dynamic=is_dynamic,
                is_unresolved=is_unresolved,
                unresolved_reason=unres_reason,
                is_stale=is_stale_ref,
                stale_reason=stale_msg,
                confidence=0.90 if technique in ('fetch_call', 'axios_method', 'xhr_open') else 0.80
            )

            route = ExtractedRoute(
                raw_path=clean_path,
                canonical_route=canonical_route,
                http_method=http_method,
                hostname=extracted_host,
                is_absolute_url=is_abs,
                is_websocket=is_ws,
                api_version=ver,
                version_format=ver_fmt,
                query_params=q_params,
                provenance=prov,
                raw_metadata=meta or {}
            )
            routes.append(route)

        # ─── 1. Base URL & Axios Instance Discovery ──────────────────────────
        # Discover baseURL declarations: axios.create({ baseURL: '/api/v1' }), const API_BASE = '/api/v1', or constructor defaults
        base_urls: Dict[str, str] = {}
        for m in re.finditer(
            r'(?:(?:const|let|var|this\.)\s*([a-zA-Z0-9_$]+)|(?:constructor|\binit)\s*\([^)]*?\b([a-zA-Z0-9_$]+))\s*=\s*(?:process\.env\.[a-zA-Z0-9_$]+\s*\|\|\s*)?["\'`](https?://[^"\'`]+|/[a-zA-Z0-9_\-\/\.]+)["\'`]',
            cleaned_code
        ):
            var_name = m.group(1) or m.group(2)
            base_val = m.group(3)
            if var_name and base_val and any(term in var_name.lower() for term in ('api', 'base', 'url', 'host', 'endpoint', 'path', 'root')):
                base_urls[var_name] = base_val.rstrip('/')

        def resolve_leading_base_var(val: str) -> str:
            """Resolves leading ${API_BASE} or ${this.apiClient.basePath} from discovered base_urls."""
            m_lead = re.match(r'^\$\{([a-zA-Z0-9_$.]+)\}(.*)', val)
            if m_lead:
                full_var, rest = m_lead.group(1), m_lead.group(2)
                tail = full_var.split('.')[-1]
                if tail in base_urls:
                    prefix = base_urls[tail]
                    return f"{prefix}/{rest.lstrip('/')}"
            return val

        # Axios instance creation: const client = axios.create({ baseURL: '/api/v1' }) or baseURL: API_BASE
        axios_instances: Dict[str, str] = {}
        for m in re.finditer(
            r'(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*axios\.create\s*\(\s*\{[^}]*baseURL\s*:\s*(?:["\'`]([^"\'`]+)["\'`]|([a-zA-Z0-9_$]+))',
            cleaned_code,
            re.DOTALL
        ):
            inst_name, b_lit, b_var = m.group(1), m.group(2), m.group(3)
            b_url = b_lit if b_lit else base_urls.get(b_var, '')
            if b_url:
                axios_instances[inst_name] = b_url.rstrip('/')

        # ─── 2. Fetch API Calls ──────────────────────────────────────────────
        # Pattern A: fetch('/path', { method: 'POST' }) or fetch(`/path/${id}`)
        fetch_pattern = re.compile(
            r'\bfetch\s*\(\s*([`\'"])(.*?)\1(?:\s*,\s*\{([^}]*)\})?',
            re.DOTALL
        )
        for m in fetch_pattern.finditer(cleaned_code):
            quote_type, raw_val, opts = m.group(1), m.group(2), m.group(3) or ''
            method = 'GET'
            # Check for explicit method in options object
            meth_match = re.search(r'\bmethod\s*:\s*["\']([a-zA-Z]+)["\']', opts, re.IGNORECASE)
            if meth_match:
                method = meth_match.group(1).upper()

            is_dyn = quote_type == '`' and '${' in raw_val
            raw_val = resolve_leading_base_var(raw_val)
            add_route(
                raw_path=raw_val,
                http_method=method,
                offset=m.start(),
                technique='fetch_call',
                expr=m.group(0),
                is_dynamic=is_dyn
            )

        # ─── 3. Axios Standard & Instance Calls ──────────────────────────────
        # Match axios.get('/path'), apiClient.patch(`/workspaces/${id}`), axios.get("/users/"+id), requests.del(...)
        axios_method_pattern = re.compile(
            r'\b([a-zA-Z0-9_$]+)\.(get|post|put|delete|del|patch|options|head)\s*\(\s*([^,\)]+)',
            re.IGNORECASE
        )
        for m in axios_method_pattern.finditer(cleaned_code):
            caller, verb, raw_arg = m.group(1), m.group(2).upper(), m.group(3).strip()
            if verb == 'DEL':
                verb = 'DELETE'
            # Match caller as axios or a known Axios instance, general apiClient/http, or API route in argument
            looks_like_api_path = any(
                prefix in raw_arg for prefix in ('/api', '/v1', '/v2', '/v3', '/rest', '/store', '/pet', '/user', '/articles', '/auth', '/feed', '/status', '/cart')
            )
            is_axios = (
                caller.lower() == 'axios'
                or caller in axios_instances
                or any(term in caller.lower() for term in ('api', 'client', 'http', 'service', 'request'))
                or looks_like_api_path
            )
            if not is_axios:
                continue

            raw_val = ''
            is_dyn = False
            if '+' in raw_arg:
                raw_val = resolve_string_concat_expr(raw_arg)
                is_dyn = True
            elif (raw_arg.startswith(('"', "'", '`')) and raw_arg.endswith(('"', "'", '`')) and len(raw_arg) >= 2):
                raw_val = raw_arg[1:-1]
                is_dyn = raw_arg.startswith('`') and '${' in raw_val
            else:
                continue

            # Prefix baseURL if known instance or resolve leading base variable
            raw_val = resolve_leading_base_var(raw_val)
            resolved_path = raw_val
            if caller in axios_instances:
                base = axios_instances[caller]
                if not raw_val.startswith('http') and not raw_val.startswith('//'):
                    resolved_path = f"{base}/{raw_val.lstrip('/')}"

            add_route(
                raw_path=resolved_path,
                http_method=verb,
                offset=m.start(),
                technique='axios_method' if caller.lower() == 'axios' else 'axios_instance',
                expr=m.group(0),
                is_dynamic=is_dyn,
                meta={'caller': caller}
            )

        # ─── 4. XMLHttpRequest ───────────────────────────────────────────────
        # Pattern: xhr.open('GET', '/path')
        xhr_pattern = re.compile(
            r'\.open\s*\(\s*["\'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["\']\s*,\s*([`\'"])(.*?)\2',
            re.IGNORECASE
        )
        for m in xhr_pattern.finditer(cleaned_code):
            verb, quote_type, raw_val = m.group(1).upper(), m.group(2), m.group(3)
            is_dyn = quote_type == '`' and '${' in raw_val
            add_route(
                raw_path=raw_val,
                http_method=verb,
                offset=m.start(),
                technique='xhr_open',
                expr=m.group(0),
                is_dynamic=is_dyn
            )

        # ─── 5. WebSocket Invocations ────────────────────────────────────────
        # Pattern: new WebSocket('wss://example.com/socket')
        ws_pattern = re.compile(
            r'\bnew\s+WebSocket\s*\(\s*([`\'"])(.*?)\1',
            re.IGNORECASE
        )
        for m in ws_pattern.finditer(cleaned_code):
            quote_type, raw_val = m.group(1), m.group(2)
            is_dyn = quote_type == '`' and '${' in raw_val
            add_route(
                raw_path=raw_val,
                http_method='WEBSOCKET',
                offset=m.start(),
                technique='websocket_ref',
                expr=m.group(0),
                is_dynamic=is_dyn,
                is_ws=True
            )

        # ─── 6. Router & Framework Route Definitions ─────────────────────────
        # Pattern: router.get('/api/v1/items', handler) or app.post('/api/v1/login')
        router_pattern = re.compile(
            r'\b(router|app|server)\.(get|post|put|delete|patch)\s*\(\s*([`\'"])(.*?)\3',
            re.IGNORECASE
        )
        for m in router_pattern.finditer(cleaned_code):
            obj_name, verb, quote_type, raw_val = m.group(1), m.group(2).upper(), m.group(3), m.group(4)
            is_dyn = quote_type == '`' and '${' in raw_val
            add_route(
                raw_path=raw_val,
                http_method=verb,
                offset=m.start(),
                technique='router_def',
                expr=m.group(0),
                is_dynamic=is_dyn
            )

        # ─── 7. Route Arrays & API Path Constants ────────────────────────────
        # Pattern: ['/api/v1/users', '/api/v1/orders']
        array_pattern = re.compile(
            r'\[\s*(["\'`]/[a-zA-Z0-9_\-\/\.]+["\'`]\s*,\s*)+["\'`]/[a-zA-Z0-9_\-\/\.]+["\'`]\s*\]'
        )
        for arr_m in array_pattern.finditer(cleaned_code):
            items = re.findall(r'["\'`](/[a-zA-Z0-9_\-\/\.]+)["\'`]', arr_m.group(0))
            for item in items:
                add_route(
                    raw_path=item,
                    http_method='UNKNOWN',
                    offset=arr_m.start(),
                    technique='route_array',
                    expr=arr_m.group(0)[:150]
                )

        # Pattern B: Object properties and router definitions, e.g. path: '/api/v1/...', AUTH_LOGIN: '/api/v1/...'
        obj_route_pattern = re.compile(
            r'\b(?:path|url|endpoint|[A-Z0-9_]{3,})\s*:\s*([`\'"])(/(?:api|v\d+)[a-zA-Z0-9_\-\/\.:${}]+)\1'
        )
        for obj_m in obj_route_pattern.finditer(cleaned_code):
            raw_val = obj_m.group(2)
            is_dyn = '${' in raw_val
            add_route(
                raw_path=raw_val,
                http_method='GET' if 'path' in obj_m.group(0).lower() else 'UNKNOWN',
                offset=obj_m.start(),
                technique='route_object_prop',
                expr=obj_m.group(0)[:150],
                is_dynamic=is_dyn
            )

        # ─── 8. String Concatenation & Unresolved Dynamic Expressions ────────
        # Pattern: API_BASE + '/users' or '/api/v1/' + resource + '/' + id
        concat_pattern = re.compile(
            r'([a-zA-Z0-9_$]+)\s*\+\s*["\'](/[a-zA-Z0-9_\-\/\.]+)["\']'
        )
        for m in concat_pattern.finditer(cleaned_code):
            var_part, path_part = m.group(1), m.group(2)
            prefix = base_urls.get(var_part, '')
            full_candidate = f"{prefix}/{path_part.lstrip('/')}" if prefix else path_part
            is_unres = not bool(prefix)
            unres_reason = f"Unresolved base variable '{var_part}'" if is_unres else None
            add_route(
                raw_path=full_candidate,
                http_method='UNKNOWN',
                offset=m.start(),
                technique='base_url_concat',
                expr=m.group(0),
                is_dynamic=True,
                is_unresolved=is_unres,
                unres_reason=unres_reason
            )

        return routes
