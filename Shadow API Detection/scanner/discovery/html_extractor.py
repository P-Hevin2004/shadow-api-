"""
ShadowHunter — Static HTML API Reference Discovery Extractor (Phase 2.5-A)
========================================================================
Extracts candidate API endpoints from HTML documents including form actions,
inline scripts, script sources, data attributes, meta tags, and embedded JSON
configurations without executing scripts or fetching external assets.
"""

import json
import re
from typing import List, Dict, Any, Optional, Set, Tuple
from urllib.parse import urlparse
from bs4 import BeautifulSoup

from .types import ExtractedRoute, ExtractionProvenance
from .normalizer import (
    normalize_route_template,
    normalize_discovery_hostname,
    is_candidate_api_route,
)
from .js_extractor import JavaScriptRouteExtractor

DEFAULT_MAX_ROUTES = 5000
DEFAULT_MAX_HTML_BYTES = 10 * 1024 * 1024  # 10 MB

DATA_API_ATTRIBUTES = (
    'data-api-url',
    'data-api-endpoint',
    'data-endpoint',
    'data-api',
    'data-url',
    'data-api-base',
    'data-target-url',
    'data-action',
    'data-service-url',
)

META_API_NAMES = (
    'api-base',
    'api-base-url',
    'api-url',
    'api-endpoint',
    'csrf-token-url',
    'service-url',
    'endpoint',
    'gateway',
)


class HtmlReferenceExtractor:
    """
    Safe static HTML document parser leveraging BeautifulSoup and targeted pattern
    matching to discover API routes, configuration objects, and form actions.
    """

    def __init__(
        self,
        max_routes: int = DEFAULT_MAX_ROUTES,
        max_bytes: int = DEFAULT_MAX_HTML_BYTES,
        default_hostname: Optional[str] = None
    ):
        self.max_routes = max_routes
        self.max_bytes = max_bytes
        self.default_hostname = default_hostname
        self.js_extractor = JavaScriptRouteExtractor(
            max_routes=max_routes,
            max_bytes=max_bytes,
            default_hostname=default_hostname
        )

    def extract_from_html(
        self,
        html_content: str,
        source_identifier: str = 'index.html'
    ) -> List[ExtractedRoute]:
        """
        Parses HTML content and extracts API candidates.

        Guarantees:
        - NEVER executes inline scripts or loads external resources.
        - Excludes ordinary web navigation links and static asset URLs.
        - Preserves form actions and explicit HTTP methods.
        - Inspects data attributes and API-related meta tags.
        - Safely unpacks embedded JSON configurations.
        - Recursively delegates inline JavaScript blocks to JavaScriptRouteExtractor.
        """
        if not html_content or not isinstance(html_content, str):
            return []

        if len(html_content.encode('utf-8', errors='ignore')) > self.max_bytes:
            html_content = html_content[:self.max_bytes]

        routes: List[ExtractedRoute] = []
        seen_keys: Set[Tuple[str, str, Optional[str]]] = set()

        def add_route(
            raw_path: str,
            http_method: str,
            line_no: Optional[int],
            technique: str,
            expr: str,
            is_dynamic: bool = False,
            meta: Optional[Dict[str, Any]] = None
        ):
            if len(routes) >= self.max_routes:
                return

            if not raw_path or not isinstance(raw_path, str):
                return

            p = raw_path.strip()
            # Skip pure javascript: or mailto: links
            if p.lower().startswith(('javascript:', 'mailto:', 'tel:', 'data:', 'blob:')):
                return

            # Determine hostname and absolute URL
            is_abs = False
            extracted_host = None
            target_path = p

            if '://' in p or p.startswith('//'):
                is_abs = True
                try:
                    url_to_parse = 'http:' + p if p.startswith('//') else p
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

            canonical_route, ver, ver_fmt, q_params = normalize_route_template(target_path)

            if not is_candidate_api_route(canonical_route):
                return

            dedup_key = (canonical_route, http_method, extracted_host)
            if dedup_key in seen_keys:
                return
            seen_keys.add(dedup_key)

            prov = ExtractionProvenance(
                source_type='html',
                source_identifier=source_identifier,
                line_number=line_no,
                extraction_technique=technique,
                original_expression=expr[:300],
                is_dynamic=is_dynamic,
                confidence=0.85 if technique == 'html_form_action' else 0.75
            )

            route = ExtractedRoute(
                raw_path=p,
                canonical_route=canonical_route,
                http_method=http_method,
                hostname=extracted_host,
                is_absolute_url=is_abs,
                is_websocket=False,
                api_version=ver,
                version_format=ver_fmt,
                query_params=q_params,
                provenance=prov,
                raw_metadata=meta or {}
            )
            routes.append(route)

        try:
            soup = BeautifulSoup(html_content, 'html.parser')
        except Exception:
            # Malformed HTML fallback
            return routes

        # ─── 1. Form Actions ─────────────────────────────────────────────────
        for form in soup.find_all('form'):
            action = form.get('action')
            if action:
                raw_method = form.get('method', '').strip().upper()
                # Form method preservation: default is GET if omitted, but note whether explicit
                has_explicit_method = bool(raw_method)
                method = raw_method if raw_method in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH') else 'GET'
                sourceline = getattr(form, 'sourceline', None)
                add_route(
                    raw_path=action,
                    http_method=method,
                    line_no=sourceline,
                    technique='html_form_action',
                    expr=str(form)[:200],
                    meta={'explicit_method': has_explicit_method}
                )

        # ─── 2. Data Attributes ──────────────────────────────────────────────
        for tag in soup.find_all(True):
            for attr in DATA_API_ATTRIBUTES:
                val = tag.get(attr)
                if val and isinstance(val, str) and val.startswith(('/', 'http://', 'https://')):
                    explicit_m = tag.get('data-method', tag.get('data-api-method', '')).strip().upper()
                    m = explicit_m if explicit_m in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH') else 'UNKNOWN'
                    sourceline = getattr(tag, 'sourceline', None)
                    add_route(
                        raw_path=val,
                        http_method=m,
                        line_no=sourceline,
                        technique='html_data_attribute',
                        expr=f'{tag.name} {attr}="{val}"',
                        meta={'attribute_name': attr}
                    )

        # ─── 3. API Meta Tags ────────────────────────────────────────────────
        for meta in soup.find_all('meta'):
            name = (meta.get('name') or meta.get('property') or '').lower()
            content = meta.get('content', '')
            if content and any(api_name in name for api_name in META_API_NAMES):
                sourceline = getattr(meta, 'sourceline', None)
                add_route(
                    raw_path=content,
                    http_method='UNKNOWN',
                    line_no=sourceline,
                    technique='html_meta_tag',
                    expr=str(meta)[:200],
                    meta={'meta_name': name}
                )

        # ─── 4. Script Sources & Embedded JSON Configurations ────────────────
        for script in soup.find_all('script'):
            sourceline = getattr(script, 'sourceline', None)

            # 4a: Script src attribute
            src = script.get('src')
            if src and isinstance(src, str):
                add_route(
                    raw_path=src,
                    http_method='GET',
                    line_no=sourceline,
                    technique='html_script_src',
                    expr=f'<script src="{src}">',
                    meta={'is_script_asset': True}
                )

            # 4b: Embedded JSON configuration (<script type="application/json">)
            stype = (script.get('type') or '').lower()
            if 'json' in stype and script.string:
                try:
                    data = json.loads(script.string.strip())
                    # Recursively traverse JSON values for candidate API endpoints
                    def extract_from_json(obj):
                        if isinstance(obj, dict):
                            for k, v in obj.items():
                                if isinstance(v, str) and v.startswith(('/', 'http')):
                                    if any(term in k.lower() for term in ('api', 'url', 'endpoint', 'base', 'service')) or v.startswith(('/api', '/v1', '/v2', '/v3', '/ws')):
                                        add_route(
                                            raw_path=v,
                                            http_method='UNKNOWN',
                                            line_no=sourceline,
                                            technique='html_embedded_json',
                                            expr=f'"{k}": "{v}"',
                                            meta={'json_key': k}
                                        )
                                else:
                                    extract_from_json(v)
                        elif isinstance(obj, list):
                            for elem in obj:
                                extract_from_json(elem)

                    extract_from_json(data)
                except Exception:
                    pass

            # 4c: Inline JavaScript Code Blocks
            elif script.string and not stype.endswith('json'):
                inline_js = script.string.strip()
                if inline_js:
                    js_routes = self.js_extractor.extract_from_source(
                        source_code=inline_js,
                        source_identifier=f"{source_identifier}#inline-script"
                    )
                    for r in js_routes:
                        # Adjust line number relative to HTML document
                        if sourceline and r.provenance and r.provenance.line_number:
                            r.provenance.line_number = sourceline + r.provenance.line_number - 1
                        r.provenance.source_type = 'html'
                        r.provenance.extraction_technique = f"html_inline_js:{r.provenance.extraction_technique}"

                        dedup_key = (r.canonical_route, r.http_method, r.hostname)
                        if dedup_key not in seen_keys and len(routes) < self.max_routes:
                            seen_keys.add(dedup_key)
                            routes.append(r)

        return routes
