"""
ShadowHunter — Shared Hardened HTTP Client (Stage 2D.2)
=======================================================
Provides a robust, SSRF-hardened HTTP client with:
  - DNS resolution & IP pinning per connection (prevents DNS rebinding / TOCTOU)
  - Cloud metadata, private, loopback, and Docker infra blocking (unless approved lab)
  - Per-redirect destination & scope validation (cross-origin auth header stripping)
  - Strict TLS certificate verification enforced by default (no silent verify=False fallback)
  - Exponential backoff with jitter and configurable timeouts
"""

import random
import socket
import time
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from urllib3.poolmanager import PoolManager
from urllib3.util import connection as urllib3_conn

from scanner.connectors.exceptions import SecurityViolationError
from scanner.utils.network import (
    _get_setting_or_env_bool,
    is_approved_local_target,
    is_safe_target_destination,
    parse_target,
)

# Common browser User-Agent to avoid being blocked
DEFAULT_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                  '(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,'
              'application/json,text/plain,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate',
}

MAX_REDIRECTS = 5


class _SSRFSafeMixin:
    """Resolve and validate remote IPs right before opening a TCP socket (prevents DNS rebinding)."""

    def _new_conn(self):
        extra_kw = {}
        if getattr(self, 'source_address', None):
            extra_kw['source_address'] = self.source_address
        if getattr(self, 'socket_options', None):
            extra_kw['socket_options'] = self.socket_options

        lookup_host = getattr(self, '_dns_host', None) or self.host
        safe, reason, pinned_ip = is_safe_target_destination(lookup_host, require_dns=True)
        if not safe or not pinned_ip:
            raise NewConnectionError(
                self, f"Outbound connection blocked by SSRF policy for '{lookup_host}': {reason}"
            )

        try:
            return urllib3_conn.create_connection((pinned_ip, self.port), self.timeout, **extra_kw)
        except socket.timeout:
            raise ConnectTimeoutError(
                self,
                "Connection to %s timed out. (connect timeout=%s)" % (self.host, self.timeout),
            )
        except OSError as e:
            raise NewConnectionError(self, "Failed to establish a new connection: %s" % e)


class SSRFSafeHTTPConnection(_SSRFSafeMixin, HTTPConnection):
    pass


class SSRFSafeHTTPSConnection(_SSRFSafeMixin, HTTPSConnection):
    pass


class SSRFSafeHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = SSRFSafeHTTPConnection


class SSRFSafeHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = SSRFSafeHTTPSConnection


class SSRFSafeHTTPAdapter(HTTPAdapter):
    """HTTPAdapter binding SSRF-validated, DNS-pinned connection pools."""

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs['maxsize'] = maxsize
        pool_kwargs['block'] = block
        self.poolmanager = PoolManager(num_pools=connections, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            'http': SSRFSafeHTTPConnectionPool,
            'https': SSRFSafeHTTPSConnectionPool,
        }


def resolve_domain(domain):
    """
    Pre-validate that a domain resolves via DNS and is permitted by SSRF policy.
    """
    host, _ = parse_target(domain)
    safe, _, _ = is_safe_target_destination(host, require_dns=True)
    return safe


def check_host_reachable(host, port=443, timeout=5):
    """
    SSRF-guarded TCP connectivity pre-check connecting directly to validated pinned IP.
    """
    safe, _, pinned_ip = is_safe_target_destination(host, require_dns=True)
    if not safe or not pinned_ip:
        return False
    try:
        sock = socket.create_connection((pinned_ip, port), timeout=timeout)
        sock.close()
        return True
    except (socket.timeout, socket.error, OSError):
        return False


def create_session(extra_headers=None):
    """
    Create a requests.Session with SSRF-pinned HTTPAdapter pooling and default headers.
    """
    session = requests.Session()
    session.headers.update(DEFAULT_HEADERS)
    if extra_headers:
        session.headers.update(extra_headers)

    adapter = SSRFSafeHTTPAdapter(
        pool_connections=10,
        pool_maxsize=20,
        max_retries=0,
    )
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    return session


def _resolve_verify_flag(url: str, verify_ssl: Optional[bool]) -> bool:
    """Enforce strict TLS by default; allow insecure TLS only for explicitly approved lab targets."""
    if verify_ssl is None or verify_ssl is True:
        return True
    if _get_setting_or_env_bool('ALLOW_INSECURE_SSL', False) and is_approved_local_target(url):
        return False
    raise SecurityViolationError(
        "Insecure TLS (verify=False) is disabled by policy unless ALLOW_INSECURE_SSL=True for an approved lab target."
    )


def _strip_sensitive_cross_origin_headers(headers: dict, prev_url: str, next_url: str) -> dict:
    p_prev = urlparse(prev_url)
    p_next = urlparse(next_url)
    if (p_prev.scheme.lower(), p_prev.netloc.lower()) == (p_next.scheme.lower(), p_next.netloc.lower()):
        return headers
    return {
        k: v for k, v in headers.items()
        if str(k).lower() not in ('authorization', 'proxy-authorization', 'cookie')
    }


def robust_request(
    url,
    method='GET',
    params=None,
    data=None,
    json_data=None,
    headers=None,
    session=None,
    max_retries=3,
    base_timeout=30,
    timeout_escalation=1.5,
    allow_redirects=True,
    stream=False,
    log_func=None,
    verify_ssl=True,
    allowed_hosts=None,
    validate_ssrf=True,
):
    """
    Make an HTTP request with strict TLS, SSRF/DNS-rebinding validation, manual redirect
    validation, and exponential backoff with jitter.
    """
    use_session = session or create_session()
    close_session = session is None
    if session is not None and not isinstance(session.get_adapter('https://'), SSRFSafeHTTPAdapter):
        safe_adapter = SSRFSafeHTTPAdapter(pool_connections=10, pool_maxsize=20, max_retries=0)
        session.mount('http://', safe_adapter)
        session.mount('https://', safe_adapter)

    merged_headers = dict(DEFAULT_HEADERS)
    if headers:
        merged_headers.update(headers)

    last_error = None
    try:
        for attempt in range(max_retries):
            current_timeout = base_timeout * (timeout_escalation ** attempt)
            current_url = url
            current_method = method.upper()
            current_params = params
            current_data = data
            current_json = json_data
            current_headers = dict(merged_headers)

            try:
                for redirect_hop in range(MAX_REDIRECTS + 1):
                    if validate_ssrf:
                        safe, reason, _ = is_safe_target_destination(
                            current_url,
                            allowed_hosts=allowed_hosts,
                            require_dns=True,
                        )
                        if not safe:
                            raise SecurityViolationError(reason)

                    use_verify = _resolve_verify_flag(current_url, verify_ssl)
                    response = use_session.request(
                        method=current_method,
                        url=current_url,
                        params=current_params,
                        data=current_data,
                        json=current_json,
                        headers=current_headers,
                        allow_redirects=False,
                        stream=stream,
                        timeout=current_timeout,
                        verify=use_verify,
                    )

                    if allow_redirects and response.is_redirect and response.headers.get('location'):
                        if redirect_hop >= MAX_REDIRECTS:
                            raise requests.exceptions.TooManyRedirects(
                                f"Exceeded maximum {MAX_REDIRECTS} safe redirects for {_short_url(url)}"
                            )
                        location = response.headers['location']
                        next_url = urljoin(current_url, location)
                        if validate_ssrf:
                            safe_next, reason_next, _ = is_safe_target_destination(
                                next_url,
                                allowed_hosts=allowed_hosts,
                                require_dns=True,
                            )
                            if not safe_next:
                                raise SecurityViolationError(
                                    f"Redirect blocked by SSRF/scope policy: {reason_next}"
                                )
                        current_headers = _strip_sensitive_cross_origin_headers(
                            current_headers, current_url, next_url
                        )
                        if response.status_code in (301, 302, 303) and current_method not in ('GET', 'HEAD'):
                            current_method = 'GET'
                            current_data = None
                            current_json = None
                        current_params = None
                        current_url = next_url
                        continue

                    response.raise_for_status()
                    return response

            except SecurityViolationError:
                raise
            except requests.exceptions.SSLError as e:
                # D2: Strict TLS — never silently downgrade to verify=False
                last_error = e
                raise
            except requests.exceptions.ConnectionError as e:
                last_error = e
            except requests.exceptions.Timeout as e:
                last_error = e
            except requests.exceptions.HTTPError as e:
                if (
                    e.response is not None
                    and 400 <= e.response.status_code < 500
                    and e.response.status_code != 429
                ):
                    raise
                last_error = e
            except Exception as e:
                last_error = e

            if attempt < max_retries - 1:
                backoff_time = (2 ** attempt) + random.uniform(0.1, 0.5)
                if log_func:
                    log_func(
                        f'Request failed (attempt {attempt + 1}/{max_retries}), '
                        f'retrying in {backoff_time:.1f}s...'
                    )
                time.sleep(backoff_time)

        if last_error:
            raise last_error
        raise requests.exceptions.ConnectionError(
            f'Request to {_short_url(url)} failed after {max_retries} retries'
        )
    finally:
        if close_session:
            use_session.close()


def robust_head(url, session=None, timeout=5, log_func=None, allowed_hosts=None, verify_ssl=True):
    """
    Perform a hardened HEAD request for endpoint verification (validated initial target & redirects).
    """
    return robust_request(
        url,
        method='HEAD',
        session=session,
        max_retries=1,
        base_timeout=timeout,
        allow_redirects=True,
        log_func=log_func,
        verify_ssl=verify_ssl,
        allowed_hosts=allowed_hosts,
    )


def safe_get_json(url, params=None, session=None, max_retries=3, base_timeout=30, log_func=None):
    """
    Make an SSRF-validated GET request with strict TLS and parse JSON safely.
    """
    try:
        response = robust_request(
            url,
            params=params,
            session=session,
            max_retries=max_retries,
            base_timeout=base_timeout,
            log_func=log_func,
        )
        text = response.text.strip()
        if not text:
            return None
        try:
            return response.json()
        except (ValueError, TypeError):
            return None
    except Exception:
        return None


def extract_domain(url):
    """Extract the domain from a URL string."""
    try:
        parsed = urlparse(url)
        return parsed.hostname or ''
    except Exception:
        return ''


def _short_url(url):
    """Shorten a URL for log messages (max 80 chars)."""
    if len(url) > 80:
        return url[:77] + '...'
    return url
