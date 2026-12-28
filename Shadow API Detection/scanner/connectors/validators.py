"""
ShadowHunter — Evidence Ingestion Validators & Security Controls
================================================================
Implements rigorous security controls to guard against SSRF, path traversal,
resource exhaustion, credential leakage, and malformed network inputs.
"""

import ipaddress
import os
import re
import socket
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from typing import Dict, Any, List, Optional, Union

from .exceptions import (
    ResourceLimitExceededError,
    SecurityViolationError,
    InvalidInputError,
)

# Standard safety bounds
DEFAULT_MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024   # 50 MB
DEFAULT_MAX_RECORDS_LIMIT = 50_000               # 50,000 records per batch
MAX_HOSTNAME_LENGTH = 253
MAX_PATH_LENGTH = 2000

# Regex for valid DNS hostname labels (RFC 1123)
HOSTNAME_REGEX = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$|^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
)

# Prohibited sensitive headers that must be redacted
SENSITIVE_HEADER_PATTERN = re.compile(
    r'(?i)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|secret|token|session|jwt)$'
)

# Prohibited sensitive query parameters (shared canonical list)
SENSITIVE_QUERY_PARAM_NAMES = (
    'token',
    'access_token',
    'refresh_token',
    'key',
    'api_key',
    'apikey',
    'secret',
    'password',
    'passwd',
    'auth',
    'authorization',
    'bearer',
    'signature',
    'sig',
    'session',
    'jwt',
)

SENSITIVE_QUERY_PATTERN = re.compile(
    r'(?i)^(?:' + '|'.join(SENSITIVE_QUERY_PARAM_NAMES) + r')$'
)

_FALLBACK_SENSITIVE_PARAM_RE = re.compile(
    r'(?i)(^|[?&#;])(' + '|'.join(SENSITIVE_QUERY_PARAM_NAMES) + r')=([^&#;\s]*)'
)

# Prohibited private / reserved IP ranges for SSRF protection
BLOCKED_IP_NETWORKS = [
    ipaddress.ip_network('127.0.0.0/8'),       # IPv4 loopback
    ipaddress.ip_network('10.0.0.0/8'),        # RFC 1918 private
    ipaddress.ip_network('172.16.0.0/12'),     # RFC 1918 private
    ipaddress.ip_network('192.168.0.0/16'),    # RFC 1918 private
    ipaddress.ip_network('169.254.0.0/16'),    # IPv4 link-local (AWS metadata, GCP metadata)
    ipaddress.ip_network('0.0.0.0/8'),         # Current network
    ipaddress.ip_network('100.64.0.0/10'),     # Carrier-grade NAT (RFC 6598)
    ipaddress.ip_network('198.18.0.0/15'),     # Benchmark tests (RFC 2544)
    ipaddress.ip_network('224.0.0.0/4'),       # Multicast
    ipaddress.ip_network('240.0.0.0/4'),       # Reserved
    ipaddress.ip_network('::1/128'),           # IPv6 loopback
    ipaddress.ip_network('fe80::/10'),         # IPv6 link-local
    ipaddress.ip_network('fc00::/7'),          # IPv6 Unique Local Address
    ipaddress.ip_network('64:ff9b::/96'),      # IPv4/IPv6 translation
]


# ─── Resource Limit Validators ────────────────────────────────────────────────

def validate_file_size(file_obj_or_path: Union[str, Any], max_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES) -> int:
    """
    Validate that input file size does not exceed maximum allowable bytes.
    Does not read file into memory.
    """
    size = 0
    if isinstance(file_obj_or_path, str):
        if not os.path.exists(file_obj_or_path):
            raise InvalidInputError(f"Input file path does not exist: {file_obj_or_path}")
        size = os.path.getsize(file_obj_or_path)
    elif hasattr(file_obj_or_path, 'size'):
        # Django UploadedFile object
        size = file_obj_or_path.size
    elif hasattr(file_obj_or_path, 'seek') and hasattr(file_obj_or_path, 'tell'):
        pos = file_obj_or_path.tell()
        file_obj_or_path.seek(0, os.SEEK_END)
        size = file_obj_or_path.tell()
        file_obj_or_path.seek(pos, os.SEEK_SET)
    else:
        raise InvalidInputError("Cannot determine file size of provided input object")

    if size > max_bytes:
        raise ResourceLimitExceededError(
            f"Input size ({size} bytes) exceeds maximum allowable limit of {max_bytes} bytes ({max_bytes // (1024 * 1024)} MB)",
            details={'size_bytes': size, 'max_bytes': max_bytes}
        )
    return size


def validate_record_count(count: int, max_limit: int = DEFAULT_MAX_RECORDS_LIMIT):
    """Ensure record counts stay within bounded memory and processing quotas."""
    if count > max_limit:
        raise ResourceLimitExceededError(
            f"Record count ({count}) exceeds batch processing ceiling of {max_limit} items",
            details={'record_count': count, 'max_limit': max_limit}
        )


# ─── Hostname & URL Validators ───────────────────────────────────────────────

def validate_hostname(hostname: str) -> bool:
    """
    Validate hostname syntax according to RFC 1123.
    Rejects IP formatting, dangerous path chars, null bytes, or oversized labels.
    """
    if not hostname or not isinstance(hostname, str):
        return False
    hostname = hostname.strip().rstrip('.')
    if len(hostname) > MAX_HOSTNAME_LENGTH or len(hostname) < 1:
        return False
    if '\x00' in hostname or '/' in hostname or '\\' in hostname or '@' in hostname or ':' in hostname:
        return False
    return bool(HOSTNAME_REGEX.match(hostname))


def validate_url(url: str) -> bool:
    """Validate that a URL has a valid scheme and well-formed netloc."""
    if not url or not isinstance(url, str):
        return False
    if '\x00' in url or '\r' in url or '\n' in url:
        return False
    try:
        parsed = urlparse(url)
        return parsed.scheme.lower() in ('http', 'https') and bool(parsed.netloc)
    except Exception:
        return False


# ─── SSRF & Network Protection ───────────────────────────────────────────────

def is_safe_destination(host_or_ip: str) -> bool:
    """
    Evaluates whether a target destination is safe for outbound communication.
    Guards against Server-Side Request Forgery (SSRF) by verifying that
    the host/IP does not point to internal, loopback, link-local, or cloud metadata ranges.
    
    Returns True if destination is safe; False if blocked.
    """
    if not host_or_ip or not isinstance(host_or_ip, str):
        return False
    
    # Strip port if present
    target = host_or_ip.strip()
    if '://' in target:
        try:
            target = urlparse(target).hostname or ''
        except Exception:
            return False
    elif ':' in target and not target.startswith('['):
        target = target.split(':')[0]
    
    target = target.strip('[]').lower()

    # Block well-known cloud metadata hostnames and addresses
    METADATA_HOSTS = (
        'metadata.google.internal',
        'instance-data',
        '169.254.169.254',
        '100.100.100.200',
        'fd00:ec2::254',
        'localhost',
    )
    if target in METADATA_HOSTS:
        return False

    # Check decimal integer IP representation (e.g. '2130706433' -> 127.0.0.1)
    if target.isdigit():
        try:
            val = int(target)
            if 0 <= val <= 0xFFFFFFFF:
                ip = ipaddress.ip_address(val)
                for net in BLOCKED_IP_NETWORKS:
                    if ip.version == net.version and ip in net:
                        return False
                return True
        except ValueError:
            return False

    # Check direct IP address literal (IPv4 or IPv6)
    try:
        ip = ipaddress.ip_address(target)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        for net in BLOCKED_IP_NETWORKS:
            if ip.version == net.version and ip in net:
                return False
        return True
    except ValueError:
        pass  # Target is a DNS hostname, not an IP literal

    # For hostnames, attempt DNS resolution to verify destination IP
    try:
        addr_info = socket.getaddrinfo(target, None)
        for family, socktype, proto, canonname, sockaddr in addr_info:
            ip_str = sockaddr[0]
            ip = ipaddress.ip_address(ip_str)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            for net in BLOCKED_IP_NETWORKS:
                if ip.version == net.version and ip in net:
                    return False
        return True
    except (socket.gaierror, socket.herror, ValueError):
        # Cannot resolve hostname safely
        return False


def assert_safe_destination(host_or_ip: str):
    """Raises SecurityViolationError if destination represents an internal/SSRF target."""
    if not is_safe_destination(host_or_ip):
        raise SecurityViolationError(
            f"Security Violation: Target host '{host_or_ip}' resolves to a restricted private or metadata network (SSRF Defense)."
        )


# ─── Path Traversal Protection ───────────────────────────────────────────────

def validate_safe_path_traversal(filepath: str, allowed_dirs: Optional[List[str]] = None) -> str:
    """
    Guarantees that a file path does not escape into unauthorized parent directories.
    Resolves symbolic links and checks canonical directory confinement.
    """
    if not filepath or not isinstance(filepath, str):
        raise SecurityViolationError("Filepath cannot be empty")
    
    if '\x00' in filepath:
        raise SecurityViolationError("Null byte detected in filepath")

    # Canonicalize path
    canonical = os.path.realpath(os.path.abspath(filepath))

    if allowed_dirs:
        matched = False
        for allowed in allowed_dirs:
            canon_allowed = os.path.realpath(os.path.abspath(allowed))
            if canonical == canon_allowed or canonical.startswith(canon_allowed + os.sep):
                matched = True
                break
        if not matched:
            raise SecurityViolationError(
                f"Security Violation: Filepath '{filepath}' is outside allowed directories: {allowed_dirs}"
            )

    return canonical


# ─── Sensitive Header & Query Redaction ──────────────────────────────────────

def redact_sensitive_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    """
    Redacts credentials, cookies, and bearer tokens from HTTP header dictionaries.
    Preserves structural presence while preventing secret leakage.
    """
    if not isinstance(headers, dict):
        return {}

    redacted = {}
    for k, v in headers.items():
        k_str = str(k).strip()
        v_str = str(v)
        if SENSITIVE_HEADER_PATTERN.match(k_str):
            redacted[k_str] = '***REDACTED***'
        else:
            redacted[k_str] = v_str
    return redacted


def _redact_query_component(raw_qs: str) -> str:
    """Redact matching query/fragment key=value pairs while handling blank and encoded values."""
    if not raw_qs or '=' not in raw_qs:
        return raw_qs
    try:
        qs = parse_qsl(raw_qs, keep_blank_values=True)
        sanitized_qs = []
        for param, val in qs:
            if SENSITIVE_QUERY_PATTERN.match(param.strip()):
                sanitized_qs.append((param, '***REDACTED***'))
            else:
                sanitized_qs.append((param, val))
        return urlencode(sanitized_qs, safe='*')
    except Exception:
        return _FALLBACK_SENSITIVE_PARAM_RE.sub(r'\1\2=***REDACTED***', raw_qs)


def redact_sensitive_query_params(url_or_path: str) -> str:
    """
    Masks sensitive query parameters (token, api_key, access_token, secret, password, authorization, etc.)
    in URLs or paths, including URL-encoded values, empty values, fragments, and malformed URLs.
    """
    if not url_or_path:
        return url_or_path
    if '?' not in url_or_path and '=' not in url_or_path:
        return url_or_path

    try:
        parsed = urlparse(url_or_path)
        new_query = _redact_query_component(parsed.query) if parsed.query else parsed.query
        new_fragment = parsed.fragment
        if parsed.fragment and '=' in parsed.fragment:
            if '?' in parsed.fragment:
                frag_prefix, frag_qs = parsed.fragment.split('?', 1)
                new_fragment = f'{frag_prefix}?{_redact_query_component(frag_qs)}'
            else:
                new_fragment = _redact_query_component(parsed.fragment)

        if not parsed.query and new_fragment == parsed.fragment:
            return _FALLBACK_SENSITIVE_PARAM_RE.sub(r'\1\2=***REDACTED***', url_or_path)

        return urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            new_query,
            new_fragment,
        ))
    except Exception:
        return _FALLBACK_SENSITIVE_PARAM_RE.sub(r'\1\2=***REDACTED***', url_or_path)
