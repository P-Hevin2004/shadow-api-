"""
ShadowHunter — Network Target Validation, Scope & SSRF Protection (Stage 2D.2)
=============================================================================
Centralizes SSRF, DNS-rebinding, cloud metadata, and private-network defense.

Security policy (D1):
- Cloud metadata (169.254.0.0/16, fe80::/10, metadata.google.internal, etc.),
  0.0.0.0/8, multicast/reserved CIDRs, and internal container infrastructure names
  (db, redis, postgres, celery_worker, etc.) are ALWAYS blocked.
- Private/loopback/CGNAT/ULA ranges are blocked by default.
- Local/lab targets are permitted ONLY when ALLOW_LOCAL_TARGETS=True AND the host
  or IP matches administrator-configured APPROVED_LOCAL_TARGETS / APPROVED_LOCAL_CIDRS.
"""

import ipaddress
import os
import re
import socket
from typing import Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse


# Unconditionally blocked CIDRs — NEVER permitted even when lab scanning is enabled
NEVER_ALLOW_CIDRS = (
    ipaddress.ip_network('169.254.0.0/16'),  # IPv4 link-local / cloud metadata IMDS
    ipaddress.ip_network('0.0.0.0/8'),       # Current/"this" network
    ipaddress.ip_network('100.64.0.0/10'),   # Shared/CGNAT (RFC 6598)
    ipaddress.ip_network('198.18.0.0/15'),   # Benchmarking (RFC 2544)
    ipaddress.ip_network('224.0.0.0/4'),     # Multicast
    ipaddress.ip_network('240.0.0.0/4'),     # Reserved / broadcast
    ipaddress.ip_network('fe80::/10'),       # IPv6 link-local
    ipaddress.ip_network('ff00::/8'),        # IPv6 multicast
)

# Private / loopback / ULA ranges — blocked unless explicitly approved for lab use
LAB_ELIGIBLE_CIDRS = (
    ipaddress.ip_network('127.0.0.0/8'),     # IPv4 loopback
    ipaddress.ip_network('10.0.0.0/8'),      # RFC 1918
    ipaddress.ip_network('172.16.0.0/12'),   # RFC 1918
    ipaddress.ip_network('192.168.0.0/16'),  # RFC 1918
    ipaddress.ip_network('::1/128'),         # IPv6 loopback
    ipaddress.ip_network('fc00::/7'),        # IPv6 Unique Local Address
    ipaddress.ip_network('64:ff9b::/96'),    # IPv4/IPv6 translation
)

BLOCKED_IP_NETWORKS = NEVER_ALLOW_CIDRS + LAB_ELIGIBLE_CIDRS

# Unconditionally blocked hostnames (cloud metadata + internal Docker/DB/Redis services)
NEVER_ALLOW_HOSTS = frozenset({
    '169.254.169.254',
    'metadata.google.internal',
    'metadata',
    'instance-data',
    '100.100.100.200',
    'fd00:ec2::254',
    'db',
    'redis',
    'postgres',
    'postgresql',
    'celery',
    'celery_worker',
    'shadowhunter_db',
    'shadowhunter_redis',
    'shadowhunter_web',
    'shadowhunter_celery_worker',
    'shadowhunter_dp2_db',
    'shadowhunter_dp2_redis',
    'shadowhunter_dp2_web',
    'shadowhunter_dp2_celery_worker',
})


def _get_setting_or_env_bool(name: str, default: bool = False) -> bool:
    try:
        from django.conf import settings
        if hasattr(settings, name):
            return bool(getattr(settings, name))
    except Exception:
        pass
    raw = os.environ.get(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in ('true', '1', 'yes')


def _get_setting_or_env_list(name: str) -> List[str]:
    try:
        from django.conf import settings
        if hasattr(settings, name):
            val = getattr(settings, name)
            if isinstance(val, (list, tuple, set)):
                return [str(v).strip().lower() for v in val if str(v).strip()]
    except Exception:
        pass
    raw = os.environ.get(name, '')
    return [item.strip().lower() for item in str(raw).split(',') if item.strip()]


def parse_target(target: str) -> tuple:
    """
    Parse a target string into hostname/IP and optional port string.
    Returns (host, port_str) where port_str is None if omitted.
    """
    cleaned = (target or '').strip()
    if '://' in cleaned:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or '').strip('[]')
        port = str(parsed.port) if parsed.port else None
        return host, port

    # [::1]:8080
    ipv6_match = re.match(r'^\[([a-fA-F0-9:]+)\]:(\d+)$', cleaned)
    if ipv6_match:
        return ipv6_match.group(1), ipv6_match.group(2)

    # [::1] or ::1
    ipv6_no_port = re.match(r'^\[?([a-fA-F0-9:]+)\]?$', cleaned)
    if ipv6_no_port and cleaned.count(':') >= 2 and not re.match(r'.*:\d+$', cleaned.split(':')[-1]):
        return ipv6_no_port.group(1), None

    if ':' in cleaned:
        parts = cleaned.rsplit(':', 1)
        if parts[1].isdigit():
            return parts[0].strip('[]'), parts[1]

    return cleaned.strip('[]'), None


def _unwrap_ip(ip_obj):
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        return ip_obj.ipv4_mapped
    return ip_obj


def _parse_ip_literal(host: str) -> Optional[ipaddress._BaseAddress]:
    """Parse standard IPv4/IPv6 literal or decimal/hex integer IP representation."""
    h = (host or '').strip('[]').strip().lower()
    if not h:
        return None
    if h.isdigit():
        try:
            val = int(h)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.ip_address(val)
        except ValueError:
            return None
    try:
        return _unwrap_ip(ipaddress.ip_address(h))
    except ValueError:
        return None


def _is_never_allowed_host_or_ip(host: str, ip_obj=None) -> bool:
    h = (host or '').strip('[]').strip().lower().rstrip('.')
    if not h:
        return True
    if h in NEVER_ALLOW_HOSTS:
        return True
    if h.endswith('.internal') or h == 'instance-data':
        return True
    check_ip = ip_obj or _parse_ip_literal(h)
    if check_ip is not None:
        check_ip = _unwrap_ip(check_ip)
        for net in NEVER_ALLOW_CIDRS:
            if check_ip.version == net.version and check_ip in net:
                return True
    return False


def is_approved_local_target(target_or_url: str, resolved_ip: Optional[str] = None) -> bool:
    """
    Return True ONLY when administrator-controlled ALLOW_LOCAL_TARGETS=True and
    the target explicitly matches APPROVED_LOCAL_TARGETS or APPROVED_LOCAL_CIDRS,
    while still rejecting metadata, link-local, 0.0.0.0/8, and Docker infra names.
    """
    if not _get_setting_or_env_bool('ALLOW_LOCAL_TARGETS', False):
        return False

    host, port = parse_target(target_or_url)
    host_l = (host or '').strip().lower().rstrip('.')
    if not host_l:
        return False

    if _is_never_allowed_host_or_ip(host_l):
        return False

    ip_obj = _parse_ip_literal(resolved_ip or host_l)
    if ip_obj is not None and _is_never_allowed_host_or_ip(host_l, ip_obj):
        return False

    approved_hosts = set(_get_setting_or_env_list('APPROVED_LOCAL_TARGETS'))
    host_with_port = f"{host_l}:{port}" if port else host_l
    if host_l in approved_hosts or host_with_port in approved_hosts:
        return True

    approved_cidrs_raw = _get_setting_or_env_list('APPROVED_LOCAL_CIDRS')
    if approved_cidrs_raw and ip_obj is not None:
        for cidr_str in approved_cidrs_raw:
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                if ip_obj.version == net.version and ip_obj in net:
                    return True
            except ValueError:
                continue

    return False


def is_local_target(target: str) -> bool:
    """
    Return True if target refers to a private, loopback, link-local, metadata,
    internal, or local-lab address.
    """
    target_host, _ = parse_target(target)
    h = (target_host or '').strip().lower().rstrip('.')
    if not h:
        return True

    if h in ('localhost', '127.0.0.1', '::1', '0.0.0.0') or h.endswith('.localhost') or h.endswith('.local'):
        return True
    if _is_never_allowed_host_or_ip(h):
        return True

    ip_obj = _parse_ip_literal(h)
    if ip_obj is not None:
        return any(
            ip_obj.version == net.version and ip_obj in net
            for net in BLOCKED_IP_NETWORKS
        )

    # Best-effort DNS check for internal/rebinding hostnames when resolvable
    try:
        for _, _, _, _, sockaddr in socket.getaddrinfo(h, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
            resolved = _parse_ip_literal(sockaddr[0])
            if resolved is not None and any(
                resolved.version == net.version and resolved in net
                for net in BLOCKED_IP_NETWORKS
            ):
                return True
    except (socket.gaierror, socket.herror, OSError):
        pass

    return False


def is_safe_target_destination(
    target_or_url: str,
    *,
    allowed_hosts: Optional[Iterable[str]] = None,
    require_dns: bool = True,
) -> Tuple[bool, str, Optional[str]]:
    """
    Validate URL/host safety against SSRF, metadata services, private/loopback ranges,
    DNS rebinding, and target scope restrictions.

    Returns:
        (is_safe, reason_or_error, pinned_ip_or_None)
    """
    raw = (target_or_url or '').strip()
    if not raw:
        return False, "Target cannot be empty.", None
    if any(ch in raw for ch in ('\x00', '\r', '\n')):
        return False, "Target contains invalid control characters.", None

    if '://' in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in ('http', 'https'):
            return False, f"Unsupported URL scheme '{parsed.scheme}'.", None
        if parsed.username or parsed.password:
            return False, "URLs containing embedded credentials are not allowed.", None
        if not parsed.hostname:
            return False, "URL must include a valid hostname.", None
        host = parsed.hostname.strip().lower().rstrip('.')
        port = parsed.port or (443 if parsed.scheme.lower() == 'https' else 80)
        scope_candidate = f"{host}:{parsed.port}" if parsed.port else host
    else:
        if '@' in raw or '/' in raw or '\\' in raw:
            return False, "Target hostname contains invalid characters.", None
        host, port_str = parse_target(raw)
        host = (host or '').strip().lower().rstrip('.')
        if not host:
            return False, "Target hostname cannot be empty.", None
        port = int(port_str) if (port_str and port_str.isdigit()) else 443
        scope_candidate = f"{host}:{port_str}" if port_str else host

    if _is_never_allowed_host_or_ip(host):
        return False, f"Destination '{host}' is unconditionally restricted (metadata or internal service).", None

    # Scope enforcement if caller provided allowed target hosts
    if allowed_hosts is not None:
        norm_allowed: Set[str] = {str(h).strip().lower().rstrip('.') for h in allowed_hosts if h}
        in_scope = any(
            host == ah or host.endswith('.' + ah)
            for ah in norm_allowed
        )
        if not in_scope:
            return False, f"Destination '{host}' is outside the authorized target scope.", None

    # Check IP literal (dotted, integer, IPv6, IPv4-mapped)
    ip_literal = _parse_ip_literal(host)
    if ip_literal is not None:
        is_blocked = any(
            ip_literal.version == net.version and ip_literal in net
            for net in BLOCKED_IP_NETWORKS
        )
        if is_blocked:
            if not is_approved_local_target(scope_candidate, resolved_ip=str(ip_literal)):
                return False, f"Private or reserved destination IP '{ip_literal}' is blocked by SSRF policy.", None
        return True, "OK", str(ip_literal)

    # Localhost / .local syntax check before DNS
    if host in ('localhost', 'localhost.localdomain') or host.endswith('.localhost') or host.endswith('.local'):
        if not is_approved_local_target(scope_candidate):
            return False, f"Local destination '{host}' is blocked by SSRF policy.", None

    # Resolve DNS once cleanly and check every returned IP
    try:
        addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, socket.herror, OSError):
        if require_dns:
            return False, f"Cannot safely resolve hostname '{host}'.", None
        if host == 'localhost' or host.endswith('.localhost'):
            if not is_approved_local_target(scope_candidate):
                return False, f"Local destination '{host}' is blocked by SSRF policy.", None
        return True, "OK_OFFLINE", None

    resolved_ips: List[str] = []
    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        ip_obj = _parse_ip_literal(ip_str)
        if ip_obj is None:
            return False, f"Hostname '{host}' resolved to invalid address '{ip_str}'.", None
        if _is_never_allowed_host_or_ip(host, ip_obj):
            return False, f"Hostname '{host}' resolved to restricted address '{ip_obj}'.", None
        if any(ip_obj.version == net.version and ip_obj in net for net in BLOCKED_IP_NETWORKS):
            if not is_approved_local_target(scope_candidate, resolved_ip=str(ip_obj)):
                return False, f"Hostname '{host}' resolved to private/reserved IP '{ip_obj}'.", None
        resolved_ips.append(str(ip_obj))

    if not resolved_ips:
        return False, f"No reachable addresses resolved for '{host}'.", None

    return True, "OK", resolved_ips[0]


def validate_scan_target_input(target: str) -> str:
    """
    Clean and validate user-submitted scan target in ScanForm.clean_domain().
    Blocks private, loopback, metadata, internal infrastructure, and private-DNS targets
    unless explicitly authorized in APPROVED_LOCAL_TARGETS / APPROVED_LOCAL_CIDRS.
    """
    domain = (target or '').strip().lower()
    domain = re.sub(r'^https?://', '', domain)
    domain = domain.split('/')[0].split('?')[0].split('#')[0].strip().rstrip('/')
    if not domain:
        raise ValueError("Please enter a valid target domain or approved lab host.")

    host, port_str = parse_target(domain)
    if port_str is not None:
        if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
            raise ValueError("Invalid target port number.")

    safe, reason, _ = is_safe_target_destination(domain, require_dns=False)
    if not safe:
        raise ValueError(reason)
    return domain
