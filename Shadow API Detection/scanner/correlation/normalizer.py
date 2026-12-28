"""
ShadowHunter — Correlation Normalization and Identity Utilities (Phase 2.3-A)
=============================================================================
Provides canonical hostname normalization, RFC 6125 wildcard matching, IP literal
validation, port stripping, and credential redaction.
"""

from datetime import datetime, timezone as dt_timezone
import ipaddress
import re
from typing import Dict, Any, Optional, Tuple
from urllib.parse import urlparse

from django.utils import timezone


SENSITIVE_KEY_PATTERNS = re.compile(
    r'(authorization|cookie|set-cookie|token|secret|password|passwd|api[_-]?key|credential|private[_-]?key)',
    re.IGNORECASE
)


def normalize_correlation_hostname(host: Optional[str]) -> str:
    """
    Normalizes a hostname for canonical cross-source correlation:
    - Strips URL scheme prefixes (http://, https://).
    - Lowercases all characters.
    - Strips whitespace.
    - Strips trailing FQDN dot (api.example.com. -> api.example.com).
    - Strips default HTTP (80) and HTTPS (443) ports.
    - Handles IPv4 and IPv6 literals safely.
    - Preserves wildcard prefixes (*.example.com).
    """
    if not host:
        return ""

    h = str(host).strip()

    # Strip scheme if present
    if "://" in h:
        try:
            parsed = urlparse(h)
            h = parsed.netloc or parsed.path
        except Exception:
            h = re.sub(r'^[a-zA-Z0-9+.-]+://', '', h)

    # Strip path or query if accidentally attached
    if "/" in h:
        h = h.split("/", 1)[0]
    if "?" in h:
        h = h.split("?", 1)[0]

    h = h.strip().lower()

    # Handle IPv6 brackets: [2001:db8::1] or [2001:db8::1]:8080
    if h.startswith("["):
        if "]" in h:
            bracket_end = h.index("]")
            ip_part = h[1:bracket_end]
            port_part = h[bracket_end + 1:]
            if port_part.startswith(":"):
                port = port_part[1:]
                if port in ("80", "443"):
                    return f"[{ip_part}]"
                return f"[{ip_part}]:{port}"
            return f"[{ip_part}]"

    # Handle standard host:port
    if ":" in h and not h.startswith("*"):
        parts = h.rsplit(":", 1)
        if len(parts) == 2 and parts[1].isdigit():
            port = parts[1]
            host_name = parts[0]
            if port in ("80", "443"):
                h = host_name
            else:
                # Custom port preserved in host:port
                h = f"{host_name.rstrip('.')}:{port}"
                return h

    # Strip trailing dot
    h = h.rstrip(".")
    return h


def extract_pure_hostname(host: Optional[str]) -> str:
    """Extract pure hostname or IP without port number."""
    norm = normalize_correlation_hostname(host)
    if not norm:
        return ""
    if norm.startswith("[") and "]" in norm:
        # IPv6
        return norm[1:norm.index("]")]
    if ":" in norm and not norm.startswith("*"):
        return norm.split(":", 1)[0]
    return norm


def is_wildcard_host(host: Optional[str]) -> bool:
    """Returns True if hostname begins with wildcard pattern (*.)."""
    if not host:
        return False
    h = host.strip().lower()
    return h.startswith("*.")


def wildcard_covers_hostname(wildcard_pattern: str, target_hostname: str) -> bool:
    """
    Evaluates whether an RFC 6125 wildcard certificate SAN covers a target hostname.
    Strict single-label matching:
    - *.example.com covers api.example.com
    - *.example.com DOES NOT cover sub.api.example.com (no multi-level matching)
    - *.example.com DOES NOT cover apex example.com
    """
    if not wildcard_pattern or not target_hostname:
        return False

    wc = wildcard_pattern.strip().lower().rstrip(".")
    tgt = normalize_correlation_hostname(target_hostname).rstrip(".")
    # Strip port if present in target
    if ":" in tgt and not tgt.startswith("["):
        tgt = tgt.split(":", 1)[0]

    if not wc.startswith("*."):
        return False

    base_domain = wc[2:]
    if not base_domain:
        return False

    # Exact apex domain match is prohibited for wildcard
    if tgt == base_domain:
        return False

    # Target must end with .base_domain
    suffix = "." + base_domain
    if not tgt.endswith(suffix):
        return False

    # Single label requirement: the segment preceding .base_domain must not contain dots
    sub_label = tgt[:-len(suffix)]
    if not sub_label or "." in sub_label:
        return False

    return True


def is_valid_ip(val: Optional[str]) -> bool:
    """Returns True if val is a valid IPv4 or IPv6 address string."""
    if not val:
        return False
    cleaned = val.strip().strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def sanitize_metadata(meta: Any) -> Any:
    """
    Recursively sanitize dictionaries and lists, masking sensitive credentials,
    cookies, tokens, and authorization headers with '[REDACTED]'.
    """
    if isinstance(meta, dict):
        sanitized = {}
        for k, v in meta.items():
            if SENSITIVE_KEY_PATTERNS.search(str(k)):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = sanitize_metadata(v)
        return sanitized
    elif isinstance(meta, list):
        return [sanitize_metadata(item) for item in meta]
    elif isinstance(meta, tuple):
        return tuple(sanitize_metadata(item) for item in meta)
    return meta


def normalize_utc_datetime(val: Any) -> Optional[datetime]:
    """Coerce real datetime instances to timezone-aware UTC; ignore non-datetime values."""
    if not isinstance(val, datetime):
        return None
    if timezone.is_naive(val):
        return timezone.make_aware(val, dt_timezone.utc)
    return val.astimezone(dt_timezone.utc)


def normalize_iso_timestamp(val: Any) -> Optional[datetime]:
    """Parse an ISO-8601 string or datetime into timezone-aware UTC, returning None on invalid input."""
    if val is None:
        return None
    if isinstance(val, datetime):
        return normalize_utc_datetime(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            dt = datetime.fromisoformat(s.replace('Z', '+00:00'))
            return normalize_utc_datetime(dt)
        except Exception:
            return None
    return None
