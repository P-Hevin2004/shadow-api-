"""
ShadowHunter — Server Log Parser
==================================
Parses Nginx Combined and Apache Common/Combined log formats line-by-line.
Extracts metadata and bulk-saves to the ServerLogEntry database table.

Supported formats:
    - Nginx Combined Log Format:
      $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
    - Apache Common Log Format:
      %h %l %u %t "%r" %>s %b
    - Apache Combined Log Format:
      %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-agent}i"
"""

import gzip
import io
import os
import re
from datetime import datetime, timezone as dt_timezone
from django.db import transaction

from scanner.models import ServerLogEntry, ScanLog
from scanner.connectors.validators import DEFAULT_MAX_FILE_SIZE_BYTES, redact_sensitive_query_params


# ─── Regex patterns ──────────────────────────────────────────────────────────

# Nginx Combined / Apache Combined log format
# Example: 192.168.1.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /api/users HTTP/1.1" 200 2326 "http://www.example.com/" "Mozilla/5.0 ..."
COMBINED_LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+'              # IP address
    r'\S+\s+'                        # ident (usually -)
    r'\S+\s+'                        # auth user (usually -)
    r'\[(?P<timestamp>[^\]]+)\]\s+'  # [timestamp]
    r'"(?P<method>\S+)\s+'           # "METHOD
    r'(?P<path>\S+)\s+'              #  /path
    r'\S+"\s+'                       #  HTTP/x.x"
    r'(?P<status>\d{3}|-)\s+'        # status code (or -)
    r'(?P<size>\S+)'                 # response size (or -)
    r'(?:\s+"[^"]*")?'               # optional referer
    r'(?:\s+"(?P<user_agent>[^"]*)")?'  # optional user-agent
)

# Simpler fallback: Apache Common Log Format (no referer/user-agent)
COMMON_LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'\S+\s+'
    r'\S+\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+'
    r'(?P<path>\S+)\s+'
    r'\S+"\s+'
    r'(?P<status>\d{3}|-)\s+'
    r'(?P<size>\S+)'
)

# Nginx / Apache timestamp format: 10/Oct/2000:13:55:36 -0700
TIMESTAMP_FORMAT = '%d/%b/%Y:%H:%M:%S %z'

# Alternate formats without timezone
TIMESTAMP_FORMATS = [
    '%d/%b/%Y:%H:%M:%S %z',
    '%d/%b/%Y:%H:%M:%S',
]

_SENSITIVE_LINE_PATTERN = re.compile(
    r'(?i)((?:token|access_token|api[_-]?key|apikey|password|passwd|secret|authorization|auth|cookie|session|jwt)[=:]\s*)([^\s,;&"]+)'
)
_BEARER_LINE_PATTERN = re.compile(r'(?i)bearer\s+[a-zA-Z0-9_\-\.=]+')


def _redact_raw_log_line(raw: str) -> str:
    """Redact sensitive tokens, bearer headers, and query credentials from stored log lines."""
    if not isinstance(raw, str):
        return ''
    sanitized = _SENSITIVE_LINE_PATTERN.sub(r'\1***REDACTED***', raw)
    sanitized = _BEARER_LINE_PATTERN.sub('Bearer ***REDACTED***', sanitized)
    return sanitized


def parse_timestamp(ts_str):
    """Parse a log timestamp string into a UTC-aware datetime or None when missing/invalid."""
    if not ts_str or not isinstance(ts_str, str):
        return None
    cleaned = ts_str.strip()
    if not cleaned or cleaned == '-':
        return None
    for fmt in TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=dt_timezone.utc)
            return dt.astimezone(dt_timezone.utc)
        except ValueError:
            continue
    return None


def parse_line(line):
    """
    Parse a single log line into a dict of extracted fields.

    Returns:
        dict with keys: ip, timestamp, method, path, status, size, user_agent, raw_line
        or None if the line could not be parsed.
    """
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line or line.startswith('#') or '\x00' in line:
        return None

    # Try combined format first (more fields)
    match = COMBINED_LOG_PATTERN.match(line)
    if not match:
        match = COMMON_LOG_PATTERN.match(line)

    if not match:
        return None

    groups = match.groupdict()

    # Parse status code faithfully (None when '-' or outside 100..599; never invent 200)
    raw_status = groups.get('status')
    status = None
    if raw_status and raw_status != '-':
        try:
            code = int(raw_status)
            if 100 <= code <= 599:
                status = code
        except (ValueError, TypeError):
            status = None

    # Parse response size
    size_str = groups.get('size', '0')
    try:
        size = int(size_str) if size_str != '-' else 0
    except (ValueError, TypeError):
        size = 0

    raw_path_full = groups.get('path') or '/'
    redacted_full_path = redact_sensitive_query_params(raw_path_full)
    clean_path = redacted_full_path.split('?', 1)[0].split('#', 1)[0] or '/'

    return {
        'ip': groups['ip'],
        'timestamp': parse_timestamp(groups['timestamp']),
        'method': groups.get('method', 'UNKNOWN').upper(),
        'path': clean_path,
        'raw_path': redacted_full_path,
        'status': status,
        'size': size,
        'user_agent': _redact_raw_log_line(groups.get('user_agent', '') or ''),
        'raw_line': _redact_raw_log_line(line),
    }


def _iter_log_lines(file_obj):
    """Stream lines safely from text, bytes, filesystem paths, UploadedFile, or .gz files."""
    if isinstance(file_obj, (str, os.PathLike)):
        path_str = os.fspath(file_obj)
        if os.path.isfile(path_str):
            if os.path.getsize(path_str) > DEFAULT_MAX_FILE_SIZE_BYTES:
                raise ValueError("Uploaded log file exceeds 50 MB size limit.")
            with open(path_str, 'rb') as fh:
                yield from _iter_log_lines(fh)
            return
        if '\n' in path_str or '\r' in path_str:
            if '\x00' in path_str:
                raise ValueError("Unsupported binary content detected in uploaded log file.")
            for line in path_str.splitlines():
                yield line
            return
        raise ValueError("Log file path does not exist or cannot be read.")

    if isinstance(file_obj, (bytes, bytearray)):
        if len(file_obj) > DEFAULT_MAX_FILE_SIZE_BYTES:
            raise ValueError("Uploaded log file exceeds 50 MB size limit.")
        with io.BytesIO(bytes(file_obj)) as buf:
            yield from _iter_log_lines(buf)
        return

    is_gzipped = False
    if hasattr(file_obj, 'name') and str(file_obj.name).lower().endswith('.gz'):
        is_gzipped = True
    elif hasattr(file_obj, 'read'):
        try:
            pos = file_obj.tell() if hasattr(file_obj, 'tell') else 0
            magic = file_obj.read(2)
            if isinstance(magic, bytes) and magic == b'\x1f\x8b':
                is_gzipped = True
            if hasattr(file_obj, 'seek'):
                file_obj.seek(pos)
        except Exception:
            pass

    if is_gzipped:
        if hasattr(file_obj, 'seek'):
            try:
                file_obj.seek(0)
            except Exception:
                pass
        try:
            with gzip.GzipFile(fileobj=file_obj, mode='rb') as gz:
                raw_data = gz.read(DEFAULT_MAX_FILE_SIZE_BYTES + 1)
        except (OSError, EOFError, gzip.BadGzipFile) as exc:
            raise ValueError("Invalid or corrupted gzip log archive.") from exc
        if len(raw_data) > DEFAULT_MAX_FILE_SIZE_BYTES:
            raise ValueError("Decompressed log archive exceeds 50 MB size limit.")
        if b'\x00' in raw_data[:8192]:
            raise ValueError("Unsupported binary content detected inside gzip log archive.")
        for line in raw_data.decode('utf-8', errors='replace').splitlines():
            yield line
        return

    if hasattr(file_obj, 'seek'):
        try:
            file_obj.seek(0)
        except Exception:
            pass

    for raw_line in file_obj:
        if isinstance(raw_line, bytes):
            if b'\x00' in raw_line:
                raise ValueError("Unsupported binary content detected in uploaded log file.")
            yield raw_line.decode('utf-8', errors='replace')
        else:
            if '\x00' in str(raw_line):
                raise ValueError("Unsupported binary content detected in uploaded log file.")
            yield str(raw_line)


def parse_log_file(scan, file_obj, return_summary=False):
    """
    Parse an uploaded server log file and save entries atomically to the database.

    Args:
        scan: ScanTarget model instance
        file_obj: Django UploadedFile or file-like object
        return_summary: If True, return detailed counts & parsed dicts alongside ServerLogEntry persistence.

    Returns:
        int (default) or dict summary when return_summary=True
    """
    entries = []
    parsed_items = []
    parse_errors = 0
    unsupported_lines = 0
    line_count = 0

    raw_lines = list(_iter_log_lines(file_obj))

    for raw_line in raw_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        line_count += 1

        parsed = parse_line(stripped)
        if parsed is None:
            parse_errors += 1
            continue

        # Track lines whose HTTP status is missing/unverified separately from parse failures
        if parsed['status'] is None:
            unsupported_lines += 1

        parsed_items.append(parsed)
        entries.append(ServerLogEntry(
            scan=scan,
            ip_address=parsed['ip'][:45],
            timestamp=parsed['timestamp'],
            http_method=parsed['method'][:10],
            path=parsed['path'][:2000],
            status_code=parsed['status'] if parsed['status'] is not None else 0,
            user_agent=parsed['user_agent'],
            response_size=parsed['size'],
            raw_line=parsed['raw_line'][:2000],
        ))

    if line_count == 0 or not entries:
        raise ValueError("Uploaded log file contains zero parseable access log entries.")

    with transaction.atomic():
        ScanLog.objects.create(
            scan=scan,
            module='log_parser',
            level='INFO',
            message='Starting server log file parsing...'
        )
        for start_idx in range(0, len(entries), 500):
            ServerLogEntry.objects.bulk_create(entries[start_idx:start_idx + 500])

        total_saved = len(entries)
        ScanLog.objects.create(
            scan=scan,
            module='log_parser',
            level='SUCCESS',
            message=(
                f'Log parsing complete: {total_saved} entries saved from '
                f'{line_count} non-empty lines ({parse_errors} malformed lines skipped).'
            )
        )

    if return_summary:
        return {
            'accepted': total_saved,
            'rejected': parse_errors,
            'unsupported': unsupported_lines,
            'total_lines': line_count,
            'parsed_items': parsed_items,
        }
    return total_saved
