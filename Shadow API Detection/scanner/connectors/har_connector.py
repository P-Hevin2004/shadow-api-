"""
ShadowHunter — HTTP Archive (HAR 1.2) Discovery Connector
==========================================================
Implements passive extraction of API endpoints, telemetry observations,
provenance metadata, and sensitive credential redaction from HTTP Archive (HAR 1.2)
captures in compliance with the unified evidence ingestion framework.

Guarantees:
- Strictly passive: ZERO outbound HTTP requests, ZERO DNS lookups, ZERO replaying.
- Complete credential scrubbing (Authorization headers, cookies, sensitive query params).
- Accurate ISO 8601 UTC timestamp extraction with fallback to None on invalid/missing dates.
- High-performance bounded iteration with limits on file size (50MB) and record count (50,000).
- Unambiguous canonical deduplication via EvidenceRecord fingerprints.
"""

import json
import os
import re
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, Iterable, List, Optional, Union
from urllib.parse import urlparse, parse_qsl

import dateutil.parser
from django.utils import timezone

from .base import BaseEvidenceConnector
from .registry import register_connector
from .schemas import EvidenceRecord
from .exceptions import (
    InvalidInputError,
    UnsupportedFormatError,
    ResourceLimitExceededError,
    ParsingFailureError,
    SchemaValidationError,
)
from .validators import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_MAX_RECORDS_LIMIT,
    SENSITIVE_HEADER_PATTERN,
    SENSITIVE_QUERY_PATTERN,
    validate_file_size,
    validate_record_count,
    redact_sensitive_headers,
    redact_sensitive_query_params,
)
from .normalizers import (
    normalize_hostname,
    normalize_url_path,
    normalize_http_method,
    normalize_status_code,
    derive_verification_status,
)


@register_connector('har')
class HarConnector(BaseEvidenceConnector):
    """
    Discovery connector for HTTP Archive (HAR 1.2) captures.
    
    Extracts HTTP request/response observations from captured traffic sessions,
    normalizes endpoints, scrubs sensitive credentials, preserves granular provenance,
    and submits records to the unified evidence ingestion service.
    """
    connector_id: str = 'har'
    connector_name: str = 'HTTP Archive (HAR 1.2) Discovery Connector'
    source_type: str = 'har'
    supported_formats: List[str] = ['.har', '.json']
    default_reliability: float = 0.85
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES  # 50 MB
    max_records_limit: int = DEFAULT_MAX_RECORDS_LIMIT      # 50,000 records

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._current_source: str = 'har_upload'

    def validate_input(self, raw_input: Any, **kwargs) -> bool:
        """
        Validate input type, file size bounds, and extension before parsing.
        Supports file paths, UploadedFile objects, raw bytes, and JSON strings.
        """
        if raw_input is None:
            raise InvalidInputError("HAR connector input cannot be None")

        if isinstance(raw_input, str):
            raw_s = raw_input.strip()
            # If string looks like a JSON object or array, treat as raw payload
            if raw_s.startswith('{') or raw_s.startswith('['):
                size = len(raw_input.encode('utf-8'))
                if size > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(
                        f"HAR raw input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                    )
            elif os.path.exists(raw_input) or ('.' in raw_input and len(raw_input) < 1024 and '\n' not in raw_input):
                super().validate_input(raw_input, **kwargs)
            else:
                # Raw string payload
                size = len(raw_input.encode('utf-8'))
                if size > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(
                        f"HAR raw input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                    )
        elif isinstance(raw_input, (bytes, bytearray)):
            size = len(raw_input)
            if size > self.max_file_size_bytes:
                raise ResourceLimitExceededError(
                    f"HAR byte input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                )
        elif hasattr(raw_input, 'read'):
            super().validate_input(raw_input, **kwargs)
        elif isinstance(raw_input, dict):
            # Already parsed dict
            pass
        else:
            raise InvalidInputError(f"Unsupported HAR input type: {type(raw_input).__name__}")

        return True

    def parse(self, raw_input: Any, **kwargs) -> Iterable[Dict[str, Any]]:
        """
        Parse raw HAR JSON content into an iterable of entry dictionaries.
        Validates HAR 1.2 schema structure and entry bounds.
        """
        # Determine current source identifier
        if isinstance(raw_input, str):
            raw_s = raw_input.strip()
            if raw_s.startswith('{') or raw_s.startswith('['):
                self._current_source = kwargs.get('source_identifier', 'har_upload')
            elif os.path.exists(raw_input) or '.' in raw_input:
                self._current_source = os.path.basename(raw_input)
            else:
                self._current_source = kwargs.get('source_identifier', 'har_upload')
        elif hasattr(raw_input, 'name'):
            self._current_source = getattr(raw_input, 'name', 'har_upload')
        else:
            self._current_source = kwargs.get('source_identifier', 'har_upload')

        # 1. Decode / Load JSON
        data: Any = None
        try:
            if isinstance(raw_input, dict):
                data = raw_input
            elif isinstance(raw_input, str):
                raw_s = raw_input.strip()
                if raw_s.startswith('{') or raw_s.startswith('['):
                    data = json.loads(raw_input)
                elif os.path.exists(raw_input):
                    with open(raw_input, 'r', encoding='utf-8', errors='replace') as f:
                        data = json.load(f)
                else:
                    data = json.loads(raw_input)
            elif isinstance(raw_input, (bytes, bytearray)):
                data = json.loads(raw_input.decode('utf-8', errors='replace'))
            elif hasattr(raw_input, 'read'):
                content = raw_input.read()
                if isinstance(content, bytes):
                    content = content.decode('utf-8', errors='replace')
                data = json.loads(content)
            else:
                raise InvalidInputError(f"Cannot parse input of type {type(raw_input).__name__}")
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise ParsingFailureError(f"Invalid JSON format in HAR document: {str(exc)}") from exc

        # 2. Validate HAR 1.2 Root Structure
        if not isinstance(data, dict):
            raise InvalidInputError("Invalid HAR document: Root must be a JSON object")

        if 'log' not in data or not isinstance(data['log'], dict):
            raise InvalidInputError("Invalid HAR document: Root must contain a 'log' object")

        log_obj = data['log']
        if 'entries' not in log_obj:
            raise InvalidInputError("Invalid HAR document: Missing 'log.entries' array")

        entries = log_obj['entries']
        if not isinstance(entries, list):
            raise InvalidInputError("Invalid HAR document: 'log.entries' must be an array")

        # 3. Enforce Record Count Upper Bound
        if len(entries) > self.max_records_limit:
            raise ResourceLimitExceededError(
                f"HAR entry count ({len(entries)}) exceeds batch processing ceiling of {self.max_records_limit} entries"
            )

        har_version = str(log_obj.get('version', '1.2'))
        creator_info = log_obj.get('creator', {})

        # 4. Yield entries with index & metadata
        for idx, entry in enumerate(entries):
            if isinstance(entry, dict):
                entry['_entry_index'] = idx
                entry['_har_version'] = har_version
                entry['_creator'] = creator_info
                yield entry
            else:
                # Malformed entry within entries array
                yield {
                    '_entry_index': idx,
                    '_malformed': True,
                    'raw_entry': entry,
                }

    def extract_evidence(self, parsed_item: Dict[str, Any], scan_id: int, **kwargs) -> EvidenceRecord:
        """
        Extract and sanitize an API endpoint observation into a normalized EvidenceRecord.
        
        Enforces:
        - Passive parsing (ZERO network requests or DNS queries).
        - Scheme restriction (HTTP and HTTPS only).
        - Rigorous credential scrubbing (Authorization headers, tokens, cookies).
        - Safe timestamp parsing with None fallback.
        - Granular entry-level provenance.
        """
        if not isinstance(parsed_item, dict) or parsed_item.get('_malformed'):
            raise SchemaValidationError("Malformed HAR entry: Item must be a valid dictionary structure")

        request = parsed_item.get('request')
        if not request or not isinstance(request, dict):
            raise SchemaValidationError("HAR entry missing valid 'request' object")

        raw_url = request.get('url')
        if not raw_url or not isinstance(raw_url, str):
            raise SchemaValidationError("HAR entry request missing valid 'url' string")

        raw_url = raw_url.strip()
        if not raw_url:
            raise SchemaValidationError("HAR entry request has empty 'url'")

        # 1. URL Scheme & Parsing (Strict Passive Validation)
        try:
            parsed_url = urlparse(raw_url)
        except Exception as exc:
            raise SchemaValidationError(f"Invalid URL in HAR entry: {str(exc)}") from exc

        scheme = (parsed_url.scheme or '').lower()
        if scheme not in ('http', 'https'):
            raise SchemaValidationError(
                f"Unsupported URL scheme '{scheme}' in HAR entry. Only HTTP and HTTPS are permitted."
            )

        raw_netloc = parsed_url.netloc or parsed_url.hostname or ''
        if not raw_netloc:
            raise SchemaValidationError("HAR entry URL missing valid host / netloc")

        # Static hostname normalization (NO DNS LOOKUP)
        hostname = normalize_hostname(raw_netloc)
        if not hostname:
            raise SchemaValidationError(f"Invalid host '{raw_netloc}' in HAR entry URL")

        # Path Extraction
        raw_path = parsed_url.path or '/'
        normalized_path = normalize_url_path(raw_path)

        # HTTP Method
        raw_method = request.get('method', 'GET')
        http_method = normalize_http_method(raw_method)

        # 2. Response Status Code Handling (Do not invent missing values)
        response = parsed_item.get('response')
        status_code: Optional[int] = None
        if isinstance(response, dict):
            raw_status = response.get('status')
            if raw_status is not None:
                try:
                    code_int = int(raw_status)
                    if 100 <= code_int <= 599:
                        status_code = code_int
                    else:
                        status_code = None
                except (ValueError, TypeError):
                    status_code = None

        # 3. Observation Timestamp (Safe UTC parse or None fallback)
        started_str = parsed_item.get('startedDateTime')
        observed_at: Optional[datetime] = None
        if started_str and isinstance(started_str, str):
            try:
                dt = dateutil.parser.parse(started_str)
                if dt.tzinfo is None:
                    dt = timezone.make_aware(dt, dt_timezone.utc)
                else:
                    dt = dt.astimezone(dt_timezone.utc)
                observed_at = dt
            except Exception:
                observed_at = None

        # 4. Sensitive Redaction & Headers Processing
        # Redact query parameters in URL
        sanitized_url = redact_sensitive_query_params(raw_url)

        # Extract request headers
        req_headers_raw = request.get('headers', [])
        req_headers_dict: Dict[str, str] = {}
        if isinstance(req_headers_raw, list):
            for h in req_headers_raw:
                if isinstance(h, dict) and 'name' in h:
                    req_headers_dict[str(h['name'])] = str(h.get('value', ''))
        elif isinstance(req_headers_raw, dict):
            req_headers_dict = {str(k): str(v) for k, v in req_headers_raw.items()}

        redacted_req_headers = redact_sensitive_headers(req_headers_dict)

        # Extract response headers
        resp_headers_dict: Dict[str, str] = {}
        if isinstance(response, dict):
            resp_headers_raw = response.get('headers', [])
            if isinstance(resp_headers_raw, list):
                for h in resp_headers_raw:
                    if isinstance(h, dict) and 'name' in h:
                        resp_headers_dict[str(h['name'])] = str(h.get('value', ''))
            elif isinstance(resp_headers_raw, dict):
                resp_headers_dict = {str(k): str(v) for k, v in resp_headers_raw.items()}

        redacted_resp_headers = redact_sensitive_headers(resp_headers_dict)

        # Cookies detection
        req_cookies = request.get('cookies', [])
        has_cookies = bool(req_cookies) or any(
            k.lower() in ('cookie', 'set-cookie') for k in req_headers_dict
        )

        # 5. Non-Sensitive Authentication Metadata
        auth_metadata: Dict[str, Any] = {
            'auth_present': False,
            'auth_type': 'None',
            'has_cookies': has_cookies,
            'has_auth': False,
        }

        # Inspect Authorization header format without leaking raw secret
        auth_header_val: Optional[str] = None
        for k, v in req_headers_dict.items():
            if k.lower() == 'authorization':
                auth_header_val = v.strip()
                break

        if auth_header_val:
            auth_metadata['auth_present'] = True
            auth_metadata['has_auth'] = True
            auth_metadata['auth_header_redacted'] = '***REDACTED***'
            parts = auth_header_val.split(' ', 1)
            scheme_candidate = parts[0].capitalize() if parts else 'Unknown'
            if scheme_candidate.lower() in ('bearer', 'basic', 'digest', 'hawk', 'aws4-hmac-sha256', 'negotiate'):
                auth_metadata['auth_type'] = scheme_candidate
            else:
                auth_metadata['auth_type'] = 'Custom'
        elif any(k.lower() in ('x-api-key', 'api-key', 'x-auth-token') for k in req_headers_dict):
            auth_metadata['auth_present'] = True
            auth_metadata['has_auth'] = True
            auth_metadata['auth_type'] = 'ApiKey'
        elif has_cookies:
            auth_metadata['auth_present'] = True
            auth_metadata['has_auth'] = True
            auth_metadata['auth_type'] = 'CookieSession'

        # 6. Content & Sensitivity Indicators
        data_sensitivity: Dict[str, Any] = {}
        post_data = request.get('postData')
        if isinstance(post_data, dict):
            mime = post_data.get('mimeType', '')
            if mime:
                data_sensitivity['request_mime_type'] = str(mime)[:100]
            text = post_data.get('text', '')
            if text:
                data_sensitivity['payload_size_bytes'] = len(text)
                has_pii = bool(re.search(
                    r'(?i)(email|ssn|social_security|credit_card|card_number|dob|birth|password|account_number)',
                    text
                ))
                data_sensitivity['contains_pii_indicators'] = has_pii

        if isinstance(response, dict):
            resp_content = response.get('content')
            if isinstance(resp_content, dict):
                resp_mime = resp_content.get('mimeType', '')
                if resp_mime:
                    data_sensitivity['response_mime_type'] = str(resp_mime)[:100]

        # 7. Non-Sensitive Query Parameters Metadata
        query_keys: List[str] = []
        qs_list = request.get('queryString', [])
        if isinstance(qs_list, list):
            for q in qs_list:
                if isinstance(q, dict) and 'name' in q:
                    query_keys.append(str(q['name']))
        elif parsed_url.query:
            query_keys = [k for k, _ in parse_qsl(parsed_url.query, keep_blank_values=True)]

        # 8. Granular Provenance Metadata
        entry_idx = parsed_item.get('_entry_index', 0)
        provenance: Dict[str, Any] = {
            'entry_index': entry_idx,
            'har_version': parsed_item.get('_har_version', '1.2'),
            'connector_version': '2.2.0',
            'time_elapsed_ms': parsed_item.get('time'),
        }

        server_ip = parsed_item.get('serverIPAddress')
        if server_ip and isinstance(server_ip, str):
            provenance['server_ip'] = server_ip.strip()

        creator = parsed_item.get('_creator')
        if creator and isinstance(creator, dict):
            if 'name' in creator:
                provenance['creator_name'] = str(creator['name'])[:100]
            if 'version' in creator:
                provenance['creator_version'] = str(creator['version'])[:50]

        # 9. Contextual Raw Metadata (Guaranteed Redacted)
        raw_metadata: Dict[str, Any] = {
            'headers': redacted_req_headers,
            'response_headers': redacted_resp_headers,
            'query_parameter_keys': query_keys[:50],
            'http_version': str(request.get('httpVersion', 'HTTP/1.1'))[:20],
        }

        # 10. Source Identifier
        source_id = kwargs.get('source_identifier') or getattr(self, '_current_source', 'har_upload')

        # 11. Verification Status derivation
        verif_status = 'UNCHECKED'
        if status_code is not None:
            verif_status = derive_verification_status(status_code)

        # 12. Construct EvidenceRecord
        record = EvidenceRecord(
            source_type=self.source_type,
            source_identifier=str(source_id)[:255],
            scan_id=scan_id,
            hostname=hostname,
            path=raw_path,
            normalized_path=normalized_path,
            url=sanitized_url[:2000],
            http_method=http_method,
            status_code=status_code,
            observed_at=observed_at,
            source_reliability=self.default_reliability,
            evidence_type='traffic_activity',
            auth_metadata=auth_metadata,
            data_sensitivity=data_sensitivity,
            provenance=provenance,
            raw_metadata=raw_metadata,
            verification_status=verif_status,
        )

        return record
