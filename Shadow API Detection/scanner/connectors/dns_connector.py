"""
ShadowHunter — Historical DNS Evidence Discovery Connector (Phase 2.2-D1)
=========================================================================
Implements passive extraction of host identity, DNS infrastructure topology,
and historical telemetry observations from passive DNS datasets (JSON, JSONL,
CSV, TSV) in compliance with the unified evidence ingestion framework.

Guarantees & Scoping Boundaries:
- Strictly passive: ZERO live DNS resolution, ZERO active queries, ZERO network connections.
- Infrastructure asset scoping: DNS observations establish host identity and infrastructure
  topology, NOT API route endpoints. All DNS records link to host root containers
  (path='/', http_method='UNKNOWN', status_code=None, verification_status='UNCHECKED').
- Complete sensitive token redaction: Verification secrets, API keys, and auth tokens
  within TXT records are scrubbed and masked with '***REDACTED***'.
- Zero duplicate tables: Fully reuses ScanTarget, DiscoveredEndpoint, EndpointEvidence,
  and ScanSourceRun models via EvidenceIngestionService.
- Unambiguous canonical deduplication: Employs SHA-256 fingerprinting differentiating
  distinct record types, values, and observation timelines.
- Bounded processing: Strict ceilings on file size (50 MB) and record count (50,000 records).
"""

import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, Iterable, List, Optional, Union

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
    validate_file_size,
    validate_record_count,
    validate_hostname,
)
from .normalizers import normalize_hostname


# Supported DNS record types
VALID_RECORD_TYPES = {
    'A', 'AAAA', 'CNAME', 'NS', 'MX', 'TXT', 'PTR', 'SRV', 'SOA', 'CAA'
}

# Mapping from DNS record type to formal EvidenceRecord evidence_type
RECORD_TYPE_TO_EVIDENCE_TYPE = {
    'A': 'host_discovery',
    'AAAA': 'host_discovery',
    'CNAME': 'alias_discovery',
    'NS': 'infrastructure_metadata',
    'MX': 'infrastructure_metadata',
    'TXT': 'infrastructure_metadata',
    'PTR': 'infrastructure_metadata',
    'SRV': 'infrastructure_metadata',
    'SOA': 'infrastructure_metadata',
    'CAA': 'infrastructure_metadata',
}

# Regex to detect sensitive verification tokens and secrets in TXT records
SENSITIVE_TXT_PATTERN = re.compile(
    r'(?i)((?:google-site-verification|facebook-domain-verification|atlassian-domain-verification|'
    r'apple-domain-verification|docusign|stripe-verification|braintree-challenge|'
    r'verification|verify|secret|token|api[_-]?key|auth|password|credential|ms)=\s*)([^\s;"]+)'
)


def redact_sensitive_txt_record(txt_val: str) -> str:
    """
    Sanitize sensitive tokens in DNS TXT records.
    Redacts domain verification tokens, API keys, and credentials with '***REDACTED***'.
    Preserves benign public metadata such as SPF (v=spf1 ...).
    """
    if not txt_val or not isinstance(txt_val, str):
        return ''
    return SENSITIVE_TXT_PATTERN.sub(r'\1***REDACTED***', txt_val)


def parse_dns_timestamp(val: Any) -> Optional[datetime]:
    """
    Safely parse date strings or epoch timestamps into UTC-aware datetime objects.
    Falls back to None on missing or unparseable timestamps (NO synthetic dates).
    """
    if val is None:
        return None

    # Handle numeric epoch timestamp (seconds or milliseconds)
    if isinstance(val, (int, float)):
        try:
            v = float(val)
            if v > 1e11:  # Milliseconds
                v = v / 1000.0
            return datetime.fromtimestamp(v, tz=dt_timezone.utc)
        except Exception:
            return None

    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        # Check numeric epoch in string format
        if s.replace('.', '', 1).isdigit():
            try:
                v = float(s)
                if v > 1e11:
                    v = v / 1000.0
                return datetime.fromtimestamp(v, tz=dt_timezone.utc)
            except Exception:
                pass
        try:
            dt = dateutil.parser.parse(s)
            if dt.tzinfo is None:
                dt = timezone.make_aware(dt, dt_timezone.utc)
            else:
                dt = dt.astimezone(dt_timezone.utc)
            return dt
        except Exception:
            return None

    if isinstance(val, datetime):
        if val.tzinfo is None:
            return timezone.make_aware(val, dt_timezone.utc)
        return val.astimezone(dt_timezone.utc)

    return None


@register_connector('dns')
class DnsConnector(BaseEvidenceConnector):
    """
    Passive Discovery Connector for Historical DNS Evidence.
    
    Accepts passive DNS datasets in JSON, JSON Lines (JSONL), CSV, and TSV formats,
    extracts host presence and infrastructure topology, scrubs sensitive TXT tokens,
    and ingests evidence records into ShadowHunter.
    """
    connector_id: str = 'dns'
    connector_name: str = 'Historical DNS Evidence Discovery Connector'
    source_type: str = 'dns'
    supported_formats: List[str] = ['.json', '.jsonl', '.csv', '.tsv', '.txt']
    default_reliability: float = 0.80
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES  # 50 MB
    max_records_limit: int = DEFAULT_MAX_RECORDS_LIMIT      # 50,000 records

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._current_source: str = 'dns_upload'

    def validate_input(self, raw_input: Any, **kwargs) -> bool:
        """
        Validate input format, file size bounds, and readability before parsing.
        Supports file paths, UploadedFile objects, raw bytes, strings, and parsed collections.
        """
        if raw_input is None:
            raise InvalidInputError("DNS connector input cannot be None")

        if isinstance(raw_input, str):
            raw_s = raw_input.strip()
            # If string is raw JSON or raw CSV/TSV text payload
            if raw_s.startswith('{') or raw_s.startswith('[') or ('\n' in raw_s and (',' in raw_s or '\t' in raw_s)):
                size = len(raw_input.encode('utf-8'))
                if size > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(
                        f"DNS raw input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                    )
            elif os.path.exists(raw_input) or ('.' in raw_input and len(raw_input) < 1024 and '\n' not in raw_input):
                super().validate_input(raw_input, **kwargs)
            else:
                size = len(raw_input.encode('utf-8'))
                if size > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(
                        f"DNS raw input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                    )
        elif isinstance(raw_input, (bytes, bytearray)):
            size = len(raw_input)
            if size > self.max_file_size_bytes:
                raise ResourceLimitExceededError(
                    f"DNS byte input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                )
        elif hasattr(raw_input, 'read'):
            super().validate_input(raw_input, **kwargs)
        elif isinstance(raw_input, (list, dict)):
            # Direct python data structures
            pass
        else:
            raise InvalidInputError(f"Unsupported DNS input type: {type(raw_input).__name__}")

        return True

    def _expand_item(self, item: Any, idx: int) -> Iterable[Dict[str, Any]]:
        """
        Normalize nested provider wrappers (e.g. VirusTotal attributes)
        and expand multi-value arrays (e.g. Farsight rdata lists, SecurityTrails values).
        """
        if not isinstance(item, dict):
            yield {'_record_index': idx, '_malformed': True, 'raw_item': item}
            return

        # VirusTotal format: object with "attributes" dictionary
        if 'attributes' in item and isinstance(item['attributes'], dict):
            merged = dict(item['attributes'])
            if 'id' in item and not merged.get('hostname') and not merged.get('host_name') and not merged.get('query'):
                merged['_vt_id'] = item['id']
            if 'type' in item and item['type'] != 'resolution' and not merged.get('record_type') and not merged.get('type'):
                merged['record_type'] = item['type']
            yield from self._expand_item(merged, idx)
            return

        # Farsight DNSDB & SecurityTrails format: rdata or values is a list
        for multi_key in ('rdata', 'values'):
            if multi_key in item and isinstance(item[multi_key], list):
                arr = item[multi_key]
                if not arr:
                    sub_item = dict(item)
                    del sub_item[multi_key]
                    sub_item['_record_index'] = idx
                    yield sub_item
                    return
                for sub_idx, sub in enumerate(arr):
                    sub_item = dict(item)
                    del sub_item[multi_key]
                    if isinstance(sub, dict):
                        sub_item.update(sub)
                    else:
                        sub_item['value'] = sub
                    sub_item['_record_index'] = idx
                    sub_item['_sub_index'] = sub_idx
                    yield sub_item
                return

        item['_record_index'] = idx
        yield item

    def parse(self, raw_input: Any, **kwargs) -> Iterable[Dict[str, Any]]:
        """
        Parse raw DNS content into an iterable of intermediate record dictionaries.
        Supports JSON arrays/objects, JSONL, and tabular CSV/TSV data.
        """
        # Determine source identifier
        if isinstance(raw_input, str) and (os.path.exists(raw_input) or '.' in raw_input and '\n' not in raw_input):
            self._current_source = os.path.basename(raw_input)
        elif hasattr(raw_input, 'name'):
            self._current_source = getattr(raw_input, 'name', 'dns_upload')
        else:
            self._current_source = kwargs.get('source_identifier', 'dns_upload')

        # Fast path for direct python collections
        if isinstance(raw_input, list):
            validate_record_count(len(raw_input), self.max_records_limit)
            for idx, item in enumerate(raw_input):
                yield from self._expand_item(item, idx)
            return

        if isinstance(raw_input, dict):
            # Check for container keys
            for key in ('records', 'data', 'results', 'items', 'dns', 'entries'):
                if key in raw_input and isinstance(raw_input[key], list):
                    validate_record_count(len(raw_input[key]), self.max_records_limit)
                    for idx, item in enumerate(raw_input[key]):
                        yield from self._expand_item(item, idx)
                    return
            # Single object dictionary
            yield from self._expand_item(raw_input, 0)
            return

        # Read text content from string, file, or stream
        text_content = ''
        if isinstance(raw_input, str):
            if os.path.exists(raw_input):
                with open(raw_input, 'r', encoding='utf-8', errors='replace') as f:
                    text_content = f.read()
            else:
                text_content = raw_input
        elif isinstance(raw_input, (bytes, bytearray)):
            text_content = raw_input.decode('utf-8', errors='replace')
        elif hasattr(raw_input, 'read'):
            pos = raw_input.tell() if hasattr(raw_input, 'tell') else 0
            raw_bytes = raw_input.read()
            if isinstance(raw_bytes, bytes):
                text_content = raw_bytes.decode('utf-8', errors='replace')
            else:
                text_content = str(raw_bytes)
            if hasattr(raw_input, 'seek'):
                raw_input.seek(pos)
        else:
            raise InvalidInputError(f"Cannot parse DNS input of type: {type(raw_input).__name__}")

        stripped = text_content.strip()
        if not stripped:
            return

        # Attempt 1: Standard JSON parsing (array or object)
        if stripped.startswith('[') or stripped.startswith('{'):
            try:
                data = json.loads(stripped)
                if isinstance(data, list):
                    validate_record_count(len(data), self.max_records_limit)
                    for idx, item in enumerate(data):
                        yield from self._expand_item(item, idx)
                    return
                elif isinstance(data, dict):
                    for key in ('records', 'data', 'results', 'items', 'dns', 'entries'):
                        if key in data and isinstance(data[key], list):
                            validate_record_count(len(data[key]), self.max_records_limit)
                            for idx, item in enumerate(data[key]):
                                yield from self._expand_item(item, idx)
                            return
                    yield from self._expand_item(data, 0)
                    return
            except json.JSONDecodeError:
                # May be JSON Lines (JSONL)
                pass

        # Attempt 2: JSON Lines (JSONL) parsing
        lines = stripped.splitlines()
        first_line = lines[0].strip() if lines else ''
        if first_line.startswith('{'):
            parsed_any_jsonl = False
            for idx, line in enumerate(lines):
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    obj = json.loads(line_str)
                    parsed_any_jsonl = True
                    yield from self._expand_item(obj, idx)
                except json.JSONDecodeError:
                    yield {'_record_index': idx, '_malformed': True, 'raw_item': line_str}
            if parsed_any_jsonl:
                return

        # Attempt 3: CSV / TSV parsing
        try:
            # Check delimiter
            sample = '\n'.join(lines[:5])
            delimiter = '\t' if '\t' in sample and ',' not in sample else ','
            
            reader = csv.DictReader(io.StringIO(stripped), delimiter=delimiter)
            if reader.fieldnames:
                # Check if headers contain any known DNS fields
                norm_headers = {h.strip().lower() for h in reader.fieldnames if h}
                known_fields = {
                    'hostname', 'host', 'host_name', 'query', 'name', 'rrname', 'domain', 'zone',
                    'record_type', 'type', 'rrtype', 'dns_type', 'recordtype',
                    'value', 'data', 'rdata', 'target', 'ip', 'ip_address', 'resolve', 'address', 'destination', 'content'
                }
                if norm_headers.intersection(known_fields):
                    for idx, row in enumerate(reader):
                        if not row:
                            continue
                        # Standardize row keys to lowercase stripped
                        clean_row = {
                            str(k).strip().lower(): v.strip() if isinstance(v, str) else v
                            for k, v in row.items() if k is not None
                        }
                        clean_row['_record_index'] = idx
                        yield clean_row
                    return
        except Exception:
            pass

        # If all parsers failed
        raise ParsingFailureError(
            "Failed to parse DNS input: content is neither valid JSON, JSONL, nor standard CSV/TSV format"
        )

    def extract_evidence(self, parsed_item: Dict[str, Any], scan_id: int, **kwargs) -> EvidenceRecord:
        """
        Extract and sanitize a DNS observation into a normalized EvidenceRecord.
        
        Enforces:
        - Strict passive parsing (ZERO outbound network requests or resolution).
        - RFC 1123 hostname syntax validation.
        - Supported record type checking (A, AAAA, CNAME, NS, MX, TXT, PTR).
        - Sensitive TXT record redaction (verification tokens masked).
        - Correct scoping (path='/', http_method='UNKNOWN', verification_status='UNCHECKED').
        - UTC timestamp normalization with fallback to None.
        - Granular record-level provenance.
        """
        if not isinstance(parsed_item, dict) or parsed_item.get('_malformed'):
            raise SchemaValidationError("Malformed DNS record: Item must be a valid dictionary structure")

        # Standardize keys to lowercase for resilient multi-provider matching
        item_keys = {str(k).lower(): v for k, v in parsed_item.items() if not str(k).startswith('_')}

        # 1. Extract and Validate Hostname
        raw_host = None
        for key in ('hostname', 'host', 'host_name', 'query', 'name', 'rrname', 'domain', 'zone'):
            if key in item_keys and item_keys[key]:
                raw_host = str(item_keys[key]).strip()
                break

        if not raw_host and '_vt_id' in parsed_item:
            # VirusTotal id format "hostname:ip"
            parts = str(parsed_item['_vt_id']).split(':')
            if len(parts) >= 1 and parts[0]:
                raw_host = parts[0]

        if not raw_host:
            raise SchemaValidationError("DNS record missing required 'hostname' field")

        norm_host = normalize_hostname(raw_host)
        if not norm_host or not validate_hostname(norm_host):
            raise SchemaValidationError(f"Invalid DNS hostname syntax '{raw_host}'")

        # 2. Extract Record Value / RDATA
        raw_val = None
        for key in ('value', 'data', 'rdata', 'target', 'ip', 'ip_address', 'resolve', 'address', 'destination', 'content', 'record_data'):
            if key in item_keys and item_keys[key] is not None:
                if isinstance(item_keys[key], list):
                    raw_val = str(item_keys[key][0]).strip() if item_keys[key] else ''
                else:
                    raw_val = str(item_keys[key]).strip()
                break

        record_val = raw_val if raw_val is not None else ''

        # 3. Extract and Validate Record Type (with safe inference)
        raw_type = None
        for key in ('record_type', 'type', 'rrtype', 'dns_type', 'recordtype'):
            if key in item_keys and item_keys[key]:
                raw_type = str(item_keys[key]).strip()
                break

        if not raw_type:
            # Infer from value format if missing (e.g. VirusTotal resolutions)
            if record_val:
                if ':' in record_val:
                    raw_type = 'AAAA'
                else:
                    raw_type = 'A'
            else:
                raise SchemaValidationError("DNS record missing required 'record_type' field")

        record_type = raw_type.upper()
        if record_type not in VALID_RECORD_TYPES:
            raise SchemaValidationError(f"Unsupported DNS record type '{record_type}'")

        # 4. Sensitive Redaction for TXT Records
        has_redacted_tokens = False
        if record_type == 'TXT':
            sanitized_val = redact_sensitive_txt_record(record_val)
            if sanitized_val != record_val or '***REDACTED***' in sanitized_val:
                has_redacted_tokens = True
            record_val = sanitized_val

        # 5. Extract Observation Timestamps
        raw_first = None
        for key in ('first_seen', 'first_observed', 'time_first', 'firstseen', 'first_seen_iso', 'start_time'):
            if key in item_keys and item_keys[key] is not None:
                raw_first = item_keys[key]
                break

        raw_last = None
        for key in ('last_seen', 'last_observed', 'time_last', 'lastseen', 'last_seen_iso', 'end_time'):
            if key in item_keys and item_keys[key] is not None:
                raw_last = item_keys[key]
                break

        raw_obs = None
        for key in ('observed_at', 'timestamp', 'time', 'collection_time', 'date'):
            if key in item_keys and item_keys[key] is not None:
                raw_obs = item_keys[key]
                break

        first_dt = parse_dns_timestamp(raw_first)
        last_dt = parse_dns_timestamp(raw_last)
        obs_dt = parse_dns_timestamp(raw_obs) or last_dt or first_dt

        # Ensure bounds consistency
        if first_dt and last_dt and first_dt > last_dt:
            first_dt, last_dt = last_dt, first_dt

        # 6. Extract TTL
        raw_ttl = None
        for key in ('ttl', 'time_to_live'):
            if key in item_keys and item_keys[key] is not None:
                raw_ttl = item_keys[key]
                break

        ttl: Optional[int] = None
        if raw_ttl is not None:
            try:
                ttl = int(float(str(raw_ttl).strip()))
            except Exception:
                ttl = None

        # 7. Extract Provider and Count
        provider = 'dns'
        for key in ('provider', 'source', 'source_type', 'feed', 'collector', 'resolver'):
            if key in item_keys and item_keys[key]:
                v = item_keys[key]
                if isinstance(v, list) and v:
                    provider = str(v[0]).strip()
                else:
                    provider = str(v).strip()
                break

        obs_count = 1
        for key in ('count', 'confidence', 'frequency'):
            if key in item_keys and item_keys[key] is not None:
                try:
                    c = int(float(str(item_keys[key]).strip()))
                    if c > 0:
                        obs_count = c
                except Exception:
                    pass
                break

        # 8. Scope Boundaries: Root Container Invariant
        path = '/'
        normalized_path = '/'
        http_method = 'UNKNOWN'
        status_code = None
        verification_status = 'UNCHECKED'
        url = f"https://{norm_host}/"

        evidence_type = RECORD_TYPE_TO_EVIDENCE_TYPE.get(record_type, 'host_discovery')

        # 9. Source Identifier with Value Specificity
        base_src = kwargs.get('source_identifier') or getattr(self, '_current_source', 'dns_upload')
        val_repr = record_val
        if len(val_repr) > 80:
            val_repr = hashlib.sha256(val_repr.encode('utf-8')).hexdigest()[:24]
        source_id = f"{base_src}:{record_type}:{val_repr}"[:255]

        # 10. Metadata and Provenance
        record_idx = parsed_item.get('_record_index', 0)
        raw_metadata: Dict[str, Any] = {
            'record_type': record_type,
            'record_value': record_val,
            'ttl': ttl,
            'provider': provider,
            'first_seen': first_dt.isoformat() if first_dt else None,
            'last_seen': last_dt.isoformat() if last_dt else None,
            'observation_count': obs_count,
        }

        provenance: Dict[str, Any] = {
            'record_index': record_idx,
            'provider': provider,
            'record_type': record_type,
            'ttl': ttl,
            'dns_connector_version': '2.2.0',
            'connector_id': self.connector_id,
        }

        auth_metadata: Dict[str, Any] = {
            'auth_present': False,
            'auth_type': 'None',
            'has_auth': False,
        }

        data_sensitivity: Dict[str, Any] = {}
        if has_redacted_tokens:
            data_sensitivity['contains_redacted_tokens'] = True

        # 11. Construct EvidenceRecord
        record = EvidenceRecord(
            source_type=self.source_type,
            source_identifier=source_id,
            scan_id=scan_id,
            hostname=norm_host,
            path=path,
            normalized_path=normalized_path,
            url=url,
            http_method=http_method,
            status_code=status_code,
            observed_at=obs_dt,
            first_observed_at=first_dt or obs_dt,
            last_observed_at=last_dt or obs_dt,
            observation_count=obs_count,
            source_reliability=self.default_reliability,
            evidence_type=evidence_type,
            auth_metadata=auth_metadata,
            data_sensitivity=data_sensitivity,
            provenance=provenance,
            raw_metadata=raw_metadata,
            verification_status=verification_status,
        )

        return record
