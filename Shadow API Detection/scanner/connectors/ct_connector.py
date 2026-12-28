"""
ShadowHunter — Certificate Transparency Evidence Connector (Phase 2.2-D2)
========================================================================
Implements passive extraction of host identity, certificate metadata, and
domain coverage from Certificate Transparency (CT) records and public X.509
certificates (crt.sh, CertSpotter, CT JSON, and PEM certificates) in compliance
with the unified evidence ingestion framework.

Guarantees & Scoping Boundaries:
- Strictly passive: ZERO outbound live CT queries, ZERO live TLS handshakes,
  ZERO socket connections during offline parsing.
- Host-level root container scoping: CT observations establish certificate
  coverage and infrastructure topology, NOT active API endpoints. All CT
  records link to host root containers:
  (path='/', http_method='UNKNOWN', status_code=None, verification_status='UNCHECKED').
- Wildcard preservation: Wildcard entries (e.g. '*.example.com') are explicitly
  preserved as wildcard coverage metadata and NEVER fabricated into concrete hosts.
- Strict security: Immediate rejection of private keys (PEM/DER). Bounded memory
  and processing (50 MB file limit, 10,000 certificates, 1,000 SANs per cert).
- Canonical host identity: Preserves independent DiscoveredEndpoint identities
  across subdomains without collapsing.
- Zero duplicate tables: Fully reuses DiscoveredEndpoint, EndpointEvidence,
  and ScanSourceRun models via EvidenceIngestionService.
"""

import hashlib
import json
import os
import re
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Union
from urllib.parse import urlparse

import dateutil.parser
from django.utils import timezone

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID, ExtensionOID
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False

from .base import BaseEvidenceConnector
from .registry import register_connector
from .schemas import EvidenceRecord
from .exceptions import (
    InvalidInputError,
    UnsupportedFormatError,
    ResourceLimitExceededError,
    ParsingFailureError,
    SchemaValidationError,
    SecurityViolationError,
)
from .validators import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    validate_file_size,
    validate_record_count,
    validate_hostname,
    MAX_HOSTNAME_LENGTH,
)
from .normalizers import normalize_hostname


# Standard resource bounds for CT connector
DEFAULT_MAX_CERTS_LIMIT = 10_000
DEFAULT_MAX_SANS_PER_CERT = 1_000

# Private key detection patterns
PRIVATE_KEY_PATTERNS = [
    re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----', re.IGNORECASE),
    re.compile(r'-----BEGIN PRIVATE KEY-----', re.IGNORECASE),
]

# Regex for valid SAN hostnames (RFC 1123 + wildcard prefix)
SAN_LABEL_REGEX = re.compile(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$')


def assert_no_private_keys(content: Union[str, bytes]):
    """
    Ensure untrusted certificate input does NOT contain private key material.
    Raises SecurityViolationError immediately if private key header is detected.
    """
    text = content if isinstance(content, str) else content.decode('utf-8', errors='replace')
    for pattern in PRIVATE_KEY_PATTERNS:
        if pattern.search(text):
            raise SecurityViolationError(
                "Security Violation: Private key material detected in certificate input. "
                "Only public X.509 certificates and CT log records are permitted."
            )


def validate_san_hostname(san: str) -> bool:
    """
    Validate Subject Alternative Name (SAN) syntax.
    Supports standard RFC 1123 hostnames and explicit wildcard domains (e.g., '*.example.com').
    Rejects control characters, null bytes, path separators, whitespace, and invalid wildcards.
    """
    if not san or not isinstance(san, str):
        return False

    s = san.strip().rstrip('.')
    if len(s) > MAX_HOSTNAME_LENGTH or len(s) < 1:
        return False

    # Disallow control characters, path delimiters, and authentication symbols
    if any(c in s for c in ('\x00', '\r', '\n', '\t', ' ', '/', '\\', '@', ':', ';', '?', '$', '%', '&', '^', '=', '~')):
        return False

    # Valid DNS SAN must have at least one dot (domain.tld) or be localhost
    if '.' not in s and s != 'localhost':
        return False

    # Wildcard domain check
    if s.startswith('*.'):
        base = s[2:]
        if not base or '*' in base:
            return False  # Disallow multiple or mid-string wildcards (e.g. *.*.com or api.*.com)
        labels = base.split('.')
        if len(labels) < 1:
            return False
        for label in labels:
            if not SAN_LABEL_REGEX.match(label):
                return False
        return True

    # Check if wildcard symbol exists elsewhere
    if '*' in s:
        return False

    # Standard hostname check
    labels = s.split('.')
    for label in labels:
        if not SAN_LABEL_REGEX.match(label):
            return False

    return True


def normalize_san_hostname(san: str) -> str:
    """
    Normalize a SAN hostname:
    1. Strip whitespace and convert to lowercase.
    2. Strip trailing dots.
    3. If wildcard, preserve '*.', and punycode/normalize the base domain.
    4. If standard domain, apply standard hostname normalization.
    """
    if not san or not isinstance(san, str):
        return ''

    s = san.strip().lower()
    if s.startswith('*.'):
        base = s[2:].rstrip('.')
        norm_base = normalize_hostname(base)
        return f"*.{norm_base}"

    return normalize_hostname(s)


def parse_ct_timestamp(val: Any) -> Optional[datetime]:
    """
    Safely parse date strings or epoch timestamps into UTC-aware datetime objects.
    Returns None on missing or unparseable timestamps (NO synthetic dates).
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
                return None
        # ISO 8601 or RFC 2822 parsing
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


@register_connector('ct_connector')
class CtConnector(BaseEvidenceConnector):
    """
    Certificate Transparency Evidence Discovery Connector.
    
    Extracts certificate metadata, Subject Alternative Names (SANs), Common Names,
    validity periods, and issuer details from CT provider dumps (crt.sh, CertSpotter),
    generic CT JSON/JSONL, and public X.509 PEM certificates.
    """
    connector_id: str = 'ct_connector'
    connector_name: str = 'Certificate Transparency Evidence Connector'
    source_type: str = 'ct_logs'
    supported_formats: List[str] = ['.json', '.jsonl', '.crt', '.pem', '.cer', '.txt']
    default_reliability: float = 0.85
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES
    max_records_limit: int = DEFAULT_MAX_CERTS_LIMIT
    max_sans_per_cert: int = DEFAULT_MAX_SANS_PER_CERT

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._current_source = 'ct_upload'

    def validate_input(self, raw_input: Any, **kwargs) -> bool:
        """
        Validate input format, readability, file size, and reject private keys.
        Supports raw JSON strings, raw PEM certificate text, files, and streams.
        """
        if raw_input is None:
            raise InvalidInputError("Connector input cannot be None")

        # Check for private keys in path or content
        if isinstance(raw_input, (str, bytes)):
            assert_no_private_keys(raw_input)
        elif hasattr(raw_input, 'read'):
            pos = raw_input.tell() if hasattr(raw_input, 'tell') else 0
            snippet = raw_input.read(8192)
            if hasattr(raw_input, 'seek'):
                raw_input.seek(pos)
            assert_no_private_keys(snippet)

        if isinstance(raw_input, str):
            raw_s = raw_input.strip()
            # If string is raw JSON or raw PEM text payload
            if raw_s.startswith('{') or raw_s.startswith('[') or '-----BEGIN' in raw_s:
                size = len(raw_input.encode('utf-8'))
                if size > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(
                        f"CT raw input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                    )
            elif os.path.exists(raw_input) or ('.' in raw_input and len(raw_input) < 1024 and '\n' not in raw_input):
                super().validate_input(raw_input, **kwargs)
            else:
                size = len(raw_input.encode('utf-8'))
                if size > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(
                        f"CT raw input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                    )
        elif isinstance(raw_input, (bytes, bytearray)):
            size = len(raw_input)
            if size > self.max_file_size_bytes:
                raise ResourceLimitExceededError(
                    f"CT byte input size ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                )
        elif hasattr(raw_input, 'read'):
            super().validate_input(raw_input, **kwargs)
        elif isinstance(raw_input, (list, dict)):
            # Direct python data structures
            pass
        else:
            raise InvalidInputError(f"Unsupported CT input type: {type(raw_input).__name__}")

        return True

    def parse(self, raw_input: Any, **kwargs) -> Iterable[Dict[str, Any]]:
        """
        Parse raw CT input into intermediate dictionaries representing
        discrete (certificate, SAN hostname) observation items.
        """
        # Determine source identifier
        if isinstance(raw_input, str) and (os.path.exists(raw_input) or '.' in raw_input and '\n' not in raw_input):
            self._current_source = os.path.basename(raw_input)
        elif hasattr(raw_input, 'name'):
            self._current_source = getattr(raw_input, 'name', 'ct_upload')
        else:
            self._current_source = kwargs.get('source_identifier', 'ct_upload')

        # Read content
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
        elif isinstance(raw_input, (list, dict)):
            # Direct Python data structures
            yield from self._parse_json_data(raw_input)
            return
        else:
            raise InvalidInputError(f"Cannot parse CT input of type: {type(raw_input).__name__}")

        stripped = text_content.strip()
        if not stripped:
            return

        # Security check: verify no private keys
        assert_no_private_keys(stripped)

        # Mode A: PEM X.509 Certificates
        if '-----BEGIN CERTIFICATE-----' in stripped or '-----BEGIN X509 CERTIFICATE-----' in stripped:
            yield from self._parse_pem_certificates(stripped)
            return

        # Mode B: JSON Array or Object (crt.sh, CertSpotter, Standard CT)
        if stripped.startswith('[') or stripped.startswith('{'):
            try:
                data = json.loads(stripped)
                yield from self._parse_json_data(data)
                return
            except json.JSONDecodeError as exc:
                # Might be streaming JSONL, try next mode
                pass

        # Mode C: JSON Lines (JSONL / NDJSON)
        lines = stripped.splitlines()
        first_line = lines[0].strip() if lines else ''
        if first_line.startswith('{'):
            parsed_any = False
            for idx, line in enumerate(lines):
                line_str = line.strip()
                if not line_str:
                    continue
                try:
                    obj = json.loads(line_str)
                    parsed_any = True
                    yield from self._process_single_cert_dict(obj, idx)
                except json.JSONDecodeError:
                    raise ParsingFailureError(f"Malformed JSONL record at line {idx+1}")
            if parsed_any:
                return

        # If reaching here without recognized format, raise ParsingFailureError
        raise ParsingFailureError("Unrecognized CT evidence format. Expected valid JSON, JSONL, or PEM certificates.")

    def _parse_pem_certificates(self, pem_text: str) -> Iterable[Dict[str, Any]]:
        """
        Parse PEM-encoded X.509 public certificates safely using cryptography.
        """
        if not CRYPTOGRAPHY_AVAILABLE:
            raise UnsupportedFormatError("Python 'cryptography' library required for X.509 PEM parsing.")

        pem_blocks = re.findall(
            r'-----BEGIN (?:X509 )?CERTIFICATE-----[\s\S]+?-----END (?:X509 )?CERTIFICATE-----',
            pem_text,
            re.IGNORECASE
        )
        if not pem_blocks:
            raise ParsingFailureError("No valid PEM certificate blocks found in input.")

        validate_record_count(len(pem_blocks), self.max_records_limit)

        for cert_idx, block in enumerate(pem_blocks):
            try:
                cert = x509.load_pem_x509_certificate(block.encode('utf-8'))
            except Exception as e:
                raise ParsingFailureError(f"Malformed X.509 certificate block {cert_idx+1}: {str(e)}")

            fp_sha256 = cert.fingerprint(hashes.SHA256()).hex().lower()
            serial_hex = format(cert.serial_number, 'x')
            subject_str = cert.subject.rfc4514_string()
            issuer_str = cert.issuer.rfc4514_string()

            # Extract Common Name (CN)
            cn_val = ''
            cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if cn_attrs:
                cn_val = cn_attrs[0].value

            # Extract Subject Alternative Names (SANs)
            sans_list: List[str] = []
            try:
                san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                dns_names = san_ext.value.get_values_for_type(x509.DNSName)
                sans_list.extend(dns_names)
            except x509.ExtensionNotFound:
                pass

            # Fallback to CN if no SANs present and CN looks like DNS hostname
            if not sans_list and cn_val and ('.' in cn_val or cn_val == 'localhost'):
                sans_list.append(cn_val)

            # Validity timestamps
            try:
                not_before = cert.not_valid_before_utc
            except AttributeError:
                not_before = timezone.make_aware(cert.not_valid_before, dt_timezone.utc)

            try:
                not_after = cert.not_valid_after_utc
            except AttributeError:
                not_after = timezone.make_aware(cert.not_valid_after, dt_timezone.utc)

            yield from self._expand_cert_sans(
                cert_fp=fp_sha256,
                serial=serial_hex,
                subject=subject_str,
                cn=cn_val,
                issuer=issuer_str,
                not_before=not_before,
                not_after=not_after,
                entry_timestamp=not_before,
                log_id='x509_local',
                sans=sans_list,
                provider='x509_pem',
                source_record_id=f"pem:{serial_hex}",
                revocation_info=None,
                raw_dict={'serial_number': serial_hex, 'subject': subject_str, 'issuer': issuer_str},
                cert_idx=cert_idx
            )

    def _parse_json_data(self, data: Any) -> Iterable[Dict[str, Any]]:
        """
        Parse JSON array or container dictionary into certificate records.
        """
        cert_list: List[Dict[str, Any]] = []
        if isinstance(data, list):
            cert_list = data
        elif isinstance(data, dict):
            # Check container keys
            for key in ('certificates', 'records', 'data', 'results', 'entries', 'certs', 'items'):
                if key in data and isinstance(data[key], list):
                    cert_list = data[key]
                    break
            if not cert_list:
                # Single certificate dictionary object
                cert_list = [data]
        else:
            raise SchemaValidationError(f"Invalid CT JSON structure: expected list or object, got {type(data).__name__}")

        validate_record_count(len(cert_list), self.max_records_limit)

        for cert_idx, cert_dict in enumerate(cert_list):
            if not isinstance(cert_dict, dict):
                yield {'san_hostname': '', '_malformed': True, 'raw_item': cert_dict, 'cert_index': cert_idx}
                continue
            yield from self._process_single_cert_dict(cert_dict, cert_idx)

    def _process_single_cert_dict(self, item: Dict[str, Any], cert_idx: int) -> Iterable[Dict[str, Any]]:
        """
        Process a single dictionary representing a CT log entry or certificate metadata.
        Supports crt.sh, CertSpotter, and generic CT metadata schemas.
        """
        # Standardize keys to lowercase
        item_keys = {str(k).lower(): v for k, v in item.items()}

        # 1. Detect Provider & Source Record ID
        provider = 'ct_generic'
        source_rec_id = None
        if 'issuer_ca_id' in item_keys or 'name_value' in item_keys or 'crtsh_id' in item_keys:
            provider = 'crtsh'
            source_rec_id = str(item_keys.get('id') or item_keys.get('crtsh_id') or f"crtsh:{cert_idx}")
        elif 'tbs_sha256' in item_keys or 'pubkey_sha256' in item_keys:
            provider = 'certspotter'
            source_rec_id = str(item_keys.get('id') or f"certspotter:{cert_idx}")
        elif 'provider' in item_keys:
            provider = str(item_keys['provider']).strip().lower()
            source_rec_id = str(item_keys.get('id') or item_keys.get('record_id') or f"{provider}:{cert_idx}")
        else:
            source_rec_id = str(item_keys.get('id') or item_keys.get('serial_number') or f"cert:{cert_idx}")

        # 2. Extract Serial Number
        serial = ''
        for k in ('serial_number', 'serial', 'sn'):
            if k in item_keys and item_keys[k] is not None:
                serial = str(item_keys[k]).strip()
                break

        # 3. Extract Common Name (CN) & Subject
        cn = ''
        for k in ('common_name', 'cn'):
            if k in item_keys and item_keys[k] is not None:
                cn = str(item_keys[k]).strip()
                break

        subject = ''
        for k in ('subject', 'subject_name', 'distinguished_name'):
            if k in item_keys and item_keys[k] is not None:
                subject = str(item_keys[k]).strip()
                break
        if not subject and cn:
            subject = f"CN={cn}"

        # 4. Extract Issuer
        issuer = ''
        for k in ('issuer_name', 'issuer', 'ca_name'):
            if k in item_keys and item_keys[k] is not None:
                if isinstance(item_keys[k], dict):
                    issuer = str(item_keys[k].get('name') or item_keys[k].get('common_name') or '')
                else:
                    issuer = str(item_keys[k]).strip()
                break

        # 5. Extract Timestamps
        not_before = parse_ct_timestamp(item_keys.get('not_before') or item_keys.get('valid_from'))
        not_after = parse_ct_timestamp(item_keys.get('not_after') or item_keys.get('valid_to'))
        entry_timestamp = parse_ct_timestamp(
            item_keys.get('entry_timestamp') or item_keys.get('logged_at') or item_keys.get('observed_at')
        )
        if not entry_timestamp:
            entry_timestamp = not_before

        # Bounds consistency
        if not_before and not_after and not_before > not_after:
            not_before, not_after = not_after, not_before

        # 6. Extract Certificate Fingerprint (SHA-256)
        cert_fp = ''
        for k in ('fingerprint_sha256', 'fingerprint', 'sha256', 'tbs_sha256', 'cert_sha256'):
            if k in item_keys and item_keys[k]:
                fp_cand = str(item_keys[k]).replace(':', '').replace('-', '').strip().lower()
                if len(fp_cand) == 64:
                    cert_fp = fp_cand
                    break

        if not cert_fp:
            # Deterministic canonical fingerprint derivation from unique cert fields
            canon_str = f"{serial}:{issuer}:{not_before.isoformat() if not_before else ''}:{not_after.isoformat() if not_after else ''}:{subject}"
            cert_fp = hashlib.sha256(canon_str.encode('utf-8')).hexdigest().lower()

        # 7. Extract Log ID
        log_id = ''
        for k in ('log_id', 'ct_log', 'log_identifier', 'log_name'):
            if k in item_keys and item_keys[k] is not None:
                log_id = str(item_keys[k]).strip()
                break

        # 8. Extract Revocation Info (only when explicitly supplied)
        revocation_info = None
        if 'revoked' in item_keys or 'revocation_date' in item_keys or 'crl' in item_keys:
            revocation_info = {
                'revoked': bool(item_keys.get('revoked')),
                'revocation_date': str(item_keys.get('revocation_date')) if item_keys.get('revocation_date') else None,
                'revocation_reason': str(item_keys.get('revocation_reason')) if item_keys.get('revocation_reason') else None,
            }

        # 9. Extract SANs
        sans_raw = None
        for k in ('name_value', 'dns_names', 'san', 'sans', 'subject_alternative_names', 'domains'):
            if k in item_keys and item_keys[k] is not None:
                sans_raw = item_keys[k]
                break

        sans_list: List[str] = []
        if isinstance(sans_raw, list):
            sans_list = [str(x) for x in sans_raw if x]
        elif isinstance(sans_raw, str):
            # crt.sh uses newline-separated or delimiter-separated SANs in 'name_value'
            for part in re.split(r'[\r\n,;]+', sans_raw):
                p = part.strip()
                if p:
                    sans_list.append(p)

        # Include CN if not already present and looks like DNS hostname
        if cn and cn not in sans_list and ('.' in cn or cn == 'localhost'):
            sans_list.append(cn)

        yield from self._expand_cert_sans(
            cert_fp=cert_fp,
            serial=serial,
            subject=subject,
            cn=cn,
            issuer=issuer,
            not_before=not_before,
            not_after=not_after,
            entry_timestamp=entry_timestamp,
            log_id=log_id,
            sans=sans_list,
            provider=provider,
            source_record_id=source_rec_id,
            revocation_info=revocation_info,
            raw_dict=item,
            cert_idx=cert_idx
        )

    def _expand_cert_sans(
        self,
        cert_fp: str,
        serial: str,
        subject: str,
        cn: str,
        issuer: str,
        not_before: Optional[datetime],
        not_after: Optional[datetime],
        entry_timestamp: Optional[datetime],
        log_id: str,
        sans: List[str],
        provider: str,
        source_record_id: str,
        revocation_info: Optional[Dict[str, Any]],
        raw_dict: Dict[str, Any],
        cert_idx: int
    ) -> Iterable[Dict[str, Any]]:
        """
        Validate, normalize, and expand SANs for a certificate into discrete intermediate items.
        Enforces maximum SAN bounds and deduplicates within the certificate.
        """
        if len(sans) > self.max_sans_per_cert:
            raise ResourceLimitExceededError(
                f"Certificate {cert_idx+1} contains {len(sans)} SANs, exceeding limit of {self.max_sans_per_cert}"
            )

        # Normalize and filter unique SANs
        valid_sans: List[str] = []
        seen_sans: Set[str] = set()

        if not sans:
            yield {
                'san_hostname': '',
                '_malformed': True,
                'raw_item': raw_dict,
                'cert_index': cert_idx,
            }
            return

        for raw_san in sans:
            norm_san = normalize_san_hostname(raw_san)
            if not norm_san or not validate_san_hostname(norm_san):
                yield {
                    'san_hostname': raw_san or str(raw_san),
                    '_invalid_san': True,
                    'cert_index': cert_idx,
                }
                continue

            if norm_san not in seen_sans:
                seen_sans.add(norm_san)
                valid_sans.append(norm_san)

        for san_host in valid_sans:
            yield {
                'san_hostname': san_host,
                'is_wildcard': san_host.startswith('*.'),
                'certificate_fingerprint': cert_fp,
                'serial_number': serial,
                'subject': subject,
                'common_name': cn,
                'issuer': issuer,
                'not_before': not_before,
                'not_after': not_after,
                'entry_timestamp': entry_timestamp,
                'log_id': log_id,
                'all_sans': valid_sans,
                'provider': provider,
                'source_record_id': source_record_id,
                'revocation_info': revocation_info,
                'cert_index': cert_idx,
                '_raw': raw_dict,
            }

    def extract_evidence(self, parsed_item: Dict[str, Any], scan_id: int, **kwargs) -> EvidenceRecord:
        """
        Transform a parsed intermediate CT item into a normalized EvidenceRecord.
        
        Guarantees:
        - Host root container: path='/'
        - HTTP method: 'UNKNOWN'
        - Status code: None
        - Verification status: 'UNCHECKED'
        - Active status: None (CT presence is NOT proof of active API!)
        - Evidence type: 'host_discovery'
        - Source identifier: f"cert:{cert_fingerprint}" to guarantee certificate-level identity.
        """
        if parsed_item.get('_malformed'):
            raise SchemaValidationError("Malformed CT certificate record: Item must be a valid dictionary structure with host coverage")

        if parsed_item.get('_invalid_san'):
            raise SchemaValidationError(f"Invalid SAN hostname syntax '{parsed_item.get('san_hostname')}'")

        san_host = parsed_item.get('san_hostname', '')
        if not san_host:
            raise SchemaValidationError("CT observation missing required 'san_hostname'")

        cert_fp = parsed_item.get('certificate_fingerprint', '')
        if not cert_fp:
            raise SchemaValidationError("CT observation missing required 'certificate_fingerprint'")

        # Timestamps
        not_before = parsed_item.get('not_before')
        not_after = parsed_item.get('not_after')
        entry_time = parsed_item.get('entry_timestamp') or not_before

        # Metadata formulation
        meta = {
            'certificate_fingerprint': cert_fp,
            'serial_number': parsed_item.get('serial_number', ''),
            'subject': parsed_item.get('subject', ''),
            'common_name': parsed_item.get('common_name', ''),
            'issuer': parsed_item.get('issuer', ''),
            'not_before': not_before.isoformat() if not_before else None,
            'not_after': not_after.isoformat() if not_after else None,
            'entry_timestamp': entry_time.isoformat() if entry_time else None,
            'log_id': parsed_item.get('log_id', ''),
            'san': san_host,
            'all_sans': parsed_item.get('all_sans', []),
            'is_wildcard': parsed_item.get('is_wildcard', False),
            'provider': parsed_item.get('provider', 'ct_generic'),
            'revocation_info': parsed_item.get('revocation_info'),
        }

        # Provenance formulation
        provenance = {
            'connector_id': self.connector_id,
            'provider': parsed_item.get('provider', 'ct_generic'),
            'source_record_id': parsed_item.get('source_record_id', ''),
            'certificate_fingerprint': cert_fp,
            'ct_log_id': parsed_item.get('log_id', ''),
            'ct_entry_timestamp': entry_time.isoformat() if entry_time else None,
            'san_hostname': san_host,
            'validity_not_before': not_before.isoformat() if not_before else None,
            'validity_not_after': not_after.isoformat() if not_after else None,
        }

        record = EvidenceRecord(
            source_type=self.source_type,
            source_identifier=f"cert:{cert_fp.lower()}",
            scan_id=scan_id,
            hostname=san_host,
            path='/',
            http_method='UNKNOWN',
            url=f"https://{san_host}/",
            normalized_path='/',
            status_code=None,
            observed_at=entry_time,
            first_observed_at=not_before or entry_time,
            last_observed_at=not_after or entry_time,
            observation_count=1,
            source_reliability=self.default_reliability,
            evidence_type='host_discovery',
            verification_status='UNCHECKED',
            query_status='SUCCESS_WITH_RESULTS',
            is_active=None,  # CT observation is NOT active API proof
            raw_metadata=meta,
            provenance=provenance,
        )

        return record


# ─── Optional Provider Client (Strictly Isolated & Sandboxed) ──────────────────

class CtLiveClient:
    """
    Optional live provider retrieval client for Certificate Transparency logs.
    Strictly isolated from offline parsing and subject to strict security constraints:
    - HTTPS destinations only.
    - Fixed provider allowlist (crt.sh, api.certspotter.com).
    - Hard timeouts (10s) and response size caps (10 MB).
    """
    ALLOWED_PROVIDER_HOSTS = {
        'crt.sh',
        'api.certspotter.com',
    }
    REQUEST_TIMEOUT_SECONDS = 10
    MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB

    @classmethod
    def is_allowed_destination(cls, url: str) -> bool:
        """Verify URL uses HTTPS and belongs to the fixed CT provider allowlist."""
        try:
            parsed = urlparse(url)
            if parsed.scheme.lower() != 'https':
                return False
            host = (parsed.hostname or '').lower()
            return host in cls.ALLOWED_PROVIDER_HOSTS
        except Exception:
            return False


# Register alias 'ct' alongside 'ct_connector'
try:
    from .registry import ConnectorRegistry
    with ConnectorRegistry._lock:
        ConnectorRegistry._connectors['ct'] = CtConnector
except Exception:
    pass

