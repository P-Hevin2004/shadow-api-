"""
ShadowHunter — Server Access Log Evidence Connector (Stage 2C)
==============================================================
Ingests Nginx and Apache access logs (.log, .txt, .gz), preserves real
HTTP status codes and UTC-normalized timestamps without synthetic defaults,
redacts sensitive credentials, and yields canonical EvidenceRecord entries.
"""

import os
from typing import Any, Dict, Iterable, List, Optional

from scanner.modules.log_parser import parse_line, _iter_log_lines
from .base import BaseEvidenceConnector
from .exceptions import (
    InvalidInputError,
    ParsingFailureError,
    ResourceLimitExceededError,
    SchemaValidationError,
    UnsupportedFormatError,
)
from .normalizers import (
    derive_verification_status,
    normalize_hostname,
    normalize_http_method,
    normalize_status_code,
    normalize_url_path,
)
from .registry import register_connector
from .schemas import EvidenceRecord
from .validators import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_MAX_RECORDS_LIMIT,
    redact_sensitive_query_params,
    validate_file_size,
    validate_record_count,
)


@register_connector('server_log')
class ServerLogConnector(BaseEvidenceConnector):
    """Discovery connector for passive HTTP server access logs (Nginx/Apache)."""

    connector_id: str = 'server_log'
    connector_name: str = 'Server Access Log Connector'
    source_type: str = 'server_log'
    supported_formats: List[str] = ['.log', '.txt', '.gz']
    default_reliability: float = 0.90
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES
    max_records_limit: int = DEFAULT_MAX_RECORDS_LIMIT

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._current_source: str = 'server_log_upload'

    def validate_input(self, raw_input: Any, **kwargs) -> bool:
        if raw_input is None:
            raise InvalidInputError("Server log connector input cannot be None")

        if isinstance(raw_input, list):
            validate_record_count(len(raw_input), self.max_records_limit)
            return True

        if isinstance(raw_input, str):
            looks_like_path = (
                '\n' not in raw_input
                and '\r' not in raw_input
                and (os.path.exists(raw_input) or (len(raw_input) < 512 and '.' in os.path.basename(raw_input)))
            )
            if looks_like_path:
                super().validate_input(raw_input, **kwargs)
            else:
                size = len(raw_input.encode('utf-8', errors='ignore'))
                if size > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(
                        f"Server log payload ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                    )
                if '\x00' in raw_input:
                    raise InvalidInputError("Binary NUL bytes are not supported in server log input.")
        elif isinstance(raw_input, (bytes, bytearray)):
            size = len(raw_input)
            if size > self.max_file_size_bytes:
                raise ResourceLimitExceededError(
                    f"Server log byte input ({size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                )
            if b'\x00' in bytes(raw_input[:8192]) and not bytes(raw_input[:2]) == b'\x1f\x8b':
                raise InvalidInputError("Unsupported binary content detected in server log payload.")
        elif hasattr(raw_input, 'read'):
            validate_file_size(raw_input, self.max_file_size_bytes)
            name = getattr(raw_input, 'name', '') or ''
            if name:
                ext = os.path.splitext(name)[1].lower()
                if ext and ext not in self.supported_formats:
                    raise UnsupportedFormatError(
                        f"Unsupported file format '{ext}'. Supported formats: {self.supported_formats}"
                    )
        else:
            raise InvalidInputError(f"Unsupported server log input type: {type(raw_input).__name__}")

        return True

    def parse(self, raw_input: Any, **kwargs) -> Iterable[Dict[str, Any]]:
        """Stream and parse access log lines or pre-parsed dicts safely."""
        if isinstance(raw_input, list):
            self._current_source = kwargs.get('source_identifier', 'server_log_upload')
            for idx, item in enumerate(raw_input):
                if not isinstance(item, dict):
                    yield {'_line_number': idx + 1, '_malformed': True, 'error': 'Expected parsed dict'}
                else:
                    out = dict(item)
                    out.setdefault('_line_number', idx + 1)
                    yield out
            return

        if isinstance(raw_input, str) and '\n' not in raw_input and os.path.exists(raw_input):
            self._current_source = os.path.basename(raw_input)
            with open(raw_input, 'rb') as fh:
                lines = list(self._safe_iter_lines(fh, raw_input))
        elif isinstance(raw_input, str):
            self._current_source = kwargs.get('source_identifier', 'server_log_inline')
            lines = raw_input.splitlines()
        elif isinstance(raw_input, (bytes, bytearray)):
            import io
            self._current_source = kwargs.get('source_identifier', 'server_log_bytes')
            lines = list(self._safe_iter_lines(io.BytesIO(raw_input), self._current_source))
        elif hasattr(raw_input, 'read'):
            self._current_source = getattr(raw_input, 'name', 'server_log_stream') or 'server_log_stream'
            lines = list(self._safe_iter_lines(raw_input, self._current_source))
        else:
            raise InvalidInputError(f"Unsupported server log input type: {type(raw_input).__name__}")

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            parsed = parse_line(stripped)
            if parsed is None:
                yield {'_line_number': idx, '_malformed': True, 'error': f'Unparseable log line #{idx}'}
            else:
                parsed['_line_number'] = idx
                yield parsed

    def _safe_iter_lines(self, stream_obj: Any, source_label: str) -> Iterable[str]:
        try:
            yield from _iter_log_lines(stream_obj)
        except ValueError as exc:
            raise ParsingFailureError(str(exc)) from exc

    def extract_evidence(self, parsed_item: Dict[str, Any], scan_id: int, **kwargs) -> EvidenceRecord:
        """Transform a parsed log entry into a normalized EvidenceRecord without synthetic defaults."""
        if not isinstance(parsed_item, dict) or parsed_item.get('_malformed'):
            reason = parsed_item.get('error', 'Malformed access log line') if isinstance(parsed_item, dict) else 'Malformed entry'
            raise SchemaValidationError(reason)

        target_host = normalize_hostname(parsed_item.get('host') or kwargs.get('target_domain', ''))
        if not target_host:
            from scanner.models import ScanTarget
            st = ScanTarget.objects.filter(id=scan_id).first()
            target_host = normalize_hostname(st.domain) if st else ''
        hostname = target_host or 'uploaded-log'

        raw_path_in = parsed_item.get('path') or '/'
        raw_full_path = parsed_item.get('raw_path') or raw_path_in
        sanitized_path = redact_sensitive_query_params(raw_full_path)
        clean_path = sanitized_path.split('?', 1)[0].split('#', 1)[0] or '/'
        norm_path = normalize_url_path(clean_path)

        http_method = normalize_http_method(parsed_item.get('method') or 'UNKNOWN')
        status_code: Optional[int] = normalize_status_code(parsed_item.get('status'))
        verif_status = derive_verification_status(status_code) if status_code is not None else 'UNCHECKED'
        query_status = 'SUCCESS_WITH_RESULTS' if status_code is not None else 'SUCCESS_NO_RESULTS'

        observed_at = parsed_item.get('timestamp')
        source_id = kwargs.get('source_identifier') or getattr(self, '_current_source', 'server_log_upload')

        raw_meta: Dict[str, Any] = {
            'status_code': status_code,
            'http_method': http_method,
            'response_size': parsed_item.get('size', 0),
            'line_number': parsed_item.get('_line_number', 0),
            'client_ip_present': bool(parsed_item.get('ip')),
        }
        provenance: Dict[str, Any] = {
            'connector_id': self.connector_id,
            'line_number': parsed_item.get('_line_number', 0),
            'status_verified': status_code is not None,
        }

        return EvidenceRecord(
            source_type=self.source_type,
            source_identifier=str(source_id)[:255],
            scan_id=scan_id,
            hostname=hostname,
            path=clean_path[:2000],
            normalized_path=norm_path,
            url=f"https://{hostname}{sanitized_path}"[:2000],
            http_method=http_method,
            status_code=status_code,
            observed_at=observed_at,
            is_active=None,  # Never mark uploaded logs active blindly; evaluated by 90-day reconciler
            source_reliability=self.default_reliability,
            evidence_type='traffic_activity',
            provenance=provenance,
            raw_metadata=raw_meta,
            verification_status=verif_status,
            query_status=query_status,
        )
