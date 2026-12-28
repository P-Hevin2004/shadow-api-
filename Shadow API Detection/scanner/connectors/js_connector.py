"""
ShadowHunter — Static JavaScript Evidence Discovery Connector (Phase 2.5-A)
==========================================================================
Ingests JavaScript source files (.js, .mjs, .ts, .jsx, .tsx), extracts candidate
API routes via static analysis, scrubs sensitive tokens, and forwards normalized
EvidenceRecord instances to the unified evidence ingestion service.
"""

import os
from typing import Any, Dict, Iterable, List, Optional
from django.utils import timezone

from .base import BaseEvidenceConnector
from .registry import register_connector
from .schemas import EvidenceRecord
from .exceptions import (
    InvalidInputError,
    ParsingFailureError,
    UnsupportedFormatError,
    ResourceLimitExceededError,
)
from .validators import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_MAX_RECORDS_LIMIT,
    validate_file_size,
)
from scanner.discovery.js_extractor import JavaScriptRouteExtractor
from scanner.discovery.types import ExtractedRoute


@register_connector('javascript')
class JsEvidenceConnector(BaseEvidenceConnector):
    """
    Discovery connector for static client-side JavaScript source files.
    """
    connector_id: str = 'javascript'
    connector_name: str = 'Static JavaScript Source Discovery Connector'
    source_type: str = 'javascript'
    supported_formats: List[str] = ['.js', '.mjs', '.ts', '.jsx', '.tsx', '.txt']
    default_reliability: float = 0.75
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES  # 50 MB
    max_records_limit: int = DEFAULT_MAX_RECORDS_LIMIT      # 50,000 records

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.extractor = JavaScriptRouteExtractor(
            max_routes=self.max_records_limit,
            max_bytes=self.max_file_size_bytes
        )

    def validate_input(self, raw_input: Any, **kwargs) -> bool:
        if raw_input is None:
            raise InvalidInputError("Connector input cannot be None")
        if isinstance(raw_input, str):
            if os.path.exists(raw_input):
                validate_file_size(raw_input, self.max_file_size_bytes)
                ext = os.path.splitext(raw_input)[1].lower()
                if self.supported_formats and ext and ext not in self.supported_formats:
                    raise UnsupportedFormatError(
                        f"Unsupported file format '{ext}'. Connector '{self.connector_id}' supports: {self.supported_formats}"
                    )
            elif '\n' not in raw_input and len(raw_input) < 260 and '.' in raw_input and not any(k in raw_input for k in (' ', ';', '{', '(', '=')):
                ext = os.path.splitext(raw_input)[1].lower()
                if self.supported_formats and ext not in self.supported_formats:
                    raise UnsupportedFormatError(f"Unsupported file format '{ext}'")
            else:
                if len(raw_input.encode('utf-8', errors='ignore')) > self.max_file_size_bytes:
                    raise ResourceLimitExceededError(f"Input size exceeds {self.max_file_size_bytes} bytes")
        elif hasattr(raw_input, 'size'):
            validate_file_size(raw_input, self.max_file_size_bytes)
            ext = os.path.splitext(getattr(raw_input, 'name', ''))[1].lower()
            if self.supported_formats and ext and ext not in self.supported_formats:
                raise UnsupportedFormatError(f"Unsupported file format '{ext}'")
        return True

    def parse(self, raw_input: Any, **kwargs) -> Iterable[ExtractedRoute]:
        """
        Parses JavaScript input (file path, raw string, or bytes) into ExtractedRoute objects.
        """
        source_text = ''
        source_id = 'script.js'

        if isinstance(raw_input, str):
            if os.path.exists(raw_input):
                source_id = os.path.basename(raw_input)
                try:
                    with open(raw_input, 'r', encoding='utf-8', errors='ignore') as f:
                        source_text = f.read()
                except Exception as exc:
                    raise ParsingFailureError(f"Failed to read JavaScript file '{raw_input}': {exc}")
            else:
                source_text = raw_input
                source_id = kwargs.get('source_identifier', 'raw_inline_js')
        elif isinstance(raw_input, (bytes, bytearray)):
            source_text = raw_input.decode('utf-8', errors='ignore')
            source_id = kwargs.get('source_identifier', 'raw_js_bytes')
        elif hasattr(raw_input, 'read'):
            source_id = getattr(raw_input, 'name', 'js_stream')
            content = raw_input.read()
            if isinstance(content, bytes):
                source_text = content.decode('utf-8', errors='ignore')
            else:
                source_text = str(content)
        else:
            raise InvalidInputError(f"Unsupported input type for JavaScript connector: {type(raw_input)}")

        return self.extractor.extract_from_source(source_text, source_identifier=source_id)

    def extract_evidence(self, parsed_item: ExtractedRoute, scan_id: int, **kwargs) -> EvidenceRecord:
        """
        Transforms an ExtractedRoute into a typed EvidenceRecord.
        """
        target_host = parsed_item.hostname or kwargs.get('target_domain', '')
        if not target_host:
            from scanner.models import ScanTarget
            try:
                st = ScanTarget.objects.filter(id=scan_id).first()
                if st:
                    target_host = st.domain
            except Exception:
                pass

        prov_dict = parsed_item.provenance.to_dict() if hasattr(parsed_item.provenance, 'to_dict') else {}
        if not prov_dict and parsed_item.provenance:
            prov_dict = {
                'source_type': parsed_item.provenance.source_type,
                'source_identifier': parsed_item.provenance.source_identifier,
                'line_number': parsed_item.provenance.line_number,
                'extraction_technique': parsed_item.provenance.extraction_technique,
                'original_expression': parsed_item.provenance.original_expression,
                'is_dynamic': parsed_item.provenance.is_dynamic,
                'is_unresolved': parsed_item.provenance.is_unresolved,
            }

        ev_type = 'websocket_discovery' if parsed_item.is_websocket else 'route_discovery'

        raw_meta = dict(parsed_item.raw_metadata)
        raw_meta.update({
            'api_version': parsed_item.api_version,
            'version_format': parsed_item.version_format,
            'query_params': parsed_item.query_params,
            'is_absolute_url': parsed_item.is_absolute_url,
            'extraction_technique': getattr(parsed_item.provenance, 'extraction_technique', ''),
            'original_expression': getattr(parsed_item.provenance, 'original_expression', ''),
        })

        record = EvidenceRecord(
            source_type=self.source_type,
            source_identifier=getattr(parsed_item.provenance, 'source_identifier', 'javascript_source'),
            scan_id=scan_id,
            hostname=target_host or 'unknown-host',
            path=parsed_item.canonical_route,
            http_method=parsed_item.http_method or 'UNKNOWN',
            url=f"https://{target_host}{parsed_item.canonical_route}" if target_host else None,
            normalized_path=parsed_item.canonical_route,
            status_code=None,
            observed_at=kwargs.get('observed_at'),
            is_active=False,  # Invariant: Static reference is NOT confirmed live HTTP activity
            evidence_type=ev_type,
            source_reliability=getattr(parsed_item.provenance, 'confidence', self.default_reliability),
            provenance=prov_dict,
            raw_metadata=raw_meta,
            verification_status='UNCHECKED'
        )
        return record
