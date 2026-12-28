"""
ShadowHunter — Unified Evidence Ingestion Framework
===================================================
A normalized, modular evidence ingestion framework for network discovery,
passive access logs, historical captures, and API inventory catalogs.
"""

from .base import BaseEvidenceConnector
from .registry import ConnectorRegistry, register_connector
from .har_connector import HarConnector
from .pcap_connector import PcapConnector
from .dns_connector import DnsConnector
from .ct_connector import CtConnector
from .js_connector import JsEvidenceConnector
from .html_connector import HtmlEvidenceConnector
from .server_log_connector import ServerLogConnector
from .schemas import EvidenceRecord, IngestionSummary, IngestionBatchResult
from .service import EvidenceIngestionService
from .exceptions import (
    ConnectorException,
    InvalidInputError,
    UnsupportedFormatError,
    ResourceLimitExceededError,
    ParsingFailureError,
    SchemaValidationError,
    SecurityViolationError,
    AuthorizationError,
)
from .validators import (
    validate_file_size,
    validate_record_count,
    validate_hostname,
    validate_url,
    is_safe_destination,
    assert_safe_destination,
    validate_safe_path_traversal,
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

__all__ = [
    'BaseEvidenceConnector',
    'HarConnector',
    'PcapConnector',
    'DnsConnector',
    'CtConnector',
    'JsEvidenceConnector',
    'HtmlEvidenceConnector',
    'ServerLogConnector',
    'ConnectorRegistry',
    'register_connector',
    'EvidenceRecord',
    'IngestionSummary',
    'IngestionBatchResult',
    'EvidenceIngestionService',
    'ConnectorException',
    'InvalidInputError',
    'UnsupportedFormatError',
    'ResourceLimitExceededError',
    'ParsingFailureError',
    'SchemaValidationError',
    'SecurityViolationError',
    'AuthorizationError',
    'validate_file_size',
    'validate_record_count',
    'validate_hostname',
    'validate_url',
    'is_safe_destination',
    'assert_safe_destination',
    'validate_safe_path_traversal',
    'redact_sensitive_headers',
    'redact_sensitive_query_params',
    'normalize_hostname',
    'normalize_url_path',
    'normalize_http_method',
    'normalize_status_code',
    'derive_verification_status',
]

