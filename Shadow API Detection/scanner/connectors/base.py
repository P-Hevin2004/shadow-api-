"""
ShadowHunter — Base Evidence Connector Interface
=================================================
Defines the abstract base class and contract that all discovery connectors must
implement to interface with the unified evidence ingestion engine.
"""

import hashlib
import os
from abc import ABC, abstractmethod
from typing import Any, Dict, Iterable, List, Optional, Union

from django.db import DatabaseError, OperationalError
from django.utils import timezone

from .exceptions import (
    ConnectorException,
    InvalidInputError,
    UnsupportedFormatError,
    ParsingFailureError,
)
from .schemas import EvidenceRecord, IngestionSummary, IngestionBatchResult
from .validators import validate_file_size, validate_record_count, DEFAULT_MAX_FILE_SIZE_BYTES, DEFAULT_MAX_RECORDS_LIMIT
from .normalizers import normalize_hostname, normalize_url_path, normalize_http_method, normalize_status_code, derive_verification_status


class BaseEvidenceConnector(ABC):
    """
    Abstract contract for all evidence discovery connectors.
    
    Subclasses provide source-specific parsing (e.g., Nginx logs, HAR, PCAP,
    CT certificates, DNS records) while inheriting standard validation,
    normalization, provenance generation, and ingestion pipelines.
    """
    connector_id: str = 'base_connector'
    connector_name: str = 'Base Evidence Connector'
    source_type: str = 'server_log'
    supported_formats: List[str] = []
    default_reliability: float = 0.80
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES
    max_records_limit: int = DEFAULT_MAX_RECORDS_LIMIT

    def __init__(self, **kwargs):
        self.config = kwargs

    def validate_input(self, raw_input: Any, **kwargs) -> bool:
        """
        Validate input format, readability, and size before processing.
        Raises InvalidInputError, UnsupportedFormatError, or ResourceLimitExceededError.
        """
        if raw_input is None:
            raise InvalidInputError("Connector input cannot be None")

        # File path validation
        if isinstance(raw_input, str) and (os.path.exists(raw_input) or '.' in raw_input):
            validate_file_size(raw_input, self.max_file_size_bytes)
            if self.supported_formats:
                ext = os.path.splitext(raw_input)[1].lower()
                if ext not in self.supported_formats:
                    raise UnsupportedFormatError(
                        f"Unsupported file format '{ext}'. Connector '{self.connector_id}' supports: {self.supported_formats}"
                    )
        elif hasattr(raw_input, 'size'):
            # UploadedFile validation
            validate_file_size(raw_input, self.max_file_size_bytes)
            if self.supported_formats:
                ext = os.path.splitext(getattr(raw_input, 'name', ''))[1].lower()
                if ext not in self.supported_formats:
                    raise UnsupportedFormatError(
                        f"Unsupported file format '{ext}'. Connector '{self.connector_id}' supports: {self.supported_formats}"
                    )
        return True

    @abstractmethod
    def parse(self, raw_input: Any, **kwargs) -> Iterable[Dict[str, Any]]:
        """
        Parse raw input into an iterable sequence of intermediate raw dictionaries.
        Subclasses must implement this method.
        """
        raise NotImplementedError("Subclasses must implement parse()")

    @abstractmethod
    def extract_evidence(self, parsed_item: Dict[str, Any], scan_id: int, **kwargs) -> EvidenceRecord:
        """
        Transform a single parsed dictionary into a standardized EvidenceRecord.
        Subclasses must implement this method.
        """
        raise NotImplementedError("Subclasses must implement extract_evidence()")

    def normalize(self, record: EvidenceRecord) -> EvidenceRecord:
        """
        Standardize hostnames, paths, verbs, and status codes on an EvidenceRecord.
        """
        record.hostname = normalize_hostname(record.hostname)
        record.normalized_path = normalize_url_path(record.normalized_path or record.path)
        record.http_method = normalize_http_method(record.http_method)
        record.status_code = normalize_status_code(record.status_code)
        if record.verification_status == 'UNCHECKED' and record.status_code is not None:
            record.verification_status = derive_verification_status(record.status_code)
        return record

    def generate_provenance(self, raw_input: Any, **kwargs) -> Dict[str, Any]:
        """
        Compute deterministic provenance metadata for the ingestion source.
        Includes file SHA-256 hash, size, connector metadata, and ingestion timestamp.
        """
        provenance = {
            'connector_id': self.connector_id,
            'connector_name': self.connector_name,
            'source_type': self.source_type,
            'ingested_at': timezone.now().isoformat(),
        }

        if isinstance(raw_input, str) and os.path.exists(raw_input):
            hasher = hashlib.sha256()
            with open(raw_input, 'rb') as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            provenance['file_hash_sha256'] = hasher.hexdigest()
            provenance['file_size_bytes'] = os.path.getsize(raw_input)
            provenance['file_name'] = os.path.basename(raw_input)
        elif hasattr(raw_input, 'name') and hasattr(raw_input, 'read'):
            hasher = hashlib.sha256()
            pos = raw_input.tell() if hasattr(raw_input, 'tell') else 0
            while chunk := raw_input.read(65536):
                hasher.update(chunk)
            if hasattr(raw_input, 'seek'):
                raw_input.seek(pos)
            provenance['file_hash_sha256'] = hasher.hexdigest()
            provenance['file_size_bytes'] = getattr(raw_input, 'size', 0)
            provenance['file_name'] = getattr(raw_input, 'name', 'in_memory_stream')
        elif isinstance(raw_input, (bytes, bytearray)):
            provenance['file_hash_sha256'] = hashlib.sha256(raw_input).hexdigest()
            provenance['file_size_bytes'] = len(raw_input)
            provenance['file_name'] = kwargs.get('source_identifier', 'raw_bytes')
        elif isinstance(raw_input, list):
            provenance['file_name'] = kwargs.get('source_identifier', f'{self.connector_id}_batch')
            if kwargs.get('file_hash_sha256'):
                provenance['file_hash_sha256'] = kwargs['file_hash_sha256']
            if kwargs.get('file_size_bytes') is not None:
                provenance['file_size_bytes'] = kwargs['file_size_bytes']
        else:
            provenance['file_name'] = kwargs.get('source_identifier') or str(raw_input)[:100]

        return provenance

    def process(self, raw_input: Any, scan_id: int, user=None, **kwargs) -> IngestionBatchResult:
        """
        High-level pipeline: validates, parses, normalizes, and submits to the ingestion service.
        """
        from .service import EvidenceIngestionService

        started_at = timezone.now()
        summary = IngestionSummary(scan_id=scan_id, connector_id=self.connector_id, started_at=started_at)
        errors: List[Dict[str, Any]] = []
        extracted_records: List[EvidenceRecord] = []

        try:
            # 1. Validation
            self.validate_input(raw_input, **kwargs)

            # 2. Provenance Generation
            provenance_base = self.generate_provenance(raw_input, **kwargs)

            # 3. Parsing & Extraction
            parsed_items = self.parse(raw_input, **kwargs)
            count = 0

            for item in parsed_items:
                count += 1
                if count > self.max_records_limit:
                    validate_record_count(count, self.max_records_limit)

                try:
                    record = self.extract_evidence(item, scan_id=scan_id, **kwargs)
                    # Merge provenance
                    record.provenance.update(provenance_base)
                    # Normalize
                    record = self.normalize(record)
                    extracted_records.append(record)
                except Exception as exc:
                    summary.invalid_records_rejected += 1
                    errors.append({
                        'record_index': count,
                        'error': str(exc),
                    })

            # 4. Ingestion via Transactional Service
            service_summary = EvidenceIngestionService.ingest_records(
                scan_id=scan_id,
                records=extracted_records,
                user=user,
                connector_id=self.connector_id
            )

            # Merge metrics
            summary.total_received = count
            summary.endpoints_created = service_summary.endpoints_created
            summary.endpoints_updated = service_summary.endpoints_updated
            summary.evidence_records_created = service_summary.evidence_records_created
            summary.duplicate_evidence_skipped = service_summary.duplicate_evidence_skipped
            summary.invalid_records_rejected += service_summary.invalid_records_rejected
            summary.errors.extend(service_summary.errors)
            summary.completed_at = timezone.now()

            return IngestionBatchResult(
                success=True,
                connector_id=self.connector_id,
                records_extracted=len(extracted_records),
                summary=summary,
                errors=errors,
            )

        except (OperationalError, DatabaseError):
            if kwargs.get('propagate_db_errors'):
                raise
            summary.completed_at = timezone.now()
            summary.errors.append("Fatal Parsing Error: Database operation failed.")
            return IngestionBatchResult(
                success=False,
                connector_id=self.connector_id,
                records_extracted=len(extracted_records),
                summary=summary,
                errors=[{'error_type': 'DatabaseError', 'message': 'Database operation failed.'}],
            )
        except ConnectorException as exc:
            summary.completed_at = timezone.now()
            summary.errors.append(f"Connector Error: {str(exc)}")
            return IngestionBatchResult(
                success=False,
                connector_id=self.connector_id,
                records_extracted=len(extracted_records),
                summary=summary,
                errors=[exc.to_dict()],
            )
        except Exception as exc:
            summary.completed_at = timezone.now()
            summary.errors.append(f"Fatal Parsing Error: {str(exc)}")
            return IngestionBatchResult(
                success=False,
                connector_id=self.connector_id,
                records_extracted=len(extracted_records),
                summary=summary,
                errors=[{'error_type': 'UnexpectedException', 'message': str(exc)}],
            )

