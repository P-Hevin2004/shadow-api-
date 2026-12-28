"""
ShadowHunter — PCAP/PCAPNG Network Capture Discovery Connector
==============================================================
Implements strictly offline, passive extraction of HTTP API endpoint observations,
TLS handshake metadata, and transport telemetry from uploaded packet captures
(Classic PCAP and PCAPNG) in compliance with the unified evidence ingestion framework.

Guarantees:
- Strictly passive: ZERO outbound HTTP requests, ZERO socket creation, ZERO DNS lookups.
- Complete credential scrubbing (Authorization headers, session cookies, sensitive query params).
- Accurate ISO 8601 UTC timestamp extraction with fallback to None on invalid/missing dates.
- High-performance streaming iteration with resource ceilings on file size (50MB) and packet count (100k).
- Unambiguous canonical deduplication via EvidenceRecord fingerprints.
"""

import io
import os
import re
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, Iterable, List, Optional, Union
from urllib.parse import urlparse, parse_qsl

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
from .pcap_parser import (
    PcapParser,
    TcpStreamReassembler,
    extract_http_transactions,
    extract_tls_sni,
    VALID_MAGICS,
    DEFAULT_MAX_PACKETS,
)


@register_connector('pcap')
class PcapConnector(BaseEvidenceConnector):
    """
    Discovery connector for Classic PCAP and PCAPNG network capture files.
    
    Extracts HTTP API request/response observations, TLS handshake SNI metadata,
    and transport telemetry from captured packets, normalizes endpoints, scrubs
    credentials, preserves granular provenance, and submits records to the unified
    evidence ingestion service.
    """
    connector_id: str = 'pcap'
    connector_name: str = 'PCAP Network Capture Discovery Connector'
    source_type: str = 'pcap'
    supported_formats: List[str] = ['.pcap', '.pcapng', '.cap']
    default_reliability: float = 0.85
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES  # 50 MB
    max_records_limit: int = 50_000                         # 50,000 extracted records
    max_packets_limit: int = DEFAULT_MAX_PACKETS            # 100,000 packet ceiling

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._current_source: str = 'pcap_upload'

    def validate_input(self, raw_input: Any, **kwargs) -> bool:
        """
        Validate input format, file size, and binary capture signatures.
        Rejects non-PCAP content, truncated headers, and oversized captures.
        """
        if raw_input is None:
            raise InvalidInputError("PCAP connector input cannot be None")

        magic_bytes = b''
        file_size = 0

        if isinstance(raw_input, str):
            if not os.path.exists(raw_input):
                raise InvalidInputError(f"Input capture file path does not exist: {raw_input}")
            validate_file_size(raw_input, self.max_file_size_bytes)
            file_size = os.path.getsize(raw_input)
            with open(raw_input, 'rb') as f:
                magic_bytes = f.read(4)

        elif isinstance(raw_input, (bytes, bytearray)):
            file_size = len(raw_input)
            if file_size > self.max_file_size_bytes:
                raise ResourceLimitExceededError(
                    f"PCAP byte input size ({file_size} bytes) exceeds limit of {self.max_file_size_bytes} bytes"
                )
            magic_bytes = bytes(raw_input[:4])

        elif hasattr(raw_input, 'read'):
            validate_file_size(raw_input, self.max_file_size_bytes)
            pos = raw_input.tell() if hasattr(raw_input, 'tell') else 0
            magic_bytes = raw_input.read(4)
            if hasattr(raw_input, 'seek'):
                raw_input.seek(pos)

        else:
            raise InvalidInputError(f"Unsupported PCAP input type: {type(raw_input).__name__}")

        if len(magic_bytes) < 4:
            raise ParsingFailureError("Truncated capture file: unable to read 4-byte capture signature")

        if magic_bytes not in VALID_MAGICS:
            raise InvalidInputError(
                f"Invalid capture file signature (0x{magic_bytes.hex()}). "
                "Supported formats are Classic PCAP (0xa1b2c3d4 / 0xd4c3b2a1) and PCAPNG (0x0a0d0d0a)."
            )

        return True

    def parse(self, raw_input: Any, **kwargs) -> Iterable[Dict[str, Any]]:
        """
        Stream packets, reassemble TCP streams, and extract candidate HTTP/TLS/UDP observations.
        """
        # Determine source identifier
        if isinstance(raw_input, str) and (os.path.exists(raw_input) or '.' in raw_input):
            self._current_source = os.path.basename(raw_input)
        elif hasattr(raw_input, 'name'):
            self._current_source = getattr(raw_input, 'name', 'pcap_upload')
        else:
            self._current_source = kwargs.get('source_identifier', 'pcap_upload')

        # Initialize stream / file
        stream: Any = None
        should_close = False

        if isinstance(raw_input, str):
            stream = open(raw_input, 'rb')
            should_close = True
        elif isinstance(raw_input, (bytes, bytearray)):
            stream = io.BytesIO(raw_input)
            should_close = True
        elif hasattr(raw_input, 'read'):
            stream = raw_input
            if hasattr(stream, 'seek'):
                stream.seek(0)
        else:
            raise InvalidInputError(f"Cannot parse input of type {type(raw_input).__name__}")

        parser = PcapParser(
            max_packets=self.max_packets_limit,
            max_file_size_bytes=self.max_file_size_bytes,
        )
        reassembler = TcpStreamReassembler()
        udp_conversations: Dict[Tuple[str, str, int], Dict[str, Any]] = {}

        try:
            # 1. Stream packets and feed into reassemblers
            packet_count = 0
            for pkt in parser.parse_stream(stream):
                packet_count += 1
                if pkt.protocol == 'TCP':
                    reassembler.process_packet(pkt)
                elif pkt.protocol == 'UDP':
                    key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port or 0)
                    if key not in udp_conversations and len(udp_conversations) < 1000:
                        udp_conversations[key] = {
                            'item_type': 'udp',
                            'src_ip': pkt.src_ip,
                            'dst_ip': pkt.dst_ip,
                            'src_port': pkt.src_port,
                            'dst_port': pkt.dst_port,
                            'observed_at': pkt.timestamp,
                            'packet_index': pkt.packet_index,
                        }

            # 2. Extract observations from reassembled TCP conversations
            extracted_items = []
            item_index = 0

            for stream_id, tcp_stream in reassembler.streams.items():
                fwd_bytes = bytes(tcp_stream.forward.buffer)
                rev_bytes = bytes(tcp_stream.reverse.buffer)

                c_ip, c_port = tcp_stream.client_endpoint
                s_ip, s_port = tcp_stream.server_endpoint

                # A. Check for HTTP transactions
                http_txs = extract_http_transactions(
                    client_bytes=fwd_bytes,
                    server_bytes=rev_bytes,
                    client_ip=c_ip,
                    server_ip=s_ip,
                    server_port=s_port,
                )

                # Check reverse direction for HTTP transactions (server initiated or reverse direction)
                if not http_txs and rev_bytes:
                    http_txs_rev = extract_http_transactions(
                        client_bytes=rev_bytes,
                        server_bytes=fwd_bytes,
                        client_ip=s_ip,
                        server_ip=c_ip,
                        server_port=c_port,
                    )
                    http_txs.extend(http_txs_rev)

                if http_txs:
                    for tx in http_txs:
                        item_index += 1
                        tx['item_type'] = 'http'
                        tx['stream_id'] = stream_id
                        tx['observed_at'] = tcp_stream.forward.first_seen or tcp_stream.reverse.first_seen
                        tx['item_index'] = item_index
                        yield tx

                # B. If no HTTP found and port is 443 (or TLS ClientHello present), check for TLS SNI
                elif s_port == 443 or c_port == 443 or (fwd_bytes and fwd_bytes[:1] == b'\x16'):
                    target_bytes = fwd_bytes if (fwd_bytes and fwd_bytes[:1] == b'\x16') else rev_bytes
                    sni, alpns = extract_tls_sni(target_bytes)
                    item_index += 1
                    yield {
                        'item_type': 'tls',
                        'stream_id': stream_id,
                        'server_ip': s_ip,
                        'server_port': s_port,
                        'client_ip': c_ip,
                        'sni': sni,
                        'alpn': alpns,
                        'observed_at': tcp_stream.forward.first_seen or tcp_stream.reverse.first_seen,
                        'item_index': item_index,
                    }

            # 3. Yield UDP observations
            for udp_info in udp_conversations.values():
                item_index += 1
                udp_info['item_index'] = item_index
                yield udp_info

        finally:
            if should_close and stream:
                stream.close()

    def extract_evidence(self, parsed_item: Dict[str, Any], scan_id: int, **kwargs) -> EvidenceRecord:
        """
        Transform a parsed network observation into a normalized EvidenceRecord.
        
        Enforces:
        - Strict passive operation (ZERO outbound connections or DNS queries).
        - Sensitive credential scrubbing (Authorization headers, tokens, cookies).
        - Encrypted traffic metadata-only isolation (no fake endpoints from encrypted payloads).
        - Safe timestamp extraction with None fallback.
        - Granular provenance tracking.
        """
        if not isinstance(parsed_item, dict):
            raise SchemaValidationError("Malformed capture item: Expected dictionary structure")

        item_type = parsed_item.get('item_type', 'unknown')
        item_index = parsed_item.get('item_index', 0)
        source_id = kwargs.get('source_identifier') or getattr(self, '_current_source', 'pcap_upload')

        # ─── Case 1: HTTP/1.x Transaction ─────────────────────────────────────
        if item_type == 'http':
            raw_method = parsed_item.get('method', 'GET')
            raw_target = parsed_item.get('target', '/')
            headers = parsed_item.get('headers', {})
            server_ip = parsed_item.get('server_ip', '127.0.0.1')
            server_port = parsed_item.get('server_port', 80)
            status_code = parsed_item.get('status_code')
            observed_at = parsed_item.get('observed_at')

            http_method = normalize_http_method(raw_method)

            # Determine host and path
            raw_url = raw_target
            host = headers.get('Host') or headers.get('host') or ''
            proto = 'https' if server_port == 443 else 'http'

            if raw_target.startswith('http://') or raw_target.startswith('https://'):
                parsed_u = urlparse(raw_target)
                hostname = normalize_hostname(parsed_u.netloc or parsed_u.hostname or server_ip)
                raw_path = parsed_u.path or '/'
            else:
                # Origin-form request target (e.g., /api/v1/users?token=xyz)
                if host:
                    hostname = normalize_hostname(host)
                else:
                    # Missing Host header: fallback safely to server IP address (without DNS)
                    hostname = normalize_hostname(server_ip)

                raw_path = raw_target.split('?')[0].split('#')[0] or '/'
                raw_url = f"{proto}://{hostname}{raw_target}"

            if not hostname:
                hostname = normalize_hostname(server_ip)

            normalized_path = normalize_url_path(raw_path)

            # Redact URL query parameters
            sanitized_url = redact_sensitive_query_params(raw_url)

            # Redact headers
            redacted_headers = redact_sensitive_headers(headers)

            # Authentication metadata
            auth_header = headers.get('Authorization') or headers.get('authorization')
            has_cookies = any(k.lower() in ('cookie', 'set-cookie') for k in headers)
            auth_present = bool(auth_header) or has_cookies or any(
                k.lower() in ('x-api-key', 'api-key', 'x-auth-token') for k in headers
            )

            auth_type = 'None'
            if auth_header:
                parts = auth_header.strip().split(' ', 1)
                auth_type = parts[0].capitalize() if parts else 'Custom'
            elif has_cookies:
                auth_type = 'CookieSession'
            elif auth_present:
                auth_type = 'ApiKey'

            auth_metadata: Dict[str, Any] = {
                'auth_present': auth_present,
                'auth_type': auth_type,
                'has_cookies': has_cookies,
                'has_auth': auth_present,
            }
            if auth_header:
                auth_metadata['auth_header_redacted'] = '***REDACTED***'

            # Non-sensitive query parameters
            query_keys: List[str] = []
            if '?' in raw_target:
                qs = raw_target.split('?', 1)[1]
                query_keys = [k for k, _ in parse_qsl(qs, keep_blank_values=True)]

            # Data sensitivity indicators
            data_sensitivity: Dict[str, Any] = {}
            content_type = headers.get('Content-Type') or headers.get('content-type')
            if content_type:
                data_sensitivity['request_mime_type'] = str(content_type)[:100]

            # Verification status derivation
            verif_status = 'UNCHECKED'
            if status_code is not None:
                verif_status = derive_verification_status(status_code)

            provenance: Dict[str, Any] = {
                'entry_index': item_index,
                'stream_id': parsed_item.get('stream_id'),
                'server_ip': server_ip,
                'server_port': server_port,
                'client_ip': parsed_item.get('client_ip'),
                'transport': 'TCP',
                'connector_version': '2.2.0',
            }

            raw_metadata: Dict[str, Any] = {
                'headers': redacted_headers,
                'query_parameter_keys': query_keys[:50],
                'server_port': server_port,
            }

            return EvidenceRecord(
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

        # ─── Case 2: Encrypted TLS Handshake Metadata ────────────────────────
        elif item_type == 'tls':
            server_ip = parsed_item.get('server_ip', '127.0.0.1')
            server_port = parsed_item.get('server_port', 443)
            sni = parsed_item.get('sni')
            alpns = parsed_item.get('alpn', [])
            observed_at = parsed_item.get('observed_at')

            hostname = normalize_hostname(sni or server_ip)
            if not hostname:
                hostname = normalize_hostname(server_ip)

            provenance: Dict[str, Any] = {
                'entry_index': item_index,
                'stream_id': parsed_item.get('stream_id'),
                'server_ip': server_ip,
                'server_port': server_port,
                'client_ip': parsed_item.get('client_ip'),
                'transport': 'TLS',
                'encrypted': True,
                'connector_version': '2.2.0',
                'notes': 'Encrypted TLS observation: metadata-only evidence from handshake SNI; path and payload not observable without decryption.',
            }

            raw_metadata: Dict[str, Any] = {
                'tls_metadata': {
                    'sni': sni,
                    'alpn': alpns,
                    'port': server_port,
                }
            }

            return EvidenceRecord(
                source_type=self.source_type,
                source_identifier=str(source_id)[:255],
                scan_id=scan_id,
                hostname=hostname,
                path='/',
                normalized_path='/',
                url=f"https://{hostname}/",
                http_method='UNKNOWN',
                status_code=None,
                observed_at=observed_at,
                source_reliability=self.default_reliability,
                evidence_type='host_discovery',
                provenance=provenance,
                raw_metadata=raw_metadata,
                verification_status='UNCHECKED',
            )

        # ─── Case 3: UDP Transport Metadata ──────────────────────────────────
        elif item_type == 'udp':
            src_ip = parsed_item.get('src_ip', '127.0.0.1')
            dst_ip = parsed_item.get('dst_ip', '127.0.0.1')
            dst_port = parsed_item.get('dst_port', 53)
            observed_at = parsed_item.get('observed_at')

            hostname = normalize_hostname(dst_ip)
            if not hostname:
                hostname = dst_ip

            provenance: Dict[str, Any] = {
                'entry_index': item_index,
                'packet_index': parsed_item.get('packet_index'),
                'server_ip': dst_ip,
                'server_port': dst_port,
                'client_ip': src_ip,
                'transport': 'UDP',
                'connector_version': '2.2.0',
            }

            raw_metadata: Dict[str, Any] = {
                'transport_metadata': {
                    'protocol': 'UDP',
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'dst_port': dst_port,
                }
            }

            return EvidenceRecord(
                source_type=self.source_type,
                source_identifier=str(source_id)[:255],
                scan_id=scan_id,
                hostname=hostname,
                path=f"/udp/{dst_port}",
                normalized_path=f"/udp/{dst_port}",
                url=f"udp://{dst_ip}:{dst_port}",
                http_method='UNKNOWN',
                status_code=None,
                observed_at=observed_at,
                source_reliability=self.default_reliability,
                evidence_type='transport_metadata',
                provenance=provenance,
                raw_metadata=raw_metadata,
                verification_status='UNCHECKED',
            )

        else:
            raise SchemaValidationError(f"Unrecognized capture item type: '{item_type}'")
