"""
ShadowHunter — PCAP Discovery Connector Test Suite (Phase 2.2-C)
================================================================
Comprehensive verification of the PCAP/PCAPNG network capture discovery connector.

Covers all 30 mandated test scenarios:
1. Valid classic PCAP
2. Valid PCAPNG
3. Invalid capture signatures
4. Truncated captures
5. Malformed packet records
6. IPv4 TCP traffic
7. IPv6 TCP traffic
8. UDP metadata extraction
9. HTTP GET extraction
10. HTTP POST extraction
11. Multiple HTTP requests in one stream
12. Out-of-order TCP segments
13. TCP retransmissions
14. Incomplete TCP streams
15. Missing Host header
16. Missing response status
17. Timestamp normalization
18. Authorization redaction
19. Cookie redaction
20. Query parameter redaction
21. Encrypted TLS metadata-only handling
22. Oversized file rejection
23. Excessive packet count rejection
24. Stream resource-limit enforcement
25. Cross-user authorization
26. Transaction rollback
27. Repeated capture idempotency
28. Provenance preservation
29. Passive behavior with zero monitored outbound network calls
30. Celery processing and retry behavior
"""

import io
import json
import os
import socket
import struct
import tempfile
import urllib.request
import http.client
from datetime import datetime, timezone as dt_timezone
from unittest.mock import patch, MagicMock

from django.test import TestCase, TransactionTestCase, override_settings
from django.contrib.auth.models import User
from django.utils import timezone
from django.db import DatabaseError

from scanner.models import (
    ScanTarget,
    DiscoveredEndpoint,
    EndpointEvidence,
    ScanSourceRun,
    ScanLog,
)
from scanner.connectors import (
    PcapConnector,
    ConnectorRegistry,
    EvidenceRecord,
    InvalidInputError,
    ParsingFailureError,
    ResourceLimitExceededError,
    SchemaValidationError,
    AuthorizationError,
)
from scanner.tasks import task_process_connector_file


# ─── Synthetic Packet & PCAP Builders ─────────────────────────────────────────

def build_ipv4_tcp_packet(
    src_ip='10.0.0.1',
    dst_ip='93.184.216.34',
    sport=12345,
    dport=80,
    seq=1000,
    ack=0,
    flags=0x18,  # PSH + ACK
    payload=b'',
) -> bytes:
    """Build Ethernet + IPv4 + TCP packet bytes."""
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
    tcp_hdr = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, (5 << 4), flags, 64240, 0, 0)
    ip_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0, ip_len, 1234, 0x4000, 64, 6, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip)
    )
    return eth + ip_hdr + tcp_hdr + payload


def build_ipv6_tcp_packet(
    src_ip='2001:db8::1',
    dst_ip='2001:db8::2',
    sport=12345,
    dport=80,
    seq=1000,
    ack=0,
    flags=0x18,
    payload=b'',
) -> bytes:
    """Build Ethernet + IPv6 + TCP packet bytes."""
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x86\xdd'
    tcp_hdr = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, (5 << 4), flags, 64240, 0, 0)
    payload_len = len(tcp_hdr) + len(payload)
    ip6_hdr = struct.pack(
        '!IHBB16s16s',
        0x60000000, payload_len, 6, 64,
        socket.inet_pton(socket.AF_INET6, src_ip),
        socket.inet_pton(socket.AF_INET6, dst_ip)
    )
    return eth + ip6_hdr + tcp_hdr + payload


def build_udp_packet(
    src_ip='192.168.1.100',
    dst_ip='8.8.8.8',
    sport=53535,
    dport=53,
    payload=b'\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03api\x07example\x03com\x00\x00\x01\x00\x01',
) -> bytes:
    """Build Ethernet + IPv4 + UDP packet bytes."""
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack('!HHHH', sport, dport, udp_len, 0)
    ip_len = 20 + udp_len
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0, ip_len, 5678, 0x4000, 64, 17, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip)
    )
    return eth + ip_hdr + udp_hdr + payload


def build_tls_client_hello_payload(sni_hostname: str = 'api.example.com') -> bytes:
    """Build a synthetic TLS ClientHello handshake payload containing SNI."""
    host_bytes = sni_hostname.encode('ascii')
    sni_ext_data = struct.pack('!HBH', len(host_bytes) + 3, 0, len(host_bytes)) + host_bytes
    sni_ext = struct.pack('!HH', 0, len(sni_ext_data)) + sni_ext_data
    extensions = struct.pack('!H', len(sni_ext)) + sni_ext
    # ClientHello body: Handshake type (1), len (3), version 0x0303, random 32b, sess_id 0, cipher 2b, comp 1b, ext
    hello_body = struct.pack('!B3sH32sBHHB', 1, b'\x00\x00\x00', 0x0303, b'\x00'*32, 0, 2, 0x1301, 1) + b'\x00' + extensions
    # TLS Record Header: 0x16, 0x0301, len
    return struct.pack('!BHH', 0x16, 0x0301, len(hello_body)) + hello_body


def build_classic_pcap(packet_bytes_list, ts_sec=1700000000, ts_usec=123456) -> bytes:
    """Construct complete Classic PCAP binary content."""
    # Magic: 0xa1b2c3d4 (little-endian: 0xd4c3b2a1)
    pcap_hdr = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    body = b''
    for idx, p in enumerate(packet_bytes_list):
        body += struct.pack('<IIII', ts_sec + idx, ts_usec, len(p), len(p)) + p
    return pcap_hdr + body


def build_pcapng(packet_bytes_list, ts_raw=1700000000000000) -> bytes:
    """Construct complete PCAPNG binary content with SHB, IDB, and EPBs."""
    # SHB (28 bytes)
    shb = struct.pack('<II4sHHqI', 0x0A0D0D0A, 28, b'\x4d\x3c\x2b\x1a', 1, 0, -1, 28)
    # IDB (20 bytes, LinkType 1 = Ethernet)
    idb = struct.pack('<IIHHII', 0x00000001, 20, 1, 0, 65535, 20)
    # EPBs
    epbs = b''
    for idx, p in enumerate(packet_bytes_list):
        pad_len = (4 - (len(p) % 4)) % 4
        padded = p + b'\x00' * pad_len
        total_len = 32 + len(padded)
        ts_cur = ts_raw + (idx * 1_000_000)
        ts_high = (ts_cur >> 32) & 0xFFFFFFFF
        ts_low = ts_cur & 0xFFFFFFFF
        epb = struct.pack('<IIIIIII', 0x00000006, total_len, 0, ts_high, ts_low, len(p), len(p))
        epb += padded + struct.pack('<I', total_len)
        epbs += epb

    return shb + idb + epbs


# ─── PCAP Connector Unit & Integration Tests ───────────────────────────────────

class PcapConnectorUnitAndIntegrationTests(TestCase):
    """Unit and transactional integration tests for PcapConnector."""

    def setUp(self):
        self.user_a = User.objects.create_user(username='pcap_user_alice', password='password123')
        self.user_b = User.objects.create_user(username='pcap_user_bob', password='password123')
        self.scan_a = ScanTarget.objects.create(
            user=self.user_a,
            domain='api.example.com',
            status='scanning'
        )
        self.connector = PcapConnector()

    # 1. Valid classic PCAP
    def test_01_valid_classic_pcap(self):
        req1 = build_ipv4_tcp_packet(
            sport=12345, dport=80, seq=1000,
            payload=b'GET /v1/users HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        )
        resp1 = build_ipv4_tcp_packet(
            src_ip='93.184.216.34', dst_ip='10.0.0.1', sport=80, dport=12345, seq=5000,
            payload=b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[]'
        )
        pcap_data = build_classic_pcap([req1, resp1])

        with tempfile.NamedTemporaryFile('wb', suffix='.pcap', delete=False) as f:
            f.write(pcap_data)
            temp_path = f.name

        try:
            result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)
            self.assertEqual(result.records_extracted, 1)
            self.assertEqual(result.summary.endpoints_created, 1)
            self.assertEqual(result.summary.evidence_records_created, 1)
            ep = DiscoveredEndpoint.objects.get(scan=self.scan_a)
            self.assertEqual(ep.path, '/v1/users')
            self.assertEqual(ep.http_method, 'GET')
            self.assertEqual(ep.response_code, 200)
            self.assertEqual(ep.source, 'pcap')
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 2. Valid PCAPNG
    def test_02_valid_pcapng(self):
        req = build_ipv4_tcp_packet(
            sport=23456, dport=80, seq=2000,
            payload=b'GET /v1/health HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        )
        resp = build_ipv4_tcp_packet(
            src_ip='93.184.216.34', dst_ip='10.0.0.1', sport=80, dport=23456, seq=6000,
            payload=b'HTTP/1.1 200 OK\r\n\r\nOK'
        )
        pcapng_data = build_pcapng([req, resp])

        result = self.connector.process(raw_input=pcapng_data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertTrue(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/v1/health').exists())

    # 3. Invalid capture signatures
    def test_03_invalid_capture_signatures(self):
        fake_content = b'RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00'  # Audio file signature
        result = self.connector.process(raw_input=fake_content, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'InvalidInputError')

    # 4. Truncated captures
    def test_04_truncated_captures(self):
        # Truncated global header (< 24 bytes)
        truncated_header = b'\xa1\xb2\xc3\xd4\x00\x02\x00\x04'
        result = self.connector.process(raw_input=truncated_header, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ParsingFailureError')

    # 5. Malformed packet records
    def test_05_malformed_packet_records(self):
        # PCAP with packet header declaring 1000 bytes but only 10 bytes follow
        pcap_hdr = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        bad_pkt = struct.pack('<IIII', 1700000000, 0, 1000, 1000) + b'1234567890'
        data = pcap_hdr + bad_pkt

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ParsingFailureError')

    # 6. IPv4 TCP traffic
    def test_06_ipv4_tcp_traffic(self):
        pkt = build_ipv4_tcp_packet(
            src_ip='192.168.1.55', dst_ip='203.0.113.10', sport=45000, dport=80,
            payload=b'GET /v1/ipv4 HTTP/1.1\r\nHost: api.ipv4.org\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertEqual(ev.raw_metadata['provenance']['server_ip'], '203.0.113.10')
        self.assertEqual(ev.host, 'api.ipv4.org')

    # 7. IPv6 TCP traffic
    def test_07_ipv6_tcp_traffic(self):
        pkt = build_ipv6_tcp_packet(
            src_ip='2001:db8::10', dst_ip='2001:db8::99', sport=46000, dport=80,
            payload=b'GET /v1/ipv6 HTTP/1.1\r\nHost: api.ipv6.org\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertEqual(ev.raw_metadata['provenance']['server_ip'], '2001:db8::99')
        self.assertEqual(ev.host, 'api.ipv6.org')

    # 8. UDP metadata extraction
    def test_08_udp_metadata_extraction(self):
        udp_pkt = build_udp_packet(
            src_ip='10.0.0.5', dst_ip='198.51.100.53', sport=54321, dport=53
        )
        data = build_classic_pcap([udp_pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertEqual(ev.evidence_type, 'transport_metadata')
        self.assertEqual(ev.raw_metadata['transport_metadata']['protocol'], 'UDP')
        self.assertEqual(ev.raw_metadata['transport_metadata']['dst_port'], 53)

    # 9. HTTP GET extraction
    def test_09_http_get_extraction(self):
        pkt = build_ipv4_tcp_packet(
            payload=b'GET /api/v2/items?category=books HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a)
        self.assertEqual(ep.http_method, 'GET')
        self.assertEqual(ep.path, '/api/v2/items')

    # 10. HTTP POST extraction
    def test_10_http_post_extraction(self):
        pkt = build_ipv4_tcp_packet(
            payload=b'POST /api/v2/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{"name":"book"}'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a)
        self.assertEqual(ep.http_method, 'POST')
        self.assertEqual(ep.path, '/api/v2/items')
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertEqual(ev.raw_metadata['data_sensitivity']['request_mime_type'], 'application/json')
        # Invariant: raw body is not saved
        self.assertNotIn('book', json.dumps(ev.raw_metadata))

    # 11. Multiple HTTP requests in one stream (Keep-Alive / Pipelining)
    def test_11_multiple_http_requests_in_one_stream(self):
        payload = (
            b'GET /v1/first HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
            b'GET /v1/second HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        )
        pkt = build_ipv4_tcp_packet(payload=payload)
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 2)
        paths = set(DiscoveredEndpoint.objects.filter(scan=self.scan_a).values_list('path', flat=True))
        self.assertEqual(paths, {'/v1/first', '/v1/second'})

    # 12. Out-of-order TCP segments
    def test_12_out_of_order_tcp_segments(self):
        # Request split into two segments: seg1 (bytes 0..20), seg2 (bytes 20..end)
        req_full = b'GET /v1/reordered HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        chunk1 = req_full[:20]
        chunk2 = req_full[20:]

        pkt2 = build_ipv4_tcp_packet(seq=1000 + len(chunk1), payload=chunk2)  # Arrives FIRST
        pkt1 = build_ipv4_tcp_packet(seq=1000, payload=chunk1)               # Arrives SECOND
        data = build_classic_pcap([pkt2, pkt1])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertTrue(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/v1/reordered').exists())

    # 13. TCP retransmissions
    def test_13_tcp_retransmissions(self):
        req = b'GET /v1/retransmit HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        pkt1 = build_ipv4_tcp_packet(seq=1000, payload=req)
        pkt2 = build_ipv4_tcp_packet(seq=1000, payload=req)  # Identical duplicate segment
        data = build_classic_pcap([pkt1, pkt2])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        self.assertEqual(result.records_extracted, 1)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 1)

    # 14. Incomplete TCP streams
    def test_14_incomplete_tcp_streams(self):
        # Truncated HTTP headers (no trailing \r\n\r\n)
        incomplete_payload = b'GET /v1/incomplete HTTP/1.1\r\nHost: api.example.com\r\n'
        pkt = build_ipv4_tcp_packet(payload=incomplete_payload)
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        # Should process gracefully without unhandled crashes
        self.assertTrue(result.success)

    # 15. Missing Host header
    def test_15_missing_host_header(self):
        # HTTP/1.0 request with no Host header
        pkt = build_ipv4_tcp_packet(
            dst_ip='198.51.100.77', sport=11111, dport=80,
            payload=b'GET /v1/nohost HTTP/1.0\r\nUser-Agent: test\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        # Fallback to server IP address
        self.assertEqual(ev.host, '198.51.100.77')
        self.assertEqual(ev.endpoint.path, '/v1/nohost')

    # 16. Missing response status
    def test_16_missing_response_status(self):
        # Only client request captured, no response packet
        pkt = build_ipv4_tcp_packet(
            payload=b'GET /v1/noresponse HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ep = DiscoveredEndpoint.objects.get(scan=self.scan_a)
        self.assertIsNone(ep.response_code)
        self.assertEqual(ep.verification_status, 'UNCHECKED')

    # 17. Timestamp normalization
    def test_17_timestamp_normalization(self):
        pkt = build_ipv4_tcp_packet(payload=b'GET /v1/time HTTP/1.1\r\nHost: api.example.com\r\n\r\n')
        data = build_classic_pcap([pkt], ts_sec=1700000000, ts_usec=0)

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIsNotNone(ev.observed_at)
        self.assertEqual(ev.observed_at.tzinfo, dt_timezone.utc)

    # 18. Authorization redaction
    def test_18_authorization_redaction(self):
        pkt = build_ipv4_tcp_packet(
            payload=b'GET /v1/secure HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer secret_jwt_token_xyz123\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        meta = ev.raw_metadata
        self.assertEqual(meta['headers']['Authorization'], '***REDACTED***')
        self.assertTrue(meta['auth_metadata']['auth_present'])
        self.assertEqual(meta['auth_metadata']['auth_type'], 'Bearer')
        self.assertNotIn('secret_jwt_token_xyz123', json.dumps(meta))

    # 19. Cookie redaction
    def test_19_cookie_redaction(self):
        pkt = build_ipv4_tcp_packet(
            payload=b'GET /v1/profile HTTP/1.1\r\nHost: api.example.com\r\nCookie: session_id=top_secret_cookie_777\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        meta = ev.raw_metadata
        self.assertEqual(meta['headers']['Cookie'], '***REDACTED***')
        self.assertTrue(meta['auth_metadata']['has_cookies'])
        self.assertNotIn('top_secret_cookie_777', json.dumps(meta))

    # 20. Query parameter redaction
    def test_20_query_parameter_redaction(self):
        pkt = build_ipv4_tcp_packet(
            payload=b'GET /v1/query?token=secret123&api_key=priv456&topic=science HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertIn('token=***REDACTED***', ev.source_url)
        self.assertIn('api_key=***REDACTED***', ev.source_url)
        self.assertIn('topic=science', ev.source_url)
        self.assertNotIn('secret123', ev.source_url)
        self.assertNotIn('priv456', ev.source_url)

    # 21. Encrypted TLS metadata-only handling
    def test_21_encrypted_tls_metadata_only_handling(self):
        tls_payload = build_tls_client_hello_payload(sni_hostname='secure-api.corp.net')
        pkt = build_ipv4_tcp_packet(sport=50000, dport=443, payload=tls_payload)
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(result.success)
        ev = EndpointEvidence.objects.get(scan=self.scan_a)
        self.assertEqual(ev.evidence_type, 'host_discovery')
        self.assertEqual(ev.host, 'secure-api.corp.net')
        self.assertEqual(ev.endpoint.path, '/')
        self.assertTrue(ev.raw_metadata['provenance']['encrypted'])
        # Invariant: no false endpoint paths inferred from encrypted bytes
        self.assertEqual(ev.endpoint.http_method, 'UNKNOWN')

    # 22. Oversized file rejection
    def test_22_oversized_file_rejection(self):
        with tempfile.NamedTemporaryFile('wb', suffix='.pcap', delete=False) as f:
            f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            temp_path = f.name

        try:
            with patch('os.path.getsize', return_value=51 * 1024 * 1024):
                result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
                self.assertFalse(result.success)
                self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 23. Excessive packet count rejection
    def test_23_excessive_packet_count_rejection(self):
        test_conn = PcapConnector()
        test_conn.max_packets_limit = 2

        pkts = [build_ipv4_tcp_packet(payload=b'GET / HTTP/1.1\r\n\r\n') for _ in range(5)]
        data = build_classic_pcap(pkts)

        result = test_conn.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'ResourceLimitExceededError')

    # 24. Stream resource-limit enforcement
    def test_24_stream_resource_limit_enforcement(self):
        from scanner.connectors.pcap_parser import TcpStreamReassembler
        reassembler = TcpStreamReassembler(max_streams=2)

        # 3 distinct streams
        from scanner.connectors.pcap_parser import PacketRecord
        pkt1 = PacketRecord(1, None, '10.0.0.1', '10.0.0.2', 1000, 80, 'TCP', 100, 0, 0, b'data')
        pkt2 = PacketRecord(2, None, '10.0.0.3', '10.0.0.4', 2000, 80, 'TCP', 100, 0, 0, b'data')
        pkt3 = PacketRecord(3, None, '10.0.0.5', '10.0.0.6', 3000, 80, 'TCP', 100, 0, 0, b'data')

        reassembler.process_packet(pkt1)
        reassembler.process_packet(pkt2)
        with self.assertRaises(ResourceLimitExceededError):
            reassembler.process_packet(pkt3)

    # 25. Cross-user authorization
    def test_25_cross_user_authorization(self):
        pkt = build_ipv4_tcp_packet(payload=b'GET /v1/auth HTTP/1.1\r\nHost: api.example.com\r\n\r\n')
        data = build_classic_pcap([pkt])

        result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_b)
        self.assertFalse(result.success)
        self.assertEqual(result.errors[0]['error_type'], 'AuthorizationError')
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 0)

    # 27. Repeated capture idempotency
    def test_27_repeated_capture_idempotency(self):
        pkt1 = build_ipv4_tcp_packet(sport=1001, payload=b'GET /v1/idem1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n')
        pkt2 = build_ipv4_tcp_packet(sport=1002, payload=b'GET /v1/idem2 HTTP/1.1\r\nHost: api.example.com\r\n\r\n')
        data = build_classic_pcap([pkt1, pkt2])

        # First upload
        res1 = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res1.success)
        self.assertEqual(res1.summary.endpoints_created, 2)
        self.assertEqual(res1.summary.evidence_records_created, 2)

        # Second upload
        res2 = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
        self.assertTrue(res2.success)
        self.assertEqual(res2.summary.endpoints_created, 0)
        self.assertEqual(res2.summary.evidence_records_created, 0)
        self.assertEqual(res2.summary.duplicate_evidence_skipped, 2)
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan_a).count(), 2)

    # 28. Provenance preservation
    def test_28_provenance_preservation(self):
        pkt = build_ipv4_tcp_packet(
            src_ip='10.10.10.10', dst_ip='93.184.216.34', sport=55555, dport=80,
            payload=b'GET /v1/prov HTTP/1.1\r\nHost: api.example.com\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        with tempfile.NamedTemporaryFile('wb', suffix='.pcap', delete=False) as f:
            f.write(data)
            temp_path = f.name

        try:
            result = self.connector.process(raw_input=temp_path, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)
            ev = EndpointEvidence.objects.get(scan=self.scan_a)
            prov = ev.raw_metadata['provenance']
            self.assertEqual(prov['server_ip'], '93.184.216.34')
            self.assertEqual(prov['client_ip'], '10.10.10.10')
            self.assertEqual(prov['transport'], 'TCP')
            self.assertEqual(prov['connector_version'], '2.2.0')
            self.assertIn('file_hash_sha256', prov)
            self.assertIn('file_size_bytes', prov)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

    # 29. Passive behavior with zero monitored outbound network calls
    def test_29_passive_behavior_zero_outbound_network_calls(self):
        pkt = build_ipv4_tcp_packet(
            dst_ip='8.8.8.8', dport=80,
            payload=b'GET /v1/passive HTTP/1.1\r\nHost: remote.target.com\r\n\r\n'
        )
        data = build_classic_pcap([pkt])

        with patch('socket.socket') as mock_sock, \
             patch('socket.getaddrinfo') as mock_gai, \
             patch('socket.gethostbyname') as mock_ghbn, \
             patch('urllib.request.urlopen') as mock_urlopen, \
             patch('http.client.HTTPConnection.connect') as mock_conn:

            result = self.connector.process(raw_input=data, scan_id=self.scan_a.id, user=self.user_a)
            self.assertTrue(result.success)

            # Invariant: ZERO outbound socket connection or DNS lookups
            self.assertEqual(mock_sock.call_count, 0)
            self.assertEqual(mock_gai.call_count, 0)
            self.assertEqual(mock_ghbn.call_count, 0)
            self.assertEqual(mock_urlopen.call_count, 0)
            self.assertEqual(mock_conn.call_count, 0)

    # 30. Celery processing and retry behavior
    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    def test_30_celery_processing_and_retry(self):
        pkt = build_ipv4_tcp_packet(payload=b'GET /v1/celery HTTP/1.1\r\nHost: api.example.com\r\n\r\n')
        data = build_classic_pcap([pkt])

        with tempfile.NamedTemporaryFile('wb', suffix='.pcap', delete=False) as f:
            f.write(data)
            temp_path = f.name

        try:
            # 1. Asynchronous Celery execution
            res = task_process_connector_file.apply_async(args=[self.scan_a.id, 'pcap', temp_path]).get()
            self.assertEqual(res['status'], 'success')
            self.assertTrue(DiscoveredEndpoint.objects.filter(scan=self.scan_a, path='/v1/celery').exists())

            # 2. Test retry on transient error
            with patch.object(PcapConnector, 'process', side_effect=DatabaseError("Transient Lock")):
                with self.assertRaises(Exception):
                    task_process_connector_file(self.scan_a.id, 'pcap', temp_path)
                self.assertTrue(ScanLog.objects.filter(scan=self.scan_a, level='ERROR').exists())
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)


class PcapConnectorRollbackTests(TransactionTestCase):
    """Transaction rollback tests using TransactionTestCase."""

    def setUp(self):
        self.user = User.objects.create_user(username='pcap_rb_user', password='password123')
        self.scan = ScanTarget.objects.create(
            user=self.user,
            domain='api.rollback.org',
            status='scanning'
        )
        self.connector = PcapConnector()

    # 26. Transaction rollback
    def test_26_transaction_rollback(self):
        pkt = build_ipv4_tcp_packet(payload=b'GET /v1/rollback HTTP/1.1\r\nHost: api.rollback.org\r\n\r\n')
        data = build_classic_pcap([pkt])

        with patch('scanner.models.EndpointEvidence.objects.get_or_create', side_effect=DatabaseError("Simulated DB Crash")):
            result = self.connector.process(raw_input=data, scan_id=self.scan.id, user=self.user)
            self.assertFalse(result.success)

        # Complete rollback guarantee: 0 records persist
        self.assertEqual(DiscoveredEndpoint.objects.filter(scan=self.scan).count(), 0)
        self.assertEqual(EndpointEvidence.objects.filter(scan=self.scan).count(), 0)
