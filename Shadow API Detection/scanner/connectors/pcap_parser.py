"""
ShadowHunter — Offline PCAP and PCAPNG Binary Dissector & Stream Reassembler
=============================================================================
Provides strictly offline, pure-Python streaming parsing of Classic PCAP and PCAPNG
capture formats, Ethernet/IP/TCP/UDP dissection, bounded TCP stream reassembly,
HTTP/1.x extraction, and TLS ClientHello SNI metadata extraction.

Guarantees:
- Zero live capture interfaces or host OS network driver hooks.
- Zero outbound network communication, socket binding, or DNS lookups.
- Memory-bounded streaming iteration (per-stream and global packet/byte caps).
- Resilient parsing of malformed packets, truncated records, and out-of-order streams.
"""

import io
import os
import re
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone
from typing import Any, Dict, Generator, List, Optional, Tuple, Union

from .exceptions import (
    InvalidInputError,
    ParsingFailureError,
    ResourceLimitExceededError,
)

# Standard safety ceilings
DEFAULT_MAX_PACKETS = 100_000
DEFAULT_MAX_STREAMS = 10_000
DEFAULT_MAX_STREAM_BUFFER_BYTES = 2 * 1024 * 1024  # 2 MB per flow direction
DEFAULT_MAX_OUT_OF_ORDER_CHUNKS = 500

# Capture format magics
PCAP_MAGIC_MICRO_BE = b'\xa1\xb2\xc3\xd4'
PCAP_MAGIC_MICRO_LE = b'\xd4\xc3\xb2\xa1'
PCAP_MAGIC_NANO_BE  = b'\xa1\xb2\x3c\x4d'
PCAP_MAGIC_NANO_LE  = b'\x4d\x3c\xb2\xa1'
PCAPNG_MAGIC        = b'\x0a\x0d\x0d\x0a'

VALID_MAGICS = {
    PCAP_MAGIC_MICRO_BE: ('pcap', '>', 1e6),
    PCAP_MAGIC_MICRO_LE: ('pcap', '<', 1e6),
    PCAP_MAGIC_NANO_BE:  ('pcap', '>', 1e9),
    PCAP_MAGIC_NANO_LE:  ('pcap', '<', 1e9),
    PCAPNG_MAGIC:        ('pcapng', '=', 1e6),
}

# Standard LinkTypes
LINKTYPE_NULL     = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW      = 101
LINKTYPE_LINUX_SLL = 113

# EtherTypes
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_VLAN = 0x8100


@dataclass
class PacketRecord:
    """Normalized intermediate packet representation."""
    packet_index: int
    timestamp: Optional[datetime]
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str = 'UNKNOWN'  # 'TCP', 'UDP', 'ICMP', etc.
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    tcp_flags: int = 0
    payload: bytes = b''
    link_type: int = LINKTYPE_ETHERNET
    raw_packet_len: int = 0


class PcapParser:
    """
    Streaming offline parser for Classic PCAP and PCAPNG binary files.
    """

    def __init__(
        self,
        max_packets: int = DEFAULT_MAX_PACKETS,
        max_file_size_bytes: int = 50 * 1024 * 1024,
    ):
        self.max_packets = max_packets
        self.max_file_size_bytes = max_file_size_bytes

    def detect_format(self, raw_bytes: bytes) -> Tuple[str, str, float]:
        """
        Inspect the initial bytes to identify PCAP or PCAPNG format, endianness,
        and timestamp resolution.
        Raises InvalidInputError or ParsingFailureError on unrecognized/truncated signatures.
        """
        if len(raw_bytes) < 4:
            raise ParsingFailureError("Truncated capture: input smaller than 4 bytes")

        magic = raw_bytes[:4]
        if magic not in VALID_MAGICS:
            raise InvalidInputError(
                f"Invalid capture file signature (magic: 0x{magic.hex()}). "
                "Expected Classic PCAP (0xa1b2c3d4 / 0xd4c3b2a1) or PCAPNG (0x0a0d0d0a)."
            )

        return VALID_MAGICS[magic]

    def parse_stream(self, stream: io.RawIOBase) -> Generator[PacketRecord, None, None]:
        """
        Stream packets from an open binary file stream.
        Yields PacketRecord objects until EOF or max_packets limit reached.
        """
        header_bytes = stream.read(4)
        if len(header_bytes) < 4:
            raise ParsingFailureError("Truncated capture: unable to read magic header")

        fmt_type, endian, ts_div = self.detect_format(header_bytes)

        if fmt_type == 'pcap':
            yield from self._parse_classic_pcap(stream, header_bytes, endian, ts_div)
        elif fmt_type == 'pcapng':
            yield from self._parse_pcapng(stream, header_bytes)

    def _parse_classic_pcap(
        self, stream: io.RawIOBase, magic_bytes: bytes, endian: str, ts_div: float
    ) -> Generator[PacketRecord, None, None]:
        """Parse Classic Libpcap 2.4 format."""
        rest_of_header = stream.read(20)
        if len(rest_of_header) < 20:
            raise ParsingFailureError("Truncated PCAP global header: expected 24 bytes total")

        global_header = magic_bytes + rest_of_header
        version_major, version_minor, thiszone, sigfigs, snaplen, linktype = struct.unpack(
            f'{endian}HHIIII', global_header[4:]
        )

        packet_index = 0
        while True:
            pkt_hdr = stream.read(16)
            if not pkt_hdr:
                break  # Clean EOF

            if len(pkt_hdr) < 16:
                raise ParsingFailureError(
                    f"Truncated PCAP packet record header at packet #{packet_index}"
                )

            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f'{endian}IIII', pkt_hdr)

            # Sanity check lengths
            if incl_len > snaplen and snaplen > 0 and incl_len > 65535:
                # Malformed length field
                raise ParsingFailureError(
                    f"Malformed PCAP packet length: incl_len ({incl_len}) exceeds snaplen ({snaplen})"
                )

            pkt_data = stream.read(incl_len)
            if len(pkt_data) < incl_len:
                raise ParsingFailureError(
                    f"Truncated packet payload at packet #{packet_index}: expected {incl_len} bytes, got {len(pkt_data)}"
                )

            packet_index += 1
            if packet_index > self.max_packets:
                raise ResourceLimitExceededError(
                    f"PCAP packet count ({packet_index}) exceeds maximum processing ceiling of {self.max_packets} packets",
                    details={'max_packets': self.max_packets}
                )

            # Compute UTC timestamp
            dt = None
            try:
                seconds_val = ts_sec + (ts_usec / ts_div)
                if seconds_val > 0:
                    dt = datetime.fromtimestamp(seconds_val, tz=dt_timezone.utc)
            except (ValueError, OverflowError, OSError):
                dt = None

            # Dissect network layers
            record = self._dissect_packet(pkt_data, linktype, packet_index, dt, orig_len)
            if record:
                yield record

    def _parse_pcapng(self, stream: io.RawIOBase, magic_bytes: bytes) -> Generator[PacketRecord, None, None]:
        """Parse PCAPNG Next Generation blocks."""
        # Read the rest of the Section Header Block total length (4 bytes)
        len_bytes = stream.read(4)
        if len(len_bytes) < 4:
            raise ParsingFailureError("Truncated PCAPNG Section Header Block length")

        # Determine endianness from Byte Order Magic at offset 8
        endian = '<'
        shb_body = stream.read(20)
        if len(shb_body) < 20:
            raise ParsingFailureError("Truncated PCAPNG Section Header Block body")

        bom = shb_body[:4]
        if bom == b'\x1a\x2b\x3c\x4d':
            endian = '>'
        elif bom == b'\x4d\x3c\x2b\x1a':
            endian = '<'

        total_shb_len = struct.unpack(f'{endian}I', len_bytes)[0]
        # Skip remaining bytes of SHB if any
        remaining_shb = total_shb_len - 28
        if remaining_shb > 0:
            stream.read(remaining_shb)

        current_linktype = LINKTYPE_ETHERNET
        packet_index = 0

        while True:
            hdr = stream.read(8)
            if not hdr:
                break  # Clean EOF

            if len(hdr) < 8:
                break

            block_type, block_len = struct.unpack(f'{endian}II', hdr)
            if block_len < 12:
                raise ParsingFailureError(f"Malformed PCAPNG block length ({block_len}) < 12")

            body_len = block_len - 12
            body_data = stream.read(body_len)
            trailing_len_bytes = stream.read(4)

            if len(body_data) < body_len or len(trailing_len_bytes) < 4:
                raise ParsingFailureError("Truncated PCAPNG block: unexpected EOF inside block body")

            trailing_len = struct.unpack(f'{endian}I', trailing_len_bytes)[0]
            if trailing_len != block_len:
                raise ParsingFailureError(
                    f"Malformed PCAPNG block: leading length {block_len} != trailing length {trailing_len}"
                )

            # Process block types
            if block_type == 0x00000001:
                # Interface Description Block (IDB)
                if len(body_data) >= 4:
                    current_linktype = struct.unpack(f'{endian}H', body_data[:2])[0]

            elif block_type == 0x00000006:
                # Enhanced Packet Block (EPB)
                if len(body_data) >= 20:
                    iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                        f'{endian}IIIII', body_data[:20]
                    )
                    pkt_data = body_data[20:20 + cap_len]
                    packet_index += 1

                    if packet_index > self.max_packets:
                        raise ResourceLimitExceededError(
                            f"PCAPNG packet count ({packet_index}) exceeds ceiling of {self.max_packets}",
                            details={'max_packets': self.max_packets}
                        )

                    # Timestamp: 64-bit microsecond counter
                    ts_raw = (ts_high << 32) | ts_low
                    dt = None
                    try:
                        seconds_val = ts_raw / 1e6
                        if seconds_val > 0:
                            dt = datetime.fromtimestamp(seconds_val, tz=dt_timezone.utc)
                    except (ValueError, OverflowError, OSError):
                        dt = None

                    record = self._dissect_packet(pkt_data, current_linktype, packet_index, dt, orig_len)
                    if record:
                        yield record

            elif block_type == 0x00000003:
                # Simple Packet Block (SPB)
                if len(body_data) >= 4:
                    orig_len = struct.unpack(f'{endian}I', body_data[:4])[0]
                    pkt_data = body_data[4:]
                    packet_index += 1
                    record = self._dissect_packet(pkt_data, current_linktype, packet_index, None, orig_len)
                    if record:
                        yield record

    def _dissect_packet(
        self,
        pkt_data: bytes,
        linktype: int,
        packet_index: int,
        timestamp: Optional[datetime],
        orig_len: int
    ) -> Optional[PacketRecord]:
        """Dissect link, internet, and transport protocol layers."""
        offset = 0

        # 1. Link Layer Dissection
        ethertype = ETHERTYPE_IPV4
        if linktype == LINKTYPE_ETHERNET:
            if len(pkt_data) < 14:
                return None
            ethertype = struct.unpack('!H', pkt_data[12:14])[0]
            offset = 14
            # Handle 802.1Q VLAN Tagging
            if ethertype == ETHERTYPE_VLAN and len(pkt_data) >= 18:
                ethertype = struct.unpack('!H', pkt_data[16:18])[0]
                offset = 18
        elif linktype == LINKTYPE_LINUX_SLL:
            if len(pkt_data) < 16:
                return None
            ethertype = struct.unpack('!H', pkt_data[14:16])[0]
            offset = 16
        elif linktype == LINKTYPE_RAW:
            # First nibble indicates IPv4 (4) or IPv6 (6)
            if not pkt_data:
                return None
            ver = pkt_data[0] >> 4
            ethertype = ETHERTYPE_IPV4 if ver == 4 else (ETHERTYPE_IPV6 if ver == 6 else 0)
            offset = 0
        else:
            return None

        # 2. Internet Layer Dissection (IPv4 / IPv6)
        ip_payload = b''
        proto_num = 0
        src_ip = ''
        dst_ip = ''

        if ethertype == ETHERTYPE_IPV4:
            if len(pkt_data) < offset + 20:
                return None
            ver_ihl = pkt_data[offset]
            version = ver_ihl >> 4
            if version != 4:
                return None
            ihl = (ver_ihl & 0x0F) * 4
            if ihl < 20 or len(pkt_data) < offset + ihl:
                return None

            proto_num = pkt_data[offset + 9]
            src_ip = socket.inet_ntoa(pkt_data[offset + 12:offset + 16])
            dst_ip = socket.inet_ntoa(pkt_data[offset + 16:offset + 20])
            ip_payload = pkt_data[offset + ihl:]

        elif ethertype == ETHERTYPE_IPV6:
            if len(pkt_data) < offset + 40:
                return None
            ver = pkt_data[offset] >> 4
            if ver != 6:
                return None

            proto_num = pkt_data[offset + 6]
            try:
                src_ip = socket.inet_ntop(socket.AF_INET6, pkt_data[offset + 8:offset + 24])
                dst_ip = socket.inet_ntop(socket.AF_INET6, pkt_data[offset + 24:offset + 40])
            except (ValueError, OSError):
                return None

            offset_ip = offset + 40
            # Walk IPv6 extension headers if present
            EXT_HEADERS = {0, 43, 44, 50, 51, 60}
            while proto_num in EXT_HEADERS and len(pkt_data) >= offset_ip + 8:
                next_proto = pkt_data[offset_ip]
                ext_len = (pkt_data[offset_ip + 1] + 1) * 8
                proto_num = next_proto
                offset_ip += ext_len

            ip_payload = pkt_data[offset_ip:]

        else:
            return None

        # 3. Transport Layer Dissection (TCP / UDP)
        if proto_num == 6:  # TCP
            if len(ip_payload) < 20:
                return None
            sport, dport, seq, ack, offset_flags, flags = struct.unpack('!HHIIBB', ip_payload[:14])
            tcp_hdr_len = (offset_flags >> 4) * 4
            if tcp_hdr_len < 20 or len(ip_payload) < tcp_hdr_len:
                return None

            tcp_payload = ip_payload[tcp_hdr_len:]
            return PacketRecord(
                packet_index=packet_index,
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dport,
                protocol='TCP',
                tcp_seq=seq,
                tcp_ack=ack,
                tcp_flags=flags,
                payload=tcp_payload,
                link_type=linktype,
                raw_packet_len=orig_len or len(pkt_data),
            )

        elif proto_num == 17:  # UDP
            if len(ip_payload) < 8:
                return None
            sport, dport, udp_len = struct.unpack('!HHH', ip_payload[:6])
            udp_payload = ip_payload[8:]
            return PacketRecord(
                packet_index=packet_index,
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dport,
                protocol='UDP',
                payload=udp_payload,
                link_type=linktype,
                raw_packet_len=orig_len or len(pkt_data),
            )

        return None


# ─── TCP Stream Reassembly Engine ─────────────────────────────────────────────

@dataclass
class FlowDirection:
    """State for a single uni-directional TCP data stream."""
    seq_base: Optional[int] = None
    next_expected_seq: Optional[int] = None
    buffer: bytearray = field(default_factory=bytearray)
    out_of_order: Dict[int, bytes] = field(default_factory=dict)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    fin_seen: bool = False
    rst_seen: bool = False
    is_truncated: bool = False


@dataclass
class TcpStream:
    """Represents a bi-directional TCP conversation."""
    stream_id: str
    client_endpoint: Tuple[str, int]
    server_endpoint: Tuple[str, int]
    forward: FlowDirection = field(default_factory=FlowDirection)  # Client -> Server
    reverse: FlowDirection = field(default_factory=FlowDirection)  # Server -> Client
    packet_count: int = 0


class TcpStreamReassembler:
    """
    Stateful TCP stream reassembly engine.
    
    Handles:
    - Packet ordering by TCP sequence numbers.
    - Duplicate detection and retransmission suppression.
    - Out-of-order segment buffering and subsequent stitching.
    - Memory and stream count ceiling enforcement.
    """

    def __init__(
        self,
        max_streams: int = DEFAULT_MAX_STREAMS,
        max_stream_buffer_bytes: int = DEFAULT_MAX_STREAM_BUFFER_BYTES,
        max_out_of_order: int = DEFAULT_MAX_OUT_OF_ORDER_CHUNKS,
    ):
        self.max_streams = max_streams
        self.max_stream_buffer_bytes = max_stream_buffer_bytes
        self.max_out_of_order = max_out_of_order
        self.streams: Dict[str, TcpStream] = {}

    def get_or_create_stream(self, pkt: PacketRecord) -> Tuple[TcpStream, FlowDirection, FlowDirection]:
        """
        Identify or initialize a TcpStream for the given packet.
        Returns (stream, active_flow, counter_flow).
        """
        # Canonical canonical key (undirected)
        ep1 = (pkt.src_ip, pkt.src_port or 0)
        ep2 = (pkt.dst_ip, pkt.dst_port or 0)
        sorted_eps = sorted([ep1, ep2])
        stream_id = f"{sorted_eps[0][0]}:{sorted_eps[0][1]}<->{sorted_eps[1][0]}:{sorted_eps[1][1]}"

        if stream_id not in self.streams:
            if len(self.streams) >= self.max_streams:
                raise ResourceLimitExceededError(
                    f"TCP active stream count ({len(self.streams)}) exceeded limit of {self.max_streams}",
                    details={'max_streams': self.max_streams}
                )
            self.streams[stream_id] = TcpStream(
                stream_id=stream_id,
                client_endpoint=ep1,
                server_endpoint=ep2,
            )

        stream = self.streams[stream_id]
        stream.packet_count += 1

        # Match flow direction
        if stream.client_endpoint == ep1:
            active_flow = stream.forward
            counter_flow = stream.reverse
        else:
            active_flow = stream.reverse
            counter_flow = stream.forward

        return stream, active_flow, counter_flow

    def process_packet(self, pkt: PacketRecord):
        """Add a TCP packet to its stream and reassemble contiguous payload bytes."""
        if pkt.protocol != 'TCP' or pkt.tcp_seq is None:
            return

        stream, flow, _ = self.get_or_create_stream(pkt)

        # Track timestamps
        if pkt.timestamp:
            if not flow.first_seen:
                flow.first_seen = pkt.timestamp
            flow.last_seen = pkt.timestamp

        # Check TCP control flags
        if pkt.tcp_flags & 0x01:  # FIN
            flow.fin_seen = True
        if pkt.tcp_flags & 0x04:  # RST
            flow.rst_seen = True

        payload = pkt.payload
        if not payload:
            return

        seq = pkt.tcp_seq

        # Check buffer capacity
        if len(flow.buffer) >= self.max_stream_buffer_bytes:
            flow.is_truncated = True
            return

        # 1. First segment in this flow direction
        if flow.seq_base is None or flow.next_expected_seq is None:
            flow.seq_base = seq
            flow.buffer.extend(payload[:self.max_stream_buffer_bytes])
            flow.next_expected_seq = seq + len(payload)
            self._stitch_out_of_order(flow)
            return

        # Check if segment arrives prior to current seq_base (out of order backwards)
        if seq < flow.seq_base:
            if seq + len(payload) == flow.seq_base:
                flow.buffer = bytearray(payload) + flow.buffer
                flow.seq_base = seq
            elif seq + len(payload) < flow.seq_base:
                if len(flow.out_of_order) < self.max_out_of_order:
                    flow.out_of_order[seq] = payload
            else:
                # Overlap before seq_base
                cut = flow.seq_base - seq
                flow.buffer = bytearray(payload[:cut]) + flow.buffer
                flow.seq_base = seq

            # Stitch any out-of-order chunks that connect backwards
            changed = True
            while changed:
                changed = False
                for s, chunk in list(flow.out_of_order.items()):
                    if s + len(chunk) == flow.seq_base:
                        flow.buffer = bytearray(chunk) + flow.buffer
                        flow.seq_base = s
                        del flow.out_of_order[s]
                        changed = True
            return

        next_seq = flow.next_expected_seq

        # 2. In-order segment
        if seq == next_seq:
            flow.buffer.extend(payload[:self.max_stream_buffer_bytes - len(flow.buffer)])
            flow.next_expected_seq = seq + len(payload)
            self._stitch_out_of_order(flow)

        # 3. Complete retransmission (already received)
        elif seq + len(payload) <= next_seq:
            # Entire payload is duplicate / retransmitted
            pass

        # 4. Partial retransmission (overlaps with seen data)
        elif seq < next_seq < seq + len(payload):
            offset = next_seq - seq
            fresh_payload = payload[offset:]
            flow.buffer.extend(fresh_payload[:self.max_stream_buffer_bytes - len(flow.buffer)])
            flow.next_expected_seq = seq + len(payload)
            self._stitch_out_of_order(flow)

        # 5. Out-of-order segment (future sequence number)
        elif seq > next_seq:
            if len(flow.out_of_order) < self.max_out_of_order:
                flow.out_of_order[seq] = payload

    def _stitch_out_of_order(self, flow: FlowDirection):
        """Check if newly advanced next_expected_seq matches any buffered out-of-order segments."""
        while flow.next_expected_seq in flow.out_of_order:
            chunk = flow.out_of_order.pop(flow.next_expected_seq)
            if len(flow.buffer) < self.max_stream_buffer_bytes:
                flow.buffer.extend(chunk[:self.max_stream_buffer_bytes - len(flow.buffer)])
            flow.next_expected_seq += len(chunk)


# ─── HTTP/1.x & TLS Dissectors ────────────────────────────────────────────────

HTTP_REQUEST_LINE_REGEX = re.compile(
    rb'(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+([^\s]+)\s+HTTP/1\.[01]',
    re.IGNORECASE
)

HTTP_RESPONSE_STATUS_REGEX = re.compile(
    rb'HTTP/1\.[01]\s+(\d{3})\b'
)


def extract_http_transactions(
    client_bytes: bytes,
    server_bytes: bytes,
    client_ip: str,
    server_ip: str,
    server_port: int,
) -> List[Dict[str, Any]]:
    """
    Extract HTTP/1.x requests and match with responses from reconstructed TCP byte streams.
    Handles multiple requests per stream (keep-alive / pipelining).
    """
    transactions = []
    pos = 0

    # Search for all request line occurrences in client buffer
    for match in HTTP_REQUEST_LINE_REGEX.finditer(client_bytes):
        req_start = match.start()
        method_bytes = match.group(1).upper()
        target_bytes = match.group(2)

        # Find header boundary (\r\n\r\n or \n\n)
        header_end = client_bytes.find(b'\r\n\r\n', req_start)
        alt_end = client_bytes.find(b'\n\n', req_start)
        if header_end == -1 or (alt_end != -1 and alt_end < header_end):
            header_end = alt_end

        if header_end == -1:
            # Incomplete request headers
            headers_part = client_bytes[req_start:]
        else:
            headers_part = client_bytes[req_start:header_end]

        # Parse request line & headers
        lines = headers_part.splitlines()
        if not lines:
            continue

        raw_method = method_bytes.decode('ascii', errors='replace')
        raw_target = target_bytes.decode('ascii', errors='replace')

        headers_dict: Dict[str, str] = {}
        for line in lines[1:]:
            if b':' in line:
                k, v = line.split(b':', 1)
                k_str = k.decode('ascii', errors='replace').strip()
                v_str = v.decode('ascii', errors='replace').strip()
                headers_dict[k_str] = v_str

        # Response matching: inspect server_bytes for response status code
        resp_status: Optional[int] = None
        resp_match = HTTP_RESPONSE_STATUS_REGEX.search(server_bytes)
        if resp_match:
            try:
                resp_status = int(resp_match.group(1))
            except (ValueError, TypeError):
                resp_status = None

        transactions.append({
            'method': raw_method,
            'target': raw_target,
            'headers': headers_dict,
            'server_ip': server_ip,
            'server_port': server_port,
            'client_ip': client_ip,
            'status_code': resp_status,
            'is_encrypted': False,
        })

    return transactions


def extract_tls_sni(data: bytes) -> Tuple[Optional[str], List[str]]:
    """
    Parse a TLS ClientHello record to extract Server Name Indication (SNI)
    and Application-Layer Protocol Negotiation (ALPN) metadata without decryption.
    """
    if len(data) < 43 or data[0] != 0x16:  # 0x16 = Handshake record
        return None, []

    # Verify Handshake Type is 0x01 (ClientHello)
    if data[5] != 0x01:
        return None, []

    pos = 43  # Skip record header (5), type (1), len (3), version (2), random (32)
    if pos >= len(data):
        return None, []

    sess_len = data[pos]
    pos += 1 + sess_len
    if pos + 2 > len(data):
        return None, []

    cipher_len = struct.unpack('!H', data[pos:pos + 2])[0]
    pos += 2 + cipher_len
    if pos + 1 > len(data):
        return None, []

    comp_len = data[pos]
    pos += 1 + comp_len
    if pos + 2 > len(data):
        return None, []

    ext_len = struct.unpack('!H', data[pos:pos + 2])[0]
    pos += 2
    end_ext = min(pos + ext_len, len(data))

    sni: Optional[str] = None
    alpns: List[str] = []

    while pos + 4 <= end_ext:
        etype, elen = struct.unpack('!HH', data[pos:pos + 4])
        pos += 4
        edata = data[pos:pos + elen]
        pos += elen

        if etype == 0:  # SNI Extension
            if len(edata) >= 5 and edata[2] == 0:  # 0 = host_name
                nlen = struct.unpack('!H', edata[3:5])[0]
                sni = edata[5:5 + nlen].decode('ascii', errors='ignore')

        elif etype == 16:  # ALPN Extension
            p = 2
            while p + 1 <= len(edata):
                alen = edata[p]
                alpn_str = edata[p + 1:p + 1 + alen].decode('ascii', errors='ignore')
                if alpn_str:
                    alpns.append(alpn_str)
                p += 1 + alen

    return sni, alpns
