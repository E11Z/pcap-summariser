"""Read classic .pcap files and decode Ethernet / IPv4 / IPv6 / TCP / UDP headers.

Only the struct module is used so every byte offset is visible in the code.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator

GLOBAL_HEADER_LEN = 24
RECORD_HEADER_LEN = 16

# The magic number tells us both the byte order the capturing machine used
# and whether timestamps are in microseconds or nanoseconds.
MAGIC_MICRO = 0xA1B2C3D4
MAGIC_NANO = 0xA1B23C4D
PCAPNG_MAGIC = 0x0A0D0D0A

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
# VLAN tags sit between the MAC addresses and the real EtherType.
VLAN_ETHERTYPES = {0x8100, 0x88A8}

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58

PROTOCOL_NAMES = {
    PROTO_ICMP: "ICMP",
    PROTO_TCP: "TCP",
    PROTO_UDP: "UDP",
    PROTO_ICMPV6: "ICMPv6",
}

TCP_SYN = 0x02
TCP_ACK = 0x10


class PcapError(Exception):
    """Raised when the file is not a classic pcap we can read."""


@dataclass(frozen=True)
class GlobalHeader:
    endian: str
    nanosecond: bool
    version: tuple[int, int]
    snaplen: int
    linktype: int


@dataclass(frozen=True)
class Packet:
    """The fields the summary needs. Missing layers are left as None."""

    timestamp: float
    length: int
    protocol: str
    src: str | None = None
    dst: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None

    @property
    def is_tcp_syn(self) -> bool:
        # A SYN without ACK is the first packet of a new connection attempt.
        return (
            self.tcp_flags is not None
            and bool(self.tcp_flags & TCP_SYN)
            and not self.tcp_flags & TCP_ACK
        )


def read_global_header(data: bytes) -> GlobalHeader:
    if len(data) < GLOBAL_HEADER_LEN:
        raise PcapError("file is too short to contain a pcap header")
    (magic_le,) = struct.unpack("<I", data[:4])
    if magic_le == PCAPNG_MAGIC:
        raise PcapError("pcapng is not supported, convert with: editcap -F pcap in.pcapng out.pcap")
    for endian in ("<", ">"):
        (magic,) = struct.unpack(endian + "I", data[:4])
        if magic in (MAGIC_MICRO, MAGIC_NANO):
            break
    else:
        raise PcapError(f"not a pcap file (magic 0x{magic_le:08x})")
    major, minor, _tz, _sigfigs, snaplen, linktype = struct.unpack(
        endian + "HHiIII", data[4:GLOBAL_HEADER_LEN]
    )
    return GlobalHeader(endian, magic == MAGIC_NANO, (major, minor), snaplen, linktype)


def iter_records(stream: BinaryIO) -> Iterator[tuple[GlobalHeader, float, int, bytes]]:
    """Yield (header, timestamp, original length, captured bytes) per record."""
    header = read_global_header(stream.read(GLOBAL_HEADER_LEN))
    divisor = 1_000_000_000 if header.nanosecond else 1_000_000
    record_fmt = header.endian + "IIII"
    while True:
        raw = stream.read(RECORD_HEADER_LEN)
        if not raw:
            return
        if len(raw) < RECORD_HEADER_LEN:
            # A capture cut off mid-write is common; keep what we already have.
            return
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(record_fmt, raw)
        body = stream.read(incl_len)
        if len(body) < incl_len:
            return
        yield header, ts_sec + ts_frac / divisor, orig_len, body


def decode_frame(linktype: int, frame: bytes, timestamp: float, length: int) -> Packet:
    if linktype == LINKTYPE_ETHERNET:
        return _decode_ethernet(frame, timestamp, length)
    if linktype == LINKTYPE_RAW:
        return _decode_ip(frame, timestamp, length)
    return Packet(timestamp, length, f"linktype-{linktype}")


def _decode_ethernet(frame: bytes, timestamp: float, length: int) -> Packet:
    if len(frame) < 14:
        return Packet(timestamp, length, "truncated")
    (ethertype,) = struct.unpack("!H", frame[12:14])
    offset = 14
    while ethertype in VLAN_ETHERTYPES and len(frame) >= offset + 4:
        (ethertype,) = struct.unpack("!H", frame[offset + 2 : offset + 4])
        offset += 4
    if ethertype in (ETHERTYPE_IPV4, ETHERTYPE_IPV6):
        return _decode_ip(frame[offset:], timestamp, length)
    if ethertype == ETHERTYPE_ARP:
        return Packet(timestamp, length, "ARP")
    return Packet(timestamp, length, f"ethertype-0x{ethertype:04x}")


def _decode_ip(data: bytes, timestamp: float, length: int) -> Packet:
    if not data:
        return Packet(timestamp, length, "truncated")
    version = data[0] >> 4
    if version == 4:
        return _decode_ipv4(data, timestamp, length)
    if version == 6:
        return _decode_ipv6(data, timestamp, length)
    return Packet(timestamp, length, "unknown-ip")


def _decode_ipv4(data: bytes, timestamp: float, length: int) -> Packet:
    if len(data) < 20:
        return Packet(timestamp, length, "truncated")
    header_len = (data[0] & 0x0F) * 4
    flags_frag = struct.unpack("!H", data[6:8])[0]
    proto = data[9]
    src = str(ipaddress.IPv4Address(data[12:16]))
    dst = str(ipaddress.IPv4Address(data[16:20]))
    # Later fragments carry no transport header, so reading ports would give garbage.
    first_fragment = (flags_frag & 0x1FFF) == 0
    payload = data[header_len:] if first_fragment else b""
    return _decode_transport(proto, payload, src, dst, timestamp, length)


def _decode_ipv6(data: bytes, timestamp: float, length: int) -> Packet:
    if len(data) < 40:
        return Packet(timestamp, length, "truncated")
    next_header = data[6]
    src = str(ipaddress.IPv6Address(data[8:24]))
    dst = str(ipaddress.IPv6Address(data[24:40]))
    # Extension headers are not walked; the README lists this as a limitation.
    return _decode_transport(next_header, data[40:], src, dst, timestamp, length)


def _decode_transport(
    proto: int, payload: bytes, src: str, dst: str, timestamp: float, length: int
) -> Packet:
    name = PROTOCOL_NAMES.get(proto, f"ip-proto-{proto}")
    if proto in (PROTO_TCP, PROTO_UDP) and len(payload) >= 4:
        src_port, dst_port = struct.unpack("!HH", payload[:4])
        flags = payload[13] if proto == PROTO_TCP and len(payload) >= 14 else None
        return Packet(timestamp, length, name, src, dst, src_port, dst_port, flags)
    return Packet(timestamp, length, name, src, dst)


def read_packets(path: str) -> Iterator[Packet]:
    with open(path, "rb") as stream:
        for header, timestamp, length, frame in iter_records(stream):
            yield decode_frame(header.linktype, frame, timestamp, length)
