"""Build a small fake capture for the tests and the demo.

All addresses come from the RFC 5737 documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24) and the MACs are locally administered,
so the file can never point at a real host.
"""

from __future__ import annotations

import argparse
import ipaddress
import struct
from dataclasses import dataclass

MAGIC_MICRO = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1

FAKE_SRC_MAC = bytes.fromhex("020000000001")
FAKE_DST_MAC = bytes.fromhex("020000000002")

TCP_SYN = 0x02
TCP_ACK = 0x10
TCP_PSH = 0x08

WORKSTATION = "192.0.2.10"
LAPTOP = "192.0.2.11"
SCANNER = "192.0.2.66"
WEB_SERVER = "198.51.100.20"
DNS_SERVER = "198.51.100.53"
ODD_SERVER = "203.0.113.99"


@dataclass(frozen=True)
class FakePacket:
    src: str
    dst: str
    proto: str  # "tcp", "udp" or "icmp"
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: int = TCP_ACK
    payload: bytes = b""


def ipv4_header(src: str, dst: str, proto: int, payload_len: int) -> bytes:
    total_len = 20 + payload_len
    # Checksum left at zero: the summariser never validates it and it keeps this short.
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, proto, 0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )


def tcp_segment(src_port: int, dst_port: int, flags: int, payload: bytes) -> bytes:
    header = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0, 5 << 4, flags, 65535, 0, 0)
    return header + payload


def udp_datagram(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def icmp_echo(payload: bytes) -> bytes:
    return struct.pack("!BBHHH", 8, 0, 0, 1, 1) + payload


def build_frame(packet: FakePacket) -> bytes:
    if packet.proto == "tcp":
        proto_num = 6
        segment = tcp_segment(packet.src_port, packet.dst_port, packet.tcp_flags, packet.payload)
    elif packet.proto == "udp":
        proto_num = 17
        segment = udp_datagram(packet.src_port, packet.dst_port, packet.payload)
    elif packet.proto == "icmp":
        proto_num = 1
        segment = icmp_echo(packet.payload)
    else:
        raise ValueError(f"unknown protocol {packet.proto!r}")
    ip = ipv4_header(packet.src, packet.dst, proto_num, len(segment))
    ethernet = FAKE_DST_MAC + FAKE_SRC_MAC + struct.pack("!H", 0x0800)
    return ethernet + ip + segment


def pcap_bytes(frames: list[bytes], start_time: int = 1_700_000_000, endian: str = "<") -> bytes:
    out = [struct.pack(endian + "IHHiIII", MAGIC_MICRO, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)]
    for index, frame in enumerate(frames):
        # Spread packets 10 ms apart so the duration line in the report is meaningful.
        ts_usec = index * 10_000
        out.append(
            struct.pack(endian + "IIII", start_time + ts_usec // 1_000_000,
                        ts_usec % 1_000_000, len(frame), len(frame))
        )
        out.append(frame)
    return b"".join(out)


def sample_packets() -> list[FakePacket]:
    """A mix of normal browsing, DNS, ping, one odd port and one port scan."""
    packets: list[FakePacket] = []
    for client, client_port in ((WORKSTATION, 50000), (LAPTOP, 50100)):
        for i in range(5):
            port = client_port + i
            packets.append(FakePacket(client, DNS_SERVER, "udp", port, 53, payload=b"q" * 30))
            packets.append(FakePacket(DNS_SERVER, client, "udp", 53, port, payload=b"a" * 60))
            packets.append(FakePacket(client, WEB_SERVER, "tcp", port, 443, TCP_SYN))
            packets.append(FakePacket(WEB_SERVER, client, "tcp", 443, port, TCP_SYN | TCP_ACK))
            packets.append(FakePacket(client, WEB_SERVER, "tcp", port, 443, TCP_PSH | TCP_ACK, b"x" * 200))
            packets.append(FakePacket(WEB_SERVER, client, "tcp", 443, port, TCP_PSH | TCP_ACK, b"y" * 900))
    packets.append(FakePacket(WORKSTATION, WEB_SERVER, "icmp", payload=b"p" * 32))
    # Something worth flagging: a workstation talking to a rarely used high port.
    for _ in range(3):
        packets.append(FakePacket(WORKSTATION, ODD_SERVER, "tcp", 51000, 4444, TCP_SYN))
    # A simple SYN scan of the first 30 ports on the web server.
    for port in range(1, 31):
        packets.append(FakePacket(SCANNER, WEB_SERVER, "tcp", 40000, port, TCP_SYN))
    return packets


def build_sample() -> bytes:
    return pcap_bytes([build_frame(p) for p in sample_packets()])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write a small fake pcap for demos and tests.")
    parser.add_argument("output", nargs="?", default="sample.pcap", help="path to write (default: sample.pcap)")
    args = parser.parse_args(argv)
    data = build_sample()
    with open(args.output, "wb") as handle:
        handle.write(data)
    print(f"wrote {len(sample_packets())} packets to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
