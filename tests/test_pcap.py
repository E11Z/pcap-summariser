import io
import struct

import pytest

from pcap_summariser.pcap import (
    PcapError,
    decode_frame,
    iter_records,
    read_global_header,
    read_packets,
)
from scripts.make_sample_pcap import (
    TCP_ACK,
    TCP_SYN,
    FakePacket,
    build_frame,
    build_sample,
    pcap_bytes,
    sample_packets,
)


def test_reads_little_endian_header():
    header = read_global_header(pcap_bytes([]))
    assert header.endian == "<"
    assert header.linktype == 1
    assert header.version == (2, 4)


def test_reads_big_endian_header():
    header = read_global_header(pcap_bytes([], endian=">"))
    assert header.endian == ">"
    assert header.linktype == 1


def test_rejects_pcapng():
    data = struct.pack("<I", 0x0A0D0D0A) + b"\x00" * 20
    with pytest.raises(PcapError, match="pcapng"):
        read_global_header(data)


def test_rejects_garbage():
    with pytest.raises(PcapError):
        read_global_header(b"not a pcap file at all!!")


def test_rejects_short_file():
    with pytest.raises(PcapError):
        read_global_header(b"\xd4\xc3")


def test_decodes_tcp_syn():
    frame = build_frame(FakePacket("192.0.2.1", "198.51.100.2", "tcp", 1234, 80, TCP_SYN))
    packet = decode_frame(1, frame, 0.0, len(frame))
    assert packet.protocol == "TCP"
    assert (packet.src, packet.dst) == ("192.0.2.1", "198.51.100.2")
    assert (packet.src_port, packet.dst_port) == (1234, 80)
    assert packet.is_tcp_syn


def test_syn_ack_is_not_a_new_connection():
    frame = build_frame(FakePacket("192.0.2.1", "198.51.100.2", "tcp", 80, 1234, TCP_SYN | TCP_ACK))
    assert not decode_frame(1, frame, 0.0, len(frame)).is_tcp_syn


def test_decodes_udp_and_icmp():
    udp = build_frame(FakePacket("192.0.2.1", "198.51.100.53", "udp", 5000, 53))
    icmp = build_frame(FakePacket("192.0.2.1", "198.51.100.53", "icmp"))
    assert decode_frame(1, udp, 0.0, len(udp)).dst_port == 53
    icmp_packet = decode_frame(1, icmp, 0.0, len(icmp))
    assert icmp_packet.protocol == "ICMP"
    assert icmp_packet.dst_port is None


def test_truncated_frame_does_not_crash():
    assert decode_frame(1, b"\x00" * 5, 0.0, 5).protocol == "truncated"


def test_arp_is_recognised():
    frame = b"\xff" * 6 + b"\x02" * 6 + struct.pack("!H", 0x0806) + b"\x00" * 28
    assert decode_frame(1, frame, 0.0, len(frame)).protocol == "ARP"


def test_vlan_tag_is_skipped():
    plain = build_frame(FakePacket("192.0.2.1", "198.51.100.2", "udp", 1, 2))
    tagged = plain[:12] + struct.pack("!HH", 0x8100, 10) + plain[12:]
    assert decode_frame(1, tagged, 0.0, len(tagged)).protocol == "UDP"


def test_truncated_file_keeps_complete_records():
    data = build_sample()
    records = list(iter_records(io.BytesIO(data[:-10])))
    assert len(records) == len(sample_packets()) - 1


def test_read_packets_from_disk(tmp_path):
    path = tmp_path / "sample.pcap"
    path.write_bytes(build_sample())
    packets = list(read_packets(str(path)))
    assert len(packets) == len(sample_packets())
    assert packets[1].timestamp > packets[0].timestamp
