import pytest

from pcap_summariser.analysis import find_flags, is_connection_attempt, summarise
from pcap_summariser.pcap import Packet, read_packets
from scripts.make_sample_pcap import (
    DNS_SERVER,
    ODD_SERVER,
    SCANNER,
    WEB_SERVER,
    WORKSTATION,
    build_sample,
)


@pytest.fixture
def sample_summary(tmp_path):
    path = tmp_path / "sample.pcap"
    path.write_bytes(build_sample())
    return summarise(read_packets(str(path)))


def syn(src: str, dst: str, port: int) -> Packet:
    return Packet(0.0, 60, "TCP", src, dst, 40000, port, 0x02)


def test_counts_packets_and_protocols(sample_summary):
    assert sample_summary.packets == 94
    assert sample_summary.protocols["TCP"] == 73
    assert sample_summary.protocols["UDP"] == 20
    assert sample_summary.protocols["ICMP"] == 1


def test_top_destination_is_web_server(sample_summary):
    assert sample_summary.destinations.most_common(1)[0][0] == WEB_SERVER


def test_ports_only_count_connection_attempts(sample_summary):
    assert sample_summary.dst_ports["tcp/443"] == 10
    assert sample_summary.dst_ports["udp/53"] == 10
    # Replies to client ports must not show up as services.
    assert not any(label.endswith("/50000") for label in sample_summary.dst_ports)


def test_duration(sample_summary):
    assert sample_summary.duration == pytest.approx(0.93)


def test_flags_scanner_and_odd_port(sample_summary):
    flags = find_flags(sample_summary)
    kinds = {(f.kind, f.subject) for f in flags}
    assert ("many-ports", SCANNER) in kinds
    assert ("uncommon-port", "tcp/4444") in kinds
    odd = next(f for f in flags if f.subject == "tcp/4444")
    assert WORKSTATION in odd.detail


def test_normal_hosts_are_not_flagged(sample_summary):
    subjects = {f.subject for f in find_flags(sample_summary)}
    assert WEB_SERVER not in subjects
    assert DNS_SERVER not in subjects
    assert ODD_SERVER not in subjects


def test_scanner_ports_are_not_listed_twice(sample_summary):
    uncommon = [f.subject for f in find_flags(sample_summary) if f.kind == "uncommon-port"]
    assert uncommon == ["tcp/4444"]


def test_threshold_is_configurable():
    packets = [syn("192.0.2.5", "198.51.100.1", port) for port in range(1000, 1005)]
    summary = summarise(packets)
    assert not [f for f in find_flags(summary, port_threshold=6) if f.kind == "many-ports"]
    assert [f for f in find_flags(summary, port_threshold=5) if f.kind == "many-ports"]


def test_ephemeral_ports_are_not_uncommon():
    summary = summarise([syn("192.0.2.5", "198.51.100.1", 50001)])
    assert not find_flags(summary)


def test_udp_reply_is_not_an_attempt():
    reply = Packet(0.0, 80, "UDP", DNS_SERVER, WORKSTATION, 53, 50000)
    request = Packet(0.0, 80, "UDP", WORKSTATION, DNS_SERVER, 50000, 53)
    assert not is_connection_attempt(reply)
    assert is_connection_attempt(request)


def test_empty_capture():
    summary = summarise([])
    assert summary.packets == 0
    assert summary.duration == 0.0
    assert find_flags(summary) == []
