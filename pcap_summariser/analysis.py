"""Count what is in a capture and flag patterns worth a closer look."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable

from .pcap import Packet

# Ports that are normal on most networks. Anything outside this list (and below
# the ephemeral range) is reported, not because it is bad, but because a human
# should know why it is there.
COMMON_PORTS = {
    20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 137, 138, 139, 143, 161,
    389, 443, 445, 465, 514, 587, 636, 853, 993, 995, 1433, 1900, 3306,
    3389, 5353, 5432, 8080, 8443,
}

# Linux uses 32768+ and Windows/macOS 49152+ for client-side ports. Traffic to
# these is almost always a reply, so flagging it would bury real findings.
DEFAULT_EPHEMERAL_START = 32768
DEFAULT_PORT_THRESHOLD = 20


@dataclass
class Summary:
    packets: int = 0
    total_bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    sources: Counter[str] = field(default_factory=Counter)
    destinations: Counter[str] = field(default_factory=Counter)
    protocols: Counter[str] = field(default_factory=Counter)
    dst_ports: Counter[str] = field(default_factory=Counter)
    ports_by_source: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    uncommon_ports: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return self.last_ts - self.first_ts


@dataclass(frozen=True)
class Flag:
    kind: str
    subject: str
    detail: str


def is_connection_attempt(packet: Packet) -> bool:
    """True for packets that open a conversation rather than answer one.

    Counting every packet would make busy servers look like scanners, because
    their replies go to many different client ports.
    """
    if packet.protocol == "TCP":
        return packet.is_tcp_syn
    if packet.protocol == "UDP" and packet.src_port is not None and packet.dst_port is not None:
        # A well-known source port talking to a high port is a server replying.
        return not (packet.src_port < 1024 <= packet.dst_port)
    return False


def summarise(
    packets: Iterable[Packet], ephemeral_start: int = DEFAULT_EPHEMERAL_START
) -> Summary:
    summary = Summary()
    for packet in packets:
        _count_packet(summary, packet, ephemeral_start)
    return summary


def _count_packet(summary: Summary, packet: Packet, ephemeral_start: int) -> None:
    summary.packets += 1
    summary.total_bytes += packet.length
    if summary.first_ts is None or packet.timestamp < summary.first_ts:
        summary.first_ts = packet.timestamp
    if summary.last_ts is None or packet.timestamp > summary.last_ts:
        summary.last_ts = packet.timestamp
    summary.protocols[packet.protocol] += 1
    if packet.src:
        summary.sources[packet.src] += 1
    if packet.dst:
        summary.destinations[packet.dst] += 1
    if packet.dst_port is None or packet.src is None or not is_connection_attempt(packet):
        return
    port_label = f"{packet.protocol.lower()}/{packet.dst_port}"
    summary.dst_ports[port_label] += 1
    summary.ports_by_source[packet.src].add(port_label)
    if packet.dst_port not in COMMON_PORTS and packet.dst_port < ephemeral_start:
        summary.uncommon_ports[port_label].add(packet.src)


def find_flags(summary: Summary, port_threshold: int = DEFAULT_PORT_THRESHOLD) -> list[Flag]:
    return uncommon_port_flags(summary, port_threshold) + many_port_flags(summary, port_threshold)


def many_port_flags(summary: Summary, port_threshold: int) -> list[Flag]:
    flags = []
    for source, ports in sorted(summary.ports_by_source.items(), key=lambda item: -len(item[1])):
        if len(ports) >= port_threshold:
            flags.append(Flag("many-ports", source, f"contacted {len(ports)} different destination ports"))
    return flags


def uncommon_port_flags(summary: Summary, port_threshold: int) -> list[Flag]:
    # Ports touched only by a scanner are already covered by its many-ports
    # flag; listing all of them again would drown out the interesting ones.
    scanners = {f.subject for f in many_port_flags(summary, port_threshold)}
    flags = []
    for port, sources in sorted(summary.uncommon_ports.items(), key=_port_sort_key):
        if sources <= scanners:
            continue
        hosts = ", ".join(sorted(sources - scanners))
        flags.append(Flag("uncommon-port", port, f"{summary.dst_ports[port]} attempt(s) from {hosts}"))
    return flags


def _port_sort_key(item: tuple[str, set[str]]) -> tuple[str, int]:
    proto, _, number = item[0].partition("/")
    return proto, int(number)
