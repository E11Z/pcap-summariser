"""Command line entry point: python -m pcap_summariser capture.pcap"""

from __future__ import annotations

import argparse
import sys

from .analysis import DEFAULT_EPHEMERAL_START, DEFAULT_PORT_THRESHOLD, find_flags, summarise
from .pcap import PcapError, read_packets
from .report import format_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap_summariser",
        description="Summarise a classic .pcap capture and flag unusual traffic.",
    )
    parser.add_argument("pcap", help="path to a classic libpcap file (not pcapng)")
    parser.add_argument("--top", type=int, default=10, help="rows per table (default: 10)")
    parser.add_argument(
        "--port-threshold", type=int, default=DEFAULT_PORT_THRESHOLD,
        help=f"flag hosts that contact at least this many ports (default: {DEFAULT_PORT_THRESHOLD})",
    )
    parser.add_argument(
        "--ephemeral-start", type=int, default=DEFAULT_EPHEMERAL_START,
        help=f"ports at or above this are never called uncommon (default: {DEFAULT_EPHEMERAL_START})",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        summary = summarise(read_packets(args.pcap), args.ephemeral_start)
    except (OSError, PcapError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(format_report(summary, find_flags(summary, args.port_threshold), args.top))
    return 0
