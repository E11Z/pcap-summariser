"""Turn a Summary into a plain text report."""

from __future__ import annotations

from collections import Counter

from .analysis import Flag, Summary


def format_report(summary: Summary, flags: list[Flag], top: int = 10) -> str:
    lines = [
        "PCAP SUMMARY",
        "============",
        f"Packets:  {summary.packets}",
        f"Bytes:    {summary.total_bytes}",
        f"Duration: {summary.duration:.2f} s",
        "",
    ]
    lines += format_table("Top source addresses", summary.sources, top, summary.packets)
    lines += format_table("Top destination addresses", summary.destinations, top, summary.packets)
    lines += format_table("Protocols", summary.protocols, top, summary.packets)
    lines += format_table(
        "Top destination ports (new TCP connections and UDP requests)",
        summary.dst_ports, top, sum(summary.dst_ports.values()),
    )
    lines += format_flags(flags)
    return "\n".join(lines)


def format_table(title: str, counts: Counter[str], top: int, total: int) -> list[str]:
    lines = [title, "-" * len(title)]
    if not counts:
        return lines + ["  (none)", ""]
    width = max(len(name) for name, _ in counts.most_common(top))
    for name, count in counts.most_common(top):
        share = 100 * count / total if total else 0.0
        lines.append(f"  {name:<{width}}  {count:>7}  {share:5.1f}%")
    return lines + [""]


def format_flags(flags: list[Flag]) -> list[str]:
    title = "Flags"
    lines = [title, "-" * len(title)]
    if not flags:
        return lines + ["  Nothing flagged."]
    for flag in flags:
        lines.append(f"  [{flag.kind}] {flag.subject}: {flag.detail}")
    return lines
