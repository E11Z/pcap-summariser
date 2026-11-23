import subprocess
import sys

from pcap_summariser.cli import main
from scripts.make_sample_pcap import SCANNER, WEB_SERVER, build_sample
from scripts.make_sample_pcap import main as make_sample_main


def write_sample(tmp_path):
    path = tmp_path / "sample.pcap"
    path.write_bytes(build_sample())
    return str(path)


def test_report_contains_sections_and_flags(tmp_path, capsys):
    assert main([write_sample(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Packets:  94" in out
    assert "Top source addresses" in out
    assert "Top destination addresses" in out
    assert "Protocols" in out
    assert "tcp/443" in out
    assert f"[many-ports] {SCANNER}" in out
    assert "[uncommon-port] tcp/4444" in out


def test_top_limits_rows(tmp_path, capsys):
    main([write_sample(tmp_path), "--top", "1"])
    out = capsys.readouterr().out
    section = out.split("Top destination addresses")[1].split("\n\n")[0]
    assert WEB_SERVER in section
    assert section.count("%") == 1


def test_missing_file_returns_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope.pcap")]) == 1
    assert "error:" in capsys.readouterr().err


def test_bad_file_returns_error(tmp_path, capsys):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"definitely not a capture file")
    assert main([str(path)]) == 1
    assert "not a pcap" in capsys.readouterr().err


def test_sample_script_writes_file(tmp_path):
    out = tmp_path / "demo.pcap"
    assert make_sample_main([str(out)]) == 0
    assert out.read_bytes() == build_sample()


def test_runs_as_module(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "pcap_summariser", write_sample(tmp_path)],
        capture_output=True, text=True, check=True,
    )
    assert "PCAP SUMMARY" in result.stdout
