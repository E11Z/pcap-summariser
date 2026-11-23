# pcap-summariser

Reads a classic `.pcap` network capture using nothing but Python's `struct` module and prints a plain text summary of who talked to whom, over what, and which traffic looks worth a second look, such as rare ports or a host probing many ports.

## How it works
1. **Read the file header.** The first 4 bytes of a pcap are a "magic number". Reading it both ways round tells us the byte order of the machine that captured the traffic and whether timestamps are in microseconds or nanoseconds. pcapng files are detected and refused with a hint on how to convert them.
2. **Walk the packet records.** Each packet has a 16 byte record header (timestamp, captured length, original length) followed by the raw bytes. If the file was cut off mid-packet, the tool keeps everything it read up to that point instead of crashing.
3. **Decode the layers.** For each packet it unpacks the Ethernet header (skipping VLAN tags), then IPv4 or IPv6 for the addresses and protocol, then the first 4 bytes of TCP or UDP for the ports, plus the TCP flags byte. ARP and other non-IP frames are counted by type.
4. **Count.** Source addresses, destination addresses and protocols are counted over every packet.
5. **Count connection attempts separately.** Destination ports are only counted for packets that *start* a conversation: a TCP SYN without ACK, or a UDP packet that is not a server reply (a reply goes from a well-known port below 1024 to a high port).
6. **Flag.**
   - **uncommon-port**: a connection attempt to a port that is not on a short list of everyday services (web, DNS, mail, SSH, SMB, RDP, databases...) and is below the ephemeral range (32768 by default).
   - **many-ports**: a source that attempted connections to at least 20 different destination ports (configurable).
7. **Print** a plain text report with counts and percentages.

### Design choices
- **Standard library only.** Parsing the bytes by hand with `struct` makes every offset visible, which is the point of an educational tool, and means it runs anywhere Python does.
- **Only count connection attempts for ports.** If every packet counted, a busy web server answering 50 clients would "contact" 50 different client ports and look exactly like a port scanner. Counting only the opening packet of each conversation removes that false alarm.
- **Ignore the ephemeral range for uncommon ports.** Operating systems pick random high ports for the client side of a connection. Flagging those would bury the real findings in noise.
- **Do not repeat a scanner's ports.** If a host already has a many-ports flag, the individual odd ports it hit are not listed again as uncommon ports. Other hosts using the same odd port are still reported.
- **Flags mean "look here", not "this is bad".** Port 4444 might be malware or might be a developer's test server. The tool points a human at it; it does not judge.
- **Fake data generated at runtime.** `scripts/make_sample_pcap.py` builds the sample capture byte by byte using the RFC 5737 documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and locally administered MAC addresses, so no real host or person ever appears. `*.pcap` is in `.gitignore` so generated files never get committed.

### Layout
    pcap_summariser/pcap.py      reading the file and decoding headers
    pcap_summariser/analysis.py  counters and flag rules
    pcap_summariser/report.py    plain text output
    pcap_summariser/cli.py       command line options
    scripts/make_sample_pcap.py  fake capture generator
    tests/                       pytest suite

## Install
    git clone <repo-url>
    cd pcap-summariser
    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt

## Usage
    # build the fake demo capture (94 packets)
    .venv/bin/python scripts/make_sample_pcap.py sample.pcap

    # summarise it
    .venv/bin/python -m pcap_summariser sample.pcap

    # options
    .venv/bin/python -m pcap_summariser --help
    .venv/bin/python -m pcap_summariser sample.pcap --top 5 --port-threshold 10

| Option | Default | Meaning |
| --- | --- | --- |
| `--top N` | 10 | rows shown per table |
| `--port-threshold N` | 20 | distinct destination ports before a source is flagged |
| `--ephemeral-start N` | 32768 | ports at or above this are never called uncommon |

## Example output
Run against the generated sample, which contains normal DNS and HTTPS traffic from two clients, one ping, three connection attempts to port 4444 and a SYN scan of ports 1 to 30:

    PCAP SUMMARY
    ============
    Packets:  94
    Bytes:    16756
    Duration: 0.93 s

    Top source addresses
    --------------------
      192.0.2.66          30   31.9%
      198.51.100.20       20   21.3%
      192.0.2.10          19   20.2%
      192.0.2.11          15   16.0%
      198.51.100.53       10   10.6%

    Top destination addresses
    -------------------------
      198.51.100.20       51   54.3%
      192.0.2.10          15   16.0%
      192.0.2.11          15   16.0%
      198.51.100.53       10   10.6%
      203.0.113.99         3    3.2%

    Protocols
    ---------
      TCP        73   77.7%
      UDP        20   21.3%
      ICMP        1    1.1%

    Top destination ports (new TCP connections and UDP requests)
    ------------------------------------------------------------
      udp/53         10   18.9%
      tcp/443        10   18.9%
      tcp/4444        3    5.7%
      tcp/1           1    1.9%
      tcp/2           1    1.9%
      tcp/3           1    1.9%
      tcp/4           1    1.9%
      tcp/5           1    1.9%
      tcp/6           1    1.9%
      tcp/7           1    1.9%

    Flags
    -----
      [uncommon-port] tcp/4444: 3 attempt(s) from 192.0.2.10
      [many-ports] 192.0.2.66: contacted 30 different destination ports

## Tests
    .venv/bin/python -m pytest

The tests build their captures in a temporary directory from the same generator, so nothing generated is stored in the repo. They cover both byte orders, pcapng and garbage rejection, truncated packets and files, VLAN tags, ARP, the connection-attempt logic, both flag rules and the CLI.

## What I learned
- A pcap file is just a 24 byte header followed by `[16 byte record header + raw frame]` repeated, and the magic number is how you work out the byte order.
- Network headers are big-endian ("network byte order", `!` in `struct`), but the pcap headers themselves use whatever order the capturing machine used.
- Counting packets naively makes servers look like scanners because replies go to random client ports. Looking at TCP flags to find the *first* packet of a connection fixes that.
- IPv4 fragments after the first one carry no TCP/UDP header, so reading "ports" from them would produce nonsense.
- Good detection output separates signal from noise: hiding a scanner's 30 individual odd ports behind one many-ports flag makes the report much easier to read.

## Limitations
- Classic pcap only. pcapng must be converted first (`editcap -F pcap in.pcapng out.pcap`).
- Link types: Ethernet and raw IP only. Others such as Linux cooked capture are counted but not decoded.
- IPv6 extension headers are not walked, so traffic behind them shows as its extension header protocol number.
- TCP port counts depend on seeing the SYN. A capture that starts in the middle of a connection will not count that connection's port.
- The UDP reply heuristic (well-known port to high port) can miss replies from servers on high ports.
- The whole analysis is in-memory counters. Fine for lab captures, not designed for multi-gigabyte files.
- No checksum validation and no payload inspection.

## Disclaimer
For educational use on systems you own or have permission to test. Only analyse captures you created or are authorised to inspect.
