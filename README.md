# Network Incident Replay

An offline network troubleshooting demo. Compare a healthy packet capture with an incident capture and generate a self-contained HTML timeline, a shareable SVG, and a machine-readable JSON summary.

![Example timeline for the synthetic baseline and incident captures](examples/timeline.svg)

## Quick start

Requires Python 3.9 or newer. No packages, packet-capture privileges, or internet connection are required. On Windows, use `py -3` in place of `python` if needed.

```sh
python replay.py fixtures/baseline.pcap fixtures/incident.pcapng --out report
```

Open `report/report.html` in a browser. The generated report is entirely local. The bundle includes a precomputed example in `examples/report.html`.

## What the example shows

| Synthetic lab capture | Matched DNS answer | Possible TCP retransmissions |
|---|---:|---:|
| Baseline | 24 ms | 0 |
| Incident | 230 ms | 1 |

The incident has a slower DNS answer and a repeated TCP payload sequence range, two separate signals. The repeat appears later than the DNS answer. Neither signal, on its own, proves a root cause. The sample captures use documentation IP ranges and the reserved `.example` suffix, not production traffic. The fixture generator writes files and never sends packets.

## Analyze your own captures

```sh
python replay.py good.pcapng incident.pcapng --slow-dns-ms 150 --out comparison
```

Use captures whose collection and analysis you are authorized to perform. A generated report omits IP addresses, ports, domain names, MAC addresses, payloads, and capture filenames. Raw captures can still contain private information; keep them local and **do not commit them to a public repository**. All network inputs are recorded files; the tool does not send, receive, replay packets on the wire, or make network requests.

### What gets measured

- **DNS latency:** An IPv4 UDP request to port 53 is matched to its response using the reversed endpoints, transaction ID, and question. A repeated request with the same key keeps the first observed timestamp. Slow responses meet or exceed the configured threshold (default 100 ms). The report includes the median, nearest-rank p95, and coverage counters. An unmatched query is not proof of a timeout.
- **Possible TCP retransmission:** A repeated TCP data sequence range (same direction, starting sequence number, and payload length) is flagged when observed within five seconds in the same tracked connection. Sub-2 ms repeats are counted separately as possible capture duplicates rather than flagged. This is a conservative teaching heuristic, not Wireshark's TCP analysis engine. It does not reconstruct streams or assess ACK/SACK history or partially overlapping retransmissions.
- **Scope:** Classic pcap, or pcapng Enhanced Packet Blocks with interface timestamps; Ethernet and raw IPv4 inputs. IPv6, fragmented IPv4, non-supported link layers, encrypted DNS, DNS over TCP, and untimed Simple Packet Blocks are not analyzed. A capture that observes no matching traffic is not evidence that the network is healthy. Each timeline starts at its own first timestamp, not at a shared wall-clock time. Limits: 256 MiB or 400,000 frames per capture. The JSON retains up to 4,000 timeline events per capture; the SVG shows up to 1,200 and the HTML table up to 120.

The pcapng reader follows the Section Header, Interface Description and Enhanced Packet Block layouts in the [IETF pcapng Internet-Draft](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/06/). You can inspect the fixtures in Wireshark to compare the report's clues with the underlying packet timestamps.

## Reproduce the sample and run tests

```sh
python make_fixtures.py
python -m unittest -v
python replay.py fixtures/baseline.pcap fixtures/incident.pcapng --out examples
```

- `capture.py`: capture readers with bounded record lengths and timestamp normalization.
- `analyze.py`: protocol parsing, query/response matching, and repeated sequence detection.
- `replay.py`: CLI, report generation, and visual timeline.
- `make_fixtures.py` / `test_replay.py`: deterministic synthetic captures and regression tests.
