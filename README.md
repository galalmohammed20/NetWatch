# NetWatch

**Offline packet capture triage for cybersecurity students and network defenders.**

NetWatch examines a local classic PCAP capture and generates a readable, standalone HTML report plus machine-readable JSON. It is an educational defensive tool, not an intrusion detection system or active network scanner.

## Features

- Classic PCAP (Ethernet) reader with bounded file and record sizes, both byte orders, and microsecond/nanosecond headers.
- IPv4 TCP, UDP, ICMP and Ethernet/ARP protocol counts; source/destination counts and directional flows.
- UDP DNS header counts (queries, responses and NXDOMAIN).
- Transparent configurable heuristics: TCP SYN packets with no observed matching response, distinct destination ports on TCP SYNs, DNS NXDOMAIN responses.
- Offline HTML dashboard with local CSS, JSON output, and no network calls or dependencies.
- Synthetic demo capture and automated unit/integration tests.

## Local web dashboard (v1.1.0)

No installation or internet connection is required. From the repository folder:

```bash
python -m netwatch.web
```

Open **http://127.0.0.1:8765/** in your browser. Keep the terminal open while using the dashboard. Click **Load demo capture** for the synthetic example, or choose a classic Ethernet PCAP and **Analyze capture**. Explore Overview, Network traffic, Security indicators, and Export & methodology. Thresholds can be adjusted before analysis. Reports download as HTML and JSON. Use Ctrl+C in the terminal to stop the server; if the port is busy, use `python -m netwatch.web --port 8766` and open the printed URL.

The server binds to IPv4 loopback only, checks the request Host, Origin and per-session token, and does not send information to a remote service. It is for single-user local use, not public deployment. Uploads are temporary and cleared once analysis ends; exported reports are sensitive. The browser retains the current report in memory until the tab is refreshed or closed.

## CLI quick start

Requires Python 3.10+; no pip dependencies. Tested with Python 3.12.16 on Linux. The v1.0.0 CLI demo was also run successfully by GALAL on Windows / Python 3.14.0. The new web version has not yet been tested on Windows.

1. Download or clone this repository into a local folder.
2. Open a terminal in that folder.
3. Run the included synthetic example:

```bash
python -m netwatch examples/synthetic-demo.pcap -o my-demo-report
```

On Windows, if `python` is not on PATH, try `py -3 -m netwatch examples/synthetic-demo.pcap -o my-demo-report`.

Open `my-demo-report/report.html` in your browser. The accompanying `report.json` contains the same measurements and explicit limitations.

[View the sample report](examples/demo-report/report.html) · [Sample JSON](examples/demo-report/report.json)

## Example

The bundled synthetic demo contains 26 frames: 13 TCP, 12 UDP, and one malformed Ethernet frame. Default settings flag three review indicators (10 unmatched TCP SYN packets, 10 distinct TCP SYN destination ports, and five NXDOMAIN responses). These numbers are generated and tested locally; they are not evidence of a real intrusion. The demo uses documentation-range IP addresses and manually constructed packet headers (checksums are not populated). No packets were transmitted.

To inspect your own authorized capture:

```bash
python -m netwatch /path/to/capture.pcap -o report-01 \
  --syn-threshold 20 --port-threshold 12 --nxdomain-threshold 10
```

Use a fresh output directory per run; existing reports will not be silently overwritten. In Wireshark, use **File → Save As** and choose classic pcap (not pcapng). This release does not parse PCAPNG, non-Ethernet link types, or IPv6 transport headers.

## Architecture

```mermaid
flowchart LR
  A[Local classic PCAP] --> B[Bounded PCAP reader]
  B --> C[Ethernet and IPv4 parser]
  C --> D[Metadata and flow aggregation]
  D --> E[Configurable heuristic rules]
  D --> F[Report generator]
  E --> F
  F --> J[JSON]
  F --> H[Static HTML]
```

| Module | Responsibility |
|---|---|
| `netwatch/pcap.py` | Validate and stream bounded classic pcap records |
| `netwatch/analyzer.py` | Decode supported metadata and aggregate flows |
| `netwatch/report.py` | Produce escaped, local HTML and JSON reports |
| `netwatch/__main__.py` | Provide CLI, option validation and readable errors |
| `netwatch/web.py` & `web_assets/` | Loopback HTTP server and interactive dashboard |
| `examples/` | Reproducible synthetic capture and sample output |
| `tests/` | Unit, boundary and CLI integration tests |

## Security and privacy

- NetWatch never scans or contacts hosts; packet bytes are read from local files only.
- Analyze captures only where you have authorization. Real reports contain sensitive IP and connection metadata: do not commit them to public source control.
- The parser caps input size at 64 MiB and packet records at 1 MiB, with a configurable total packet limit.
- Output HTML escapes dynamic strings, includes a restrictive Content Security Policy, and needs no external scripts, fonts, or services.
- A heuristic is not a verdict. A partial/asymmetric capture, retransmissions, legitimate network activity, and the monitoring location may all affect counts. SYN matching is directional only; it does not validate TCP sequence numbers or reconstruct connections. Thresholds are capture-wide, not rates. DNS parsing covers only the fixed UDP header; no domain names or application payloads are written to reports.
- See [Threat model and limitations](docs/THREAT_MODEL.md).

## Run the tests

```bash
python -m unittest discover -v
```

Tests cover the synthetic scenario, malformed/truncated inputs, byte order, timestamp variants, unsafe output strings, output overwrite prevention, VLAN, fragments, packet limit, DNS and TCP handling, and CLI success/failure. The web HTTP API and local security checks are also tested. Optional JavaScript smoke test: `node tests/web_smoke.js` (Node.js is not needed to run NetWatch). See [verification results](docs/TEST_RESULTS.md).

## Roadmap

- PCAPNG and IPv6 metadata parsing.
- Time-windowed indicator thresholds and capture quality checks.
- Additional protocol-level validation and anonymized-export mode.
- More test fixtures and cross-platform verification.

This release is a standalone educational prototype. It should not be used as the sole basis for operational security decisions.

## Continuous integration

A GitHub Actions workflow is included for Python 3.10 and 3.12 on Linux and Windows. It has not been run on GitHub yet. Review it before enabling Actions in your repository. See [GitHub's Python testing guide](https://docs.github.com/en/actions/tutorials/build-and-test-code/python), [checkout](https://github.com/actions/checkout), and [setup-python](https://github.com/actions/setup-python).

No distribution license has been selected for this draft; choose the intended license before publishing.
