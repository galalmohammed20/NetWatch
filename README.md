# NetWatch

**Privacy-first packet capture analysis for network security and SOC learning.**

`Python 3.10+` · `Offline-first` · `26 automated tests passing` · `MIT License`

NetWatch turns classic Ethernet PCAP files into an interactive local security dashboard and portable HTML/JSON reports. It helps a student or analyst understand network traffic, identify review-worthy patterns, and document findings without uploading packet captures to a cloud service.

![NetWatch dashboard showing the synthetic capture analysis](docs/dashboard.png)

## Demo in 60 seconds

1. Download or clone this repository and open its folder in a terminal.
2. Run the local web application:

   ```bash
   python -m netwatch.web
   ```

3. Visit **http://127.0.0.1:8765/** and click **Load demo capture**.
4. Explore **Network traffic**, **Security indicators**, and **Export & methodology**.

Python 3.10+ is required. No third-party Python packages, API keys, or internet connection are needed. Press Ctrl+C in the terminal to stop the server. If the default port is busy, use `python -m netwatch.web --port 8766`.

[Sample HTML report](examples/demo-report/report.html) · [Sample JSON report](examples/demo-report/report.json) · [Test evidence](docs/TEST_RESULTS.md) · [Threat model](docs/THREAT_MODEL.md)

## Key capabilities

| Capability | What it demonstrates |
|---|---|
| Offline PCAP analysis | Bounded binary parsing of classic Ethernet captures and IPv4 TCP, UDP, ICMP and ARP metadata |
| Interactive dashboard | Protocol distribution, packet counts, top hosts, directional flows, and searchable findings |
| Explainable indicators | Configurable thresholds for unmatched TCP SYNs, distinct TCP destination ports, and UDP DNS NXDOMAIN responses |
| Portable reports | Standalone HTML and structured JSON for documentation or downstream analysis |
| Secure local operation | Loopback-only server, request-origin and token validation, temporary capture processing, and escaped report content |
| Automated testing | Parser, analyzer, CLI, HTTP integration, and JavaScript logic checks |

## Reproducible results

The included synthetic capture uses documentation-range IP addresses and contains 26 frames. No live network traffic was generated or collected for this demo.

| Measurement | Verified result |
|---|---:|
| Total frames | 26 |
| TCP / UDP / malformed | 13 / 12 / 1 |
| Wire bytes | 1,574 |
| Capture duration | 25 seconds |
| Unmatched TCP SYN packets | 10 |
| Distinct TCP SYN destination ports for one host pair | 10 |
| UDP DNS NXDOMAIN responses | 5 |
| Threshold-based review indicators | 3 |

These indicators are investigation leads, not proof of a successful attack. Missing traffic, capture position and legitimate activity may affect the results.

## Architecture

```mermaid
flowchart LR
    A[Local PCAP file] --> B[Bounded binary parser]
    B --> C[Ethernet and IPv4 metadata]
    C --> D[Network aggregation]
    D --> E[Heuristic evaluation]
    E --> F[Structured report]
    F --> G[Local web dashboard]
    F --> H[HTML and JSON export]
    F --> I[CLI output]
```

| Component | Responsibility |
|---|---|
| `netwatch/pcap.py` | Validate PCAP headers and stream bounded packet records |
| `netwatch/analyzer.py` | Parse supported metadata, aggregate flows and evaluate heuristic thresholds |
| `netwatch/report.py` | Generate escaped HTML and JSON reports |
| `netwatch/web.py` | Serve the loopback-only dashboard and validate analysis requests |
| `netwatch/web_assets/` | Responsive interface built with HTML, CSS and JavaScript |
| `netwatch/__main__.py` | Command-line workflow |
| `examples/` | Synthetic data generator and reproducible demonstration |
| `tests/` | Automated verification |

### Command-line workflow

```bash
python -m netwatch examples/synthetic-demo.pcap -o my-demo-report
```

For an authorized capture, substitute its local path. Use a new output directory for each run. The CLI also supports `--syn-threshold`, `--port-threshold`, `--nxdomain-threshold`, and `--max-packets`. Run `python -m netwatch --help` for details.

## Testing and verification

```bash
python -m unittest discover -v
```

**26 of 26 Python tests passed** on Linux with Python 3.12.16 and on Windows with Python 3.14.0. The local browser dashboard was also verified on Windows using the synthetic demo. An optional JavaScript DOM-contract smoke test passed under Node.js:

```bash
node tests/web_smoke.js
```

The GitHub Actions workflow is included for Linux/Windows with Python 3.10 and 3.12; check its actual run status in the Actions tab. The JavaScript smoke test does not replace browser end-to-end tests.

## Security, privacy and limitations

- Analyze only captures that you are authorized to inspect. Reports may contain sensitive network metadata.
- The local server binds to `127.0.0.1` only. Do not expose it to public networks or forward its port.
- Inputs are limited to 64 MiB; the web dashboard supports at most 200,000 packets per analysis. Uploads are stored temporarily during processing.
- Supports classic Ethernet PCAP, not PCAPNG, IPv6 transport decoding, encrypted-payload inspection, or TCP stream reassembly.
- Detection rules are capture-wide heuristics, not time-windowed rates or production IDS signatures.
- No active scanning, live packet capture, credential extraction, or network attacks are performed.

If using Wireshark, save an authorized capture in classic PCAP format rather than PCAPNG.

## Roadmap

- PCAPNG support and IPv6 metadata decoding.
- Time-windowed indicators and capture-quality checks.
- Anonymized export and richer protocol validation.
- Additional browser and cross-platform regression tests.

## Project context

A cybersecurity learning and portfolio project by GALAL, built with AI-assisted implementation and hands-on Windows validation. The objective is to understand packet parsing, defensive analytics, secure local interfaces, and reproducible testing.

Licensed under the [MIT License](LICENSE).
