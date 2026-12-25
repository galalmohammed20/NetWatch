# NetWatch v1.1.0 | Verification report

**Date:** 2026-12-25  
**Scope:** synthetic classic Ethernet PCAP; no live network or production capture.

## Executed verification

| Environment | Verification | Result |
|---|---|---|
| Linux, Python 3.12.16 | Python test suite (CLI, parsing, reporting, HTTP API and security checks) | 26 passed |
| Windows, Python 3.14.0 | Python test suite | 26 passed in 0.951 s |
| Windows browser | Local web server, synthetic demo, overview rendering | 26 packets, 3 indicators; visual confirmation |
| Node.js 24.24.0 | JavaScript syntax and DOM-contract smoke test | Passed |
| Linux | ZIP extraction and repeat tests; wheel build | Passed |

To reproduce:

```bash
python -m unittest discover -v
python -m netwatch.web
```

Open http://127.0.0.1:8765/ and load the demo capture.

## Expected and observed demo results

| Measurement | Expected | Observed |
|---|---:|---:|
| Captured frames | 26 | 26 |
| TCP | 13 | 13 |
| UDP | 12 | 12 |
| Malformed frame | 1 | 1 |
| Wire bytes | 1,574 | 1,574 |
| DNS queries/responses | 6/6 | 6/6 |
| DNS NXDOMAIN responses | 5 | 5 |
| TCP initial SYNs | 11 | 11 |
| Unmatched TCP SYNs | 10 | 10 |
| Review indicators | 3 | 3 |

## Coverage

- Classic PCAP format validation, timestamp resolution, byte order and record bounds.
- TCP and UDP metadata, VLAN tags, fragments and malformed inputs.
- CLI end-to-end operation, output escaping and output overwrite refusal.
- HTTP route allowlist, loopback binding, origin/token/host restrictions, file upload, threshold changes, size checks and bad input.
- JavaScript logic: demo rendering, navigation, filters, export content and failed-analysis retention.

## Remaining verification

The Windows manual check confirmed local server startup and overview rendering with the bundled demo. Download behavior and every interactive control have not been tested end-to-end in an actual browser. There is no claim of production detection accuracy, exhaustive fuzz testing, macOS execution, or a completed GitHub-hosted CI run. Heuristic signals require independent review and are not evidence of compromise.

[Return to project](../README.md)
