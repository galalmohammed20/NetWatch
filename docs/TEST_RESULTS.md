# Verification results

**Date:** 2026-12-25  
**Environment:** Linux, Python 3.12.16.  
**Dataset:** local, synthetic PCAP constructed by examples/make_demo.py; no external hosts or real traffic.

## Executed tests

`python -m unittest discover -v`

**18 tests passed, 0 failures, 0 errors.** Includes unit and subprocess end-to-end CLI tests.

## Executed entry-point demo

`python -m netwatch examples/synthetic-demo.pcap --output examples/demo-report`

| Measurement | Expected | Observed |
|---|---:|---:|
| Captured frames | 26 | 26 |
| TCP | 13 | 13 |
| UDP | 12 | 12 |
| Malformed frame | 1 | 1 |
| DNS queries/responses | 6/6 | 6/6 |
| DNS NXDOMAIN responses | 5 | 5 |
| TCP initial SYN packets | 11 | 11 |
| Unmatched TCP SYN packets | 10 | 10 |
| Heuristic indicators | 3 | 3 |

The command exited successfully and created both HTML and JSON reports. All counts above were asserted in automated tests.

## Not tested

- Real production captures and live networks.
- Windows or macOS execution on actual systems.
- PCAPNG, IPv6 transport decoding, IP reassembly, TCP stream reassembly.
- Exhaustive parser fuzzing, capture integrity/checksum validation, or operational detection accuracy.
- Production security certification.

These results establish behavior on the described tests only.
- Visual browser rendering: the local Chromium executable was unavailable; the HTML markup and escaping were tested, but no screenshot or viewport result is claimed.
- GitHub-hosted CI: configuration provided but has not been executed.
- Packaging: `python -m pip wheel --no-deps --no-build-isolation --no-index .` completed successfully using local build tooling.


## v1.1.0 local web dashboard

**Linux / Python 3.12.16:** 26 Python unit and integration tests passed (18 existing + 8 web HTTP tests). These exercise loopback binding, routes, origin/token/host restrictions, demo and actual file upload, escaped names, invalid data, limits, and configurable thresholds.

**Node.js:** JavaScript syntax check and DOM-contract smoke test passed (demo rendering logic, navigation, flow/indicator filters, file upload, export blob creation and failed-analysis retention).

**Browser verification:** Attempted Chromium and cloud browser rendering, but the local Chromium executable was missing and the isolated browser could not connect to the local server. Actual layout, browser download handling, and Windows web execution still require confirmation. This is not a browser E2E test pass.

**Previous v1.0.0 Windows confirmation:** GALAL ran the CLI using Python 3.14.0 and opened the generated report, confirming 26 packets and three indicators. This does not verify the new web interface.

## Windows verification (2026-12-25)
Python 3.14.0: 26 tests passed. Local browser dashboard displayed 26 packets and 3 indicators.
