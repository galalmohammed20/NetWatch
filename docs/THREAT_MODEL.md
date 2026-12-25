# Threat model

## Scope

A local user supplies a classic Ethernet PCAP file and chooses a local report destination. The input file may be invalid, incomplete, or unusually large. NetWatch is a passive metadata reader; it has no active network features and does not execute content from a capture.

## Assets

- Availability of the local analysis process.
- Integrity of the generated report.
- Confidentiality of capture metadata.
- Integrity of existing output files.

| Potential problem | Control | Residual limitation |
|---|---|---|
| Truncated or malformed capture | Bounds checks for file, records and supported headers | Not a full specification validator or fuzz-tested parser |
| Excessive input | 64 MiB input cap, 1 MiB record cap, packet-count cap | Very large flows or multiple repeated runs can still consume resources |
| HTML injection through file names | Escaped text, no scripts, restrictive CSP | Opening real reports may reveal network metadata to a viewer |
| Overwriting earlier results | Exclusive file creation and explicit refusal | A failure between writes may leave partial output; use a fresh folder |
| Incorrect inference about network attacks | Transparent heuristics and explicit limitations | No stream reassembly, time-window correlation, or ground-truth attack identification |

## Authorized usage

Only analyze synthetic or authorized captures. Do not publish private captures, user credentials, or real report metadata. Review outputs before distributing them. Never interpret an indicator alone as a confirmed incident.


## Local web interface (v1.1.0)

- Binds only to 127.0.0.1; rejects other Host values, cross-origin POSTs, and missing/invalid per-process request token. No CORS allowance.
- The UI uses textContent for dynamic values. The HTML export escapes capture labels. No external scripts or services; restrictive Content Security Policy.
- Allowlisted routes, bounded uploads, parser limits, and anonymous temporary filenames. No upload or report persistence on the server after processing.
- The server is not hardened against local malicious processes, concurrent resource abuse, or deployment on public networks. Do not forward its port or expose it through a tunnel. The browser holds the report, and exported files persist until the user removes them.
