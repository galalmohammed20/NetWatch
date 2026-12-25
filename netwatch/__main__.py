"""Command-line entry point for offline analysis."""
import argparse
from pathlib import Path
import sys
from . import __version__
from .analyzer import analyze, Config
from .pcap import CaptureError
from .report import write_reports


def main(argv=None):
    parser = argparse.ArgumentParser(description="NetWatch: analyze a local classic Ethernet PCAP file offline.")
    parser.add_argument("capture", type=Path, help="Local classic PCAP file")
    parser.add_argument("-o", "--output", type=Path, default=Path("netwatch-output"),
                        help="New or empty output directory (default: netwatch-output)")
    parser.add_argument("--syn-threshold", type=int, default=10)
    parser.add_argument("--port-threshold", type=int, default=8)
    parser.add_argument("--nxdomain-threshold", type=int, default=5)
    parser.add_argument("--max-packets", type=int, default=200_000)
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        if not args.capture.is_file():
            raise CaptureError("Capture must be a regular local file.")
        config = Config(args.syn_threshold, args.port_threshold, args.nxdomain_threshold, args.max_packets)
        report = analyze(args.capture, config)
        paths = write_reports(report, args.output)
    except (CaptureError, ValueError, OSError) as error:
        print(f"NetWatch: {error}", file=sys.stderr)
        return 2
    print(f"Analyzed {report['packet_count']} packets; {len(report['indicators'])} heuristic indicators.")
    for path in paths:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
